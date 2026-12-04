"""Streaming agent execution loop with real-time event emission and error recovery."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from agents import RunConfig, Runner, SQLiteSession
from agents.exceptions import (
    MaxTurnsExceeded,
    ModelBehaviorError,
    ModelRefusalError,
    ToolTimeoutError,
    UserError,
)
from agents.items import MessageOutputItem, ToolCallItem, ToolCallOutputItem
from agents.run_config import CallModelData, ModelInputData
from agents.sandbox import SandboxRunConfig
from agents.stream_events import RawResponsesStreamEvent, RunItemStreamEvent

from synapse.agent.factory import get_agent_preloaded_skills, get_agent_tool_flags
from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL, SynapseProvider
from synapse.config.tool_call_ids import CALL_ITEM_TYPES, OUTPUT_ITEM_TYPES
from synapse.core.hooks import (
    LLM_TURN_KEY,
    BudgetExceededError,
    BudgetPausedError,
    MidRunCompactionInterruptError,
    MissionBudgetController,
    SubagentBudgetReservedError,
    UsageBudgetHooks,
)
from synapse.core.inputs import make_model_settings
from synapse.core.sessions import scrub_context_images
from synapse.llm.compaction import (
    build_blackboard_anchor,
    is_context_overflow,
    maybe_compact_session,
)
from synapse.llm.context_budget import compute_compaction_thresholds
from synapse.llm.pricing import extract_provider_reported_cost, streamed_provider_costs
from synapse.llm.reasoning_stream import (
    KeyPoolManager,
    ProviderKeyPoolRegistry,
    ProviderRefusalError,
    extract_retry_after,
    extract_stream_deltas,
    extract_structured_refusal,
    failure_text,
    is_content_policy_error,
    is_executor_shutdown_error,
    is_image_rejection_error,
    is_quota_or_auth_exhausted,
    is_transient_model_error,
    rewrite_history_neutral_framing,
)
from synapse.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    configure_spill_writer,
    reset_spill_writer,
)


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from agents.models.interface import ModelProvider
    from agents.sandbox import SandboxAgent
    from agents.sandbox.session import BaseSandboxSession

    from synapse.config.settings import Settings
    from synapse.core.agents import AgentCoordinator
    from synapse.core.mission_handle import OperatorInbox
    from synapse.llm.request_log import RequestLogger, TokenCostLedger
    from synapse.report.state import ReportState
    from synapse.server.events import MissionEventBus
    from synapse.skills import RoleType
    from synapse.tools.auth_vault import AuthVaultStore
    from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
    from synapse.tools.callback_tools import CallbackStore
    from synapse.tools.threat_model import ThreatModelStore


logger = logging.getLogger(__name__)

_MAX_TRANSIENT_ATTEMPTS = 4
_MAX_ERROR_RESUME_CYCLES = 40
_MAX_WAIT_WAKEUPS = 250
_MAX_RESUME_CYCLES = _MAX_WAIT_WAKEUPS
_MAX_CLOSURE_NUDGES = 2


class OperatorSteerInterruptError(Exception):
    """Internal control signal raised when operator steering preempts an idle LLM wait."""


@dataclass
class AgentRunContext:
    """Shared runtime context passed through ``RunContextWrapper`` & event emitters."""

    run_id: str
    run_dir: Path
    agent_id: str
    agent_name: str
    role: RoleType = "BREACH"
    caido_client: Any = None
    event_bus: MissionEventBus | None = None
    ledger: TokenCostLedger | None = None
    request_logger: RequestLogger | None = None
    settings: Settings | None = None
    model_name: str | None = None
    coordinator: AgentCoordinator | None = None
    report_state: ReportState | None = None
    threat_model_store: ThreatModelStore | None = None
    notes_store: NotesStore | None = None
    todos_store: TodosStore | None = None
    coverage_store: CoverageStore | None = None
    auth_vault_store: AuthVaultStore | None = None
    callback_store: CallbackStore | None = None
    workspace_mounts: Sequence[Mapping[str, Any]] = ()
    host_caido_url: str | None = None
    session_bundle: dict[str, Any] | None = None
    interactive: bool = False
    user_input_callback: Any = None
    operator_inbox: OperatorInbox | None = None
    budget_controller: MissionBudgetController | None = None
    is_root: bool = True
    soft_turn_limit: int | None = None
    supports_images: bool = True
    report_id: str | None = None
    disable_dedupe: bool = False
    instruction: str | None = None
    diff_scope: str | None = None
    loaded_skills: set[str] = field(default_factory=set)
    tool_flags: dict[str, bool] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)
    _agent_requests: int = field(default=0, init=False, repr=False)
    _agent_input_tokens: int = field(default=0, init=False, repr=False)
    _agent_cached_input_tokens: int = field(default=0, init=False, repr=False)
    _agent_output_tokens: int = field(default=0, init=False, repr=False)
    _agent_reasoning_tokens: int = field(default=0, init=False, repr=False)
    _agent_cost_usd: float = field(default=0.0, init=False, repr=False)
    _last_input_tokens: int = field(default=0, init=False, repr=False)
    _last_compact_check_turn: int | None = field(default=None, init=False, repr=False)
    _last_compacted_turn: int | None = field(default=None, init=False, repr=False)
    _compaction_failures: list[int] = field(default_factory=lambda: [0], init=False, repr=False)

    def to_tool_context(self) -> dict[str, Any]:
        """Return mapping exposed to ``@function_tool`` functions via ``ctx.context``."""
        return {
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "role": self.role,
            "caido_client": self.caido_client,
            "event_bus": self.event_bus,
            "ledger": self.ledger,
            "request_logger": self.request_logger,
            "budget_controller": self.budget_controller,
            "is_root": self.is_root,
            "soft_turn_limit": self.soft_turn_limit,
            "max_turns": self.extra.get("_max_turns"),
            "settings": self.settings,
            "coordinator": self.coordinator,
            "report_state": self.report_state,
            "threat_model_store": self.threat_model_store,
            "notes_store": self.notes_store,
            "todos_store": self.todos_store,
            "coverage_store": self.coverage_store,
            "auth_vault_store": self.auth_vault_store,
            "callback_store": self.callback_store,
            "workspace_mounts": list(self.workspace_mounts),
            "host_caido_url": (
                self.host_caido_url
                or ((self.session_bundle or {}).get("host_caido_url"))
            ),
            "interactive": self.interactive,
            "user_input_callback": self.user_input_callback,
            "report_id": self.report_id,
            "disable_dedupe": self.disable_dedupe,
            "loaded_skills": self.loaded_skills,
            **self.tool_flags,
            **self.extra,
        }


@dataclass(frozen=True)
class AgentLoopResult:
    """Outcome summary and accumulated usage metrics returned by ``run_agent_loop``."""

    agent_id: str
    agent_name: str
    role: RoleType
    status: Literal["completed", "failed", "stopped"]
    final_output: Any = None
    error: str | None = None
    requests: int = 0
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    cost_usd: float = 0.0
    termination_reason: str | None = None


def _emit_event(
    ctx: AgentRunContext,
    event_type: Literal[
        "reasoning_delta",
        "assistant_delta",
        "assistant_message",
        "agent_lifecycle",
        "tool_call",
        "tool_result",
        "context_compacted",
        "model_failover",
        "mission_status",
    ],
    data: dict[str, Any],
) -> None:
    if ctx.event_bus is None:
        return
    ctx.event_bus.emit(
        event_type,
        agent_id=ctx.agent_id,
        agent_name=ctx.agent_name,
        role=ctx.role,
        data=data,
    )


def _extract_call_details(item: ToolCallItem) -> tuple[str, str, Any]:
    raw = item.raw_item
    name = item.tool_name or "tool"
    call_id = str(item.call_id or "")
    raw_args: Any = None
    if isinstance(raw, dict):
        raw_args = raw.get("arguments") or raw.get("input") or raw.get("action")
    else:
        raw_args = (
            getattr(raw, "arguments", None)
            or getattr(raw, "input", None)
            or getattr(raw, "action", None)
        )
    parsed_args: Any = raw_args
    if isinstance(raw_args, str):
        try:
            parsed_args = json.loads(raw_args)
        except ValueError:
            parsed_args = raw_args
    return name, call_id, parsed_args


def _extract_message_text(item: MessageOutputItem) -> str:
    raw = item.raw_item
    content = getattr(raw, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            text = getattr(part, "text", None) or (
                part.get("text") if isinstance(part, dict) else None
            )
            if isinstance(text, str):
                parts.append(text)
        return "".join(parts)
    return ""


def _make_spill_writer(sandbox_session: BaseSandboxSession | None) -> Any:
    if sandbox_session is None:
        return None

    async def _write_spill(spill_id: str, content: str) -> str | None:
        dest = Path(WORKSPACE_SPILL_DIR) / f"{spill_id}.txt"
        try:
            await sandbox_session.exec("mkdir", "-p", WORKSPACE_SPILL_DIR, timeout=15)
            await sandbox_session.write(
                dest,
                io.BytesIO(content.encode("utf-8", errors="replace")),
            )
        except Exception:
            logger.debug("Container spill write failed for %s", dest, exc_info=True)
            return None
        return str(dest)

    return _write_spill


def _usage_turn_key(ctx: AgentRunContext, resp: Any) -> str:
    hook_state = ctx.extra.get("_hook_state")
    if isinstance(hook_state, dict) and LLM_TURN_KEY in hook_state:
        return f"turn:{int(hook_state[LLM_TURN_KEY])}"
    resp_id = getattr(resp, "response_id", None) or getattr(resp, "id", None)
    if isinstance(resp_id, str) and resp_id and resp_id != "__fake_id__":
        return f"resp:{resp_id}"
    return f"seq:{ctx._agent_requests + 1}"


def _record_usage_once(
    ctx: AgentRunContext,
    resp: Any,
    *,
    model_name: str,
    started_at: float,
    recorded_keys: set[str] | None = None,
) -> None:
    usage = getattr(resp, "usage", None) if resp is not None else None
    if usage is None:
        return
    turn_key = _usage_turn_key(ctx, resp)
    if recorded_keys is not None:
        if turn_key in recorded_keys:
            return
        recorded_keys.add(turn_key)

    in_tokens = int(getattr(usage, "input_tokens", 0) or 0)
    out_tokens = int(getattr(usage, "output_tokens", 0) or 0)
    in_details = getattr(usage, "input_tokens_details", None)
    cached_tokens = int(getattr(in_details, "cached_tokens", 0) or 0) if in_details else 0
    cache_write_tokens = (
        int(getattr(in_details, "cache_write_tokens", 0) or 0) if in_details else 0
    )
    out_details = getattr(usage, "output_tokens_details", None)
    reason_tokens = int(getattr(out_details, "reasoning_tokens", 0) or 0) if out_details else 0

    resp_id = getattr(resp, "response_id", None) or getattr(resp, "id", None)
    observed_cost = extract_provider_reported_cost(resp) or streamed_provider_costs.take(resp_id)
    ctx._last_input_tokens = in_tokens
    ctx._last_compact_check_turn = None

    cost = 0.0
    pricing_src = "unknown"
    if ctx.ledger is not None:
        cost, pricing_src = ctx.ledger.record_with_source(
            model=model_name,
            input_tokens=in_tokens,
            cached_input_tokens=cached_tokens,
            cache_write_tokens=cache_write_tokens,
            output_tokens=out_tokens,
            reasoning_tokens=reason_tokens,
            observed_cost_usd=observed_cost,
        )
    elif observed_cost is not None and observed_cost > 0:
        cost, pricing_src = float(observed_cost), "provider"
    ctx._agent_requests += 1
    ctx._agent_input_tokens += in_tokens
    ctx._agent_cached_input_tokens += cached_tokens
    ctx._agent_output_tokens += out_tokens
    ctx._agent_reasoning_tokens += reason_tokens
    ctx._agent_cost_usd += cost
    if ctx.coordinator is not None:
        ctx.coordinator.record_agent_activity(ctx.agent_id, turns_used=ctx._agent_requests)
    if ctx.request_logger is not None:
        ctx.request_logger.log(
            agent_id=ctx.agent_id,
            role=ctx.role,
            model=model_name,
            latency_ms=(time.monotonic() - started_at) * 1000.0,
            status="ok",
            input_tokens=in_tokens,
            cached_input_tokens=cached_tokens,
            cache_write_tokens=cache_write_tokens,
            output_tokens=out_tokens,
            reasoning_tokens=reason_tokens,
            cost_usd=cost,
            pricing_source=pricing_src,
        )


def _record_completed_usage(
    ctx: AgentRunContext,
    raw_event: RawResponsesStreamEvent,
    *,
    model_name: str,
    started_at: float,
    recorded_keys: set[str] | None = None,
) -> None:
    data = raw_event.data
    if getattr(data, "type", None) != "response.completed":
        return
    resp = getattr(data, "response", None)
    _record_usage_once(
        ctx,
        resp,
        model_name=model_name,
        started_at=started_at,
        recorded_keys=recorded_keys,
    )


def _strip_dangling_calls(items: list[Any]) -> list[Any]:
    matched_output_ids: set[str] = set()
    for item in items:
        if isinstance(item, Mapping) and item.get("type") in OUTPUT_ITEM_TYPES:
            call_id = item.get("call_id") or item.get("id")
            if call_id is not None:
                matched_output_ids.add(str(call_id))

    sanitized: list[Any] = []
    dropped_any_call = False
    for item in items:
        if isinstance(item, Mapping) and item.get("type") in CALL_ITEM_TYPES:
            call_id = item.get("call_id") or item.get("id")
            if call_id is not None and str(call_id) not in matched_output_ids:
                dropped_any_call = True
                continue
        sanitized.append(item)

    if dropped_any_call:
        while (
            sanitized
            and isinstance(sanitized[-1], Mapping)
            and sanitized[-1].get("type") == "reasoning"
        ):
            sanitized.pop()
    return sanitized


async def _salvage_stream_to_session(
    sqlite_session: SQLiteSession | None,
    pre_run_items: list[Any],
    stream_res: Any,
    agent_id: str,
) -> None:
    """Persist partial streamed history cleanly so paused/crashed turns keep progress."""
    if sqlite_session is None or stream_res is None:
        return
    try:
        replay = list(stream_res.to_input_list())
    except Exception:
        logger.debug("Could not extract salvage items for %s", agent_id, exc_info=True)
        return
    has_prefix = (
        bool(pre_run_items)
        and len(replay) >= len(pre_run_items)
        and replay[: len(pre_run_items)] == pre_run_items
    )
    if has_prefix:
        desired = replay
    else:
        seen_sigs = [json.dumps(it, sort_keys=True, default=str) for it in pre_run_items]
        replay_sigs = [json.dumps(it, sort_keys=True, default=str) for it in replay]
        overlap = 0
        for k in range(min(len(seen_sigs), len(replay_sigs)), 0, -1):
            if seen_sigs[:k] == replay_sigs[:k]:
                overlap = k
                break
        if overlap > 0:
            desired = [*pre_run_items, *replay[overlap:]]
        else:
            seen_set = set(seen_sigs)
            extra = [
                it for it, sig in zip(replay, replay_sigs, strict=True) if sig not in seen_set
            ]
            desired = [*pre_run_items, *extra]
    if len(desired) <= len(pre_run_items):
        return
    cleaned = _strip_dangling_calls(desired)
    if not cleaned:
        return
    try:
        await sqlite_session.clear_session()
        await sqlite_session.add_items(cleaned)
    except Exception:
        logger.debug("Salvaging partial history failed for %s", agent_id, exc_info=True)


async def _rewrite_session_neutral(sqlite_session: SQLiteSession) -> None:
    items = await sqlite_session.get_items()
    rewritten = rewrite_history_neutral_framing(items)
    await sqlite_session.clear_session()
    await sqlite_session.add_items(rewritten)


def _snapshot_metrics(ctx: AgentRunContext) -> tuple[int, int, int, int, int, float]:
    return (
        ctx._agent_requests,
        ctx._agent_input_tokens,
        ctx._agent_cached_input_tokens,
        ctx._agent_output_tokens,
        ctx._agent_reasoning_tokens,
        round(ctx._agent_cost_usd, 6),
    )


def _dispatch_run_item_event(
    stream_event: RunItemStreamEvent,
    *,
    run_ctx: AgentRunContext,
    call_id_to_name: dict[str, str],
) -> None:
    item = stream_event.item
    if stream_event.name == "tool_called" and isinstance(item, ToolCallItem):
        t_name, cid, parsed_args = _extract_call_details(item)
        if cid:
            call_id_to_name[cid] = t_name
        _emit_event(
            run_ctx,
            "tool_call",
            {"tool_name": t_name, "call_id": cid, "arguments": parsed_args},
        )
        if run_ctx.coordinator is not None:
            run_ctx.coordinator.record_agent_activity(run_ctx.agent_id, last_tool=t_name)
        if t_name == "think" and isinstance(parsed_args, dict):
            thought_txt = parsed_args.get("thought")
            if isinstance(thought_txt, str) and thought_txt.strip():
                _emit_event(
                    run_ctx,
                    "reasoning_delta",
                    {"delta": f"{thought_txt}\n", "source": "think_tool"},
                )
        return

    if stream_event.name == "tool_output" and isinstance(item, ToolCallOutputItem):
        cid = str(item.call_id or "")
        t_name = call_id_to_name.get(cid, "")
        if run_ctx.coordinator is not None:
            run_ctx.coordinator.record_agent_activity(
                run_ctx.agent_id,
                last_tool=t_name or None,
            )
        _emit_event(
            run_ctx,
            "tool_result",
            {
                "tool_name": t_name,
                "call_id": cid,
                "output": str(item.output),
            },
        )
        return

    if stream_event.name == "message_output_created" and isinstance(item, MessageOutputItem):
        msg_text = _extract_message_text(item)
        if msg_text:
            _emit_event(run_ctx, "assistant_message", {"content": msg_text})


async def _recover_quota_or_transient(
    exc: Exception,
    *,
    attempt: int,
    sqlite_session: SQLiteSession | None,
    policy_retried: bool,
    pool: KeyPoolManager,
    last_leased_key: str | None,
) -> tuple[bool, bool, str | None]:
    """Handle quota rotation and bounded transient LLM retries."""
    resume_msg = (
        "Resume from where your previous turn stopped." if sqlite_session is not None else None
    )
    if is_quota_or_auth_exhausted(exc):
        if pool.size > 1:
            pool.mark_rate_limited(last_leased_key, retry_after=3600.0)
            if pool.available_count() > 0:
                logger.warning(
                    "Quota/auth exhausted on active key (%s); rotating to remaining key (%d ready)",
                    failure_text(exc),
                    pool.available_count(),
                )
                return True, policy_retried, resume_msg
        return False, policy_retried, None

    if not is_transient_model_error(exc):
        return False, policy_retried, None

    err_msg = failure_text(exc)
    delay = extract_retry_after(exc, default=min(2.0**attempt, 15.0))
    if "429" in err_msg or "rate" in err_msg.lower():
        pool.mark_rate_limited(last_leased_key, retry_after=delay)
    logger.warning(
        "Transient LLM error on attempt %d/%d (%s); retrying in %.1fs",
        attempt,
        _MAX_TRANSIENT_ATTEMPTS,
        err_msg,
        delay,
    )
    await asyncio.sleep(min(delay, 30.0))
    return True, policy_retried, resume_msg


async def _compact_with_context(
    *,
    sqlite_session: SQLiteSession,
    cfg: Settings,
    run_ctx: AgentRunContext,
    force: bool,
    model_name: str | None = None,
    model_provider: ModelProvider | None = None,
    agent: SandboxAgent[Any] | None = None,
    sandbox_session: BaseSandboxSession | None = None,
) -> bool:
    tools_text = ""
    instructions = ""
    if agent is not None:
        raw_inst = getattr(agent, "instructions", None)
        instructions = raw_inst if isinstance(raw_inst, str) else ""
        parts = []
        for tool in getattr(agent, "tools", []) or []:
            t_name = getattr(tool, "name", "")
            t_desc = getattr(tool, "description", "") or ""
            t_schema = getattr(tool, "params_json_schema", "") or ""
            parts.append(f"{t_name} {t_desc} {t_schema}")
        tools_text = "\n".join(parts)

    anchor = build_blackboard_anchor(
        role=run_ctx.role,
        agent_id=run_ctx.agent_id,
        report_state=run_ctx.report_state,
        coverage_store=run_ctx.coverage_store,
        todos_store=run_ctx.todos_store,
        notes_store=run_ctx.notes_store,
        threat_model_store=run_ctx.threat_model_store,
        auth_vault_store=run_ctx.auth_vault_store,
        coordinator=run_ctx.coordinator,
        instruction=run_ctx.instruction,
        diff_scope=run_ctx.diff_scope,
    )
    spill_writer = _make_spill_writer(sandbox_session)
    resolved_model = model_name or run_ctx.model_name
    current_turn = int(run_ctx.extra.get(LLM_TURN_KEY, 0) or 0)

    def _handle_compacted(payload: dict[str, Any]) -> None:
        run_ctx._last_compacted_turn = current_turn
        if payload.get("tier") in (0, 2, 3):
            preloaded = (
                set(get_agent_preloaded_skills(agent)) if agent is not None else set()
            )
            run_ctx.loaded_skills.clear()
            run_ctx.loaded_skills.update(preloaded)
            run_ctx.extra["loaded_skills"] = run_ctx.loaded_skills
            if run_ctx.coordinator is not None:
                run_ctx.coordinator.reset_dynamic_loaded_skills(run_ctx.agent_id)
        _emit_event(run_ctx, "context_compacted", payload)

    compacted = await maybe_compact_session(
        sqlite_session,
        context_settings=cfg.context,
        force=force,
        model=resolved_model,
        provider=model_provider,
        instructions=instructions,
        tools_text=tools_text,
        role=run_ctx.role,
        last_input_tokens=run_ctx._last_input_tokens or None,
        blackboard_anchor=anchor,
        spill_writer=spill_writer,
        ledger=run_ctx.ledger,
        request_logger=run_ctx.request_logger,
        agent_id=run_ctx.agent_id,
        failure_counter=run_ctx._compaction_failures,
        on_compacted=_handle_compacted,
        current_turn=current_turn,
        last_compacted_turn=None if force else run_ctx._last_compacted_turn,
    )
    run_ctx._last_compact_check_turn = current_turn
    if compacted:
        run_ctx._last_input_tokens = 0
    return compacted


def _should_trigger_midrun_compaction(
    run_ctx: AgentRunContext,
    *,
    cfg: Settings,
    model_name: str,
) -> bool:
    if not cfg.context.auto_compact or run_ctx._last_input_tokens <= 0:
        return False
    current_turn = int(run_ctx.extra.get(LLM_TURN_KEY, 0) or 0)
    if run_ctx._last_compact_check_turn == current_turn:
        return False
    if run_ctx._last_compacted_turn is not None:
        min_gap = int(getattr(cfg.context, "min_turns_between_compactions", 0) or 0)
        if min_gap > 0 and (current_turn - run_ctx._last_compacted_turn) < min_gap:
            return False
    _, auto_trigger, hard_usable = compute_compaction_thresholds(model_name, cfg.context)
    trigger = auto_trigger if cfg.context.microcompact_enabled else hard_usable
    return run_ctx._last_input_tokens > trigger


async def _attempt_recovery(
    exc: Exception,
    *,
    attempt: int,
    cfg: Settings,
    run_ctx: AgentRunContext,
    sqlite_session: SQLiteSession | None,
    policy_retried: bool,
    pool: KeyPoolManager,
    last_leased_key: str | None,
    model_provider: ModelProvider | None = None,
    model_name: str | None = None,
    agent: SandboxAgent[Any] | None = None,
    sandbox_session: BaseSandboxSession | None = None,
) -> tuple[bool, bool, str | None]:
    """Return ``(should_retry, next_policy_retried, next_input)`` for an execution error."""
    if attempt >= _MAX_TRANSIENT_ATTEMPTS:
        return False, policy_retried, None

    if is_image_rejection_error(exc) and not run_ctx.extra.get("_images_stripped_retried"):
        if sqlite_session is not None:
            await scrub_context_images(sqlite_session, max_images=0)
        run_ctx.supports_images = False
        run_ctx.extra["_images_stripped_retried"] = True
        return (
            True,
            policy_retried,
            "Continue without image inputs (multimodal image parts were removed).",
        )

    if (
        is_context_overflow(exc)
        and sqlite_session is not None
        and await _compact_with_context(
            sqlite_session=sqlite_session,
            cfg=cfg,
            run_ctx=run_ctx,
            force=True,
            model_name=model_name,
            model_provider=model_provider,
            agent=agent,
            sandbox_session=sandbox_session,
        )
    ):
        return (
            True,
            policy_retried,
            "Continue your assessment from the compacted session history.",
        )

    if (
        isinstance(exc, (ProviderRefusalError, ModelRefusalError))
        or is_content_policy_error(exc)
    ) and not policy_retried:
        if sqlite_session is not None:
            await _rewrite_session_neutral(sqlite_session)
        return True, True, "Continue the authorized defensive security verification cleanly."

    return await _recover_quota_or_transient(
        exc,
        attempt=attempt,
        sqlite_session=sqlite_session,
        policy_retried=policy_retried,
        pool=pool,
        last_leased_key=last_leased_key,
    )


def _finish_tools_for_role(role: str) -> frozenset[str]:
    if role == "CORE":
        return frozenset({"finish_scan"})
    if role == "GATE":
        return frozenset({"submit_gate_verdict", "agent_finish"})
    return frozenset({"agent_finish"})


def _is_confirmed_finish(tool_name: str, output_text: str, role: str) -> bool:
    if tool_name not in _finish_tools_for_role(role):
        return False
    try:
        parsed = json.loads(output_text)
    except ValueError:
        return True
    return not isinstance(parsed, dict) or parsed.get("success") is not False


async def _drain_stream_events(
    stream_res: Any,
    *,
    run_ctx: AgentRunContext,
    model_name: str,
    call_id_to_name: dict[str, str],
    turn_started: float | None = None,
    turn_clock: list[float] | None = None,
    recorded_keys: set[str] | None = None,
) -> bool:
    clock = turn_clock if turn_clock is not None else [
        time.monotonic() if turn_started is None else turn_started
    ]
    finish_confirmed = False
    async for stream_event in stream_res.stream_events():
        if isinstance(stream_event, RawResponsesStreamEvent):
            ev_type = getattr(stream_event.data, "type", None)
            if ev_type == "response.created":
                clock[0] = time.monotonic()
            r_delta, t_delta = extract_stream_deltas(stream_event)
            if r_delta:
                _emit_event(
                    run_ctx,
                    "reasoning_delta",
                    {"delta": r_delta, "source": "model"},
                )
            if t_delta:
                _emit_event(run_ctx, "assistant_delta", {"delta": t_delta})
            if ev_type == "response.completed":
                _record_completed_usage(
                    run_ctx,
                    stream_event,
                    model_name=model_name,
                    started_at=clock[0],
                    recorded_keys=recorded_keys,
                )
                clock[0] = time.monotonic()
        elif isinstance(stream_event, RunItemStreamEvent):
            _dispatch_run_item_event(
                stream_event,
                run_ctx=run_ctx,
                call_id_to_name=call_id_to_name,
            )
            item = stream_event.item
            if stream_event.name == "tool_output" and isinstance(item, ToolCallOutputItem):
                tname = call_id_to_name.get(str(item.call_id or ""), "")
                if _is_confirmed_finish(tname, str(item.output), run_ctx.role):
                    finish_confirmed = True
                clock[0] = time.monotonic()
    return finish_confirmed


def _resolve_operator_interrupt(
    run_ctx: AgentRunContext,
) -> tuple[asyncio.Event | None, Callable[[], bool], Callable[[], None]]:
    coord = run_ctx.coordinator
    if coord is not None:
        aid = run_ctx.agent_id
        return (
            coord.operator_interrupt_event(aid),
            lambda: coord.has_unread_operator_messages(aid),
            lambda: coord.clear_operator_interrupt(aid),
        )
    inbox = run_ctx.operator_inbox
    if inbox is not None:
        return (
            inbox.interrupt_event(),
            inbox.has_unread,
            inbox.clear_interrupt,
        )
    return None, lambda: False, lambda: None


def _start_steer_watcher(
    *,
    stream_res: Any,
    agent_id: str,
    hooks: UsageBudgetHooks | None,
    interrupt_evt: asyncio.Event | None,
    has_unread_op: Callable[[], bool],
    clear_interrupt: Callable[[], None],
) -> tuple[asyncio.Task[None] | None, Callable[[], bool]]:
    preempted = False
    if interrupt_evt is None:
        return None, lambda: preempted

    async def _watch_interrupt() -> None:
        nonlocal preempted
        while True:
            await interrupt_evt.wait()
            active_tools = hooks.active_tool_calls if hooks is not None else 0
            if active_tools == 0 and has_unread_op():
                preempted = True
                stream_res.cancel(mode="immediate")
                return
            clear_interrupt()

    task = asyncio.create_task(_watch_interrupt(), name=f"steer-watch-{agent_id}")
    return task, lambda: preempted


_PERSISTENT_TOOL_CTX_KEYS: tuple[str, ...] = (
    "_gate_verdict",
    "_finish_summary",
    "_finish_pr_title",
    "_finish_pr_body",
    "_declared_checks",
    "_skipped_checks",
    "_hook_state",
    LLM_TURN_KEY,
    "_last_reports_seen_ids",
    "_finish_stale_rejected_once",
    "_last_notes_seen_ids",
    "_finish_unread_notes_watermark",
    "_finish_gap_watermark",
    "_finish_advisory_fired_reasons",
    "_mend_pr_missing_bounced_once",
    "_executive_summary",
)


async def _stop_steer_watcher(
    watch_task: asyncio.Task[None] | None,
    tool_ctx: Any,
    run_ctx: AgentRunContext,
) -> None:
    if watch_task is not None:
        watch_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watch_task
    for sync_key in _PERSISTENT_TOOL_CTX_KEYS:
        if sync_key in tool_ctx:
            run_ctx.extra[sync_key] = tool_ctx[sync_key]


async def _raise_if_stream_failed(
    *,
    preempted: bool,
    clear_interrupt: Callable[[], None],
    sqlite_session: SQLiteSession | None,
    pre_run_items: list[Any],
    stream_res: Any,
    agent_id: str,
    finish_confirmed: bool,
) -> None:
    if preempted:
        await _salvage_stream_to_session(sqlite_session, pre_run_items, stream_res, agent_id)
        clear_interrupt()
        raise OperatorSteerInterruptError("Preempted by operator steering.")
    loop_exc = getattr(stream_res, "run_loop_exception", None)
    if loop_exc is not None:
        await _salvage_stream_to_session(sqlite_session, pre_run_items, stream_res, agent_id)
        raise loop_exc
    if not finish_confirmed:
        refusal = extract_structured_refusal(stream_res)
        if refusal:
            await _salvage_stream_to_session(sqlite_session, pre_run_items, stream_res, agent_id)
            raise ProviderRefusalError(refusal)


async def _stream_single_attempt(
    *,
    agent: SandboxAgent[Any],
    current_input: str,
    run_ctx: AgentRunContext,
    run_cfg: RunConfig,
    sqlite_session: SQLiteSession | None,
    max_turns: int,
    model_name: str,
    call_id_to_name: dict[str, str],
    turn_started: float | None = None,
    turn_clock: list[float] | None = None,
    hooks: UsageBudgetHooks | None = None,
) -> tuple[Any, bool]:
    """Run one streamed Runner execution and forward reasoning/tool/usage events."""
    finish_confirmed = False
    pre_run_items = list(await sqlite_session.get_items()) if sqlite_session is not None else []
    interrupt_evt, has_unread_op, clear_interrupt = _resolve_operator_interrupt(run_ctx)
    recorded_keys: set[str] = set()
    clock_ref = turn_clock if turn_clock is not None else [
        time.monotonic() if turn_started is None else turn_started
    ]
    tool_ctx = run_ctx.to_tool_context()
    tool_ctx["_on_llm_end_usage"] = lambda resp: _record_usage_once(
        run_ctx,
        resp,
        model_name=model_name,
        started_at=clock_ref[0],
        recorded_keys=recorded_keys,
    )
    if sqlite_session is not None and run_ctx.settings is not None:
        cfg_ref = run_ctx.settings
        tool_ctx["_on_midrun_compact_check"] = lambda: _should_trigger_midrun_compaction(
            run_ctx, cfg=cfg_ref, model_name=model_name
        )
    stream_res = Runner.run_streamed(
        agent,
        input=current_input,
        context=tool_ctx,
        max_turns=max_turns,
        hooks=hooks,
        run_config=run_cfg,
        session=sqlite_session,
    )
    watch_task, is_preempted = _start_steer_watcher(
        stream_res=stream_res,
        agent_id=run_ctx.agent_id,
        hooks=hooks,
        interrupt_evt=interrupt_evt,
        has_unread_op=has_unread_op,
        clear_interrupt=clear_interrupt,
    )
    try:
        try:
            finish_confirmed = await _drain_stream_events(
                stream_res,
                run_ctx=run_ctx,
                model_name=model_name,
                call_id_to_name=call_id_to_name,
                turn_started=turn_started,
                turn_clock=clock_ref,
                recorded_keys=recorded_keys,
            )
        except asyncio.CancelledError:
            if not is_preempted():
                raise
        except RuntimeError as rt_exc:
            if not is_preempted():
                if not is_executor_shutdown_error(rt_exc):
                    raise
                logger.warning(
                    "Ignoring LiteLLM end-of-stream shutdown race for %s: %s",
                    run_ctx.agent_id,
                    rt_exc,
                )
                return getattr(stream_res, "final_output", None), finish_confirmed
    except (BudgetPausedError, SubagentBudgetReservedError, BudgetExceededError):
        await _salvage_stream_to_session(
            sqlite_session, pre_run_items, stream_res, run_ctx.agent_id
        )
        raise
    except Exception:
        await _salvage_stream_to_session(
            sqlite_session, pre_run_items, stream_res, run_ctx.agent_id
        )
        if is_preempted():
            clear_interrupt()
            raise OperatorSteerInterruptError("Preempted by operator steering.") from None
        raise
    finally:
        await _stop_steer_watcher(watch_task, tool_ctx, run_ctx)

    await _raise_if_stream_failed(
        preempted=is_preempted(),
        clear_interrupt=clear_interrupt,
        sqlite_session=sqlite_session,
        pre_run_items=pre_run_items,
        stream_res=stream_res,
        agent_id=run_ctx.agent_id,
        finish_confirmed=finish_confirmed,
    )
    return stream_res.final_output, finish_confirmed


def _seed_run_context_from_agent(agent: SandboxAgent[Any], run_ctx: AgentRunContext) -> None:
    preloaded = tuple(get_agent_preloaded_skills(agent))
    run_ctx.loaded_skills.update(preloaded)
    run_ctx.extra.setdefault("preloaded_skills", set(preloaded))
    resolved_flags = get_agent_tool_flags(agent)
    if resolved_flags is not None:
        for flag_key, flag_val in resolved_flags.to_skill_context().items():
            run_ctx.tool_flags.setdefault(flag_key, flag_val)


def _scrub_image_parts_in_list(items: list[Any]) -> list[Any]:
    cleaned: list[Any] = []
    for item in items:
        if not isinstance(item, Mapping):
            cleaned.append(item)
            continue
        copy_item = dict(item)
        for field_name in ("content", "output"):
            val = copy_item.get(field_name)
            if isinstance(val, list):
                copy_item[field_name] = [
                    {"type": "input_text", "text": "[image omitted]"}
                    if isinstance(part, Mapping)
                    and part.get("type") in ("input_image", "image_url", "image")
                    else part
                    for part in val
                ]
        cleaned.append(copy_item)
    return cleaned


def _build_steering_input_filter(
    run_ctx: AgentRunContext,
) -> Callable[[CallModelData[Any]], ModelInputData]:
    """Drain live mailbox/operator steering messages mid-turn without cache-busting when idle."""

    def _filter(call_data: CallModelData[Any]) -> ModelInputData:
        coord = run_ctx.coordinator
        fresh: list[dict[str, Any]] = []
        if coord is not None and coord.has_unread_messages(run_ctx.agent_id):
            fresh.extend(coord.drain_inbox(run_ctx.agent_id))
        inbox = run_ctx.operator_inbox
        if coord is None and inbox is not None and inbox.has_unread():
            fresh.extend(inbox.drain())

        buffered = run_ctx.extra.get("_active_cycle_messages")
        if fresh:
            if not isinstance(buffered, list):
                buffered = []
                run_ctx.extra["_active_cycle_messages"] = buffered
            buffered.extend(fresh)

        raw_input = call_data.model_data.input
        filtered_input = (
            _scrub_image_parts_in_list(list(raw_input))
            if not run_ctx.supports_images and isinstance(raw_input, list)
            else raw_input
        )

        if not isinstance(buffered, list) or not buffered:
            if filtered_input is raw_input:
                return call_data.model_data
            return ModelInputData(
                input=filtered_input,
                instructions=call_data.model_data.instructions,
            )

        lines = [
            "[LIVE OPERATOR / COORDINATION MESSAGES]",
            "Account for these newly received messages immediately on your next step:",
        ]
        for msg in buffered:
            sender_name = str(msg.get("sender_name") or msg.get("sender_id") or "Operator")
            sender_role = str(msg.get("sender_role") or "OPERATOR")
            lines.append(f"- [{sender_role}] {sender_name}: {msg.get('message', '')}")
        steer_text = "\n".join(lines)
        tail_items = (
            list(filtered_input)
            if isinstance(filtered_input, list)
            else ([{"role": "user", "content": str(filtered_input)}] if filtered_input else [])
        )
        last_item = tail_items[-1] if tail_items else None
        if not (isinstance(last_item, Mapping) and last_item.get("content") == steer_text):
            tail_items.append({"role": "user", "content": steer_text})
        # Append steering at tail to preserve prefix KV cache on instructions and earlier turns.
        return ModelInputData(
            input=tail_items,
            instructions=call_data.model_data.instructions,
        )

    return _filter


@dataclass(slots=True)
class _LoopRuntimeState:
    """Mutable per-loop LLM routing/pool state shared across failover & resume cycles."""

    cfg: Settings
    model_name: str
    pool: KeyPoolManager
    key_registry: ProviderKeyPoolRegistry | None
    last_leased_key: list[str | None]
    model_provider: ModelProvider
    model_settings: Any
    hooks: UsageBudgetHooks
    using_custom_provider: bool
    exhausted_models: set[str]


def _shared_exhausted_models(run_ctx: AgentRunContext) -> set[str]:
    coord = run_ctx.coordinator
    if coord is not None:
        existing = getattr(coord, "_exhausted_models", None)
        if isinstance(existing, set):
            return existing
        new_set: set[str] = set()
        coord._exhausted_models = new_set  # type: ignore[attr-defined]
        return new_set
    return set()


def _next_fallback_model(cfg: Settings, exhausted: set[str]) -> str | None:
    for candidate in getattr(cfg.llm, "fallback_models", ()) or ():
        cleaned = str(candidate).strip()
        if cleaned and cleaned not in exhausted:
            return cleaned
    return None


def _make_key_lease(
    pool: KeyPoolManager, last_leased_key: list[str | None]
) -> Any:
    def _lease(_model: str | None) -> str | None:
        key = pool.lease_key()
        last_leased_key[0] = key
        return key

    return _lease


def _switch_to_fallback_model(
    rt: _LoopRuntimeState,
    *,
    agent: SandboxAgent[Any],
    run_ctx: AgentRunContext,
    new_model: str,
    reason: str,
) -> None:
    prev_model = rt.model_name
    rt.exhausted_models.add(prev_model)
    rt.model_name = new_model
    run_ctx.model_name = new_model
    if isinstance(getattr(agent, "model", None), str):
        agent.model = new_model
    if rt.key_registry is not None:
        rt.pool = rt.key_registry.pool_for(new_model)
    else:
        new_keys = rt.cfg.llm.resolved_api_keys(new_model)
        if new_keys:
            rt.pool = KeyPoolManager(new_keys)
    rt.model_settings = make_model_settings(
        rt.cfg,
        role=run_ctx.role,
        model_name=new_model,
        session_key=f"{run_ctx.run_id}:{run_ctx.agent_id}",
    )
    if not rt.using_custom_provider:
        rt.model_provider = SynapseProvider(
            rt.cfg, key_provider=_make_key_lease(rt.pool, rt.last_leased_key)
        )
    _emit_event(
        run_ctx,
        "model_failover",
        {"from_model": prev_model, "to_model": new_model, "reason": reason[:300]},
    )
    _emit_event(
        run_ctx,
        "agent_lifecycle",
        {"status": "running", "model": new_model, "failover_from": prev_model},
    )


def _handle_quota_exhausted(
    rt: _LoopRuntimeState,
    exc: Exception,
    *,
    err_msg: str,
    agent: SandboxAgent[Any],
    run_ctx: AgentRunContext,
    sqlite_session: SQLiteSession | None,
) -> tuple[bool, str | None, bool]:
    """Rotate key pool, fail over to next fallback model, or pause cleanly on quota exhaustion.

    Returns ``(should_continue, next_input, reset_attempt)``.
    """
    leased_key = getattr(rt.model_provider, "last_leased_key", None) or rt.last_leased_key[0]
    if rt.pool.size > 1:
        rt.pool.mark_rate_limited(leased_key, retry_after=3600.0)
        if rt.pool.available_count() > 0:
            next_in = "Resume from where your previous turn stopped." if sqlite_session else None
            return True, next_in, False

    rt.exhausted_models.add(rt.model_name)
    fallback = _next_fallback_model(rt.cfg, rt.exhausted_models)
    if fallback is not None:
        _switch_to_fallback_model(
            rt, agent=agent, run_ctx=run_ctx, new_model=fallback, reason=err_msg
        )
        next_in = (
            "Continue from where your previous turn stopped after model failover."
            if sqlite_session is not None
            else None
        )
        return True, next_in, True

    if getattr(rt.cfg.llm, "quota_exhausted_policy", "fail") == "pause":
        ctrl = run_ctx.budget_controller
        if ctrl is None:
            ctrl = MissionBudgetController(max_budget_usd=None, budget_policy="pause")
            run_ctx.budget_controller = ctrl
            rt.hooks.controller = ctrl
        pause_reason = f"LLM quota exhausted on {rt.model_name}: {err_msg[:200]}"
        epoch, newly_paused = ctrl.pause_with_status(pause_reason)
        if newly_paused:
            _emit_event(
                run_ctx,
                "mission_status",
                {"status": "paused", "reason": pause_reason, "model": rt.model_name},
            )
        raise BudgetPausedError(
            f"LLM quota exhausted on {rt.model_name}; mission paused.",
            resume_epoch=epoch,
            operator_pause=False,
        ) from exc
    return False, None, False


def _proactive_failover_if_exhausted(
    rt: _LoopRuntimeState, *, agent: SandboxAgent[Any], run_ctx: AgentRunContext
) -> None:
    if rt.model_name not in rt.exhausted_models:
        return
    proactive_fb = _next_fallback_model(rt.cfg, rt.exhausted_models)
    if proactive_fb is not None:
        _switch_to_fallback_model(
            rt,
            agent=agent,
            run_ctx=run_ctx,
            new_model=proactive_fb,
            reason="primary model previously exhausted quota",
        )


def _log_attempt_error(
    run_ctx: AgentRunContext, rt: _LoopRuntimeState, exc: Exception, err_msg: str, started: float
) -> None:
    if run_ctx.request_logger is not None and not isinstance(
        exc, (ModelBehaviorError, ToolTimeoutError, UserError)
    ):
        run_ctx.request_logger.log(
            agent_id=run_ctx.agent_id,
            role=run_ctx.role,
            model=rt.model_name,
            latency_ms=(time.monotonic() - started) * 1000.0,
            status="error",
            error=err_msg,
        )


async def _run_with_transient_retries(
    *,
    agent: SandboxAgent[Any],
    current_input: str,
    run_ctx: AgentRunContext,
    rt: _LoopRuntimeState,
    sandbox_session: BaseSandboxSession | None,
    sqlite_session: SQLiteSession | None,
    max_turns: int,
    call_id_to_name: dict[str, str],
) -> tuple[bool, Any, bool, str | None]:
    """Execute streamed run with compaction, failover, quota-pause, and 429/5xx retries."""
    policy_retried = False
    active_input = current_input
    last_error: str | None = None

    attempt = 1
    while attempt <= _MAX_TRANSIENT_ATTEMPTS:
        _proactive_failover_if_exhausted(rt, agent=agent, run_ctx=run_ctx)
        turn_clock = [time.monotonic()]
        if sqlite_session is not None:
            max_imgs = 0 if not run_ctx.supports_images else rt.cfg.runtime.max_context_images
            await scrub_context_images(sqlite_session, max_images=max_imgs)
            await _compact_with_context(
                sqlite_session=sqlite_session,
                cfg=rt.cfg,
                run_ctx=run_ctx,
                force=False,
                model_name=rt.model_name,
                model_provider=rt.model_provider,
                agent=agent,
                sandbox_session=sandbox_session,
            )

        run_cfg = RunConfig(
            model_provider=rt.model_provider,
            model_settings=rt.model_settings,
            tracing_disabled=True,
            call_model_input_filter=_build_steering_input_filter(run_ctx),
            sandbox=(
                SandboxRunConfig(session=sandbox_session) if sandbox_session is not None else None
            ),
        )
        try:
            final_output, finish_confirmed = await _stream_single_attempt(
                agent=agent,
                current_input=active_input,
                run_ctx=run_ctx,
                run_cfg=run_cfg,
                sqlite_session=sqlite_session,
                max_turns=max_turns,
                model_name=rt.model_name,
                call_id_to_name=call_id_to_name,
                turn_clock=turn_clock,
                hooks=rt.hooks,
            )
        except MidRunCompactionInterruptError:
            active_input = "Continue from where your previous step paused after context compaction."
            continue
        except (
            asyncio.CancelledError,
            BudgetPausedError,
            SubagentBudgetReservedError,
            BudgetExceededError,
            OperatorSteerInterruptError,
        ):
            raise
        except MaxTurnsExceeded:
            return False, None, False, f"Max turns ({max_turns}) reached."
        except Exception as exc:
            err_msg = failure_text(exc)
            last_error = err_msg
            _log_attempt_error(run_ctx, rt, exc, err_msg, turn_clock[0])
            if is_quota_or_auth_exhausted(exc):
                should_cont, next_in, reset_attempt = _handle_quota_exhausted(
                    rt,
                    exc,
                    err_msg=err_msg,
                    agent=agent,
                    run_ctx=run_ctx,
                    sqlite_session=sqlite_session,
                )
                if should_cont:
                    active_input = next_in if next_in is not None else active_input
                    attempt = 1 if reset_attempt else attempt + 1
                    continue
                logger.exception("Agent %s failed: %s", run_ctx.agent_name, err_msg)
                return False, None, False, last_error

            leased_key = (
                getattr(rt.model_provider, "last_leased_key", None) or rt.last_leased_key[0]
            )
            retry, policy_retried, next_input = await _attempt_recovery(
                exc,
                attempt=attempt,
                cfg=rt.cfg,
                run_ctx=run_ctx,
                sqlite_session=sqlite_session,
                policy_retried=policy_retried,
                pool=rt.pool,
                last_leased_key=leased_key,
                model_provider=rt.model_provider,
                model_name=rt.model_name,
                agent=agent,
                sandbox_session=sandbox_session,
            )
            if retry:
                active_input = next_input if next_input is not None else active_input
                attempt += 1
                continue
            logger.exception("Agent %s failed: %s", run_ctx.agent_name, err_msg)
            return False, None, False, last_error
        else:
            return True, final_output, finish_confirmed, None

    return False, None, False, last_error


def _closure_nudge_prompt(role: str) -> str:
    finish_tool = (
        "finish_scan"
        if role == "CORE"
        else ("submit_gate_verdict" if role == "GATE" else "agent_finish")
    )
    return (
        f"You ended your turn with plain text instead of invoking `{finish_tool}`"
        f"{' or `wait_for_agents`' if role == 'CORE' else ''}. "
        f"Continue testing or call `{finish_tool}` when your assignment is genuinely complete."
    )


def _next_single_agent_input(
    run_ctx: AgentRunContext,
    *,
    closure_nudges: int,
    require_finish_tool: bool,
) -> tuple[str | None, int]:
    inbox = run_ctx.operator_inbox
    if inbox is not None and inbox.has_unread():
        msgs = inbox.drain()
        lines = ["[Operator Steering Update]"]
        for msg in msgs:
            sender = msg.get("sender_name", "Operator")
            lines.append(f"- {sender}: {msg.get('message', '')}")
        lines.append("Apply the operator instruction above and continue your work.")
        return "\n".join(lines), closure_nudges
    if require_finish_tool and closure_nudges < _MAX_CLOSURE_NUDGES:
        return _closure_nudge_prompt(run_ctx.role), closure_nudges + 1
    return None, closure_nudges


async def _next_coordination_input(
    *,
    run_ctx: AgentRunContext,
    coord: AgentCoordinator | None,
    closure_nudges: int,
    require_finish_tool: bool = False,
) -> tuple[str | None, int]:
    """Resolve wakeup/inbox input or closure nudge; return ``(None, nudges)`` to stop."""
    if coord is None:
        return _next_single_agent_input(
            run_ctx,
            closure_nudges=closure_nudges,
            require_finish_tool=require_finish_tool,
        )

    if coord.is_waiting(run_ctx.agent_id):
        _emit_event(run_ctx, "agent_lifecycle", {"status": "waiting"})
        wake_payload = await coord.await_wakeup(run_ctx.agent_id)
        _emit_event(
            run_ctx,
            "agent_lifecycle",
            {"status": "running", "timed_out": wake_payload.get("timed_out", False)},
        )
        return coord.format_wakeup_prompt(wake_payload), closure_nudges

    if coord.has_unread_messages(run_ctx.agent_id):
        msgs = coord.drain_inbox(run_ctx.agent_id)
        agents = coord.graph_snapshot()["agents"]
        prompt = coord.format_wakeup_prompt(
            {
                "timed_out": False,
                "messages": msgs,
                "agents": agents,
                "findings": coord._findings_summary(),
                "telemetry": coord.mission_telemetry(),
            }
        )
        return prompt, closure_nudges

    if closure_nudges < _MAX_CLOSURE_NUDGES:
        return _closure_nudge_prompt(run_ctx.role), closure_nudges + 1

    return None, closure_nudges


async def _wait_for_budget_unpause(
    run_ctx: AgentRunContext,
    paused: BudgetPausedError,
) -> tuple[bool, str | None]:
    coord = run_ctx.coordinator
    ctrl = run_ctx.budget_controller
    _emit_event(
        run_ctx,
        "agent_lifecycle",
        {"status": "waiting", "paused": True, "reason": str(paused)},
    )
    if coord is not None and (node := coord.get_node(run_ctx.agent_id)) is not None:
        with coord._lock:
            if node.status not in ("completed", "failed", "stopped"):
                node.status = "waiting"
    if ctrl is None:
        return False, str(paused)
    released = coord.release_slot(run_ctx.agent_id) if coord is not None else False
    await ctrl.wait_for_resume(paused.resume_epoch)
    if coord is not None and released:
        await coord.acquire_slot(run_ctx.agent_id)
    if coord is not None and (node := coord.get_node(run_ctx.agent_id)) is not None:
        with coord._lock:
            if node.status == "stopped":
                return False, node.error or "Stopped while paused."
            if node.status == "waiting":
                node.status = "running"
    _emit_event(run_ctx, "agent_lifecycle", {"status": "running", "resumed": True})
    return True, None


def _prepare_loop_runtime(
    agent: SandboxAgent[Any],
    run_ctx: AgentRunContext,
    *,
    max_turns: int,
    provider: ModelProvider | None,
    key_pool: KeyPoolManager | ProviderKeyPoolRegistry | None,
) -> _LoopRuntimeState:
    cfg: Settings = run_ctx.settings or load_settings()
    model_name = (
        run_ctx.model_name
        or (agent.model if isinstance(agent.model, str) else None)
        or cfg.llm.model_for_role(run_ctx.role)
        or DEFAULT_MODEL
    )
    key_registry: ProviderKeyPoolRegistry | None
    pool: KeyPoolManager
    if isinstance(key_pool, ProviderKeyPoolRegistry):
        key_registry = key_pool
        pool = key_pool.pool_for(model_name)
    elif isinstance(key_pool, KeyPoolManager):
        key_registry = None
        pool = key_pool
    else:
        key_registry = None
        pool = KeyPoolManager(cfg.llm.resolved_api_keys(model_name))
    last_leased_key: list[str | None] = [None]
    model_provider = provider or SynapseProvider(
        cfg, key_provider=_make_key_lease(pool, last_leased_key)
    )
    model_settings = make_model_settings(
        cfg,
        role=run_ctx.role,
        model_name=model_name,
        session_key=f"{run_ctx.run_id}:{run_ctx.agent_id}",
    )
    run_ctx.extra["_max_turns"] = max_turns
    if run_ctx.budget_controller is None and (
        cfg.llm.max_budget_usd is not None
        or getattr(cfg.llm, "quota_exhausted_policy", "fail") == "pause"
    ):
        run_ctx.budget_controller = MissionBudgetController(
            max_budget_usd=cfg.llm.max_budget_usd,
            budget_policy=(
                "pause"
                if (
                    cfg.llm.max_budget_usd is None
                    and getattr(cfg.llm, "quota_exhausted_policy", "fail") == "pause"
                )
                else cfg.llm.budget_policy
            ),
        )
    hooks = UsageBudgetHooks(
        run_ctx.budget_controller,
        max_turns=max_turns,
        soft_turn_limit=run_ctx.soft_turn_limit,
    )
    _seed_run_context_from_agent(agent, run_ctx)
    return _LoopRuntimeState(
        cfg=cfg,
        model_name=model_name,
        pool=pool,
        key_registry=key_registry,
        last_leased_key=last_leased_key,
        model_provider=model_provider,
        model_settings=model_settings,
        hooks=hooks,
        using_custom_provider=(provider is not None),
        exhausted_models=_shared_exhausted_models(run_ctx),
    )


def _finalize_loop_result(
    run_ctx: AgentRunContext,
    *,
    status: Literal["completed", "failed", "stopped"],
    final_output: Any,
    last_error: str | None,
    termination_reason: str | None = None,
) -> AgentLoopResult:
    reqs, in_t, cached_t, out_t, reason_t, cost = _snapshot_metrics(run_ctx)
    effective_error = (
        None
        if status == "completed"
        else (last_error or "Agent execution ended without completion confirmation.")
    )
    lifecycle_payload: dict[str, Any] = {
        "status": status,
        "error": effective_error,
        "cost_usd": cost,
        "requests": reqs,
    }
    if termination_reason:
        lifecycle_payload["termination_reason"] = termination_reason
    _emit_event(run_ctx, "agent_lifecycle", lifecycle_payload)
    return AgentLoopResult(
        agent_id=run_ctx.agent_id,
        agent_name=run_ctx.agent_name,
        role=run_ctx.role,
        status=status,
        final_output=final_output,
        error=effective_error,
        requests=reqs,
        input_tokens=in_t,
        cached_input_tokens=cached_t,
        output_tokens=out_t,
        reasoning_tokens=reason_t,
        cost_usd=cost,
        termination_reason=termination_reason,
    )


def _emit_start_lifecycle(run_ctx: AgentRunContext, model_name: str) -> None:
    start_data: dict[str, Any] = {"status": "running", "model": model_name}
    if run_ctx.is_root and run_ctx.loaded_skills:
        start_data["skills"] = sorted(run_ctx.loaded_skills)
    _emit_event(run_ctx, "agent_lifecycle", start_data)


def _bind_spill_scope(
    session_bundle: dict[str, Any] | None,
) -> tuple[BaseSandboxSession | None, Any]:
    sandbox_session: BaseSandboxSession | None = (
        session_bundle.get("session") if session_bundle is not None else None
    )
    return sandbox_session, configure_spill_writer(_make_spill_writer(sandbox_session))


async def _resume_after_budget_pause(
    run_ctx: AgentRunContext,
    paused: BudgetPausedError,
    sqlite_session: SQLiteSession | None,
    current_input: str,
) -> tuple[bool, str | None, str]:
    should_continue, pause_err = await _wait_for_budget_unpause(run_ctx, paused)
    if not should_continue:
        return False, pause_err, current_input
    if sqlite_session is not None and await sqlite_session.get_items():
        return True, None, "Continue from where your previous turn paused."
    return True, None, current_input


def _emit_stopped_on_cancel(run_ctx: AgentRunContext) -> str:
    err = "Stopped by parent or mission shutdown."
    reqs, _in_t, _cached_t, _out_t, _reason_t, cost = _snapshot_metrics(run_ctx)
    _emit_event(
        run_ctx,
        "agent_lifecycle",
        {"status": "stopped", "error": err, "cost_usd": cost, "requests": reqs},
    )
    return err


def _remaining_cumulative_turns(run_ctx: AgentRunContext, max_turns: int) -> int:
    hook_state = run_ctx.extra.get("_hook_state")
    raw_turns = (
        hook_state.get(LLM_TURN_KEY)
        if isinstance(hook_state, dict) and LLM_TURN_KEY in hook_state
        else run_ctx.extra.get(LLM_TURN_KEY, 0)
    )
    return max_turns - int(raw_turns or 0)


async def _advance_after_cycle(
    *,
    run_ctx: AgentRunContext,
    closure_nudges: int,
    require_finish_tool: bool,
    wait_cycles: int,
) -> tuple[str | None, int, int]:
    next_input, closure_nudges = await _next_coordination_input(
        run_ctx=run_ctx,
        coord=run_ctx.coordinator,
        closure_nudges=closure_nudges,
        require_finish_tool=require_finish_tool,
    )
    if next_input is None:
        running_kids = (
            run_ctx.coordinator.running_children(run_ctx.agent_id)
            if run_ctx.coordinator is not None
            else []
        )
        if running_kids and wait_cycles < _MAX_WAIT_WAKEUPS - 1:
            return (
                (
                    f"Child agent(s) {running_kids} are still active. Call "
                    "`wait_for_agents(...)` or `stop_agent(...)` before concluding."
                ),
                closure_nudges,
                wait_cycles + 1,
            )
        return None, closure_nudges, wait_cycles
    return next_input, closure_nudges, wait_cycles + 1


async def _execute_cycle_step(
    *,
    agent: SandboxAgent[Any],
    current_input: str,
    run_ctx: AgentRunContext,
    rt: _LoopRuntimeState,
    sandbox_session: Any,
    sqlite_session: SQLiteSession | None,
    remaining_turns: int,
    call_id_to_name: dict[str, str],
) -> tuple[
    Literal["continue", "pause_retry", "done"],
    Literal["completed", "failed", "stopped"] | None,
    Any,
    str | None,
    str | None,
    str,
]:
    """Run one transient-retried turn cycle and classify pause, budget, or completion exit."""
    try:
        ok, final_output, finish_ok, last_error = await _run_with_transient_retries(
            agent=agent,
            current_input=current_input,
            run_ctx=run_ctx,
            rt=rt,
            sandbox_session=sandbox_session,
            sqlite_session=sqlite_session,
            max_turns=remaining_turns,
            call_id_to_name=call_id_to_name,
        )
    except BudgetPausedError as paused:
        ok_pause, pause_err, resumed_input = await _resume_after_budget_pause(
            run_ctx, paused, sqlite_session, current_input
        )
        return (
            ("pause_retry", None, None, None, None, resumed_input)
            if ok_pause
            else ("done", "stopped", None, pause_err, None, current_input)
        )
    except OperatorSteerInterruptError:
        return "continue", None, None, None, None, current_input
    except (SubagentBudgetReservedError, BudgetExceededError) as budget_exc:
        return "done", "stopped", None, str(budget_exc), None, current_input

    if not ok:
        term = "max_turns_reached" if (last_error and "Max turns (" in last_error) else None
        return "done", "failed", final_output, last_error, term, current_input
    if finish_ok:
        return "done", "completed", final_output, last_error, None, current_input
    return "continue", None, final_output, last_error, None, current_input


async def run_agent_loop(
    *,
    agent: SandboxAgent[Any],
    run_ctx: AgentRunContext,
    initial_input: str,
    session_bundle: dict[str, Any] | None = None,
    sqlite_session: SQLiteSession | None = None,
    max_turns: int = 500,
    provider: ModelProvider | None = None,
    key_pool: KeyPoolManager | ProviderKeyPoolRegistry | None = None,
    require_finish_tool: bool = False,
) -> AgentLoopResult:
    """Execute *agent* cleanly with wait/mailbox resume, reasoning/tool events, and retries."""
    rt = _prepare_loop_runtime(
        agent,
        run_ctx,
        max_turns=max_turns,
        provider=provider,
        key_pool=key_pool,
    )
    sandbox_session, spill_token = _bind_spill_scope(session_bundle)
    _emit_start_lifecycle(run_ctx, rt.model_name)

    call_id_to_name: dict[str, str] = {}
    current_input = initial_input
    final_output: Any = None
    last_error: str | None = None
    termination_reason: str | None = None
    status: Literal["completed", "failed", "stopped"] = "failed"
    closure_nudges = wait_cycles = error_cycles = 0

    try:
        while wait_cycles < _MAX_WAIT_WAKEUPS and error_cycles < _MAX_ERROR_RESUME_CYCLES:
            remaining_turns = _remaining_cumulative_turns(run_ctx, max_turns)
            if remaining_turns <= 0:
                status, last_error, termination_reason = (
                    "completed",
                    f"Cumulative max_turns ({max_turns}) reached.",
                    "max_turns_reached",
                )
                break
            run_ctx.extra.pop("_active_cycle_messages", None)
            outcome, exit_status, final_output, last_error, term_reason, current_input = (
                await _execute_cycle_step(
                    agent=agent,
                    current_input=current_input,
                    run_ctx=run_ctx,
                    rt=rt,
                    sandbox_session=sandbox_session,
                    sqlite_session=sqlite_session,
                    remaining_turns=remaining_turns,
                    call_id_to_name=call_id_to_name,
                )
            )
            if term_reason is not None:
                termination_reason = term_reason
            if outcome == "pause_retry":
                continue
            if outcome == "done" and exit_status is not None:
                if exit_status == "failed":
                    error_cycles += 1
                status = exit_status
                break

            next_input, closure_nudges, wait_cycles = await _advance_after_cycle(
                run_ctx=run_ctx,
                closure_nudges=closure_nudges,
                require_finish_tool=require_finish_tool,
                wait_cycles=wait_cycles,
            )
            if next_input is None:
                status = "completed"
                break
            current_input = next_input
        else:
            if status == "failed" and not last_error:
                last_error = (
                    f"Agent wait/resume cycle limit reached "
                    f"(waits={wait_cycles}, errors={error_cycles})."
                )
    except asyncio.CancelledError:
        _emit_stopped_on_cancel(run_ctx)
        raise
    finally:
        with contextlib.suppress(Exception):
            reset_spill_writer(spill_token)

    return _finalize_loop_result(
        run_ctx,
        status=status,
        final_output=final_output,
        last_error=last_error,
        termination_reason=termination_reason,
    )
