"""SDK ``RunHooks`` for shared cost budgets, pause/resume control, and soft turn limits."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import threading
from typing import TYPE_CHECKING, Any

from agents.lifecycle import RunHooks


if TYPE_CHECKING:
    from agents import RunContextWrapper
    from agents.agent import Agent
    from agents.items import TResponseInputItem
    from agents.tool import Tool

    from synapse.config.settings import BudgetPolicy


logger = logging.getLogger(__name__)

LLM_TURN_KEY = "llm_turn"
SOFT_TURN_LIMIT_KEY = "soft_turn_limit"
_HOOK_STATE_KEY = "_hook_state"

_BAND_LABELS: tuple[str, ...] = ("NOTICE", "URGENT", "CRITICAL")
_WARN_BANDS: tuple[float, ...] = (0.70, 0.85, 0.95)
_SUBAGENT_BUDGET_WARN_BANDS: tuple[float, ...] = (0.75, 0.80, 0.85)
_SUBAGENT_BUDGET_RESERVE = 0.90
SUBAGENT_BUDGET_RESERVE = _SUBAGENT_BUDGET_RESERVE


class BudgetExceededError(RuntimeError):
    """Raised when accumulated LLM spend reaches or exceeds ``max_budget_usd``."""


class SubagentBudgetReservedError(RuntimeError):
    """Raised when spend crosses the subagent reserve so CORE keeps final budget headroom."""


class BudgetPausedError(RuntimeError):
    """Raised before an LLM call to park execution until operator resume or budget raise."""

    def __init__(
        self,
        message: str,
        *,
        resume_epoch: int = 0,
        operator_pause: bool = False,
    ) -> None:
        super().__init__(message)
        self.resume_epoch = resume_epoch
        self.operator_pause = operator_pause


class MidRunCompactionInterruptError(RuntimeError):
    """Control signal raised at a turn boundary when context crosses the compaction threshold."""


def validate_budget_usd(max_budget_usd: float | None) -> float | None:
    """Validate optional positive finite USD budget threshold."""
    if max_budget_usd is None:
        return None
    val = float(max_budget_usd)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("max_budget_usd must be a finite number greater than 0.")
    return val


def _crossed_band(fraction: float, bands: tuple[float, ...]) -> int | None:
    crossed: int | None = None
    for idx, threshold in enumerate(bands):
        if fraction >= threshold:
            crossed = idx
    return crossed


class MissionBudgetController:
    """Shared async-safe mission pause, resume, and shared spend ceiling coordinator."""

    def __init__(
        self,
        *,
        max_budget_usd: float | None = None,
        budget_policy: BudgetPolicy = "stop",
    ) -> None:
        if budget_policy not in ("stop", "pause"):
            raise ValueError(f"Unsupported budget_policy: {budget_policy!r}")
        self._lock = threading.RLock()
        self._max_budget_usd = validate_budget_usd(max_budget_usd)
        self._budget_policy: BudgetPolicy = budget_policy
        self._paused = False
        self._pause_reason: str | None = None
        self._resume_epoch = 0
        self._stopped = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._resume_event: asyncio.Event | None = None

    @property
    def max_budget_usd(self) -> float | None:
        with self._lock:
            return self._max_budget_usd

    @property
    def budget_policy(self) -> BudgetPolicy:
        with self._lock:
            return self._budget_policy

    @property
    def paused(self) -> bool:
        with self._lock:
            return self._paused

    @property
    def pause_reason(self) -> str | None:
        with self._lock:
            return self._pause_reason

    @property
    def resume_epoch(self) -> int:
        with self._lock:
            return self._resume_epoch

    def _signal_resume_locked(self) -> None:
        evt = self._resume_event
        loop = self._loop
        if evt is None:
            return
        if loop is not None and loop.is_running():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is loop:
                evt.set()
            else:
                loop.call_soon_threadsafe(evt.set)
        else:
            evt.set()

    def _clear_resume_locked(self) -> None:
        evt = self._resume_event
        loop = self._loop
        if evt is None:
            return
        if loop is not None and loop.is_running():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is loop:
                evt.clear()
            else:
                loop.call_soon_threadsafe(evt.clear)
        else:
            evt.clear()

    def pause(self, reason: str = "Paused by operator") -> int:
        """Park all agents before their next LLM call and return current resume epoch."""
        epoch, _newly = self.pause_with_status(reason)
        return epoch

    def pause_with_status(self, reason: str = "Paused by operator") -> tuple[int, bool]:
        """Park all agents and return ``(resume_epoch, transitioned_from_unpaused)``."""
        with self._lock:
            newly_paused = not self._paused
            self._paused = True
            self._pause_reason = reason.strip() or "Paused"
            self._clear_resume_locked()
            return self._resume_epoch, newly_paused

    def resume(self, *, max_budget_usd: float | None = None) -> int:
        """Lift pause (optionally raising budget) and wake all parked agents."""
        validated = validate_budget_usd(max_budget_usd) if max_budget_usd is not None else None
        with self._lock:
            if validated is not None:
                self._max_budget_usd = validated
            self._paused = False
            self._pause_reason = None
            self._resume_epoch += 1
            self._signal_resume_locked()
            return self._resume_epoch

    def set_budget(
        self,
        max_budget_usd: float | None,
        *,
        auto_resume: bool = True,
    ) -> float | None:
        """Update shared mission spend limit and optionally resume parked agents."""
        validated = validate_budget_usd(max_budget_usd)
        with self._lock:
            self._max_budget_usd = validated
            if auto_resume and self._paused:
                self._paused = False
                self._pause_reason = None
                self._resume_epoch += 1
                self._signal_resume_locked()
            return self._max_budget_usd

    def close(self) -> None:
        """Unblock any parked waiters cleanly when a mission shuts down."""
        with self._lock:
            self._stopped = True
            self._paused = False
            self._resume_epoch += 1
            self._signal_resume_locked()

    async def wait_for_resume(self, parked_epoch: int) -> None:
        """Suspend an agent zero-token until ``resume()`` or shutdown fires."""
        loop = asyncio.get_running_loop()
        while True:
            with self._lock:
                if self._stopped or (not self._paused and self._resume_epoch > parked_epoch):
                    return
                if self._resume_event is None or self._loop is not loop:
                    self._loop = loop
                    self._resume_event = asyncio.Event()
                evt = self._resume_event
                evt.clear()
            await evt.wait()

    def status_dict(self, spent_usd: float) -> dict[str, Any]:
        """Serialize current pause & budget telemetry cleanly."""
        with self._lock:
            limit = self._max_budget_usd
            remaining = max(0.0, limit - spent_usd) if limit is not None else None
            return {
                "paused": self._paused,
                "pause_reason": self._pause_reason,
                "max_budget_usd": limit,
                "budget_policy": self._budget_policy,
                "spent_usd": round(spent_usd, 6),
                "remaining_usd": round(remaining, 6) if remaining is not None else None,
                "resume_epoch": self._resume_epoch,
            }


def _emit_budget_event(
    ctx_map: dict[str, Any],
    *,
    stage: str,
    message: str,
    spent_usd: float,
    max_budget_usd: float | None = None,
    paused: bool = False,
) -> None:
    bus = ctx_map.get("event_bus")
    if bus is None or getattr(bus, "is_closed", False):
        return
    bus.emit(
        "budget_status",
        agent_id=str(ctx_map.get("agent_id") or "agent"),
        agent_name=str(ctx_map.get("agent_name") or "SYNAPSE"),
        role=str(ctx_map.get("role") or "BREACH"),
        data={
            "stage": stage,
            "message": message,
            "spent_usd": round(spent_usd, 6),
            "max_budget_usd": max_budget_usd,
            "paused": paused,
        },
    )


def _current_cost_usd(ctx_map: dict[str, Any]) -> float:
    ledger = ctx_map.get("ledger")
    if ledger is None:
        return 0.0
    return float(ledger.snapshot().total_cost_usd)


def _finish_tool_for_ctx(ctx_map: dict[str, Any]) -> str:
    role = str(ctx_map.get("role") or "BREACH").upper()
    if role == "CORE":
        return "finish_scan"
    if role == "GATE":
        return "submit_gate_verdict"
    return "agent_finish"


def _hook_state(ctx_map: dict[str, Any]) -> dict[str, Any]:
    state = ctx_map.get(_HOOK_STATE_KEY)
    if not isinstance(state, dict):
        state = {}
        ctx_map[_HOOK_STATE_KEY] = state
    return state


_WS_COLLAPSE_RE = re.compile(r"\s+")
_DIGIT_NORM_RE = re.compile(r"\b\d+\b")
_TOOL_ERROR_CIRCUIT_THRESHOLD = 3


def _extract_tool_error_signature(tool_name: str, result: object) -> tuple[str, str] | None:
    """Return ``(tool_name, normalized_error)`` when *result* is a hard tool error, else None."""
    raw_obj = getattr(result, "output", result)
    text = str(raw_obj or "").strip()
    if not text:
        return None
    err_text: str | None = None
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and parsed.get("success") is False:
            err_text = str(parsed.get("error") or parsed.get("message") or "").strip()
    if err_text is None and (
        text.startswith(("Error:", "Error ", "ERROR:")) or f"{tool_name} failed:" in text
    ):
        err_text = text
    if not err_text:
        return None
    norm = _WS_COLLAPSE_RE.sub(" ", _DIGIT_NORM_RE.sub("#", err_text)).strip()
    return (tool_name, norm[:120])


class UsageBudgetHooks(RunHooks[dict[str, Any]]):
    """Enforce pause/resume, shared USD budget caps, and soft turn warnings on LLM turns."""

    def __init__(
        self,
        controller: MissionBudgetController | None = None,
        *,
        max_turns: int | None = None,
        soft_turn_limit: int | None = None,
    ) -> None:
        self.controller = controller
        self.max_turns = max_turns
        self.soft_turn_limit = soft_turn_limit
        self._tool_lock = threading.RLock()
        self._active_tool_calls: int = 0

    @property
    def active_tool_calls(self) -> int:
        """Return count of local/sandbox tool invocations currently in flight."""
        with self._tool_lock:
            return self._active_tool_calls

    async def on_tool_start(
        self,
        context: RunContextWrapper[dict[str, Any]],  # noqa: ARG002
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        tool: Tool,  # noqa: ARG002
    ) -> None:
        """Increment in-flight tool count cleanly before local tool execution."""
        with self._tool_lock:
            self._active_tool_calls += 1

    async def on_tool_end(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        tool: Tool,
        result: object,
    ) -> None:
        """Decrement in-flight tool count and track repeated identical tool-error streaks."""
        ctx_map = context.context if isinstance(context.context, dict) else {}
        tool_name = str(getattr(tool, "name", "") or "tool")
        err_sig = _extract_tool_error_signature(tool_name, result)
        with self._tool_lock:
            self._active_tool_calls = max(0, self._active_tool_calls - 1)
            state = _hook_state(ctx_map)
            streaks: dict[str, tuple[str, int]] = state.setdefault("_tool_error_streaks", {})
            if err_sig is None:
                streaks.pop(tool_name, None)
                return
            _, norm_err = err_sig
            prev_sig, prev_cnt = streaks.get(tool_name, ("", 0))
            new_cnt = prev_cnt + 1 if prev_sig == norm_err else 1
            streaks[tool_name] = (norm_err, new_cnt)
            if new_cnt >= _TOOL_ERROR_CIRCUIT_THRESHOLD and (
                new_cnt % _TOOL_ERROR_CIRCUIT_THRESHOLD == 0
            ):
                warnings: list[str] = state.setdefault("_pending_tool_circuit_warnings", [])
                warnings.append(
                    f"[Tool Circuit Breaker] `{tool_name}` failed {new_cnt}x consecutively "
                    f"with the same error ({norm_err[:100]}). Do not retry the identical call "
                    "again; switch approach/tool arguments or document the gap."
                )

    def _check_budget_gates(self, ctx_map: dict[str, Any], *, before_call: bool) -> float:
        ctrl = self.controller or ctx_map.get("budget_controller")
        cost = _current_cost_usd(ctx_map)
        if ctrl is None:
            return cost

        if before_call and ctrl.paused:
            raise BudgetPausedError(
                ctrl.pause_reason or "Mission paused by operator",
                resume_epoch=ctrl.resume_epoch,
                operator_pause=True,
            )

        limit = ctrl.max_budget_usd
        if limit is None:
            return cost

        is_root = bool(ctx_map.get("is_root", True))
        if ctrl.budget_policy == "pause":
            if before_call and cost >= limit:
                epoch, newly_paused = ctrl.pause_with_status(
                    f"Budget ceiling ${limit:.2f} reached (spent ${cost:.4f})"
                )
                msg = (
                    f"Shared budget ceiling ${limit:.2f} reached "
                    f"(spent ${cost:.4f}); mission paused."
                )
                if newly_paused:
                    _emit_budget_event(
                        ctx_map,
                        stage="PAUSED",
                        message=msg,
                        spent_usd=cost,
                        max_budget_usd=limit,
                        paused=True,
                    )
                raise BudgetPausedError(msg, resume_epoch=epoch, operator_pause=False)
            return cost

        if cost >= limit:
            msg = f"Shared LLM budget exceeded: ${cost:.4f} >= ${limit:.2f}."
            _emit_budget_event(
                ctx_map,
                stage="EXCEEDED",
                message=msg,
                spent_usd=cost,
                max_budget_usd=limit,
            )
            raise BudgetExceededError(msg)

        if not is_root and cost >= limit * _SUBAGENT_BUDGET_RESERVE:
            msg = (
                f"Subagent budget reserve ({round(_SUBAGENT_BUDGET_RESERVE * 100)}%) reached "
                f"at ${cost:.4f} / ${limit:.2f}; stopping child to reserve headroom for CORE."
            )
            _emit_budget_event(
                ctx_map,
                stage="RESERVE",
                message=msg,
                spent_usd=cost,
                max_budget_usd=limit,
            )
            raise SubagentBudgetReservedError(msg)
        return cost

    def _inject_budget_warning_if_needed(
        self,
        ctx_map: dict[str, Any],
        input_items: list[TResponseInputItem],
        *,
        cost: float,
    ) -> None:
        ctrl = self.controller or ctx_map.get("budget_controller")
        if ctrl is None or ctrl.max_budget_usd is None or ctrl.budget_policy == "pause":
            return
        limit = ctrl.max_budget_usd
        is_root = bool(ctx_map.get("is_root", True))
        bands = _WARN_BANDS if is_root else _SUBAGENT_BUDGET_WARN_BANDS
        stage = _crossed_band(cost / limit, bands)
        if stage is None:
            return
        state = _hook_state(ctx_map)
        seen: set[int] = state.setdefault("warned_budget_stages", set())
        if stage in seen:
            return
        seen.add(stage)
        pct = round(100 * cost / limit)
        label = _BAND_LABELS[stage]
        finish_tool = _finish_tool_for_ctx(ctx_map)
        verb = (
            "Synthesize confirmed results and prepare "
            if is_root
            else "Report verified work and prepare "
        )
        note = (
            f"[{label}] Shared budget usage: ${cost:.4f}/${limit:.2f} ({pct}%). "
            f"{verb}`{finish_tool}`."
        )
        _emit_budget_event(
            ctx_map,
            stage=label,
            message=note,
            spent_usd=cost,
            max_budget_usd=limit,
        )
        input_items.append({"role": "user", "content": note})

    def _inject_turn_warning_if_needed(
        self,
        ctx_map: dict[str, Any],
        input_items: list[TResponseInputItem],
    ) -> None:
        state = _hook_state(ctx_map)
        turns_used = int(state.get(LLM_TURN_KEY, 0)) + 1
        state[LLM_TURN_KEY] = turns_used
        ctx_map[LLM_TURN_KEY] = turns_used

        raw_limit = (
            ctx_map.get(SOFT_TURN_LIMIT_KEY)
            or self.soft_turn_limit
            or ctx_map.get("max_turns")
            or self.max_turns
        )
        if not isinstance(raw_limit, int) or raw_limit <= 0:
            return
        stage = _crossed_band(turns_used / raw_limit, _WARN_BANDS)
        if stage is None:
            return
        seen: set[int] = state.setdefault("warned_turn_stages", set())
        if stage in seen:
            return
        seen.add(stage)
        remaining = max(0, raw_limit - turns_used)
        pct = round(100 * turns_used / raw_limit)
        label = _BAND_LABELS[stage]
        finish_tool = _finish_tool_for_ctx(ctx_map)
        input_items.append(
            {
                "role": "user",
                "content": (
                    f"[{label}] Soft turn budget: {turns_used}/{raw_limit} ({pct}%), "
                    f"~{remaining} remaining before wrap-up. Focus on high-signal steps and "
                    f"conclude with `{finish_tool}`."
                ),
            }
        )

    async def on_llm_start(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        system_prompt: str | None,  # noqa: ARG002
        input_items: list[TResponseInputItem],
    ) -> None:
        """Check pause/budget/compaction gates before each call and inject band warnings."""
        ctx_map = context.context if isinstance(context.context, dict) else {}
        cost = self._check_budget_gates(ctx_map, before_call=True)
        midrun_cb = ctx_map.get("_on_midrun_compact_check")
        if callable(midrun_cb) and midrun_cb():
            raise MidRunCompactionInterruptError("Mid-run turn-boundary compaction needed.")
        self._inject_turn_warning_if_needed(ctx_map, input_items)
        self._inject_budget_warning_if_needed(ctx_map, input_items, cost=cost)
        with self._tool_lock:
            state = _hook_state(ctx_map)
            warnings = state.pop("_pending_tool_circuit_warnings", None)
        if isinstance(warnings, list) and warnings:
            input_items.append({"role": "user", "content": "\n".join(warnings)})

    async def on_llm_end(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        response: Any,
    ) -> None:
        """Record usage first, then enforce hard budget/reserve thresholds immediately."""
        ctx_map = context.context if isinstance(context.context, dict) else {}
        usage_cb = ctx_map.get("_on_llm_end_usage")
        if callable(usage_cb):
            usage_cb(response)
        self._check_budget_gates(ctx_map, before_call=False)


__all__ = [
    "LLM_TURN_KEY",
    "SOFT_TURN_LIMIT_KEY",
    "SUBAGENT_BUDGET_RESERVE",
    "BudgetExceededError",
    "BudgetPausedError",
    "MidRunCompactionInterruptError",
    "MissionBudgetController",
    "SubagentBudgetReservedError",
    "UsageBudgetHooks",
    "validate_budget_usd",
]
