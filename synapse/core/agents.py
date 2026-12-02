"""Hierarchical multi-agent coordinator, mailboxes, wakeup events, and graph ledger."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from synapse.agent.factory import build_synapse_agent
from synapse.agent.prompt import classify_target_modes
from synapse.core.execution import AgentLoopResult, AgentRunContext, run_agent_loop
from synapse.core.hooks import SUBAGENT_BUDGET_RESERVE
from synapse.core.inputs import build_child_task_input
from synapse.core.sessions import (
    clone_session_history,
    close_agent_session,
    create_agent_session,
    sanitize_session_for_resume,
)
from synapse.report.writer import atomic_write_json
from synapse.tools.registry import build_mission_tools, has_web_search_credentials


if TYPE_CHECKING:
    from collections.abc import Sequence

    from agents import SQLiteSession
    from agents.models.interface import ModelProvider

    from synapse.config.settings import Settings
    from synapse.core.hooks import MissionBudgetController
    from synapse.llm.reasoning_stream import KeyPoolManager, ProviderKeyPoolRegistry
    from synapse.llm.request_log import RequestLogger, TokenCostLedger
    from synapse.report.state import ReportState
    from synapse.server.events import MissionEventBus
    from synapse.skills import RoleType
    from synapse.tools.auth_vault import AuthVaultStore
    from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
    from synapse.tools.callback_tools import CallbackStore
    from synapse.tools.threat_model import ThreatModelStore


logger = logging.getLogger(__name__)

AgentStatus = Literal["queued", "running", "waiting", "completed", "failed", "stopped"]
_TERMINAL_STATUSES = frozenset({"completed", "failed", "stopped"})
_ACTIVE_STATUSES = frozenset({"queued", "running", "waiting"})
_IDLE_STALL_THRESHOLD_S = 90


@dataclass
class AgentNode:
    """Metadata tracking a registered root or child agent inside the mission graph."""

    agent_id: str
    name: str
    role: RoleType
    parent_id: str | None
    depth: int
    task: str
    skills: list[str] = field(default_factory=list)
    requested_skills: list[str] = field(default_factory=list)
    status: AgentStatus = "queued"
    inherit_context: bool = False
    report_id: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    error: str | None = None
    summary: str | None = None
    turns_used: int = 0
    max_turns: int | None = None
    last_tool: str | None = None
    last_activity_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize node metadata cleanly for ``state/agents.json`` and API snapshots."""
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "role": self.role,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "task": self.task,
            "skills": list(self.skills),
            "requested_skills": list(self.requested_skills),
            "status": self.status,
            "inherit_context": self.inherit_context,
            "report_id": self.report_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "error": self.error,
            "summary": self.summary,
            "turns_used": self.turns_used,
            "max_turns": self.max_turns,
            "last_tool": self.last_tool,
            "last_activity_at": self.last_activity_at,
        }


@dataclass(frozen=True)
class InboxMessage:
    """Structured coordination message routed between parent and child mailboxes."""

    message_id: str
    sender_id: str
    sender_name: str
    sender_role: str
    target_id: str
    message: str
    message_type: str = "information"
    priority: str = "normal"
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        """Serialize message for prompt injection and diagnostics."""
        return {
            "message_id": self.message_id,
            "sender_id": self.sender_id,
            "sender_name": self.sender_name,
            "sender_role": self.sender_role,
            "target_id": self.target_id,
            "message": self.message,
            "message_type": self.message_type,
            "priority": self.priority,
            "created_at": self.created_at,
        }


@dataclass
class _WaitSpec:
    reason: str
    target_ids: list[str] | None
    timeout_seconds: int
    wait_mode: Literal["any", "all"] = "any"


def _extract_summary_from_output(output: Any) -> str:
    if isinstance(output, str):
        try:
            parsed = json.loads(output)
        except ValueError:
            return output[:1200]
        if isinstance(parsed, dict):
            txt = parsed.get("summary") or parsed.get("executive_summary") or output
            return str(txt)[:1200]
    return str(output or "")[:1200]


class AgentCoordinator:
    """Async coordinator managing hierarchical agent lifecycle, mailboxes, and waits."""

    def __init__(
        self,
        *,
        run_id: str,
        run_dir: Path | str,
        settings: Settings,
        event_bus: MissionEventBus | None = None,
        report_state: ReportState | None = None,
        threat_model_store: ThreatModelStore | None = None,
        notes_store: NotesStore | None = None,
        todos_store: TodosStore | None = None,
        coverage_store: CoverageStore | None = None,
        auth_vault_store: AuthVaultStore | None = None,
        callback_store: CallbackStore | None = None,
        session_bundle: dict[str, Any] | None = None,
        caido_client: Any = None,
        ledger: TokenCostLedger | None = None,
        request_logger: RequestLogger | None = None,
        targets: Sequence[Mapping[str, Any]] = (),
        workspace_mounts: Sequence[Mapping[str, Any]] = (),
        scan_mode: str = "default",
        is_whitebox: bool = True,
        is_diff_scoped: bool = False,
        instruction: str | None = None,
        diff_scope: str | None = None,
        has_web_target: bool | None = None,
        is_hybrid_mode: bool | None = None,
        interactive: bool = False,
        user_input_callback: Any = None,
        provider: ModelProvider | None = None,
        key_pool: KeyPoolManager | ProviderKeyPoolRegistry | None = None,
        model_override: str | None = None,
        disable_dedupe: bool = False,
        max_turns: int = 500,
        max_agents: int | None = None,
        max_concurrency: int | None = None,
        max_agent_depth: int | None = None,
        run_as: str | None = None,
        mcp_servers: Sequence[Any] = (),
        mcp_notes: str | None = None,
        budget_controller: MissionBudgetController | None = None,
    ) -> None:
        self.run_id = run_id
        self.run_dir = Path(run_dir)
        self.agents_json_path = self.run_dir / "state" / "agents.json"
        self.settings = settings
        self.event_bus = event_bus
        self.report_state = report_state
        self.threat_model_store = threat_model_store
        self.notes_store = notes_store
        self.todos_store = todos_store
        self.coverage_store = coverage_store
        self.auth_vault_store = auth_vault_store
        self.callback_store = callback_store
        self.session_bundle = session_bundle
        self.caido_client = caido_client
        self.ledger = ledger
        self.request_logger = request_logger
        self.targets = [dict(t) for t in targets]
        self.workspace_mounts = [dict(m) for m in workspace_mounts]
        self.scan_mode = scan_mode
        self.is_whitebox = is_whitebox
        self.is_diff_scoped = is_diff_scoped
        self.instruction = instruction
        self.diff_scope = diff_scope
        inferred_web, inferred_hybrid = classify_target_modes(targets, is_whitebox=is_whitebox)
        self.has_web_target = inferred_web if has_web_target is None else bool(has_web_target)
        self.is_hybrid_mode = inferred_hybrid if is_hybrid_mode is None else bool(is_hybrid_mode)
        self.interactive = interactive
        self.user_input_callback = user_input_callback
        self.provider = provider
        self.key_pool = key_pool
        self.model_override = model_override
        self.disable_dedupe = disable_dedupe
        self.max_turns = max_turns
        self.max_agents = max_agents or settings.runtime.max_agents
        self.max_concurrency = max_concurrency or settings.runtime.max_concurrency
        self.max_agent_depth = max_agent_depth or settings.runtime.max_agent_depth
        self.run_as = run_as
        self.mcp_servers = list(mcp_servers)
        self.mcp_notes = mcp_notes
        self.budget_controller = budget_controller
        self._has_web_search = has_web_search_credentials(settings)

        self._init_runtime_state()

    def _init_runtime_state(self) -> None:
        self._lock = threading.RLock()
        self._semaphore = asyncio.Semaphore(self.max_concurrency)
        self._slot_holders: set[str] = set()
        self._nodes: dict[str, AgentNode] = {}
        self._sessions: dict[str, SQLiteSession] = {}
        self._tasks: dict[str, asyncio.Task[AgentLoopResult]] = {}
        self._inboxes: dict[str, list[InboxMessage]] = {}
        self._wake_events: dict[str, asyncio.Event] = {}
        self._wake_loops: dict[str, asyncio.AbstractEventLoop | None] = {}
        self._operator_interrupts: dict[
            str, tuple[asyncio.AbstractEventLoop | None, asyncio.Event]
        ] = {}
        self._wait_specs: dict[str, _WaitSpec] = {}
        self._last_activity_mono: dict[str, float] = {}
        self._root_id: str | None = None
        self._next_child_seq = 1

    def _effective_child_max_turns(self) -> int:
        child_cap = int(
            getattr(self.settings.runtime, "child_max_turns", self.max_turns) or self.max_turns
        )
        return min(self.max_turns, max(1, child_cap))

    def _snapshot_notes_index(self) -> list[dict[str, Any]]:
        if self.notes_store is None:
            return []
        return [
            {
                "note_id": n.get("note_id"),
                "category": n.get("category"),
                "title": n.get("title"),
            }
            for n in self.notes_store.list_notes()
            if n.get("note_id")
        ]

    def _persist_locked(self) -> None:
        inboxes_payload = {
            aid: [m.to_dict() for m in msgs]
            for aid, msgs in self._inboxes.items()
            if msgs
        }
        payload = {
            "run_id": self.run_id,
            "updated_at": datetime.now(UTC).isoformat(),
            "root_id": self._root_id,
            "next_child_seq": self._next_child_seq,
            "agents": [node.to_dict() for node in self._nodes.values()],
            "inboxes": inboxes_payload,
        }
        atomic_write_json(self.agents_json_path, payload)

    def restore_from_disk(self) -> tuple[AgentNode, SQLiteSession]:
        """Rehydrate coordinator graph, mailboxes, and root session for ``--resume``."""
        if not self.agents_json_path.is_file():
            raise FileNotFoundError(
                f"Cannot resume scan {self.run_id!r}: missing {self.agents_json_path}."
            )
        agents_db = self.run_dir / "state" / "agents.db"
        if not agents_db.is_file():
            raise FileNotFoundError(
                f"Cannot resume scan {self.run_id!r}: missing session DB at {agents_db}."
            )
        raw = json.loads(self.agents_json_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise TypeError(f"Malformed agents snapshot at {self.agents_json_path}.")
        raw_agents = raw.get("agents")
        if not isinstance(raw_agents, list) or not raw_agents:
            raise ValueError(f"No agent records present in {self.agents_json_path}.")

        valid_statuses = ("queued", "running", "waiting", "completed", "failed", "stopped")
        with self._lock:
            self._nodes.clear()
            self._inboxes.clear()
            self._sessions.clear()
            self._wait_specs.clear()
            self._last_activity_mono.clear()
            self._root_id = str(raw.get("root_id") or "") or None
            for item in raw_agents:
                if not isinstance(item, Mapping):
                    continue
                aid = str(item.get("agent_id") or "").strip()
                if not aid:
                    continue
                raw_role = str(item.get("role") or "BREACH").upper()
                role_typed = cast(
                    "RoleType",
                    raw_role if raw_role in ("CORE", "BREACH", "MEND", "GATE") else "BREACH",
                )
                raw_status = str(item.get("status") or "stopped").lower()
                st_typed = cast(
                    "AgentStatus",
                    raw_status if raw_status in valid_statuses else "stopped",
                )
                parent_id = item.get("parent_id")
                if parent_id is None and self._root_id is None:
                    self._root_id = aid
                node = AgentNode(
                    agent_id=aid,
                    name=str(item.get("name") or aid),
                    role=role_typed,
                    parent_id=str(parent_id) if parent_id is not None else None,
                    depth=int(item.get("depth") or 0),
                    task=str(item.get("task") or ""),
                    skills=[str(s) for s in (item.get("skills") or ()) if str(s).strip()],
                    requested_skills=(
                        [str(s) for s in (item.get("requested_skills") or ()) if str(s).strip()]
                        or [str(s) for s in (item.get("skills") or ()) if str(s).strip()][:5]
                    ),
                    status=st_typed,
                    inherit_context=bool(item.get("inherit_context", False)),
                    report_id=str(item["report_id"]) if item.get("report_id") else None,
                    created_at=str(item.get("created_at") or datetime.now(UTC).isoformat()),
                    updated_at=str(item.get("updated_at") or datetime.now(UTC).isoformat()),
                    error=str(item["error"]) if item.get("error") else None,
                    summary=str(item["summary"]) if item.get("summary") else None,
                    turns_used=int(item.get("turns_used") or 0),
                    max_turns=(
                        int(item["max_turns"]) if item.get("max_turns") is not None else None
                    ),
                    last_tool=str(item["last_tool"]) if item.get("last_tool") else None,
                    last_activity_at=(
                        str(item["last_activity_at"]) if item.get("last_activity_at") else None
                    ),
                )
                self._nodes[aid] = node
                self._inboxes[aid] = []
                self._ensure_wake_event_locked(aid)

            if self._root_id is None or self._root_id not in self._nodes:
                raise RuntimeError(
                    f"Cannot resume scan {self.run_id!r}: agents.json has no root agent."
                )

            self._restore_inboxes_locked(raw.get("inboxes"))

            stored_seq = int(raw.get("next_child_seq") or 0)
            self._next_child_seq = max(stored_seq, len(self._nodes))

            root_node = self._nodes[self._root_id]
            root_node.status = "running"
            root_node.error = None
            root_node.updated_at = datetime.now(UTC).isoformat()
            root_session = create_agent_session(self.run_dir, root_node.agent_id)
            self._sessions[root_node.agent_id] = root_session
            self._persist_locked()
            return root_node, root_session

    def _restore_inboxes_locked(self, raw_inboxes: Any) -> None:
        if not isinstance(raw_inboxes, Mapping):
            return
        for aid, msgs in raw_inboxes.items():
            if aid not in self._inboxes or not isinstance(msgs, list):
                continue
            self._inboxes[aid] = [
                InboxMessage(
                    message_id=str(m.get("message_id") or f"msg-{uuid.uuid4().hex[:8]}"),
                    sender_id=str(m.get("sender_id") or "system"),
                    sender_name=str(m.get("sender_name") or "SYNAPSE"),
                    sender_role=str(m.get("sender_role") or "CORE"),
                    target_id=str(m.get("target_id") or aid),
                    message=str(m.get("message") or ""),
                    message_type=str(m.get("message_type") or "information"),
                    priority=str(m.get("priority") or "normal"),
                    created_at=str(m.get("created_at") or datetime.now(UTC).isoformat()),
                )
                for m in msgs
                if isinstance(m, Mapping)
            ]

    async def respawn_active_children(self) -> list[str]:
        """Revive non-terminal child subagents from persisted graph state on ``--resume``."""
        with self._lock:
            candidates = [
                node
                for aid, node in self._nodes.items()
                if aid != self._root_id and node.status in ("queued", "running", "waiting")
            ]

        respawned: list[str] = []
        for node in candidates:
            child_session = create_agent_session(self.run_dir, node.agent_id)
            await sanitize_session_for_resume(child_session)
            has_history = bool(await child_session.get_items())
            with self._lock:
                self._sessions[node.agent_id] = child_session
                parent_node = self._nodes.get(node.parent_id or "")
                parent_name = parent_node.name if parent_node is not None else "SYNAPSE Core"

            allow_graph = node.role in ("BREACH", "MEND") and node.depth < self.max_agent_depth
            extra_tools = build_mission_tools(
                role=node.role,
                single_agent=False,
                can_spawn_children=allow_graph,
                interactive=self.interactive,
                has_web_search=self._has_web_search,
                settings=self.settings,
            )
            init_skills = list(node.requested_skills or node.skills[:5])
            child_agent = build_synapse_agent(
                name=node.name,
                role=node.role,
                skills=init_skills,
                scan_mode=self.scan_mode,
                is_whitebox=self.is_whitebox,
                is_diff_scoped=self.is_diff_scoped,
                has_web_target=self.has_web_target,
                is_hybrid_mode=self.is_hybrid_mode,
                model_name=self.model_override,
                extra_tools=extra_tools,
                mcp_servers=self.mcp_servers if node.role == "BREACH" else (),
                extra_context=self.mcp_notes if node.role == "BREACH" else None,
                settings=self.settings,
                run_as=self.run_as,
                interactive=self.interactive,
                include_proxy_tools=(node.role in ("BREACH", "MEND")),
            )
            if has_history:
                child_input = (
                    "Mission resumed after interruption. Continue your assignment from your "
                    "saved session history and call `agent_finish` when done."
                )
            else:
                child_input = build_child_task_input(
                    task=node.task,
                    parent_name=parent_name,
                    role=node.role,
                    targets=self.targets,
                    workspace_mounts=self.workspace_mounts,
                    report_id=node.report_id,
                    inherited_context=False,
                    excluded_paths=self.settings.runtime.exclude_paths,
                    max_rps=self.settings.runtime.max_rps,
                    skills=list(node.skills),
                    max_turns=self._effective_child_max_turns(),
                    is_whitebox=self.is_whitebox,
                    is_hybrid_mode=self.is_hybrid_mode,
                    instruction=self.instruction,
                    diff_scope=self.diff_scope,
                    available_notes=self._snapshot_notes_index(),
                )
            if self.event_bus is not None:
                self.event_bus.emit(
                    "agent_lifecycle",
                    agent_id=node.agent_id,
                    agent_name=node.name,
                    role=node.role,
                    data={
                        "status": node.status,
                        "parent_id": node.parent_id,
                        "depth": node.depth,
                        "skills": list(node.skills),
                        "resumed": True,
                    },
                )
            task_handle = asyncio.create_task(
                self._run_child_task(node, child_agent, child_session, child_input),
                name=f"synapse-{node.agent_id}",
            )
            with self._lock:
                self._tasks[node.agent_id] = task_handle
            respawned.append(node.agent_id)
        return respawned

    def _ensure_wake_event_locked(self, agent_id: str) -> asyncio.Event:
        evt = self._wake_events.get(agent_id)
        if evt is None:
            evt = asyncio.Event()
            self._wake_events[agent_id] = evt
        return evt

    @staticmethod
    def _signal_event(
        evt: asyncio.Event | None,
        loop: asyncio.AbstractEventLoop | None,
    ) -> None:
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

    async def acquire_slot(self, agent_id: str) -> None:
        """Acquire a concurrency slot if *agent_id* does not currently hold one."""
        with self._lock:
            if agent_id in self._slot_holders:
                return
        await self._semaphore.acquire()
        with self._lock:
            self._slot_holders.add(agent_id)

    def release_slot(self, agent_id: str) -> bool:
        """Release *agent_id*'s concurrency slot idempotently; return True if released."""
        with self._lock:
            if agent_id not in self._slot_holders:
                return False
            self._slot_holders.remove(agent_id)
        self._semaphore.release()
        return True

    def operator_interrupt_event(self, agent_id: str) -> asyncio.Event:
        """Return the asyncio interrupt event signalled when operator steering arrives."""
        loop = asyncio.get_running_loop()
        with self._lock:
            pair = self._operator_interrupts.get(agent_id)
            if pair is None or pair[0] is not loop:
                evt = asyncio.Event()
                self._operator_interrupts[agent_id] = (loop, evt)
            else:
                evt = pair[1]
            if any(m.sender_role == "OPERATOR" for m in self._inboxes.get(agent_id, ())):
                evt.set()
            return evt

    def clear_operator_interrupt(self, agent_id: str) -> None:
        """Clear any pending operator interrupt flag for *agent_id*."""
        with self._lock:
            pair = self._operator_interrupts.get(agent_id)
            if pair is not None:
                pair[1].clear()

    def has_unread_operator_messages(self, agent_id: str) -> bool:
        """Return True when *agent_id* has unread operator steering messages."""
        with self._lock:
            return any(m.sender_role == "OPERATOR" for m in self._inboxes.get(agent_id, ()))

    def _notify_waiters_locked(self, changed_agent_id: str) -> None:
        node = self._nodes.get(changed_agent_id)
        parent_id = node.parent_id if node is not None else None
        for waiter_id, spec in list(self._wait_specs.items()):
            watched = spec.target_ids
            relevant = (watched is None and parent_id == waiter_id) or (
                watched is not None and changed_agent_id in watched
            )
            if not relevant:
                continue
            if spec.wait_mode == "all":
                effective = (
                    watched
                    if watched is not None
                    else [nid for nid, item in self._nodes.items() if item.parent_id == waiter_id]
                )
                still_active = any(
                    nid in self._nodes and self._nodes[nid].status not in _TERMINAL_STATUSES
                    for nid in effective
                )
                if still_active:
                    continue
            self._signal_event(
                self._ensure_wake_event_locked(waiter_id),
                self._wake_loops.get(waiter_id),
            )

    def register_root(
        self,
        *,
        agent_id: str,
        name: str,
        role: RoleType,
        task: str,
        session: SQLiteSession,
        skills: Sequence[str] = (),
    ) -> AgentNode:
        """Register the root mission agent node before executing its loop."""
        with self._lock:
            now_iso = datetime.now(UTC).isoformat()
            node = AgentNode(
                agent_id=agent_id,
                name=name,
                role=role,
                parent_id=None,
                depth=0,
                task=task,
                skills=[str(s) for s in skills if str(s).strip()],
                requested_skills=[str(s) for s in skills if str(s).strip()][:5],
                status="running",
                max_turns=self.max_turns,
                last_activity_at=now_iso,
            )
            self._root_id = agent_id
            self._nodes[agent_id] = node
            self._sessions[agent_id] = session
            self._inboxes.setdefault(agent_id, [])
            self._last_activity_mono[agent_id] = time.monotonic()
            self._ensure_wake_event_locked(agent_id)
            self._persist_locked()
            return node

    def finalize_root(
        self,
        *,
        status: AgentStatus,
        summary: str | None = None,
        error: str | None = None,
        emit_event: bool = True,
    ) -> None:
        """Persist terminal status, summary, and optional lifecycle event for the root agent."""
        ev_meta: tuple[str, str, str] | None = None
        with self._lock:
            if not self._root_id:
                return
            node = self._nodes.get(self._root_id)
            if node is None:
                return
            node.status = status
            if summary and summary.strip():
                node.summary = summary.strip()
            node.error = error
            node.updated_at = datetime.now(UTC).isoformat()
            self._persist_locked()
            ev_meta = (node.agent_id, node.name, node.role)

        if (
            emit_event
            and ev_meta is not None
            and self.event_bus is not None
            and not self.event_bus.is_closed
        ):
            self.event_bus.emit(
                "agent_lifecycle",
                agent_id=ev_meta[0],
                agent_name=ev_meta[1],
                role=ev_meta[2],
                data={"status": status, "error": error},
            )

    def record_loaded_skills(
        self,
        agent_id: str,
        skills: Sequence[str],
        *,
        emit_event: bool = True,
    ) -> list[str]:
        """Merge newly loaded skill names onto *agent_id*, persist, and emit update."""
        clean = [str(s).strip() for s in skills if isinstance(s, str) and str(s).strip()]
        if not clean:
            return []
        status_val = "running"
        agent_name = agent_id
        role_val: str = "BREACH"
        changed = False
        merged: list[str] = []
        with self._lock:
            node = self._nodes.get(agent_id)
            if node is None:
                return []
            merged = list(node.skills)
            for item in clean:
                if item not in merged:
                    merged.append(item)
                    changed = True
            if changed:
                node.skills = merged
                node.updated_at = datetime.now(UTC).isoformat()
                self._persist_locked()
            status_val = node.status
            agent_name = node.name
            role_val = node.role
        if changed and emit_event and self.event_bus is not None and not self.event_bus.is_closed:
            self.event_bus.emit(
                "agent_lifecycle",
                agent_id=agent_id,
                agent_name=agent_name,
                role=role_val,
                data={
                    "status": status_val,
                    "skills": list(merged),
                    "skills_updated": True,
                },
            )
        return merged

    def get_node(self, agent_id: str) -> AgentNode | None:
        """Return node metadata for *agent_id* if registered."""
        with self._lock:
            return self._nodes.get(agent_id)

    def resolve_agent_id(self, query: str) -> str | None:
        """Resolve exact agent ID, or unambiguous prefix on ID or display name."""
        cleaned = str(query or "").strip()
        if not cleaned:
            return None
        with self._lock:
            if cleaned in self._nodes:
                return cleaned
            lowered = cleaned.lower()
            id_matches = [aid for aid in self._nodes if aid.lower() == lowered]
            if len(id_matches) == 1:
                return id_matches[0]
            name_exact = [
                aid for aid, node in self._nodes.items() if node.name.lower() == lowered
            ]
            if len(name_exact) == 1:
                return name_exact[0]
            prefix_matches = [
                aid
                for aid, node in self._nodes.items()
                if aid.lower().startswith(lowered) or node.name.lower().startswith(lowered)
            ]
            if len(prefix_matches) == 1:
                return prefix_matches[0]
        return None

    def running_children(self, agent_id: str) -> list[str]:
        """Return IDs of non-terminal child agents descending from *agent_id*."""
        with self._lock:
            active: list[str] = []
            for nid in self._collect_descendants_locked(agent_id):
                if nid == agent_id:
                    continue
                node = self._nodes.get(nid)
                if node is not None and node.status not in _TERMINAL_STATUSES:
                    active.append(nid)
            return active

    def record_agent_activity(
        self,
        agent_id: str,
        *,
        turns_used: int | None = None,
        max_turns: int | None = None,
        last_tool: str | None = None,
    ) -> None:
        """Record live in-memory turn/tool activity for *agent_id* without disk thrashing."""
        now_iso = datetime.now(UTC).isoformat()
        now_mono = time.monotonic()
        with self._lock:
            node = self._nodes.get(agent_id)
            if node is None:
                return
            if turns_used is not None:
                node.turns_used = max(0, int(turns_used))
            if max_turns is not None:
                node.max_turns = max(1, int(max_turns))
            if last_tool:
                node.last_tool = str(last_tool).strip()
            node.last_activity_at = now_iso
            self._last_activity_mono[agent_id] = now_mono

    def remaining_agent_slots(self) -> int:
        """Return remaining subagent spawn capacity below ``max_agents``."""
        with self._lock:
            return max(0, self.max_agents - len(self._nodes))

    def reset_dynamic_loaded_skills(self, agent_id: str) -> list[str]:
        """Reset *agent_id*'s tracked skills back to initial requested skills after compaction."""
        with self._lock:
            node = self._nodes.get(agent_id)
            if node is None:
                return []
            node.skills = list(node.requested_skills)
            self._persist_locked()
            return list(node.skills)

    def _agent_live_dict_locked(self, node: AgentNode, *, now_mono: float) -> dict[str, Any]:
        payload = node.to_dict()
        if node.status in ("running", "waiting") and node.agent_id in self._last_activity_mono:
            payload["idle_seconds"] = max(
                0, round(now_mono - self._last_activity_mono[node.agent_id])
            )
        return payload

    def _compact_agents_snapshot_locked(self, *, now_mono: float) -> list[dict[str, Any]]:
        findings = self.report_state.list_findings() if self.report_state is not None else []
        counts_by_agent: dict[str, int] = {}
        for f in findings:
            aid = str(f.get("agent_id") or "")
            if aid:
                counts_by_agent[aid] = counts_by_agent.get(aid, 0) + 1
        unread_notes_count = (
            len(self.notes_store.list_notes()) if self.notes_store is not None else 0
        )
        rows: list[dict[str, Any]] = []
        for n in self._nodes.values():
            summary_txt = str(n.summary or "").strip()
            row: dict[str, Any] = {
                "agent_id": n.agent_id,
                "name": n.name,
                "role": n.role,
                "parent_id": n.parent_id,
                "depth": n.depth,
                "status": n.status,
                "turns_used": n.turns_used,
                "max_turns": n.max_turns,
                "findings_count": counts_by_agent.get(n.agent_id, 0),
                "summary_preview": summary_txt[:300] if summary_txt else None,
                "unread_notes_count": unread_notes_count,
                "last_tool": n.last_tool,
                "error": n.error,
            }
            if n.status in ("running", "waiting") and n.agent_id in self._last_activity_mono:
                row["idle_seconds"] = max(
                    0, round(now_mono - self._last_activity_mono[n.agent_id])
                )
            rows.append(row)
        return rows

    def _coverage_summary(self) -> dict[str, Any] | None:
        if self.coverage_store is None:
            return None
        entries = self.coverage_store.list_entries()
        counts: dict[str, int] = {
            "reported": 0,
            "ruled_out": 0,
            "no_issue_found": 0,
            "not_applicable": 0,
            "needs_follow_up": 0,
        }
        for entry in entries:
            outcome = str(entry.get("outcome") or "")
            if outcome in counts:
                counts[outcome] += 1
        return {"total": len(entries), **counts}

    def _budget_telemetry(self) -> dict[str, Any] | None:
        ctrl = self.budget_controller
        if (
            ctrl is None
            or ctrl.max_budget_usd is None
            or ctrl.budget_policy == "pause"
            or self.ledger is None
        ):
            return None
        spent = float(self.ledger.snapshot().total_cost_usd)
        limit = float(ctrl.max_budget_usd)
        pct = round((100.0 * spent / limit), 1) if limit > 0 else 0.0
        return {
            "spent_usd": round(spent, 4),
            "max_budget_usd": round(limit, 2),
            "pct_used": pct,
        }

    def _collect_blackboard_telemetry(
        self,
        nodes: list[AgentNode],
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        notes_index = self._snapshot_notes_index()
        if notes_index:
            extra["notes"] = notes_index[-12:]
        completed_breach = [
            n for n in nodes if n.role == "BREACH" and n.status == "completed"
        ]
        assessed_skills = sorted(
            {
                s
                for n in completed_breach
                for s in n.skills
                if str(s).startswith("vulnerabilities/")
            }
        )
        if assessed_skills:
            extra["assessed_vuln_skills"] = assessed_skills
        low_turn = [
            f"{n.name} ({n.turns_used}/{n.max_turns})"
            for n in completed_breach
            if n.max_turns is not None
            and n.max_turns >= 20
            and 0 < n.turns_used < (n.max_turns * 0.25)
        ]
        if low_turn:
            extra["low_turn_children"] = low_turn
        return extra

    def mission_telemetry(self) -> dict[str, Any]:
        """Return compact mission headroom and coverage telemetry for orchestrator visibility."""
        with self._lock:
            nodes = list(self._nodes.values())
            used = len(nodes)
            running = sum(1 for n in nodes if n.status == "running")
            completed = sum(1 for n in nodes if n.status == "completed")
            agent_stats = {
                "used": used,
                "max": self.max_agents,
                "remaining": max(0, self.max_agents - used),
                "running": running,
                "completed": completed,
                "max_concurrency": self.max_concurrency,
            }
            extra_telemetry = self._collect_blackboard_telemetry(nodes)
        telemetry: dict[str, Any] = {"agents": agent_stats, **extra_telemetry}
        budget = self._budget_telemetry()
        if budget is not None:
            telemetry["budget"] = budget
        coverage = self._coverage_summary()
        if coverage is not None:
            telemetry["coverage"] = coverage
        if self.report_state is not None:
            findings = self.report_state.list_findings()
            dep_count = sum(
                1 for item in findings if str(item.get("report_type") or "") == "dependency"
            )
            telemetry["dependency_reports"] = dep_count
        return telemetry

    def graph_snapshot(self) -> dict[str, Any]:
        """Return full mission topology, edges, live activity, and mission headroom."""
        now_mono = time.monotonic()
        with self._lock:
            nodes = [
                self._agent_live_dict_locked(node, now_mono=now_mono)
                for node in self._nodes.values()
            ]
            edges = [
                {"parent_id": n["parent_id"], "child_id": n["agent_id"]}
                for n in nodes
                if n["parent_id"] is not None
            ]
            by_status: dict[str, int] = {}
            for item in nodes:
                st = str(item["status"])
                by_status[st] = by_status.get(st, 0) + 1
        return {
            "total": len(nodes),
            "by_status": by_status,
            "agents": nodes,
            "edges": edges,
            "telemetry": self.mission_telemetry(),
        }

    def _rollback_failed_spawn(self, child_id: str, child_session: SQLiteSession | None) -> None:
        if child_session is not None:
            with contextlib.suppress(Exception):
                child_session.close()
        with self._lock:
            self._nodes.pop(child_id, None)
            self._inboxes.pop(child_id, None)
            self._sessions.pop(child_id, None)
            self._wake_events.pop(child_id, None)
            self._wake_loops.pop(child_id, None)
            self._last_activity_mono.pop(child_id, None)
            self._tasks.pop(child_id, None)
            self._persist_locked()

    def _enforce_spawn_budget_guard(self, name: str) -> None:
        if (
            self.budget_controller is None
            or self.budget_controller.budget_policy != "stop"
            or self.budget_controller.max_budget_usd is None
            or self.ledger is None
        ):
            return
        spent = float(self.ledger.snapshot().total_cost_usd)
        limit = float(self.budget_controller.max_budget_usd)
        if spent >= limit * SUBAGENT_BUDGET_RESERVE:
            f_count = (
                len(self.report_state.list_findings()) if self.report_state is not None else 0
            )
            c_count = (
                len(self.coverage_store.list_entries()) if self.coverage_store is not None else 0
            )
            raise RuntimeError(
                f"Subagent budget reserve ({round(SUBAGENT_BUDGET_RESERVE * 100)}%) "
                f"reached (${spent:.4f} / ${limit:.2f}); cannot spawn {name!r}. "
                f"Reconcile current state (findings={f_count}, coverage={c_count}) "
                "via list_reports() / list_coverage() and conclude with finish_scan."
            )

    async def spawn_child(
        self,
        *,
        parent_id: str,
        name: str,
        task: str,
        role: Literal["BREACH", "MEND", "GATE"] = "BREACH",
        skills: Sequence[str] = (),
        inherit_context: bool = False,
        report_id: str | None = None,
    ) -> AgentNode:
        """Validate limits, optionally clone parent history cleanly, and schedule child."""
        if role != "BREACH":
            if role in ("MEND", "GATE"):
                raise ValueError(
                    f"{role} agents may only be launched by the remediation pipeline."
                )
            raise ValueError(f"Unsupported child role {role!r}; CORE cannot be spawned.")

        self._enforce_spawn_budget_guard(name)

        # Validate hierarchy and build agent/skills BEFORE reserving a slot or mutating state.
        with self._lock:
            parent_node = self._nodes.get(parent_id)
            if parent_node is None:
                raise KeyError(f"Unknown parent agent {parent_id!r}.")
            cross_role = parent_node.role != role
            effective_inherit = (
                False if (role in ("MEND", "GATE") or cross_role) else bool(inherit_context)
            )
            if len(self._nodes) >= self.max_agents:
                raise RuntimeError(
                    f"Maximum agent limit ({self.max_agents}) reached; cannot spawn more children."
                )
            next_depth = parent_node.depth + 1
            if next_depth > self.max_agent_depth:
                raise RuntimeError(
                    f"Maximum agent nesting depth ({self.max_agent_depth}) exceeded."
                )
            parent_name = parent_node.name
            parent_session = self._sessions.get(parent_id)

        allow_graph = role in ("BREACH", "MEND") and next_depth < self.max_agent_depth
        extra_tools = build_mission_tools(
            role=role,
            single_agent=False,
            can_spawn_children=allow_graph,
            interactive=self.interactive,
            has_web_search=self._has_web_search,
            settings=self.settings,
        )
        child_agent = build_synapse_agent(
            name=name,
            role=role,
            skills=list(skills),
            scan_mode=self.scan_mode,
            is_whitebox=self.is_whitebox,
            is_diff_scoped=self.is_diff_scoped,
            has_web_target=self.has_web_target,
            is_hybrid_mode=self.is_hybrid_mode,
            model_name=self.model_override,
            extra_tools=extra_tools,
            mcp_servers=self.mcp_servers if role == "BREACH" else (),
            extra_context=self.mcp_notes if role == "BREACH" else None,
            settings=self.settings,
            run_as=self.run_as,
            interactive=self.interactive,
            include_proxy_tools=(role in ("BREACH", "MEND")),
        )

        with self._lock:
            if len(self._nodes) >= self.max_agents:
                raise RuntimeError(
                    f"Maximum agent limit ({self.max_agents}) reached; cannot spawn more children."
                )
            child_id = f"{role.lower()}-{self._next_child_seq:02d}-{uuid.uuid4().hex[:6]}"
            self._next_child_seq += 1
            node = AgentNode(
                agent_id=child_id,
                name=name,
                role=role,
                parent_id=parent_id,
                depth=next_depth,
                task=task,
                skills=list(skills),
                requested_skills=list(skills)[:5],
                status="queued",
                inherit_context=effective_inherit,
                report_id=report_id,
            )
            self._nodes[child_id] = node
            self._inboxes[child_id] = []
            self._ensure_wake_event_locked(child_id)
            self._persist_locked()

        child_session: SQLiteSession | None = None
        try:
            child_session = create_agent_session(self.run_dir, child_id)
            with self._lock:
                self._sessions[child_id] = child_session

            cloned_count = 0
            if effective_inherit and parent_session is not None:
                cloned_count = await clone_session_history(parent_session, child_session)

            child_input = build_child_task_input(
                task=task,
                parent_name=parent_name,
                role=role,
                targets=self.targets,
                workspace_mounts=self.workspace_mounts,
                report_id=report_id,
                inherited_context=(cloned_count > 0),
                excluded_paths=self.settings.runtime.exclude_paths,
                max_rps=self.settings.runtime.max_rps,
                skills=list(skills),
                max_turns=self._effective_child_max_turns(),
                is_whitebox=self.is_whitebox,
                is_hybrid_mode=self.is_hybrid_mode,
                instruction=self.instruction,
                diff_scope=self.diff_scope,
                available_notes=self._snapshot_notes_index(),
            )
            if self.event_bus is not None:
                self.event_bus.emit(
                    "agent_lifecycle",
                    agent_id=child_id,
                    agent_name=name,
                    role=role,
                    data={
                        "status": "queued",
                        "parent_id": parent_id,
                        "depth": next_depth,
                        "skills": list(skills),
                        "inherit_context": effective_inherit,
                    },
                )
            task_handle = asyncio.create_task(
                self._run_child_task(node, child_agent, child_session, child_input),
                name=f"synapse-{child_id}",
            )
            with self._lock:
                self._tasks[child_id] = task_handle
        except Exception:
            self._rollback_failed_spawn(child_id, child_session)
            raise
        return node

    async def _run_child_task(
        self,
        node: AgentNode,
        agent: Any,
        session: SQLiteSession,
        child_input: str,
    ) -> AgentLoopResult:
        loop_res: AgentLoopResult | None = None
        err_note: str | None = None
        final_status: AgentStatus = "failed"
        summary_txt = ""

        try:
            effective_max_turns = self._effective_child_max_turns()
            await self.acquire_slot(node.agent_id)
            with self._lock:
                if node.status == "stopped":
                    return AgentLoopResult(
                        agent_id=node.agent_id,
                        agent_name=node.name,
                        role=node.role,
                        status="stopped",
                        error="Stopped before execution started.",
                    )
                now_iso = datetime.now(UTC).isoformat()
                node.status = "running"
                node.max_turns = effective_max_turns
                node.last_activity_at = now_iso
                node.updated_at = now_iso
                self._last_activity_mono[node.agent_id] = time.monotonic()
                self._persist_locked()

            child_ctx = AgentRunContext(
                run_id=self.run_id,
                run_dir=self.run_dir,
                agent_id=node.agent_id,
                agent_name=node.name,
                role=node.role,
                caido_client=self.caido_client,
                event_bus=self.event_bus,
                ledger=self.ledger,
                request_logger=self.request_logger,
                settings=self.settings,
                model_name=self.model_override,
                coordinator=self,
                report_state=self.report_state,
                threat_model_store=self.threat_model_store,
                notes_store=self.notes_store,
                todos_store=self.todos_store,
                coverage_store=self.coverage_store,
                auth_vault_store=self.auth_vault_store,
                callback_store=self.callback_store,
                workspace_mounts=self.workspace_mounts,
                host_caido_url=(
                    self.session_bundle.get("host_caido_url")
                    if isinstance(self.session_bundle, Mapping)
                    else None
                ),
                session_bundle=self.session_bundle,
                interactive=self.interactive,
                user_input_callback=self.user_input_callback,
                budget_controller=self.budget_controller,
                is_root=False,
                report_id=node.report_id,
                disable_dedupe=self.disable_dedupe,
                extra={"auto_record_gate_verdict": False},
            )
            loop_res = await run_agent_loop(
                agent=agent,
                run_ctx=child_ctx,
                initial_input=child_input,
                session_bundle=self.session_bundle,
                sqlite_session=session,
                max_turns=effective_max_turns,
                provider=self.provider,
                key_pool=self.key_pool,
            )
        except asyncio.CancelledError:
            final_status = "stopped"
            err_note = "Cancelled by parent or mission shutdown."
            raise
        except Exception as exc:
            final_status = "failed"
            err_note = f"{type(exc).__name__}: {exc}"
            logger.exception("Child agent %s (%s) crashed", node.name, node.agent_id)
            return AgentLoopResult(
                agent_id=node.agent_id,
                agent_name=node.name,
                role=node.role,
                status="failed",
                error=err_note,
            )
        else:
            final_status = loop_res.status
            err_note = loop_res.error
            summary_txt = _extract_summary_from_output(loop_res.final_output)
            return loop_res
        finally:
            self.release_slot(node.agent_id)
            close_agent_session(session)
            with self._lock:
                self._sessions.pop(node.agent_id, None)
                used_browser = any("agent_browser" in s for s in node.skills)
            if used_browser and self.session_bundle is not None:
                sb_sess = self.session_bundle.get("session")
                if sb_sess is not None and not getattr(sb_sess, "pending", False):
                    with contextlib.suppress(Exception):
                        await sb_sess.exec(
                            "agent-browser",
                            "--session",
                            node.name,
                            "close",
                            timeout=5,
                        )
            self._finalize_child_locked(
                node=node,
                final_status=final_status,
                err_note=err_note,
                summary_txt=summary_txt,
            )

    def _format_child_completion_message(
        self,
        *,
        node: AgentNode,
        summary_txt: str,
        err_note: str | None,
    ) -> str:
        lines = [
            (
                f"Agent {node.name} ({node.agent_id}, role={node.role}) finished with "
                f"status={node.status}."
            )
        ]
        meta_bits: list[str] = []
        if node.max_turns:
            meta_bits.append(f"turns={node.turns_used}/{node.max_turns}")
        elif node.turns_used:
            meta_bits.append(f"turns={node.turns_used}")
        if node.skills:
            meta_bits.append(f"skills={list(node.skills)}")
        if self.report_state is not None:
            child_reports = [
                str(f.get("report_id") or "")
                for f in self.report_state.list_findings()
                if isinstance(f.get("reported_by"), Mapping)
                and f["reported_by"].get("agent_id") == node.agent_id
                and f.get("report_id")
            ]
            if child_reports:
                meta_bits.append(f"findings_filed={child_reports}")
        if self.notes_store is not None:
            child_notes = [
                f"{n.get('note_id')}[{n.get('category') or 'general'}]"
                for n in self.notes_store.list_notes()
                if isinstance(n.get("created_by"), Mapping)
                and n["created_by"].get("agent_id") == node.agent_id
                and n.get("note_id")
            ]
            if child_notes:
                meta_bits.append(f"notes_created={child_notes}")
        if meta_bits:
            lines.append("Metrics: " + " | ".join(meta_bits))
        if summary_txt:
            lines.append(f"Summary: {summary_txt}")
        if err_note:
            lines.append(f"Error: {err_note}")
        return "\n".join(lines)

    def _finalize_child_locked(
        self,
        *,
        node: AgentNode,
        final_status: AgentStatus,
        err_note: str | None,
        summary_txt: str,
    ) -> None:
        """Ensure parent mailbox notification and waiter wakeups fire on every exit path."""
        with self._lock:
            if node.status != "stopped":
                node.status = final_status
            node.error = err_note
            node.summary = summary_txt or None
            node.updated_at = datetime.now(UTC).isoformat()
            self._persist_locked()

            if node.parent_id and node.parent_id in self._nodes:
                body = self._format_child_completion_message(
                    node=node,
                    summary_txt=summary_txt,
                    err_note=err_note,
                )
                self._inboxes.setdefault(node.parent_id, []).append(
                    InboxMessage(
                        message_id=f"msg-{uuid.uuid4().hex[:8]}",
                        sender_id=node.agent_id,
                        sender_name=node.name,
                        sender_role=node.role,
                        target_id=node.parent_id,
                        message=body,
                        message_type="information",
                        priority="high" if node.status != "completed" else "normal",
                    )
                )
            self._notify_waiters_locked(node.agent_id)

    def send_message(
        self,
        *,
        sender_id: str,
        target_agent_id: str,
        message: str,
        message_type: str = "information",
        priority: str = "normal",
        sender_name: str | None = None,
        sender_role: str | None = None,
    ) -> dict[str, Any]:
        """Deliver a mailbox message to *target_agent_id* and wake it if waiting."""
        with self._lock:
            if target_agent_id == sender_id:
                raise ValueError("Cannot send a message to self.")
            target = self._nodes.get(target_agent_id)
            if target is None:
                raise KeyError(f"Unknown target agent {target_agent_id!r}.")
            if target.status in _TERMINAL_STATUSES:
                raise ValueError(
                    f"Cannot send message to {target.status} agent {target_agent_id!r}."
                )
            sender = self._nodes.get(sender_id)
            default_name = "Operator" if sender_id == "operator" else sender_id
            default_role = "OPERATOR" if sender_id == "operator" else "BREACH"
            resolved_name = (
                sender_name
                if sender_name is not None
                else (sender.name if sender is not None else default_name)
            )
            resolved_role = (
                sender_role
                if sender_role is not None
                else (sender.role if sender is not None else default_role)
            )
            msg = InboxMessage(
                message_id=f"msg-{uuid.uuid4().hex[:8]}",
                sender_id=sender_id,
                sender_name=resolved_name,
                sender_role=resolved_role,
                target_id=target_agent_id,
                message=message,
                message_type=message_type,
                priority=priority,
            )
            self._inboxes.setdefault(target_agent_id, []).append(msg)
            was_waiting = target.status == "waiting"
            self._signal_event(
                self._ensure_wake_event_locked(target_agent_id),
                self._wake_loops.get(target_agent_id),
            )
            if resolved_role == "OPERATOR":
                op_pair = self._operator_interrupts.get(target_agent_id)
                if op_pair is not None:
                    self._signal_event(op_pair[1], op_pair[0])
            target_name = target.name
            target_role = target.role

        if resolved_role == "OPERATOR" and self.event_bus is not None:
            self.event_bus.emit(
                "operator_message",
                agent_id=target_agent_id,
                agent_name=target_name,
                role=target_role,
                data={
                    "message_id": msg.message_id,
                    "sender_id": sender_id,
                    "sender_name": resolved_name,
                    "sender_role": resolved_role,
                    "message": message,
                    "priority": priority,
                    "mode": "mailbox",
                    "woke_recipient": was_waiting,
                },
            )
        return {
            "message_id": msg.message_id,
            "delivered_to": target_agent_id,
            "woke_recipient": was_waiting,
        }

    def has_unread_messages(self, agent_id: str) -> bool:
        """Return True if *agent_id* has unread mailbox messages."""
        with self._lock:
            return bool(self._inboxes.get(agent_id))

    def drain_inbox(self, agent_id: str) -> list[dict[str, Any]]:
        """Pop and return all unread messages queued for *agent_id*."""
        with self._lock:
            queued = self._inboxes.get(agent_id, [])
            self._inboxes[agent_id] = []
            pair = self._operator_interrupts.get(agent_id)
            if pair is not None:
                pair[1].clear()
            return [m.to_dict() for m in queued]

    def is_waiting(self, agent_id: str) -> bool:
        """Return True when *agent_id* entered ``wait_for_agents`` and awaits wakeup."""
        with self._lock:
            return agent_id in self._wait_specs

    def _findings_summary(self) -> list[dict[str, Any]]:
        if self.report_state is None:
            return []
        return [
            {
                "report_id": item.get("report_id"),
                "severity": item.get("severity"),
                "title": item.get("title"),
            }
            for item in self.report_state.list_findings()
        ]

    def prepare_wait(
        self,
        *,
        agent_id: str,
        reason: str,
        target_agent_ids: list[str] | None,
        timeout_seconds: int,
        wait_mode: Literal["any", "all"] = "any",
    ) -> dict[str, Any]:
        """Enter wait state unless unread messages or terminal children are already ready."""
        with self._lock:
            node = self._nodes.get(agent_id)
            if node is None:
                raise KeyError(f"Unknown agent {agent_id!r}.")

            if self._inboxes.get(agent_id):
                now_mono = time.monotonic()
                return {
                    "status": "ready",
                    "messages": self.drain_inbox(agent_id),
                    "agents": self._compact_agents_snapshot_locked(now_mono=now_mono),
                    "findings": self._findings_summary(),
                    "telemetry": self.mission_telemetry(),
                }

            watched = (
                [aid.strip() for aid in target_agent_ids if str(aid or "").strip()]
                if target_agent_ids
                else [
                    nid
                    for nid, item in self._nodes.items()
                    if item.parent_id == agent_id
                ]
            )
            active_watched = [
                nid
                for nid in watched
                if nid in self._nodes and self._nodes[nid].status not in _TERMINAL_STATUSES
            ]
            if not active_watched:
                now_mono = time.monotonic()
                return {
                    "status": "ready",
                    "messages": self.drain_inbox(agent_id),
                    "agents": self._compact_agents_snapshot_locked(now_mono=now_mono),
                    "findings": self._findings_summary(),
                    "telemetry": self.mission_telemetry(),
                }

            evt = self._ensure_wake_event_locked(agent_id)
            evt.clear()
            self._wait_specs[agent_id] = _WaitSpec(
                reason=reason,
                target_ids=watched if target_agent_ids else None,
                timeout_seconds=timeout_seconds,
                wait_mode="all" if wait_mode == "all" else "any",
            )
            node.status = "waiting"
            node.updated_at = datetime.now(UTC).isoformat()
            self._persist_locked()
            return {
                "status": "waiting",
                "wait_mode": "all" if wait_mode == "all" else "any",
                "reason": reason,
                "waiting_for": active_watched,
                "timeout_seconds": timeout_seconds,
            }

    async def await_wakeup(self, agent_id: str) -> dict[str, Any]:
        """Block zero-token until child completion, message arrival, or wait timeout."""
        loop = asyncio.get_running_loop()
        with self._lock:
            spec = self._wait_specs.get(agent_id)
            evt = self._ensure_wake_event_locked(agent_id)
            self._wake_loops[agent_id] = loop
            timeout_s = spec.timeout_seconds if spec is not None else 300
            ready_now = bool(self._inboxes.get(agent_id)) or evt.is_set()

        timed_out = False
        if not ready_now:
            released = self.release_slot(agent_id)
            try:
                await asyncio.wait_for(evt.wait(), timeout=float(timeout_s))
            except TimeoutError:
                timed_out = True
            if released:
                await self.acquire_slot(agent_id)

        now_mono = time.monotonic()
        with self._lock:
            self._wait_specs.pop(agent_id, None)
            node = self._nodes.get(agent_id)
            if node is not None and node.status == "waiting":
                node.status = "running"
                node.updated_at = datetime.now(UTC).isoformat()
                self._persist_locked()
            messages = self.drain_inbox(agent_id)
            agents = self._compact_agents_snapshot_locked(now_mono=now_mono)
        return {
            "timed_out": timed_out,
            "messages": messages,
            "agents": agents,
            "findings": self._findings_summary(),
            "telemetry": self.mission_telemetry(),
        }

    def _collect_descendants_locked(self, root_agent_id: str) -> list[str]:
        children_by_parent: dict[str, list[str]] = {}
        for nid, node in self._nodes.items():
            if node.parent_id is not None:
                children_by_parent.setdefault(node.parent_id, []).append(nid)

        ordered: list[str] = []
        queue = [root_agent_id]
        seen = {root_agent_id}
        while queue:
            cur = queue.pop(0)
            ordered.append(cur)
            for child in children_by_parent.get(cur, ()):
                if child not in seen:
                    seen.add(child)
                    queue.append(child)
        return ordered

    def _is_ancestor_locked(self, ancestor_id: str, target_id: str) -> bool:
        cur: str | None = target_id
        visited: set[str] = set()
        while cur and cur not in visited:
            visited.add(cur)
            node = self._nodes.get(cur)
            if node is None:
                return False
            if node.parent_id == ancestor_id:
                return True
            cur = node.parent_id
        return False

    async def stop_agent(
        self,
        *,
        requester_id: str,
        target_agent_id: str,
        reason: str = "Stopped by parent agent",
    ) -> list[str]:
        """Cancel *target_agent_id* and all of its descendants cleanly."""
        with self._lock:
            if target_agent_id not in self._nodes:
                raise KeyError(f"Unknown agent {target_agent_id!r}.")
            if target_agent_id in (self._root_id, requester_id):
                raise ValueError("Cannot stop root orchestrator or caller via stop_agent.")
            if requester_id not in (self._root_id, "operator") and not self._is_ancestor_locked(
                requester_id, target_agent_id
            ):
                raise PermissionError(
                    f"Agent {requester_id!r} cannot stop sibling agent {target_agent_id!r}; "
                    "only the root orchestrator or an ancestor may stop it."
                )
            targets = self._collect_descendants_locked(target_agent_id)
            tasks_to_await: list[asyncio.Task[AgentLoopResult]] = []
            for tid in targets:
                node = self._nodes[tid]
                if node.status not in _TERMINAL_STATUSES:
                    node.status = "stopped"
                    node.error = reason
                    node.updated_at = datetime.now(UTC).isoformat()
                task = self._tasks.get(tid)
                if task is not None and not task.done():
                    task.cancel()
                    tasks_to_await.append(task)
            self._persist_locked()

        if tasks_to_await:
            await asyncio.gather(*tasks_to_await, return_exceptions=True)

        with self._lock:
            for tid in targets:
                self._notify_waiters_locked(tid)
        return targets

    async def shutdown_all(self, reason: str = "Mission finished") -> None:
        """Cancel any lingering background tasks when shutting down the coordinator."""
        with self._lock:
            tasks_to_cancel: list[asyncio.Task[AgentLoopResult]] = []
            for nid, node in self._nodes.items():
                if nid == self._root_id:
                    continue
                task = self._tasks.get(nid)
                if task is not None and not task.done():
                    node.status = "stopped"
                    node.error = reason
                    node.updated_at = datetime.now(UTC).isoformat()
                    task.cancel()
                    tasks_to_cancel.append(task)
            self._persist_locked()

        if tasks_to_cancel:
            await asyncio.gather(*tasks_to_cancel, return_exceptions=True)
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for sess in sessions:
            close_agent_session(sess)

    @staticmethod
    def _format_agent_status_bit(agent_info: Mapping[str, Any]) -> str:
        aid = str(agent_info.get("agent_id") or "")
        role = str(agent_info.get("role") or "")
        status = str(agent_info.get("status") or "")
        base = f"{aid}({role}): {status}"
        if status != "running" or role == "CORE":
            return base
        details: list[str] = []
        turns_used = agent_info.get("turns_used")
        max_turns = agent_info.get("max_turns")
        if isinstance(turns_used, int) and turns_used > 0:
            turn_str = f"turn {turns_used}/{max_turns}" if max_turns else f"turn {turns_used}"
            details.append(turn_str)
        last_tool = agent_info.get("last_tool")
        idle_s = agent_info.get("idle_seconds")
        if last_tool:
            if isinstance(idle_s, (int, float)):
                details.append(f"last tool {last_tool} {int(idle_s)}s ago")
            else:
                details.append(f"last tool {last_tool}")
        elif isinstance(idle_s, (int, float)) and idle_s >= _IDLE_STALL_THRESHOLD_S:
            details.append(f"idle {int(idle_s)}s")
        return f"{base} [{', '.join(details)}]" if details else base

    @staticmethod
    def _format_wakeup_timeout_line(
        active_children: list[Mapping[str, Any]],
        stalled_children: list[Mapping[str, Any]],
    ) -> str:
        if stalled_children:
            stalled_bits = ", ".join(
                f"{a['agent_id']} idle {int(a['idle_seconds'])}s" for a in stalled_children
            )
            return (
                "Periodic wait check-in: some running children have had no recent activity "
                f"({stalled_bits}); inspect or steer if stuck."
            )
        if active_children:
            return (
                "Periodic wait check-in: running children are actively progressing; keep "
                "waiting via `wait_for_agents` unless you want to spawn parallel work or steer."
            )
        return "Wait check-in reached; inspect agent graph if needed."

    @staticmethod
    def _format_telemetry_lines(telemetry: Any) -> list[str]:
        if not isinstance(telemetry, Mapping):
            return []
        lines: list[str] = []
        ag_stats = telemetry.get("agents")
        if isinstance(ag_stats, Mapping):
            headroom = (
                f"agents {ag_stats.get('used', 0)}/{ag_stats.get('max', 0)} "
                f"({ag_stats.get('remaining', 0)} available, "
                f"concurrency {ag_stats.get('max_concurrency', 0)})"
            )
            budget = telemetry.get("budget")
            if isinstance(budget, Mapping):
                headroom += (
                    f" | budget ${float(budget.get('spent_usd', 0.0)):.2f}/"
                    f"${float(budget.get('max_budget_usd', 0.0)):.2f} "
                    f"({float(budget.get('pct_used', 0.0)):.1f}% used)"
                )
            lines.append(f"Mission Headroom: {headroom}")
        cov = telemetry.get("coverage")
        if isinstance(cov, Mapping) and int(cov.get("total") or 0) > 0:
            cov_line = (
                f"Coverage Ledger ({cov['total']}): "
                f"reported={cov.get('reported', 0)}, "
                f"ruled_out={cov.get('ruled_out', 0)}, "
                f"no_issue_found={cov.get('no_issue_found', 0)}"
            )
            lines.append(cov_line)
        notes = telemetry.get("notes")
        if isinstance(notes, list) and notes:
            note_bits = [
                f"[{n.get('category') or 'general'}] {n.get('note_id')} {n.get('title')}"
                for n in notes
                if isinstance(n, Mapping)
            ]
            if note_bits:
                lines.append(f"Shared Notes ({len(note_bits)}): " + "; ".join(note_bits))
        assessed_skills = telemetry.get("assessed_vuln_skills")
        if isinstance(assessed_skills, list) and assessed_skills:
            lines.append(
                f"Vulnerability Skills Assessed ({len(assessed_skills)}): "
                + ", ".join(str(s) for s in assessed_skills)
            )
        low_turn = telemetry.get("low_turn_children")
        if isinstance(low_turn, list) and low_turn:
            lines.append(
                "Low-Turn Completed Children (<25% turns): "
                + ", ".join(str(x) for x in low_turn)
            )
        return lines

    @staticmethod
    def format_wakeup_prompt(wake_payload: Mapping[str, Any]) -> str:
        """Render a concise coordination update message upon returning from wait."""
        agents = [a for a in (wake_payload.get("agents") or ()) if isinstance(a, Mapping)]
        active_children = [
            a
            for a in agents
            if a.get("status") in _ACTIVE_STATUSES
            and (a.get("parent_id") is not None or str(a.get("role") or "").upper() != "CORE")
        ]
        stalled_children = [
            a
            for a in active_children
            if a.get("status") == "running"
            and isinstance(a.get("idle_seconds"), (int, float))
            and a["idle_seconds"] >= _IDLE_STALL_THRESHOLD_S
        ]

        lines = ["[Agent Coordination Wakeup]"]
        if wake_payload.get("timed_out"):
            lines.append(
                AgentCoordinator._format_wakeup_timeout_line(active_children, stalled_children)
            )

        messages = wake_payload.get("messages") or []
        if messages:
            lines.append("Inbox Updates:")
            lines.extend(
                f"- From {msg['sender_name']} ({msg['sender_id']}, {msg['sender_role']}): "
                f"{msg['message']}"
                for msg in messages
            )

        if agents:
            status_bits = [AgentCoordinator._format_agent_status_bit(a) for a in agents]
            lines.append("Agent Graph: " + ", ".join(status_bits))

        lines.extend(AgentCoordinator._format_telemetry_lines(wake_payload.get("telemetry")))

        findings = wake_payload.get("findings") or []
        if findings:
            f_bits = [
                f"{f.get('report_id')} [{str(f.get('severity') or '').upper()}] {f.get('title')}"
                for f in findings
            ]
            lines.append(f"Filed Findings ({len(findings)}): " + "; ".join(f_bits))

        if active_children:
            lines.append(
                "Active children are still running: call `wait_for_agents` to keep waiting, "
                "spawn parallel specialists for uncovered surfaces if concurrency/headroom "
                "permits, or steer a child only if stalled or off-track."
            )
        else:
            lines.append(
                "Decide next action: call `list_notes()` and `list_reports()` to inspect all "
                "discovered routes/pivots/findings, check for untouched core vulnerability "
                "families or low-turn exits to expand in Stage 3 while headroom permits, OR run "
                "Stage 4 CORE QA & Documentation (deduplicate/calibrate reports, record "
                "attack-class and tested-safe coverage rows, reconcile Threat Model) before "
                "`finish_scan` / `agent_finish`."
            )
        return "\n".join(lines)


__all__ = [
    "AgentCoordinator",
    "AgentNode",
    "AgentStatus",
    "InboxMessage",
]
