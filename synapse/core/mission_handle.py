"""Shared live mission control handle, operator inbox, and ``wait_for_user`` bridge."""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path

    from synapse.core.agents import AgentCoordinator
    from synapse.core.hooks import MissionBudgetController
    from synapse.llm.request_log import TokenCostLedger
    from synapse.report.state import ReportState
    from synapse.server.events import MissionEventBus
    from synapse.skills import RoleType
    from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
    from synapse.tools.threat_model import ThreatModelStore


@dataclass
class PendingUserPrompt:
    """In-flight interactive ``wait_for_user`` request awaiting an operator response."""

    prompt_id: str
    agent_id: str
    agent_name: str
    role: str
    prompt: str
    reason: str | None
    created_at: str
    future: asyncio.Future[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize prompt metadata safely for API responses and TUI rendering."""
        return {
            "prompt_id": self.prompt_id,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "role": self.role,
            "prompt": self.prompt,
            "reason": self.reason,
            "created_at": self.created_at,
        }


class OperatorInbox:
    """Thread-safe operator mailbox for single-agent runs without an ``AgentCoordinator``."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._messages: list[dict[str, Any]] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        self._interrupt_event: asyncio.Event | None = None

    def _signal_interrupt_locked(self) -> None:
        evt = self._interrupt_event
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

    def interrupt_event(self) -> asyncio.Event:
        """Return an asyncio event signalled whenever an operator steering message arrives."""
        loop = asyncio.get_running_loop()
        with self._lock:
            if self._interrupt_event is None or self._loop is not loop:
                self._loop = loop
                self._interrupt_event = asyncio.Event()
                if self._messages:
                    self._interrupt_event.set()
            return self._interrupt_event

    def clear_interrupt(self) -> None:
        """Clear any pending operator interrupt signal cleanly."""
        with self._lock:
            if self._interrupt_event is not None:
                self._interrupt_event.clear()

    def push(
        self,
        message: str,
        *,
        target_agent_id: str,
        priority: str = "high",
    ) -> dict[str, Any]:
        """Queue an operator steering instruction and return its serialized record."""
        entry = {
            "message_id": f"op-{uuid.uuid4().hex[:8]}",
            "sender_id": "operator",
            "sender_name": "Operator",
            "sender_role": "OPERATOR",
            "target_id": target_agent_id,
            "message": message,
            "message_type": "instruction",
            "priority": priority,
            "created_at": datetime.now(UTC).isoformat(),
        }
        with self._lock:
            self._messages.append(entry)
            self._signal_interrupt_locked()
        return dict(entry)

    def has_unread(self) -> bool:
        """Return True if at least one operator steering message is waiting."""
        with self._lock:
            return bool(self._messages)

    def drain(self) -> list[dict[str, Any]]:
        """Pop and return all queued operator messages in FIFO order."""
        with self._lock:
            items = list(self._messages)
            self._messages.clear()
            if self._interrupt_event is not None:
                self._interrupt_event.clear()
            return items


@dataclass
class LiveMissionHandle:
    """Shared control handle connecting ``run_synapse_scan`` to the TUI and FastAPI server."""

    run_id: str
    run_dir: Path
    event_bus: MissionEventBus
    ledger: TokenCostLedger
    status: str = "queued"
    scan_mode: str = "standard"
    role: RoleType = "CORE"
    model_name: str | None = None
    started_at: float = field(default_factory=time.monotonic)
    targets: list[dict[str, Any]] = field(default_factory=list)
    workspace_mounts: list[dict[str, Any]] = field(default_factory=list)
    coordinator: AgentCoordinator | None = None
    report_state: ReportState | None = None
    threat_model_store: ThreatModelStore | None = None
    notes_store: NotesStore | None = None
    todos_store: TodosStore | None = None
    coverage_store: CoverageStore | None = None
    session_bundle: dict[str, Any] | None = None
    caido_url: str | None = None
    pending_user_prompt: PendingUserPrompt | None = None
    operator_inbox: OperatorInbox = field(default_factory=OperatorInbox)
    budget_controller: MissionBudgetController | None = None
    root_agent_id: str = "core-root"
    root_agent_name: str = "SYNAPSE Core"
    error: str | None = None

    def attach_runtime(
        self,
        *,
        coordinator: AgentCoordinator | None,
        report_state: ReportState,
        threat_model_store: ThreatModelStore,
        notes_store: NotesStore,
        todos_store: TodosStore,
        coverage_store: CoverageStore,
        session_bundle: dict[str, Any] | None,
        budget_controller: MissionBudgetController | None = None,
        root_agent_id: str,
        root_agent_name: str,
    ) -> None:
        """Attach live stores, coordinator, and sandbox bundle once ``run_synapse_scan`` boots."""
        self.coordinator = coordinator
        self.report_state = report_state
        self.threat_model_store = threat_model_store
        self.notes_store = notes_store
        self.todos_store = todos_store
        self.coverage_store = coverage_store
        self.session_bundle = session_bundle
        if budget_controller is not None:
            self.budget_controller = budget_controller
        self.root_agent_id = root_agent_id
        self.root_agent_name = root_agent_name
        if session_bundle is not None and session_bundle.get("host_caido_url"):
            self.caido_url = str(session_bundle["host_caido_url"])

    def budget_status(self) -> dict[str, Any]:
        """Return serialized live budget ceiling, spend, and pause status."""
        spent = float(self.ledger.snapshot().total_cost_usd)
        if self.budget_controller is not None:
            return self.budget_controller.status_dict(spent)
        return {
            "paused": False,
            "pause_reason": None,
            "max_budget_usd": None,
            "budget_policy": "stop",
            "spent_usd": round(spent, 6),
            "remaining_usd": None,
            "resume_epoch": 0,
        }

    def pause(self, reason: str = "Paused by operator") -> dict[str, Any]:
        """Pause active agents before their next LLM turn cleanly."""
        if self.budget_controller is None:
            raise RuntimeError("No live budget controller attached to this mission.")
        self.budget_controller.pause(reason)
        status = self.budget_status()
        self.event_bus.emit(
            "budget_status",
            agent_id="mission",
            agent_name="SYNAPSE",
            role=self.role,
            data={"stage": "PAUSED", "message": reason, **status},
        )
        return status

    def resume(self, *, max_budget_usd: float | None = None) -> dict[str, Any]:
        """Lift an active pause (optionally raising budget) and wake waiting agents."""
        if self.budget_controller is None:
            raise RuntimeError("No live budget controller attached to this mission.")
        self.budget_controller.resume(max_budget_usd=max_budget_usd)
        status = self.budget_status()
        self.event_bus.emit(
            "budget_status",
            agent_id="mission",
            agent_name="SYNAPSE",
            role=self.role,
            data={"stage": "RESUMED", "message": "Mission resumed by operator.", **status},
        )
        return status

    def set_budget(
        self,
        max_budget_usd: float | None,
        *,
        auto_resume: bool = True,
    ) -> dict[str, Any]:
        """Update shared mission spend ceiling and optionally resume paused execution."""
        if self.budget_controller is None:
            raise RuntimeError("No live budget controller attached to this mission.")
        self.budget_controller.set_budget(max_budget_usd, auto_resume=auto_resume)
        status = self.budget_status()
        limit_txt = f"${max_budget_usd:.2f}" if max_budget_usd is not None else "unlimited"
        self.event_bus.emit(
            "budget_status",
            agent_id="mission",
            agent_name="SYNAPSE",
            role=self.role,
            data={
                "stage": "UPDATED",
                "message": f"Mission budget ceiling updated to {limit_txt}.",
                **status,
            },
        )
        return status

    def resolve_caido_url(self) -> str | None:
        """Return latest host-accessible Caido URL once provisioned."""
        if self.session_bundle is not None and self.session_bundle.get("host_caido_url"):
            self.caido_url = str(self.session_bundle["host_caido_url"])
        return self.caido_url

    async def request_user_input(
        self,
        prompt: str,
        reason: str | None = None,
        *,
        agent_id: str | None = None,
        agent_name: str | None = None,
        role: str | None = None,
    ) -> str:
        """Suspend an interactive ``wait_for_user`` call until the operator replies."""
        loop = asyncio.get_running_loop()
        future: asyncio.Future[str] = loop.create_future()
        resolved_id = (agent_id or self.root_agent_id).strip()
        resolved_name = (agent_name or self.root_agent_name).strip()
        resolved_role = (role or self.role).strip().upper()
        pending = PendingUserPrompt(
            prompt_id=f"prompt-{uuid.uuid4().hex[:8]}",
            agent_id=resolved_id,
            agent_name=resolved_name,
            role=resolved_role,
            prompt=prompt,
            reason=reason,
            created_at=datetime.now(UTC).isoformat(),
            future=future,
        )
        self.pending_user_prompt = pending
        self.event_bus.emit(
            "user_input_requested",
            agent_id=resolved_id,
            agent_name=resolved_name,
            role=resolved_role,
            data=pending.to_dict(),
        )
        try:
            return await future
        finally:
            if self.pending_user_prompt is pending:
                self.pending_user_prompt = None

    def make_user_input_callback(self) -> Callable[..., Awaitable[str]]:
        """Build an async ``user_input_callback`` compatible with ``wait_for_user``."""

        async def _callback(
            prompt: str,
            reason: str | None = None,
            *,
            agent_id: str | None = None,
            agent_name: str | None = None,
            role: str | None = None,
        ) -> str:
            return await self.request_user_input(
                prompt,
                reason,
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
            )

        return _callback

    def cancel_pending_prompt(self) -> None:
        """Cancel any unresolved ``wait_for_user`` prompt when a mission stops."""
        pending = self.pending_user_prompt
        self.pending_user_prompt = None
        if pending is not None and not pending.future.done():
            pending.future.cancel()

    def steer(
        self,
        target_agent_id: str | None,
        message: str,
        *,
        priority: str = "high",
    ) -> dict[str, Any]:
        """Deliver a live operator instruction or resolve a pending ``wait_for_user`` prompt."""
        clean_msg = str(message or "").strip()
        if not clean_msg:
            raise ValueError("Steering message cannot be empty.")

        requested = (target_agent_id or "").strip()
        pending = self.pending_user_prompt
        if (
            pending is not None
            and not pending.future.done()
            and (not requested or requested in (pending.agent_id, self.root_agent_id, "all"))
        ):
            pending.future.set_result(clean_msg)
            self.pending_user_prompt = None
            msg_id = f"op-{uuid.uuid4().hex[:8]}"
            self.event_bus.emit(
                "operator_message",
                agent_id=pending.agent_id,
                agent_name=pending.agent_name,
                role=pending.role,
                data={
                    "message_id": msg_id,
                    "prompt_id": pending.prompt_id,
                    "message": clean_msg,
                    "priority": priority,
                    "mode": "user_input_response",
                    "woke_recipient": True,
                },
            )
            return {
                "mode": "user_input_response",
                "message_id": msg_id,
                "delivered_to": pending.agent_id,
                "woke_recipient": True,
            }

        if self.coordinator is not None:
            resolved_target = (
                self.coordinator.resolve_agent_id(requested)
                if requested and requested != "all"
                else self.root_agent_id
            )
            if resolved_target is None:
                raise KeyError(f"Unknown target agent {requested!r}.")
            delivered = self.coordinator.send_message(
                sender_id="operator",
                sender_name="Operator",
                sender_role="OPERATOR",
                target_agent_id=resolved_target,
                message=clean_msg,
                message_type="instruction",
                priority=priority,
            )
            return {"mode": "mailbox", **delivered}

        if requested and requested not in (self.root_agent_id, "all", "root"):
            raise KeyError(f"Unknown target agent {requested!r}.")

        queued = self.operator_inbox.push(
            clean_msg,
            target_agent_id=self.root_agent_id,
            priority=priority,
        )
        self.event_bus.emit(
            "operator_message",
            agent_id=self.root_agent_id,
            agent_name=self.root_agent_name,
            role=self.role,
            data={
                "message_id": queued["message_id"],
                "message": clean_msg,
                "priority": priority,
                "mode": "single_agent_inbox",
                "woke_recipient": False,
            },
        )
        return {
            "mode": "single_agent_inbox",
            "message_id": queued["message_id"],
            "delivered_to": self.root_agent_id,
            "woke_recipient": False,
        }

    async def stop_agent(
        self,
        target_agent_id: str,
        *,
        reason: str = "Stopped by operator",
    ) -> list[str]:
        """Stop *target_agent_id* (and its descendants) cleanly via ``AgentCoordinator``."""
        if self.coordinator is None:
            raise RuntimeError("No multi-agent coordinator active for this mission.")
        resolved = self.coordinator.resolve_agent_id(target_agent_id.strip())
        if resolved is None:
            raise KeyError(f"Unknown target agent {target_agent_id!r}.")
        return await self.coordinator.stop_agent(
            requester_id="operator",
            target_agent_id=resolved,
            reason=reason,
        )

    def snapshot(self) -> dict[str, Any]:
        """Build a JSON-ready live telemetry and agent-graph snapshot."""
        ledger_snap = asdict(self.ledger.snapshot())
        if self.coordinator is not None:
            graph = self.coordinator.graph_snapshot()
        else:
            graph = {
                "total": 1,
                "by_status": {self.status: 1},
                "agents": [
                    {
                        "agent_id": self.root_agent_id,
                        "name": self.root_agent_name,
                        "role": self.role,
                        "parent_id": None,
                        "depth": 0,
                        "task": "",
                        "skills": [],
                        "status": self.status,
                    }
                ],
                "edges": [],
            }
        sev = (
            self.report_state.severity_counts()
            if self.report_state is not None
            else {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        )
        findings_count = (
            len(self.report_state.list_findings()) if self.report_state is not None else 0
        )
        pending = (
            self.pending_user_prompt.to_dict()
            if self.pending_user_prompt is not None and not self.pending_user_prompt.future.done()
            else None
        )
        return {
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "status": self.status,
            "scan_mode": self.scan_mode,
            "role": self.role,
            "model_name": self.model_name,
            "caido_url": self.resolve_caido_url(),
            "elapsed_seconds": round(max(0.0, time.monotonic() - self.started_at), 2),
            "targets": list(self.targets),
            "findings_count": findings_count,
            "severity_counts": sev,
            "ledger": ledger_snap,
            "agents": graph,
            "pending_user_prompt": pending,
            "error": self.error,
        }


__all__ = [
    "LiveMissionHandle",
    "OperatorInbox",
    "PendingUserPrompt",
]
