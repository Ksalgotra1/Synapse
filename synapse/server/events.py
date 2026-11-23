"""Thread/async-safe per-mission event bus with ``events.jsonl`` persistence & replay."""

from __future__ import annotations

import asyncio
import json
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast


if TYPE_CHECKING:
    from collections.abc import AsyncIterator


EventType = Literal[
    "reasoning_delta",
    "assistant_delta",
    "assistant_message",
    "agent_lifecycle",
    "tool_call",
    "tool_result",
    "finding_reported",
    "finding_updated",
    "finding_deleted",
    "gate_verdict",
    "pr_status",
    "operator_message",
    "user_input_requested",
    "egress_blocked",
    "budget_status",
    "mission_status",
]

EVENT_TYPES: tuple[EventType, ...] = (
    "reasoning_delta",
    "assistant_delta",
    "assistant_message",
    "agent_lifecycle",
    "tool_call",
    "tool_result",
    "finding_reported",
    "finding_updated",
    "finding_deleted",
    "gate_verdict",
    "pr_status",
    "operator_message",
    "user_input_requested",
    "egress_blocked",
    "budget_status",
    "mission_status",
)


@dataclass(frozen=True)
class MissionEvent:
    """Single immutable event emitted by an agent or mission runtime."""

    id: int
    timestamp: str
    run_id: str
    type: EventType
    agent_id: str
    agent_name: str
    role: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize event as a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "run_id": self.run_id,
            "type": self.type,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "role": self.role,
            "data": self.data,
        }

    def to_json(self) -> str:
        """Serialize event as a compact single-line JSON string."""
        return json.dumps(self.to_dict(), ensure_ascii=False, default=str)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MissionEvent:
        """Rehydrate a ``MissionEvent`` from a parsed JSONL record."""
        return cls(
            id=int(raw["id"]),
            timestamp=str(raw["timestamp"]),
            run_id=str(raw["run_id"]),
            type=cast("EventType", str(raw["type"])),
            agent_id=str(raw.get("agent_id") or ""),
            agent_name=str(raw.get("agent_name") or ""),
            role=str(raw.get("role") or "BREACH"),
            data=dict(raw.get("data") or {}),
        )


class MissionEventBus:
    """Per-mission pub/sub bus writing monotonic events to ``<run_dir>/events.jsonl``."""

    def __init__(self, run_dir: Path | str, *, run_id: str | None = None) -> None:
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.run_dir / "events.jsonl"
        self.run_id = run_id or self.run_dir.name
        self._lock = threading.Lock()
        self._history: list[MissionEvent] = self._load_existing()
        self._next_id = (self._history[-1].id + 1) if self._history else 1
        self._subscribers: set[
            tuple[asyncio.AbstractEventLoop, asyncio.Queue[MissionEvent | None]]
        ] = set()
        self._closed = False

    def _load_existing(self) -> list[MissionEvent]:
        if not self.events_path.is_file():
            return []
        events: list[MissionEvent] = []
        for raw_line in self.events_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict) and "id" in parsed and "type" in parsed:
                events.append(MissionEvent.from_dict(parsed))
        return events

    @staticmethod
    def _push_to_queue(
        loop: asyncio.AbstractEventLoop,
        queue: asyncio.Queue[MissionEvent | None],
        item: MissionEvent | None,
    ) -> None:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            queue.put_nowait(item)
            return
        if not loop.is_closed():
            loop.call_soon_threadsafe(queue.put_nowait, item)

    def emit(
        self,
        event_type: EventType,
        *,
        agent_id: str,
        agent_name: str,
        role: str,
        data: dict[str, Any] | None = None,
    ) -> MissionEvent:
        """Persist *event_type* to ``events.jsonl`` and broadcast to live subscribers."""
        timestamp = datetime.now(UTC).isoformat()
        with self._lock:
            event = MissionEvent(
                id=self._next_id,
                timestamp=timestamp,
                run_id=self.run_id,
                type=event_type,
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
                data=dict(data or {}),
            )
            self._next_id += 1
            self._history.append(event)
            with self.events_path.open("a", encoding="utf-8") as fh:
                fh.write(f"{event.to_json()}\n")
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            self._push_to_queue(loop, queue, event)
        return event

    def replay_since(self, last_event_id: int = 0) -> list[MissionEvent]:
        """Return all persisted events with ``id > last_event_id``."""
        with self._lock:
            return [ev for ev in self._history if ev.id > last_event_id]

    @property
    def is_closed(self) -> bool:
        """Return True once ``close()`` has been called on this event bus."""
        with self._lock:
            return self._closed

    def close(self) -> None:
        """Signal end-of-stream (``None`` sentinel) to all active subscribers."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            subscribers = list(self._subscribers)
        for loop, queue in subscribers:
            self._push_to_queue(loop, queue, None)

    async def subscribe(self, *, since_id: int = 0) -> AsyncIterator[MissionEvent]:
        """Yield historical events after *since_id*, then stream live events until closed."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[MissionEvent | None] = asyncio.Queue()
        entry = (loop, queue)
        with self._lock:
            backlog = [ev for ev in self._history if ev.id > since_id]
            closed = self._closed
            if not closed:
                self._subscribers.add(entry)
        try:
            for item in backlog:
                yield item
            if closed:
                return
            while True:
                live_item = await queue.get()
                if live_item is None:
                    break
                yield live_item
        finally:
            with self._lock:
                self._subscribers.discard(entry)
