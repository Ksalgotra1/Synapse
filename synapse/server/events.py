"""Thread/async-safe per-mission event bus with ``events.jsonl`` persistence & replay."""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from synapse.utils.redaction import redact_payload
from synapse.utils.secret_files import append_secret_line, ensure_secret_file_mode


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable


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
    "context_compacted",
    "model_failover",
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
    "context_compacted",
    "model_failover",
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


def _stream_disk_events(
    events_path: Path,
    last_event_id: int,
    *,
    before_id: int,
) -> list[MissionEvent]:
    """Stream persisted JSONL events outside the bus lock without reading whole files to RAM."""
    if not events_path.is_file():
        return []
    out: list[MissionEvent] = []
    with events_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(parsed, dict) or "id" not in parsed or "type" not in parsed:
                continue
            ev_id = int(parsed["id"])
            if last_event_id < ev_id < before_id:
                out.append(MissionEvent.from_dict(parsed))
    return out


def _enqueue_bounded(
    queue: asyncio.Queue[MissionEvent | None],
    item: MissionEvent | None,
    on_drop: Callable[[], None] | None = None,
) -> None:
    """Enqueue *item* on a bounded subscriber queue, dropping the oldest non-sentinel entry."""
    try:
        queue.put_nowait(item)
    except asyncio.QueueFull:
        try:
            oldest = queue.get_nowait()
        except asyncio.QueueEmpty:
            oldest = None
        if oldest is None and item is not None:
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(None)
            if on_drop is not None:
                on_drop()
            return
        if on_drop is not None and oldest is not None:
            on_drop()
        with contextlib.suppress(asyncio.QueueFull):
            queue.put_nowait(item)


class MissionEventBus:
    """Per-mission pub/sub bus writing monotonic events to ``<run_dir>/events.jsonl``."""

    def __init__(
        self,
        run_dir: Path | str,
        *,
        run_id: str | None = None,
        max_history: int = 5000,
        subscriber_queue_size: int = 1024,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.run_dir / "events.jsonl"
        ensure_secret_file_mode(self.events_path)
        self.run_id = run_id or self.run_dir.name
        self._lock = threading.Lock()
        self._max_history = max(1, int(max_history))
        self._subscriber_queue_size = max(1, int(subscriber_queue_size))
        self._history: deque[MissionEvent] = deque(maxlen=self._max_history)
        self._evicted = False
        self._dropped_events = 0
        self._next_id = self._load_existing()
        self._subscribers: set[
            tuple[asyncio.AbstractEventLoop, asyncio.Queue[MissionEvent | None]]
        ] = set()
        self._closed = False

    def _load_existing(self) -> int:
        if not self.events_path.is_file():
            return 1
        max_id = 0
        count = 0
        with self.events_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict) and "id" in parsed and "type" in parsed:
                    event = MissionEvent.from_dict(parsed)
                    if len(self._history) >= self._max_history:
                        self._evicted = True
                    self._history.append(event)
                    count += 1
                    max_id = max(max_id, event.id)
        if count > len(self._history):
            self._evicted = True
        return max_id + 1 if max_id > 0 else 1

    def _snapshot_tail_locked(self, last_event_id: int) -> tuple[bool, int, list[MissionEvent]]:
        if not self._history:
            return False, 0, []
        oldest_in_ring = self._history[0].id
        tail = [ev for ev in self._history if ev.id > last_event_id]
        need_disk = self._evicted and last_event_id < oldest_in_ring - 1
        return need_disk, oldest_in_ring, tail

    def _record_dropped(self) -> None:
        with self._lock:
            self._dropped_events += 1

    @property
    def dropped_events(self) -> int:
        """Total live events dropped from bounded slow-consumer SSE queues."""
        with self._lock:
            return self._dropped_events

    def _push_to_queue(
        self,
        loop: asyncio.AbstractEventLoop,
        queue: asyncio.Queue[MissionEvent | None],
        item: MissionEvent | None,
    ) -> None:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            _enqueue_bounded(queue, item, self._record_dropped)
            return
        if not loop.is_closed():
            loop.call_soon_threadsafe(_enqueue_bounded, queue, item, self._record_dropped)

    def emit(
        self,
        event_type: EventType,
        *,
        agent_id: str,
        agent_name: str,
        role: str,
        data: dict[str, Any] | None = None,
    ) -> MissionEvent:
        """Persist redacted *event_type* to ``events.jsonl`` and broadcast live."""
        timestamp = datetime.now(UTC).isoformat()
        sanitized_data = redact_payload(dict(data or {}))
        if not isinstance(sanitized_data, dict):
            sanitized_data = {}
        with self._lock:
            event = MissionEvent(
                id=self._next_id,
                timestamp=timestamp,
                run_id=self.run_id,
                type=event_type,
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
                data=sanitized_data,
            )
            self._next_id += 1
            if len(self._history) >= self._max_history:
                self._evicted = True
            self._history.append(event)
            append_secret_line(self.events_path, f"{event.to_json()}\n")
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            self._push_to_queue(loop, queue, event)
        return event

    def replay_since(self, last_event_id: int = 0) -> list[MissionEvent]:
        """Return all persisted events with ``id > last_event_id`` without lock-held I/O."""
        with self._lock:
            need_disk, before_id, tail = self._snapshot_tail_locked(last_event_id)
        if need_disk:
            disk_head = _stream_disk_events(self.events_path, last_event_id, before_id=before_id)
            return [*disk_head, *tail]
        return tail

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
        queue: asyncio.Queue[MissionEvent | None] = asyncio.Queue(
            maxsize=self._subscriber_queue_size
        )
        entry = (loop, queue)
        with self._lock:
            need_disk, before_id, tail = self._snapshot_tail_locked(since_id)
            closed = self._closed
            if not closed:
                self._subscribers.add(entry)
        try:
            disk_head = (
                await asyncio.to_thread(
                    _stream_disk_events, self.events_path, since_id, before_id=before_id
                )
                if need_disk
                else []
            )
            last_yielded_id = since_id
            for item in (*disk_head, *tail):
                if item.id > last_yielded_id:
                    last_yielded_id = item.id
                    yield item
            if closed:
                return
            while True:
                live_item = await queue.get()
                if live_item is None:
                    break
                if live_item.id <= last_yielded_id:
                    continue
                last_yielded_id = live_item.id
                yield live_item
        finally:
            with self._lock:
                self._subscribers.discard(entry)
