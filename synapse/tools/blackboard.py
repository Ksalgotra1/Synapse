"""Shared mission blackboard stores & tools: notes, todos, and coverage ledger."""

from __future__ import annotations

import json
import re
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from agents import RunContextWrapper, function_tool

from synapse.report.writer import atomic_write_json
from synapse.tools.nullish import clean_optional


CoverageOutcome = Literal[
    "reported",
    "ruled_out",
    "needs_follow_up",
    "no_issue_found",
    "not_applicable",
]
TodoStatus = Literal["pending", "in_progress", "done", "blocked"]
TodoPriority = Literal["low", "medium", "high"]
_HTTP_VERB_OR_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._:{}-]+|\b(?:GET|POST|PUT|PATCH|DELETE)\b)")
_COARSE_MIN_SEGMENTS = 4


def _normalize_attack_classes(values: list[str] | tuple[str, ...] | None) -> list[str]:
    cleaned: list[str] = []
    for raw in values or ():
        token = str(raw or "").strip().lower()
        if token and token not in cleaned:
            cleaned.append(token)
    return cleaned


def is_coarse_coverage_surface(surface: str) -> bool:
    """Return True when a single coverage surface packs multiple distinct routes or flows."""
    text = str(surface or "").strip()
    if not text:
        return False
    segments = [seg.strip() for seg in re.split(r"[;\n]+", text) if seg.strip()]
    if len(segments) < _COARSE_MIN_SEGMENTS:
        comma_segments = [seg.strip() for seg in text.split(",") if seg.strip()]
        if len(comma_segments) >= len(segments):
            segments = comma_segments
    if len(segments) < _COARSE_MIN_SEGMENTS:
        return False
    path_hits = len(_HTTP_VERB_OR_PATH_RE.findall(text))
    return path_hits >= 3 or len(text) >= 140


def _coarse_surface_warnings(surface: str, outcome: CoverageOutcome) -> list[str]:
    if outcome not in ("reported", "no_issue_found", "ruled_out"):
        return []
    if not is_coarse_coverage_surface(surface):
        return []
    return [
        (
            "Coarse multi-surface coverage entry detected while closing with "
            f"outcome={outcome!r}. Prefer atomic per-route or small 1-3 sibling coverage rows "
            f"(with `attack_classes_tested`) so closing one endpoint never marks "
            f"{_COARSE_MIN_SEGMENTS}+ other surfaces done implicitly."
        )
    ]


def _actor_meta(ctx: RunContextWrapper[Any]) -> tuple[str, str, str]:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return (
        str(inner.get("agent_id") or "agent"),
        str(inner.get("agent_name") or "SYNAPSE"),
        str(inner.get("role") or "BREACH"),
    )


def _resolve_run_dir(ctx: RunContextWrapper[Any]) -> Path:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return Path(str(inner.get("run_dir") or "."))


def _reported_coverage_warnings(
    outcome: CoverageOutcome,
    report_id: str | None,
) -> list[str]:
    if outcome == "reported" and not clean_optional(report_id):
        return [
            (
                "Coverage recorded with outcome='reported' without a linked report_id. "
                "File the finding first via create_vulnerability_report / "
                "create_dependency_report, then link it via "
                "update_coverage(coverage_id=..., outcome='reported', "
                "report_id='<vuln-XXXX>', evidence=...) before exiting."
            )
        ]
    return []


class NotesStore:
    """Thread-safe shared scratchpad persisted at ``<run_dir>/state/notes.json``."""

    def __init__(self, run_dir: Path | str) -> None:
        self.path = Path(run_dir) / "state" / "notes.json"
        self._lock = threading.RLock()
        self._notes: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._notes = {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}
        except ValueError:
            self._notes = {}

    def create(
        self,
        *,
        title: str,
        content: str,
        category: str,
        tags: list[str] | None,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        """Create and persist a shared note."""
        clean_title = str(title or "").strip()
        clean_content = str(content or "").strip()
        if not clean_title or not clean_content:
            raise ValueError("Both title and content are required.")

        now = datetime.now(UTC).isoformat()
        note_id = f"note-{uuid.uuid4().hex[:8]}"
        entry = {
            "note_id": note_id,
            "title": clean_title,
            "content": clean_content,
            "category": (category or "general").strip() or "general",
            "tags": [str(t).strip() for t in (tags or []) if str(t).strip()],
            "created_by": {"agent_id": agent_id, "agent_name": agent_name, "role": role},
            "created_at": now,
            "updated_at": now,
        }
        with self._lock:
            self._notes[note_id] = entry
            atomic_write_json(self.path, self._notes)
        return dict(entry)

    def get(self, note_id: str) -> dict[str, Any] | None:
        """Return a note by *note_id* or ``None``."""
        with self._lock:
            item = self._notes.get(note_id)
            return dict(item) if item is not None else None

    def list_notes(
        self,
        *,
        category: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """List shared notes filtered optionally by *category* or substring *search*."""
        with self._lock:
            items = list(self._notes.values())
        if category:
            cat = category.strip().lower()
            items = [n for n in items if str(n.get("category") or "").lower() == cat]
        if search:
            q = search.strip().lower()
            items = [
                n
                for n in items
                if q in str(n.get("title") or "").lower()
                or q in str(n.get("content") or "").lower()
                or any(q in str(t).lower() for t in (n.get("tags") or []))
            ]
        return [dict(n) for n in items]

    def update(
        self,
        note_id: str,
        *,
        title: str | None = None,
        content: str | None = None,
        category: str | None = None,
        tags: list[str] | None = None,
        append: bool = False,
    ) -> dict[str, Any]:
        """Update fields on an existing note."""
        with self._lock:
            existing = self._notes.get(note_id)
            if existing is None:
                raise KeyError(f"Note {note_id!r} not found.")
            if title is not None and title.strip():
                existing["title"] = title.strip()
            if content is not None and content.strip():
                if append and str(existing.get("content") or "").strip():
                    existing["content"] = (
                        f"{str(existing['content']).rstrip()}\n\n{content.strip()}"
                    )
                else:
                    existing["content"] = content.strip()
            if category is not None and category.strip():
                existing["category"] = category.strip()
            if tags is not None:
                existing["tags"] = [str(t).strip() for t in tags if str(t).strip()]
            existing["updated_at"] = datetime.now(UTC).isoformat()
            atomic_write_json(self.path, self._notes)
            return dict(existing)

    def delete(self, note_id: str) -> bool:
        """Delete a note by *note_id*."""
        with self._lock:
            if note_id not in self._notes:
                return False
            del self._notes[note_id]
            atomic_write_json(self.path, self._notes)
            return True


class TodosStore:
    """Thread-safe per-agent checklist store at ``<run_dir>/state/todos.json``."""

    def __init__(self, run_dir: Path | str) -> None:
        self.path = Path(run_dir) / "state" / "todos.json"
        self._lock = threading.RLock()
        self._by_agent: dict[str, dict[str, dict[str, Any]]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._by_agent = {
                    str(aid): {
                        str(tid): dict(item)
                        for tid, item in items.items()
                        if isinstance(item, dict)
                    }
                    for aid, items in raw.items()
                    if isinstance(items, dict)
                }
        except ValueError:
            self._by_agent = {}

    def create(
        self,
        *,
        agent_id: str,
        title: str,
        description: str | None = None,
        priority: TodoPriority = "medium",
    ) -> dict[str, Any]:
        """Add a todo item scoped to *agent_id*."""
        clean_title = str(title or "").strip()
        if not clean_title:
            raise ValueError("Todo title is required.")
        now = datetime.now(UTC).isoformat()
        todo_id = f"todo-{uuid.uuid4().hex[:8]}"
        entry = {
            "todo_id": todo_id,
            "agent_id": agent_id,
            "title": clean_title,
            "description": clean_optional(description) or "",
            "priority": priority,
            "status": "pending",
            "created_at": now,
            "updated_at": now,
        }
        with self._lock:
            bucket = self._by_agent.setdefault(agent_id, {})
            bucket[todo_id] = entry
            atomic_write_json(self.path, self._by_agent)
        return dict(entry)

    def list_todos(
        self,
        *,
        agent_id: str,
        status: TodoStatus | None = None,
        include_all_agents: bool = False,
    ) -> list[dict[str, Any]]:
        """List checklist items for *agent_id* or across all agents."""
        with self._lock:
            if include_all_agents:
                items = [
                    dict(item)
                    for bucket in self._by_agent.values()
                    for item in bucket.values()
                ]
            else:
                items = [dict(item) for item in self._by_agent.get(agent_id, {}).values()]
        if status is not None:
            items = [i for i in items if i.get("status") == status]
        return items

    def update(
        self,
        *,
        agent_id: str,
        todo_id: str,
        title: str | None = None,
        description: str | None = None,
        status: TodoStatus | None = None,
        priority: TodoPriority | None = None,
    ) -> dict[str, Any]:
        """Update fields on an agent's todo item."""
        with self._lock:
            bucket = self._by_agent.get(agent_id, {})
            existing = bucket.get(todo_id)
            if existing is None:
                raise KeyError(f"Todo {todo_id!r} not found for agent {agent_id!r}.")
            if title is not None and title.strip():
                existing["title"] = title.strip()
            if description is not None:
                existing["description"] = description.strip()
            if status is not None:
                existing["status"] = status
            if priority is not None:
                existing["priority"] = priority
            existing["updated_at"] = datetime.now(UTC).isoformat()
            atomic_write_json(self.path, self._by_agent)
            return dict(existing)


class CoverageStore:
    """Shared coverage ledger at ``<run_dir>/state/coverage.json`` with immutable history."""

    def __init__(self, run_dir: Path | str) -> None:
        self.path = Path(run_dir) / "state" / "coverage.json"
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._seq = 1
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("coverage_id"):
                        cid = str(item["coverage_id"])
                        self._entries[cid] = dict(item)
                        if cid.startswith("cov-") and cid[4:].isdigit():
                            self._seq = max(self._seq, int(cid[4:]) + 1)
        except ValueError:
            self._entries = {}

    def _persist_locked(self) -> None:
        atomic_write_json(self.path, list(self._entries.values()))

    def record(
        self,
        *,
        surface: str,
        outcome: CoverageOutcome,
        evidence: str,
        category: str = "general",
        target: str | None = None,
        report_id: str | None = None,
        attack_classes_tested: list[str] | None = None,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        """Record a newly tested attack surface or hypothesis in the shared ledger."""
        clean_surface = str(surface or "").strip()
        clean_evidence = str(evidence or "").strip()
        if not clean_surface or not clean_evidence:
            raise ValueError("Both surface and evidence are required.")

        now = datetime.now(UTC).isoformat()
        actor = {"agent_id": agent_id, "agent_name": agent_name, "role": role}
        norm_classes = _normalize_attack_classes(attack_classes_tested)
        norm_cat = (category or "general").strip() or "general"
        clean_target = clean_optional(target)
        dedupe_key = ((clean_target or "").lower(), clean_surface.lower(), norm_cat.lower())
        with self._lock:
            existing_cid = next(
                (
                    ek
                    for ek, ev in self._entries.items()
                    if (
                        str(ev.get("target") or "").strip().lower(),
                        str(ev.get("surface") or "").strip().lower(),
                        str(ev.get("category") or "general").strip().lower(),
                    )
                    == dedupe_key
                ),
                None,
            )
            if existing_cid is not None:
                return self._update_locked(
                    existing_cid,
                    outcome=outcome,
                    evidence=clean_evidence,
                    report_id=report_id,
                    attack_classes_tested=norm_classes,
                    agent_id=agent_id,
                    agent_name=agent_name,
                    role=role,
                )
            cid = f"cov-{self._seq:04d}"
            self._seq += 1
            entry: dict[str, Any] = {
                "coverage_id": cid,
                "surface": clean_surface,
                "category": norm_cat,
                "target": clean_target,
                "outcome": outcome,
                "evidence": clean_evidence,
                "report_id": clean_optional(report_id),
                "attack_classes_tested": norm_classes,
                "created_by": actor,
                "updated_by": actor,
                "created_at": now,
                "updated_at": now,
                "history": [
                    {
                        "outcome": outcome,
                        "evidence": clean_evidence,
                        "report_id": clean_optional(report_id),
                        "attack_classes_tested": list(norm_classes),
                        "timestamp": now,
                        **actor,
                    }
                ],
            }
            self._entries[cid] = entry
            self._persist_locked()
            return dict(entry)

    def get(self, coverage_id: str) -> dict[str, Any] | None:
        """Return a single full coverage row including immutable ``history``."""
        with self._lock:
            item = self._entries.get(coverage_id)
            return dict(item) if item is not None else None

    def _update_locked(
        self,
        coverage_id: str,
        *,
        outcome: CoverageOutcome,
        evidence: str,
        report_id: str | None = None,
        attack_classes_tested: list[str] | None = None,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        actor = {"agent_id": agent_id, "agent_name": agent_name, "role": role}
        incoming_classes = _normalize_attack_classes(attack_classes_tested)
        existing = self._entries.get(coverage_id)
        if existing is None:
            raise KeyError(f"Coverage entry {coverage_id!r} not found.")
        resolved_report = clean_optional(report_id) or existing.get("report_id")
        merged_classes = _normalize_attack_classes(
            list(existing.get("attack_classes_tested") or ()) + incoming_classes
        )
        history = list(existing.get("history") or [])
        history.append(
            {
                "outcome": outcome,
                "evidence": evidence,
                "report_id": resolved_report,
                "attack_classes_tested": list(incoming_classes or merged_classes),
                "timestamp": now,
                **actor,
            }
        )
        existing["outcome"] = outcome
        existing["evidence"] = evidence
        existing["report_id"] = resolved_report
        existing["attack_classes_tested"] = merged_classes
        existing["updated_by"] = actor
        existing["updated_at"] = now
        existing["history"] = history
        self._persist_locked()
        return dict(existing)

    def update(
        self,
        coverage_id: str,
        *,
        outcome: CoverageOutcome,
        evidence: str,
        report_id: str | None = None,
        attack_classes_tested: list[str] | None = None,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        """Update an existing coverage row while appending to its immutable ``history``."""
        clean_evidence = str(evidence or "").strip()
        if not clean_evidence:
            raise ValueError("Updated evidence is required.")
        with self._lock:
            return self._update_locked(
                coverage_id,
                outcome=outcome,
                evidence=clean_evidence,
                report_id=report_id,
                attack_classes_tested=attack_classes_tested,
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
            )

    def list_entries(
        self,
        *,
        outcome: CoverageOutcome | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        """List all shared coverage rows filtered optionally by *outcome* or *category*."""
        with self._lock:
            items = list(self._entries.values())
        if outcome is not None:
            items = [i for i in items if i.get("outcome") == outcome]
        if category:
            cat = category.strip().lower()
            items = [i for i in items if str(i.get("category") or "").lower() == cat]
        return [dict(i) for i in items]


def _get_store[T](ctx: RunContextWrapper[Any], key: str, cls: type[T]) -> T:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    cache_key = f"_cached_{key}"
    store = inner.get(key) or inner.get(cache_key)
    if isinstance(store, cls):
        return store
    created = cls(_resolve_run_dir(ctx))  # type: ignore[call-arg]
    if isinstance(ctx.context, dict):
        ctx.context[cache_key] = created
    return created


@function_tool
def create_note(
    ctx: RunContextWrapper[Any],
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
) -> str:
    """Create a shared note visible to sibling and parent agents in the same mission."""
    agent_id, agent_name, role = _actor_meta(ctx)
    try:
        entry = _get_store(ctx, "notes_store", NotesStore).create(
            title=title,
            content=content,
            category=category,
            tags=tags,
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
        )
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps({"success": True, **entry}, ensure_ascii=False)


def _compact_note_row(note: dict[str, Any]) -> dict[str, Any]:
    raw_content = str(note.get("content") or "")
    return {
        "note_id": note.get("note_id"),
        "category": note.get("category"),
        "title": note.get("title"),
        "author": note.get("author") or note.get("created_by"),
        "tags": list(note.get("tags") or ()),
        "content_preview": raw_content[:160],
        "char_len": len(raw_content),
        "updated_at": note.get("updated_at"),
    }


def _mark_notes_seen(ctx: RunContextWrapper[Any], note_ids: list[str]) -> None:
    if isinstance(ctx.context, dict) and note_ids:
        seen = {str(x) for x in (ctx.context.get("_last_notes_seen_ids") or ()) if x}
        seen.update(nid for nid in note_ids if nid)
        ctx.context["_last_notes_seen_ids"] = sorted(seen)


@function_tool
def list_notes(
    ctx: RunContextWrapper[Any],
    category: str | None = None,
    search: str | None = None,
    include_content: bool = False,
    unread_only: bool = False,
) -> str:
    """List shared notes (compact index by default; set include_content=True for full bodies)."""
    notes = _get_store(ctx, "notes_store", NotesStore).list_notes(
        category=clean_optional(category),
        search=clean_optional(search),
    )
    if unread_only and isinstance(ctx.context, dict):
        seen_already = {str(x) for x in (ctx.context.get("_last_notes_seen_ids") or ()) if x}
        notes = [n for n in notes if str(n.get("note_id") or "") not in seen_already]
    _mark_notes_seen(ctx, [str(n.get("note_id") or "") for n in notes if n.get("note_id")])
    out_notes = notes if include_content else [_compact_note_row(n) for n in notes]
    return json.dumps(
        {"success": True, "count": len(out_notes), "notes": out_notes},
        ensure_ascii=False,
    )


@function_tool
def get_note(ctx: RunContextWrapper[Any], note_id: str) -> str:
    """Fetch a single shared note by *note_id* and mark it seen."""
    clean_id = note_id.strip()
    note = _get_store(ctx, "notes_store", NotesStore).get(clean_id)
    if note is None:
        return json.dumps({"success": False, "error": f"Note {note_id!r} not found."})
    _mark_notes_seen(ctx, [clean_id])
    return json.dumps({"success": True, **note}, ensure_ascii=False)


@function_tool
def update_note(
    ctx: RunContextWrapper[Any],
    note_id: str,
    title: str | None = None,
    content: str | None = None,
    category: str | None = None,
    tags: list[str] | None = None,
    append: bool = False,
) -> str:
    """Update or append to an existing shared note."""
    try:
        updated = _get_store(ctx, "notes_store", NotesStore).update(
            note_id.strip(),
            title=clean_optional(title),
            content=clean_optional(content),
            category=clean_optional(category),
            tags=tags,
            append=append,
        )
    except KeyError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps({"success": True, **updated}, ensure_ascii=False)


@function_tool
def delete_note(ctx: RunContextWrapper[Any], note_id: str) -> str:
    """Delete a shared note by *note_id*."""
    deleted = _get_store(ctx, "notes_store", NotesStore).delete(note_id.strip())
    if not deleted:
        return json.dumps({"success": False, "error": f"Note {note_id!r} not found."})
    return json.dumps({"success": True, "deleted": note_id.strip()}, ensure_ascii=False)


@function_tool
def create_todo(
    ctx: RunContextWrapper[Any],
    title: str,
    description: str | None = None,
    priority: TodoPriority = "medium",
) -> str:
    """Create a checklist task scoped to the calling agent."""
    agent_id, _, _ = _actor_meta(ctx)
    try:
        item = _get_store(ctx, "todos_store", TodosStore).create(
            agent_id=agent_id,
            title=title,
            description=description,
            priority=priority,
        )
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps({"success": True, **item}, ensure_ascii=False)


@function_tool
def list_todos(
    ctx: RunContextWrapper[Any],
    status: TodoStatus | None = None,
    include_all_agents: bool = False,
) -> str:
    """List checklist tasks for this agent (or across all agents when requested)."""
    agent_id, _, _ = _actor_meta(ctx)
    items = _get_store(ctx, "todos_store", TodosStore).list_todos(
        agent_id=agent_id,
        status=status,
        include_all_agents=include_all_agents,
    )
    return json.dumps({"success": True, "count": len(items), "todos": items}, ensure_ascii=False)


@function_tool
def update_todo(
    ctx: RunContextWrapper[Any],
    todo_id: str,
    title: str | None = None,
    description: str | None = None,
    status: TodoStatus | None = None,
    priority: TodoPriority | None = None,
) -> str:
    """Update a todo item belonging to the calling agent."""
    agent_id, _, _ = _actor_meta(ctx)
    try:
        updated = _get_store(ctx, "todos_store", TodosStore).update(
            agent_id=agent_id,
            todo_id=todo_id.strip(),
            title=clean_optional(title),
            description=description,
            status=status,
            priority=priority,
        )
    except KeyError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps({"success": True, **updated}, ensure_ascii=False)


@function_tool
def mark_todo_done(ctx: RunContextWrapper[Any], todo_id: str) -> str:
    """Mark one of the calling agent's todo items as ``done``."""
    agent_id, _, _ = _actor_meta(ctx)
    try:
        updated = _get_store(ctx, "todos_store", TodosStore).update(
            agent_id=agent_id,
            todo_id=todo_id.strip(),
            status="done",
        )
    except KeyError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps({"success": True, **updated}, ensure_ascii=False)


@function_tool
def record_coverage(
    ctx: RunContextWrapper[Any],
    surface: str,
    outcome: CoverageOutcome,
    evidence: str,
    category: str = "general",
    target: str | None = None,
    report_id: str | None = None,
    attack_classes_tested: list[str] | None = None,
) -> str:
    """Record a tested surface or follow-up item in the shared coverage ledger."""
    agent_id, agent_name, role = _actor_meta(ctx)
    try:
        entry = _get_store(ctx, "coverage_store", CoverageStore).record(
            surface=surface,
            outcome=outcome,
            evidence=evidence,
            category=category,
            target=target,
            report_id=report_id,
            attack_classes_tested=attack_classes_tested,
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
        )
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    payload: dict[str, Any] = {"success": True, **entry}
    warnings = [
        *_reported_coverage_warnings(outcome, entry.get("report_id")),
        *_coarse_surface_warnings(str(entry.get("surface") or ""), outcome),
    ]
    if warnings:
        payload["warnings"] = warnings
    return json.dumps(payload, ensure_ascii=False)


@function_tool
def update_coverage(
    ctx: RunContextWrapper[Any],
    coverage_id: str,
    outcome: CoverageOutcome,
    evidence: str,
    report_id: str | None = None,
    attack_classes_tested: list[str] | None = None,
) -> str:
    """Update an existing shared coverage row and append to its audit history."""
    agent_id, agent_name, role = _actor_meta(ctx)
    try:
        entry = _get_store(ctx, "coverage_store", CoverageStore).update(
            coverage_id.strip(),
            outcome=outcome,
            evidence=evidence,
            report_id=report_id,
            attack_classes_tested=attack_classes_tested,
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
        )
    except (KeyError, ValueError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    payload: dict[str, Any] = {"success": True, **entry}
    warnings = [
        *_reported_coverage_warnings(outcome, entry.get("report_id")),
        *_coarse_surface_warnings(str(entry.get("surface") or ""), outcome),
    ]
    if warnings:
        payload["warnings"] = warnings
    return json.dumps(payload, ensure_ascii=False)


def _compact_coverage_row(entry: dict[str, Any]) -> dict[str, Any]:
    raw_evidence = str(entry.get("evidence") or "")
    report_ids: list[str] = []
    if entry.get("report_id"):
        report_ids.append(str(entry["report_id"]))
    return {
        "coverage_id": entry.get("coverage_id"),
        "target": entry.get("target"),
        "surface": entry.get("surface"),
        "category": entry.get("category"),
        "outcome": entry.get("outcome"),
        "evidence_preview": raw_evidence[:160],
        "report_id": entry.get("report_id"),
        "report_ids": report_ids,
        "attack_classes_tested": list(entry.get("attack_classes_tested") or ()),
        "updated_at": entry.get("updated_at"),
        "history_count": len(entry.get("history") or ()),
    }


@function_tool
def list_coverage(
    ctx: RunContextWrapper[Any],
    outcome: CoverageOutcome | None = None,
    category: str | None = None,
    include_history: bool = False,
) -> str:
    """List shared coverage ledger entries (compact by default; include_history=True for logs)."""
    entries = _get_store(ctx, "coverage_store", CoverageStore).list_entries(
        outcome=outcome,
        category=clean_optional(category),
    )
    out_entries = entries if include_history else [_compact_coverage_row(e) for e in entries]
    return json.dumps(
        {"success": True, "count": len(out_entries), "entries": out_entries},
        ensure_ascii=False,
    )


@function_tool
def get_coverage(ctx: RunContextWrapper[Any], coverage_id: str) -> str:
    """Fetch a single shared coverage row including full evidence and immutable audit history."""
    entry = _get_store(ctx, "coverage_store", CoverageStore).get(coverage_id.strip())
    if entry is None:
        return json.dumps({"success": False, "error": f"Coverage entry {coverage_id!r} not found."})
    return json.dumps({"success": True, **entry}, ensure_ascii=False)


NOTE_TOOLS = [create_note, list_notes, get_note, update_note, delete_note]
TODO_TOOLS = [create_todo, list_todos, update_todo, mark_todo_done]
COVERAGE_TOOLS = [record_coverage, update_coverage, list_coverage, get_coverage]

__all__ = [
    "COVERAGE_TOOLS",
    "NOTE_TOOLS",
    "TODO_TOOLS",
    "CoverageOutcome",
    "CoverageStore",
    "NotesStore",
    "TodoPriority",
    "TodoStatus",
    "TodosStore",
    "create_note",
    "create_todo",
    "delete_note",
    "get_coverage",
    "get_note",
    "is_coarse_coverage_surface",
    "list_coverage",
    "list_notes",
    "list_todos",
    "mark_todo_done",
    "record_coverage",
    "update_coverage",
    "update_note",
    "update_todo",
]
