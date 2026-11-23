"""SQLiteSession helpers, WAL concurrency pragmas, history cloning, and image scrubbing."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agents import SQLiteSession

from synapse.config.tool_call_ids import CALL_ITEM_TYPES, OUTPUT_ITEM_TYPES


_OMITTED_IMAGE_PLACEHOLDER: dict[str, Any] = {
    "type": "input_text",
    "text": "[image omitted to preserve context budget]",
}


def configure_sqlite_pragmas(
    db_path: Path | str,
    *,
    busy_timeout_ms: int = 5000,
) -> None:
    """Configure WAL journal mode and busy_timeout for concurrent SQLiteSession writes."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timeout_val = max(0, int(busy_timeout_ms))
    with contextlib.closing(sqlite3.connect(str(path))) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(f"PRAGMA busy_timeout={timeout_val}")
        conn.commit()


def create_agent_session(
    run_dir: Path | str,
    agent_id: str,
    *,
    busy_timeout_ms: int = 5000,
) -> SQLiteSession:
    """Create or open a persistent ``SQLiteSession`` at ``<run_dir>/state/agents.db``."""
    db_path = Path(run_dir) / "state" / "agents.db"
    configure_sqlite_pragmas(db_path, busy_timeout_ms=busy_timeout_ms)
    session = SQLiteSession(session_id=agent_id, db_path=db_path)
    get_conn = getattr(session, "_get_connection", None)
    if callable(get_conn):
        with contextlib.suppress(Exception):
            conn = get_conn()
            if isinstance(conn, sqlite3.Connection):
                conn.execute(f"PRAGMA busy_timeout={max(0, int(busy_timeout_ms))}")
    return session


async def clone_session_history(
    parent_session: SQLiteSession,
    child_session: SQLiteSession,
) -> int:
    """Copy parent session items cleanly, stripping unmatched tool calls & tail reasoning."""
    items = await parent_session.get_items()
    if not items:
        return 0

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

    if sanitized:
        await child_session.add_items(sanitized)
    return len(sanitized)


def _is_image_part(part: Any) -> bool:
    if not isinstance(part, Mapping):
        return False
    return part.get("type") in ("input_image", "image_url", "image")


def _count_item_images(item: Any) -> int:
    if not isinstance(item, Mapping):
        return 0
    count = 0
    for field_name in ("content", "output"):
        value = item.get(field_name)
        if isinstance(value, Sequence) and not isinstance(value, str | bytes):
            count += sum(1 for part in value if _is_image_part(part))
    return count


def _strip_item_images(item: Any) -> tuple[Any, int]:
    if not isinstance(item, Mapping):
        return item, 0
    updated = dict(item)
    removed = 0
    for field_name in ("content", "output"):
        value = updated.get(field_name)
        if not isinstance(value, Sequence) or isinstance(value, str | bytes):
            continue
        new_parts: list[Any] = []
        changed = False
        for part in value:
            if _is_image_part(part):
                new_parts.append(dict(_OMITTED_IMAGE_PLACEHOLDER))
                removed += 1
                changed = True
            else:
                new_parts.append(part)
        if changed:
            updated[field_name] = new_parts
    return updated, removed


async def scrub_context_images(
    session: SQLiteSession,
    *,
    max_images: int = 3,
) -> int:
    """Keep at most the newest *max_images* image payloads in *session* history."""
    items = await session.get_items()
    if not items:
        return 0

    budget = max(0, max_images)
    kept_images = 0
    removed_total = 0
    updated_reversed: list[Any] = []

    for item in reversed(items):
        img_count = _count_item_images(item)
        if img_count == 0:
            updated_reversed.append(item)
            continue
        if kept_images + img_count <= budget:
            kept_images += img_count
            updated_reversed.append(item)
            continue
        stripped_item, removed = _strip_item_images(item)
        removed_total += removed
        updated_reversed.append(stripped_item)

    if removed_total > 0:
        updated_reversed.reverse()
        await session.clear_session()
        await session.add_items(updated_reversed)
    return removed_total
