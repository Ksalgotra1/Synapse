"""SQLiteSession helpers, WAL concurrency pragmas, atomic rewrites, & image scrubbing."""

from __future__ import annotations

import contextlib
import logging
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agents import ItemHelpers, SQLiteSession

from synapse.config.tool_call_ids import CALL_ITEM_TYPES, OUTPUT_ITEM_TYPES
from synapse.llm.session_sync import replace_session_items, session_write_lock
from synapse.utils.secret_files import ensure_secret_file_mode


logger = logging.getLogger(__name__)


async def seed_initial_input(session: Any, initial_input: Any) -> bool:
    """Persist an agent's opening input idempotently if *session* is currently empty."""
    if not initial_input or session is None:
        return False
    items = ItemHelpers.input_to_new_input_list(initial_input)
    if not items:
        return False
    async with session_write_lock(session):
        if await session.get_items():
            return False
        await session.add_items(items)
    return True


def _sanitize_assistant_tool_calls(
    item: Mapping[str, Any],
    matched_outputs: set[str],
) -> tuple[dict[str, Any] | None, int]:
    tool_calls = item.get("tool_calls")
    if not isinstance(tool_calls, list):
        return dict(item), 0
    kept = [
        tc
        for tc in tool_calls
        if not (isinstance(tc, Mapping) and tc.get("id") and str(tc["id"]) not in matched_outputs)
    ]
    removed = len(tool_calls) - len(kept)
    if removed == 0:
        return dict(item), 0
    if kept:
        return {**item, "tool_calls": kept}, removed
    if item.get("content"):
        return {k: v for k, v in item.items() if k != "tool_calls"}, removed
    return None, removed


def _collect_matched_output_ids(raw_items: Sequence[Any]) -> set[str]:
    matched_outputs: set[str] = set()
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        if item.get("type") in OUTPUT_ITEM_TYPES:
            cid = item.get("call_id") or item.get("id")
            if cid is not None:
                matched_outputs.add(str(cid))
        elif item.get("role") == "tool" and item.get("tool_call_id"):
            matched_outputs.add(str(item["tool_call_id"]))
    return matched_outputs


def _filter_unmatched_calls(
    raw_items: Sequence[Any],
    matched_outputs: set[str],
) -> tuple[list[Any], int]:
    cleaned: list[Any] = []
    dropped = 0
    for item in raw_items:
        if not isinstance(item, Mapping):
            cleaned.append(item)
            continue
        if item.get("type") in CALL_ITEM_TYPES:
            cid = item.get("call_id") or item.get("id")
            if cid is not None and str(cid) not in matched_outputs:
                dropped += 1
                continue
        if item.get("role") == "assistant" and isinstance(item.get("tool_calls"), list):
            updated_item, removed_tc = _sanitize_assistant_tool_calls(item, matched_outputs)
            dropped += removed_tc
            if updated_item is None:
                continue
            cleaned.append(updated_item)
            continue
        cleaned.append(item)
    return cleaned, dropped


async def sanitize_session_for_resume(session: Any) -> int:
    """Strip unmatched dangling calls and trailing orphan reasoning items after an abrupt stop."""
    async with session_write_lock(session):
        raw_items = list(await session.get_items())
        if not raw_items:
            return 0
        matched_outputs = _collect_matched_output_ids(raw_items)
        cleaned, dropped = _filter_unmatched_calls(raw_items, matched_outputs)

        while (
            cleaned
            and isinstance(cleaned[-1], Mapping)
            and cleaned[-1].get("type") == "reasoning"
        ):
            cleaned.pop()
            dropped += 1

        if dropped > 0:
            await session.clear_session()
            if cleaned:
                await session.add_items(cleaned)
        return dropped


_OMITTED_IMAGE_PLACEHOLDER: dict[str, Any] = {
    "type": "input_text",
    "text": "[image omitted to preserve context budget]",
}
_ORCHESTRATION_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "create_agent",
        "wait_for_agents",
        "stop_agent",
        "view_agent_graph",
        "finish_scan",
    }
)


def close_agent_session(session: Any) -> None:
    """Deterministically close open SQLiteSession database handles without raising."""
    if session is None:
        return
    close_fn = getattr(session, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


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
    ensure_secret_file_mode(path)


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


def _collect_cloned_call_sets(items: Sequence[Any]) -> tuple[set[str], set[str]]:
    matched_output_ids: set[str] = set()
    orchestration_call_ids: set[str] = set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        item_type = item.get("type")
        call_id = item.get("call_id") or item.get("id")
        if call_id is None:
            continue
        if item_type in OUTPUT_ITEM_TYPES:
            matched_output_ids.add(str(call_id))
        elif (
            item_type in CALL_ITEM_TYPES
            and str(item.get("name") or "") in _ORCHESTRATION_TOOL_NAMES
        ):
            orchestration_call_ids.add(str(call_id))
    return matched_output_ids, orchestration_call_ids


def _should_skip_cloned_item(
    item: Any,
    *,
    matched_output_ids: set[str],
    orchestration_call_ids: set[str],
) -> bool:
    if not isinstance(item, Mapping):
        return False
    item_type = item.get("type")
    call_id = item.get("call_id") or item.get("id")
    call_id_str = str(call_id) if call_id is not None else None
    if item_type in CALL_ITEM_TYPES:
        return (
            str(item.get("name") or "") in _ORCHESTRATION_TOOL_NAMES
            or (call_id_str is not None and call_id_str in orchestration_call_ids)
            or (call_id_str is not None and call_id_str not in matched_output_ids)
        )
    return (
        item_type in OUTPUT_ITEM_TYPES
        and call_id_str is not None
        and call_id_str in orchestration_call_ids
    )


async def clone_session_history(
    parent_session: SQLiteSession,
    child_session: SQLiteSession,
) -> int:
    """Copy parent items cleanly, stripping orchestration & unmatched calls + tail reasoning."""
    raw_items: Sequence[Any] = await parent_session.get_items()
    if not raw_items:
        return 0

    matched_output_ids, orchestration_call_ids = _collect_cloned_call_sets(raw_items)
    sanitized: list[Any] = []
    dropped_any_call = False
    for item in raw_items:
        if _should_skip_cloned_item(
            item,
            matched_output_ids=matched_output_ids,
            orchestration_call_ids=orchestration_call_ids,
        ):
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
    session: Any,
    *,
    max_images: int = 3,
) -> int:
    """Keep at most the newest *max_images* image payloads in *session* history."""
    async with session_write_lock(session):
        items = list(await session.get_items())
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
            try:
                await session.add_items(updated_reversed)
            except Exception:
                await session.clear_session()
                await session.add_items(items)
                raise
        return removed_total


__all__ = [
    "clone_session_history",
    "configure_sqlite_pragmas",
    "create_agent_session",
    "replace_session_items",
    "sanitize_session_for_resume",
    "scrub_context_images",
    "seed_initial_input",
    "session_write_lock",
]
