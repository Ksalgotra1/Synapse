"""SQLiteSession helpers and multimodal context-image budget scrubbing."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agents import SQLiteSession


_OMITTED_IMAGE_PLACEHOLDER: dict[str, Any] = {
    "type": "input_text",
    "text": "[image omitted to preserve context budget]",
}


def create_agent_session(run_dir: Path | str, agent_id: str) -> SQLiteSession:
    """Create or open a persistent ``SQLiteSession`` at ``<run_dir>/state/agents.db``."""
    db_path = Path(run_dir) / "state" / "agents.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return SQLiteSession(session_id=agent_id, db_path=db_path)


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
