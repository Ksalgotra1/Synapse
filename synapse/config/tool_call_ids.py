"""Per-turn tool-call ID sanitization, collision rewriting, and history deduplication."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast


if TYPE_CHECKING:
    from agents.items import TResponseInputItem


_INVALID_CALL_ID_CHARS = re.compile(r"[^A-Za-z0-9_-]")
CALL_ITEM_TYPES = frozenset(
    {
        "function_call",
        "custom_tool_call",
        "local_shell_call",
        "shell_call",
        "apply_patch_call",
        "computer_call",
    }
)
_CALL_ITEM_TYPES = CALL_ITEM_TYPES
OUTPUT_ITEM_TYPES = frozenset(
    {
        "function_call_output",
        "custom_tool_call_output",
        "local_shell_call_output",
        "shell_call_output",
        "apply_patch_call_output",
        "computer_call_output",
    }
)
_OUTPUT_ITEM_TYPES = OUTPUT_ITEM_TYPES


def sanitize_call_id(call_id: str | None, *, max_len: int = 64) -> str:
    """Normalize a tool-call ID to ASCII ``[A-Za-z0-9_-]`` bounded to *max_len*."""
    raw = (call_id or "").strip()
    cleaned = _INVALID_CALL_ID_CHARS.sub("_", raw) or "call"
    if len(cleaned) <= max_len:
        return cleaned
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:10]
    prefix_len = max(1, max_len - len(digest) - 1)
    return f"{cleaned[:prefix_len]}_{digest}"


def _item_get(item: Any, key: str) -> Any:
    if isinstance(item, Mapping):
        return item.get(key)
    return getattr(item, key, None)


def _with_call_id(item: Any, new_call_id: str) -> Any:
    if isinstance(item, Mapping):
        updated = dict(item)
        updated["call_id"] = new_call_id
        return updated
    if hasattr(item, "model_copy"):
        return item.model_copy(update={"call_id": new_call_id})
    return item


class TurnCallIdRewriter:
    """Rewrites colliding or malformed tool-call IDs consistently across calls and outputs."""

    def __init__(self, *, max_len: int = 64) -> None:
        self.max_len = max_len

    def rewrite(self, items: Sequence[TResponseInputItem]) -> list[TResponseInputItem]:
        """Return a new list of items with sanitized, collision-free ``call_id`` values."""
        used_ids: set[str] = set()
        active_map: dict[str, str] = {}
        rewritten: list[TResponseInputItem] = []

        for idx, item in enumerate(items):
            item_type = _item_get(item, "type")
            raw_call_id = _item_get(item, "call_id")

            if item_type in _CALL_ITEM_TYPES and raw_call_id is not None:
                raw_key = str(raw_call_id)
                base = sanitize_call_id(raw_key, max_len=self.max_len)
                candidate = base
                if candidate in used_ids:
                    suffix = f"_{idx}"
                    trim = max(1, self.max_len - len(suffix))
                    candidate = f"{base[:trim]}{suffix}"
                    counter = 1
                    while candidate in used_ids:
                        extra = f"_{idx}_{counter}"
                        trim = max(1, self.max_len - len(extra))
                        candidate = f"{base[:trim]}{extra}"
                        counter += 1
                used_ids.add(candidate)
                active_map[raw_key] = candidate
                rewritten.append(
                    cast(
                        "TResponseInputItem",
                        item if candidate == raw_key else _with_call_id(item, candidate),
                    )
                )
                continue

            if item_type in _OUTPUT_ITEM_TYPES and raw_call_id is not None:
                raw_key = str(raw_call_id)
                mapped = active_map.get(raw_key) or sanitize_call_id(
                    raw_key, max_len=self.max_len
                )
                rewritten.append(
                    cast(
                        "TResponseInputItem",
                        item if mapped == raw_key else _with_call_id(item, mapped),
                    )
                )
                continue

            rewritten.append(item)

        return rewritten


def dedupe_input(items: Sequence[TResponseInputItem]) -> list[TResponseInputItem]:
    """Drop duplicate consecutive tool calls/outputs and orphaned tool outputs."""
    seen_calls: set[str] = set()
    seen_outputs: set[str] = set()
    cleaned: list[TResponseInputItem] = []

    for item in items:
        item_type = _item_get(item, "type")
        raw_call_id = _item_get(item, "call_id")
        call_key = str(raw_call_id) if raw_call_id is not None else ""

        if item_type in _CALL_ITEM_TYPES and call_key:
            seen_calls.add(call_key)
            cleaned.append(item)
            continue

        if item_type in _OUTPUT_ITEM_TYPES and call_key:
            if call_key not in seen_calls:
                continue
            dedupe_key = f"{item_type}:{call_key}"
            if dedupe_key in seen_outputs:
                continue
            seen_outputs.add(dedupe_key)
            cleaned.append(item)
            continue

        cleaned.append(item)

    return cleaned
