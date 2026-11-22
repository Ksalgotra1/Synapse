"""Context-window estimation and reasoning-pair-safe automatic compaction."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from agents.items import TResponseInputItem

    from synapse.config.settings import ContextSettings


_OVERFLOW_PATTERNS = (
    "context_length_exceeded",
    "maximum context length",
    "prompt is too long",
    "too many tokens",
    "exceeds the context window",
    "input length and `max_tokens` exceed",
    "max context tokens",
)

_CALL_TYPES = frozenset(
    {
        "function_call",
        "custom_tool_call",
        "local_shell_call",
        "shell_call",
        "apply_patch_call",
        "computer_call",
    }
)
_OUTPUT_TYPES = frozenset(
    {
        "function_call_output",
        "custom_tool_call_output",
        "local_shell_call_output",
        "shell_call_output",
        "apply_patch_call_output",
        "computer_call_output",
    }
)


def is_context_overflow(exc: BaseException) -> bool:
    """Return True if *exc* indicates the prompt/history exceeded context limits."""
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        code = str(getattr(cur, "code", "") or "").lower()
        msg = str(cur).lower()
        if any(pat in code or pat in msg for pat in _OVERFLOW_PATTERNS):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _serialize_item(item: Any) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, Mapping):
        try:
            return json.dumps(item, ensure_ascii=False, default=str)
        except TypeError:
            return str(item)
    return str(item)


def estimate_items_tokens(items: Sequence[Any]) -> int:
    """Estimate token count for a sequence of Responses input items."""
    total_chars = 0
    image_bonus = 0
    for item in items:
        serialized = _serialize_item(item)
        total_chars += len(serialized)
        if "image_url" in serialized or "input_image" in serialized:
            image_bonus += 750
    return max(1, (total_chars // 4) + image_bonus) if items else 0


def _call_ids_opened(item: Mapping[str, Any]) -> tuple[str, ...]:
    if item.get("type") in _CALL_TYPES:
        cid = item.get("call_id") or item.get("id")
        return (str(cid),) if cid else ()
    if item.get("role") == "assistant":
        tool_calls = item.get("tool_calls")
        if isinstance(tool_calls, Sequence) and not isinstance(tool_calls, str | bytes):
            ids = [
                str(tc.get("id"))
                for tc in tool_calls
                if isinstance(tc, Mapping) and tc.get("id")
            ]
            return tuple(ids)
    return ()


def _call_ids_closed(item: Mapping[str, Any]) -> tuple[str, ...]:
    if item.get("type") in _OUTPUT_TYPES:
        cid = item.get("call_id")
        return (str(cid),) if cid else ()
    if item.get("role") == "tool" and item.get("tool_call_id"):
        return (str(item["tool_call_id"]),)
    return ()


def _is_reasoning_item(item: Mapping[str, Any]) -> bool:
    return item.get("type") == "reasoning"


def _is_assistant_turn_item(item: Mapping[str, Any]) -> bool:
    return (
        _is_reasoning_item(item)
        or bool(_call_ids_opened(item))
        or item.get("role") == "assistant"
    )


def _open_calls_at(items: Sequence[Mapping[str, Any]]) -> list[int]:
    open_counts: Counter[str] = Counter()
    counts = [0]
    for item in items:
        for cid in _call_ids_opened(item):
            open_counts[cid] += 1
        for cid in _call_ids_closed(item):
            if open_counts[cid] > 1:
                open_counts[cid] -= 1
            else:
                open_counts.pop(cid, None)
        counts.append(sum(open_counts.values()))
    return counts


def _splits_reasoning_group(items: Sequence[Mapping[str, Any]], split_idx: int) -> bool:
    if split_idx <= 0 or split_idx >= len(items):
        return False
    if not _is_assistant_turn_item(items[split_idx]):
        return False
    idx = split_idx - 1
    while idx >= 0 and _is_assistant_turn_item(items[idx]):
        if _is_reasoning_item(items[idx]):
            return True
        idx -= 1
    return False


def _valid_split_indices(items: Sequence[Mapping[str, Any]], *, start_idx: int) -> list[int]:
    open_at = _open_calls_at(items)
    valid: list[int] = []
    for idx in range(start_idx, len(items) + 1):
        if open_at[idx] != 0 or _splits_reasoning_group(items, idx):
            continue
        if idx < len(items) and _call_ids_closed(items[idx]):
            continue
        valid.append(idx)
    return valid


def _select_split_index(
    items: Sequence[Mapping[str, Any]],
    *,
    start_idx: int,
    keep_tokens: int,
    force: bool,
) -> int | None:
    candidates = [i for i in _valid_split_indices(items, start_idx=start_idx) if i > start_idx]
    inner = [i for i in candidates if i < len(items)]
    for idx in inner:
        if estimate_items_tokens(items[idx:]) <= keep_tokens:
            return idx
    if inner:
        return inner[-1]
    if force and len(items) in candidates:
        return len(items)
    return None


def _reasoning_summary_line(item: Mapping[str, Any]) -> str | None:
    summary = item.get("summary")
    if isinstance(summary, Sequence) and not isinstance(summary, str | bytes):
        texts = [
            str(part.get("text") or "").strip()
            for part in summary
            if isinstance(part, Mapping) and part.get("text")
        ]
        joined = " ".join(part for part in texts if part).replace("\n", " ")
        if joined:
            return f"- Reasoning: {joined[:140]}"
    return None


def _extract_content_text(content: Any) -> str:
    if isinstance(content, str):
        return content.strip().replace("\n", " ")
    if isinstance(content, Sequence) and not isinstance(content, str | bytes):
        texts = [
            str(part.get("text") or "").strip()
            for part in content
            if isinstance(part, Mapping) and isinstance(part.get("text"), str)
        ]
        return " ".join(part for part in texts if part).replace("\n", " ")
    return ""


def _item_summary_line(item: Any) -> str | None:
    if not isinstance(item, Mapping):
        return f"- {str(item).strip()[:140]}"
    itype = str(item.get("type") or item.get("role") or "item")
    line: str | None = None
    if itype == "reasoning":
        line = _reasoning_summary_line(item)
    elif itype in _CALL_TYPES:
        line = f"- Called `{item.get('name') or itype}`"
    elif itype in _OUTPUT_TYPES or item.get("role") == "tool":
        key = "output" if "output" in item else "content"
        out = str(item.get(key) or "").strip().replace("\n", " ")
        line = f"- Tool output: {out[:140]}"
    else:
        content_text = _extract_content_text(item.get("content"))
        if content_text:
            line = f"- {itype}: {content_text[:140]}"
        elif item.get("role") == "assistant" and item.get("tool_calls"):
            line = "- Assistant invoked tool call(s)"
    return line


def _is_preservable_head(item: Mapping[str, Any]) -> bool:
    return (
        item.get("role") in ("user", "system", "developer")
        and not _call_ids_opened(item)
        and not _call_ids_closed(item)
    )


def compact_input_items(
    items: Sequence[Any],
    *,
    keep_tokens: int = 8_000,
    summary_prefix: str = "",
    force: bool = False,
) -> list[dict[str, Any]]:
    """Fold older turns into a user summary without splitting reasoning/call pairs."""
    raw_list: list[dict[str, Any]] = [
        dict(it) if isinstance(it, Mapping) else {"content": str(it)} for it in items
    ]
    if len(raw_list) <= 1:
        return raw_list

    start_idx = 1 if _is_preservable_head(raw_list[0]) else 0
    split_idx = _select_split_index(
        raw_list,
        start_idx=start_idx,
        keep_tokens=keep_tokens,
        force=force,
    )
    if split_idx is None:
        return raw_list

    dropped = raw_list[start_idx:split_idx]
    kept_tail = raw_list[split_idx:]
    summary_lines = [line for item in dropped[-20:] if (line := _item_summary_line(item))]
    header = summary_prefix.strip() or "[Compacted Mission History Summary]"
    summary_text = (
        f"{header} ({len(dropped)} earlier items compacted)\n" + "\n".join(summary_lines)
    ).strip()
    summary_item: dict[str, Any] = {"role": "user", "content": summary_text}
    if start_idx == 1:
        return [raw_list[0], summary_item, *kept_tail]
    return [summary_item, *kept_tail]


async def maybe_compact_session(
    session: Any,
    *,
    context_settings: ContextSettings,
    force: bool = False,
) -> bool:
    """Compact a ``SQLiteSession`` in place when above budget or on overflow."""
    if not force and not context_settings.auto_compact:
        return False
    items: list[TResponseInputItem] = await session.get_items()
    min_items = 2 if force else 4
    if len(items) < min_items:
        return False
    threshold = max(
        context_settings.keep_tokens + 1_000,
        context_settings.fallback_context_tokens - context_settings.compact_buffer_tokens,
    )
    if not force and estimate_items_tokens(items) <= threshold:
        return False

    compacted = compact_input_items(
        items,
        keep_tokens=context_settings.keep_tokens,
        force=force,
    )
    if len(compacted) >= len(items):
        return False
    await session.clear_session()
    await session.add_items(compacted)
    return True
