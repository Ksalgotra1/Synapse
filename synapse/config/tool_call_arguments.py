"""Malformed JSON tool-call argument repair and diagnostics."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast


if TYPE_CHECKING:
    from agents.items import TResponseInputItem


_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)
_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")


def _strip_code_fences(raw: str) -> str:
    match = _FENCE_RE.match(raw)
    return match.group(1).strip() if match else raw.strip()


def _extract_outer_object(text: str) -> str:
    start = text.find("{")
    if start == -1:
        return text
    end = text.rfind("}")
    if end > start:
        return text[start : end + 1]
    return text[start:]


def _balance_json_delimiters(text: str) -> str:
    """Close unclosed JSON strings, brackets, and braces outside string literals."""
    stack: list[str] = []
    in_string = False
    escaped = False

    for ch in text:
        if escaped:
            escaped = False
            continue
        if in_string:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            stack.append("}")
        elif ch == "[":
            stack.append("]")
        elif ch in ("}", "]") and stack and stack[-1] == ch:
            stack.pop()

    suffix = ('"' if in_string else "") + "".join(reversed(stack))
    return text + suffix


def _try_load_dict(text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    if isinstance(parsed, dict):
        return parsed
    return None


def repair_json_arguments(raw: str | None) -> tuple[str, str | None]:
    """Repair common LLM JSON argument glitches, returning ``(json_str, warning)``."""
    if raw is None or not raw.strip():
        return "{}", None

    if _try_load_dict(raw) is not None:
        return raw, None

    candidate = _strip_code_fences(raw)
    candidate = _extract_outer_object(candidate)
    candidate = _TRAILING_COMMA_RE.sub(r"\1", candidate)
    if _try_load_dict(candidate) is not None:
        return candidate, "repaired_malformed_json"

    balanced = _TRAILING_COMMA_RE.sub(r"\1", _balance_json_delimiters(candidate))
    if _try_load_dict(balanced) is not None:
        return balanced, "repaired_truncated_json"

    try:
        py_val = ast.literal_eval(candidate)
    except (ValueError, SyntaxError, TypeError):
        py_val = None
    if isinstance(py_val, dict):
        return json.dumps(py_val, ensure_ascii=False), "repaired_python_literal_json"

    return raw, "unrepairable_json"


def repair_input(items: Sequence[TResponseInputItem]) -> list[TResponseInputItem]:
    """Sanitize historical ``function_call`` JSON arguments prior to model replay."""
    repaired_items: list[TResponseInputItem] = []
    for item in items:
        if isinstance(item, Mapping) and item.get("type") == "function_call":
            raw_args = item.get("arguments")
            if isinstance(raw_args, str) or raw_args is None:
                fixed_args, warning = repair_json_arguments(raw_args)
                if warning == "unrepairable_json":
                    fixed_args = json.dumps({"_raw_invalid_arguments": raw_args or ""})
                if fixed_args != raw_args:
                    updated = dict(item)
                    updated["arguments"] = fixed_args
                    repaired_items.append(cast("TResponseInputItem", updated))
                    continue
        repaired_items.append(item)
    return repaired_items


def describe_malformed_arguments(tool_name: str, raw: str, exc: BaseException) -> str:
    """Return a concise, model-actionable error string for invalid JSON tool arguments."""
    snippet = (raw or "")[:200]
    detail = str(exc).strip() or type(exc).__name__
    return (
        f"Invalid JSON arguments for tool `{tool_name}` ({detail}). "
        f"Provide a single valid JSON object matching the tool schema. "
        f"Received prefix: {snippet!r}"
    )
