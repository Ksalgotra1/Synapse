"""Nullish string normalization for optional LLM tool arguments."""

from __future__ import annotations


NULLISH_STRINGS = frozenset({"null", "none", "nil", "undefined"})


def is_nullish(value: object) -> bool:
    """True when *value* is a string literal representing null/none."""
    return isinstance(value, str) and value.strip().lower() in NULLISH_STRINGS


def clean_optional(value: str | None) -> str | None:
    """Normalize blank or nullish optional filter strings to ``None``."""
    if value is None or is_nullish(value):
        return None
    return value.strip() or None
