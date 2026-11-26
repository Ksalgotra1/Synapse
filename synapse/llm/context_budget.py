"""Model-aware token budgets and token counting resolved lazily via LiteLLM."""

from __future__ import annotations

import logging
from functools import lru_cache
from typing import Any

import litellm


logger = logging.getLogger(__name__)

_STRIPPABLE_PREFIXES: tuple[str, ...] = (
    "openai/",
    "chatgpt/",
    "litellm/",
    "any-llm/",
    "ollama/",
    "ollama_chat/",
)

_DEFAULT_FALLBACK_WINDOW = 200_000
_DEFAULT_OUTPUT_LIMIT = 8_192


def _lookup_key(model: str) -> str:
    cleaned = model.strip()
    for prefix in _STRIPPABLE_PREFIXES:
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned


def _safe_get_model_info(model: str) -> dict[str, Any] | None:
    try:
        info = litellm.get_model_info(model)
        return dict(info) if isinstance(info, dict) else None
    except Exception:  # noqa: BLE001
        return None


@lru_cache(maxsize=128)
def _cached_model_limits(model: str) -> tuple[int, int]:
    cleaned = model.strip()
    if not cleaned:
        return 0, 0
    lookup_key = _lookup_key(cleaned)
    candidates = (lookup_key,) if cleaned.startswith("chatgpt/") else (cleaned, lookup_key)
    for candidate in dict.fromkeys(candidates):
        info = _safe_get_model_info(candidate)
        if info is not None:
            max_in = int(info.get("max_input_tokens") or info.get("max_tokens") or 0)
            max_out = int(info.get("max_output_tokens") or 0)
            return max_in, max_out
    logger.debug("No LiteLLM model limits for %r; falling back to defaults", model)
    return 0, 0


def context_window(model: str | None, *, fallback: int = _DEFAULT_FALLBACK_WINDOW) -> int:
    """Return input token capacity for *model* (or *fallback* when unmapped)."""
    if model:
        max_in, _ = _cached_model_limits(model)
        if max_in > 0:
            return max_in
    return max(1, int(fallback))


def output_limit(model: str | None, *, default: int = _DEFAULT_OUTPUT_LIMIT) -> int:
    """Return max output token limit for *model* (or *default* when unmapped)."""
    if model:
        _, max_out = _cached_model_limits(model)
        if max_out > 0:
            return max_out
    return max(1, int(default))


def count_tokens(model: str | None, text: str) -> int:
    """Count tokens for *text* under *model*, falling back to UTF-8 byte length safely."""
    if not text:
        return 0
    if model:
        try:
            count = litellm.token_counter(model=_lookup_key(model), text=text)
            if isinstance(count, int) and count >= 0:
                return count
        except Exception as exc:  # noqa: BLE001
            logger.debug("Token counter unavailable for %r: %s", model, exc)
    return len(text.encode("utf-8", errors="replace"))


__all__ = [
    "context_window",
    "count_tokens",
    "output_limit",
]
