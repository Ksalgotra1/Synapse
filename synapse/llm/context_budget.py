"""Model-aware token budgets and token counting resolved lazily via LiteLLM."""

from __future__ import annotations

import logging
import re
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

# Verified native (max_input_tokens, max_output_tokens) fallbacks ordered longest-prefix first
# so custom/CLIProxy-routed model IDs (e.g., "cliproxy/gpt-5.4", "custom/claude-opus-4-6")
# resolve accurate windows even when absent from LiteLLM's static price map.
_MODEL_WINDOW_FALLBACKS: tuple[tuple[str, tuple[int, int]], ...] = (
    ("claude-opus-4-6", (1_000_000, 128_000)),
    ("claude-opus-4.6", (1_000_000, 128_000)),
    ("claude-sonnet-4-6", (1_000_000, 128_000)),
    ("claude-sonnet-4.6", (1_000_000, 128_000)),
    ("deepseek-reasoner", (131_072, 65_536)),
    ("deepseek-chat", (131_072, 8_192)),
    ("gemini-1.5-pro", (1_048_576, 8_192)),
    ("claude-sonnet-4", (200_000, 64_000)),
    ("claude-opus-4", (200_000, 64_000)),
    ("deepseek-r1", (131_072, 65_536)),
    ("deepseek-v3", (131_072, 8_192)),
    ("claude-3-7", (200_000, 64_000)),
    ("claude-3-5", (200_000, 8_192)),
    ("gemini-2.5", (1_048_576, 65_536)),
    ("gemini-2.0", (1_048_576, 8_192)),
    ("gemini-3", (1_048_576, 65_536)),
    ("gpt-5.4", (1_050_000, 128_000)),
    ("gpt-5.3", (272_000, 128_000)),
    ("gpt-5.2", (272_000, 128_000)),
    ("gpt-5.1", (272_000, 128_000)),
    ("gpt-4.1", (1_047_576, 32_768)),
    ("o4-mini", (200_000, 100_000)),
    ("gpt-5", (272_000, 128_000)),
    ("gpt-4o", (128_000, 16_384)),
    ("qwen3", (131_072, 32_768)),
    ("qwen2.5", (131_072, 32_768)),
    ("o3", (200_000, 100_000)),
)
_1M_SUFFIX_RE = re.compile(r"(?:\[1m\]|[-:]1m(?:$|\b))", re.IGNORECASE)
_VARIANT_SUFFIX_RE = re.compile(r"(?:\[[^\]]+\]|@[^/]+|:[^/]+)$")

_DEFAULT_FALLBACK_WINDOW = 200_000
_DEFAULT_OUTPUT_LIMIT = 8_192


def _lookup_key(model: str) -> str:
    cleaned = model.strip()
    for prefix in _STRIPPABLE_PREFIXES:
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned


def _model_candidates(cleaned: str) -> tuple[str, ...]:
    lookup_key = _lookup_key(cleaned)
    bare = cleaned.rsplit("/", 1)[-1].strip()
    tag_stripped = _VARIANT_SUFFIX_RE.sub("", bare).strip()
    raw_list = (
        (lookup_key, bare, tag_stripped)
        if cleaned.startswith("chatgpt/")
        else (cleaned, lookup_key, bare, tag_stripped)
    )
    return tuple(c for c in dict.fromkeys(raw_list) if c)


def _safe_get_model_info(model: str) -> dict[str, Any] | None:
    try:
        info = litellm.get_model_info(model)
        return dict(info) if isinstance(info, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _match_fallback_window(cleaned: str) -> tuple[int, int] | None:
    bare = _VARIANT_SUFFIX_RE.sub("", cleaned.rsplit("/", 1)[-1].strip()).lower()
    for prefix, limits in _MODEL_WINDOW_FALLBACKS:
        if bare.startswith(prefix):
            return limits
    return None


@lru_cache(maxsize=128)
def _cached_model_limits(model: str) -> tuple[int, int]:
    cleaned = model.strip()
    if not cleaned:
        return 0, 0
    has_1m_tag = bool(_1M_SUFFIX_RE.search(cleaned))
    for candidate in _model_candidates(cleaned):
        info = _safe_get_model_info(candidate)
        if info is None:
            continue
        max_in = int(info.get("max_input_tokens") or info.get("max_tokens") or 0)
        max_out = int(info.get("max_output_tokens") or 0)
        if max_in > 0:
            if has_1m_tag:
                max_in = max(max_in, 1_000_000)
            return max_in, max_out
    fallback_pair = _match_fallback_window(cleaned)
    if fallback_pair is not None:
        fb_in, fb_out = fallback_pair
        if has_1m_tag:
            fb_in = max(fb_in, 1_000_000)
        return fb_in, fb_out
    if has_1m_tag:
        return 1_000_000, _DEFAULT_OUTPUT_LIMIT
    logger.debug("No LiteLLM model limits for %r; falling back to defaults", model)
    return 0, 0


def compute_compaction_thresholds(
    model: str | None,
    context_settings: Any,
) -> tuple[int, int, int]:
    """Return ``(window, auto_compact_trigger, hard_usable_ceiling)`` scaled to *model*."""
    fallback = int(getattr(context_settings, "fallback_context_tokens", _DEFAULT_FALLBACK_WINDOW))
    raw_window = context_window(model, fallback=fallback)
    eff_cap = int(getattr(context_settings, "effective_context_window", 0) or 0)
    window = min(raw_window, eff_cap) if eff_cap > 0 else raw_window

    keep_tokens = int(getattr(context_settings, "keep_tokens", 20_000) or 20_000)
    buf_tokens = max(0, int(getattr(context_settings, "compact_buffer_tokens", 10_000) or 0))
    hard_ratio = float(getattr(context_settings, "hard_usable_ratio", 0.95) or 0.95)
    auto_ratio = float(getattr(context_settings, "microcompact_trigger_ratio", 0.90) or 0.90)

    headroom_cap = window - buf_tokens if buf_tokens < window else window
    hard_usable = max(keep_tokens, min(int(window * hard_ratio), headroom_cap))
    auto_trigger = max(keep_tokens, min(hard_usable, int(window * auto_ratio)))
    return window, auto_trigger, hard_usable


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
    "compute_compaction_thresholds",
    "context_window",
    "count_tokens",
    "output_limit",
]
