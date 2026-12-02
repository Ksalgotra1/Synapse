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

# Verified native (max_input_tokens, max_output_tokens) fallbacks grouped by provider and
# automatically sorted longest-prefix-first below so custom/CLIProxy-routed model IDs
# (e.g., "cliproxy/gpt-6.1-sol", "bedrock/us.anthropic.claude-opus-4-6-v1:0") resolve
# accurate windows even when absent from LiteLLM's static price map.
_MODEL_WINDOW_FALLBACKS_MAP: dict[str, tuple[int, int]] = {
    # OpenAI — GPT-6, GPT-5, GPT-4, and reasoning o-series
    "gpt-6.2": (922_000, 128_000),
    "gpt-6.1-sol": (922_000, 128_000),
    "gpt-6.1-terra": (922_000, 128_000),
    "gpt-6.1": (922_000, 128_000),
    "gpt-6-astra": (922_000, 128_000),
    "gpt-6-luna": (922_000, 128_000),
    "gpt-6-rosalind": (922_000, 128_000),
    "gpt-6-sol": (922_000, 128_000),
    "gpt-6": (922_000, 128_000),
    "gpt-5.6-cyber": (400_000, 128_000),
    "gpt-5.6-pro": (1_050_000, 128_000),
    "gpt-5.6": (922_000, 128_000),
    "gpt-5.5-pro": (1_050_000, 128_000),
    "gpt-5.5": (1_050_000, 128_000),
    "gpt-5.4-mini": (272_000, 128_000),
    "gpt-5.4-nano": (272_000, 128_000),
    "gpt-5.4": (1_050_000, 128_000),
    "gpt-5.3-codex-spark": (128_000, 128_000),
    "gpt-5.3-instant": (128_000, 64_000),
    "gpt-5.3-chat": (128_000, 64_000),
    "gpt-5.3": (272_000, 128_000),
    "gpt-5.2-chat": (128_000, 16_384),
    "gpt-5.2": (272_000, 128_000),
    "gpt-5.1-chat": (128_000, 16_384),
    "gpt-5.1": (272_000, 128_000),
    "gpt-5-chat": (128_000, 16_384),
    "gpt-5": (272_000, 128_000),
    "gpt-4.1-mini": (1_047_576, 32_768),
    "gpt-4.1-nano": (1_047_576, 32_768),
    "gpt-4.1": (1_047_576, 32_768),
    "gpt-4o-mini": (128_000, 16_384),
    "gpt-4o": (128_000, 16_384),
    "gpt-4-turbo": (128_000, 4_096),
    "o4-mini": (200_000, 100_000),
    "o3-pro": (200_000, 100_000),
    "o3-mini": (200_000, 100_000),
    "o3": (200_000, 100_000),
    "o1-mini": (128_000, 65_536),
    "o1-preview": (128_000, 32_768),
    "o1": (200_000, 100_000),
    # Anthropic Claude (5.x, 4.x, 3.x — hyphen & dot variants)
    "claude-opus-5": (1_000_000, 128_000),
    "claude-sonnet-5": (1_000_000, 128_000),
    "claude-haiku-5": (200_000, 64_000),
    "claude-opus-4-8": (1_000_000, 128_000),
    "claude-opus-4.8": (1_000_000, 128_000),
    "claude-opus-4-7": (1_000_000, 128_000),
    "claude-opus-4.7": (1_000_000, 128_000),
    "claude-opus-4-6": (1_000_000, 128_000),
    "claude-opus-4.6": (1_000_000, 128_000),
    "claude-sonnet-4-6": (1_000_000, 128_000),
    "claude-sonnet-4.6": (1_000_000, 128_000),
    "claude-opus-4-5": (200_000, 64_000),
    "claude-opus-4.5": (200_000, 64_000),
    "claude-sonnet-4-5": (200_000, 64_000),
    "claude-sonnet-4.5": (200_000, 64_000),
    "claude-haiku-4-5": (200_000, 64_000),
    "claude-haiku-4.5": (200_000, 64_000),
    "claude-opus-4-1": (200_000, 32_000),
    "claude-opus-4.1": (200_000, 32_000),
    "claude-opus-4": (200_000, 32_000),
    "claude-sonnet-4": (200_000, 64_000),
    "claude-3-7-sonnet": (200_000, 64_000),
    "claude-3.7-sonnet": (200_000, 64_000),
    "claude-3-5-sonnet": (200_000, 8_192),
    "claude-3.5-sonnet": (200_000, 8_192),
    "claude-3-5-haiku": (200_000, 8_192),
    "claude-3.5-haiku": (200_000, 8_192),
    "claude-3-opus": (200_000, 4_096),
    "claude-3-sonnet": (200_000, 4_096),
    "claude-3-haiku": (200_000, 4_096),
    # Google Gemini
    "gemini-4-argon": (1_048_576, 131_072),
    "gemini-4": (1_048_576, 131_072),
    "gemini-3.8": (1_048_576, 65_536),
    "gemini-3.7": (1_048_576, 65_536),
    "gemini-3.6": (1_048_576, 65_536),
    "gemini-3.5": (1_048_576, 65_536),
    "gemini-3.1-pro": (1_048_576, 65_536),
    "gemini-3.1-flash": (1_048_576, 65_536),
    "gemini-3-pro": (1_048_576, 65_536),
    "gemini-3-flash": (1_048_576, 65_536),
    "gemini-3": (1_048_576, 65_536),
    "gemini-2.5-pro": (1_048_576, 65_536),
    "gemini-2.5-flash": (1_048_576, 65_536),
    "gemini-2.0-flash": (1_048_576, 8_192),
    "gemini-2.0": (1_048_576, 8_192),
    "gemini-1.5-pro": (2_097_152, 8_192),
    "gemini-1.5-flash": (1_048_576, 8_192),
    # DeepSeek
    "deepseek-v4.1-flash": (1_048_576, 384_000),
    "deepseek-v4.1": (1_048_576, 384_000),
    "deepseek-v4-pro": (1_000_000, 384_000),
    "deepseek-v4-flash": (1_000_000, 384_000),
    "deepseek-v4": (1_000_000, 384_000),
    "deepseek-v3.2": (163_840, 65_536),
    "deepseek-v3.1": (163_840, 65_536),
    "deepseek-v3": (131_072, 8_192),
    "deepseek-r1": (163_840, 65_536),
    "deepseek-reasoner": (131_072, 65_536),
    "deepseek-chat": (131_072, 8_192),
    "deepseek-coder": (128_000, 8_192),
    # xAI Grok
    "grok-5": (1_500_000, 128_000),
    "grok-4.7": (500_000, 128_000),
    "grok-4.6": (200_000, 128_000),
    "grok-4.5": (500_000, 128_000),
    "grok-4.3": (1_000_000, 128_000),
    "grok-4.20": (1_000_000, 128_000),
    "grok-4.1-fast": (128_000, 32_768),
    "grok-4-1-fast": (128_000, 32_768),
    "grok-4": (256_000, 32_768),
    "grok-code-fast": (256_000, 32_768),
    "grok-3-mini": (131_072, 32_768),
    "grok-3": (131_072, 32_768),
    "grok-2": (131_072, 8_192),
    # Alibaba Qwen
    "qwen3.8": (1_000_000, 131_072),
    "qwen3.7": (1_000_000, 65_536),
    "qwen3.6-plus": (1_000_000, 65_536),
    "qwen3.6": (262_144, 65_536),
    "qwen3.5-plus": (1_000_000, 65_536),
    "qwen3.5": (262_144, 65_536),
    "qwen3-coder-plus": (1_000_000, 65_536),
    "qwen3-coder-flash": (1_000_000, 65_536),
    "qwen3-coder": (262_144, 65_536),
    "qwen3-max": (262_144, 65_536),
    "qwen3-next": (262_144, 65_536),
    "qwen3-235b": (262_144, 32_768),
    "qwen3-vl": (262_144, 32_768),
    "qwen3": (131_072, 32_768),
    "qwen2.5": (131_072, 32_768),
    "qwen-plus": (131_072, 16_384),
    "qwen-max": (32_768, 8_192),
    "qwq-32b": (131_072, 32_768),
    # Moonshot Kimi
    "kimi-k3": (1_048_576, 131_072),
    "kimi-k2.8": (1_000_000, 131_072),
    "kimi-k2.7": (262_144, 131_072),
    "kimi-k2.6": (262_144, 131_072),
    "kimi-k2.5": (262_144, 131_072),
    "kimi-k2-thinking": (262_144, 131_072),
    "kimi-k2": (131_072, 32_768),
    "moonshot-v1-128k": (131_072, 16_384),
    "moonshot-v1-32k": (32_768, 8_192),
    # Zhipu / Z.ai GLM
    "glm-5.3": (1_048_576, 131_072),
    "glm-5.2-fast": (1_048_576, 131_072),
    "glm-5.2": (262_144, 131_072),
    "glm-5.1": (202_752, 131_072),
    "glm-5": (200_000, 128_000),
    "glm-4.7-flash": (131_072, 65_536),
    "glm-4.7": (200_000, 128_000),
    "glm-4.6": (202_752, 128_000),
    "glm-4.5": (131_072, 96_000),
    # MiniMax
    "minimax-m3.1": (1_048_576, 131_072),
    "minimax-m3": (512_000, 131_072),
    "minimax-m2.7": (204_800, 131_072),
    "minimax-m2.5-lightning": (1_000_000, 65_536),
    "minimax-m2.5": (204_800, 131_072),
    "minimax-m2.1-lightning": (1_000_000, 65_536),
    "minimax-m2": (200_000, 65_536),
    "minimax-m1": (1_000_000, 40_000),
    # Mistral AI
    "mistral-large-4": (1_048_576, 131_072),
    "mistral-large-3": (256_000, 32_768),
    "mistral-large": (128_000, 16_384),
    "mistral-medium-3": (262_144, 32_768),
    "mistral-medium": (131_072, 16_384),
    "mistral-small-3": (131_072, 16_384),
    "mistral-small": (128_000, 16_384),
    "devstral-small": (131_072, 32_768),
    "devstral": (256_000, 65_536),
    "codestral": (256_000, 32_768),
    "magistral": (128_000, 64_000),
    "pixtral": (128_000, 16_384),
    # Meta Llama
    "llama-4-scout": (10_000_000, 16_384),
    "llama-4-maverick": (1_000_000, 16_384),
    "llama-3.3": (131_072, 32_768),
    "llama-3.2": (131_072, 32_768),
    "llama-3.1": (131_072, 32_768),
    # Amazon Nova
    "nova-premier": (1_000_000, 32_000),
    "nova-pro": (300_000, 10_000),
    "nova-lite": (300_000, 10_000),
    "nova-micro": (128_000, 10_000),
    # Cohere Command
    "command-a-plus": (128_000, 64_000),
    "command-a": (256_000, 8_192),
    "command-r-plus": (128_000, 4_096),
    "command-r": (128_000, 4_096),
    # NVIDIA Nemotron & Perplexity Sonar
    "nemotron-3.5": (1_048_576, 131_072),
    "nemotron-3-ultra": (1_048_576, 65_536),
    "nemotron-3": (262_144, 65_536),
    "nemotron": (131_072, 32_768),
    "sonar-pro": (200_000, 8_192),
    "sonar": (128_000, 8_192),
}
_MODEL_WINDOW_FALLBACKS: tuple[tuple[str, tuple[int, int]], ...] = tuple(
    sorted(_MODEL_WINDOW_FALLBACKS_MAP.items(), key=lambda kv: len(kv[0]), reverse=True)
)
_1M_SUFFIX_RE = re.compile(r"(?:\[1m\]|[-:]1m(?:$|\b))", re.IGNORECASE)
_VARIANT_SUFFIX_RE = re.compile(r"(?:\[[^\]]+\]|@[^/]+|:[^/]+)$")
_CLOUD_DOT_PREFIX_RE = re.compile(
    r"^(?:(?:us|eu|apac|global)\.)?(?:anthropic|amazon|meta|mistral|cohere|"
    r"deepseek|google|openai|xai|x-ai|qwen|moonshot|zhipu|minimax|nvidia)\.",
    re.IGNORECASE,
)
_DOT_NOTATION_RE = re.compile(r"(\d)[p_](\d)", re.IGNORECASE)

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
    bare = _CLOUD_DOT_PREFIX_RE.sub("", bare)
    dot_norm = _DOT_NOTATION_RE.sub(r"\1.\2", bare)
    candidates = (bare,) if bare == dot_norm else (bare, dot_norm)
    for prefix, limits in _MODEL_WINDOW_FALLBACKS:
        if any(candidate.startswith(prefix) for candidate in candidates):
            return limits
    return None


def _extract_info_limits(candidate: str, *, has_1m_tag: bool) -> tuple[int, int] | None:
    info = _safe_get_model_info(candidate)
    if info is None:
        return None
    max_in = int(info.get("max_input_tokens") or info.get("max_tokens") or 0)
    max_out = int(info.get("max_output_tokens") or 0)
    if max_in <= 0:
        return None
    if has_1m_tag:
        max_in = max(max_in, 1_000_000)
    return max_in, max_out


@lru_cache(maxsize=128)
def _cached_model_limits(model: str) -> tuple[int, int]:
    cleaned = model.strip()
    if not cleaned:
        return 0, 0
    has_1m_tag = bool(_1M_SUFFIX_RE.search(cleaned))
    candidates = _model_candidates(cleaned)
    model_cost = getattr(litellm, "model_cost", None)
    mapped_keys = model_cost if isinstance(model_cost, dict) else {}

    # 1. Exact key hits in LiteLLM's cost map avoid generic provider-level 200K guesses.
    for candidate in candidates:
        if candidate in mapped_keys:
            limits = _extract_info_limits(candidate, has_1m_tag=has_1m_tag)
            if limits is not None:
                return limits

    # 2. Curated multi-provider fallback table handles CLIProxy/Bedrock/custom aliases & p-notation.
    fallback_pair = _match_fallback_window(cleaned)
    if fallback_pair is not None:
        fb_in, fb_out = fallback_pair
        if has_1m_tag:
            fb_in = max(fb_in, 1_000_000)
        return fb_in, fb_out

    # 3. Fuzzy LiteLLM lookup for any unmapped model families outside our curated table.
    for candidate in candidates:
        if candidate not in mapped_keys:
            limits = _extract_info_limits(candidate, has_1m_tag=has_1m_tag)
            if limits is not None:
                return limits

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
