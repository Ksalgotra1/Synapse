"""Secret scrubbing helpers for persisted telemetry, event logs, and error messages."""

from __future__ import annotations

import base64
import functools
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any


REDACTED = "[REDACTED]"
_MAX_DEPTH = 16

_SECRET_ENV_KEYS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY",
    "AZURE_API_KEY",
    "SYNAPSE_LLM_API_KEY",
    "LLM_API_KEY",
    "SYNAPSE_LLM_API_KEYS",
    "LLM_API_KEYS",
    "DEDUPE_LLM_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_APP_PRIVATE_KEY",
    "SYNAPSE_SERVER_API_KEY",
    "SYNAPSE_EGRESS_TOKEN",
    "EXA_API_KEY",
    "PERPLEXITY_API_KEY",
    "POSTMAN_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s\"',;}{]+)"
)
_BEARER_INLINE_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)")
_COOKIE_HEADER_RE = re.compile(r"(?im)^((?:set-)?cookie\s*:\s*)(.+)$")
_API_KEY_HEADER_RE = re.compile(r"(?im)^(x-api-key\s*:\s*)(\S.+)$")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_KNOWN_TOKEN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


@functools.lru_cache(maxsize=16)
def _collect_secrets_cached(
    env_values: tuple[str, ...],
    extra_values: tuple[str, ...],
) -> tuple[str, ...]:
    collected: list[str] = []
    seen: set[str] = set()

    def _add(raw: str | None) -> None:
        val = str(raw or "").strip()
        if len(val) < 8 or val in seen:
            return
        seen.add(val)
        collected.append(val)
        if val.startswith(("gh", "github_pat_", "sk-")):
            basic = base64.b64encode(f"x-access-token:{val}".encode()).decode("ascii")
            if basic not in seen:
                seen.add(basic)
                collected.append(basic)

    for env_key, raw_val in zip(_SECRET_ENV_KEYS, env_values, strict=True):
        if not raw_val:
            continue
        if env_key.endswith("_KEYS") and "," in raw_val:
            for item in raw_val.split(","):
                _add(item)
        else:
            _add(raw_val)

    for item in extra_values:
        _add(item)
    return tuple(collected)


def collect_runtime_secrets(extra: Sequence[str] = ()) -> tuple[str, ...]:
    """Collect active runtime secret strings (and Basic-auth encodings) from env + *extra*."""
    env_values = tuple(os.environ.get(env_key, "") for env_key in _SECRET_ENV_KEYS)
    extra_values = tuple(str(item or "") for item in extra)
    return _collect_secrets_cached(env_values, extra_values)


def redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub tokens, private keys, auth headers, and runtime secrets from *text*."""
    if not text:
        return text
    out = _PEM_BLOCK_RE.sub(REDACTED, text)
    out = _AUTH_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = _BEARER_INLINE_RE.sub(rf"\1{REDACTED}", out)
    out = _COOKIE_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = _API_KEY_HEADER_RE.sub(rf"\1{REDACTED}", out)
    for token_re in _KNOWN_TOKEN_RES:
        out = token_re.sub(REDACTED, out)
    for secret in collect_runtime_secrets(extra_secrets):
        if secret in out:
            out = out.replace(secret, REDACTED)
    return out


def redact_payload(obj: Any, extra_secrets: Sequence[str] = (), *, _depth: int = 0) -> Any:
    """Recursively redact secrets across nested dicts, lists, tuples, and strings."""
    if _depth >= _MAX_DEPTH:
        return obj
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets)
    if isinstance(obj, Mapping):
        return {
            redact_text(str(k), extra_secrets) if isinstance(k, str) else k: redact_payload(
                v, extra_secrets, _depth=_depth + 1
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_payload(item, extra_secrets, _depth=_depth + 1) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_payload(item, extra_secrets, _depth=_depth + 1) for item in obj)
    return obj


__all__ = ["REDACTED", "collect_runtime_secrets", "redact_payload", "redact_text"]
