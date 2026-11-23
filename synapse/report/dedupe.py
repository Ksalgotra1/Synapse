"""Deterministic and fail-open LLM semantic finding deduplication."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlparse

import litellm

from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL, normalize_litellm_model_name


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from synapse.config.settings import Settings


logger = logging.getLogger(__name__)

_MIN_SEMANTIC_CONFIDENCE = 0.75

DEDUPE_SYSTEM_PROMPT = """You are a principal security finding deduplication judge.
Compare ONE candidate finding against a list of existing findings from the same assessment.
Return ONLY a strict JSON object:
{
  "is_duplicate": boolean,
  "duplicate_of": string | null,
  "confidence": number,
  "reason": string
}

Rules:
1. Mark is_duplicate=true ONLY when the candidate describes the SAME underlying
   root-cause bug on the SAME endpoint, component, or file.
2. NEVER mark findings as duplicates merely because they share an endpoint URL
   if their vulnerability classes, broken controls, or impact differ
   (for example, SQLi vs IDOR on /api/orders are DISTINCT findings).
3. NEVER collapse distinct unguarded sibling routes or files into one duplicate
   unless they hit the exact same defective line in the same file.
4. When is_duplicate=false, set duplicate_of=null.
"""


@dataclass(frozen=True)
class DedupeVerdict:
    """Outcome of deterministic + semantic finding deduplication."""

    is_duplicate: bool
    duplicate_of: str | None = None
    confidence: float = 0.0
    reason: str = ""
    method: Literal["none", "deterministic", "llm"] = "none"
    warning: str | None = None


def _normalized_endpoint_path(endpoint: object) -> str:
    raw = str(endpoint or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return (urlparse(raw).path or "/").rstrip("/") or "/"
    return raw.split("?", 1)[0].rstrip("/") or "/"


def _primary_location_key(finding: Mapping[str, Any]) -> tuple[str, int] | None:
    locs = finding.get("code_locations") or ()
    if not locs:
        return None
    first = locs[0]
    if not isinstance(first, Mapping):
        return None
    file_path = str(first.get("file") or "").strip().lstrip("./")
    if not file_path:
        return None
    return file_path, int(first.get("start_line") or 0)


def check_deterministic_duplicate(
    candidate: Mapping[str, Any],
    existing: Sequence[Mapping[str, Any]],
) -> DedupeVerdict:
    """Detect exact structural duplicates for dependency CVEs and identical bug coordinates."""
    report_type = str(candidate.get("report_type") or "vulnerability")
    if report_type == "dependency":
        cand_key = (
            str(candidate.get("cve") or "").strip().upper(),
            str(candidate.get("package_name") or "").strip().lower(),
            str(candidate.get("manifest_path") or "").strip().lstrip("./"),
        )
        if all(cand_key):
            for item in existing:
                if item.get("report_type") != "dependency":
                    continue
                item_key = (
                    str(item.get("cve") or "").strip().upper(),
                    str(item.get("package_name") or "").strip().lower(),
                    str(item.get("manifest_path") or "").strip().lstrip("./"),
                )
                if cand_key == item_key:
                    return DedupeVerdict(
                        is_duplicate=True,
                        duplicate_of=str(item.get("report_id") or ""),
                        confidence=1.0,
                        reason=f"Exact dependency CVE match {cand_key[0]} in {cand_key[2]}",
                        method="deterministic",
                    )
        return DedupeVerdict(is_duplicate=False)

    cand_cwe = str(candidate.get("cwe") or "").strip().upper()
    cand_ep = _normalized_endpoint_path(candidate.get("endpoint"))
    cand_loc = _primary_location_key(candidate)
    if cand_cwe and cand_loc is not None:
        for item in existing:
            if item.get("report_type") == "dependency":
                continue
            item_cwe = str(item.get("cwe") or "").strip().upper()
            item_ep = _normalized_endpoint_path(item.get("endpoint"))
            item_loc = _primary_location_key(item)
            if item_cwe == cand_cwe and item_ep == cand_ep and item_loc == cand_loc:
                return DedupeVerdict(
                    is_duplicate=True,
                    duplicate_of=str(item.get("report_id") or ""),
                    confidence=1.0,
                    reason=(
                        f"Identical CWE ({cand_cwe}), endpoint ({cand_ep or 'n/a'}), "
                        f"and location ({cand_loc[0]}:{cand_loc[1]})"
                    ),
                    method="deterministic",
                )
    return DedupeVerdict(is_duplicate=False)


def _compact_finding_summary(item: Mapping[str, Any]) -> dict[str, Any]:
    locs = [
        f"{loc.get('file')}:{loc.get('start_line')}"
        for loc in (item.get("code_locations") or [])[:3]
        if isinstance(loc, Mapping)
    ]
    return {
        "report_id": item.get("report_id"),
        "title": item.get("title"),
        "cwe": item.get("cwe"),
        "endpoint": item.get("endpoint"),
        "method": item.get("method"),
        "code_locations": locs,
        "description": str(item.get("description") or "")[:350],
    }


def _parse_judge_json(raw_text: str, valid_ids: set[str]) -> DedupeVerdict:
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    elif not cleaned.startswith("{"):
        brace_match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if brace_match:
            cleaned = brace_match.group(0)

    payload = json.loads(cleaned)
    if not isinstance(payload, dict):
        raise TypeError("Dedupe judge returned non-object JSON")
    is_dup = bool(payload.get("is_duplicate"))
    dup_of = payload.get("duplicate_of")
    confidence = float(payload.get("confidence", 0.0) or 0.0)
    reason = str(payload.get("reason") or "")
    if is_dup and isinstance(dup_of, str) and dup_of in valid_ids:
        if confidence >= _MIN_SEMANTIC_CONFIDENCE:
            return DedupeVerdict(
                is_duplicate=True,
                duplicate_of=dup_of,
                confidence=confidence,
                reason=reason,
                method="llm",
            )
        return DedupeVerdict(is_duplicate=False, confidence=confidence, reason=reason, method="llm")
    return DedupeVerdict(is_duplicate=False, confidence=confidence, reason=reason, method="llm")


async def _default_llm_judge(
    system_prompt: str,
    user_prompt: str,
    *,
    model_name: str,
    api_key: str,
    api_base: str | None,
    extra_headers: dict[str, str] | None,
    timeout_s: float,
) -> str:
    kwargs: dict[str, Any] = {
        "model": normalize_litellm_model_name(model_name),
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0,
        "timeout": timeout_s,
        "api_key": api_key,
    }
    if api_base:
        kwargs["api_base"] = api_base
    if extra_headers:
        kwargs["extra_headers"] = extra_headers
    resp = await litellm.acompletion(**kwargs)
    choices = getattr(resp, "choices", None) or []
    message = getattr(choices[0], "message", None) if choices else None
    return str(getattr(message, "content", "") or "")


async def check_duplicate_finding(
    candidate: Mapping[str, Any],
    existing: Sequence[Mapping[str, Any]],
    *,
    settings: Settings | None = None,
    disable_llm: bool = False,
    llm_judge: Callable[[str, str], Awaitable[str]] | None = None,
) -> DedupeVerdict:
    """Run deterministic dedupe followed by fail-open LLM semantic dedupe."""
    det = check_deterministic_duplicate(candidate, existing)
    if det.is_duplicate:
        return det

    vuln_existing = [item for item in existing if item.get("report_type") != "dependency"]
    if disable_llm or candidate.get("report_type") == "dependency" or not vuln_existing:
        return DedupeVerdict(is_duplicate=False)

    cfg = settings or load_settings()
    model_name = (cfg.dedupe.model or cfg.llm.model or DEFAULT_MODEL).strip()
    api_key = cfg.dedupe.api_key or cfg.llm.resolve_api_key(model_name)
    api_base = cfg.dedupe.api_base or cfg.llm.api_base
    extra_headers = cfg.dedupe.extra_headers or cfg.llm.extra_headers

    if llm_judge is None and not api_key:
        return DedupeVerdict(
            is_duplicate=False,
            warning="LLM semantic deduplication skipped: no API key configured.",
        )

    recent = vuln_existing[-25:]
    valid_ids = {str(item.get("report_id") or "") for item in recent}
    user_prompt = json.dumps(
        {
            "candidate": _compact_finding_summary(candidate),
            "existing_findings": [_compact_finding_summary(item) for item in recent],
        },
        ensure_ascii=False,
    )

    try:
        raw_reply = (
            await llm_judge(DEDUPE_SYSTEM_PROMPT, user_prompt)
            if llm_judge is not None
            else await _default_llm_judge(
                DEDUPE_SYSTEM_PROMPT,
                user_prompt,
                model_name=model_name,
                api_key=api_key or "",
                api_base=api_base,
                extra_headers=extra_headers,
                timeout_s=min(float(cfg.llm.timeout), 45.0),
            )
        )
        return _parse_judge_json(raw_reply, valid_ids)
    except Exception as exc:  # noqa: BLE001
        logger.warning("LLM semantic deduplication failed open: %s", exc)
        return DedupeVerdict(
            is_duplicate=False,
            warning=f"LLM semantic deduplication unavailable ({type(exc).__name__}): {exc}",
        )


__all__ = [
    "DEDUPE_SYSTEM_PROMPT",
    "DedupeVerdict",
    "check_deterministic_duplicate",
    "check_duplicate_finding",
]
