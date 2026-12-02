"""Deterministic and fail-open LLM semantic finding deduplication."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qsl, urlencode, urlparse

import litellm

from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL, normalize_litellm_model_name
from synapse.llm.pricing import extract_provider_reported_cost
from synapse.llm.reasoning_stream import (
    KeyPoolManager,
    extract_retry_after,
    is_transient_model_error,
)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from synapse.config.settings import Settings
    from synapse.llm.request_log import RequestLogger, TokenCostLedger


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


_DISCRIMINATING_QUERY_KEYS = frozenset(
    {"action", "op", "operation", "operationname", "type", "cmd", "mode", "method", "query"}
)
_GRAPHQL_OP_RE = re.compile(
    r"(?:operationName[\"']?\s*[:=]\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)"
    r"|(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|\{))"
)


def _extract_graphql_op(*texts: object) -> str:
    for text in texts:
        raw = str(text or "")
        if not raw:
            continue
        match = _GRAPHQL_OP_RE.search(raw)
        if match is not None:
            op = match.group(1) or match.group(2) or ""
            if op:
                return op
    return ""


def _normalized_endpoint_path(
    endpoint: object,
    *,
    poc_description: object = None,
    technical_analysis: object = None,
) -> str:
    raw = str(endpoint or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        base_path = (parsed.path or "/").rstrip("/") or "/"
        query_str = parsed.query
    else:
        path_part, _, query_str = raw.partition("?")
        base_path = path_part.rstrip("/") or "/"

    disc_pairs = sorted(
        (k.lower(), v)
        for k, v in parse_qsl(query_str, keep_blank_values=False)
        if k.lower() in _DISCRIMINATING_QUERY_KEYS and v.strip()
    )
    normalized = f"{base_path}?{urlencode(disc_pairs)}" if disc_pairs else base_path

    if "graphql" in base_path.lower() and not any(
        k in {"op", "operation", "operationname"} for k, _ in disc_pairs
    ):
        gql_op = _extract_graphql_op(raw, poc_description, technical_analysis)
        if gql_op:
            normalized = f"{normalized}#op={gql_op}"
    return normalized


def _normalized_target(target: object) -> str:
    return str(target or "").strip().rstrip("/").lower()


def _normalized_method(method: object) -> str:
    return str(method or "").strip().upper()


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
        cand_base = (
            str(candidate.get("cve") or "").strip().upper(),
            str(candidate.get("package_name") or "").strip().lower(),
            str(candidate.get("manifest_path") or "").strip().lstrip("./"),
        )
        cand_ver = str(candidate.get("installed_version") or "").strip().lower()
        if all(cand_base):
            for item in existing:
                if item.get("report_type") != "dependency":
                    continue
                item_base = (
                    str(item.get("cve") or "").strip().upper(),
                    str(item.get("package_name") or "").strip().lower(),
                    str(item.get("manifest_path") or "").strip().lstrip("./"),
                )
                item_ver = str(item.get("installed_version") or "").strip().lower()
                if cand_base == item_base and cand_ver == item_ver:
                    return DedupeVerdict(
                        is_duplicate=True,
                        duplicate_of=str(item.get("report_id") or ""),
                        confidence=1.0,
                        reason=f"Exact dependency CVE match {cand_base[0]} in {cand_base[2]}",
                        method="deterministic",
                    )
        return DedupeVerdict(is_duplicate=False)

    cand_cwe = str(candidate.get("cwe") or "").strip().upper()
    cand_ep = _normalized_endpoint_path(
        candidate.get("endpoint"),
        poc_description=candidate.get("poc_description"),
        technical_analysis=candidate.get("technical_analysis"),
    )
    cand_loc = _primary_location_key(candidate)
    cand_target = _normalized_target(candidate.get("target"))
    cand_method = _normalized_method(candidate.get("method"))
    if cand_cwe and cand_loc is not None:
        for item in existing:
            if item.get("report_type") == "dependency":
                continue
            item_cwe = str(item.get("cwe") or "").strip().upper()
            item_ep = _normalized_endpoint_path(
                item.get("endpoint"),
                poc_description=item.get("poc_description"),
                technical_analysis=item.get("technical_analysis"),
            )
            item_loc = _primary_location_key(item)
            item_target = _normalized_target(item.get("target"))
            item_method = _normalized_method(item.get("method"))
            target_match = (not cand_target or not item_target or cand_target == item_target)
            method_match = (not cand_method or not item_method or cand_method == item_method)
            if (
                item_cwe == cand_cwe
                and item_ep == cand_ep
                and item_loc == cand_loc
                and target_match
                and method_match
            ):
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
    locs: list[str] = []
    for loc in (item.get("code_locations") or [])[:3]:
        if not isinstance(loc, Mapping):
            continue
        coord = f"{loc.get('file')}:{loc.get('start_line')}"
        snippet = str(loc.get("snippet") or "").strip()
        if snippet:
            coord = f"{coord} | {snippet[:160]}"
        locs.append(coord)
    return {
        "report_id": item.get("report_id"),
        "title": item.get("title"),
        "cwe": item.get("cwe"),
        "target": item.get("target"),
        "endpoint": item.get("endpoint"),
        "method": item.get("method"),
        "code_locations": locs,
        "description": str(item.get("description") or "")[:800],
        "poc_description": str(item.get("poc_description") or "")[:500],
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


def _supports_reasoning_model(normalized_model: str) -> bool:
    lowered = normalized_model.lower()
    if any(tok in lowered for tok in ("/o1", "/o3", "/o4", "gpt-5", "deepseek-reasoner")):
        return True
    if lowered.startswith(("o1", "o3", "o4")):
        return True
    try:
        checker = getattr(litellm, "supports_reasoning", None)
        return bool(callable(checker) and checker(model=normalized_model))
    except Exception:  # noqa: BLE001
        return False


def _record_dedupe_usage(
    resp: Any,
    *,
    model_name: str,
    ledger: TokenCostLedger | None,
    request_logger: RequestLogger | None = None,
) -> None:
    if ledger is None or resp is None:
        return
    usage = getattr(resp, "usage", None)
    if usage is None:
        return
    in_tokens = int(
        getattr(usage, "input_tokens", None)
        or getattr(usage, "prompt_tokens", None)
        or 0
    )
    out_tokens = int(
        getattr(usage, "output_tokens", None)
        or getattr(usage, "completion_tokens", None)
        or 0
    )
    in_details = (
        getattr(usage, "input_tokens_details", None)
        or getattr(usage, "prompt_tokens_details", None)
    )
    cached_tokens = (
        int(getattr(in_details, "cached_tokens", 0) or 0) if in_details else 0
    )
    out_details = (
        getattr(usage, "output_tokens_details", None)
        or getattr(usage, "completion_tokens_details", None)
    )
    reason_tokens = (
        int(getattr(out_details, "reasoning_tokens", 0) or 0) if out_details else 0
    )
    cost, source = (
        ledger.record_with_source(
            model=model_name,
            input_tokens=in_tokens,
            cached_input_tokens=cached_tokens,
            output_tokens=out_tokens,
            reasoning_tokens=reason_tokens,
            observed_cost_usd=extract_provider_reported_cost(resp),
        )
    )
    if request_logger is not None:
        request_logger.log(
            agent_id="dedupe",
            role="DEDUPE",
            model=model_name,
            latency_ms=0.0,
            status="dedupe",
            input_tokens=in_tokens,
            cached_input_tokens=cached_tokens,
            output_tokens=out_tokens,
            reasoning_tokens=reason_tokens,
            cost_usd=cost,
            pricing_source=source,
        )


async def _default_llm_judge(
    system_prompt: str,
    user_prompt: str,
    *,
    model_name: str,
    api_key: str,
    api_base: str | None,
    extra_headers: dict[str, str] | None,
    timeout_s: float,
    api_keys: Sequence[str] | None = None,
    reasoning_effort: str | None = None,
    extra_body: dict[str, Any] | None = None,
    ledger: TokenCostLedger | None = None,
    request_logger: RequestLogger | None = None,
) -> str:
    normalized = normalize_litellm_model_name(model_name)
    kwargs: dict[str, Any] = {
        "model": normalized,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "timeout": timeout_s,
        "api_key": api_key,
    }
    effort = str(reasoning_effort or "").strip().lower()
    if effort and effort not in {"none", "off"}:
        kwargs["reasoning_effort"] = effort
    if not (effort and effort not in {"none", "off"}) and not _supports_reasoning_model(normalized):
        kwargs["temperature"] = 0
    if extra_body:
        kwargs["extra_body"] = dict(extra_body)
    if api_base:
        kwargs["api_base"] = api_base
    if extra_headers:
        kwargs["extra_headers"] = extra_headers

    pool = KeyPoolManager(list(api_keys or ([api_key] if api_key else [])))
    last_exc: Exception | None = None
    max_attempts = 2
    for attempt in range(max_attempts):
        leased_key = pool.lease_key() or api_key
        if leased_key:
            kwargs["api_key"] = leased_key
        try:
            resp = await litellm.acompletion(**kwargs)
            _record_dedupe_usage(
                resp,
                model_name=model_name,
                ledger=ledger,
                request_logger=request_logger,
            )
            choices = getattr(resp, "choices", None) or []
            message = getattr(choices[0], "message", None) if choices else None
            return str(getattr(message, "content", "") or "")
        except Exception as exc:
            last_exc = exc
            if leased_key and (
                getattr(exc, "status_code", None) == 429 or "429" in str(exc)
            ):
                pool.mark_rate_limited(leased_key, retry_after=extract_retry_after(exc))
            if attempt + 1 < max_attempts and is_transient_model_error(exc):
                await asyncio.sleep(min(2.0, extract_retry_after(exc, default=0.5)))
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _select_comparison_candidates(
    candidate: Mapping[str, Any],
    vuln_existing: Sequence[Mapping[str, Any]],
    *,
    max_items: int,
) -> list[Mapping[str, Any]]:
    """Prioritize related endpoint/CWE/file findings before filling up with recent ones."""
    if len(vuln_existing) <= max_items:
        return list(vuln_existing)

    cand_cwe = str(candidate.get("cwe") or "").strip().upper()
    cand_ep = _normalized_endpoint_path(candidate.get("endpoint"))
    cand_loc = _primary_location_key(candidate)
    cand_file = cand_loc[0] if cand_loc is not None else ""

    related: list[Mapping[str, Any]] = []
    seen_indices: set[int] = set()
    for idx, item in enumerate(vuln_existing):
        item_cwe = str(item.get("cwe") or "").strip().upper()
        item_ep = _normalized_endpoint_path(item.get("endpoint"))
        item_loc = _primary_location_key(item)
        item_file = item_loc[0] if item_loc is not None else ""
        if (
            (cand_cwe and item_cwe == cand_cwe)
            or (cand_ep and item_ep == cand_ep)
            or (cand_file and item_file == cand_file)
        ):
            related.append(item)
            seen_indices.add(idx)

    tail: list[Mapping[str, Any]] = []
    remaining_budget = max_items - len(related)
    if remaining_budget > 0:
        for idx in range(len(vuln_existing) - 1, -1, -1):
            if idx in seen_indices:
                continue
            tail.append(vuln_existing[idx])
            if len(tail) >= remaining_budget:
                break
        tail.reverse()

    return (related[:max_items] + tail)[:max_items]


async def check_duplicate_finding(
    candidate: Mapping[str, Any],
    existing: Sequence[Mapping[str, Any]],
    *,
    settings: Settings | None = None,
    disable_llm: bool = False,
    llm_judge: Callable[[str, str], Awaitable[str]] | None = None,
    ledger: TokenCostLedger | None = None,
    request_logger: RequestLogger | None = None,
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
    api_keys = (
        [cfg.dedupe.api_key.strip()]
        if cfg.dedupe.api_key and cfg.dedupe.api_key.strip()
        else cfg.llm.resolved_api_keys(model_name)
    )
    api_key = api_keys[0] if api_keys else None
    api_base = cfg.dedupe.api_base or cfg.llm.api_base
    extra_headers = cfg.dedupe.extra_headers or cfg.llm.extra_headers
    extra_body = cfg.dedupe.extra_body or cfg.llm.extra_body

    if llm_judge is None and not api_key:
        return DedupeVerdict(
            is_duplicate=False,
            warning="LLM semantic deduplication skipped: no API key configured.",
        )

    max_compare = int(getattr(cfg.dedupe, "max_compare_findings", 100) or 100)
    recent = _select_comparison_candidates(candidate, vuln_existing, max_items=max_compare)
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
                api_keys=api_keys,
                reasoning_effort=cfg.dedupe.reasoning_effort,
                extra_body=extra_body,
                ledger=ledger,
                request_logger=request_logger,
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
