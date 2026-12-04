"""Hybrid vulnerability and dependency CVE reporting tools."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from agents import RunContextWrapper, function_tool
from pydantic import BaseModel


if TYPE_CHECKING:
    from collections.abc import Sequence

    from agents.tool_context import ToolContext

from synapse.report.cvss_utils import CvssBreakdown, compute_cvss31, score_to_severity
from synapse.report.dedupe import check_duplicate_finding
from synapse.report.state import (
    ReportState,
    normalize_repo_relative_path,
    validate_code_locations,
)
from synapse.report.writer import atomic_write_json
from synapse.tools.nullish import clean_optional
from synapse.tools.proxy.tools import inspect_request_evidence


logger = logging.getLogger(__name__)

ConfidenceLevel = Literal["high", "medium", "low"]
ReachabilityVerdict = Literal["reachable", "not_reachable", "not_applicable"]
_CWE_ID_RE = re.compile(r"^(?:CWE[-_\s]?)?(\d{1,5})$", re.IGNORECASE)


def _normalize_cwe(raw_cwe: str | None) -> str | None:
    """Normalize optional CWE IDs to ``CWE-<num>`` and raise ``ValueError`` on invalid text."""
    cleaned = clean_optional(raw_cwe)
    if cleaned is None:
        return None
    match = _CWE_ID_RE.fullmatch(cleaned.strip())
    if match is None or int(match.group(1)) <= 0:
        raise ValueError(
            f"Invalid cwe {cleaned!r}: expected numeric CWE identifier like 'CWE-89' (or omit)."
        )
    return f"CWE-{int(match.group(1))}"


def _build_text_patch(
    *,
    cwe: str | None,
    fields: tuple[tuple[str, str | None], ...],
) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    if cwe is not None:
        clean_cwe = _normalize_cwe(cwe)
        if clean_cwe is not None:
            patch["cwe"] = clean_cwe
    for key, val in fields:
        cleaned = clean_optional(val)
        if cleaned is not None:
            patch[key] = cleaned
    return patch


def _validate_update_locations(
    *,
    state: ReportState,
    report_id: str,
    existing: Mapping[str, Any],
    code_locations: list[CodeLocationInput],
    fix_verification: str | None,
) -> list[dict[str, Any]]:
    validated_locs = _locations_to_dicts(code_locations)
    if _has_fix_hunks(validated_locs):
        resolved_verif = clean_optional(fix_verification) or clean_optional(
            existing.get("fix_verification")
        )
        if not resolved_verif:
            raise ValueError(
                "Attaching fix_before/fix_after requires non-empty fix_verification detailing "
                "lint/test checks, replay output, diff SHA-256, and GATE reviewer ID."
            )
        if not state.has_gate_approval(report_id.strip()):
            raise ValueError(
                f"Cannot attach fix hunks to {report_id.strip()}: no approved GATE "
                "verdict recorded for this finding."
            )
    return validated_locs


class FindingCodeLocationInput(BaseModel):
    """Repository-relative root-cause code location for initial vulnerability filing."""

    file: str
    start_line: int
    end_line: int | None = None
    snippet: str | None = None
    label: str | None = None


class CodeLocationInput(FindingCodeLocationInput):
    """Repository-relative code location reference including fix hunks after GATE approval."""

    fix_before: str | None = None
    fix_after: str | None = None


def _json_ok(**data: Any) -> str:
    return json.dumps({"success": True, **data}, ensure_ascii=False)


def _json_err(message: str) -> str:
    return json.dumps({"success": False, "error": message}, ensure_ascii=False)


def _actor_meta(ctx: RunContextWrapper[Any]) -> tuple[str, str, str]:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return (
        str(inner.get("agent_id") or "agent"),
        str(inner.get("agent_name") or "SYNAPSE"),
        str(inner.get("role") or "BREACH"),
    )


def _get_report_state(ctx: RunContextWrapper[Any]) -> ReportState:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    state = inner.get("report_state") or inner.get("_cached_report_state")
    if isinstance(state, ReportState):
        return state
    run_dir = Path(str(inner.get("run_dir") or "."))
    run_id = str(inner.get("run_id") or run_dir.name or "run")
    created = ReportState(run_dir, run_id=run_id, event_bus=inner.get("event_bus"))
    if isinstance(ctx.context, dict):
        ctx.context["_cached_report_state"] = created
    return created


def _locations_to_dicts(locations: Sequence[BaseModel] | None) -> list[dict[str, Any]]:
    if not locations:
        return []
    return validate_code_locations([loc.model_dump() for loc in locations])


def _has_fix_hunks(locations: list[dict[str, Any]]) -> bool:
    return any(
        str(loc.get("fix_before") or "").strip() or str(loc.get("fix_after") or "").strip()
        for loc in locations
    )


_NON_HTTP_TARGET_PREFIXES = ("grpc://", "ws://", "wss://", "tcp://", "udp://", "cli://", "ipc://")
_NON_HTTP_METHODS = frozenset({"GRPC", "WS", "WSS", "CLI", "IPC", "DOM"})


def _archive_http_exchanges(run_dir: Path, archived_exchanges: Sequence[dict[str, Any]]) -> None:
    """Persist verified Caido HTTP evidence copies under ``<run_dir>/evidence/`` (best-effort)."""
    if not archived_exchanges:
        return
    evidence_dir = run_dir / "evidence"
    for record in archived_exchanges:
        rid = str(record.get("request_id") or "").strip()
        if not rid:
            continue
        safe_rid = re.sub(r"[^A-Za-z0-9._-]", "_", rid)
        try:
            evidence_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_json(evidence_dir / f"exchange-{safe_rid}.json", dict(record))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to archive Caido evidence exchange %s: %s", safe_rid, exc)


async def _verify_http_exchange_ids(
    ctx: RunContextWrapper[Any],
    raw_ids: list[int] | None,
) -> tuple[list[int], list[str], str | None, list[dict[str, Any]]]:
    """Validate Caido request IDs, reject blocked/empty/502 exchanges, and capture archival data."""
    if not raw_ids:
        return [], [], None, []

    normalized: list[int] = []
    for item in raw_ids:
        try:
            val = int(item)
        except (TypeError, ValueError):
            return [], [], f"Invalid non-integer http_exchange_ids entry: {item!r}.", []
        if val <= 0:
            return [], [], f"http_exchange_ids entries must be positive integers (got {val}).", []
        if val not in normalized:
            normalized.append(val)

    id_strings = [str(val) for val in normalized]
    warnings: list[str] = []
    archived: list[dict[str, Any]] = []
    err_msg: str | None = None
    try:
        found, archived, rejected = await inspect_request_evidence(ctx, id_strings)
        errors: list[str] = []
        if rejected:
            reasons = "; ".join(f"{rid} {reason}" for rid, reason in rejected.items())
            errors.append(
                f"Invalid http_exchange_ids cannot serve as target evidence: {reasons}. "
                "Verify live target responses via view_request before filing."
            )
        missing = [rid for rid in id_strings if rid not in found and rid not in rejected]
        if missing:
            errors.append(
                f"Unknown http_exchange_ids not present in active Caido project: {missing}. "
                "Query list_requests or view_request to verify exact Caido request IDs."
            )
        if errors:
            err_msg = " ".join(errors)
    except RuntimeError as exc:
        warnings.append(
            f"Caido verification skipped ({exc}); unverified http_exchange_ids accepted."
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Caido exchange ID check failed; degrading to warning: %s", exc)
        warnings.append(f"Caido verification unavailable ({type(exc).__name__}): {exc}")

    return ([] if err_msg else normalized), warnings, err_msg, ([] if err_msg else archived)


def _apply_http_evidence_cap(
    *,
    target: str,
    endpoint: str | None,
    method: str | None,
    confidence: ConfidenceLevel,
    verified_ids: Sequence[int],
) -> tuple[ConfidenceLevel, bool, str | None]:
    clean_ep = clean_optional(endpoint)
    clean_method = clean_optional(method)
    norm_target = target.strip().lower()
    norm_ep = (clean_ep or "").strip().lower()
    norm_method = (clean_method or "").strip().upper()
    is_non_http = (
        norm_target.startswith(_NON_HTTP_TARGET_PREFIXES)
        or norm_ep.startswith(_NON_HTTP_TARGET_PREFIXES)
        or norm_method == "DOM"
        or (
            not norm_target.startswith(("http://", "https://"))
            and norm_method in _NON_HTTP_METHODS
        )
    )
    is_http_surface = (not is_non_http) and bool(
        clean_ep or clean_method or norm_target.startswith(("http://", "https://"))
    )
    if is_http_surface and not verified_ids:
        effective = "medium" if confidence == "high" else confidence
        return (
            cast("ConfidenceLevel", effective),
            True,
            (
                "No Caido http_exchange_ids attached for HTTP finding; "
                "confidence capped at 'medium'. Call list_requests() to look up the "
                "Caido request ID(s) and attach them via update_vulnerability_report("
                "report_id=..., http_exchange_ids=[...], confidence='high')."
            ),
        )
    return confidence, False, None


def _cvss_zero_warning(score: float, vector: str) -> str | None:
    if score != 0.0:
        return None
    return (
        f"CVSS 3.1 evaluated to 0.0 ('info') because {vector} sets C:N/I:N/A:N "
        "(zero Confidentiality, Integrity, or Availability impact). If this confirmed "
        "weakness enables real security impact (e.g., phishing/open redirect, constrained "
        "disclosure, or unauthorized state change), update the affected CIA metric(s) to "
        "at least 'L' via update_vulnerability_report(...); keep 'info' only for strictly "
        "zero-impact informational notes."
    )


def _reconcile_update_http_cap(
    *,
    existing: Mapping[str, Any],
    patch: dict[str, Any],
    warnings: list[str],
    inputs: tuple[Any, ...],
) -> None:
    if existing.get("report_type", "vulnerability") != "vulnerability" or not any(
        val is not None for val in inputs
    ):
        return
    eff_target = str(existing.get("target") or "")
    eff_ep = (
        patch["endpoint"]
        if "endpoint" in patch
        else clean_optional(existing.get("endpoint"))
    )
    eff_method = (
        patch["method"]
        if "method" in patch
        else clean_optional(existing.get("method"))
    )
    eff_ids = (
        patch["http_exchange_ids"]
        if "http_exchange_ids" in patch
        else list(existing.get("http_exchange_ids") or [])
    )
    raw_conf = cast(
        "ConfidenceLevel",
        patch.get("confidence") or existing.get("confidence") or "medium",
    )
    eff_conf, unverified_http, cap_warning = _apply_http_evidence_cap(
        target=eff_target,
        endpoint=eff_ep,
        method=eff_method,
        confidence=raw_conf,
        verified_ids=eff_ids,
    )
    if unverified_http:
        patch["unverified_http_evidence"] = True
        if eff_conf != raw_conf:
            patch["confidence"] = eff_conf
        if cap_warning:
            warnings.append(cap_warning)
    elif existing.get("unverified_http_evidence"):
        patch["unverified_http_evidence"] = False


def _require_non_empty(pairs: list[tuple[str, str]]) -> str | None:
    missing = [name for name, val in pairs if not str(val or "").strip()]
    if missing:
        return f"Missing required non-empty fields: {', '.join(missing)}"
    return None


@function_tool
async def create_vulnerability_report(
    ctx: RunContextWrapper[Any],
    *,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    cvss_breakdown: CvssBreakdown,
    counterevidence: str,
    confidence: ConfidenceLevel,
    confidence_rationale: str,
    severity_change_conditions: str,
    http_exchange_ids: list[int] | None = None,
    cwe: str | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    code_locations: list[FindingCodeLocationInput] | None = None,
) -> str:
    """File a verified vulnerability finding with deterministic CVSS 3.1, Caido IDs, and dedupe."""
    err = _require_non_empty(
        [
            ("title", title),
            ("description", description),
            ("impact", impact),
            ("target", target),
            ("technical_analysis", technical_analysis),
            ("poc_description", poc_description),
            ("poc_script_code", poc_script_code),
            ("remediation_steps", remediation_steps),
            ("counterevidence", counterevidence),
            ("confidence_rationale", confidence_rationale),
            ("severity_change_conditions", severity_change_conditions),
        ]
    )
    if err:
        return _json_err(err)

    try:
        validated_locs = _locations_to_dicts(code_locations)
        clean_cwe = _normalize_cwe(cwe)
    except (TypeError, ValueError) as exc:
        return _json_err(str(exc))

    if _has_fix_hunks(validated_locs):
        return _json_err(
            "File the finding first without fix_before/fix_after; attach verified patches via "
            "update_vulnerability_report only after GATE approval."
        )

    verified_ids, warnings, id_error, archived_exchanges = await _verify_http_exchange_ids(
        ctx, http_exchange_ids
    )
    if id_error:
        return _json_err(id_error)

    clean_ep = clean_optional(endpoint)
    clean_method = clean_optional(method)
    effective_confidence, unverified_http, cap_warning = _apply_http_evidence_cap(
        target=target,
        endpoint=clean_ep,
        method=clean_method,
        confidence=confidence,
        verified_ids=verified_ids,
    )
    if cap_warning:
        warnings.append(cap_warning)

    score, severity, vector = compute_cvss31(cvss_breakdown)
    zero_warning = _cvss_zero_warning(score, vector)
    if zero_warning:
        warnings.append(zero_warning)
    candidate: dict[str, Any] = {
        "report_type": "vulnerability",
        "title": title.strip(),
        "description": description.strip(),
        "impact": impact.strip(),
        "target": target.strip(),
        "technical_analysis": technical_analysis.strip(),
        "poc_description": poc_description.strip(),
        "poc_script_code": poc_script_code.strip(),
        "remediation_steps": remediation_steps.strip(),
        "cvss_score": score,
        "severity": severity,
        "cvss_vector": vector,
        "cvss_breakdown": cvss_breakdown.model_dump(),
        "counterevidence": counterevidence.strip(),
        "confidence": effective_confidence,
        "confidence_rationale": confidence_rationale.strip(),
        "severity_change_conditions": severity_change_conditions.strip(),
        "http_exchange_ids": verified_ids,
        "cwe": clean_cwe,
        "endpoint": clean_ep,
        "method": clean_method,
        "code_locations": validated_locs,
    }
    if unverified_http:
        candidate["unverified_http_evidence"] = True

    state = _get_report_state(ctx)
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    settings = inner.get("settings")
    disable_llm = bool(inner.get("disable_dedupe")) or (
        settings is not None and not getattr(settings.dedupe, "enabled", True)
    )
    agent_id, agent_name, role = _actor_meta(ctx)
    async with state.filing_lock():
        verdict = await check_duplicate_finding(
            candidate,
            state.list_findings(),
            settings=settings,
            disable_llm=disable_llm,
            llm_judge=inner.get("dedupe_llm_judge"),
            ledger=inner.get("ledger"),
            request_logger=inner.get("request_logger"),
        )
        if verdict.warning:
            warnings.append(verdict.warning)
        if verdict.is_duplicate:
            return _json_ok(
                duplicate=True,
                duplicate_of=verdict.duplicate_of,
                confidence=verdict.confidence,
                method=verdict.method,
                reason=verdict.reason,
                warnings=warnings,
            )

        stored = state.add_finding(candidate, agent_id=agent_id, agent_name=agent_name, role=role)
    _archive_http_exchanges(state.run_dir, archived_exchanges)
    return _json_ok(
        duplicate=False,
        report_id=stored["report_id"],
        severity=stored["severity"],
        cvss_score=stored["cvss_score"],
        cvss_vector=stored["cvss_vector"],
        warnings=warnings,
    )


@function_tool
async def create_dependency_report(
    ctx: RunContextWrapper[Any],
    *,
    cve: str,
    package_name: str,
    installed_version: str,
    manifest_path: str,
    ecosystem: str,
    advisory_cvss: float,
    reachability: ReachabilityVerdict,
    reachability_evidence: str,
    remediation_steps: str,
    technical_analysis: str,
    fixed_version: str | None = None,
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    advisory_url: str | None = None,
    contextual_cvss_breakdown: CvssBreakdown | None = None,
    contextual_cvss_reasoning: str | None = None,
    code_locations: list[FindingCodeLocationInput] | None = None,
    cwe: str | None = None,
    title: str | None = None,
) -> str:
    """File a verified advisory-matched dependency CVE finding with reachability and SCA context."""
    err = _require_non_empty(
        [
            ("cve", cve),
            ("package_name", package_name),
            ("installed_version", installed_version),
            ("manifest_path", manifest_path),
            ("ecosystem", ecosystem),
            ("reachability_evidence", reachability_evidence),
            ("remediation_steps", remediation_steps),
            ("technical_analysis", technical_analysis),
        ]
    )
    if err:
        return _json_err(err)
    if advisory_cvss < 0.0 or advisory_cvss > 10.0:
        return _json_err("advisory_cvss must be between 0.0 and 10.0.")

    try:
        norm_manifest = normalize_repo_relative_path(manifest_path)
        validated_locs = _locations_to_dicts(code_locations)
        clean_cwe = _normalize_cwe(cwe)
    except (TypeError, ValueError) as exc:
        return _json_err(str(exc))

    if contextual_cvss_breakdown is not None:
        score, severity, vector = compute_cvss31(contextual_cvss_breakdown)
    else:
        score = round(float(advisory_cvss), 1)
        severity = score_to_severity(score)
        vector = ""

    clean_cve = cve.strip().upper()
    resolved_title = (
        clean_optional(title)
        or f"{clean_cve} in {package_name.strip()}@{installed_version.strip()} ({norm_manifest})"
    )
    candidate: dict[str, Any] = {
        "report_type": "dependency",
        "title": resolved_title,
        "cve": clean_cve,
        "package_name": package_name.strip(),
        "installed_version": installed_version.strip(),
        "fixed_version": clean_optional(fixed_version),
        "manifest_path": norm_manifest,
        "ecosystem": ecosystem.strip().lower(),
        "target": norm_manifest,
        "advisory_cvss": round(float(advisory_cvss), 1),
        "cvss_score": score,
        "severity": severity,
        "cvss_vector": vector,
        "reachability": reachability,
        "reachability_evidence": reachability_evidence.strip(),
        "remediation_steps": remediation_steps.strip(),
        "technical_analysis": technical_analysis.strip(),
        "description": technical_analysis.strip(),
        "introduced_by": clean_optional(introduced_by),
        "dependency_path": clean_optional(dependency_path),
        "advisory_url": clean_optional(advisory_url),
        "contextual_cvss_reasoning": clean_optional(contextual_cvss_reasoning),
        "cwe": clean_cwe,
        "code_locations": validated_locs,
    }

    state = _get_report_state(ctx)
    agent_id, agent_name, role = _actor_meta(ctx)
    async with state.filing_lock():
        verdict = await check_duplicate_finding(
            candidate, state.list_findings(), disable_llm=True
        )
        if verdict.is_duplicate:
            return _json_ok(
                duplicate=True,
                duplicate_of=verdict.duplicate_of,
                method=verdict.method,
                reason=verdict.reason,
            )

        stored = state.add_finding(candidate, agent_id=agent_id, agent_name=agent_name, role=role)
    return _json_ok(
        duplicate=False,
        report_id=stored["report_id"],
        severity=stored["severity"],
        cvss_score=stored["cvss_score"],
        reachability=stored["reachability"],
    )


@function_tool
async def update_vulnerability_report(
    ctx: RunContextWrapper[Any],
    report_id: str,
    *,
    title: str | None = None,
    description: str | None = None,
    impact: str | None = None,
    technical_analysis: str | None = None,
    poc_description: str | None = None,
    poc_script_code: str | None = None,
    remediation_steps: str | None = None,
    cvss_breakdown: CvssBreakdown | None = None,
    counterevidence: str | None = None,
    confidence: ConfidenceLevel | None = None,
    confidence_rationale: str | None = None,
    severity_change_conditions: str | None = None,
    http_exchange_ids: list[int] | None = None,
    cwe: str | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    code_locations: list[CodeLocationInput] | None = None,
    fix_verification: str | None = None,
    fix_pr_title: str | None = None,
    fix_pr_body: str | None = None,
) -> str:
    """Update an existing report for objective metric/evidence mismatches, verified escalation
    evidence, or GATE-approved ``fix_after`` patches (avoid speculative CVSS rewrites)."""
    state = _get_report_state(ctx)
    warnings: list[str] = []
    verified_ids: list[int] | None = None
    archived_exchanges: list[dict[str, Any]] = []
    if http_exchange_ids is not None:
        verified_ids, id_warnings, id_error, archived_exchanges = await _verify_http_exchange_ids(
            ctx, http_exchange_ids
        )
        if id_error:
            return _json_err(id_error)
        warnings.extend(id_warnings)

    async with state.filing_lock():
        existing = state.get_finding(report_id.strip())
        if existing is None:
            return _json_err(f"Finding {report_id!r} not found.")

        patch: dict[str, Any] = {}
        try:
            if code_locations is not None:
                patch["code_locations"] = _validate_update_locations(
                    state=state,
                    report_id=report_id,
                    existing=existing,
                    code_locations=code_locations,
                    fix_verification=fix_verification,
                )
            patch.update(
                _build_text_patch(
                    cwe=cwe,
                    fields=(
                        ("title", title),
                        ("description", description),
                        ("impact", impact),
                        ("technical_analysis", technical_analysis),
                        ("poc_description", poc_description),
                        ("poc_script_code", poc_script_code),
                        ("remediation_steps", remediation_steps),
                        ("counterevidence", counterevidence),
                        ("confidence_rationale", confidence_rationale),
                        ("severity_change_conditions", severity_change_conditions),
                        ("endpoint", endpoint),
                        ("method", method),
                        ("fix_verification", fix_verification),
                        ("fix_pr_title", fix_pr_title),
                        ("fix_pr_body", fix_pr_body),
                    ),
                )
            )
        except (TypeError, ValueError) as exc:
            return _json_err(str(exc))

        if verified_ids is not None:
            patch["http_exchange_ids"] = verified_ids

        if cvss_breakdown is not None:
            score, severity, vector = compute_cvss31(cvss_breakdown)
            zero_warning = _cvss_zero_warning(score, vector)
            if zero_warning:
                warnings.append(zero_warning)
            patch.update(
                {
                    "cvss_score": score,
                    "severity": severity,
                    "cvss_vector": vector,
                    "cvss_breakdown": cvss_breakdown.model_dump(),
                }
            )
        if confidence is not None:
            patch["confidence"] = confidence

        _reconcile_update_http_cap(
            existing=existing,
            patch=patch,
            warnings=warnings,
            inputs=(confidence, http_exchange_ids, endpoint, method),
        )

        agent_id, agent_name, role = _actor_meta(ctx)
        updated = state.update_finding(
            report_id.strip(), patch, agent_id=agent_id, agent_name=agent_name, role=role
        )
    _archive_http_exchanges(state.run_dir, archived_exchanges)
    return _json_ok(
        report_id=updated["report_id"],
        severity=updated["severity"],
        cvss_score=updated["cvss_score"],
        gate_approved=bool(updated.get("gate_approved")),
        warnings=warnings,
    )


@function_tool
async def delete_vulnerability_report(
    ctx: RunContextWrapper[Any],
    report_id: str,
    reason: str,
) -> str:
    """Retract a disproven finding from persisted report artifacts."""
    if not str(reason or "").strip():
        return _json_err("reason is required to delete a report.")
    state = _get_report_state(ctx)
    agent_id, agent_name, role = _actor_meta(ctx)
    try:
        async with state.filing_lock():
            removed = state.delete_finding(
                report_id.strip(),
                reason.strip(),
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
            )
    except KeyError as exc:
        return _json_err(str(exc))
    return _json_ok(deleted=removed["report_id"], title=removed.get("title"))


def _primary_loc_str(item: Mapping[str, Any]) -> str | None:
    locs = item.get("code_locations") or ()
    if not locs:
        return None
    first = locs[0]
    if not isinstance(first, Mapping) or not first.get("file"):
        return None
    return f"{first.get('file')}:{first.get('start_line')}"


@function_tool
def list_reports(
    ctx: RunContextWrapper[Any],
    severity: str | None = None,
    report_type: str | None = None,
) -> str:
    """List filed findings with summary metadata (ID, title, severity, CVSS, gate status)."""
    clean_sev = clean_optional(severity)
    clean_type = clean_optional(report_type)
    items = _get_report_state(ctx).list_findings(
        severity=clean_sev,
        report_type=clean_type,
    )
    if clean_sev is None and clean_type is None and isinstance(ctx.context, dict):
        ctx.context["_last_reports_seen_ids"] = [str(item.get("report_id") or "") for item in items]
    summaries = [
        {
            "report_id": item.get("report_id"),
            "report_type": item.get("report_type", "vulnerability"),
            "title": item.get("title"),
            "severity": item.get("severity"),
            "cvss_score": item.get("cvss_score"),
            "cwe": item.get("cwe"),
            "endpoint": item.get("endpoint") or item.get("manifest_path"),
            "method": item.get("method"),
            "confidence": item.get("confidence"),
            "http_exchange_ids": list(item.get("http_exchange_ids") or []),
            "primary_location": _primary_loc_str(item),
            "gate_approved": bool(item.get("gate_approved")),
        }
        for item in items
    ]
    return _json_ok(count=len(summaries), reports=summaries)


@function_tool
def get_report(ctx: RunContextWrapper[Any], report_id: str) -> str:
    """Retrieve the complete persisted record for a single *report_id*."""
    found = _get_report_state(ctx).get_finding(report_id.strip())
    if found is None:
        return _json_err(f"Finding {report_id!r} not found.")
    return _json_ok(report=found)


def _wrap_create_vulnerability_report() -> None:
    orig_invoke = create_vulnerability_report.on_invoke_tool

    async def _guarded_invoke(ctx: ToolContext[Any], raw_input: str) -> Any:
        if "fix_after" in raw_input:
            try:
                parsed = json.loads(raw_input)
            except ValueError:
                parsed = None
            locs = parsed.get("code_locations") if isinstance(parsed, dict) else None
            if isinstance(locs, list) and any(
                isinstance(loc, dict) and str(loc.get("fix_after") or "").strip() for loc in locs
            ):
                return _json_err(
                    "File the finding first without fix_after; attach verified patches via "
                    "update_vulnerability_report only after GATE approval."
                )
        return await orig_invoke(ctx, raw_input)

    create_vulnerability_report.on_invoke_tool = _guarded_invoke


_wrap_create_vulnerability_report()

REPORTING_TOOLS = [
    create_vulnerability_report,
    create_dependency_report,
    update_vulnerability_report,
    delete_vulnerability_report,
    list_reports,
    get_report,
]

__all__ = [
    "REPORTING_TOOLS",
    "CodeLocationInput",
    "ConfidenceLevel",
    "FindingCodeLocationInput",
    "ReachabilityVerdict",
    "create_dependency_report",
    "create_vulnerability_report",
    "delete_vulnerability_report",
    "get_report",
    "list_reports",
    "update_vulnerability_report",
]
