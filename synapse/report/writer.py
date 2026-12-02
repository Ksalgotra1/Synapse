"""Atomic JSON/Markdown persistence and executive security report rendering."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


def atomic_write_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 *text* to *path* using a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp_path.write_text(text, encoding="utf-8")
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def atomic_write_json(path: Path, data: Any) -> None:
    """Serialize *data* cleanly as formatted JSON and atomically replace *path*."""
    payload = json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"
    atomic_write_text(path, payload)


def _render_code_locations(
    locations: Sequence[Mapping[str, Any]],
    *,
    heading: str = "Code Locations",
    allow_verified_fix: bool = False,
) -> list[str]:
    if not locations:
        return []
    lines = [f"## {heading}", ""]
    for idx, loc in enumerate(locations, 1):
        label = str(loc.get("label") or f"Location {idx}")
        file_path = str(loc.get("file") or "")
        start_line = loc.get("start_line", 1)
        end_line = loc.get("end_line", start_line)
        lines.append(f"### {idx}. {label} (`{file_path}:{start_line}-{end_line}`)")
        lines.append("")
        snippet = str(loc.get("snippet") or "").rstrip()
        if snippet:
            lines.extend(["```", snippet, "```", ""])
        if allow_verified_fix:
            fix_before = str(loc.get("fix_before") or "").rstrip()
            fix_after = str(loc.get("fix_after") or "").rstrip()
            if fix_before or fix_after:
                lines.extend(["**Verified Fix:**", "", "```diff"])
                lines.extend(f"- {b_line}" for b_line in fix_before.splitlines())
                lines.extend(f"+ {a_line}" for a_line in fix_after.splitlines())
                lines.extend(["```", ""])
    return lines


def render_finding_markdown(finding: Mapping[str, Any]) -> str:
    """Render a standalone Markdown finding document for ``vuln-XXXX.md``."""
    rid = str(finding.get("report_id") or "vuln-0000")
    title = str(finding.get("title") or "Untitled Finding")
    severity = str(finding.get("severity") or "info").upper()
    score = finding.get("cvss_score", 0.0)
    vector = str(finding.get("cvss_vector") or "")
    report_type = str(finding.get("report_type") or "vulnerability")

    lines = [f"# {rid}: {title}", "", "| Field | Value |", "| :--- | :--- |"]
    lines.append(f"| **Type** | `{report_type}` |")
    lines.append(f"| **Severity** | **{severity}** (CVSS `{score}`) |")
    if vector:
        lines.append(f"| **CVSS Vector** | `{vector}` |")
    if finding.get("cwe"):
        lines.append(f"| **CWE** | `{finding['cwe']}` |")
    if finding.get("confidence"):
        lines.append(f"| **Confidence** | `{finding['confidence']}` |")

    if report_type == "dependency":
        lines.append(f"| **CVE** | `{finding.get('cve', '')}` |")
        ecosystem = finding.get("ecosystem") or finding.get("package_ecosystem", "")
        lines.append(
            f"| **Package** | `{finding.get('package_name', '')}@"
            f"{finding.get('installed_version', '')}` (`{ecosystem}`) |"
        )
        lines.append(f"| **Manifest** | `{finding.get('manifest_path', '')}` |")
        lines.append(f"| **Fixed Version** | `{finding.get('fixed_version') or 'none'}` |")
        lines.append(f"| **Reachability** | `{finding.get('reachability', '')}` |")
        lines.append(f"| **Advisory CVSS** | `{finding.get('advisory_cvss', '')}` |")
        if finding.get("introduced_by"):
            lines.append(f"| **Introduced By** | `{finding['introduced_by']}` |")
        if finding.get("dependency_path"):
            lines.append(f"| **Dependency Path** | `{finding['dependency_path']}` |")
    else:
        if finding.get("endpoint"):
            method = str(finding.get("method") or "").strip()
            ep = f"{method} {finding['endpoint']}".strip()
            lines.append(f"| **Endpoint** | `{ep}` |")
        ex_ids = finding.get("http_exchange_ids") or []
        if ex_ids:
            lines.append(f"| **Caido Request IDs** | `{', '.join(str(x) for x in ex_ids)}` |")

    lines.append("")
    sections = [
        ("Description", finding.get("description")),
        ("Technical Analysis", finding.get("technical_analysis")),
        ("Impact", finding.get("impact")),
        ("Proof of Concept", finding.get("poc_description")),
        ("Reachability Evidence", finding.get("reachability_evidence")),
        ("Contextual CVSS Reasoning", finding.get("contextual_cvss_reasoning")),
        ("Counterevidence", finding.get("counterevidence")),
        ("Confidence Rationale", finding.get("confidence_rationale")),
        ("Severity Change Conditions", finding.get("severity_change_conditions")),
        ("Assumptions", finding.get("assumptions")),
        ("Remediation Steps", finding.get("remediation_steps")),
        ("Fix Verification", finding.get("fix_verification")),
    ]
    for heading, value in sections:
        text = str(value or "").strip()
        if text:
            lines.extend([f"## {heading}", "", text, ""])

    poc_script = str(finding.get("poc_script_code") or "").rstrip()
    if poc_script:
        lines.extend(["### PoC Script / Command", "", "```", poc_script, "```", ""])

    gate_approved = bool(finding.get("gate_approved"))
    lines.extend(
        _render_code_locations(
            finding.get("code_locations") or (),
            allow_verified_fix=gate_approved,
        )
    )
    lines.extend(
        _render_code_locations(
            finding.get("fix_locations") or (),
            heading="Verified Patch Hunks",
            allow_verified_fix=gate_approved,
        )
    )
    return "\n".join(lines).rstrip() + "\n"


def _render_coverage_sections(coverage_entries: Sequence[Mapping[str, Any]]) -> list[str]:
    if not coverage_entries:
        return []
    lines = [
        "## Coverage Ledger",
        "",
        "| ID | Surface | Class | Outcome | Agent | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    safe_rows: list[Mapping[str, Any]] = []
    for cov in coverage_entries:
        ev_preview = str(cov.get("evidence") or "").replace("\n", " ")[:120]
        cov_class = cov.get("category") or cov.get("vulnerability_class") or ""
        outcome = str(cov.get("outcome") or "")
        actor = cov.get("updated_by") or cov.get("created_by")
        cov_agent = (
            (actor.get("agent_name") if isinstance(actor, Mapping) else None)
            or cov.get("agent_name")
            or ""
        )
        lines.append(
            f"| `{cov.get('coverage_id', '')}` | `{cov.get('surface', '')}` | "
            f"`{cov_class}` | `{outcome}` | "
            f"{cov_agent} | {ev_preview} |"
        )
        if outcome in ("ruled_out", "no_issue_found"):
            safe_rows.append(cov)
    lines.append("")
    if safe_rows:
        lines.extend(
            [
                "## Tested and Confirmed Safe",
                "",
                "| Vulnerability Class / Surface | Outcome | Controls & Negative Proof |",
                "| :--- | :--- | :--- |",
            ]
        )
        for cov in safe_rows:
            ev_preview = str(cov.get("evidence") or "").replace("\n", " ")[:180]
            surface_label = cov.get("surface") or cov.get("category") or ""
            lines.append(
                f"| `{surface_label}` | `{cov.get('outcome', '')}` | {ev_preview} |"
            )
        lines.append("")
    return lines


def render_executive_report(
    *,
    run_meta: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    threat_models: Mapping[str, Any],
    coverage_entries: Sequence[Mapping[str, Any]],
    executive_summary: str,
) -> str:
    """Render consolidated ``penetration_test_report.md`` for a scan run."""
    run_id = str(run_meta.get("run_id") or "synapse-run")
    counts = dict(run_meta.get("severity_counts") or {})
    lines = [
        f"# SYNAPSE Security Assessment Report — `{run_id}`",
        "",
        f"- **Status:** `{run_meta.get('status', 'completed')}`",
        f"- **Scan Mode:** `{run_meta.get('scan_mode', 'default')}`",
        f"- **Total Findings:** `{len(findings)}`",
        "",
        "## Executive Summary",
        "",
        executive_summary.strip() or "Assessment completed.",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
    ]
    lines.extend(
        f"| {sev.upper()} | {int(counts.get(sev, 0))} |"
        for sev in ("critical", "high", "medium", "low", "info")
    )
    lines.append("")

    if threat_models:
        lines.extend(["## Threat Models", ""])
        for target_key, entry in sorted(threat_models.items()):
            body = str(entry.get("content") or "").strip()
            lines.append(f"### Target: `{target_key}` (rev {entry.get('revision', 1)})")
            lines.extend(["", body or "_No canonical body recorded._", ""])
            amendments = entry.get("amendments") or []
            if amendments:
                lines.append("#### Unfolded Amendments")
                lines.append("")
                for am in amendments:
                    author = (
                        am.get("author_agent_name")
                        or am.get("agent_name")
                        or am.get("author_agent_id")
                        or am.get("agent_id")
                        or "agent"
                    )
                    lines.append(f"- **{author}**: {am.get('addendum', '')}")
                lines.append("")

    lines.extend(_render_coverage_sections(coverage_entries))

    vuln_list = [f for f in findings if f.get("report_type") != "dependency"]
    dep_list = [f for f in findings if f.get("report_type") == "dependency"]

    lines.extend(["## Vulnerability Findings", ""])
    if not vuln_list:
        lines.extend(["No vulnerability findings recorded.", ""])
    else:
        lines.extend(
            [
                "| ID | Severity | CVSS | Title | Surface | Confidence | Verified Fix |",
                "| :--- | :--- | ---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in vuln_list:
            fix_badge = "approved" if item.get("gate_approved") else "no"
            surface = item.get("endpoint") or (
                (item.get("code_locations") or [{}])[0].get("file", "")
            )
            lines.append(
                f"| `{item.get('report_id')}` | **{str(item.get('severity', '')).upper()}** | "
                f"{item.get('cvss_score', 0.0)} | {item.get('title', '')} | "
                f"`{surface}` | `{item.get('confidence', '')}` | `{fix_badge}` |"
            )
        lines.append("")

    if dep_list:
        lines.extend(
            [
                "## Dependency CVE Findings",
                "",
                "| ID | CVE | Package | Severity | CVSS | Reachability | Manifest |",
                "| :--- | :--- | :--- | :--- | ---: | :--- | :--- |",
            ]
        )
        for dep in dep_list:
            pkg = f"{dep.get('package_name', '')}@{dep.get('installed_version', '')}"
            lines.append(
                f"| `{dep.get('report_id')}` | `{dep.get('cve', '')}` | `{pkg}` | "
                f"**{str(dep.get('severity', '')).upper()}** | {dep.get('cvss_score', 0.0)} | "
                f"`{dep.get('reachability', '')}` | `{dep.get('manifest_path', '')}` |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


__all__ = [
    "atomic_write_json",
    "atomic_write_text",
    "render_executive_report",
    "render_finding_markdown",
]
