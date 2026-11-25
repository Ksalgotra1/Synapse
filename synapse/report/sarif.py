"""GitHub Code Scanning-compliant SARIF 2.1.0 serializer for verified findings."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from synapse.report.writer import atomic_write_json


if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


SARIF_SCHEMA_URL = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
)
_SEVERITY_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_MAX_GITHUB_TAGS = 10


def _rule_id_for_finding(finding: Mapping[str, Any]) -> str:
    if finding.get("report_type") == "dependency" and finding.get("cve"):
        return f"SYNAPSE-{str(finding['cve']).upper()}"
    cwe_raw = str(finding.get("cwe") or "").strip().upper()
    match = _CWE_RE.search(cwe_raw)
    if match:
        return f"SYNAPSE-{match.group(0).upper()}"
    slug = re.sub(r"[^A-Za-z0-9]+", "-", str(finding.get("title") or "FINDING")).strip("-").upper()
    return f"SYNAPSE-{slug[:36] or 'FINDING'}"


def _rule_tags(finding: Mapping[str, Any]) -> list[str]:
    tags: list[str] = ["security"]
    cwe_raw = str(finding.get("cwe") or "")
    for match in _CWE_RE.findall(cwe_raw):
        norm = match.upper()
        if norm not in tags:
            tags.append(norm)
    report_type = str(finding.get("report_type") or "vulnerability")
    if report_type not in tags:
        tags.append(report_type)
    return tags[:_MAX_GITHUB_TAGS]


def _artifact_uri(raw: str) -> str:
    return raw.strip().replace("\\", "/").lstrip("./") or "target"


def _physical_location(loc: Mapping[str, Any]) -> dict[str, Any]:
    start = max(1, int(loc.get("start_line") or 1))
    end = max(start, int(loc.get("end_line") or start))
    region: dict[str, Any] = {"startLine": start, "endLine": end}
    snippet = str(loc.get("snippet") or "").rstrip()
    if snippet:
        region["snippet"] = {"text": snippet}
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _artifact_uri(str(loc.get("file") or ""))},
            "region": region,
        }
    }


def _fallback_location(finding: Mapping[str, Any]) -> dict[str, Any]:
    fallback = str(finding.get("manifest_path") or finding.get("endpoint") or "target")
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _artifact_uri(fallback)},
            "region": {"startLine": 1},
        }
    }


def _approved_fixes(finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    if not finding.get("gate_approved"):
        return []
    replacements_by_uri: dict[str, list[dict[str, Any]]] = {}
    fix_entries = finding.get("fix_locations") or finding.get("code_locations") or ()
    if any(isinstance(loc, Mapping) and loc.get("fix_truncated") for loc in fix_entries):
        return []
    for loc in fix_entries:
        if not isinstance(loc, Mapping):
            continue
        fix_after = str(loc.get("fix_after") or "")
        fix_before = str(loc.get("fix_before") or "")
        if not fix_after and not fix_before:
            continue
        start = max(1, int(loc.get("start_line") or 1))
        end = max(start, int(loc.get("end_line") or start))
        if loc.get("fix_mode") == "insert":
            inserted_text = (
                fix_after + ("\n" if fix_after and not fix_after.endswith("\n") else "")
            )
            replacement = {
                "deletedRegion": {
                    "startLine": start,
                    "startColumn": 1,
                    "endLine": start,
                    "endColumn": 1,
                },
                "insertedContent": {"text": inserted_text},
            }
        else:
            replacement = {
                "deletedRegion": {"startLine": start, "startColumn": 1, "endLine": end},
                "insertedContent": {"text": fix_after},
            }
        uri = _artifact_uri(str(loc.get("file") or ""))
        replacements_by_uri.setdefault(uri, []).append(replacement)
    if not replacements_by_uri:
        return []
    artifact_changes = [
        {
            "artifactLocation": {"uri": uri},
            "replacements": replacements,
        }
        for uri, replacements in replacements_by_uri.items()
    ]
    desc = str(finding.get("fix_verification") or "GATE-verified remediation patch.")
    return [{"description": {"text": desc}, "artifactChanges": artifact_changes}]


def _fingerprint(rule_id: str, uri: str, identity: str) -> str:
    raw = f"{rule_id}|{uri}|{identity}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()


def build_sarif_log(
    findings: Sequence[Mapping[str, Any]],
    *,
    tool_version: str = "0.1.0",
) -> dict[str, Any]:
    """Serialize *findings* into a GitHub Code Scanning-compatible SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        rule_id = _rule_id_for_finding(finding)
        score = float(finding.get("cvss_score") or 0.0)
        severity = str(finding.get("severity") or "info").lower()
        title = str(finding.get("title") or rule_id)
        remediation = str(finding.get("remediation_steps") or "")

        existing_rule = rules_by_id.get(rule_id)
        if existing_rule is None:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", title)[:64] or rule_id,
                "shortDescription": {"text": title[:256]},
                "help": {"text": remediation or title, "markdown": remediation or title},
                "properties": {
                    "security-severity": f"{score:.1f}",
                    "tags": _rule_tags(finding),
                },
            }
        else:
            prev_sev = float(existing_rule["properties"]["security-severity"])
            if score > prev_sev:
                existing_rule["properties"]["security-severity"] = f"{score:.1f}"

        code_locs = [
            loc for loc in (finding.get("code_locations") or []) if isinstance(loc, Mapping)
        ]
        primary_loc = _physical_location(code_locs[0]) if code_locs else _fallback_location(finding)
        related_locs = [
            {
                **_physical_location(loc),
                "id": idx,
                "message": {"text": str(loc.get("label") or f"Hop {idx}")},
            }
            for idx, loc in enumerate(code_locs[1:], 1)
        ]

        primary_phys = primary_loc["physicalLocation"]
        primary_uri = str(primary_phys["artifactLocation"]["uri"])
        method_part = str(finding.get("method") or "").strip().upper()
        surface_part = str(finding.get("cve") or finding.get("endpoint") or "").strip()
        identity = f"{method_part}|{surface_part}|{title.strip().lower()}"

        msg_text = str(finding.get("description") or title).strip()
        if finding.get("report_id"):
            msg_text = f"[{finding['report_id']}] {msg_text}"

        fp = _fingerprint(rule_id, primary_uri, identity)
        result_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SEVERITY_TO_LEVEL.get(severity, "note"),
            "message": {"text": msg_text},
            "locations": [primary_loc],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {
                "reportId": finding.get("report_id"),
                "reportType": finding.get("report_type", "vulnerability"),
                "cvssScore": score,
                "cvssVector": finding.get("cvss_vector"),
                "confidence": finding.get("confidence"),
                "httpExchangeIds": list(finding.get("http_exchange_ids") or []),
            },
        }
        if related_locs:
            result_entry["relatedLocations"] = related_locs
        fixes = _approved_fixes(finding)
        if fixes:
            result_entry["fixes"] = fixes
        results.append(result_entry)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SYNAPSE",
                        "semanticVersion": tool_version,
                        "informationUri": "https://github.com/Ksalgotra1/Synapse",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_report(
    path: Path,
    findings: Sequence[Mapping[str, Any]],
    *,
    tool_version: str = "0.1.0",
) -> Path:
    """Render *findings* and atomically persist SARIF 2.1.0 JSON to *path*."""
    atomic_write_json(path, build_sarif_log(findings, tool_version=tool_version))
    return path


__all__ = ["SARIF_SCHEMA_URL", "build_sarif_log", "write_sarif_report"]
