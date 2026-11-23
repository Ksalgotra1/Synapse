"""Hybrid reporting state, CVSS v3.1 scoring, semantic dedupe, and SARIF 2.1.0 export."""

from __future__ import annotations

from synapse.report.cvss_utils import (
    CvssBreakdown,
    SeverityLevel,
    compute_cvss31,
    score_to_severity,
)
from synapse.report.dedupe import (
    DEDUPE_SYSTEM_PROMPT,
    DedupeVerdict,
    check_deterministic_duplicate,
    check_duplicate_finding,
)
from synapse.report.sarif import SARIF_SCHEMA_URL, build_sarif_log, write_sarif_report
from synapse.report.state import (
    ReportState,
    normalize_repo_relative_path,
    resolve_run_dir,
    sanitize_workspace_mounts,
    validate_code_locations,
)
from synapse.report.writer import (
    atomic_write_json,
    atomic_write_text,
    render_executive_report,
    render_finding_markdown,
)


__all__ = [
    "DEDUPE_SYSTEM_PROMPT",
    "SARIF_SCHEMA_URL",
    "CvssBreakdown",
    "DedupeVerdict",
    "ReportState",
    "SeverityLevel",
    "atomic_write_json",
    "atomic_write_text",
    "build_sarif_log",
    "check_deterministic_duplicate",
    "check_duplicate_finding",
    "compute_cvss31",
    "normalize_repo_relative_path",
    "render_executive_report",
    "render_finding_markdown",
    "resolve_run_dir",
    "sanitize_workspace_mounts",
    "score_to_severity",
    "validate_code_locations",
    "write_sarif_report",
]
