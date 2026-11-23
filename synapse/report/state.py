"""Thread-safe mission report ledger persisting findings, GATE verdicts, and SARIF."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from synapse.report.sarif import write_sarif_report
from synapse.report.writer import (
    atomic_write_json,
    atomic_write_text,
    render_executive_report,
    render_finding_markdown,
)


if TYPE_CHECKING:
    from collections.abc import Sequence

    from synapse.server.events import MissionEventBus


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def normalize_repo_relative_path(raw: str) -> str:
    """Validate and normalize a repository-relative path, rejecting traversal or absolutes."""
    cleaned = str(raw or "").strip().replace("\\", "/")
    if not cleaned:
        raise ValueError("Path cannot be empty.")
    if "\x00" in cleaned:
        raise ValueError(f"Path contains null byte: {raw!r}")
    if cleaned.startswith("/") or _WINDOWS_DRIVE_RE.match(cleaned):
        raise ValueError(f"Path must be repository-relative, not absolute: {raw!r}")
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise ValueError(f"Invalid repository-relative path (no '..' allowed): {raw!r}")
    return "/".join(parts)


def validate_code_locations(
    raw_locations: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Validate normalized repository-relative code location objects."""
    if not raw_locations:
        return []
    validated: list[dict[str, Any]] = []
    for idx, loc in enumerate(raw_locations):
        if not isinstance(loc, Mapping):
            raise TypeError(f"code_locations[{idx}] must be an object.")
        rel_file = normalize_repo_relative_path(str(loc.get("file") or ""))
        try:
            start_line = int(loc.get("start_line") or 0)
            end_line = int(loc.get("end_line") or start_line)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"code_locations[{idx}] invalid line numbers: {exc}") from exc
        if start_line < 1 or end_line < start_line:
            raise ValueError(
                f"code_locations[{idx}] requires 1 <= start_line <= end_line "
                f"(got {start_line}..{end_line})."
            )
        entry: dict[str, Any] = {
            "file": rel_file,
            "start_line": start_line,
            "end_line": end_line,
        }
        for opt_key in ("snippet", "label", "fix_before", "fix_after"):
            raw_val = loc.get(opt_key)
            if raw_val is not None and str(raw_val) != "":
                entry[opt_key] = str(raw_val)
        validated.append(entry)
    return validated


def _has_fix_after(locations: Sequence[Mapping[str, Any]]) -> bool:
    return any(str(loc.get("fix_after") or "").strip() for loc in locations)


class ReportState:
    """Thread-safe artifact manager for findings, GATE verdicts, PRs, and reports."""

    def __init__(
        self,
        run_dir: Path | str,
        *,
        run_id: str,
        event_bus: MissionEventBus | None = None,
        targets: Sequence[Mapping[str, Any]] = (),
        scan_mode: str = "standard",
    ) -> None:
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.event_bus = event_bus
        self.targets = [dict(t) for t in targets]
        self.scan_mode = scan_mode

        self.vulns_dir = self.run_dir / "vulnerabilities"
        self.vulns_json_path = self.run_dir / "vulnerabilities.json"
        self.run_json_path = self.run_dir / "run.json"
        self.report_md_path = self.run_dir / "penetration_test_report.md"
        self.sarif_path = self.run_dir / "results.sarif"
        self.gate_verdicts_path = self.run_dir / "state" / "gate_verdicts.json"
        self.pr_records_path = self.run_dir / "state" / "pr_records.json"

        self._lock = threading.RLock()
        self._findings: list[dict[str, Any]] = []
        self._gate_verdicts: dict[str, dict[str, Any]] = {}
        self._pr_records: dict[str, dict[str, Any]] = {}
        self._next_seq = 1
        self._created_at = datetime.now(UTC).isoformat()

        self._load_existing()

    def _load_existing(self) -> None:
        if self.vulns_json_path.is_file():
            try:
                parsed = json.loads(self.vulns_json_path.read_text(encoding="utf-8"))
                if isinstance(parsed, list):
                    self._findings = [item for item in parsed if isinstance(item, dict)]
            except ValueError:
                self._findings = []
        for item in self._findings:
            rid = str(item.get("report_id") or "")
            if rid.startswith("vuln-") and rid[5:].isdigit():
                self._next_seq = max(self._next_seq, int(rid[5:]) + 1)

        if self.gate_verdicts_path.is_file():
            try:
                gv = json.loads(self.gate_verdicts_path.read_text(encoding="utf-8"))
                if isinstance(gv, dict):
                    self._gate_verdicts = gv
            except ValueError:
                self._gate_verdicts = {}

        if self.pr_records_path.is_file():
            try:
                pr = json.loads(self.pr_records_path.read_text(encoding="utf-8"))
                if isinstance(pr, dict):
                    self._pr_records = pr
            except ValueError:
                self._pr_records = {}

    def _emit(
        self,
        event_type: Literal[
            "finding_reported",
            "finding_updated",
            "finding_deleted",
            "gate_verdict",
            "pr_status",
        ],
        *,
        agent_id: str,
        agent_name: str,
        role: str,
        data: dict[str, Any],
    ) -> None:
        if self.event_bus is not None:
            self.event_bus.emit(
                event_type,
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
                data=data,
            )

    def _persist_findings_locked(self, *, status: str = "running") -> None:
        atomic_write_json(self.vulns_json_path, self._findings)
        write_sarif_report(self.sarif_path, self._findings)
        for item in self._findings:
            rid = str(item["report_id"])
            atomic_write_text(self.vulns_dir / f"{rid}.md", render_finding_markdown(item))
        atomic_write_json(self.run_json_path, self._build_run_meta_locked(status=status))

    def _build_run_meta_locked(
        self,
        *,
        status: str = "running",
        executive_summary: str | None = None,
    ) -> dict[str, Any]:
        counts = self.severity_counts()
        meta: dict[str, Any] = {
            "run_id": self.run_id,
            "scan_mode": self.scan_mode,
            "status": status,
            "created_at": self._created_at,
            "updated_at": datetime.now(UTC).isoformat(),
            "targets": self.targets,
            "findings_count": len(self._findings),
            "severity_counts": counts,
        }
        if executive_summary is not None:
            meta["executive_summary"] = executive_summary
        return meta

    def severity_counts(self) -> dict[str, int]:
        """Return counts per canonical severity level."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        with self._lock:
            for item in self._findings:
                sev = str(item.get("severity") or "info").lower()
                if sev in counts:
                    counts[sev] += 1
        return counts

    def add_finding(
        self,
        record: dict[str, Any],
        *,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        """Persist a new validated finding, assign ``vuln-XXXX``, and emit event."""
        with self._lock:
            report_id = f"vuln-{self._next_seq:04d}"
            self._next_seq += 1
            now = datetime.now(UTC).isoformat()
            stored = {
                **record,
                "report_id": report_id,
                "reported_by": {
                    "agent_id": agent_id,
                    "agent_name": agent_name,
                    "role": role,
                },
                "created_at": now,
                "updated_at": now,
                "gate_approved": False,
            }
            self._findings.append(stored)
            self._persist_findings_locked()
            event_data = {
                "report_id": report_id,
                "title": stored.get("title"),
                "severity": stored.get("severity"),
                "cvss_score": stored.get("cvss_score"),
                "cvss_vector": stored.get("cvss_vector"),
                "cwe": stored.get("cwe"),
                "report_type": stored.get("report_type", "vulnerability"),
                "endpoint": stored.get("endpoint") or stored.get("manifest_path"),
                "http_exchange_ids": list(stored.get("http_exchange_ids") or []),
                "code_locations": list(stored.get("code_locations") or []),
                "confidence": stored.get("confidence"),
            }
        self._emit(
            "finding_reported",
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
            data=event_data,
        )
        return dict(stored)

    def update_finding(
        self,
        report_id: str,
        patch: Mapping[str, Any],
        *,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        """Update an existing finding by *report_id* and regenerate artifacts."""
        with self._lock:
            target = next((f for f in self._findings if f.get("report_id") == report_id), None)
            if target is None:
                raise KeyError(f"Finding {report_id!r} not found.")
            prev_severity = str(target.get("severity") or "info").lower()
            for key, value in patch.items():
                if value is not None:
                    target[key] = value
            if _has_fix_after(target.get("code_locations") or ()) and self.has_gate_approval(
                report_id
            ):
                target["gate_approved"] = True
            target["updated_at"] = datetime.now(UTC).isoformat()
            self._persist_findings_locked()
            snapshot = dict(target)
        self._emit(
            "finding_updated",
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
            data={
                "report_id": report_id,
                "title": snapshot.get("title"),
                "previous_severity": prev_severity,
                "severity": snapshot.get("severity"),
                "cvss_score": snapshot.get("cvss_score"),
                "gate_approved": bool(snapshot.get("gate_approved")),
            },
        )
        return snapshot

    def delete_finding(
        self,
        report_id: str,
        reason: str,
        *,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> dict[str, Any]:
        """Retract a disproven finding from disk and emit ``finding_deleted``."""
        with self._lock:
            idx = next(
                (i for i, f in enumerate(self._findings) if f.get("report_id") == report_id),
                None,
            )
            if idx is None:
                raise KeyError(f"Finding {report_id!r} not found.")
            removed = self._findings.pop(idx)
            md_path = self.vulns_dir / f"{report_id}.md"
            if md_path.exists():
                md_path.unlink(missing_ok=True)
            self._persist_findings_locked()
        self._emit(
            "finding_deleted",
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
            data={
                "report_id": report_id,
                "title": removed.get("title"),
                "severity": removed.get("severity"),
                "reason": reason,
            },
        )
        return dict(removed)

    def get_finding(self, report_id: str) -> dict[str, Any] | None:
        """Return a deep copy of *report_id* or ``None``."""
        with self._lock:
            found = next((f for f in self._findings if f.get("report_id") == report_id), None)
            return dict(found) if found is not None else None

    def list_findings(
        self,
        *,
        severity: str | None = None,
        report_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """List stored findings filtered optionally by *severity* or *report_type*."""
        with self._lock:
            items = list(self._findings)
        if severity:
            target_sev = severity.strip().lower()
            items = [f for f in items if str(f.get("severity") or "").lower() == target_sev]
        if report_type:
            target_type = report_type.strip().lower()
            items = [f for f in items if str(f.get("report_type") or "").lower() == target_type]
        return [dict(item) for item in items]

    def record_gate_verdict(
        self,
        report_id: str,
        *,
        decision: Literal["approve", "withhold"],
        diff_sha256: str,
        reason: str,
        scope: str = "",
        reviewer_agent_id: str = "gate",
        reviewer_agent_name: str = "GATE",
    ) -> dict[str, Any]:
        """Persist an independent GATE review decision and emit ``gate_verdict``."""
        verdict = {
            "report_id": report_id,
            "decision": decision,
            "diff_sha256": diff_sha256,
            "reason": reason,
            "scope": scope,
            "reviewer_agent_id": reviewer_agent_id,
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        with self._lock:
            self._gate_verdicts[report_id] = verdict
            atomic_write_json(self.gate_verdicts_path, self._gate_verdicts)
        self._emit(
            "gate_verdict",
            agent_id=reviewer_agent_id,
            agent_name=reviewer_agent_name,
            role="GATE",
            data=verdict,
        )
        return dict(verdict)

    def get_gate_verdict(self, report_id: str) -> dict[str, Any] | None:
        """Return latest GATE verdict for *report_id* if recorded."""
        with self._lock:
            found = self._gate_verdicts.get(report_id)
            return dict(found) if found is not None else None

    def has_gate_approval(self, report_id: str) -> bool:
        """Return True strictly when *report_id* holds a GATE ``approve`` verdict."""
        with self._lock:
            verdict = self._gate_verdicts.get(report_id)
            return bool(verdict and verdict.get("decision") == "approve")

    def record_pr_status(self, report_id: str, record: Mapping[str, Any]) -> dict[str, Any]:
        """Persist per-finding PR generation/publication state."""
        payload = {"report_id": report_id, **record, "updated_at": datetime.now(UTC).isoformat()}
        with self._lock:
            self._pr_records[report_id] = payload
            atomic_write_json(self.pr_records_path, self._pr_records)
        self._emit(
            "pr_status",
            agent_id="remediation",
            agent_name="PR Publisher",
            role="MEND",
            data=payload,
        )
        return dict(payload)

    def write_final_report(
        self,
        *,
        executive_summary: str,
        threat_models: Mapping[str, Any] | None = None,
        coverage_entries: Sequence[Mapping[str, Any]] = (),
        status: str = "completed",
    ) -> tuple[Path, Path]:
        """Write final ``penetration_test_report.md``, ``results.sarif``, and ``run.json``."""
        with self._lock:
            meta = self._build_run_meta_locked(
                status=status,
                executive_summary=executive_summary,
            )
            atomic_write_json(self.run_json_path, meta)
            atomic_write_json(self.vulns_json_path, self._findings)
            write_sarif_report(self.sarif_path, self._findings)
            md_text = render_executive_report(
                run_meta=meta,
                findings=self._findings,
                threat_models=threat_models or {},
                coverage_entries=coverage_entries,
                executive_summary=executive_summary,
            )
            atomic_write_text(self.report_md_path, md_text)
        return self.report_md_path, self.sarif_path


__all__ = [
    "ReportState",
    "normalize_repo_relative_path",
    "validate_code_locations",
]
