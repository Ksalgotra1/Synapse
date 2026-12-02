"""Thread-safe mission report ledger persisting findings, GATE verdicts, and SARIF."""

from __future__ import annotations

import asyncio
import json
import re
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit, urlunsplit
from weakref import WeakKeyDictionary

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


def _scrub_url_credentials(raw_url: str) -> str:
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        return cleaned
    parts = urlsplit(cleaned)
    if parts.scheme not in ("http", "https"):
        return cleaned
    if parts.username is None and parts.password is None:
        return cleaned
    hostname = parts.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    netloc = f"{hostname}:{parts.port}" if parts.port is not None else hostname
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def sanitize_workspace_mounts(
    mounts: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Return credential-free mount metadata safe to persist inside ``run.json``."""
    sanitized: list[dict[str, Any]] = []
    for entry in mounts or ():
        subdir = str(entry.get("workspace_subdir") or "").strip()
        if not subdir:
            continue
        host_path = str(entry.get("host_source_path") or entry.get("source_path") or "").strip()
        repo_url = _scrub_url_credentials(str(entry.get("repo_url") or ""))
        source_type = str(
            entry.get("source_type") or ("repository" if repo_url else "local_code")
        ).strip()
        item: dict[str, Any] = {
            "workspace_subdir": subdir,
            "source_type": source_type,
            "read_only": bool(entry.get("read_only")),
            "protect_metadata": bool(entry.get("protect_metadata", False)),
        }
        if host_path:
            item["host_source_path"] = host_path
        if repo_url:
            item["repo_url"] = repo_url
        sanitized.append(item)
    return sanitized


def resolve_run_dir(
    run_id_or_path: str | Path,
    *,
    base_dir: Path | None = None,
) -> Path:
    """Resolve an existing SYNAPSE run directory from an ID or filesystem path."""
    raw = str(run_id_or_path or "").strip()
    if not raw:
        raise FileNotFoundError("Run identifier cannot be empty.")
    direct = Path(raw).expanduser()
    has_artifacts = (direct / "run.json").is_file() or (direct / "vulnerabilities.json").is_file()
    if direct.is_dir() and has_artifacts:
        return direct.resolve()
    runs_root = (base_dir or (Path.cwd() / "synapse_runs")).expanduser()
    named = runs_root / raw
    if named.is_dir():
        return named.resolve()
    if direct.is_dir():
        return direct.resolve()
    raise FileNotFoundError(
        f"SYNAPSE run directory not found for {raw!r} (checked direct path and {runs_root})."
    )


_SAFE_RESUME_EGRESS_KEYS: tuple[str, ...] = (
    "network_policy",
    "allow_registries",
    "allow_domains",
    "exclude_paths",
    "max_rps",
    "allow_oob",
    "enable_raw_sockets",
    "docker_network",
)
_SAFE_RESUME_TOP_KEYS: tuple[str, ...] = (
    "role",
    "single_agent",
    "skills",
    "instruction",
    "is_whitebox",
    "is_diff_scoped",
    "diff_scope",
    "model_name",
    "max_turns",
    "max_agents",
    "max_concurrency",
    "disable_dedupe",
)


def _sanitize_resume_config(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {}
    cleaned: dict[str, Any] = {}
    for key in _SAFE_RESUME_TOP_KEYS:
        if key in raw and raw[key] is not None:
            cleaned[key] = list(raw[key]) if key == "skills" else raw[key]
    rt_raw = raw.get("runtime")
    if isinstance(rt_raw, Mapping):
        rt_clean = {
            k: rt_raw[k]
            for k in _SAFE_RESUME_EGRESS_KEYS
            if k in rt_raw and rt_raw[k] is not None
        }
        if rt_clean:
            cleaned["runtime"] = rt_clean
    return cleaned


def _normalize_scan_mode(raw: Any) -> str:
    mode = str(raw or "default").strip().lower()
    if mode in ("", "quick", "standard", "deep", "default"):
        return "default"
    return mode


class ReportState:
    """Thread-safe artifact manager for findings, GATE verdicts, PRs, and reports."""

    def __init__(
        self,
        run_dir: Path | str,
        *,
        run_id: str,
        event_bus: MissionEventBus | None = None,
        targets: Sequence[Mapping[str, Any]] = (),
        workspace_mounts: Sequence[Mapping[str, Any]] = (),
        scan_mode: str = "default",
        resume_config: Mapping[str, Any] | None = None,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.event_bus = event_bus
        self.targets = [dict(t) for t in targets]
        self.workspace_mounts = sanitize_workspace_mounts(workspace_mounts)
        self.scan_mode = _normalize_scan_mode(scan_mode)

        self.vulns_dir = self.run_dir / "vulnerabilities"
        self.vulns_json_path = self.run_dir / "vulnerabilities.json"
        self.run_json_path = self.run_dir / "run.json"
        self.report_md_path = self.run_dir / "penetration_test_report.md"
        self.sarif_path = self.run_dir / "results.sarif"
        self.patches_dir = self.run_dir / "patches"
        self.gate_verdicts_path = self.run_dir / "state" / "gate_verdicts.json"
        self.gate_verdict_history_path = self.run_dir / "state" / "gate_verdict_history.json"
        self.pr_records_path = self.run_dir / "state" / "pr_records.json"

        self._lock = threading.RLock()
        self._filing_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            WeakKeyDictionary()
        )
        self._findings: list[dict[str, Any]] = []
        self._gate_verdicts: dict[str, dict[str, Any]] = {}
        self._gate_verdict_history: dict[str, list[dict[str, Any]]] = {}
        self._pr_records: dict[str, dict[str, Any]] = {}
        self._next_seq = 1
        self._created_at = datetime.now(UTC).isoformat()
        self._status = "running"
        self._executive_summary: str | None = None
        self._resume_config: dict[str, Any] = _sanitize_resume_config(resume_config)

        self._load_existing()

    @property
    def resume_config(self) -> dict[str, Any]:
        """Sanitized non-secret mission settings captured for ``--resume``."""
        with self._lock:
            return dict(self._resume_config)

    def update_resume_config(self, config: Mapping[str, Any]) -> None:
        """Persist sanitized non-secret mission launch metadata into ``run.json``."""
        sanitized = _sanitize_resume_config(config)
        if not sanitized:
            return
        with self._lock:
            self._resume_config = sanitized
            atomic_write_json(
                self.run_json_path,
                self._build_run_meta_locked(
                    status=self._status,
                    executive_summary=self._executive_summary,
                ),
            )

    def filing_lock(self) -> asyncio.Lock:
        """Return the per-event-loop async lock serializing dedupe + finding persistence."""
        loop = asyncio.get_running_loop()
        with self._lock:
            lock = self._filing_locks.get(loop)
            if lock is None:
                lock = asyncio.Lock()
                self._filing_locks[loop] = lock
            return lock

    @property
    def status(self) -> str:
        """Latest persisted mission status (``running``, ``completed``, etc.)."""
        return self._status

    @property
    def executive_summary(self) -> str | None:
        """Executive summary stored in ``run.json`` if available."""
        return self._executive_summary

    @classmethod
    def from_run_dir(
        cls,
        run_dir: Path | str,
        *,
        event_bus: MissionEventBus | None = None,
    ) -> ReportState:
        """Rehydrate a ``ReportState`` directly from an existing run directory."""
        resolved = Path(run_dir).expanduser()
        run_json = resolved / "run.json"
        vulns_json = resolved / "vulnerabilities.json"
        if not run_json.is_file() and not vulns_json.is_file():
            raise FileNotFoundError(
                f"Run directory {resolved} contains neither run.json nor vulnerabilities.json."
            )
        meta: dict[str, Any] = {}
        if run_json.is_file():
            try:
                parsed = json.loads(run_json.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    meta = parsed
            except ValueError:
                meta = {}
        raw_targets = meta.get("targets")
        raw_mounts = meta.get("workspace_mounts")
        targets_seq: list[Mapping[str, Any]] = (
            [t for t in raw_targets if isinstance(t, Mapping)]
            if isinstance(raw_targets, list)
            else []
        )
        mounts_seq: list[Mapping[str, Any]] = (
            [m for m in raw_mounts if isinstance(m, Mapping)]
            if isinstance(raw_mounts, list)
            else []
        )
        return cls(
            resolved,
            run_id=str(meta.get("run_id") or resolved.name or "run"),
            event_bus=event_bus,
            targets=targets_seq,
            workspace_mounts=mounts_seq,
            scan_mode=_normalize_scan_mode(meta.get("scan_mode")),
            resume_config=meta.get("resume_config"),
        )

    def _load_run_json_meta(self) -> None:
        if not self.run_json_path.is_file():
            return
        try:
            meta = json.loads(self.run_json_path.read_text(encoding="utf-8"))
        except ValueError:
            return
        if not isinstance(meta, dict):
            return
        raw_targets = meta.get("targets")
        if not self.targets and isinstance(raw_targets, list):
            self.targets = [dict(t) for t in raw_targets if isinstance(t, Mapping)]
        raw_mounts = meta.get("workspace_mounts")
        if not self.workspace_mounts and isinstance(raw_mounts, list):
            self.workspace_mounts = sanitize_workspace_mounts(
                [m for m in raw_mounts if isinstance(m, Mapping)]
            )
        if not self._resume_config and isinstance(meta.get("resume_config"), dict):
            self._resume_config = _sanitize_resume_config(meta["resume_config"])
        if isinstance(meta.get("created_at"), str) and meta["created_at"]:
            self._created_at = meta["created_at"]
        if isinstance(meta.get("status"), str) and meta["status"]:
            self._status = meta["status"]
        if isinstance(meta.get("executive_summary"), str):
            self._executive_summary = meta["executive_summary"]

    def _load_gate_state(self) -> None:
        if self.gate_verdicts_path.is_file():
            try:
                gv = json.loads(self.gate_verdicts_path.read_text(encoding="utf-8"))
                if isinstance(gv, dict):
                    self._gate_verdicts = gv
            except ValueError:
                self._gate_verdicts = {}

        if self.gate_verdict_history_path.is_file():
            try:
                gvh = json.loads(self.gate_verdict_history_path.read_text(encoding="utf-8"))
                if isinstance(gvh, dict):
                    self._gate_verdict_history = {
                        str(rid): [dict(entry) for entry in entries if isinstance(entry, dict)]
                        for rid, entries in gvh.items()
                        if isinstance(entries, list)
                    }
            except ValueError:
                self._gate_verdict_history = {}
        for rid, latest in self._gate_verdicts.items():
            if isinstance(latest, dict) and not self._gate_verdict_history.get(rid):
                self._gate_verdict_history[rid] = [dict(latest)]

    def _load_existing(self) -> None:
        self._load_run_json_meta()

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

        self._load_gate_state()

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

    def _persist_findings_locked(self, *, status: str | None = None) -> None:
        resolved_status = status or self._status
        atomic_write_json(self.vulns_json_path, self._findings)
        write_sarif_report(self.sarif_path, self._findings)
        for item in self._findings:
            rid = str(item["report_id"])
            atomic_write_text(self.vulns_dir / f"{rid}.md", render_finding_markdown(item))
        atomic_write_json(
            self.run_json_path,
            self._build_run_meta_locked(
                status=resolved_status,
                executive_summary=self._executive_summary,
            ),
        )

    def _build_run_meta_locked(
        self,
        *,
        status: str | None = None,
        executive_summary: str | None = None,
    ) -> dict[str, Any]:
        counts = self.severity_counts()
        resolved_summary = (
            executive_summary if executive_summary is not None else self._executive_summary
        )
        meta: dict[str, Any] = {
            "run_id": self.run_id,
            "scan_mode": self.scan_mode,
            "status": status or self._status,
            "created_at": self._created_at,
            "updated_at": datetime.now(UTC).isoformat(),
            "targets": self.targets,
            "workspace_mounts": self.workspace_mounts,
            "findings_count": len(self._findings),
            "severity_counts": counts,
        }
        if resolved_summary is not None:
            meta["executive_summary"] = resolved_summary
        if self._resume_config:
            meta["resume_config"] = dict(self._resume_config)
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
            has_verified_fix = (
                _has_fix_after(target.get("fix_locations") or ())
                or _has_fix_after(target.get("code_locations") or ())
                or bool(str(target.get("diff_sha256") or target.get("patch_path") or "").strip())
            )
            if has_verified_fix and self.has_gate_approval(report_id):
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
            self._gate_verdict_history.setdefault(report_id, []).append(dict(verdict))
            atomic_write_json(self.gate_verdict_history_path, self._gate_verdict_history)
            if decision == "withhold":
                stale_finding_keys = (
                    "diff_sha256",
                    "patch_path",
                    "fix_locations",
                    "fix_verification",
                    "fix_pr_title",
                    "fix_pr_body",
                )
                target = next((f for f in self._findings if f.get("report_id") == report_id), None)
                has_code_fix_hunks = bool(
                    target is not None
                    and any(
                        isinstance(loc, dict) and ("fix_before" in loc or "fix_after" in loc)
                        for loc in (target.get("code_locations") or ())
                    )
                )
                if target is not None and (
                    target.get("gate_approved")
                    or any(k in target for k in stale_finding_keys)
                    or has_code_fix_hunks
                ):
                    target["gate_approved"] = False
                    for stale_key in stale_finding_keys:
                        target.pop(stale_key, None)
                    for loc in target.get("code_locations") or ():
                        if isinstance(loc, dict):
                            loc.pop("fix_before", None)
                            loc.pop("fix_after", None)
                    target["updated_at"] = datetime.now(UTC).isoformat()
                    self._persist_findings_locked()
                if report_id and Path(report_id).name == report_id and report_id not in (".", ".."):
                    (self.patches_dir / f"{report_id}.patch").unlink(missing_ok=True)
                    (self.patches_dir / f"{report_id}.json").unlink(missing_ok=True)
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

    def get_gate_verdict_history(self, report_id: str) -> list[dict[str, Any]]:
        """Return chronological append-only GATE verdict history for *report_id*."""
        with self._lock:
            return [dict(item) for item in self._gate_verdict_history.get(report_id, ())]

    def has_gate_approval(self, report_id: str) -> bool:
        """Return True strictly when *report_id* holds a GATE ``approve`` verdict."""
        with self._lock:
            verdict = self._gate_verdicts.get(report_id)
            return bool(verdict and verdict.get("decision") == "approve")

    def list_gate_verdicts(self) -> dict[str, dict[str, Any]]:
        """Return shallow copies of all persisted GATE verdicts keyed by ``report_id``."""
        with self._lock:
            return {rid: dict(verdict) for rid, verdict in self._gate_verdicts.items()}

    def get_pr_record(self, report_id: str) -> dict[str, Any] | None:
        """Return latest persisted PR staging/publication status for *report_id*."""
        with self._lock:
            found = self._pr_records.get(report_id)
            return dict(found) if found is not None else None

    def list_pr_records(self) -> dict[str, dict[str, Any]]:
        """Return shallow copies of all persisted PR records keyed by ``report_id``."""
        with self._lock:
            return {rid: dict(rec) for rid, rec in self._pr_records.items()}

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
            self._status = status
            self._executive_summary = executive_summary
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
    "resolve_run_dir",
    "sanitize_workspace_mounts",
    "validate_code_locations",
]
