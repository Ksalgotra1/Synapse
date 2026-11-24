"""Async mission lifecycle registry, live steering, remediation, and report queries."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import shutil
import tempfile
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from synapse.config.loader import load_settings
from synapse.core.hooks import MissionBudgetController
from synapse.core.mission_handle import LiveMissionHandle
from synapse.core.mission_setup import (
    PreparedMissionTargets,
    classify_targets,
    cleanup_run_staging,
    load_disk_agents,
    prepare_mission_targets,
    remount_sources_for_cold_run,
    resolve_token_for_repo_url,
)
from synapse.core.runner import ScanRunResult, run_synapse_scan
from synapse.llm.request_log import TokenCostLedger, summarize_request_log
from synapse.remediation.github_pr import (
    PRPublishResult,
    PRStageResult,
    publish_github_pr,
    stage_fix_branch_and_proposal,
)
from synapse.remediation.pipeline import RemediationResult, remediate_finding
from synapse.report.state import ReportState
from synapse.runtime import session_manager
from synapse.server.events import MissionEventBus
from synapse.server.schemas import (
    BlackboardResponse,
    BudgetUpdateRequest,
    CreateMissionRequest,
    CreatePRRequest,
    CreatePRResponse,
    FindingDetailResponse,
    FindingsListResponse,
    LedgerSummary,
    MissionBudgetStatusResponse,
    MissionDetailResponse,
    MissionSummaryResponse,
    RemediateAttemptSummary,
    RemediateFindingRequest,
    RemediateFindingResponse,
    ResumeMissionRequest,
    SteerAgentRequest,
    SteerAgentResponse,
)
from synapse.skills import RoleType, validate_requested_skills
from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
from synapse.tools.threat_model import ThreatModelStore


if TYPE_CHECKING:
    from agents.models.interface import ModelProvider

    from synapse.config.settings import Settings


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SessionProvisioner = Callable[..., Awaitable[dict[str, Any]]]
SessionCleaner = Callable[[str], Awaitable[None]]


def validate_safe_identifier(raw_id: str, *, label: str = "identifier") -> str:
    """Validate an ID contains only path-safe identifier characters."""
    cleaned = str(raw_id or "").strip()
    if not cleaned or cleaned in (".", "..") or not _SAFE_ID_RE.match(cleaned):
        raise ValueError(f"Invalid {label} {raw_id!r}.")
    return cleaned


@dataclass
class ManagedMission:
    """In-memory handle tracking an active HTTP-managed SYNAPSE mission."""

    mission_id: str
    run_dir: Path
    bus: MissionEventBus
    handle: LiveMissionHandle
    task: asyncio.Task[None] | None = None
    active: bool = True
    error: str | None = None
    remediation_tasks: set[asyncio.Task[Any]] = field(default_factory=set)


_POLICY_STRICTNESS: dict[str, int] = {"open": 0, "scoped": 1, "offline": 2}


def _validate_host_workspace_path(path_str: str, cfg: Settings, *, label: str) -> Path:
    """Enforce server workspace-root containment when running under ``synapse serve``."""
    candidate = Path(path_str).expanduser().resolve()
    roots = [
        Path(raw).expanduser().resolve()
        for raw in (cfg.server.allowed_workspace_roots or ())
        if str(raw).strip()
    ]
    if roots:
        if not any(candidate.is_relative_to(root) for root in roots):
            raise PermissionError(
                f"Host {label} path {candidate} is outside configured allowed_workspace_roots."
            )
        return candidate
    if cfg.server.enforce_workspace_roots:
        raise PermissionError(
            f"Host filesystem {label} paths are disabled on this server; "
            "configure SYNAPSE_SERVER_ALLOWED_WORKSPACE_ROOTS or --allow-workspace-root."
        )
    return candidate


def _apply_monotonic_policy(
    cfg: Settings,
    req: CreateMissionRequest,
    rt_updates: dict[str, Any],
) -> None:
    if req.network_policy is not None:
        base_rank = _POLICY_STRICTNESS[cfg.runtime.network_policy]
        req_rank = _POLICY_STRICTNESS[req.network_policy]
        if req_rank < base_rank:
            raise PermissionError(
                f"Cannot loosen server network_policy from {cfg.runtime.network_policy!r} "
                f"to {req.network_policy!r} via HTTP API."
            )
        rt_updates["network_policy"] = req.network_policy
    if req.allow_registries is not None:
        if req.allow_registries and not cfg.runtime.allow_registries:
            raise PermissionError("Cannot enable allow_registries when disabled by server policy.")
        rt_updates["allow_registries"] = req.allow_registries
    if req.allow_oob is not None:
        if req.allow_oob and not cfg.runtime.allow_oob:
            raise PermissionError("Cannot enable allow_oob when disabled by server policy.")
        rt_updates["allow_oob"] = req.allow_oob
    if req.allow_domains:
        if cfg.runtime.network_policy != "open":
            raise PermissionError(
                "Cannot expand allow_domains via HTTP API when server network_policy != 'open'."
            )
        rt_updates["allow_domains"] = list(
            dict.fromkeys([*cfg.runtime.allow_domains, *req.allow_domains])
        )


class MissionManager:
    """Stateful coordinator backing ``synapse serve`` REST and SSE endpoints."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        runs_root: Path | str | None = None,
        provider: ModelProvider | None = None,
        session_provisioner: SessionProvisioner | None = None,
        session_cleaner: SessionCleaner | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        default_root = Path.cwd() / "synapse_runs"
        configured_root = runs_root or self.settings.server.runs_dir or default_root
        self.runs_root = Path(configured_root).expanduser().resolve()
        self.runs_root.mkdir(parents=True, exist_ok=True)
        self._provider = provider
        self._session_provisioner: SessionProvisioner = (
            session_provisioner or session_manager.create_or_reuse
        )
        self._session_cleaner: SessionCleaner = session_cleaner or session_manager.cleanup

        self._missions: dict[str, ManagedMission] = {}
        self._remediation_locks: dict[str, asyncio.Lock] = {}
        self._remediation_buses: dict[str, MissionEventBus] = {}
        self._remediation_tasks: set[asyncio.Task[Any]] = set()
        self._active_session_ids: set[str] = set()

    @property
    def active_missions_count(self) -> int:
        """Count currently running HTTP-managed missions."""
        return sum(1 for item in self._missions.values() if item.active)

    def resolve_mission_dir(self, mission_id: str) -> Path:
        """Resolve *mission_id* safely inside ``self.runs_root`` or raise FileNotFoundError."""
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        root = self.runs_root.resolve()
        candidate = (root / safe_id).resolve()
        if not candidate.is_relative_to(root) or candidate == root:
            raise ValueError(f"Mission path escapes runs directory: {mission_id!r}.")
        live = self._missions.get(safe_id)
        if live is not None:
            return live.run_dir
        has_marker = any(
            (candidate / marker).is_file()
            for marker in ("run.json", "vulnerabilities.json", "events.jsonl")
        )
        if candidate.is_dir() and has_marker:
            return candidate
        raise FileNotFoundError(f"Mission {mission_id!r} not found under {root}.")

    @staticmethod
    def _mission_llm_updates(
        model_override: str | None,
        req: CreateMissionRequest | None,
    ) -> dict[str, Any]:
        updates: dict[str, Any] = {}
        if model_override:
            updates["model"] = model_override
        if req is None:
            return updates
        if req.max_budget_usd is not None:
            updates["max_budget_usd"] = req.max_budget_usd
        if req.budget_policy is not None:
            updates["budget_policy"] = req.budget_policy
        return updates

    @staticmethod
    def _mission_runtime_updates(cfg: Settings, req: CreateMissionRequest | None) -> dict[str, Any]:
        if req is None:
            return {}
        rt_updates: dict[str, Any] = {}
        _apply_monotonic_policy(cfg, req, rt_updates)
        if req.max_rps is not None:
            rt_updates["max_rps"] = (
                min(float(cfg.runtime.max_rps), float(req.max_rps))
                if cfg.runtime.max_rps is not None
                else float(req.max_rps)
            )
        if req.child_max_turns is not None:
            rt_updates["child_max_turns"] = min(
                int(cfg.runtime.child_max_turns), int(req.child_max_turns)
            )
        if req.exclude_paths:
            rt_updates["exclude_paths"] = list(
                dict.fromkeys([*cfg.runtime.exclude_paths, *req.exclude_paths])
            )
        return rt_updates

    def _effective_settings(
        self,
        model_override: str | None,
        req: CreateMissionRequest | None = None,
    ) -> Settings:
        cfg = self.settings
        llm_updates = self._mission_llm_updates(model_override, req)
        rt_updates = self._mission_runtime_updates(cfg, req)
        updates: dict[str, Any] = {}
        if llm_updates:
            updates["llm"] = cfg.llm.model_copy(update=llm_updates)
        if rt_updates:
            updates["runtime"] = cfg.runtime.model_copy(update=rt_updates)
        return cfg.model_copy(update=updates) if updates else cfg

    def _allocate_run_id(self, base_id: str) -> tuple[str, Path]:
        candidate_id = base_id
        candidate_dir = (self.runs_root / candidate_id).resolve()
        while candidate_id in self._missions or candidate_dir.exists():
            candidate_id = f"{base_id}-{uuid.uuid4().hex[:4]}"
            candidate_dir = (self.runs_root / candidate_id).resolve()
        candidate_dir.mkdir(parents=True, exist_ok=True)
        return candidate_id, candidate_dir

    async def start_mission(self, req: CreateMissionRequest) -> MissionSummaryResponse:
        """Validate mission configuration, stage targets, and start async scan execution."""
        role: RoleType = (
            "BREACH" if req.single_agent and "role" not in req.model_fields_set else req.role
        )
        validated_skills = validate_requested_skills(req.skills, role, max_skills=5)
        cfg = self._effective_settings(req.model, req)
        for target in classify_targets(req.targets, cfg=cfg):
            t_type = target.get("type")
            details = target.get("details") or {}
            if t_type == "local_code":
                _validate_host_workspace_path(str(target["original"]), cfg, label="target")
            elif t_type == "api_spec" and details.get("source") == "local_file":
                _validate_host_workspace_path(
                    str(details.get("target_spec") or target["original"]),
                    cfg,
                    label="api_spec",
                )
        prepared = await prepare_mission_targets(
            req.targets,
            cfg=cfg,
            scope_mode=req.scope_mode,
            diff_base=req.diff_base,
        )
        run_id, run_dir = self._allocate_run_id(prepared.run_id)
        if run_id != prepared.run_id:
            cleanup_run_staging(prepared.run_id)
            prepared = await prepare_mission_targets(
                req.targets,
                cfg=cfg,
                scope_mode=req.scope_mode,
                diff_base=req.diff_base,
                run_id=run_id,
            )

        bus = MissionEventBus(run_dir, run_id=run_id)
        ledger = TokenCostLedger(cfg.llm)
        budget_ctrl = MissionBudgetController(
            max_budget_usd=cfg.llm.max_budget_usd,
            budget_policy=cfg.llm.budget_policy,
        )
        handle = LiveMissionHandle(
            run_id=run_id,
            run_dir=run_dir,
            event_bus=bus,
            ledger=ledger,
            status="starting",
            scan_mode=req.scan_mode,
            role=role,
            model_name=(req.model or cfg.llm.model_for_role(role)),
            targets=prepared.scope_targets,
            workspace_mounts=prepared.persisted_mounts,
            budget_controller=budget_ctrl,
        )
        managed = ManagedMission(mission_id=run_id, run_dir=run_dir, bus=bus, handle=handle)
        self._missions[run_id] = managed
        self._remediation_locks.setdefault(run_id, asyncio.Lock())
        managed.task = asyncio.create_task(
            self._run_mission_lifecycle(
                managed=managed,
                req=req,
                cfg=cfg,
                role=role,
                skills=validated_skills,
                prepared=prepared,
            ),
            name=f"synapse-mission-{run_id}",
        )
        return self._summary_from_live(managed)

    async def _run_mission_lifecycle(
        self,
        *,
        managed: ManagedMission,
        req: CreateMissionRequest,
        cfg: Settings,
        role: RoleType,
        skills: list[str],
        prepared: PreparedMissionTargets,
    ) -> None:
        run_id = managed.mission_id
        bus = managed.bus
        handle = managed.handle
        session_bundle: dict[str, Any] | None = None
        root_id = f"{role.lower()}-root"
        root_name = "SYNAPSE Core" if role == "CORE" else f"SYNAPSE {role}"

        def _status_sink(msg: str) -> None:
            if not bus.is_closed:
                bus.emit(
                    "mission_status",
                    agent_id=root_id,
                    agent_name=root_name,
                    role=role,
                    data={"status": "provisioning", "message": msg},
                )

        try:
            bus.emit(
                "mission_status",
                agent_id=root_id,
                agent_name=root_name,
                role=role,
                data={
                    "status": "starting",
                    "message": f"Provisioning sandbox ({cfg.runtime.image})",
                },
            )
            self._active_session_ids.add(run_id)
            session_bundle = await self._session_provisioner(
                run_id,
                image=cfg.runtime.image,
                local_sources=prepared.local_sources,
                status_sink=_status_sink,
                settings=cfg,
                targets=prepared.scope_targets,
                run_dir=managed.run_dir,
            )
            if session_bundle.get("host_caido_url"):
                handle.caido_url = str(session_bundle["host_caido_url"])

            scan_result: ScanRunResult = await run_synapse_scan(
                targets=prepared.scope_targets,
                run_dir=managed.run_dir,
                run_id=run_id,
                workspace_mounts=prepared.persisted_mounts,
                instruction=req.instruction,
                role=role,
                single_agent=req.single_agent,
                scan_mode=req.scan_mode,
                skills=skills,
                is_whitebox=prepared.is_whitebox,
                is_diff_scoped=prepared.is_diff_scoped,
                diff_scope=prepared.diff_text,
                model_name=req.model,
                max_turns=req.max_turns,
                max_agents=req.max_agents,
                max_concurrency=req.max_concurrency,
                disable_dedupe=req.no_dedupe,
                interactive=req.interactive,
                settings=cfg,
                event_bus=bus,
                session_bundle=session_bundle,
                caido_client=session_bundle.get("caido_client"),
                provider=self._provider,
                ledger=handle.ledger,
                mission_handle=handle,
            )
            auto_rem = bool(req.auto_remediate or cfg.remediation.auto_remediate)
            if auto_rem and scan_result.findings_count > 0:
                await self._run_warm_auto_remediate(
                    managed=managed,
                    req=req,
                    cfg=cfg,
                    session_bundle=session_bundle,
                )
        except asyncio.CancelledError:
            handle.status = "stopped"
            managed.error = "Mission cancelled by operator."
            handle.error = managed.error
            if not bus.is_closed:
                bus.emit(
                    "mission_status",
                    agent_id="mission",
                    agent_name="SYNAPSE",
                    role=role,
                    data={"status": "stopped", "message": "Mission cancelled by operator."},
                )
            if handle.report_state is not None:
                with contextlib.suppress(Exception):
                    handle.report_state.write_final_report(
                        executive_summary="Mission cancelled by operator.",
                        threat_models=handle.threat_model_store.all_models()
                        if handle.threat_model_store
                        else {},
                        coverage_entries=handle.coverage_store.list_entries()
                        if handle.coverage_store
                        else (),
                        status="stopped",
                    )
            raise
        except Exception as exc:  # noqa: BLE001
            handle.status = "failed"
            managed.error = str(exc)
            handle.error = managed.error
            if not bus.is_closed:
                bus.emit(
                    "mission_status",
                    agent_id="mission",
                    agent_name="SYNAPSE",
                    role=role,
                    data={"status": "failed", "error": str(exc), "message": f"Failed: {exc}"},
                )
        finally:
            handle.cancel_pending_prompt()
            handle.session_bundle = None
            if session_bundle is not None or run_id in self._active_session_ids:
                with contextlib.suppress(Exception):
                    await self._session_cleaner(run_id)
            self._active_session_ids.discard(run_id)
            cleanup_run_staging(run_id)
            managed.active = False
            bus.close()

    async def _run_warm_auto_remediate(
        self,
        *,
        managed: ManagedMission,
        req: CreateMissionRequest,
        cfg: Settings,
        session_bundle: dict[str, Any],
    ) -> None:
        report_state = ReportState.from_run_dir(managed.run_dir, event_bus=managed.bus)
        has_mountable = any(
            str(m.get("workspace_subdir") or "").strip() not in ("", "api-specs")
            for m in report_state.workspace_mounts
        )
        if not has_mountable:
            return
        findings = report_state.list_findings()
        rem_max_turns = min(int(req.max_turns), 120)
        auto_pr = bool(req.auto_pr or cfg.remediation.auto_pr)
        for item in findings:
            rid = str(item.get("report_id") or "")
            if not rid:
                continue
            res = await remediate_finding(
                rid,
                report_state=report_state,
                session_bundle=session_bundle,
                settings=cfg,
                event_bus=managed.bus,
                model_name=req.model,
                max_turns=rem_max_turns,
                max_gate_retries=req.max_gate_retries,
                provider=self._provider,
                ledger=managed.handle.ledger,
            )
            if res.approved and auto_pr:
                await self._maybe_stage_or_publish_pr_after_remediate(
                    report_state=report_state,
                    report_id=rid,
                    cfg=cfg,
                    draft=req.draft_pr,
                )

    async def _maybe_stage_or_publish_pr_after_remediate(
        self,
        *,
        report_state: ReportState,
        report_id: str,
        cfg: Settings,
        draft: bool,
    ) -> dict[str, Any] | None:
        has_creds = bool(
            (cfg.github.token or "").strip()
            or (cfg.github.app_id and cfg.github.app_installation_id and cfg.github.app_private_key)
        )
        try:
            if has_creds:
                pub = await publish_github_pr(
                    report_state=report_state,
                    report_id=report_id,
                    draft=draft,
                    settings=cfg,
                )
                return {
                    "status": "blocked_by_security_policy"
                    if pub.blocked_by_policy
                    else ("published" if pub.published else "staged"),
                    "branch": pub.staged.branch_name,
                    "pr_url": pub.pr_url,
                    "pr_number": pub.pr_number,
                    "message": pub.message,
                }
            staged = await asyncio.to_thread(
                stage_fix_branch_and_proposal,
                report_state=report_state,
                report_id=report_id,
            )
            return {
                "status": "staged",
                "branch": staged.branch_name,
                "commit_sha": staged.commit_sha,
                "proposal_md_path": str(staged.proposal_md_path),
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "error": str(exc)}

    def _summary_from_live(self, managed: ManagedMission) -> MissionSummaryResponse:
        snap = managed.handle.snapshot()
        return MissionSummaryResponse(
            mission_id=managed.mission_id,
            run_dir=str(managed.run_dir),
            status=str(snap["status"]),
            scan_mode=str(snap["scan_mode"]),
            created_at=None,
            updated_at=None,
            findings_count=int(snap["findings_count"]),
            severity_counts=dict(snap["severity_counts"]),
            targets=list(snap["targets"]),
            is_live=managed.active,
        )

    def _read_run_json(self, run_dir: Path) -> dict[str, Any]:
        run_json = run_dir / "run.json"
        if not run_json.is_file():
            return {}
        try:
            parsed = json.loads(run_json.read_text(encoding="utf-8"))
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def _summary_from_disk(self, run_dir: Path) -> MissionSummaryResponse:
        meta = self._read_run_json(run_dir)
        mission_id = str(meta.get("run_id") or run_dir.name)
        findings_count = int(meta.get("findings_count") or 0)
        sev = meta.get("severity_counts")
        if not isinstance(sev, dict):
            try:
                st = ReportState.from_run_dir(run_dir)
                sev = st.severity_counts()
                findings_count = len(st.list_findings())
            except FileNotFoundError:
                sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        raw_targets = meta.get("targets")
        targets = (
            [dict(t) for t in raw_targets if isinstance(t, dict)]
            if isinstance(raw_targets, list)
            else []
        )
        return MissionSummaryResponse(
            mission_id=mission_id,
            run_dir=str(run_dir),
            status=str(meta.get("status") or "completed"),
            scan_mode=str(meta.get("scan_mode") or "standard"),
            created_at=meta.get("created_at"),
            updated_at=meta.get("updated_at"),
            findings_count=findings_count,
            severity_counts={str(k): int(v) for k, v in sev.items()},
            targets=targets,
            is_live=False,
        )

    def list_missions(self) -> list[MissionSummaryResponse]:
        """List all live and persisted missions under ``self.runs_root`` newest first."""
        items: dict[str, tuple[float, MissionSummaryResponse]] = {}
        for mid, managed in self._missions.items():
            summary = self._summary_from_live(managed)
            mtime = managed.run_dir.stat().st_mtime if managed.run_dir.exists() else 0.0
            items[mid] = (mtime, summary)

        if self.runs_root.is_dir():
            for child in self.runs_root.iterdir():
                if not child.is_dir():
                    continue
                if child.name in items:
                    continue
                markers = [
                    child / name
                    for name in ("run.json", "vulnerabilities.json", "events.jsonl")
                    if (child / name).is_file()
                ]
                if not markers:
                    continue
                summary = self._summary_from_disk(child.resolve())
                if summary.mission_id in items:
                    continue
                mtime = max(m.stat().st_mtime for m in markers)
                items[summary.mission_id] = (mtime, summary)

        ordered = sorted(items.values(), key=lambda pair: pair[0], reverse=True)
        return [summary for _, summary in ordered]

    def get_mission(self, mission_id: str) -> MissionDetailResponse:
        """Return detailed telemetry, agent graph, ledger, and report flags for *mission_id*."""
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        managed = self._missions.get(safe_id)
        if managed is not None and managed.active:
            snap = managed.handle.snapshot()
            meta = self._read_run_json(managed.run_dir)
            ledger_dict = snap["ledger"]
            return MissionDetailResponse(
                mission_id=managed.mission_id,
                run_dir=str(managed.run_dir),
                status=str(snap["status"]),
                scan_mode=str(snap["scan_mode"]),
                created_at=meta.get("created_at"),
                updated_at=meta.get("updated_at"),
                findings_count=int(snap["findings_count"]),
                severity_counts=dict(snap["severity_counts"]),
                targets=list(snap["targets"]),
                is_live=True,
                role=str(snap["role"]),
                model_name=snap["model_name"],
                caido_url=snap["caido_url"],
                elapsed_seconds=float(snap["elapsed_seconds"]),
                executive_summary=meta.get("executive_summary"),
                ledger=LedgerSummary(**ledger_dict),
                agents=dict(snap["agents"]),
                pending_user_prompt=snap["pending_user_prompt"],
                has_report=(managed.run_dir / "penetration_test_report.md").is_file(),
                has_sarif=(managed.run_dir / "results.sarif").is_file(),
                error=snap["error"],
            )

        run_dir = self.resolve_mission_dir(safe_id)
        summary = self._summary_from_disk(run_dir)
        meta = self._read_run_json(run_dir)
        ledger_snap = summarize_request_log(run_dir)
        agents = load_disk_agents(run_dir)
        model_name = managed.handle.model_name if managed is not None else None
        caido_url = managed.handle.caido_url if managed is not None else None
        err = managed.error if managed is not None else None
        return MissionDetailResponse(
            **summary.model_dump(),
            role=str((managed.handle.role if managed is not None else None) or "CORE"),
            model_name=model_name,
            caido_url=caido_url,
            elapsed_seconds=None,
            executive_summary=meta.get("executive_summary"),
            ledger=LedgerSummary(
                requests=ledger_snap.requests,
                input_tokens=ledger_snap.input_tokens,
                cached_input_tokens=ledger_snap.cached_input_tokens,
                output_tokens=ledger_snap.output_tokens,
                reasoning_tokens=ledger_snap.reasoning_tokens,
                total_cost_usd=ledger_snap.total_cost_usd,
            ),
            agents=agents,
            pending_user_prompt=None,
            has_report=(run_dir / "penetration_test_report.md").is_file(),
            has_sarif=(run_dir / "results.sarif").is_file(),
            error=err,
        )

    async def cancel_mission(self, mission_id: str) -> MissionSummaryResponse:
        """Cancel a currently active mission and wait cleanly for teardown."""
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        managed = self._missions.get(safe_id)
        if managed is None or not managed.active or managed.task is None or managed.task.done():
            self.resolve_mission_dir(safe_id)
            raise RuntimeError(f"Mission {safe_id!r} is not currently running.")
        managed.task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await managed.task
        return self._summary_from_live(managed)

    def _require_live_mission(self, mission_id: str) -> ManagedMission:
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        managed = self._missions.get(safe_id)
        if managed is None or not managed.active:
            self.resolve_mission_dir(safe_id)
            raise RuntimeError(f"Mission {safe_id!r} is not currently running.")
        return managed

    def get_budget_status(self, mission_id: str) -> MissionBudgetStatusResponse:
        """Return live budget & pause status for an active mission."""
        managed = self._require_live_mission(mission_id)
        return MissionBudgetStatusResponse(
            mission_id=managed.mission_id,
            **managed.handle.budget_status(),
        )

    def pause_mission(self, mission_id: str) -> MissionBudgetStatusResponse:
        """Pause a live mission cleanly before the next LLM request."""
        managed = self._require_live_mission(mission_id)
        return MissionBudgetStatusResponse(
            mission_id=managed.mission_id,
            **managed.handle.pause(),
        )

    def resume_mission(
        self,
        mission_id: str,
        req: ResumeMissionRequest,
    ) -> MissionBudgetStatusResponse:
        """Resume a paused mission, optionally raising ``max_budget_usd``."""
        managed = self._require_live_mission(mission_id)
        return MissionBudgetStatusResponse(
            mission_id=managed.mission_id,
            **managed.handle.resume(max_budget_usd=req.max_budget_usd),
        )

    def update_mission_budget(
        self,
        mission_id: str,
        req: BudgetUpdateRequest,
    ) -> MissionBudgetStatusResponse:
        """Update shared mission spend ceiling and optionally resume paused execution."""
        managed = self._require_live_mission(mission_id)
        return MissionBudgetStatusResponse(
            mission_id=managed.mission_id,
            **managed.handle.set_budget(req.max_budget_usd, auto_resume=req.auto_resume),
        )

    def get_live_bus_or_events_path(self, mission_id: str) -> tuple[MissionEventBus | None, Path]:
        """Return an open live event bus and the mission ``events.jsonl`` path."""
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        managed = self._missions.get(safe_id)
        if managed is not None and not managed.bus.is_closed:
            return managed.bus, managed.bus.events_path
        rem_bus = self._remediation_buses.get(safe_id)
        if rem_bus is not None and not rem_bus.is_closed:
            return rem_bus, rem_bus.events_path
        run_dir = self.resolve_mission_dir(safe_id)
        return None, run_dir / "events.jsonl"

    def _load_report_state(
        self,
        mission_id: str,
        *,
        event_bus: MissionEventBus | None = None,
    ) -> ReportState:
        run_dir = self.resolve_mission_dir(mission_id)
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        managed = self._missions.get(safe_id)
        if managed is not None and managed.active and managed.handle.report_state is not None:
            return managed.handle.report_state
        return ReportState.from_run_dir(run_dir, event_bus=event_bus)

    def get_findings(self, mission_id: str) -> FindingsListResponse:
        """Return all persisted findings, GATE verdicts, and PR records."""
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        state = self._load_report_state(safe_id)
        findings = state.list_findings()
        verdicts = state.list_gate_verdicts()
        pr_records: dict[str, dict[str, Any]] = {}
        for item in findings:
            rid = str(item.get("report_id") or "")
            if rid:
                rec = state.get_pr_record(rid)
                if rec is not None:
                    pr_records[rid] = rec
        return FindingsListResponse(
            mission_id=safe_id,
            total=len(findings),
            severity_counts=state.severity_counts(),
            findings=findings,
            gate_verdicts=verdicts,
            pr_records=pr_records,
        )

    def get_finding_detail(self, mission_id: str, report_id: str) -> FindingDetailResponse:
        """Return full finding details, GATE verdict, PR record, and unified patch diff."""
        safe_mid = validate_safe_identifier(mission_id, label="mission_id")
        safe_rid = validate_safe_identifier(report_id, label="report_id")
        state = self._load_report_state(safe_mid)
        finding = state.get_finding(safe_rid)
        if finding is None:
            raise KeyError(f"Finding {safe_rid!r} not found in mission {safe_mid!r}.")
        patch_diff: str | None = None
        fallback_patch = str(state.run_dir / "patches" / f"{safe_rid}.patch")
        patch_path_raw = finding.get("patch_path") or fallback_patch
        patch_path = Path(str(patch_path_raw))
        if patch_path.is_file():
            patch_diff = patch_path.read_text(encoding="utf-8", errors="replace")
        return FindingDetailResponse(
            mission_id=safe_mid,
            finding=finding,
            gate_verdict=state.get_gate_verdict(safe_rid),
            pr_record=state.get_pr_record(safe_rid),
            patch_diff=patch_diff,
        )

    def get_blackboard(self, mission_id: str) -> BlackboardResponse:
        """Return live or disk-persisted Threat Model, Coverage, Notes, and Todos."""
        safe_id = validate_safe_identifier(mission_id, label="mission_id")
        run_dir = self.resolve_mission_dir(safe_id)
        managed = self._missions.get(safe_id)
        handle = managed.handle if managed is not None and managed.active else None

        tm = (
            handle.threat_model_store
            if handle and handle.threat_model_store
            else ThreatModelStore(run_dir)
        )
        cov = handle.coverage_store if handle and handle.coverage_store else CoverageStore(run_dir)
        notes = handle.notes_store if handle and handle.notes_store else NotesStore(run_dir)
        todos = handle.todos_store if handle and handle.todos_store else TodosStore(run_dir)
        return BlackboardResponse(
            mission_id=safe_id,
            threat_models=tm.all_models(),
            coverage=cov.list_entries(),
            notes=notes.list_notes(),
            todos=todos.list_todos(agent_id="", include_all_agents=True),
        )

    def get_report_markdown(self, mission_id: str) -> str:
        """Return ``penetration_test_report.md`` content."""
        run_dir = self.resolve_mission_dir(mission_id)
        md_path = run_dir / "penetration_test_report.md"
        if not md_path.is_file():
            raise FileNotFoundError(f"Markdown report not found for mission {mission_id!r}.")
        return md_path.read_text(encoding="utf-8", errors="replace")

    def get_sarif_json(self, mission_id: str) -> dict[str, Any]:
        """Return parsed ``results.sarif`` SARIF 2.1.0 JSON object."""
        run_dir = self.resolve_mission_dir(mission_id)
        sarif_path = run_dir / "results.sarif"
        if not sarif_path.is_file():
            raise FileNotFoundError(f"SARIF report not found for mission {mission_id!r}.")
        parsed = json.loads(sarif_path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {"runs": []}

    def steer_agent(
        self,
        mission_id: str,
        agent_id: str,
        req: SteerAgentRequest,
    ) -> SteerAgentResponse:
        """Deliver a live steering instruction or ``wait_for_user`` reply to an active agent."""
        safe_mid = validate_safe_identifier(mission_id, label="mission_id")
        managed = self._missions.get(safe_mid)
        if managed is None or not managed.active:
            self.resolve_mission_dir(safe_mid)
            raise RuntimeError(f"Mission {safe_mid!r} is not currently active.")
        result = managed.handle.steer(
            agent_id,
            req.message,
            priority=req.priority,
        )
        return SteerAgentResponse(
            success=True,
            mode=str(result["mode"]),
            message_id=str(result["message_id"]),
            delivered_to=str(result["delivered_to"]),
            woke_recipient=bool(result.get("woke_recipient")),
        )

    async def trigger_remediation(
        self,
        mission_id: str,
        report_id: str,
        req: RemediateFindingRequest,
    ) -> tuple[int, RemediateFindingResponse]:
        """Queue (``202``) or await (``200``) ``MEND <-> GATE`` remediation for *report_id*."""
        safe_mid = validate_safe_identifier(mission_id, label="mission_id")
        safe_rid = validate_safe_identifier(report_id, label="report_id")
        run_dir = self.resolve_mission_dir(safe_mid)
        probe_state = self._load_report_state(safe_mid)
        if probe_state.get_finding(safe_rid) is None:
            raise KeyError(f"Finding {safe_rid!r} not found in mission {safe_mid!r}.")
        if not any(
            str(m.get("workspace_subdir") or "").strip() not in ("", "api-specs")
            for m in probe_state.workspace_mounts
        ):
            raise ValueError(
                "No mountable local repository or directory recorded in run.json for remediation."
            )

        cfg = self._effective_settings(req.model)
        lock = self._remediation_locks.setdefault(safe_mid, asyncio.Lock())

        async def _execute() -> RemediateFindingResponse:
            async with lock:
                return await self._execute_remediation_locked(
                    mission_id=safe_mid,
                    report_id=safe_rid,
                    run_dir=run_dir,
                    req=req,
                    cfg=cfg,
                )

        if req.wait:
            result = await _execute()
            return 200, result

        task = asyncio.create_task(_execute(), name=f"synapse-remediate-{safe_mid}-{safe_rid}")
        self._remediation_tasks.add(task)
        task.add_done_callback(self._remediation_tasks.discard)
        managed = self._missions.get(safe_mid)
        if managed is not None:
            managed.remediation_tasks.add(task)
            task.add_done_callback(managed.remediation_tasks.discard)
        return 202, RemediateFindingResponse(
            status="queued",
            mission_id=safe_mid,
            report_id=safe_rid,
        )

    async def _execute_remediation_locked(
        self,
        *,
        mission_id: str,
        report_id: str,
        run_dir: Path,
        req: RemediateFindingRequest,
        cfg: Settings,
    ) -> RemediateFindingResponse:
        managed = self._missions.get(mission_id)
        # Only reuse the warm sandbox after the scan has finished so GATE's offline_policy()
        # never cuts off live BREACH probes during mid-scan remediation.
        warm_bundle = (
            managed.handle.session_bundle
            if managed is not None and not managed.active
            else None
        )
        owns_bus = False
        bus: MissionEventBus
        if managed is not None and not managed.bus.is_closed:
            bus = managed.bus
        else:
            bus = MissionEventBus(run_dir, run_id=mission_id)
            self._remediation_buses[mission_id] = bus
            owns_bus = True

        temp_session_id: str | None = None
        session_bundle: dict[str, Any] | None = warm_bundle
        active_mounts: list[dict[str, Any]] | None = None
        report_state = (
            managed.handle.report_state
            if managed is not None and managed.handle.report_state is not None
            else ReportState.from_run_dir(run_dir, event_bus=bus)
        )
        report_state.event_bus = bus
        rem_res: RemediationResult | None = None
        pr_meta: dict[str, Any] | None = None

        pre_remount: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None
        if session_bundle is None:
            temp_session_id = f"remediate-{mission_id}-{uuid.uuid4().hex[:6]}"
            local_sources, mounted = await remount_sources_for_cold_run(
                report_state.workspace_mounts,
                temp_session_id=temp_session_id,
                cfg=cfg,
            )
            if not local_sources:
                if owns_bus:
                    self._remediation_buses.pop(mission_id, None)
                    bus.close()
                raise ValueError(
                    "No remountable local directory or git repository available for remediation."
                )
            pre_remount = (local_sources, mounted)

        try:
            if session_bundle is None and pre_remount is not None and temp_session_id is not None:
                local_sources, active_mounts = pre_remount
                self._active_session_ids.add(temp_session_id)
                session_bundle = await self._session_provisioner(
                    temp_session_id,
                    image=cfg.runtime.image,
                    local_sources=local_sources,
                    settings=cfg,
                    targets=report_state.targets,
                    run_dir=run_dir,
                )

            assert session_bundle is not None
            ledger = managed.handle.ledger if managed is not None else TokenCostLedger(cfg.llm)
            rem_res = await remediate_finding(
                report_id,
                report_state=report_state,
                session_bundle=session_bundle,
                workspace_mounts=active_mounts,
                settings=cfg,
                event_bus=bus,
                model_name=req.model,
                max_turns=req.max_turns,
                max_gate_retries=req.max_gate_retries,
                provider=self._provider,
                ledger=ledger,
            )
            if rem_res.approved and (req.auto_pr or cfg.remediation.auto_pr):
                pr_meta = await self._maybe_stage_or_publish_pr_after_remediate(
                    report_state=report_state,
                    report_id=report_id,
                    cfg=cfg,
                    draft=req.draft_pr,
                )
            return RemediateFindingResponse(
                status="completed",
                mission_id=mission_id,
                report_id=report_id,
                approved=rem_res.approved,
                decision=rem_res.decision,
                diff_sha256=rem_res.diff_sha256,
                patch_path=str(rem_res.patch_path) if rem_res.patch_path else None,
                reason=rem_res.reason,
                scope=rem_res.scope,
                cost_usd=rem_res.cost_usd,
                attempts=[
                    RemediateAttemptSummary(
                        attempt=a.attempt,
                        mend_agent_id=a.mend_agent_id,
                        gate_agent_id=a.gate_agent_id,
                        decision=a.decision,
                        diff_sha256=a.diff_sha256,
                        gate_reported_sha256=a.gate_reported_sha256,
                        reason=a.reason,
                        scope=a.scope,
                        provenance_error=a.provenance_error,
                    )
                    for a in rem_res.attempts
                ],
                pr=pr_meta,
                error=rem_res.error,
            )
        except Exception as exc:  # noqa: BLE001
            return RemediateFindingResponse(
                status="error",
                mission_id=mission_id,
                report_id=report_id,
                approved=False,
                decision="error",
                error=str(exc),
                reason=str(exc),
            )
        finally:
            if temp_session_id is not None:
                with contextlib.suppress(Exception):
                    await self._session_cleaner(temp_session_id)
                self._active_session_ids.discard(temp_session_id)
                shutil.rmtree(
                    Path(tempfile.gettempdir()) / "synapse_repos" / temp_session_id,
                    ignore_errors=True,
                )
            if owns_bus:
                if self._remediation_buses.get(mission_id) is bus:
                    self._remediation_buses.pop(mission_id, None)
                bus.close()

    async def create_finding_pr(
        self,
        mission_id: str,
        report_id: str,
        req: CreatePRRequest,
    ) -> CreatePRResponse:
        """Stage a local ``synapse/fix-<id>`` branch or publish a GitHub PR cleanly."""
        safe_mid = validate_safe_identifier(mission_id, label="mission_id")
        safe_rid = validate_safe_identifier(report_id, label="report_id")
        run_dir = self.resolve_mission_dir(safe_mid)
        live_bus, _ = self.get_live_bus_or_events_path(safe_mid)
        owns_bus = live_bus is None
        bus = live_bus or MissionEventBus(run_dir, run_id=safe_mid)
        report_state = ReportState.from_run_dir(run_dir, event_bus=bus)
        repo_override = (
            _validate_host_workspace_path(req.repo_path, self.settings, label="repo_path")
            if req.repo_path
            else None
        )

        try:
            if req.publish:
                pub: PRPublishResult = await publish_github_pr(
                    report_state=report_state,
                    report_id=safe_rid,
                    repo_path=repo_override,
                    base_branch=req.base_branch,
                    remote=req.remote,
                    draft=req.draft,
                    force_publish=req.force_publish,
                    settings=self.settings,
                )
                return CreatePRResponse(
                    report_id=pub.staged.report_id,
                    status=(
                        "blocked_by_security_policy"
                        if pub.blocked_by_policy
                        else ("published" if pub.published else "staged")
                    ),
                    branch_name=pub.staged.branch_name,
                    base_branch=pub.staged.base_branch,
                    commit_sha=pub.staged.commit_sha,
                    patch_sha256=pub.staged.patch_sha256,
                    staged_diff_sha256=pub.staged.staged_diff_sha256,
                    rebased=pub.staged.rebased,
                    proposal_md_path=str(pub.staged.proposal_md_path),
                    pr_title=pub.staged.pr_title,
                    published=pub.published,
                    blocked_by_policy=pub.blocked_by_policy,
                    pr_url=pub.pr_url,
                    pr_number=pub.pr_number,
                    draft=pub.draft,
                    already_exists=pub.already_exists,
                    advises_private_disclosure=pub.staged.governance.advises_private_disclosure,
                    message=pub.message,
                )

            clone_token: str | None = None
            if repo_override is None:
                for mount in report_state.workspace_mounts:
                    host_src = str(mount.get("host_source_path") or "").strip()
                    repo_url = str(mount.get("repo_url") or "").strip()
                    if repo_url and (not host_src or not Path(host_src).is_dir()):
                        clone_token = await resolve_token_for_repo_url(
                            repo_url, cfg=self.settings
                        )
                        if clone_token:
                            break

            staged: PRStageResult = await asyncio.to_thread(
                stage_fix_branch_and_proposal,
                report_state=report_state,
                report_id=safe_rid,
                repo_path=repo_override,
                base_branch=req.base_branch,
                token=clone_token,
            )
            return CreatePRResponse(
                report_id=staged.report_id,
                status="staged",
                branch_name=staged.branch_name,
                base_branch=staged.base_branch,
                commit_sha=staged.commit_sha,
                patch_sha256=staged.patch_sha256,
                staged_diff_sha256=staged.staged_diff_sha256,
                rebased=staged.rebased,
                proposal_md_path=str(staged.proposal_md_path),
                pr_title=staged.pr_title,
                published=False,
                blocked_by_policy=False,
                advises_private_disclosure=staged.governance.advises_private_disclosure,
                message=f"Staged branch {staged.branch_name} ({staged.commit_sha[:10]}).",
            )
        finally:
            if owns_bus:
                bus.close()

    async def shutdown(self) -> None:
        """Cancel all active mission & remediation tasks and reap all sandbox containers."""
        tasks: list[asyncio.Task[Any]] = []
        for managed in self._missions.values():
            managed.handle.cancel_pending_prompt()
            if managed.task is not None and not managed.task.done():
                managed.task.cancel()
                tasks.append(managed.task)
        for rem_task in list(self._remediation_tasks):
            if not rem_task.done():
                rem_task.cancel()
                tasks.append(rem_task)

        if tasks:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=10.0,
                )

        for sid in list(self._active_session_ids):
            with contextlib.suppress(Exception):
                await self._session_cleaner(sid)
            self._active_session_ids.discard(sid)
            cleanup_run_staging(sid)

        for bus in list(self._remediation_buses.values()):
            with contextlib.suppress(Exception):
                bus.close()
        self._remediation_buses.clear()

        for managed in self._missions.values():
            managed.active = False
            with contextlib.suppress(Exception):
                managed.bus.close()

    async def reconcile_stale_runs(self, *, reap_orphans: bool = False) -> list[str]:
        """Mark leftover ``running``/``starting`` disk runs as ``interrupted`` after restart."""
        reconciled: list[str] = []
        if not self.runs_root.is_dir():
            return reconciled
        now_iso = datetime.now(UTC).isoformat()
        for entry in sorted(self.runs_root.iterdir()):
            if not entry.is_dir() or entry.name in self._missions:
                continue
            touched = False
            run_json = entry / "run.json"
            if run_json.is_file():
                try:
                    raw = json.loads(run_json.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    raw = None
                if isinstance(raw, dict) and str(raw.get("status") or "") in {
                    "starting",
                    "running",
                }:
                    raw["status"] = "interrupted"
                    raw["interrupted_at"] = now_iso
                    raw.setdefault("error", "Server restarted while mission was active.")
                    run_json.write_text(json.dumps(raw, indent=2), encoding="utf-8")
                    touched = True

            runtime_json = entry / "state" / "runtime.json"
            if runtime_json.is_file():
                try:
                    rt_raw = json.loads(runtime_json.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    rt_raw = None
                if isinstance(rt_raw, dict) and str(rt_raw.get("status") or "") in {
                    "starting",
                    "active",
                }:
                    if reap_orphans:
                        with contextlib.suppress(Exception):
                            await asyncio.to_thread(
                                session_manager.reap_runtime_metadata, rt_raw
                            )
                    rt_raw["status"] = "orphaned_reaped" if reap_orphans else "orphaned"
                    rt_raw["updated_at"] = now_iso
                    runtime_json.write_text(json.dumps(rt_raw, indent=2), encoding="utf-8")
                    touched = True

            if touched:
                reconciled.append(entry.name)
        return reconciled


__all__ = [
    "ManagedMission",
    "MissionManager",
    "SessionCleaner",
    "SessionProvisioner",
    "validate_safe_identifier",
]
