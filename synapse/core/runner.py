"""Unified mission runner orchestrating CORE -> BREACH trees and final report output."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from synapse.agent.factory import build_synapse_agent
from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL
from synapse.core.agents import AgentCoordinator
from synapse.core.execution import AgentLoopResult, AgentRunContext, run_agent_loop
from synapse.core.inputs import build_initial_task_input
from synapse.core.sessions import create_agent_session
from synapse.llm.reasoning_stream import KeyPoolManager
from synapse.llm.request_log import RequestLogger, TokenCostLedger
from synapse.report.state import ReportState
from synapse.server.events import MissionEventBus
from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
from synapse.tools.registry import build_mission_tools, has_web_search_credentials
from synapse.tools.threat_model import ThreatModelStore


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from agents.models.interface import ModelProvider

    from synapse.config.settings import Settings
    from synapse.skills import RoleType


@dataclass(frozen=True)
class ScanRunResult:
    """Structured final result of an orchestrated SYNAPSE security mission."""

    run_id: str
    run_dir: Path
    status: str
    role: RoleType
    single_agent: bool
    executive_summary: str
    findings_count: int
    severity_counts: dict[str, int]
    report_md_path: Path
    sarif_path: Path
    vulns_json_path: Path
    agents_count: int
    root_result: AgentLoopResult
    total_cost_usd: float


def _extract_executive_summary(
    *,
    root_output: Any,
    root_ctx_extra: Mapping[str, Any],
    root_result: AgentLoopResult,
) -> str:
    explicit = root_ctx_extra.get("_executive_summary") or root_ctx_extra.get("_finish_summary")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    if isinstance(root_output, str) and root_output.strip():
        try:
            parsed = json.loads(root_output)
        except ValueError:
            return root_output.strip()
        if isinstance(parsed, dict):
            summary = parsed.get("executive_summary") or parsed.get("summary")
            if isinstance(summary, str) and summary.strip():
                return summary.strip()
        return root_output.strip()
    if root_result.error:
        return f"Assessment terminated with error: {root_result.error}"
    return "Security assessment completed."


async def run_synapse_scan(
    *,
    targets: Sequence[Mapping[str, Any]],
    run_dir: Path | str,
    run_id: str | None = None,
    workspace_mounts: Sequence[Mapping[str, Any]] = (),
    instruction: str | None = None,
    role: RoleType = "CORE",
    single_agent: bool = False,
    scan_mode: str = "standard",
    skills: Sequence[str] = (),
    is_whitebox: bool = True,
    is_diff_scoped: bool = False,
    model_name: str | None = None,
    max_turns: int = 500,
    max_agents: int | None = None,
    max_concurrency: int | None = None,
    disable_dedupe: bool = False,
    interactive: bool = False,
    user_input_callback: Any = None,
    settings: Settings | None = None,
    event_bus: MissionEventBus | None = None,
    session_bundle: dict[str, Any] | None = None,
    caido_client: Any = None,
    provider: ModelProvider | None = None,
    run_as: str | None = None,
    ledger: TokenCostLedger | None = None,
) -> ScanRunResult:
    """Execute a complete single- or multi-agent SYNAPSE scan and persist final reports."""
    cfg = settings or load_settings()
    resolved_run_id = run_id or f"run-{uuid.uuid4().hex[:8]}"
    resolved_run_dir = Path(run_dir)
    resolved_run_dir.mkdir(parents=True, exist_ok=True)

    bus = event_bus or MissionEventBus(resolved_run_dir, run_id=resolved_run_id)
    bus.emit(
        "mission_status",
        agent_id="mission",
        agent_name="SYNAPSE",
        role=role,
        data={
            "status": "started",
            "scan_mode": scan_mode,
            "single_agent": single_agent,
            "targets": [dict(t) for t in targets],
        },
    )

    active_ledger = ledger or TokenCostLedger()
    req_logger = RequestLogger(resolved_run_dir)
    report_state = ReportState(
        resolved_run_dir,
        run_id=resolved_run_id,
        event_bus=bus,
        targets=targets,
        workspace_mounts=workspace_mounts,
        scan_mode=scan_mode,
    )
    threat_model_store = ThreatModelStore(resolved_run_dir)
    notes_store = NotesStore(resolved_run_dir)
    todos_store = TodosStore(resolved_run_dir)
    coverage_store = CoverageStore(resolved_run_dir)

    effective_model = (model_name or cfg.llm.model_for_role(role) or DEFAULT_MODEL).strip()
    key_pool = KeyPoolManager(cfg.llm.resolved_api_keys(effective_model))
    root_id = f"{role.lower()}-root"
    root_name = "SYNAPSE Core" if role == "CORE" else f"SYNAPSE {role}"
    root_session = create_agent_session(resolved_run_dir, root_id)

    initial_input = build_initial_task_input(
        targets=targets,
        workspace_mounts=workspace_mounts,
        instruction=instruction,
        scan_mode=scan_mode,
        role=role,
    )

    coordinator: AgentCoordinator | None = None
    agents_count = 1
    if not single_agent:
        coordinator = AgentCoordinator(
            run_id=resolved_run_id,
            run_dir=resolved_run_dir,
            settings=cfg,
            event_bus=bus,
            report_state=report_state,
            threat_model_store=threat_model_store,
            notes_store=notes_store,
            todos_store=todos_store,
            coverage_store=coverage_store,
            session_bundle=session_bundle,
            caido_client=caido_client,
            ledger=active_ledger,
            request_logger=req_logger,
            targets=targets,
            workspace_mounts=workspace_mounts,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            user_input_callback=user_input_callback,
            provider=provider,
            key_pool=key_pool,
            model_override=model_name,
            disable_dedupe=disable_dedupe,
            max_turns=max_turns,
            max_agents=max_agents,
            max_concurrency=max_concurrency,
            run_as=run_as,
        )
        coordinator.register_root(
            agent_id=root_id,
            name=root_name,
            role=role,
            task=initial_input,
            session=root_session,
        )

    extra_tools = build_mission_tools(
        role=role,
        single_agent=single_agent,
        interactive=interactive,
        has_web_search=has_web_search_credentials(cfg),
        settings=cfg,
    )
    root_agent = build_synapse_agent(
        name=root_name,
        role=role,
        skills=list(skills),
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        model_name=model_name,
        extra_tools=extra_tools,
        settings=cfg,
        run_as=run_as,
        interactive=interactive,
        include_proxy_tools=(role in ("BREACH", "MEND")),
    )
    root_ctx = AgentRunContext(
        run_id=resolved_run_id,
        run_dir=resolved_run_dir,
        agent_id=root_id,
        agent_name=root_name,
        role=role,
        caido_client=caido_client,
        event_bus=bus,
        ledger=active_ledger,
        request_logger=req_logger,
        settings=cfg,
        model_name=model_name,
        coordinator=coordinator,
        report_state=report_state,
        threat_model_store=threat_model_store,
        notes_store=notes_store,
        todos_store=todos_store,
        coverage_store=coverage_store,
        interactive=interactive,
        user_input_callback=user_input_callback,
        disable_dedupe=disable_dedupe,
    )

    try:
        root_result = await run_agent_loop(
            agent=root_agent,
            run_ctx=root_ctx,
            initial_input=initial_input,
            session_bundle=session_bundle,
            sqlite_session=root_session,
            max_turns=max_turns,
            provider=provider,
            key_pool=key_pool,
        )
    finally:
        if coordinator is not None:
            await coordinator.shutdown_all("Mission concluded")
            agents_count = coordinator.graph_snapshot()["total"]

    summary = _extract_executive_summary(
        root_output=root_result.final_output,
        root_ctx_extra=root_ctx.extra,
        root_result=root_result,
    )
    report_md_path, sarif_path = report_state.write_final_report(
        executive_summary=summary,
        threat_models=threat_model_store.all_models(),
        coverage_entries=coverage_store.list_entries(),
        status=root_result.status,
    )
    severity_counts = report_state.severity_counts()
    total_findings = len(report_state.list_findings())
    total_cost = active_ledger.snapshot().total_cost_usd

    bus.emit(
        "mission_status",
        agent_id="mission",
        agent_name="SYNAPSE",
        role=role,
        data={
            "status": root_result.status,
            "findings_count": total_findings,
            "severity_counts": severity_counts,
            "agents_count": agents_count,
            "total_cost_usd": total_cost,
            "report_md_path": str(report_md_path),
            "sarif_path": str(sarif_path),
        },
    )
    return ScanRunResult(
        run_id=resolved_run_id,
        run_dir=resolved_run_dir,
        status=root_result.status,
        role=role,
        single_agent=single_agent,
        executive_summary=summary,
        findings_count=total_findings,
        severity_counts=severity_counts,
        report_md_path=report_md_path,
        sarif_path=sarif_path,
        vulns_json_path=report_state.vulns_json_path,
        agents_count=agents_count,
        root_result=root_result,
        total_cost_usd=total_cost,
    )


__all__ = ["ScanRunResult", "run_synapse_scan"]
