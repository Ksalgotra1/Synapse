"""Unified mission runner orchestrating CORE -> BREACH trees and final report output."""

from __future__ import annotations

import asyncio
import contextlib
import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from synapse.agent.factory import build_synapse_agent, get_agent_preloaded_skills
from synapse.agent.prompt import classify_target_modes
from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL, SynapseProvider
from synapse.core.agents import AgentCoordinator
from synapse.core.execution import AgentLoopResult, AgentRunContext, run_agent_loop
from synapse.core.hooks import MissionBudgetController
from synapse.core.inputs import build_initial_task_input
from synapse.core.sessions import (
    close_agent_session,
    create_agent_session,
    sanitize_session_for_resume,
)
from synapse.llm.reasoning_stream import KeyPoolManager, ProviderKeyPoolRegistry
from synapse.llm.request_log import RequestLogger, TokenCostLedger, summarize_request_log
from synapse.report.state import ReportState
from synapse.runtime.mcp_loader import ManagedMCPPool
from synapse.server.events import MissionEventBus
from synapse.tools.auth_vault import AuthVaultStore
from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
from synapse.tools.callback_tools import CallbackStore
from synapse.tools.registry import build_mission_tools, has_web_search_credentials
from synapse.tools.threat_model import ThreatModelStore


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from agents.models.interface import ModelProvider

    from synapse.config.settings import Settings
    from synapse.core.mission_handle import LiveMissionHandle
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
    has_estimated_cost: bool = False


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


def _attach_live_mission_handle(
    mission_handle: LiveMissionHandle | None,
    *,
    effective_model: str,
    targets: Sequence[Mapping[str, Any]],
    workspace_mounts: Sequence[Mapping[str, Any]],
    coordinator: AgentCoordinator | None,
    report_state: ReportState,
    threat_model_store: ThreatModelStore,
    notes_store: NotesStore,
    todos_store: TodosStore,
    coverage_store: CoverageStore,
    session_bundle: dict[str, Any] | None,
    budget_controller: MissionBudgetController | None,
    root_id: str,
    root_name: str,
) -> None:
    if mission_handle is None:
        return
    mission_handle.model_name = effective_model
    mission_handle.targets = [dict(t) for t in targets]
    mission_handle.workspace_mounts = [dict(m) for m in workspace_mounts]
    mission_handle.attach_runtime(
        coordinator=coordinator,
        report_state=report_state,
        threat_model_store=threat_model_store,
        notes_store=notes_store,
        todos_store=todos_store,
        coverage_store=coverage_store,
        session_bundle=session_bundle,
        budget_controller=budget_controller,
        root_agent_id=root_id,
        root_agent_name=root_name,
    )


def _finalize_mission_reports(
    *,
    resolved_run_id: str,
    resolved_run_dir: Path,
    role: RoleType,
    single_agent: bool,
    agents_count: int,
    root_result: AgentLoopResult,
    root_ctx_extra: Mapping[str, Any],
    report_state: ReportState,
    threat_model_store: ThreatModelStore,
    coverage_store: CoverageStore,
    active_ledger: TokenCostLedger,
    mission_handle: LiveMissionHandle | None,
    bus: MissionEventBus,
) -> ScanRunResult:
    summary = _extract_executive_summary(
        root_output=root_result.final_output,
        root_ctx_extra=root_ctx_extra,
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
    ledger_snap = active_ledger.snapshot()
    total_cost = ledger_snap.total_cost_usd
    if mission_handle is not None:
        mission_handle.status = root_result.status
        mission_handle.error = root_result.error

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
            "has_estimated_cost": ledger_snap.has_estimated_cost,
            "pricing_sources": ledger_snap.pricing_sources,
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
        has_estimated_cost=ledger_snap.has_estimated_cost,
    )


async def _drain_egress_blocked(
    egress_client: Any,
    bus: MissionEventBus,
) -> None:
    if egress_client is None or not hasattr(egress_client, "drain_blocked"):
        return
    with contextlib.suppress(Exception):
        for blk in await egress_client.drain_blocked():
            if not bus.is_closed:
                bus.emit(
                    "egress_blocked",
                    agent_id="egress-gateway",
                    agent_name="Egress Gateway",
                    role="EGRESS",
                    data=dict(blk),
                )


def _start_egress_poller(
    egress_client: Any,
    bus: MissionEventBus,
) -> asyncio.Task[None] | None:
    if egress_client is None or not hasattr(egress_client, "drain_blocked"):
        return None

    async def _loop() -> None:
        while True:
            await asyncio.sleep(2.0)
            await _drain_egress_blocked(egress_client, bus)

    return asyncio.create_task(_loop(), name="synapse-egress-poll")


async def _stop_egress_poller(
    task: asyncio.Task[None] | None,
    egress_client: Any,
    bus: MissionEventBus,
) -> None:
    if task is not None:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    await _drain_egress_blocked(egress_client, bus)


def _resolve_budget_controller(
    mission_handle: LiveMissionHandle | None,
    cfg: Settings,
) -> MissionBudgetController:
    ctrl = (
        mission_handle.budget_controller
        if mission_handle is not None and mission_handle.budget_controller is not None
        else MissionBudgetController(
            max_budget_usd=cfg.llm.max_budget_usd,
            budget_policy=cfg.llm.budget_policy,
        )
    )
    if mission_handle is not None:
        mission_handle.budget_controller = ctrl
    return ctrl


def _init_mission_provider(
    cfg: Settings,
    *,
    role: RoleType,
    model_name: str | None,
    provider: ModelProvider | None,
) -> tuple[str, KeyPoolManager | ProviderKeyPoolRegistry, SynapseProvider | None, ModelProvider]:
    effective_model = (model_name or cfg.llm.model_for_role(role) or DEFAULT_MODEL).strip()
    key_registry = ProviderKeyPoolRegistry(cfg)
    if provider is not None:
        return effective_model, key_registry, None, provider
    owned_provider = SynapseProvider(cfg, key_provider=key_registry.lease_key)
    return effective_model, key_registry, owned_provider, owned_provider


def _emit_mission_started(
    bus: MissionEventBus,
    *,
    role: RoleType,
    scan_mode: str,
    single_agent: bool,
    targets: Sequence[Mapping[str, Any]],
    resumed: bool = False,
) -> None:
    bus.emit(
        "mission_status",
        agent_id="mission",
        agent_name="SYNAPSE",
        role=role,
        data={
            "status": "resumed" if resumed else "started",
            "resumed": resumed,
            "scan_mode": scan_mode,
            "single_agent": single_agent,
            "targets": [dict(t) for t in targets],
        },
    )


def _build_resume_config_snapshot(
    *,
    role: RoleType,
    single_agent: bool,
    skills: Sequence[str],
    instruction: str | None,
    is_whitebox: bool,
    is_diff_scoped: bool,
    diff_scope: str | None,
    model_name: str | None,
    max_turns: int,
    max_agents: int | None,
    max_concurrency: int | None,
    disable_dedupe: bool,
    cfg: Settings,
) -> dict[str, Any]:
    return {
        "role": role,
        "single_agent": bool(single_agent),
        "skills": [str(s) for s in skills if str(s).strip()],
        "instruction": instruction,
        "is_whitebox": bool(is_whitebox),
        "is_diff_scoped": bool(is_diff_scoped or diff_scope),
        "diff_scope": diff_scope,
        "model_name": model_name,
        "max_turns": int(max_turns),
        "max_agents": max_agents,
        "max_concurrency": max_concurrency,
        "disable_dedupe": bool(disable_dedupe),
        "runtime": {
            "network_policy": cfg.runtime.network_policy,
            "allow_registries": cfg.runtime.allow_registries,
            "allow_domains": list(cfg.runtime.allow_domains),
            "allow_cidrs": list(cfg.runtime.allow_cidrs),
            "allow_subdomains": cfg.runtime.allow_subdomains,
            "exclude_paths": list(cfg.runtime.exclude_paths),
            "max_rps": cfg.runtime.max_rps,
            "allow_oob": cfg.runtime.allow_oob,
            "enable_raw_sockets": cfg.runtime.enable_raw_sockets,
            "docker_network": cfg.runtime.docker_network,
        },
    }


def _init_mission_stores(
    resolved_run_dir: Path,
    *,
    resolved_run_id: str,
    bus: MissionEventBus,
    targets: Sequence[Mapping[str, Any]],
    workspace_mounts: Sequence[Mapping[str, Any]],
    scan_mode: str,
) -> tuple[RequestLogger, ReportState, ThreatModelStore, NotesStore, TodosStore, CoverageStore]:
    return (
        RequestLogger(resolved_run_dir),
        ReportState(
            resolved_run_dir,
            run_id=resolved_run_id,
            event_bus=bus,
            targets=targets,
            workspace_mounts=workspace_mounts,
            scan_mode=scan_mode,
        ),
        ThreatModelStore(resolved_run_dir),
        NotesStore(resolved_run_dir),
        TodosStore(resolved_run_dir),
        CoverageStore(resolved_run_dir),
    )


def _finalize_root_node(
    coordinator: AgentCoordinator | None,
    *,
    root_result: AgentLoopResult | None,
    root_ctx_extra: Mapping[str, Any],
    root_cancelled: bool,
    root_exc_error: str | None,
) -> None:
    if coordinator is None:
        return
    if root_result is not None:
        final_root_status = root_result.status
        final_root_summary = _extract_executive_summary(
            root_output=root_result.final_output,
            root_ctx_extra=root_ctx_extra,
            root_result=root_result,
        )
        final_root_error = root_result.error
    else:
        final_root_status = "stopped" if root_cancelled else "failed"
        final_root_summary = None
        final_root_error = root_exc_error
    coordinator.finalize_root(
        status=final_root_status,
        summary=final_root_summary,
        error=final_root_error,
        emit_event=root_result is None,
    )


async def _cleanup_mission_runtime(
    *,
    egress_poll_task: asyncio.Task[None] | None,
    egress_client: Any,
    bus: MissionEventBus,
    budget_controller: MissionBudgetController,
    mission_handle: LiveMissionHandle | None,
    coordinator: AgentCoordinator | None,
    owned_provider: SynapseProvider | None,
    callback_store: CallbackStore | None = None,
) -> int:
    await _stop_egress_poller(egress_poll_task, egress_client, bus)
    if callback_store is not None:
        await callback_store.aclose()
    budget_controller.close()
    if mission_handle is not None:
        mission_handle.cancel_pending_prompt()
    agents_count = 1
    if coordinator is not None:
        await coordinator.shutdown_all("Mission concluded")
        agents_count = coordinator.graph_snapshot()["total"]
    if owned_provider is not None:
        await owned_provider.aclose()
    return agents_count


async def _setup_scan_graph(
    *,
    resolved_run_id: str,
    resolved_run_dir: Path,
    cfg: Settings,
    bus: MissionEventBus,
    report_state: ReportState,
    threat_model_store: ThreatModelStore,
    notes_store: NotesStore,
    todos_store: TodosStore,
    coverage_store: CoverageStore,
    auth_vault_store: AuthVaultStore | None = None,
    callback_store: CallbackStore | None = None,
    req_logger: RequestLogger,
    active_ledger: TokenCostLedger,
    active_provider: ModelProvider,
    key_pool: KeyPoolManager | ProviderKeyPoolRegistry,
    budget_controller: MissionBudgetController,
    effective_user_input_callback: Any,
    session_bundle: dict[str, Any] | None,
    caido_client: Any,
    targets: Sequence[Mapping[str, Any]],
    workspace_mounts: Sequence[Mapping[str, Any]],
    scan_mode: str,
    role: RoleType,
    single_agent: bool,
    is_whitebox: bool,
    is_diff_scoped: bool,
    diff_scope: str | None,
    instruction: str | None = None,
    model_name: str | None,
    max_turns: int,
    max_agents: int | None,
    max_concurrency: int | None,
    disable_dedupe: bool,
    interactive: bool,
    run_as: str | None,
    mcp_pool: ManagedMCPPool,
    initial_input: str,
    resume: bool,
) -> tuple[AgentCoordinator | None, Any, str, str, RoleType]:
    root_id = f"{role.lower()}-root"
    root_name = "SYNAPSE Core" if role == "CORE" else f"SYNAPSE {role}"
    coordinator: AgentCoordinator | None = None
    if not single_agent:
        has_web, is_hybrid = classify_target_modes(targets, is_whitebox=is_whitebox)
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
            auth_vault_store=auth_vault_store,
            callback_store=callback_store,
            session_bundle=session_bundle,
            caido_client=caido_client,
            ledger=active_ledger,
            request_logger=req_logger,
            targets=targets,
            workspace_mounts=workspace_mounts,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=bool(is_diff_scoped or diff_scope),
            instruction=instruction,
            diff_scope=diff_scope,
            has_web_target=has_web,
            is_hybrid_mode=is_hybrid,
            interactive=interactive,
            user_input_callback=effective_user_input_callback,
            provider=active_provider,
            key_pool=key_pool,
            model_override=model_name,
            disable_dedupe=disable_dedupe,
            max_turns=max_turns,
            max_agents=max_agents,
            max_concurrency=max_concurrency,
            run_as=run_as,
            mcp_servers=mcp_pool.servers,
            mcp_notes=mcp_pool.prompt_notes(),
            budget_controller=budget_controller,
        )
        if resume:
            restored_root, root_session = coordinator.restore_from_disk()
            root_id, root_name = restored_root.agent_id, restored_root.name
            role = restored_root.role
        else:
            root_session = create_agent_session(resolved_run_dir, root_id)
            coordinator.register_root(
                agent_id=root_id,
                name=root_name,
                role=role,
                task=initial_input,
                session=root_session,
            )
    else:
        root_session = create_agent_session(resolved_run_dir, root_id)

    if resume:
        await sanitize_session_for_resume(root_session)
        if coordinator is not None:
            await coordinator.respawn_active_children()

    return coordinator, root_session, root_id, root_name, role


def _prepare_run_bus_and_ledger(
    *,
    resolved_run_dir: Path,
    resolved_run_id: str,
    resume: bool,
    cfg: Settings,
    event_bus: MissionEventBus | None,
    ledger: TokenCostLedger | None,
    mission_handle: LiveMissionHandle | None,
) -> tuple[MissionEventBus, TokenCostLedger]:
    if resume:
        agents_db = resolved_run_dir / "state" / "agents.db"
        if not agents_db.is_file():
            raise FileNotFoundError(
                f"Cannot resume scan {resolved_run_id!r}: missing session database at {agents_db}."
            )
    else:
        resolved_run_dir.mkdir(parents=True, exist_ok=True)

    bus = event_bus or (
        mission_handle.event_bus
        if mission_handle is not None
        else MissionEventBus(resolved_run_dir, run_id=resolved_run_id)
    )
    active_ledger = ledger or (
        mission_handle.ledger if mission_handle is not None else TokenCostLedger(cfg.llm)
    )
    if resume and active_ledger.snapshot().requests == 0:
        active_ledger.hydrate(summarize_request_log(resolved_run_dir))
    if mission_handle is not None:
        mission_handle.status = "running"
    return bus, active_ledger


async def run_synapse_scan(
    *,
    targets: Sequence[Mapping[str, Any]],
    run_dir: Path | str,
    run_id: str | None = None,
    workspace_mounts: Sequence[Mapping[str, Any]] = (),
    instruction: str | None = None,
    role: RoleType = "CORE",
    single_agent: bool = False,
    scan_mode: str = "default",
    skills: Sequence[str] = (),
    is_whitebox: bool = True,
    is_diff_scoped: bool = False,
    diff_scope: str | None = None,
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
    mission_handle: LiveMissionHandle | None = None,
    resume: bool = False,
) -> ScanRunResult:
    """Execute a fresh or resumed SYNAPSE security mission and persist final reports."""
    cfg = settings or load_settings()
    resolved_run_id = run_id or (
        mission_handle.run_id if mission_handle is not None else f"run-{uuid.uuid4().hex[:8]}"
    )
    resolved_run_dir = Path(run_dir)
    bus, active_ledger = _prepare_run_bus_and_ledger(
        resolved_run_dir=resolved_run_dir,
        resolved_run_id=resolved_run_id,
        resume=resume,
        cfg=cfg,
        event_bus=event_bus,
        ledger=ledger,
        mission_handle=mission_handle,
    )
    _emit_mission_started(
        bus,
        role=role,
        scan_mode=scan_mode,
        single_agent=single_agent,
        targets=targets,
        resumed=resume,
    )

    (
        req_logger,
        report_state,
        threat_model_store,
        notes_store,
        todos_store,
        coverage_store,
    ) = _init_mission_stores(
        resolved_run_dir,
        resolved_run_id=resolved_run_id,
        bus=bus,
        targets=targets,
        workspace_mounts=workspace_mounts,
        scan_mode=scan_mode,
    )
    auth_vault_store = AuthVaultStore(resolved_run_dir)
    callback_store = CallbackStore(resolved_run_dir)
    if not resume:
        report_state.update_resume_config(
            _build_resume_config_snapshot(
                role=role,
                single_agent=single_agent,
                skills=skills,
                instruction=instruction,
                is_whitebox=is_whitebox,
                is_diff_scoped=is_diff_scoped,
                diff_scope=diff_scope,
                model_name=model_name,
                max_turns=max_turns,
                max_agents=max_agents,
                max_concurrency=max_concurrency,
                disable_dedupe=disable_dedupe,
                cfg=cfg,
            )
        )
    effective_model, key_pool, owned_provider, active_provider = _init_mission_provider(
        cfg,
        role=role,
        model_name=model_name,
        provider=provider,
    )
    budget_controller = _resolve_budget_controller(mission_handle, cfg)
    effective_user_input_callback = user_input_callback or (
        mission_handle.make_user_input_callback()
        if interactive and mission_handle is not None
        else None
    )

    async with ManagedMCPPool.from_settings(cfg) as mcp_pool:
        initial_input = build_initial_task_input(
            targets=targets,
            workspace_mounts=workspace_mounts,
            instruction=instruction,
            scan_mode=scan_mode,
            role=role,
            diff_scope=diff_scope,
            mcp_connections=mcp_pool.connection_summaries(),
            excluded_paths=cfg.runtime.exclude_paths,
        )
        agents_count = 1
        coordinator, root_session, root_id, root_name, role = await _setup_scan_graph(
            resolved_run_id=resolved_run_id,
            resolved_run_dir=resolved_run_dir,
            cfg=cfg,
            bus=bus,
            report_state=report_state,
            threat_model_store=threat_model_store,
            notes_store=notes_store,
            todos_store=todos_store,
            coverage_store=coverage_store,
            auth_vault_store=auth_vault_store,
            callback_store=callback_store,
            req_logger=req_logger,
            active_ledger=active_ledger,
            active_provider=active_provider,
            key_pool=key_pool,
            budget_controller=budget_controller,
            effective_user_input_callback=effective_user_input_callback,
            session_bundle=session_bundle,
            caido_client=caido_client,
            targets=targets,
            workspace_mounts=workspace_mounts,
            scan_mode=scan_mode,
            role=role,
            single_agent=single_agent,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            diff_scope=diff_scope,
            instruction=instruction,
            model_name=model_name,
            max_turns=max_turns,
            max_agents=max_agents,
            max_concurrency=max_concurrency,
            disable_dedupe=disable_dedupe,
            interactive=interactive,
            run_as=run_as,
            mcp_pool=mcp_pool,
            initial_input=initial_input,
            resume=resume,
        )

        _attach_live_mission_handle(
            mission_handle,
            effective_model=effective_model,
            targets=targets,
            workspace_mounts=workspace_mounts,
            coordinator=coordinator,
            report_state=report_state,
            threat_model_store=threat_model_store,
            notes_store=notes_store,
            todos_store=todos_store,
            coverage_store=coverage_store,
            session_bundle=session_bundle,
            budget_controller=budget_controller,
            root_id=root_id,
            root_name=root_name,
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
            is_diff_scoped=bool(is_diff_scoped or diff_scope),
            has_web_target=classify_target_modes(targets, is_whitebox=is_whitebox)[0],
            is_hybrid_mode=classify_target_modes(targets, is_whitebox=is_whitebox)[1],
            model_name=model_name,
            extra_tools=extra_tools,
            mcp_servers=mcp_pool.servers if role in ("CORE", "BREACH") else (),
            extra_context=mcp_pool.prompt_notes() if role in ("CORE", "BREACH") else None,
            settings=cfg,
            run_as=run_as,
            interactive=interactive,
            include_proxy_tools=(role in ("BREACH", "MEND")),
        )
        if coordinator is not None:
            preloaded = get_agent_preloaded_skills(root_agent)
            if preloaded:
                coordinator.record_loaded_skills(root_id, preloaded, emit_event=False)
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
            auth_vault_store=auth_vault_store,
            callback_store=callback_store,
            workspace_mounts=workspace_mounts,
            host_caido_url=(
                session_bundle.get("host_caido_url")
                if session_bundle is not None
                else None
            ),
            session_bundle=session_bundle,
            interactive=interactive,
            user_input_callback=effective_user_input_callback,
            operator_inbox=mission_handle.operator_inbox if mission_handle is not None else None,
            budget_controller=budget_controller,
            is_root=True,
            disable_dedupe=disable_dedupe,
            instruction=instruction,
            diff_scope=diff_scope,
        )

        egress_client = session_bundle.get("egress_client") if session_bundle else None
        egress_poll_task = _start_egress_poller(egress_client, bus)
        has_saved_history = resume and bool(await root_session.get_items())
        loop_input = (
            "Mission resumed after interruption. Review your saved session history, reconcile "
            "`list_reports` / `view_agent_graph` / unread messages if coordinating, and continue."
            if has_saved_history
            else initial_input
        )

        root_result: AgentLoopResult | None = None
        root_exc_error: str | None = None
        root_cancelled = False
        try:
            root_result = await run_agent_loop(
                agent=root_agent,
                run_ctx=root_ctx,
                initial_input=loop_input,
                session_bundle=session_bundle,
                sqlite_session=root_session,
                max_turns=max_turns,
                provider=active_provider,
                key_pool=key_pool,
            )
        except asyncio.CancelledError:
            root_cancelled = True
            root_exc_error = "Mission cancelled by operator."
            raise
        except Exception as exc:
            root_exc_error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            _finalize_root_node(
                coordinator,
                root_result=root_result,
                root_ctx_extra=root_ctx.extra,
                root_cancelled=root_cancelled,
                root_exc_error=root_exc_error,
            )
            agents_count = await _cleanup_mission_runtime(
                egress_poll_task=egress_poll_task,
                egress_client=egress_client,
                bus=bus,
                budget_controller=budget_controller,
                mission_handle=mission_handle,
                coordinator=coordinator,
                owned_provider=owned_provider,
                callback_store=callback_store,
            )
            close_agent_session(root_session)

    return _finalize_mission_reports(
        resolved_run_id=resolved_run_id,
        resolved_run_dir=resolved_run_dir,
        role=role,
        single_agent=single_agent,
        agents_count=agents_count,
        root_result=root_result,
        root_ctx_extra=root_ctx.extra,
        report_state=report_state,
        threat_model_store=threat_model_store,
        coverage_store=coverage_store,
        active_ledger=active_ledger,
        mission_handle=mission_handle,
        bus=bus,
    )


__all__ = ["ScanRunResult", "run_synapse_scan"]
