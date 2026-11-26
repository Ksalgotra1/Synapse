"""SYNAPSE CLI entrypoint (`synapse scan`, `synapse tui`, `synapse serve`, and workflow verbs)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import math
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from rich.console import Console
from rich.table import Table

from synapse.cli.remediate import (
    print_remediation_summary,
    run_pr_command,
    run_remediate_command,
    run_warm_post_scan_remediation,
)
from synapse.cli.renderer import RichMissionRenderer, replay_events_file
from synapse.cli.tui import LiveScanConfig, SynapseTUIApp
from synapse.cli.tui_banner import AVAILABLE_THEMES
from synapse.config.loader import load_settings
from synapse.config.settings import DEFAULT_MAX_TURNS
from synapse.core.mission_setup import (
    classify_targets,
    cleanup_run_staging,
    discover_latest_run_dir,
    prepare_mission_targets,
)
from synapse.core.runner import ScanRunResult, run_synapse_scan
from synapse.llm.request_log import TokenCostLedger
from synapse.report.state import ReportState, resolve_run_dir
from synapse.runtime import session_manager
from synapse.runtime.intake import clone_repository, generate_run_name
from synapse.server.app import run_server
from synapse.server.events import MissionEventBus
from synapse.skills import validate_requested_skills


if TYPE_CHECKING:
    from collections.abc import Callable

    from synapse.config.settings import Settings
    from synapse.skills import RoleType


class _ExplicitRoleAction(argparse.Action):
    """Record explicit ``--role`` selection while preserving ``default="CORE"``."""

    def __call__(
        self,
        _parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        _option_string: str | None = None,
    ) -> None:
        setattr(namespace, self.dest, values)
        namespace._role_explicit = True


def _parse_skills(raw_skills: list[str] | None) -> list[str]:
    parsed: list[str] = []
    for entry in raw_skills or []:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in parsed:
                parsed.append(cleaned)
    return parsed


def _add_scan_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    scan = sub.add_parser("scan", help="Run a live streaming SYNAPSE security assessment")
    scan.add_argument("targets", nargs="+", help="Local dirs, repos, URLs, IPs, or API specs")
    scan.add_argument("--mode", choices=["quick", "standard", "deep"], default="standard")
    scan.add_argument("--model", default=None, help="LLM model identifier override")
    scan.add_argument(
        "--role",
        choices=["BREACH", "CORE", "MEND", "GATE"],
        default="CORE",
        action=_ExplicitRoleAction,
        help="Root agent role archetype (default: CORE orchestrator)",
    )
    scan.add_argument(
        "--single-agent",
        action="store_true",
        help="Opt into standalone single-agent mode (defaults role to BREACH without create_agent)",
    )
    scan.add_argument("--max-agents", type=int, default=None, help="Maximum child agents allowed")
    scan.add_argument(
        "--max-concurrency",
        type=int,
        default=None,
        help="Maximum concurrent running agents",
    )
    scan.add_argument(
        "--no-dedupe",
        action="store_true",
        help="Disable LLM semantic finding deduplication",
    )
    scan.add_argument(
        "--skills",
        action="append",
        default=None,
        help="Comma-separated skill names (max 5; validated by role)",
    )
    scan.add_argument("--instruction", default=None, help="Custom mission objective prompt")
    scan.add_argument("--scope-mode", choices=["auto", "diff", "full"], default="auto")
    scan.add_argument("--diff-base", default=None, help="Base git ref for diff-scoped analysis")
    scan.add_argument("--max-turns", type=int, default=DEFAULT_MAX_TURNS)
    scan.add_argument("--run-dir", type=Path, default=None)
    scan.add_argument(
        "--auto-remediate",
        action="store_true",
        help="Automatically run MEND <-> GATE remediation on filed findings",
    )
    scan.add_argument(
        "--no-remediate",
        action="store_true",
        help="Skip interactive post-scan remediation prompt",
    )
    scan.add_argument(
        "--auto-pr",
        action="store_true",
        help="Stage/publish per-exploit GitHub PRs for GATE-approved patches",
    )
    scan.add_argument("--draft-pr", action="store_true", help="Open generated PRs as drafts")
    scan.add_argument("--max-gate-retries", type=int, default=None)
    scan.add_argument("--verbose", action="store_true")
    scan.add_argument("--no-live", action="store_true", help="Disable Live footer updates")
    scan.add_argument(
        "--tui",
        action="store_true",
        help="Launch interactive split-pane Textual TUI dashboard",
    )
    scan.add_argument(
        "--theme",
        default="synapse-obsidian",
        choices=list(AVAILABLE_THEMES),
        help="Color theme when running with --tui",
    )
    scan.add_argument(
        "--network-policy",
        choices=["scoped", "offline", "open"],
        default=None,
        help="Container outbound egress policy (default: scoped)",
    )
    scan.add_argument(
        "--no-registries",
        action="store_true",
        help="Disallow default PyPI/npm/Go/GitHub/APT domains in scoped mode",
    )
    scan.add_argument(
        "--allow-domain",
        action="append",
        default=None,
        help="Additional allowed outbound domain, wildcard, or host:port",
    )
    scan.add_argument(
        "--exclude-path",
        action="append",
        default=None,
        help="Path prefix or glob pattern to block/exclude from active testing (e.g. /admin/reset)",
    )
    scan.add_argument(
        "--max-rps",
        type=float,
        default=None,
        help="Maximum outbound requests per second per host enforced by the egress proxy",
    )
    scan.add_argument(
        "--child-max-turns",
        type=int,
        default=None,
        help="Maximum LLM turns per spawned BREACH subagent (default: 80)",
    )
    scan.add_argument(
        "--allow-oob",
        action="store_true",
        help="Allow default OAST/interactsh domains in scoped mode",
    )
    scan.add_argument(
        "--enable-raw-sockets",
        action="store_true",
        help="Permit CAP_NET_RAW/CAP_NET_ADMIN for Nmap SYN scans",
    )
    scan.add_argument(
        "--docker-network",
        default=None,
        help="Attach sandbox container to an existing companion Docker network",
    )
    scan.add_argument(
        "--mcp-config",
        type=Path,
        default=None,
        help="Path to optional read-only MCP server JSON config",
    )
    scan.add_argument(
        "--max-budget",
        type=float,
        default=None,
        help="Maximum shared mission LLM spend in USD before stop/pause",
    )
    scan.add_argument(
        "--budget-policy",
        choices=["stop", "pause"],
        default=None,
        help="Behavior when max budget is reached (default: stop)",
    )


def _add_post_scan_parsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    replay = sub.add_parser("replay", help="Replay a recorded events.jsonl trace cleanly")
    replay.add_argument("events_path", type=Path, help="Path to <run_dir>/events.jsonl")
    replay.add_argument("--verbose", action="store_true")

    rem = sub.add_parser("remediate", help="Run MEND <-> GATE remediation for a completed run")
    rem.add_argument("run_id", help="Run ID under synapse_runs/ or path to a run directory")
    rem.add_argument(
        "--findings",
        "--finding",
        dest="findings",
        action="append",
        default=None,
        help="Comma-separated report IDs",
    )
    rem.add_argument("--all", action="store_true", help="Remediate all findings in the run")
    rem.add_argument("--model", default=None, help="LLM model identifier override")
    rem.add_argument("--max-turns", type=int, default=120)
    rem.add_argument("--max-gate-retries", type=int, default=None)
    rem.add_argument(
        "--network-policy",
        choices=["scoped", "offline", "open"],
        default=None,
        help="Container outbound egress policy override during remediation",
    )
    rem.add_argument(
        "--max-budget",
        type=float,
        default=None,
        help="Maximum shared remediation LLM spend in USD",
    )
    rem.add_argument("--auto-pr", action="store_true", help="Stage/publish PRs after approval")
    rem.add_argument("--draft-pr", action="store_true", help="Open generated PRs as drafts")
    rem.add_argument("--verbose", action="store_true")
    rem.add_argument("--no-live", action="store_true", help="Disable Live footer updates")

    pr = sub.add_parser("pr", help="Create per-exploit fix branch and optional GitHub PR")
    pr.add_argument("run_id", help="Run ID under synapse_runs/ or path to a run directory")
    pr.add_argument("finding_id", help="GATE-approved report ID (e.g. vuln-0001)")
    pr.add_argument("--publish", action="store_true", help="Push branch and open GitHub PR")
    pr.add_argument("--draft", action="store_true", help="Open GitHub PR as a draft")
    pr.add_argument(
        "--force-publish",
        action="store_true",
        help="Override SECURITY.md private-disclosure block when publishing",
    )
    pr.add_argument("--base", default=None, help="Explicit base git ref/branch for the PR")
    pr.add_argument("--repo-path", default=None, help="Explicit local host git repo checkout")
    pr.add_argument("--remote", default="origin", help="Git remote name for push (default: origin)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="synapse",
        description="SYNAPSE — autonomous security discovery, validation, and verified remediation",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _add_scan_parser(sub)
    _add_post_scan_parsers(sub)

    tui = sub.add_parser("tui", help="Interactive Textual split-pane TUI (live or replay)")
    tui.add_argument(
        "run_id",
        nargs="?",
        default=None,
        help="Run ID under synapse_runs/ or path to a run directory (defaults to latest)",
    )
    tui.add_argument("--runs-dir", type=Path, default=None, help="Base runs directory to search")
    tui.add_argument("--theme", default="synapse-obsidian", choices=list(AVAILABLE_THEMES))
    tui.add_argument("--verbose", action="store_true", help="Expand thinking and tool panels")

    serve = sub.add_parser("serve", help="Start FastAPI REST + native SSE server")
    serve.add_argument("--host", default=None, help="Bind address (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=None, help="TCP port (default: 8000)")
    serve.add_argument("--runs-dir", type=Path, default=None, help="Mission runs root directory")
    serve.add_argument("--api-key", default=None, help="Optional bearer/X-API-Key token")
    serve.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help="Explicitly permit binding on non-loopback hosts without an API key",
    )
    serve.add_argument(
        "--allow-workspace-root",
        action="append",
        default=None,
        help="Permitted host workspace root for local targets/repos via HTTP API",
    )
    return parser


def _build_llm_cli_overrides(args: argparse.Namespace) -> dict[str, Any]:
    llm_updates: dict[str, Any] = {}
    if getattr(args, "model", None):
        llm_updates["model"] = args.model
    raw_budget = getattr(args, "max_budget", None)
    if raw_budget is not None:
        val = float(raw_budget)
        if not math.isfinite(val) or val <= 0:
            raise ValueError("--max-budget must be a finite number greater than 0.")
        llm_updates["max_budget_usd"] = val
    if getattr(args, "budget_policy", None):
        llm_updates["budget_policy"] = args.budget_policy
    return llm_updates


def _apply_rate_and_turn_overrides(rt_updates: dict[str, Any], args: argparse.Namespace) -> None:
    raw_rps = getattr(args, "max_rps", None)
    if raw_rps is not None:
        rps_val = float(raw_rps)
        if not math.isfinite(rps_val) or rps_val <= 0:
            raise ValueError("--max-rps must be a finite number greater than 0.")
        rt_updates["max_rps"] = rps_val
    raw_child_turns = getattr(args, "child_max_turns", None)
    if raw_child_turns is not None:
        child_turns = int(raw_child_turns)
        if child_turns < 5:
            raise ValueError("--child-max-turns must be at least 5.")
        rt_updates["child_max_turns"] = child_turns


def _build_runtime_cli_overrides(cfg: Settings, args: argparse.Namespace) -> dict[str, Any]:
    rt_updates: dict[str, Any] = {}
    if getattr(args, "network_policy", None):
        rt_updates["network_policy"] = args.network_policy
    if bool(getattr(args, "no_registries", False)):
        rt_updates["allow_registries"] = False
    extra_domains = _parse_skills(getattr(args, "allow_domain", None))
    if extra_domains:
        rt_updates["allow_domains"] = list(
            dict.fromkeys([*cfg.runtime.allow_domains, *extra_domains])
        )
    extra_excludes = _parse_skills(getattr(args, "exclude_path", None))
    if extra_excludes:
        rt_updates["exclude_paths"] = list(
            dict.fromkeys([*cfg.runtime.exclude_paths, *extra_excludes])
        )
    _apply_rate_and_turn_overrides(rt_updates, args)
    if bool(getattr(args, "allow_oob", False)):
        rt_updates["allow_oob"] = True
    if bool(getattr(args, "enable_raw_sockets", False)):
        rt_updates["enable_raw_sockets"] = True
    if getattr(args, "docker_network", None):
        rt_updates["docker_network"] = str(args.docker_network).strip() or None
    raw_mcp = getattr(args, "mcp_config", None)
    if raw_mcp is not None:
        mcp_path = Path(raw_mcp).expanduser()
        if not mcp_path.is_file():
            raise FileNotFoundError(f"MCP config file not found: {mcp_path}")
        rt_updates["mcp_config"] = str(mcp_path)
    return rt_updates


def _apply_scan_cli_overrides(cfg: Settings, args: argparse.Namespace) -> Settings:
    llm_updates = _build_llm_cli_overrides(args)
    rt_updates = _build_runtime_cli_overrides(cfg, args)
    updates: dict[str, Any] = {}
    if llm_updates:
        updates["llm"] = cfg.llm.model_copy(update=llm_updates)
    if rt_updates:
        updates["runtime"] = cfg.runtime.model_copy(update=rt_updates)
    return cfg.model_copy(update=updates) if updates else cfg


def _validate_scan_args(args: argparse.Namespace, role: RoleType) -> list[str]:
    if int(args.max_turns) <= 0:
        raise ValueError("--max-turns must be a positive integer.")
    return validate_requested_skills(_parse_skills(args.skills), role, max_skills=5)


async def _cleanup_scan_resources(
    *,
    run_id: str,
    bus: MissionEventBus | None,
    consumer: asyncio.Task[None] | None,
    renderer: RichMissionRenderer | None,
    session_bundle: dict[str, Any] | None,
    console: Console,
) -> None:
    if bus is not None:
        bus.close()
    if consumer is not None:
        with contextlib.suppress(Exception):
            await consumer
    if renderer is not None:
        renderer.stop()
    if session_bundle is not None:
        with contextlib.suppress(Exception):
            await session_manager.cleanup(run_id)
    cleanup_run_staging(run_id)
    if bus is not None:
        console.print(f"[dim]Events saved to {bus.events_path}[/dim]")


def _resolve_scan_role(args: argparse.Namespace) -> RoleType:
    if bool(getattr(args, "single_agent", False)) and not bool(
        getattr(args, "_role_explicit", False)
    ):
        return "BREACH"
    return cast("RoleType", str(args.role).upper())


def _print_summary_table(console: Console, result: ScanRunResult) -> None:
    table = Table(title=f"SYNAPSE Mission Summary — {result.run_id}", show_header=True)
    table.add_column("Metric", style="bold cyan")
    table.add_column("Value")
    sevs = result.severity_counts
    sev_txt = (
        f"Critical={sevs.get('critical', 0)}  High={sevs.get('high', 0)}  "
        f"Medium={sevs.get('medium', 0)}  Low={sevs.get('low', 0)}  Info={sevs.get('info', 0)}"
    )
    table.add_row("Status", result.status)
    mode_tag = "single-agent" if result.single_agent else "hierarchical"
    table.add_row("Root Role", f"{result.role} ({mode_tag})")
    table.add_row("Agents Run", str(result.agents_count))
    table.add_row("Findings", f"{result.findings_count} ({sev_txt})")
    table.add_row("Cost (USD)", f"${result.total_cost_usd:.4f}")
    table.add_row("Markdown Report", str(result.report_md_path))
    table.add_row("SARIF Report", str(result.sarif_path))
    console.print(table)


async def _run_scan(args: argparse.Namespace, console: Console) -> int:
    cfg = _apply_scan_cli_overrides(load_settings(), args)
    role = _resolve_scan_role(args)
    validated_skills = _validate_scan_args(args, role)

    targets_info = classify_targets(list(args.targets), cfg=cfg)
    run_id = generate_run_name(targets_info)

    bus: MissionEventBus | None = None
    consumer: asyncio.Task[None] | None = None
    renderer: RichMissionRenderer | None = None
    session_bundle: dict[str, Any] | None = None
    scan_result: ScanRunResult | None = None
    rem_results: list[Any] = []
    pr_outcomes: dict[str, Any] = {}

    try:
        prepared = await prepare_mission_targets(
            list(args.targets),
            cfg=cfg,
            scope_mode=args.scope_mode,
            diff_base=args.diff_base,
            run_id=run_id,
            clone_fn=clone_repository,
        )
        run_dir: Path = args.run_dir or (Path.cwd() / "synapse_runs" / run_id)
        run_dir.mkdir(parents=True, exist_ok=True)

        bus = MissionEventBus(run_dir, run_id=run_id)
        ledger = TokenCostLedger(cfg.llm)
        renderer = RichMissionRenderer(
            console=console,
            verbose=bool(args.verbose),
            live_footer=not args.no_live and console.is_terminal,
            ledger=ledger,
        )
        agent_id = f"{role.lower()}-root"
        agent_name = "SYNAPSE Core" if role == "CORE" else f"SYNAPSE {role}"
        renderer.start()
        consumer = asyncio.create_task(renderer.consume(bus))

        def _status_sink(msg: str) -> None:
            if bus is not None:
                bus.emit(
                    "mission_status",
                    agent_id=agent_id,
                    agent_name=agent_name,
                    role=role,
                    data={"status": "provisioning", "message": msg},
                )

        bus.emit(
            "mission_status",
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
            data={"status": "starting", "message": f"Provisioning sandbox ({cfg.runtime.image})"},
        )
        session_bundle = await session_manager.create_or_reuse(
            run_id,
            image=cfg.runtime.image,
            local_sources=prepared.local_sources,
            status_sink=_status_sink,
            settings=cfg,
            targets=prepared.scope_targets,
            run_dir=run_dir,
        )

        scan_result = await run_synapse_scan(
            targets=prepared.scope_targets,
            run_dir=run_dir,
            run_id=run_id,
            workspace_mounts=prepared.persisted_mounts,
            instruction=args.instruction,
            role=role,
            single_agent=bool(args.single_agent),
            scan_mode=args.mode,
            skills=validated_skills,
            is_whitebox=prepared.is_whitebox,
            is_diff_scoped=prepared.is_diff_scoped,
            diff_scope=prepared.diff_text,
            model_name=args.model,
            max_turns=int(args.max_turns),
            max_agents=args.max_agents,
            max_concurrency=args.max_concurrency,
            disable_dedupe=bool(args.no_dedupe),
            settings=cfg,
            event_bus=bus,
            session_bundle=session_bundle,
            caido_client=session_bundle.get("caido_client"),
            ledger=ledger,
        )
        if scan_result.status == "completed" and scan_result.findings_count > 0:
            rem_results, pr_outcomes = await run_warm_post_scan_remediation(
                args=args,
                cfg=cfg,
                run_dir=run_dir,
                session_bundle=session_bundle,
                renderer=renderer,
                bus=bus,
                console=console,
                ledger=ledger,
            )
            report_state_after = ReportState.from_run_dir(run_dir)
            rem_agents = sum(1 + len(r.attempts) for r in rem_results)
            scan_result = ScanRunResult(
                run_id=scan_result.run_id,
                run_dir=scan_result.run_dir,
                status=scan_result.status,
                role=scan_result.role,
                single_agent=scan_result.single_agent,
                executive_summary=scan_result.executive_summary,
                findings_count=len(report_state_after.list_findings()),
                severity_counts=report_state_after.severity_counts(),
                report_md_path=scan_result.report_md_path,
                sarif_path=scan_result.sarif_path,
                vulns_json_path=scan_result.vulns_json_path,
                agents_count=scan_result.agents_count + rem_agents,
                root_result=scan_result.root_result,
                total_cost_usd=ledger.snapshot().total_cost_usd,
            )
        return 0 if scan_result.status == "completed" else 1
    finally:
        await _cleanup_scan_resources(
            run_id=run_id,
            bus=bus,
            consumer=consumer,
            renderer=renderer,
            session_bundle=session_bundle,
            console=console,
        )
        if rem_results:
            print_remediation_summary(console, rem_results, pr_outcomes)
        if scan_result is not None:
            _print_summary_table(console, scan_result)


def _run_async_command(
    coro: Any,
    *,
    console: Console,
    failure_label: str,
) -> int:
    try:
        return int(asyncio.run(coro))
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted by operator.[/yellow]")
        return 130
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold red]{failure_label}:[/bold red] {exc}")
        return 1


def _run_scan_tui(args: argparse.Namespace) -> int:
    cfg = _apply_scan_cli_overrides(load_settings(), args)
    role = _resolve_scan_role(args)
    validated_skills = _validate_scan_args(args, role)
    targets_info = classify_targets(list(args.targets), cfg=cfg)
    run_id = generate_run_name(targets_info)
    run_dir: Path = args.run_dir or (Path.cwd() / "synapse_runs" / run_id)
    app = SynapseTUIApp(
        live_scan_config=LiveScanConfig(
            raw_targets=list(args.targets),
            run_dir=run_dir,
            run_id=run_id,
            role=role,
            single_agent=bool(args.single_agent),
            scan_mode=args.mode,
            skills=validated_skills,
            instruction=args.instruction,
            model=args.model,
            scope_mode=args.scope_mode,
            diff_base=args.diff_base,
            max_turns=int(args.max_turns),
            max_agents=args.max_agents,
            max_concurrency=args.max_concurrency,
            no_dedupe=bool(args.no_dedupe),
            auto_remediate=bool(args.auto_remediate),
            auto_pr=bool(args.auto_pr),
            draft_pr=bool(args.draft_pr),
            max_gate_retries=args.max_gate_retries,
            settings=cfg,
        ),
        verbose=bool(args.verbose),
        theme_name=str(args.theme),
    )
    rc = app.run()
    return int(rc) if rc is not None else 0


def _run_tui_attach(args: argparse.Namespace, console: Console) -> int:
    base_dir = args.runs_dir
    run_dir: Path | None = None
    if args.run_id:
        try:
            run_dir = resolve_run_dir(args.run_id, base_dir=base_dir)
        except FileNotFoundError as exc:
            console.print(f"[bold red]Run not found:[/bold red] {exc}")
            return 1
    else:
        run_dir = discover_latest_run_dir(base_dir)

    app = SynapseTUIApp(
        run_dir=run_dir,
        verbose=bool(args.verbose),
        theme_name=str(args.theme),
    )
    rc = app.run()
    return int(rc) if rc is not None else 0


def _run_replay(args: argparse.Namespace, console: Console) -> int:
    if not args.events_path.is_file():
        console.print(f"[bold red]Events file not found:[/bold red] {args.events_path}")
        return 1
    replayed = replay_events_file(
        args.events_path,
        verbose=bool(args.verbose),
        console=console,
    )
    console.print(f"[dim]Replayed {replayed} events.[/dim]")
    return 0


def _run_serve_cmd(args: argparse.Namespace) -> int:
    run_server(
        host=args.host,
        port=args.port,
        runs_dir=args.runs_dir,
        api_key=args.api_key,
        allow_unauthenticated=bool(getattr(args, "allow_unauthenticated", False)),
        allowed_workspace_roots=getattr(args, "allow_workspace_root", None),
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI main entry point registered as the ``synapse`` console script."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()

    dispatch: dict[str, Callable[[], int]] = {
        "scan": lambda: (
            _run_scan_tui(args)
            if args.tui
            else _run_async_command(
                _run_scan(args, console), console=console, failure_label="Scan failed"
            )
        ),
        "tui": lambda: _run_tui_attach(args, console),
        "serve": lambda: _run_serve_cmd(args),
        "remediate": lambda: _run_async_command(
            run_remediate_command(args, console),
            console=console,
            failure_label="Remediation failed",
        ),
        "pr": lambda: _run_async_command(
            run_pr_command(args, console),
            console=console,
            failure_label="PR generation failed",
        ),
        "replay": lambda: _run_replay(args, console),
    }
    handler = dispatch.get(args.command)
    return handler() if handler is not None else 1


if __name__ == "__main__":
    sys.exit(main())
