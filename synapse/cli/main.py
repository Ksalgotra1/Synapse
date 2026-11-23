"""SYNAPSE CLI entrypoint (`synapse scan`, `synapse replay`, and upcoming workflow verbs)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import shutil
import sys
import tempfile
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
from synapse.config.loader import load_settings
from synapse.config.settings import DEFAULT_MAX_TURNS
from synapse.core.runner import ScanRunResult, run_synapse_scan
from synapse.llm.request_log import TokenCostLedger
from synapse.report.state import ReportState
from synapse.runtime import session_manager
from synapse.runtime.api_spec import fetch_postman_collection
from synapse.runtime.intake import (
    assign_workspace_subdirs,
    clone_repository,
    collect_local_sources,
    dedupe_local_targets,
    generate_run_name,
    infer_target_type,
    is_whitebox_scan,
    resolve_diff_scope_context,
    rewrite_localhost_targets,
    stage_api_specs,
    write_fetched_collection,
)
from synapse.server.events import MissionEventBus
from synapse.skills import validate_requested_skills


if TYPE_CHECKING:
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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="synapse",
        description="SYNAPSE — autonomous security discovery, validation, and verified remediation",
    )
    sub = parser.add_subparsers(dest="command", required=True)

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

    replay = sub.add_parser("replay", help="Replay a recorded events.jsonl trace cleanly")
    replay.add_argument("events_path", type=Path, help="Path to <run_dir>/events.jsonl")
    replay.add_argument("--verbose", action="store_true")

    rem = sub.add_parser("remediate", help="Run MEND <-> GATE remediation for a completed run")
    rem.add_argument("run_id", help="Run ID under synapse_runs/ or path to a run directory")
    rem.add_argument("--findings", action="append", default=None, help="Comma-separated report IDs")
    rem.add_argument("--all", action="store_true", help="Remediate all findings in the run")
    rem.add_argument("--model", default=None, help="LLM model identifier override")
    rem.add_argument("--max-turns", type=int, default=120)
    rem.add_argument("--max-gate-retries", type=int, default=None)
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

    sub.add_parser("tui", help="Interactive Textual split-pane TUI (coming soon)")
    sub.add_parser("serve", help="Start FastAPI REST + SSE server (coming soon)")
    return parser


def _validate_scan_args(args: argparse.Namespace, role: RoleType) -> list[str]:
    if int(args.max_turns) <= 0:
        raise ValueError("--max-turns must be a positive integer.")
    return validate_requested_skills(_parse_skills(args.skills), role, max_skills=5)


def _classify_targets(
    raw_targets: list[str],
    *,
    cfg: Settings,
) -> list[dict[str, Any]]:
    targets_info: list[dict[str, Any]] = []
    for raw in raw_targets:
        t_type, details = infer_target_type(raw, github_server_url=cfg.github.server_url)
        targets_info.append({"type": t_type, "original": raw, "details": details})
    deduped = dedupe_local_targets(targets_info)
    assign_workspace_subdirs(deduped)
    return deduped


def _prepare_targets(
    targets_info: list[dict[str, Any]],
    *,
    run_id: str,
    cfg: Settings,
    scope_mode: str,
    diff_base: str | None,
) -> tuple[list[dict[str, Any]], str | None]:
    for target in targets_info:
        details = target["details"]
        if target["type"] == "repository":
            details["cloned_repo_path"] = clone_repository(
                details["target_repo"],
                run_id,
                token=cfg.github.token,
            )
        elif target["type"] == "api_spec" and details.get("source") == "postman_api":
            uid = details["collection_uid"]
            collection = fetch_postman_collection(uid, cfg.integrations.postman_api_key or "")
            details["target_spec"] = write_fetched_collection(collection, uid)

    rewrite_localhost_targets(targets_info, "host.docker.internal")
    local_sources = collect_local_sources(targets_info)
    local_sources.extend(stage_api_specs(targets_info, run_id))

    diff_input = [
        {
            "source_path": str(src["source_path"]),
            "workspace_subdir": str(src.get("workspace_subdir") or ""),
        }
        for src in local_sources
        if src.get("source_path")
    ]
    diff_result = resolve_diff_scope_context(
        diff_input,
        scope_mode=scope_mode,
        diff_base=diff_base,
        non_interactive=True,
    )
    diff_text = diff_result.instruction_block if diff_result.active else None
    return local_sources, diff_text


def _build_scope_targets(targets_info: list[dict[str, Any]]) -> list[dict[str, Any]]:
    scope_targets: list[dict[str, Any]] = []
    for target in targets_info:
        details = target.get("details") or {}
        t_type = target["type"]
        if t_type == "web_application":
            original = details.get("target_url") or target["original"]
        elif t_type == "ip_address":
            original = details.get("target_ip") or target["original"]
        elif t_type == "api_spec":
            original = details.get("workspace_path") or target["original"]
        else:
            original = target["original"]
        scope_targets.append(
            {
                "type": t_type,
                "original": original,
                "workspace_subdir": details.get("workspace_subdir"),
            }
        )
    return scope_targets


def _cleanup_run_staging(run_id: str) -> None:
    tmp_root = Path(tempfile.gettempdir())
    for subdir in ("synapse_repos", "synapse_api_specs"):
        shutil.rmtree(tmp_root / subdir / run_id, ignore_errors=True)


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
    _cleanup_run_staging(run_id)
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


def _build_persisted_mounts(
    targets_info: list[dict[str, Any]],
    local_sources: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_subdir: dict[str, dict[str, Any]] = {}
    for target in targets_info:
        details = target.get("details") or {}
        subdir = str(details.get("workspace_subdir") or "").strip()
        if subdir:
            by_subdir[subdir] = target
    enriched: list[dict[str, Any]] = []
    for src in local_sources:
        item = dict(src)
        subdir = str(item.get("workspace_subdir") or "").strip()
        t_info = by_subdir.get(subdir)
        if t_info is not None:
            item["source_type"] = t_info.get("type", "local_code")
            repo_url = (t_info.get("details") or {}).get("target_repo")
            if repo_url and item["source_type"] == "repository":
                item["repo_url"] = str(repo_url)
        enriched.append(item)
    return enriched


async def _run_scan(args: argparse.Namespace, console: Console) -> int:
    cfg = load_settings()
    if args.model:
        cfg = cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"model": args.model})})
    role = _resolve_scan_role(args)
    validated_skills = _validate_scan_args(args, role)

    targets_info = _classify_targets(list(args.targets), cfg=cfg)
    run_id = generate_run_name(targets_info)

    bus: MissionEventBus | None = None
    consumer: asyncio.Task[None] | None = None
    renderer: RichMissionRenderer | None = None
    session_bundle: dict[str, Any] | None = None
    scan_result: ScanRunResult | None = None
    rem_results: list[Any] = []
    pr_outcomes: dict[str, Any] = {}

    try:
        local_sources, diff_text = _prepare_targets(
            targets_info,
            run_id=run_id,
            cfg=cfg,
            scope_mode=args.scope_mode,
            diff_base=args.diff_base,
        )
        run_dir: Path = args.run_dir or (Path.cwd() / "synapse_runs" / run_id)
        run_dir.mkdir(parents=True, exist_ok=True)

        bus = MissionEventBus(run_dir, run_id=run_id)
        ledger = TokenCostLedger()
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
            local_sources=local_sources,
            status_sink=_status_sink,
            settings=cfg,
        )

        persisted_mounts = _build_persisted_mounts(targets_info, local_sources)
        scan_result = await run_synapse_scan(
            targets=_build_scope_targets(targets_info),
            run_dir=run_dir,
            run_id=run_id,
            workspace_mounts=persisted_mounts,
            instruction=args.instruction,
            role=role,
            single_agent=bool(args.single_agent),
            scan_mode=args.mode,
            skills=validated_skills,
            is_whitebox=is_whitebox_scan(targets_info),
            is_diff_scoped=bool(diff_text),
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
        if scan_result.findings_count > 0:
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


def main(argv: list[str] | None = None) -> int:
    """CLI main entry point registered as the ``synapse`` console script."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()

    if args.command == "scan":
        return _run_async_command(
            _run_scan(args, console), console=console, failure_label="Scan failed"
        )
    if args.command == "remediate":
        return _run_async_command(
            run_remediate_command(args, console),
            console=console,
            failure_label="Remediation failed",
        )
    if args.command == "pr":
        return _run_async_command(
            run_pr_command(args, console),
            console=console,
            failure_label="PR generation failed",
        )
    if args.command == "replay":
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

    console.print(
        f"[cyan]`synapse {args.command}` is not yet enabled. "
        "Use `synapse scan`, `synapse remediate`, `synapse pr`, or `synapse replay`.[/cyan]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
