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

from synapse.agent.factory import build_synapse_agent
from synapse.cli.renderer import RichMissionRenderer, replay_events_file
from synapse.config.loader import load_settings
from synapse.config.settings import DEFAULT_MAX_TURNS
from synapse.core.execution import AgentRunContext, run_agent_loop
from synapse.core.inputs import build_initial_task_input
from synapse.core.sessions import create_agent_session
from synapse.llm.request_log import RequestLogger, TokenCostLedger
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
        default="BREACH",
        help="Agent role archetype (default: BREACH)",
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
    scan.add_argument("--verbose", action="store_true")
    scan.add_argument("--no-live", action="store_true", help="Disable Live footer updates")

    replay = sub.add_parser("replay", help="Replay a recorded events.jsonl trace cleanly")
    replay.add_argument("events_path", type=Path, help="Path to <run_dir>/events.jsonl")
    replay.add_argument("--verbose", action="store_true")

    sub.add_parser("tui", help="Interactive Textual split-pane TUI (coming soon)")
    rem = sub.add_parser("remediate", help="Run MEND <-> GATE remediation (coming soon)")
    rem.add_argument("run_id")
    pr = sub.add_parser("pr", help="Generate/publish per-exploit GitHub PR (coming soon)")
    pr.add_argument("run_id")
    pr.add_argument("finding_id")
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


async def _run_scan(args: argparse.Namespace, console: Console) -> int:
    cfg = load_settings()
    if args.model:
        cfg = cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"model": args.model})})
    role = cast("RoleType", str(args.role).upper())
    validated_skills = _validate_scan_args(args, role)

    targets_info = _classify_targets(list(args.targets), cfg=cfg)
    run_id = generate_run_name(targets_info)

    bus: MissionEventBus | None = None
    consumer: asyncio.Task[None] | None = None
    renderer: RichMissionRenderer | None = None
    session_bundle: dict[str, Any] | None = None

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
        ledger = TokenCostLedger(cfg.llm)
        req_logger = RequestLogger(run_dir)
        renderer = RichMissionRenderer(
            console=console,
            verbose=bool(args.verbose),
            live_footer=not args.no_live and console.is_terminal,
            ledger=ledger,
        )

        agent_id = f"{role.lower()}-root"
        agent_name = f"{role} Agent"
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
        agent = build_synapse_agent(
            name=agent_name,
            role=role,
            skills=validated_skills,
            scan_mode=args.mode,
            is_whitebox=is_whitebox_scan(targets_info),
            is_diff_scoped=bool(diff_text),
            model_name=args.model,
            settings=cfg,
        )
        initial_input = build_initial_task_input(
            targets=_build_scope_targets(targets_info),
            workspace_mounts=local_sources,
            instruction=args.instruction,
            scan_mode=args.mode,
            role=role,
            diff_scope=diff_text,
        )
        sqlite_session = create_agent_session(run_dir, agent_id)
        try:
            run_ctx = AgentRunContext(
                run_id=run_id,
                run_dir=run_dir,
                agent_id=agent_id,
                agent_name=agent_name,
                role=role,
                caido_client=session_bundle["caido_client"],
                event_bus=bus,
                ledger=ledger,
                request_logger=req_logger,
                settings=cfg,
                model_name=args.model,
            )
            result = await run_agent_loop(
                agent=agent,
                session_bundle=session_bundle,
                run_ctx=run_ctx,
                initial_input=initial_input,
                sqlite_session=sqlite_session,
                max_turns=int(args.max_turns),
            )
        finally:
            sqlite_session.close()
        return 0 if result.status == "completed" else 1
    finally:
        await _cleanup_scan_resources(
            run_id=run_id,
            bus=bus,
            consumer=consumer,
            renderer=renderer,
            session_bundle=session_bundle,
            console=console,
        )


def main(argv: list[str] | None = None) -> int:
    """CLI main entry point registered as the ``synapse`` console script."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()

    if args.command == "scan":
        try:
            return asyncio.run(_run_scan(args, console))
        except KeyboardInterrupt:
            console.print("[yellow]Interrupted by operator.[/yellow]")
            return 130
        except Exception as exc:  # noqa: BLE001
            console.print(f"[bold red]Scan failed:[/bold red] {exc}")
            return 1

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
        "Use `synapse scan` or `synapse replay`.[/cyan]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
