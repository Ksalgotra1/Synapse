"""Interactive post-scan remediation, ``synapse remediate``, and ``synapse pr`` workflows."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.panel import Panel
from rich.table import Table

from synapse.cli.renderer import RichMissionRenderer
from synapse.config.loader import load_settings
from synapse.llm.request_log import TokenCostLedger
from synapse.remediation.github_pr import (
    PRPublishResult,
    PRStageResult,
    parse_github_remote,
    publish_github_pr,
    resolve_github_access_token,
    stage_fix_branch_and_proposal,
)
from synapse.remediation.pipeline import RemediationResult, remediate_findings
from synapse.report.state import ReportState, resolve_run_dir, sanitize_workspace_mounts
from synapse.runtime import session_manager
from synapse.runtime.intake import clone_repository
from synapse.server.events import MissionEventBus


if TYPE_CHECKING:
    import argparse
    from collections.abc import Mapping, Sequence

    from rich.console import Console

    from synapse.config.settings import Settings


def parse_finding_ids(raw_items: Sequence[str] | None) -> list[str]:
    """Parse comma-separated finding IDs while preserving caller order."""
    selected: list[str] = []
    for entry in raw_items or ():
        for part in str(entry).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in selected:
                selected.append(cleaned)
    return selected


def prompt_post_scan_remediation(
    console: Console,
    findings: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Prompt interactively for which filed findings should enter ``MEND <-> GATE``."""
    if not findings:
        return []
    table = Table(title="Findings Eligible for Verified Remediation", show_header=True)
    table.add_column("ID", style="bold cyan")
    table.add_column("Severity")
    table.add_column("Title")
    table.add_column("Surface")
    available_ids: list[str] = []
    by_lower: dict[str, str] = {}
    for item in findings:
        rid = str(item.get("report_id") or "")
        if not rid:
            continue
        available_ids.append(rid)
        by_lower[rid.lower()] = rid
        surface = str(item.get("endpoint") or item.get("manifest_path") or "")
        table.add_row(
            rid,
            str(item.get("severity") or "").upper(),
            str(item.get("title") or ""),
            surface,
        )
    console.print(table)
    try:
        raw_reply = input(
            "Remediate findings with MEND <-> GATE? [all / vuln-0001,... / none] (default: none): "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        return []
    if not raw_reply or raw_reply.lower() in ("none", "n", "no"):
        return []
    if raw_reply.lower() in ("all", "a", "*"):
        return available_ids
    chosen: list[str] = []
    for tok in parse_finding_ids([raw_reply]):
        canonical = by_lower.get(tok.lower())
        if canonical is None:
            console.print(f"[yellow]Ignoring unknown finding ID {tok!r}.[/yellow]")
        elif canonical not in chosen:
            chosen.append(canonical)
    return chosen


def print_remediation_summary(
    console: Console,
    results: Sequence[RemediationResult],
    pr_outcomes: Mapping[str, PRStageResult | PRPublishResult] | None = None,
) -> None:
    """Print a concise Rich summary table for ``MEND <-> GATE`` and PR staging/publication."""
    if not results:
        return
    table = Table(title="SYNAPSE Remediation Summary", show_header=True)
    table.add_column("Finding", style="bold cyan")
    table.add_column("GATE Verdict")
    table.add_column("Attempts", justify="right")
    table.add_column("Diff SHA-256")
    table.add_column("Patch / PR")
    for res in results:
        verdict_txt = (
            "[bold green]APPROVE[/bold green]"
            if res.approved
            else f"[bold red]{res.decision.upper()}[/bold red]"
        )
        pr_col = str(res.patch_path) if res.patch_path else (res.reason[:70] if res.reason else "-")
        if pr_outcomes and res.report_id in pr_outcomes:
            outcome = pr_outcomes[res.report_id]
            if isinstance(outcome, PRPublishResult):
                if outcome.published and outcome.pr_url:
                    pr_col = f"{outcome.pr_url} ({'draft' if outcome.draft else 'open'})"
                elif outcome.blocked_by_policy:
                    pr_col = f"blocked by SECURITY.md; staged {outcome.staged.branch_name}"
            else:
                pr_col = f"staged {outcome.branch_name} -> {outcome.proposal_md_path.name}"
        table.add_row(
            res.report_id,
            verdict_txt,
            str(len(res.attempts)),
            res.diff_sha256[:12] if res.diff_sha256 else "-",
            pr_col,
        )
    console.print(table)


def _has_mountable_source(mounts: Sequence[Mapping[str, Any]]) -> bool:
    return any(
        str(m.get("workspace_subdir") or "").strip() not in ("", "api-specs")
        for m in mounts
    )


async def _resolve_token_for_repo_url(repo_url: str, *, cfg: Settings) -> str | None:
    has_creds = bool(
        (cfg.github.token or "").strip()
        or (cfg.github.app_id and cfg.github.app_installation_id and cfg.github.app_private_key)
    )
    if not has_creds:
        return None
    if repo_url.startswith(("http://", "https://")):
        try:
            ref = parse_github_remote(repo_url, server_url=cfg.github.server_url)
            return await resolve_github_access_token(cfg, api_base=ref.api_base)
        except Exception:  # noqa: BLE001
            return (cfg.github.token or "").strip() or None
    return None


async def _maybe_stage_or_publish_prs(
    *,
    report_state: ReportState,
    rem_results: Sequence[RemediationResult],
    cfg: Settings,
    draft: bool,
    console: Console,
) -> dict[str, PRStageResult | PRPublishResult]:
    outcomes: dict[str, PRStageResult | PRPublishResult] = {}
    has_creds = bool(
        (cfg.github.token or "").strip()
        or (cfg.github.app_id and cfg.github.app_installation_id and cfg.github.app_private_key)
    )
    for res in rem_results:
        if not res.approved:
            continue
        try:
            if has_creds:
                outcomes[res.report_id] = await publish_github_pr(
                    report_state=report_state,
                    report_id=res.report_id,
                    draft=draft,
                    settings=cfg,
                )
            else:
                outcomes[res.report_id] = stage_fix_branch_and_proposal(
                    report_state=report_state,
                    report_id=res.report_id,
                )
        except Exception as exc:  # noqa: BLE001
            console.print(f"[yellow]PR preparation skipped for {res.report_id}: {exc}[/yellow]")
    return outcomes


async def run_warm_post_scan_remediation(
    *,
    args: argparse.Namespace,
    cfg: Settings,
    run_dir: Path,
    session_bundle: dict[str, Any],
    renderer: RichMissionRenderer | None,
    bus: MissionEventBus,
    console: Console,
    ledger: TokenCostLedger | None = None,
) -> tuple[list[RemediationResult], dict[str, PRStageResult | PRPublishResult]]:
    """Run optional ``MEND <-> GATE`` remediation inside ``synapse scan`` before teardown."""
    if getattr(args, "no_remediate", False):
        return [], {}
    report_state = ReportState.from_run_dir(run_dir, event_bus=bus)
    findings = report_state.list_findings()
    if not findings:
        return [], {}

    auto_rem = bool(getattr(args, "auto_remediate", False) or cfg.remediation.auto_remediate)
    if not _has_mountable_source(report_state.workspace_mounts):
        if auto_rem:
            console.print(
                "[dim]Skipping post-scan remediation: no source repository/directory mounted.[/dim]"
            )
        return [], {}

    if auto_rem:
        selected = [str(f["report_id"]) for f in findings]
    elif console.is_terminal and sys.stdin.isatty():
        if renderer is not None:
            renderer.stop()
        selected = prompt_post_scan_remediation(console, findings)
        if not selected:
            return [], {}
        if renderer is not None:
            renderer.start()
    else:
        return [], {}

    raw_max_turns = getattr(args, "max_turns", None)
    rem_max_turns = min(int(raw_max_turns), 120) if raw_max_turns is not None else 120
    rem_results = await remediate_findings(
        selected,
        report_state=report_state,
        session_bundle=session_bundle,
        settings=cfg,
        event_bus=bus,
        model_name=getattr(args, "model", None),
        max_turns=rem_max_turns,
        max_gate_retries=getattr(args, "max_gate_retries", None),
        ledger=ledger,
    )
    pr_outcomes: dict[str, PRStageResult | PRPublishResult] = {}
    if getattr(args, "auto_pr", False) or cfg.remediation.auto_pr:
        pr_outcomes = await _maybe_stage_or_publish_prs(
            report_state=report_state,
            rem_results=rem_results,
            cfg=cfg,
            draft=bool(getattr(args, "draft_pr", False)),
            console=console,
        )
    return rem_results, pr_outcomes


async def _remount_sources_for_cold_run(
    mounts: Sequence[Mapping[str, Any]],
    *,
    temp_session_id: str,
    cfg: Settings,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    local_sources: list[dict[str, Any]] = []
    sanitized_mounts: list[dict[str, Any]] = []
    for mount in mounts:
        subdir = str(mount.get("workspace_subdir") or "").strip()
        if not subdir or subdir == "api-specs":
            continue
        src_path = str(mount.get("host_source_path") or mount.get("source_path") or "").strip()
        repo_url = str(mount.get("repo_url") or "").strip()
        if src_path and Path(src_path).is_dir():
            resolved = str(Path(src_path).resolve())
            local_sources.append(
                {
                    "source_path": resolved,
                    "workspace_subdir": subdir,
                    "protect_metadata": bool(mount.get("protect_metadata", True)),
                    "read_only": bool(mount.get("read_only", False)),
                }
            )
            sanitized_mounts.append({**dict(mount), "host_source_path": resolved})
        elif repo_url:
            clone_token = await _resolve_token_for_repo_url(repo_url, cfg=cfg)
            cloned = clone_repository(
                repo_url, temp_session_id, dest_name=subdir, token=clone_token
            )
            local_sources.append(
                {
                    "source_path": cloned,
                    "workspace_subdir": subdir,
                    "protect_metadata": False,
                    "read_only": False,
                }
            )
            sanitized_mounts.append(
                {**dict(mount), "source_type": "repository", "host_source_path": cloned}
            )
    return local_sources, sanitized_mounts


def _select_findings_for_command(
    *,
    findings: Sequence[Mapping[str, Any]],
    raw_findings: Sequence[str] | None,
    select_all: bool,
    console: Console,
) -> tuple[list[str], int | None]:
    all_ids = [str(f["report_id"]) for f in findings]
    explicit_ids = parse_finding_ids(raw_findings)
    if explicit_ids:
        unknown = [fid for fid in explicit_ids if fid not in set(all_ids)]
        if unknown:
            console.print(f"[bold red]Unknown finding IDs:[/bold red] {', '.join(unknown)}")
            return [], 1
        return explicit_ids, None
    if select_all or not (console.is_terminal and sys.stdin.isatty()):
        return all_ids, None
    chosen = prompt_post_scan_remediation(console, findings)
    return chosen, (0 if not chosen else None)


async def run_remediate_command(args: argparse.Namespace, console: Console) -> int:
    """Execute standalone ``synapse remediate <run_id>`` on a cold sandbox container."""
    cfg = load_settings()
    if args.model:
        cfg = cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"model": args.model})})

    run_dir = resolve_run_dir(args.run_id)
    probe_state = ReportState.from_run_dir(run_dir)
    findings = probe_state.list_findings()
    if not findings:
        console.print(f"[yellow]No findings present in {run_dir}.[/yellow]")
        return 0

    selected, early_code = _select_findings_for_command(
        findings=findings,
        raw_findings=args.findings,
        select_all=bool(args.all),
        console=console,
    )
    if early_code is not None:
        return early_code

    temp_session_id = f"remediate-{probe_state.run_id}-{uuid.uuid4().hex[:6]}"
    local_sources, active_mounts = await _remount_sources_for_cold_run(
        probe_state.workspace_mounts,
        temp_session_id=temp_session_id,
        cfg=cfg,
    )
    if not local_sources:
        console.print(
            "[bold red]No remountable local directory or git repository in run.json.[/bold red]"
        )
        return 1

    bus = MissionEventBus(run_dir, run_id=probe_state.run_id)
    ledger = TokenCostLedger()
    report_state = ReportState.from_run_dir(run_dir, event_bus=bus)
    report_state.workspace_mounts = sanitize_workspace_mounts(active_mounts)
    renderer = RichMissionRenderer(
        console=console,
        verbose=bool(args.verbose),
        live_footer=not args.no_live and console.is_terminal,
        ledger=ledger,
    )
    renderer.start()
    consumer = asyncio.create_task(renderer.consume(bus))
    session_bundle: dict[str, Any] | None = None
    rem_results: list[RemediationResult] = []
    pr_outcomes: dict[str, PRStageResult | PRPublishResult] = {}

    try:
        session_bundle = await session_manager.create_or_reuse(
            temp_session_id,
            image=cfg.runtime.image,
            local_sources=local_sources,
            settings=cfg,
        )
        rem_results = await remediate_findings(
            selected,
            report_state=report_state,
            session_bundle=session_bundle,
            workspace_mounts=active_mounts,
            settings=cfg,
            event_bus=bus,
            model_name=args.model,
            max_turns=int(args.max_turns),
            max_gate_retries=args.max_gate_retries,
            ledger=ledger,
        )
        if args.auto_pr or cfg.remediation.auto_pr:
            pr_outcomes = await _maybe_stage_or_publish_prs(
                report_state=report_state,
                rem_results=rem_results,
                cfg=cfg,
                draft=bool(args.draft_pr),
                console=console,
            )
    finally:
        bus.close()
        with contextlib.suppress(Exception):
            await consumer
        renderer.stop()
        if session_bundle is not None:
            with contextlib.suppress(Exception):
                await session_manager.cleanup(temp_session_id)
        shutil.rmtree(
            Path(tempfile.gettempdir()) / "synapse_repos" / temp_session_id,
            ignore_errors=True,
        )

    print_remediation_summary(console, rem_results, pr_outcomes)
    return 1 if any(res.decision == "error" for res in rem_results) else 0


async def run_pr_command(args: argparse.Namespace, console: Console) -> int:
    """Execute host-only ``synapse pr <run_id> <finding_id>`` (zero Docker required)."""
    cfg = load_settings()
    run_dir = resolve_run_dir(args.run_id)
    probe_state = ReportState.from_run_dir(run_dir)
    bus = MissionEventBus(run_dir, run_id=probe_state.run_id)
    report_state = ReportState.from_run_dir(run_dir, event_bus=bus)
    repo_override = Path(args.repo_path).expanduser().resolve() if args.repo_path else None

    try:
        if args.publish:
            pub = await publish_github_pr(
                report_state=report_state,
                report_id=args.finding_id,
                repo_path=repo_override,
                base_branch=args.base,
                remote=args.remote,
                draft=bool(args.draft),
                force_publish=bool(args.force_publish),
                settings=cfg,
            )
            if pub.blocked_by_policy:
                console.print(
                    Panel(pub.message, title="SECURITY.md Policy Guard", border_style="yellow")
                )
                return 1
            console.print(
                Panel(
                    f"Branch: {pub.staged.branch_name}\nCommit: {pub.staged.commit_sha}\n"
                    f"URL: {pub.pr_url}\nProposal: {pub.staged.proposal_md_path}",
                    title=f"Published PR #{pub.pr_number}",
                    border_style="green",
                )
            )
            return 0

        clone_token: str | None = None
        if repo_override is None:
            for mount in report_state.workspace_mounts:
                host_src = str(mount.get("host_source_path") or "").strip()
                repo_url = str(mount.get("repo_url") or "").strip()
                if repo_url and (not host_src or not Path(host_src).is_dir()):
                    clone_token = await _resolve_token_for_repo_url(repo_url, cfg=cfg)
                    if clone_token:
                        break

        staged = stage_fix_branch_and_proposal(
            report_state=report_state,
            report_id=args.finding_id,
            repo_path=repo_override,
            base_branch=args.base,
            token=clone_token,
        )
        policy_note = (
            f"\nPolicy: {staged.governance.security_policy_path} advises private disclosure"
            if staged.governance.advises_private_disclosure
            else ""
        )
        console.print(
            Panel(
                f"Branch: {staged.branch_name}\nBase: {staged.base_branch}\n"
                f"Commit: {staged.commit_sha}\nSHA-256: {staged.patch_sha256}\n"
                f"Proposal: {staged.proposal_md_path}{policy_note}",
                title=f"Staged Per-Exploit Fix Branch ({staged.report_id})",
                border_style="cyan",
            )
        )
        return 0
    finally:
        bus.close()


__all__ = [
    "parse_finding_ids",
    "print_remediation_summary",
    "prompt_post_scan_remediation",
    "run_pr_command",
    "run_remediate_command",
    "run_warm_post_scan_remediation",
]
