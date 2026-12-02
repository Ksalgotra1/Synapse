"""Bounded ``MEND <-> GATE`` evaluator-optimizer remediation pipeline."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from synapse.agent.factory import build_synapse_agent
from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL
from synapse.core.execution import AgentRunContext, run_agent_loop
from synapse.core.sessions import create_agent_session, sanitize_session_for_resume
from synapse.llm.reasoning_stream import KeyPoolManager, is_quota_or_auth_exhausted
from synapse.llm.request_log import RequestLogger, TokenCostLedger
from synapse.remediation.prompts import (
    build_gate_prompt,
    build_mend_prompt,
    build_mend_resume_prompt,
    build_mend_retry_prompt,
    extract_fix_pr_body,
    extract_fix_pr_title,
)
from synapse.remediation.scratch import (
    DiffCaptureResult,
    ScratchWorkspaceInfo,
    capture_scratch_diff,
    cleanup_scratch_workspace,
    non_cache_untracked_files,
    parse_unified_diff_hunks,
    prepare_scratch_workspace,
    resolve_workspace_subdir_for_finding,
    snapshot_attempt_patch,
)
from synapse.remediation.verifier import (
    HarnessVerificationReport,
    is_test_file_path,
    run_harness_checks,
)
from synapse.report.writer import atomic_write_json
from synapse.runtime.egress_policy import offline_policy
from synapse.runtime.egress_sidecar import SharedExclusiveGate
from synapse.tools.agents_graph import extract_gate_verdict_json
from synapse.tools.blackboard import CoverageStore, NotesStore
from synapse.tools.registry import build_mission_tools
from synapse.tools.threat_model import ThreatModelStore


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from agents import SQLiteSession
    from agents.models.interface import ModelProvider

    from synapse.config.settings import Settings
    from synapse.core.execution import AgentLoopResult
    from synapse.report.state import ReportState
    from synapse.server.events import MissionEventBus


@dataclass(frozen=True)
class RemediationAttempt:
    """Telemetry and verdict record for a single ``MEND -> GATE`` cycle."""

    attempt: int
    mend_agent_id: str
    gate_agent_id: str
    decision: Literal["approve", "withhold"]
    diff_sha256: str
    gate_reported_sha256: str
    reason: str
    scope: str
    untracked_files: list[str] = field(default_factory=list)
    provenance_error: str | None = None
    harness_report: HarnessVerificationReport | None = None
    pr_title: str = ""
    pr_body: str = ""
    withhold_category: str = ""


@dataclass(frozen=True)
class RemediationResult:
    """Final outcome of bounded ``MEND <-> GATE`` remediation for one finding."""

    report_id: str
    approved: bool
    decision: Literal["approve", "withhold", "error"]
    diff_sha256: str
    patch_path: Path | None
    metadata_path: Path | None
    attempts: list[RemediationAttempt]
    reason: str
    scope: str
    reviewer_agent_id: str | None
    cost_usd: float
    error: str | None = None


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp_path.write_bytes(data)
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _unwrap_finish_summary(raw_output: Any, extra: Mapping[str, Any]) -> str:
    explicit = extra.get("_finish_summary")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    text = str(raw_output or "").strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
    except ValueError:
        return text
    if isinstance(parsed, dict) and isinstance(parsed.get("summary"), str):
        return str(parsed["summary"]).strip()
    return text


def _verify_gate_provenance(
    *,
    raw_decision: str,
    gate_sha: str,
    pre_capture: DiffCaptureResult,
    post_capture: DiffCaptureResult,
) -> tuple[Literal["approve", "withhold"], str | None]:
    errors: list[str] = []
    if not pre_capture.tag_intact or not post_capture.tag_intact:
        errors.append("Scratch baseline tag `synapse-base` was altered.")
    if post_capture.workspace_dirty_delta:
        errors.append(
            f"Reference /workspace tree was modified: {post_capture.workspace_dirty_delta[:5]}"
        )
    if post_capture.diff_sha256 != pre_capture.diff_sha256:
        errors.append(
            "Scratch diff changed during read-only GATE audit "
            f"(before={pre_capture.diff_sha256[:12]}, after={post_capture.diff_sha256[:12]})."
        )
    post_untracked = non_cache_untracked_files(post_capture.untracked_files)
    if post_untracked:
        errors.append(
            "Scratch contains untracked non-cache files omitted from patch/PR: "
            f"{post_untracked[:5]}."
        )
    staged_links = [
        *pre_capture.staged_dep_symlinks,
        *(p for p in post_capture.staged_dep_symlinks if p not in pre_capture.staged_dep_symlinks),
    ]
    if staged_links:
        errors.append(
            "Scratch staged dependency symlinks that must never be committed: "
            f"{staged_links[:5]}."
        )
    if raw_decision == "approve" and gate_sha.lower() != pre_capture.diff_sha256.lower():
        errors.append(
            f"GATE reported diff_sha256={gate_sha!r} != captured {pre_capture.diff_sha256!r}."
        )
    if errors:
        return "withhold", " ".join(errors)
    decision: Literal["approve", "withhold"] = (
        "approve" if raw_decision == "approve" else "withhold"
    )
    return decision, None


def persist_approved_patch(
    *,
    report_state: ReportState,
    report_id: str,
    scratch_info: ScratchWorkspaceInfo,
    capture: DiffCaptureResult,
    mend_agent_id: str,
    mend_summary: str,
    gate_agent_id: str,
    gate_reason: str,
    gate_scope: str,
    attempts_count: int,
    verification_checks: Mapping[str, Any] | None = None,
    mend_pr_title: str = "",
    mend_pr_body: str = "",
) -> tuple[Path, Path]:
    """Write binary patch + provenance JSON, attach fix metadata, and regenerate reports."""
    patches_dir = report_state.run_dir / "patches"
    patch_path = patches_dir / f"{report_id}.patch"
    meta_path = patches_dir / f"{report_id}.json"
    _atomic_write_bytes(patch_path, capture.diff_bytes)

    resolved_pr_title = mend_pr_title.strip() or extract_fix_pr_title(mend_summary)
    resolved_pr_body = mend_pr_body.strip() or extract_fix_pr_body(
        mend_summary, fallback_to_summary=False
    )

    patch_meta: dict[str, Any] = {
        "report_id": report_id,
        "diff_sha256": capture.diff_sha256,
        "patch_path": str(patch_path),
        "workspace_subdir": scratch_info.workspace_subdir,
        "is_git_repo": scratch_info.is_git_repo,
        "base_commit": scratch_info.base_commit,
        "host_head_commit": scratch_info.host_head_commit,
        "base_is_dirty": scratch_info.base_is_dirty,
        "changed_files": list(capture.changed_files),
        "mend_agent_id": mend_agent_id,
        "reviewer_agent_id": gate_agent_id,
        "attempts": attempts_count,
        "approved_at": datetime.now(UTC).isoformat(),
    }
    if resolved_pr_title:
        patch_meta["pr_title"] = resolved_pr_title
    if resolved_pr_body:
        patch_meta["pr_body"] = resolved_pr_body
    if verification_checks is not None:
        patch_meta["verification_checks"] = dict(verification_checks)
    atomic_write_json(meta_path, patch_meta)

    hunks = parse_unified_diff_hunks(capture.unified_diff)

    harness_note = ""
    if verification_checks and verification_checks.get("declared_count"):
        harness_note = (
            f"Harness Verified Checks: {verification_checks.get('executed_count', 0)}/"
            f"{verification_checks.get('declared_count', 0)} passed "
            f"(diff_unchanged={bool(verification_checks.get('diff_unchanged'))}).\n"
        )
    fix_verification = (
        f"GATE `{gate_agent_id}` approved diff SHA-256 `{capture.diff_sha256}`.\n"
        f"{harness_note}"
        f"Scope: {gate_scope or 'verified finding boundary'}\n"
        f"Audit Notes: {gate_reason}\n\n"
        f"{mend_summary.strip()}"
    ).strip()

    finding_patch: dict[str, Any] = {
        "diff_sha256": capture.diff_sha256,
        "patch_path": str(patch_path),
        "fix_verification": fix_verification,
        "fix_pr_body": resolved_pr_body,
        "fix_locations": hunks,
    }
    if resolved_pr_title:
        finding_patch["fix_pr_title"] = resolved_pr_title

    report_state.update_finding(
        report_id,
        finding_patch,
        agent_id=mend_agent_id,
        agent_name="SYNAPSE MEND",
        role="MEND",
    )
    threat_models = ThreatModelStore(report_state.run_dir).all_models()
    coverage_entries = CoverageStore(report_state.run_dir).list_entries()
    report_state.write_final_report(
        executive_summary=(
            report_state.executive_summary
            or "Security assessment and verified remediation complete."
        ),
        threat_models=threat_models,
        coverage_entries=coverage_entries,
        status=report_state.status or "completed",
    )
    return patch_path, meta_path


def _diff_blast_radius_advisory(capture: DiffCaptureResult) -> str | None:
    """Return a non-blocking advisory warning when MEND's diff has a wide blast radius."""
    file_count = len(capture.changed_files)
    changed_lines = sum(
        1
        for line in capture.unified_diff.splitlines()
        if (line.startswith("+") and not line.startswith("+++"))
        or (line.startswith("-") and not line.startswith("---"))
    )
    blast_notes: list[str] = []
    if file_count > 8:
        blast_notes.append(f"{file_count} files modified (> 8)")
    if changed_lines > 300:
        blast_notes.append(f"{changed_lines} diff lines changed (> 300)")
    hygiene_notes = list(capture.hygiene_warnings)
    if not blast_notes and not hygiene_notes:
        return None
    if blast_notes:
        combined = [*blast_notes, *hygiene_notes]
        return "BLAST-RADIUS ADVISORY: Inspect carefully before approving:\n- " + "\n- ".join(
            combined
        )
    return "SCRATCH HYGIENE ADVISORY: Inspect carefully before approving:\n- " + "\n- ".join(
        hygiene_notes
    )


async def _run_gate_once(
    *,
    attempt: int,
    report_id: str,
    finding: Mapping[str, Any],
    scratch_info: ScratchWorkspaceInfo,
    mend_summary: str,
    pre_capture: DiffCaptureResult,
    harness_report: HarnessVerificationReport | None = None,
    cfg: Settings,
    report_state: ReportState,
    session_bundle: dict[str, Any] | None,
    event_bus: MissionEventBus | None,
    ledger: TokenCostLedger,
    request_logger: RequestLogger,
    key_pool: KeyPoolManager,
    provider: ModelProvider | None,
    model_name: str | None,
    max_turns: int,
    run_as: str | None,
    mend_pr_title: str = "",
    mend_pr_body: str = "",
) -> tuple[str, dict[str, Any], AgentLoopResult]:
    gate_id = f"gate-{report_id}-r{attempt}-{uuid.uuid4().hex[:6]}"
    gate_agent = build_synapse_agent(
        name=f"GATE-{report_id}-r{attempt}",
        role="GATE",
        model_name=model_name,
        extra_tools=build_mission_tools(role="GATE", single_agent=True, settings=cfg),
        settings=cfg,
        run_as=run_as,
        interactive=False,
        include_proxy_tools=False,
    )
    gate_ctx = AgentRunContext(
        run_id=report_state.run_id,
        run_dir=report_state.run_dir,
        agent_id=gate_id,
        agent_name=f"GATE {report_id} (#{attempt})",
        role="GATE",
        event_bus=event_bus,
        ledger=ledger,
        request_logger=request_logger,
        settings=cfg,
        model_name=model_name,
        report_state=report_state,
        report_id=report_id,
        extra={"auto_record_gate_verdict": False},
    )
    gate_session: SQLiteSession = create_agent_session(report_state.run_dir, gate_id)
    gate_prompt = build_gate_prompt(
        finding,
        scratch_info,
        mend_summary,
        pre_capture,
        advisory=_diff_blast_radius_advisory(pre_capture),
        harness_report=harness_report,
        mend_pr_title=mend_pr_title,
        mend_pr_body=mend_pr_body,
    )
    egress_client = session_bundle.get("egress_client") if session_bundle is not None else None
    try:
        if egress_client is not None:
            async with egress_client.phase_policy(offline_policy()):
                gate_res = await run_agent_loop(
                    agent=gate_agent,
                    run_ctx=gate_ctx,
                    initial_input=gate_prompt,
                    session_bundle=session_bundle,
                    sqlite_session=gate_session,
                    max_turns=min(max_turns, 60),
                    provider=provider,
                    key_pool=key_pool,
                    require_finish_tool=True,
                )
        else:
            gate_res = await run_agent_loop(
                agent=gate_agent,
                run_ctx=gate_ctx,
                initial_input=gate_prompt,
                session_bundle=session_bundle,
                sqlite_session=gate_session,
                max_turns=min(max_turns, 60),
                provider=provider,
                key_pool=key_pool,
                require_finish_tool=True,
            )
    finally:
        with contextlib.suppress(Exception):
            gate_session.close()
        if egress_client is not None and event_bus is not None:
            with contextlib.suppress(Exception):
                for blk in await egress_client.drain_blocked():
                    event_bus.emit(
                        "egress_blocked",
                        agent_id=gate_id,
                        agent_name=f"GATE {report_id}",
                        role="GATE",
                        data=blk,
                    )

    if gate_res.status != "completed":
        return gate_id, {}, gate_res

    typed_verdict = gate_ctx.extra.get("_gate_verdict")
    raw_summary = _unwrap_finish_summary(gate_res.final_output, gate_ctx.extra)
    if isinstance(typed_verdict, dict) and "decision" in typed_verdict:
        parsed = dict(typed_verdict)
    else:
        parsed = extract_gate_verdict_json(raw_summary) or {
            "decision": "withhold",
            "diff_sha256": "",
            "reason": f"GATE returned non-JSON verdict: {raw_summary[:200]}",
            "scope": "invalid verdict payload",
        }
    return gate_id, parsed, gate_res


def _record_precheck_withhold(
    *,
    report_state: ReportState,
    report_id: str,
    attempt_num: int,
    mend_id: str,
    capture: DiffCaptureResult,
    mend_summary: str,
    reason: str,
    scope: str,
    reviewer_id: str,
    reviewer_name: str,
    harness_report: HarnessVerificationReport | None = None,
    withhold_category: str = "",
) -> tuple[RemediationAttempt, DiffCaptureResult, str, None]:
    report_state.record_gate_verdict(
        report_id,
        decision="withhold",
        diff_sha256=capture.diff_sha256,
        reason=reason,
        scope=scope,
        reviewer_agent_id=reviewer_id,
        reviewer_agent_name=reviewer_name,
    )
    attempt_rec = RemediationAttempt(
        attempt=attempt_num,
        mend_agent_id=mend_id,
        gate_agent_id=reviewer_id,
        decision="withhold",
        diff_sha256=capture.diff_sha256,
        gate_reported_sha256="",
        reason=reason,
        scope=scope,
        untracked_files=capture.untracked_files,
        harness_report=harness_report,
        withhold_category=withhold_category,
    )
    return attempt_rec, capture, mend_summary, None


async def _run_harness_for_attempt(
    *,
    sandbox_session: Any,
    scratch_info: ScratchWorkspaceInfo,
    declared_checks: list[dict[str, Any]],
    skipped_checks: Sequence[Mapping[str, Any]] | None = None,
    pre_diff_sha256: str,
    egress_client: Any,
    changed_test_files: Sequence[str] = (),
) -> HarnessVerificationReport:
    skipped_list = [
        {"kind": str(s.get("kind") or "test"), "reason": str(s.get("reason") or "")}
        for s in (skipped_checks or ())
        if isinstance(s, Mapping)
    ]
    changed_tests_list = list(changed_test_files)
    if not declared_checks:
        return HarnessVerificationReport(
            declared_count=0,
            executed_count=0,
            all_passed=True,
            pre_diff_sha256=pre_diff_sha256,
            post_diff_sha256=pre_diff_sha256,
            diff_unchanged=True,
            skipped_checks=skipped_list,
            changed_test_files=changed_tests_list,
        )

    offline_checks = [
        c for c in declared_checks if str(c.get("kind") or "test") != "poc_replay"
    ]
    poc_checks = [
        c for c in declared_checks if str(c.get("kind") or "test") == "poc_replay"
    ]

    offline_report: HarnessVerificationReport | None = None
    if offline_checks:
        if egress_client is not None:
            async with egress_client.phase_policy(offline_policy()):
                offline_report = await run_harness_checks(
                    sandbox_session,
                    scratch_info,
                    offline_checks,
                    pre_diff_sha256=pre_diff_sha256,
                    skipped_checks=skipped_list,
                )
        else:
            offline_report = await run_harness_checks(
                sandbox_session,
                scratch_info,
                offline_checks,
                pre_diff_sha256=pre_diff_sha256,
                skipped_checks=skipped_list,
            )
        if not poc_checks:
            return HarnessVerificationReport(
                declared_count=offline_report.declared_count,
                executed_count=offline_report.executed_count,
                all_passed=offline_report.all_passed,
                pre_diff_sha256=offline_report.pre_diff_sha256,
                post_diff_sha256=offline_report.post_diff_sha256,
                diff_unchanged=offline_report.diff_unchanged,
                results=list(offline_report.results),
                skipped_checks=list(offline_report.skipped_checks),
                diff_error=offline_report.diff_error,
                changed_test_files=changed_tests_list,
            )
        if not offline_report.all_passed:
            return HarnessVerificationReport(
                declared_count=len(declared_checks),
                executed_count=offline_report.executed_count,
                all_passed=False,
                pre_diff_sha256=pre_diff_sha256,
                post_diff_sha256=offline_report.post_diff_sha256,
                diff_unchanged=offline_report.diff_unchanged,
                results=list(offline_report.results),
                skipped_checks=skipped_list,
                diff_error=offline_report.diff_error,
                changed_test_files=changed_tests_list,
            )

    # Execute poc_replay under active scoped egress policy (still inside rw_gate.exclusive).
    poc_report = await run_harness_checks(
        sandbox_session,
        scratch_info,
        poc_checks,
        pre_diff_sha256=pre_diff_sha256,
        skipped_checks=skipped_list,
    )
    if offline_report is None:
        return HarnessVerificationReport(
            declared_count=poc_report.declared_count,
            executed_count=poc_report.executed_count,
            all_passed=poc_report.all_passed,
            pre_diff_sha256=poc_report.pre_diff_sha256,
            post_diff_sha256=poc_report.post_diff_sha256,
            diff_unchanged=poc_report.diff_unchanged,
            results=list(poc_report.results),
            skipped_checks=list(poc_report.skipped_checks),
            diff_error=poc_report.diff_error,
            changed_test_files=changed_tests_list,
        )

    merged_results = [*offline_report.results, *poc_report.results]
    diff_unchanged = offline_report.diff_unchanged and poc_report.diff_unchanged
    return HarnessVerificationReport(
        declared_count=len(declared_checks),
        executed_count=len(merged_results),
        all_passed=offline_report.all_passed and poc_report.all_passed and diff_unchanged,
        pre_diff_sha256=pre_diff_sha256,
        post_diff_sha256=poc_report.post_diff_sha256,
        diff_unchanged=diff_unchanged,
        results=merged_results,
        skipped_checks=skipped_list,
        diff_error=offline_report.diff_error or poc_report.diff_error,
        changed_test_files=changed_tests_list,
    )


def _check_empty_or_untracked_precheck(
    *,
    report_state: ReportState,
    report_id: str,
    attempt_num: int,
    mend_id: str,
    pre_capture: DiffCaptureResult,
    last_attempt: RemediationAttempt | None,
    mend_summary: str,
    prior_attempts: Sequence[RemediationAttempt] = (),
) -> tuple[RemediationAttempt, DiffCaptureResult, str, None] | None:
    if not pre_capture.diff_bytes.strip():
        empty_reason = (
            "Scratch diff is empty against baseline commit; remember to edit files "
            "in scratch and stage any newly created files via `git add <file>`."
        )
        prior_sha = (
            last_attempt.diff_sha256
            if last_attempt is not None
            and last_attempt.diff_sha256
            and last_attempt.diff_sha256 != pre_capture.diff_sha256
            else next(
                (
                    prev.diff_sha256
                    for prev in reversed(prior_attempts)
                    if prev.diff_sha256 and prev.diff_sha256 != pre_capture.diff_sha256
                ),
                "",
            )
        )
        if prior_sha:
            empty_reason = (
                "Empty-diff regression: previous attempt had a non-empty candidate patch "
                f"({prior_sha[:12]}), but retry reverted scratch to empty. "
                "Never undo working fixes or `git rm` regression tests; refine the patch cleanly."
            )
        return _record_precheck_withhold(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            capture=pre_capture,
            mend_summary=mend_summary,
            reason=empty_reason,
            scope="empty scratch diff",
            reviewer_id=f"gate-precheck-{report_id}",
            reviewer_name="GATE Precheck",
        )

    pre_untracked = non_cache_untracked_files(pre_capture.untracked_files)
    if pre_untracked:
        untracked_reason = (
            "Scratch contains untracked non-cache files excluded from `git diff` that would be "
            f"silently dropped from `.patch`/PR: {pre_untracked[:5]}. Stage new tests/files via "
            "`git add <file>` or remove temporary scratch files."
        )
        return _record_precheck_withhold(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            capture=pre_capture,
            mend_summary=mend_summary,
            reason=untracked_reason,
            scope="untracked scratch files",
            reviewer_id=f"gate-precheck-{report_id}",
            reviewer_name="GATE Precheck",
        )
    if pre_capture.staged_dep_symlinks:
        reset_targets = " ".join(pre_capture.staged_dep_symlinks[:3])
        symlink_reason = (
            "Scratch staged dependency symlink(s) that must never be committed to git or PRs: "
            f"{pre_capture.staged_dep_symlinks[:5]}. Run `git reset HEAD -- {reset_targets}` "
            "(the symlink stays usable in scratch via `.git/info/exclude`)."
        )
        return _record_precheck_withhold(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            capture=pre_capture,
            mend_summary=mend_summary,
            reason=symlink_reason,
            scope="staged dependency symlink",
            reviewer_id=f"gate-precheck-{report_id}",
            reviewer_name="GATE Precheck",
        )
    return None


def _evaluate_harness_prechecks(
    *,
    report_state: ReportState,
    report_id: str,
    attempt_num: int,
    mend_id: str,
    pre_capture: DiffCaptureResult,
    mend_summary: str,
    harness_report: HarnessVerificationReport,
    changed_test_files: Sequence[str],
    shared_deps_dir: str,
) -> tuple[RemediationAttempt, DiffCaptureResult, str, None] | None:
    if harness_report.declared_count > 0 and not harness_report.all_passed:
        failing_bits = [
            f"{r.kind} `{r.command}` (exit {r.exit_code})"
            for r in harness_report.results
            if not r.passed
        ]
        if harness_report.diff_error:
            failing_bits.append(harness_report.diff_error)
        harness_reason = "Harness verification checks failed: " + "; ".join(failing_bits)
        return _record_precheck_withhold(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            capture=pre_capture,
            mend_summary=mend_summary,
            reason=harness_reason,
            scope="harness check pre-verification",
            reviewer_id=f"gate-harness-{report_id}",
            reviewer_name="GATE Harness Check",
            harness_report=harness_report,
        )

    has_passing_test = any(r.kind == "test" and r.passed for r in harness_report.results)
    if changed_test_files and not has_passing_test:
        preview_tests = ", ".join(changed_test_files[:5])
        test_reason = (
            f"Patch modifies or adds test file(s) ({preview_tests}) without any passing "
            "`kind='test'` execution in `record_mend_checks`. Hydrate container-native "
            f"dependencies into `{shared_deps_dir}` (using "
            "`npm_config_build_from_source=true` for native Node addons), run the edited "
            "test file(s), and record the passing command under `kind='test'` before finishing."
        )
        return _record_precheck_withhold(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            capture=pre_capture,
            mend_summary=mend_summary,
            reason=test_reason,
            scope="untested test-file changes",
            reviewer_id=f"gate-harness-{report_id}",
            reviewer_name="GATE Harness Check",
            harness_report=harness_report,
            withhold_category="tests",
        )
    return None


def _build_mend_attempt_input(
    *,
    attempt_num: int,
    finding: Mapping[str, Any],
    scratch_info: ScratchWorkspaceInfo,
    last_attempt: RemediationAttempt | None,
    has_prior_session: bool,
    prior_verdicts: Sequence[Mapping[str, Any]],
    environment_notes: Sequence[Mapping[str, Any]] | None,
    model_name: str,
) -> str:
    if attempt_num > 1 and last_attempt is not None:
        return build_mend_retry_prompt(last_attempt, scratch_info, model_name=model_name)
    if has_prior_session:
        return build_mend_resume_prompt(
            finding,
            scratch_info,
            prior_verdicts=prior_verdicts,
            environment_notes=environment_notes,
            model_name=model_name,
        )
    return build_mend_prompt(
        finding,
        scratch_info,
        environment_notes=environment_notes,
        prior_verdicts=prior_verdicts,
        model_name=model_name,
    )


async def _run_single_attempt(
    *,
    attempt_num: int,
    report_id: str,
    finding: Mapping[str, Any],
    scratch_info: ScratchWorkspaceInfo,
    last_attempt: RemediationAttempt | None,
    environment_notes: Sequence[Mapping[str, Any]] | None = None,
    prior_attempts: Sequence[RemediationAttempt] = (),
    prior_verdicts: Sequence[Mapping[str, Any]] = (),
    has_prior_session: bool = False,
    gate_round_alloc: Callable[[], int] | None = None,
    mend_id: str,
    mend_agent: Any,
    mend_session: SQLiteSession,
    sandbox_session: Any,
    session_bundle: dict[str, Any],
    report_state: ReportState,
    caido_client: Any,
    bus: MissionEventBus | None,
    active_ledger: TokenCostLedger,
    active_req_logger: RequestLogger,
    cfg: Settings,
    model_name: str | None,
    max_turns: int,
    provider: ModelProvider | None,
    active_pool: KeyPoolManager,
    run_as: str | None,
) -> tuple[RemediationAttempt | None, DiffCaptureResult | None, str, str | None]:
    resolved_mend_model = (model_name or cfg.llm.model_for_role("MEND") or DEFAULT_MODEL).strip()
    mend_input = _build_mend_attempt_input(
        attempt_num=attempt_num,
        finding=finding,
        scratch_info=scratch_info,
        last_attempt=last_attempt,
        has_prior_session=has_prior_session,
        prior_verdicts=prior_verdicts,
        environment_notes=environment_notes,
        model_name=resolved_mend_model,
    )
    mend_ctx = AgentRunContext(
        run_id=report_state.run_id,
        run_dir=report_state.run_dir,
        agent_id=mend_id,
        agent_name=f"MEND {report_id}",
        role="MEND",
        caido_client=caido_client or session_bundle.get("caido_client"),
        event_bus=bus,
        ledger=active_ledger,
        request_logger=active_req_logger,
        settings=cfg,
        model_name=model_name,
        report_state=report_state,
        report_id=report_id,
        extra={
            "require_mend_pr_fields": bool(
                getattr(cfg.remediation, "require_mend_pr_fields", True)
            )
        },
    )
    rw_gate = session_bundle.get("_egress_rw_gate")
    if not isinstance(rw_gate, SharedExclusiveGate):
        rw_gate = SharedExclusiveGate()
        session_bundle["_egress_rw_gate"] = rw_gate

    egress_client = (
        session_bundle.get("egress_client") if isinstance(session_bundle, dict) else None
    )
    try:
        async with rw_gate.shared():
            mend_res = await run_agent_loop(
                agent=mend_agent,
                run_ctx=mend_ctx,
                initial_input=mend_input,
                session_bundle=session_bundle,
                sqlite_session=mend_session,
                max_turns=max_turns,
                provider=provider,
                key_pool=active_pool,
                require_finish_tool=True,
            )
    finally:
        if egress_client is not None and bus is not None:
            with contextlib.suppress(Exception):
                for blk in await egress_client.drain_blocked():
                    bus.emit(
                        "egress_blocked",
                        agent_id=mend_id,
                        agent_name=f"MEND {report_id}",
                        role="MEND",
                        data=blk,
                    )
    if mend_res.status != "completed":
        return None, None, "", mend_res.error or f"MEND terminated with status={mend_res.status}"

    mend_summary = _unwrap_finish_summary(mend_res.final_output, mend_ctx.extra)
    mend_pr_title = str(
        mend_ctx.extra.get("_finish_pr_title") or extract_fix_pr_title(mend_summary)
    ).strip()
    mend_pr_body = str(
        mend_ctx.extra.get("_finish_pr_body")
        or extract_fix_pr_body(mend_summary, fallback_to_summary=False)
    ).strip()
    pre_capture = await capture_scratch_diff(sandbox_session, scratch_info)

    precheck_withhold = _check_empty_or_untracked_precheck(
        report_state=report_state,
        report_id=report_id,
        attempt_num=attempt_num,
        mend_id=mend_id,
        pre_capture=pre_capture,
        last_attempt=last_attempt,
        mend_summary=mend_summary,
        prior_attempts=prior_attempts,
    )
    if precheck_withhold is not None:
        return precheck_withhold

    await snapshot_attempt_patch(sandbox_session, scratch_info, attempt_num, pre_capture.diff_bytes)

    declared_checks = list(mend_ctx.extra.get("_declared_checks") or ())
    skipped_checks = list(mend_ctx.extra.get("_skipped_checks") or ())
    if not declared_checks and getattr(cfg.remediation, "require_harness_checks", True):
        missing_checks_reason = (
            "MEND finished without declaring verification checks via `record_mend_checks`. "
            "Call `record_mend_checks` with concrete lint/typecheck/test/poc_replay commands "
            "for your patch before calling `agent_finish`."
        )
        return _record_precheck_withhold(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            capture=pre_capture,
            mend_summary=mend_summary,
            reason=missing_checks_reason,
            scope="missing harness verification checks",
            reviewer_id=f"gate-harness-{report_id}",
            reviewer_name="GATE Harness Check",
        )

    egress_client = session_bundle.get("egress_client")
    changed_test_files = [f for f in pre_capture.changed_files if is_test_file_path(f)]
    harness_report: HarnessVerificationReport
    async with rw_gate.exclusive():
        harness_report = await _run_harness_for_attempt(
            sandbox_session=sandbox_session,
            scratch_info=scratch_info,
            declared_checks=declared_checks,
            skipped_checks=skipped_checks,
            pre_diff_sha256=pre_capture.diff_sha256,
            egress_client=egress_client,
            changed_test_files=changed_test_files,
        )

        harness_precheck = _evaluate_harness_prechecks(
            report_state=report_state,
            report_id=report_id,
            attempt_num=attempt_num,
            mend_id=mend_id,
            pre_capture=pre_capture,
            mend_summary=mend_summary,
            harness_report=harness_report,
            changed_test_files=changed_test_files,
            shared_deps_dir=scratch_info.shared_deps_dir,
        )
        if harness_precheck is not None:
            return harness_precheck

        gate_round = gate_round_alloc() if gate_round_alloc is not None else attempt_num
        gate_id, parsed_verdict, gate_res = await _run_gate_once(
            attempt=gate_round,
            report_id=report_id,
            finding=finding,
            scratch_info=scratch_info,
            mend_summary=mend_summary,
            pre_capture=pre_capture,
            harness_report=harness_report,
            cfg=cfg,
            report_state=report_state,
            session_bundle=session_bundle,
            event_bus=bus,
            ledger=active_ledger,
            request_logger=active_req_logger,
            key_pool=active_pool,
            provider=provider,
            model_name=model_name,
            max_turns=max_turns,
            run_as=run_as,
            mend_pr_title=mend_pr_title,
            mend_pr_body=mend_pr_body,
        )
        if gate_res.status != "completed":
            err = gate_res.error or f"GATE terminated with status={gate_res.status}"
            return None, pre_capture, mend_summary, err

        post_capture = await capture_scratch_diff(sandbox_session, scratch_info)
    raw_decision = str(parsed_verdict.get("decision") or "withhold").strip().lower()
    gate_sha = str(parsed_verdict.get("diff_sha256") or "").strip()
    reason = str(parsed_verdict.get("reason") or "").strip() or "No reason supplied."
    scope = str(parsed_verdict.get("scope") or "").strip() or "unspecified"
    raw_withhold_category = str(parsed_verdict.get("withhold_category") or "").strip().lower()

    decision, prov_err = _verify_gate_provenance(
        raw_decision=raw_decision,
        gate_sha=gate_sha,
        pre_capture=pre_capture,
        post_capture=post_capture,
    )
    withhold_category = "" if decision == "approve" or prov_err else raw_withhold_category
    effective_reason = (
        f"[Provenance Mismatch] {prov_err} ({reason})" if prov_err else reason
    )
    report_state.record_gate_verdict(
        report_id,
        decision=decision,
        diff_sha256=pre_capture.diff_sha256,
        reason=effective_reason,
        scope=scope,
        reviewer_agent_id=gate_id,
        reviewer_agent_name=f"GATE {report_id} (#{gate_round})",
    )
    attempt_rec = RemediationAttempt(
        attempt=attempt_num,
        mend_agent_id=mend_id,
        gate_agent_id=gate_id,
        decision=decision,
        diff_sha256=pre_capture.diff_sha256,
        gate_reported_sha256=gate_sha,
        reason=effective_reason,
        scope=scope,
        untracked_files=pre_capture.untracked_files,
        provenance_error=prov_err,
        harness_report=harness_report,
        pr_title=mend_pr_title,
        pr_body=mend_pr_body,
        withhold_category=withhold_category,
    )
    return attempt_rec, pre_capture, mend_summary, None


def _load_environment_notes(run_dir: Any) -> list[dict[str, Any]]:
    notes = NotesStore(run_dir).list_notes(category="environment")
    return sorted(notes, key=lambda item: str(item.get("created_at") or ""))


def _init_gate_round_allocator(
    session_bundle: dict[str, Any],
    report_id: str,
    report_state: ReportState | None = None,
) -> Callable[[], int]:
    raw_round_map = session_bundle.get("_gate_round_counts")
    if not isinstance(raw_round_map, dict):
        raw_round_map = {}
        session_bundle["_gate_round_counts"] = raw_round_map
    prior_llm_rounds = 0
    if report_state is not None:
        prior_llm_rounds = sum(
            1
            for verdict in report_state.get_gate_verdict_history(report_id)
            if not str(verdict.get("reviewer_agent_id") or "").startswith(
                ("gate-precheck-", "gate-harness-")
            )
        )
    if prior_llm_rounds > int(raw_round_map.get(report_id, 0)):
        raw_round_map[report_id] = prior_llm_rounds

    def _alloc() -> int:
        nxt = int(raw_round_map.get(report_id, 0)) + 1
        raw_round_map[report_id] = nxt
        return nxt

    return _alloc


def _record_bounce_and_should_stop(
    last_attempt: RemediationAttempt,
    *,
    retries: int,
    precheck_retries: int,
    pr_copy_retries: int,
    precheck_bounces: int,
    pr_copy_bounces: int,
    gate_reviews: int,
) -> tuple[bool, int, int, int]:
    if last_attempt.gate_agent_id.startswith(("gate-precheck-", "gate-harness-")):
        precheck_bounces += 1
        return (
            precheck_bounces > precheck_retries,
            precheck_bounces,
            pr_copy_bounces,
            gate_reviews,
        )
    if last_attempt.withhold_category == "pr_only":
        pr_copy_bounces += 1
        return (
            pr_copy_bounces > pr_copy_retries,
            precheck_bounces,
            pr_copy_bounces,
            gate_reviews,
        )
    gate_reviews += 1
    return (
        gate_reviews > retries,
        precheck_bounces,
        pr_copy_bounces,
        gate_reviews,
    )


def _finalize_approved_remediation(
    *,
    report_state: ReportState,
    report_id: str,
    scratch_info: ScratchWorkspaceInfo,
    capture: DiffCaptureResult,
    mend_id: str,
    mend_summary: str,
    last_attempt: RemediationAttempt,
    attempts: list[RemediationAttempt],
    attempt_num: int,
    delta_cost: float,
) -> RemediationResult:
    patch_path, meta_path = persist_approved_patch(
        report_state=report_state,
        report_id=report_id,
        scratch_info=scratch_info,
        capture=capture,
        mend_agent_id=mend_id,
        mend_summary=mend_summary,
        gate_agent_id=last_attempt.gate_agent_id,
        gate_reason=last_attempt.reason,
        gate_scope=last_attempt.scope,
        attempts_count=attempt_num,
        verification_checks=(
            last_attempt.harness_report.to_dict()
            if last_attempt.harness_report is not None
            else None
        ),
        mend_pr_title=last_attempt.pr_title,
        mend_pr_body=last_attempt.pr_body,
    )
    return RemediationResult(
        report_id=report_id,
        approved=True,
        decision="approve",
        diff_sha256=capture.diff_sha256,
        patch_path=patch_path,
        metadata_path=meta_path,
        attempts=attempts,
        reason=last_attempt.reason,
        scope=last_attempt.scope,
        reviewer_agent_id=last_attempt.gate_agent_id,
        cost_usd=delta_cost,
    )


async def _open_mend_session(
    report_state: ReportState,
    report_id: str,
    mend_id: str,
    *,
    fresh_session: bool,
) -> tuple[SQLiteSession, bool, list[dict[str, Any]]]:
    mend_session = create_agent_session(report_state.run_dir, mend_id)
    if fresh_session:
        await mend_session.clear_session()
    else:
        await sanitize_session_for_resume(mend_session)
    has_prior_session = bool(await mend_session.get_items())
    prior_verdicts = report_state.get_gate_verdict_history(report_id)
    return mend_session, has_prior_session, prior_verdicts


async def remediate_finding(
    report_id: str,
    *,
    report_state: ReportState,
    session_bundle: dict[str, Any],
    workspace_mounts: Sequence[Mapping[str, Any]] | None = None,
    caido_client: Any = None,
    settings: Settings | None = None,
    event_bus: MissionEventBus | None = None,
    model_name: str | None = None,
    max_turns: int = 120,
    max_gate_retries: int | None = None,
    max_precheck_retries: int | None = None,
    max_pr_copy_retries: int | None = None,
    provider: ModelProvider | None = None,
    key_pool: KeyPoolManager | None = None,
    ledger: TokenCostLedger | None = None,
    request_logger: RequestLogger | None = None,
    run_as: str | None = None,
    cleanup_scratch: bool = True,
    fresh_session: bool = False,
) -> RemediationResult:
    """Execute bounded ``MEND <-> GATE`` evaluator-optimizer remediation for *report_id*."""
    cfg = settings or load_settings()
    finding = report_state.get_finding(report_id)
    if finding is None:
        raise KeyError(f"Finding {report_id!r} not found in run {report_state.run_id!r}.")
    sandbox_session = session_bundle.get("session")
    if sandbox_session is None:
        raise RuntimeError("Active sandbox session is required to remediate findings.")

    bus = event_bus or report_state.event_bus
    active_ledger = ledger or TokenCostLedger(cfg.llm)
    start_cost = active_ledger.snapshot().total_cost_usd
    active_req_logger = request_logger or RequestLogger(report_state.run_dir)
    effective_model = (model_name or cfg.llm.model_for_role("MEND") or DEFAULT_MODEL).strip()
    active_pool = key_pool or KeyPoolManager(cfg.llm.resolved_api_keys(effective_model))
    env_notes = _load_environment_notes(report_state.run_dir)

    workspace_subdir = resolve_workspace_subdir_for_finding(
        finding,
        workspace_mounts if workspace_mounts is not None else report_state.workspace_mounts,
    )
    scratch_info = await prepare_scratch_workspace(
        sandbox_session,
        report_id=report_id,
        workspace_subdir=workspace_subdir,
    )
    retries = (
        cfg.remediation.max_gate_retries
        if max_gate_retries is None
        else max(0, int(max_gate_retries))
    )
    precheck_retries = (
        cfg.remediation.max_precheck_retries
        if max_precheck_retries is None
        else max(0, int(max_precheck_retries))
    )
    pr_copy_retries = (
        cfg.remediation.max_pr_copy_retries
        if max_pr_copy_retries is None
        else max(0, int(max_pr_copy_retries))
    )
    alloc_gate_round = _init_gate_round_allocator(session_bundle, report_id, report_state)
    mend_tools = [
        tool
        for tool in build_mission_tools(role="MEND", single_agent=True, settings=cfg)
        if tool.name != "update_vulnerability_report"
    ]
    mend_id = f"mend-{report_id}"
    mend_agent = build_synapse_agent(
        name=f"MEND-{report_id}",
        role="MEND",
        model_name=model_name,
        extra_tools=mend_tools,
        settings=cfg,
        run_as=run_as,
        interactive=False,
        include_proxy_tools=True,
        scratch_root=scratch_info.scratch_dir,
    )
    mend_session, has_prior_session, prior_verdicts = await _open_mend_session(
        report_state, report_id, mend_id, fresh_session=fresh_session
    )
    attempts: list[RemediationAttempt] = []
    last_attempt: RemediationAttempt | None = None

    if bus is not None:
        bus.emit(
            "mission_status",
            agent_id=mend_id,
            agent_name=f"MEND {report_id}",
            role="MEND",
            data={"status": "remediating", "message": f"Starting MEND <-> GATE for {report_id}"},
        )

    try:
        precheck_bounces, pr_copy_bounces, gate_reviews = 0, 0, 0
        for attempt_num in range(1, 2 + retries + precheck_retries + pr_copy_retries):
            attempt_rec, pre_capture, mend_summary, loop_error = await _run_single_attempt(
                attempt_num=attempt_num,
                report_id=report_id,
                finding=finding,
                scratch_info=scratch_info,
                last_attempt=last_attempt,
                environment_notes=env_notes,
                prior_attempts=attempts,
                prior_verdicts=prior_verdicts,
                has_prior_session=has_prior_session,
                gate_round_alloc=alloc_gate_round,
                mend_id=mend_id,
                mend_agent=mend_agent,
                mend_session=mend_session,
                sandbox_session=sandbox_session,
                session_bundle=session_bundle,
                report_state=report_state,
                caido_client=caido_client,
                bus=bus,
                active_ledger=active_ledger,
                active_req_logger=active_req_logger,
                cfg=cfg,
                model_name=model_name,
                max_turns=max_turns,
                provider=provider,
                active_pool=active_pool,
                run_as=run_as,
            )
            delta_cost = max(0.0, active_ledger.snapshot().total_cost_usd - start_cost)
            if loop_error is not None or attempt_rec is None or pre_capture is None:
                err_text = loop_error or "Remediation attempt failed without output."
                return RemediationResult(
                    report_id=report_id,
                    approved=False,
                    decision="error",
                    diff_sha256=pre_capture.diff_sha256 if pre_capture else "",
                    patch_path=None,
                    metadata_path=None,
                    attempts=attempts,
                    reason=err_text,
                    scope="agent execution error",
                    reviewer_agent_id=attempts[-1].gate_agent_id if attempts else None,
                    cost_usd=delta_cost,
                    error=err_text,
                )
            last_attempt = attempt_rec
            attempts.append(last_attempt)
            if last_attempt.decision == "approve":
                return _finalize_approved_remediation(
                    report_state=report_state,
                    report_id=report_id,
                    scratch_info=scratch_info,
                    capture=pre_capture,
                    mend_id=mend_id,
                    mend_summary=mend_summary,
                    last_attempt=last_attempt,
                    attempts=attempts,
                    attempt_num=attempt_num,
                    delta_cost=delta_cost,
                )
            should_stop, precheck_bounces, pr_copy_bounces, gate_reviews = (
                _record_bounce_and_should_stop(
                    last_attempt,
                    retries=retries,
                    precheck_retries=precheck_retries,
                    pr_copy_retries=pr_copy_retries,
                    precheck_bounces=precheck_bounces,
                    pr_copy_bounces=pr_copy_bounces,
                    gate_reviews=gate_reviews,
                )
            )
            if should_stop:
                break

        assert last_attempt is not None
        return RemediationResult(
            report_id=report_id,
            approved=False,
            decision="withhold",
            diff_sha256=last_attempt.diff_sha256,
            patch_path=None,
            metadata_path=None,
            attempts=attempts,
            reason=last_attempt.reason,
            scope=last_attempt.scope,
            reviewer_agent_id=last_attempt.gate_agent_id,
            cost_usd=max(0.0, active_ledger.snapshot().total_cost_usd - start_cost),
        )
    finally:
        with contextlib.suppress(Exception):
            mend_session.close()
        if cleanup_scratch:
            with contextlib.suppress(Exception):
                await cleanup_scratch_workspace(sandbox_session, scratch_info)


async def remediate_findings(
    report_ids: Sequence[str],
    *,
    report_state: ReportState,
    session_bundle: dict[str, Any],
    max_parallel: int = 1,
    **kwargs: Any,
) -> list[RemediationResult]:
    """Run ``remediate_finding`` across *report_ids* (sequential by default)."""
    ordered_ids = [rid.strip() for rid in report_ids if rid and rid.strip()]

    async def _run_isolated(rid: str) -> RemediationResult:
        try:
            return await remediate_finding(
                rid,
                report_state=report_state,
                session_bundle=session_bundle,
                **kwargs,
            )
        except Exception as exc:  # noqa: BLE001
            return RemediationResult(
                report_id=rid,
                approved=False,
                decision="error",
                diff_sha256="",
                patch_path=None,
                metadata_path=None,
                attempts=[],
                reason=f"Remediation failed: {exc}",
                scope="error",
                reviewer_agent_id=None,
                cost_usd=0.0,
                error=str(exc),
            )

    if max_parallel <= 1:
        seq_results: list[RemediationResult] = []
        for idx, rid in enumerate(ordered_ids):
            res = await _run_isolated(rid)
            seq_results.append(res)
            err_blob = str(res.error or res.reason or "")
            if res.decision == "error" and is_quota_or_auth_exhausted(err_blob):
                reason_msg = f"Skipped: upstream LLM quota/auth exhausted ({err_blob[:160]})"
                seq_results.extend(
                    RemediationResult(
                        report_id=rem_rid,
                        approved=False,
                        decision="error",
                        diff_sha256="",
                        patch_path=None,
                        metadata_path=None,
                        attempts=[],
                        reason=reason_msg,
                        scope="provider outage fail-fast",
                        reviewer_agent_id=None,
                        cost_usd=0.0,
                        error=reason_msg,
                    )
                    for rem_rid in ordered_ids[idx + 1 :]
                )
                break
        return seq_results

    sem = asyncio.Semaphore(max_parallel)

    async def _bounded(rid: str) -> RemediationResult:
        async with sem:
            return await _run_isolated(rid)

    return list(await asyncio.gather(*(_bounded(rid) for rid in ordered_ids)))


__all__ = [
    "RemediationAttempt",
    "RemediationResult",
    "build_gate_prompt",
    "build_mend_prompt",
    "build_mend_resume_prompt",
    "build_mend_retry_prompt",
    "persist_approved_patch",
    "remediate_finding",
    "remediate_findings",
]
