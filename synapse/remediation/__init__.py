"""Post-evidence ``MEND <-> GATE`` remediation pipeline and per-exploit GitHub PRs."""

from __future__ import annotations

from synapse.remediation.github_pr import (
    GitHubRepoRef,
    GovernanceReport,
    PRPublishResult,
    PRStageResult,
    build_github_app_jwt,
    git_auth_env,
    inspect_repo_governance,
    parse_github_remote,
    publish_github_pr,
    render_pr_body,
    resolve_github_access_token,
    stage_fix_branch_and_proposal,
)
from synapse.remediation.pipeline import (
    RemediationAttempt,
    RemediationResult,
    build_gate_prompt,
    build_mend_prompt,
    build_mend_retry_prompt,
    persist_approved_patch,
    remediate_finding,
    remediate_findings,
)
from synapse.remediation.scratch import (
    DiffCaptureResult,
    ScratchWorkspaceInfo,
    capture_scratch_diff,
    cleanup_scratch_workspace,
    parse_unified_diff_hunks,
    prepare_scratch_workspace,
    resolve_workspace_subdir_for_finding,
    snapshot_attempt_patch,
)
from synapse.remediation.verifier import (
    CheckExecutionResult,
    DeclaredCheckInput,
    HarnessVerificationReport,
    record_mend_checks,
    run_harness_checks,
)


__all__ = [
    "CheckExecutionResult",
    "DeclaredCheckInput",
    "DiffCaptureResult",
    "GitHubRepoRef",
    "GovernanceReport",
    "HarnessVerificationReport",
    "PRPublishResult",
    "PRStageResult",
    "RemediationAttempt",
    "RemediationResult",
    "ScratchWorkspaceInfo",
    "build_gate_prompt",
    "build_github_app_jwt",
    "build_mend_prompt",
    "build_mend_retry_prompt",
    "capture_scratch_diff",
    "cleanup_scratch_workspace",
    "git_auth_env",
    "inspect_repo_governance",
    "parse_github_remote",
    "parse_unified_diff_hunks",
    "persist_approved_patch",
    "prepare_scratch_workspace",
    "publish_github_pr",
    "record_mend_checks",
    "remediate_finding",
    "remediate_findings",
    "render_pr_body",
    "resolve_github_access_token",
    "resolve_workspace_subdir_for_finding",
    "run_harness_checks",
    "snapshot_attempt_patch",
    "stage_fix_branch_and_proposal",
]
