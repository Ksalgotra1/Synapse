"""Host-only per-exploit branch staging, governance inspection, and GitHub PR APIs."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from synapse.config.loader import load_settings
from synapse.remediation.github_auth import (
    GITHUB_API_VERSION,
    GitHubRepoRef,
    GovernanceReport,
    build_github_app_jwt,
    git_auth_env,
    inspect_repo_governance,
    parse_github_remote,
    resolve_github_access_token,
    scrub_secrets,
)
from synapse.remediation.prompts import _PR_BODY_HEADING_RE
from synapse.remediation.scratch import CANONICAL_GIT_DIFF_CONFIG
from synapse.report.writer import atomic_write_json, atomic_write_text


if TYPE_CHECKING:
    from collections.abc import Mapping

    from synapse.config.settings import Settings
    from synapse.report.state import ReportState


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass(frozen=True)
class PRStageResult:
    """Verified local ``synapse/fix-<report_id>`` branch commit and PR proposal files."""

    report_id: str
    branch_name: str
    base_branch: str
    commit_sha: str
    repo_path: Path
    patch_sha256: str
    staged_diff_sha256: str
    rebased: bool
    proposal_md_path: Path
    proposal_json_path: Path
    pr_title: str
    pr_body: str
    governance: GovernanceReport
    changed_files: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PRPublishResult:
    """Result of publishing (or policy-blocking) a staged ``synapse/fix-<report_id>`` PR."""

    staged: PRStageResult
    published: bool
    blocked_by_policy: bool
    pr_url: str | None
    pr_number: int | None
    draft: bool
    already_exists: bool
    message: str


def _git_bin() -> str:
    git_exec = shutil.which("git")
    if git_exec is None:
        raise FileNotFoundError("Git executable not found in PATH.")
    return git_exec


def _run_git(
    cwd: Path,
    args: list[str],
    *,
    input_bytes: bytes | None = None,
    check: bool = True,
    extra_env: Mapping[str, str] | None = None,
    secrets: tuple[str | None, ...] = (),
) -> subprocess.CompletedProcess[bytes]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", **(extra_env or {})}
    proc = subprocess.run(  # noqa: S603
        [_git_bin(), "-C", str(cwd), *args],
        input=input_bytes,
        capture_output=True,
        check=False,
        env=env,
    )
    if check and proc.returncode != 0:
        detail = scrub_secrets(
            proc.stderr.decode("utf-8", errors="replace")
            or proc.stdout.decode("utf-8", errors="replace"),
            *secrets,
        ).strip()
        raise RuntimeError(f"git {' '.join(args[:4])} failed (exit {proc.returncode}): {detail}")
    return proc


def _is_temp_staging_clone(path: Path) -> bool:
    staging_root = (Path(tempfile.gettempdir()) / "synapse_repos").resolve()
    resolved = path.resolve()
    return resolved == staging_root or staging_root in resolved.parents


def _resolve_repo_for_pr(
    *,
    report_state: ReportState,
    report_id: str,
    patch_meta: dict[str, Any],
    explicit_repo: Path | None,
    token: str | None = None,
) -> Path:
    if explicit_repo is not None:
        resolved = explicit_repo.expanduser().resolve()
        if not resolved.is_dir():
            raise FileNotFoundError(f"Repository path does not exist: {resolved}")
        return resolved

    target_subdir = str(patch_meta.get("workspace_subdir") or "").strip()
    mounts = report_state.workspace_mounts
    matched = next(
        (m for m in mounts if m.get("workspace_subdir") == target_subdir),
        mounts[0] if mounts else None,
    )
    if matched:
        host_src = str(matched.get("host_source_path") or matched.get("source_path") or "").strip()
        repo_url = str(matched.get("repo_url") or "").strip()
        source_type = str(matched.get("source_type") or "").strip()
        candidate = Path(host_src).expanduser() if host_src else None
        candidate_is_git = bool(
            candidate
            and candidate.is_dir()
            and _run_git(candidate, ["rev-parse", "--is-inside-work-tree"], check=False).returncode
            == 0
        )
        ephemeral = bool(candidate and _is_temp_staging_clone(candidate))

        if source_type != "repository" and not ephemeral and candidate_is_git and candidate:
            return candidate.resolve()

        if repo_url or candidate_is_git:
            dest = (report_state.run_dir / "pr_clones" / report_id).resolve()
            if (dest / ".git").exists():
                if repo_url:
                    _run_git(
                        dest,
                        ["fetch", "origin"],
                        check=False,
                        extra_env=git_auth_env(repo_url, token),
                        secrets=(token,),
                    )
                return dest
            dest.parent.mkdir(parents=True, exist_ok=True)
            if candidate_is_git and candidate is not None:
                proc_local = subprocess.run(  # noqa: S603
                    [_git_bin(), "clone", "--no-hardlinks", str(candidate.resolve()), str(dest)],
                    capture_output=True,
                    text=True,
                    check=False,
                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                )
                if proc_local.returncode == 0:
                    if repo_url:
                        _run_git(dest, ["remote", "set-url", "origin", repo_url])
                    return dest
            if repo_url:
                auth_env = git_auth_env(repo_url, token)
                proc = subprocess.run(  # noqa: S603
                    [_git_bin(), "clone", repo_url, str(dest)],
                    capture_output=True,
                    text=True,
                    check=False,
                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0", **auth_env},
                )
                if proc.returncode != 0:
                    detail = scrub_secrets(proc.stderr.strip(), token)
                    raise RuntimeError(f"Failed cloning repository {repo_url!r}: {detail}")
                return dest

    raise ValueError(
        "Could not resolve a host git repository for PR staging. Pass `--repo-path <path>`."
    )


def render_pr_body(
    *,
    finding: dict[str, Any],
    patch_meta: dict[str, Any],
    governance: GovernanceReport,
) -> tuple[str, str]:
    """Render concise maintainer-ready PR title and Markdown body."""
    rid = str(finding.get("report_id") or "vuln-0000")
    title = str(finding.get("title") or "Security remediation").strip()
    sev = str(finding.get("severity") or "high").upper()
    cwe = str(finding.get("cwe") or "").strip()
    cvss = finding.get("cvss_score")
    diff_sha = str(patch_meta.get("diff_sha256") or "")
    reviewer = str(patch_meta.get("reviewer_agent_id") or "GATE")

    pr_title = f"fix(security): {title} [{rid}]"
    if len(pr_title) > 120:
        pr_title = pr_title[:116] + "..."

    lines = [
        f"## Security Fix — `{rid}`: {title}",
        "",
        f"- **Severity:** **{sev}**"
        + (f" (CVSS `{cvss}`)" if cvss is not None else "")
        + (f" | **CWE:** `{cwe}`" if cwe else ""),
        f"- **GATE Reviewer:** `{reviewer}`",
        f"- **Verified Diff SHA-256:** `{diff_sha}`",
        "",
    ]
    fix_pr_body = str(finding.get("fix_pr_body") or "").strip()
    if fix_pr_body:
        lines.extend([fix_pr_body, ""])
    fix_verif = str(finding.get("fix_verification") or "").strip()
    if fix_verif and fix_pr_body:
        trimmed = _PR_BODY_HEADING_RE.sub("", fix_verif).strip()
        if trimmed != fix_verif:
            fix_verif = trimmed
        elif fix_verif.endswith(fix_pr_body):
            fix_verif = fix_verif[: -len(fix_pr_body)].strip()
    if fix_verif and fix_verif != fix_pr_body:
        lines.extend(["### Verification & Checks", "", fix_verif, ""])

    changed = patch_meta.get("changed_files") or []
    if changed:
        lines.append("### Modified Files")
        lines.append("")
        lines.extend(f"- `{p}`" for p in changed)
        lines.append("")

    if governance.pr_template_content:
        lines.extend(
            [
                "---",
                "### Repository PR Checklist",
                "",
                governance.pr_template_content,
                "",
            ]
        )
    return pr_title, "\n".join(lines).rstrip() + "\n"


def _resolve_base_refs(
    repo_path: Path,
    *,
    explicit_base: str | None,
    patch_meta: dict[str, Any],
) -> tuple[str, str]:
    """Return ``(checkout_commit_or_ref, target_pr_base_branch_name)``."""
    head_sym = _run_git(repo_path, ["symbolic-ref", "--short", "HEAD"], check=False)
    current_branch = head_sym.stdout.decode("utf-8", errors="replace").strip()
    origin_sym = _run_git(
        repo_path, ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"], check=False
    )
    origin_branch = (
        origin_sym.stdout.decode("utf-8", errors="replace").strip().rsplit("/", 1)[-1]
        if origin_sym.returncode == 0
        else ""
    )
    default_branch = origin_branch or current_branch or "main"

    if explicit_base:
        probe = _run_git(
            repo_path, ["rev-parse", "--verify", "--quiet", explicit_base], check=False
        )
        if probe.returncode != 0:
            raise ValueError(f"Base ref {explicit_base!r} does not exist in {repo_path}.")
        return explicit_base, explicit_base

    host_head = str(patch_meta.get("host_head_commit") or "").strip()
    if host_head and _run_git(
        repo_path, ["cat-file", "-e", f"{host_head}^{{commit}}"], check=False
    ).returncode == 0:
        target_base = default_branch
        if current_branch and current_branch != default_branch:
            in_default = False
            for ref_candidate in (default_branch, f"refs/remotes/origin/{default_branch}"):
                if (
                    _run_git(
                        repo_path,
                        ["rev-parse", "--verify", "--quiet", ref_candidate],
                        check=False,
                    ).returncode
                    == 0
                    and _run_git(
                        repo_path,
                        ["merge-base", "--is-ancestor", host_head, ref_candidate],
                        check=False,
                    ).returncode
                    == 0
                ):
                    in_default = True
                    break
            if not in_default:
                target_base = current_branch
        return host_head, target_base
    return "HEAD", default_branch


def _commit_patch_in_worktree(
    *,
    target_repo: Path,
    safe_id: str,
    branch_name: str,
    checkout_ref: str,
    patch_bytes: bytes,
    expected_sha: str,
    patch_meta: dict[str, Any],
    finding: dict[str, Any],
) -> tuple[bool, str, str]:
    tmp_wt = Path(tempfile.mkdtemp(prefix=f"synapse-pr-{safe_id}-"))
    try:
        _run_git(
            target_repo,
            ["worktree", "add", "--force", "-B", branch_name, str(tmp_wt), checkout_ref],
        )
        wt_head = _run_git(tmp_wt, ["rev-parse", "--verify", "HEAD"]).stdout.decode().strip()
        exact_base = (
            bool(patch_meta.get("base_commit"))
            and wt_head == patch_meta.get("base_commit")
            and not bool(patch_meta.get("base_is_dirty"))
        )
        _run_git(
            tmp_wt,
            ["-c", "core.autocrlf=false", "apply", "--index", "--check"],
            input_bytes=patch_bytes,
        )
        _run_git(
            tmp_wt,
            ["-c", "core.autocrlf=false", "apply", "--index"],
            input_bytes=patch_bytes,
        )
        staged_diff = _run_git(
            tmp_wt,
            [*CANONICAL_GIT_DIFF_CONFIG, "diff", "--cached", "--binary", "--no-ext-diff", "HEAD"],
        ).stdout
        if not staged_diff.strip():
            raise ValueError(f"Applied patch produced an empty staged diff for {safe_id}.")
        staged_sha = hashlib.sha256(staged_diff).hexdigest()
        if exact_base and staged_sha.lower() != expected_sha.lower():
            raise ValueError(
                f"Applied staged diff SHA-256 {staged_sha!r} != GATE {expected_sha!r}."
            )

        commit_msg = "\n".join(
            [
                f"fix(security): remediate {finding.get('title', safe_id)} ({safe_id})",
                "",
                f"Synapse-Report-Id: {safe_id}",
                f"Synapse-Gate-Diff-Sha256: {expected_sha}",
                f"Synapse-Gate-Reviewer: {patch_meta.get('reviewer_agent_id', 'GATE')}",
            ]
        )
        _run_git(
            tmp_wt,
            [
                "-c",
                "user.name=SYNAPSE Remediation",
                "-c",
                "user.email=synapse@users.noreply.github.com",
                "commit",
                "--no-gpg-sign",
                "-m",
                commit_msg,
            ],
        )
        commit_sha = _run_git(tmp_wt, ["rev-parse", "--verify", "HEAD"]).stdout.decode().strip()
        return (not exact_base), staged_sha, commit_sha
    finally:
        _run_git(target_repo, ["worktree", "remove", "--force", str(tmp_wt)], check=False)
        shutil.rmtree(tmp_wt, ignore_errors=True)
        _run_git(target_repo, ["worktree", "prune"], check=False)


def _staged_proposal_meta(staged: PRStageResult) -> dict[str, Any]:
    return {
        "report_id": staged.report_id,
        "status": "staged",
        "branch": staged.branch_name,
        "base_branch": staged.base_branch,
        "commit_sha": staged.commit_sha,
        "repo_path": str(staged.repo_path),
        "patch_sha256": staged.patch_sha256,
        "staged_diff_sha256": staged.staged_diff_sha256,
        "rebased": staged.rebased,
        "pr_title": staged.pr_title,
        "proposal_md_path": str(staged.proposal_md_path),
        "advises_private_disclosure": staged.governance.advises_private_disclosure,
        "security_policy_path": (
            str(staged.governance.security_policy_path)
            if staged.governance.security_policy_path
            else None
        ),
        "pr_template_path": (
            str(staged.governance.pr_template_path) if staged.governance.pr_template_path else None
        ),
        "changed_files": list(staged.changed_files),
    }


def stage_fix_branch_and_proposal(
    *,
    report_state: ReportState,
    report_id: str,
    repo_path: Path | None = None,
    base_branch: str | None = None,
    token: str | None = None,
) -> PRStageResult:
    """Verify GATE diff hash, commit ``synapse/fix-<id>`` in isolated worktree, stage proposal."""
    if not _SAFE_ID_RE.match(report_id.strip()):
        raise ValueError(f"Invalid report_id {report_id!r}.")
    safe_id = report_id.strip()

    finding = report_state.get_finding(safe_id)
    if finding is None:
        raise KeyError(f"Finding {safe_id!r} not found.")
    verdict = report_state.get_gate_verdict(safe_id)
    if verdict is None or verdict.get("decision") != "approve" or not finding.get("gate_approved"):
        raise PermissionError(
            f"Cannot create PR branch for {safe_id}: an approved GATE verdict is required."
        )

    patch_path = Path(
        str(finding.get("patch_path") or report_state.run_dir / "patches" / f"{safe_id}.patch")
    )
    meta_path = report_state.run_dir / "patches" / f"{safe_id}.json"
    if not patch_path.is_file():
        raise FileNotFoundError(f"Verified patch file missing: {patch_path}")

    patch_bytes = patch_path.read_bytes()
    if not patch_bytes.strip():
        raise ValueError(f"Verified patch produced an empty staged diff for {safe_id}.")
    actual_sha = hashlib.sha256(patch_bytes).hexdigest()
    expected_sha = str(verdict.get("diff_sha256") or "").strip()
    if not expected_sha or actual_sha.lower() != expected_sha.lower():
        raise ValueError(
            f"Patch SHA-256 mismatch for {safe_id}: disk={actual_sha!r}, gate={expected_sha!r}."
        )

    patch_meta: dict[str, Any] = {}
    if meta_path.is_file():
        patch_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    patch_meta.setdefault("diff_sha256", expected_sha)
    patch_meta.setdefault("reviewer_agent_id", verdict.get("reviewer_agent_id") or "GATE")

    target_repo = _resolve_repo_for_pr(
        report_state=report_state,
        report_id=safe_id,
        patch_meta=patch_meta,
        explicit_repo=repo_path,
        token=token,
    )
    governance = inspect_repo_governance(target_repo)
    checkout_ref, pr_base_branch = _resolve_base_refs(
        target_repo, explicit_base=base_branch, patch_meta=patch_meta
    )

    branch_name = f"synapse/fix-{safe_id}"
    rebased, staged_sha, commit_sha = _commit_patch_in_worktree(
        target_repo=target_repo,
        safe_id=safe_id,
        branch_name=branch_name,
        checkout_ref=checkout_ref,
        patch_bytes=patch_bytes,
        expected_sha=expected_sha,
        patch_meta=patch_meta,
        finding=finding,
    )

    pr_title, pr_body = render_pr_body(
        finding=finding, patch_meta=patch_meta, governance=governance
    )
    proposals_dir = report_state.run_dir / "pr_proposals"
    proposal_md_path = proposals_dir / f"{safe_id}.md"
    proposal_json_path = proposals_dir / f"{safe_id}.json"
    atomic_write_text(proposal_md_path, pr_body)

    changed_files = [str(p) for p in (patch_meta.get("changed_files") or [])]
    staged = PRStageResult(
        report_id=safe_id,
        branch_name=branch_name,
        base_branch=pr_base_branch,
        commit_sha=commit_sha,
        repo_path=target_repo,
        patch_sha256=actual_sha,
        staged_diff_sha256=staged_sha,
        rebased=rebased,
        proposal_md_path=proposal_md_path,
        proposal_json_path=proposal_json_path,
        pr_title=pr_title,
        pr_body=pr_body,
        governance=governance,
        changed_files=changed_files,
    )
    proposal_meta = _staged_proposal_meta(staged)
    atomic_write_json(proposal_json_path, proposal_meta)
    report_state.record_pr_status(safe_id, proposal_meta)
    return staged


async def _resolve_clone_token_if_needed(
    *,
    report_state: ReportState,
    report_id: str,
    repo_path: Path | None,
    cfg: Settings,
    http_client: httpx.AsyncClient | None,
) -> str | None:
    if repo_path is not None:
        return None
    has_creds = bool(
        (cfg.github.token or "").strip()
        or (cfg.github.app_id and cfg.github.app_installation_id and cfg.github.app_private_key)
    )
    if not has_creds:
        return None
    meta_path = report_state.run_dir / "patches" / f"{report_id.strip()}.json"
    target_subdir = ""
    if meta_path.is_file():
        target_subdir = str(
            json.loads(meta_path.read_text(encoding="utf-8")).get("workspace_subdir") or ""
        ).strip()
    mounts = report_state.workspace_mounts
    matched = next(
        (m for m in mounts if m.get("workspace_subdir") == target_subdir),
        mounts[0] if mounts else None,
    )
    repo_url = str((matched or {}).get("repo_url") or "").strip()
    if not repo_url.startswith(("http://", "https://")):
        return None
    try:
        ref = parse_github_remote(repo_url, server_url=cfg.github.server_url)
    except ValueError:
        return None
    return await resolve_github_access_token(cfg, api_base=ref.api_base, http_client=http_client)


async def publish_github_pr(
    *,
    report_state: ReportState,
    report_id: str,
    repo_path: Path | None = None,
    base_branch: str | None = None,
    remote: str = "origin",
    draft: bool = False,
    force_publish: bool = False,
    settings: Settings | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> PRPublishResult:
    """Push staged ``synapse/fix-<id>`` branch and open/reuse a GitHub pull request."""
    cfg = settings or load_settings()
    clone_token = await _resolve_clone_token_if_needed(
        report_state=report_state,
        report_id=report_id,
        repo_path=repo_path,
        cfg=cfg,
        http_client=http_client,
    )
    staged = stage_fix_branch_and_proposal(
        report_state=report_state,
        report_id=report_id,
        repo_path=repo_path,
        base_branch=base_branch,
        token=clone_token,
    )
    base_meta = _staged_proposal_meta(staged)

    if staged.governance.advises_private_disclosure and not draft and not force_publish:
        policy_file = staged.governance.security_policy_path
        msg = (
            f"Blocked public PR creation for {staged.report_id}: {policy_file} "
            "advises private vulnerability disclosure. Local branch & proposal remain staged; "
            "re-run with `--draft` or `--force-publish` to override."
        )
        blocked_meta = {
            **base_meta,
            "status": "blocked_by_security_policy",
            "message": msg,
        }
        atomic_write_json(staged.proposal_json_path, blocked_meta)
        report_state.record_pr_status(staged.report_id, blocked_meta)
        return PRPublishResult(
            staged=staged,
            published=False,
            blocked_by_policy=True,
            pr_url=None,
            pr_number=None,
            draft=draft,
            already_exists=False,
            message=msg,
        )

    raw_cfg = _run_git(
        staged.repo_path, ["config", "--get", f"remote.{remote}.url"], check=False
    )
    remote_url = raw_cfg.stdout.decode("utf-8", errors="replace").strip()
    if not remote_url:
        remote_url = (
            _run_git(staged.repo_path, ["remote", "get-url", remote])
            .stdout.decode("utf-8", errors="replace")
            .strip()
        )
    repo_ref = parse_github_remote(remote_url, server_url=cfg.github.server_url)
    token = await resolve_github_access_token(
        cfg, api_base=repo_ref.api_base, http_client=http_client
    )

    ref_name = f"refs/heads/{staged.branch_name}"
    push_env = git_auth_env(remote_url, token)
    ls_proc = _run_git(
        staged.repo_path,
        ["ls-remote", "--heads", remote, ref_name],
        extra_env=push_env,
        secrets=(token,),
    )
    ls_out = ls_proc.stdout.decode("utf-8", errors="replace").strip()
    remote_sha = ls_out.split()[0] if ls_out else ""
    _run_git(
        staged.repo_path,
        [
            "push",
            f"--force-with-lease={ref_name}:{remote_sha}",
            remote,
            f"{ref_name}:{ref_name}",
        ],
        extra_env=push_env,
        secrets=(token,),
    )

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    pulls_url = f"{repo_ref.api_base}/repos/{repo_ref.owner}/{repo_ref.repo}/pulls"
    payload = {
        "title": staged.pr_title,
        "body": staged.pr_body,
        "head": staged.branch_name,
        "base": staged.base_branch,
        "draft": draft,
    }

    async def _send(client: httpx.AsyncClient) -> PRPublishResult:
        resp = await client.post(pulls_url, headers=headers, json=payload)
        already_exists = False
        if resp.status_code == 422:
            existing_resp = await client.get(
                pulls_url,
                headers=headers,
                params={
                    "head": f"{repo_ref.owner}:{staged.branch_name}",
                    "base": staged.base_branch,
                    "state": "open",
                },
            )
            existing_data = existing_resp.json() if existing_resp.status_code == 200 else None
            if isinstance(existing_data, list) and existing_data:
                data = existing_data[0]
                already_exists = True
            else:
                raise RuntimeError(
                    scrub_secrets(
                        f"GitHub PR creation rejected ({resp.status_code}): {resp.text[:300]}",
                        token,
                    )
                )
        elif resp.status_code >= 400:
            raise RuntimeError(
                scrub_secrets(
                    f"GitHub PR creation failed ({resp.status_code}): {resp.text[:300]}",
                    token,
                )
            )
        else:
            data = resp.json()

        pr_url = str(data.get("html_url") or data.get("url") or "")
        pr_number = int(data["number"]) if data.get("number") is not None else None
        status_payload = {
            **base_meta,
            "status": "published",
            "pr_url": pr_url,
            "pr_number": pr_number,
            "draft": bool(data.get("draft", draft)),
            "already_exists": already_exists,
        }
        atomic_write_json(staged.proposal_json_path, status_payload)
        report_state.record_pr_status(staged.report_id, status_payload)
        return PRPublishResult(
            staged=staged,
            published=True,
            blocked_by_policy=False,
            pr_url=pr_url,
            pr_number=pr_number,
            draft=bool(data.get("draft", draft)),
            already_exists=already_exists,
            message=f"PR #{pr_number} ready at {pr_url}",
        )

    if http_client is not None:
        return await _send(http_client)
    async with httpx.AsyncClient(timeout=20.0) as client:
        return await _send(client)


__all__ = [
    "GitHubRepoRef",
    "GovernanceReport",
    "PRPublishResult",
    "PRStageResult",
    "build_github_app_jwt",
    "git_auth_env",
    "inspect_repo_governance",
    "parse_github_remote",
    "publish_github_pr",
    "render_pr_body",
    "resolve_github_access_token",
    "scrub_secrets",
    "stage_fix_branch_and_proposal",
]
