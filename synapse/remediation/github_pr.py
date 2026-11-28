"""Host-only per-exploit branch staging, governance inspection, and GitHub PR APIs."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Mapping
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
from synapse.remediation.scratch import CANONICAL_GIT_DIFF_CONFIG
from synapse.report.writer import atomic_write_json, atomic_write_text


if TYPE_CHECKING:
    from synapse.config.settings import Settings
    from synapse.report.state import ReportState


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CONV_PREFIX_RE = re.compile(r"^(?:fix|chore|security)(?:\([^)]*\))?:\s*", re.IGNORECASE)
_BRACKETED_REPORT_ID_RE = re.compile(r"(?:\s*[\[(]?\bvuln-\d{4,}\b[\])]?)")
_INTERNAL_ACTOR_TOKEN_RE = re.compile(
    r"\b(?:(?:gate|mend)-vuln-[A-Za-z0-9_-]+|breach-\d+-[A-Za-z0-9_-]+|core-root)\b",
    re.IGNORECASE,
)
_INTERNAL_ROLE_TOKEN_RE = re.compile(
    r"\b(?:SYNAPSE(?:\s+(?:Remediation|Core|MEND|GATE|BREACH))?|MEND|GATE|BREACH)\b"
    r"|\bCORE\s+(?:agent|orchestrator)\b"
)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_CONTAINER_VENV_BIN_RE = re.compile(
    r"/tmp/(?:synapse-env-[A-Za-z0-9._-]+|[A-Za-z0-9._-]*venv[A-Za-z0-9._-]*)/bin/"  # noqa: S108  # nosec B108
    r"([A-Za-z0-9._-]+)"
)
_CONTAINER_SCRATCH_RE = re.compile(
    r"/tmp/synapse-scratch/[A-Za-z0-9._-]+/?"  # noqa: S108  # nosec B108
)
_CONTAINER_WORKSPACE_RE = re.compile(r"/workspace/[A-Za-z0-9._-]+/")
_CONTAINER_PATCH_TMP_RE = re.compile(
    r"/tmp/mend-[A-Za-z0-9._-]+\.patch"  # noqa: S108  # nosec B108
)
_INTERNAL_PROSE_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*\*{0,2})?(?:"
    r"GATE\s+Reviewer\b|"
    r"Verified\s+Diff\s+SHA-?256\b|"
    r"Scratch\s+diff\s+SHA-?256\b|"
    r"Harness\s+Verified\s+Checks\b|"
    r"Audit\s+Notes\b|"
    r"Coverage\s+inventory\b|"
    r"Caller\s+classification\b|"
    r"Verification\s+gates\b|"
    r"Invariant\s*:|"
    r"(?:Patch\s+)?SHA-?256\s*:\s*[0-9a-f]{32,}|"
    r"diff_sha256\b"
    r")",
    re.IGNORECASE,
)
_INTERNAL_ACTOR_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*\*{0,2})?(?:GATE|MEND|BREACH)\b.*\b"
    r"(?:approved|withheld|verified|patched|reviewed|handoff)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PRStageResult:
    """Verified local fix branch commit and PR proposal files."""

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
    """Result of publishing (or policy-blocking) a staged security fix PR."""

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


def _strip_internal_tokens(value: str) -> str:
    cleaned = _BRACKETED_REPORT_ID_RE.sub("", value)
    cleaned = _INTERNAL_ACTOR_TOKEN_RE.sub("", cleaned)
    cleaned = _INTERNAL_ROLE_TOKEN_RE.sub("", cleaned)
    return re.sub(r"\s{2,}", " ", cleaned).strip(" \t-:")


def sanitize_public_pr_title(title: str, *, fallback_title: str = "") -> str:
    """Return a clean PR title preserving contributor style without internal IDs or jargon."""
    explicit_cleaned = _strip_internal_tokens(str(title or "").strip())
    fallback_cleaned = _strip_internal_tokens(str(fallback_title or "").strip())
    if explicit_cleaned:
        cleaned = explicit_cleaned
    else:
        base = fallback_cleaned or "remediate security issue"
        if not _CONV_PREFIX_RE.match(base):
            cleaned = f"fix(security): {base}"
        elif not base.lower().startswith("fix("):
            body_part = _CONV_PREFIX_RE.sub("", base, count=1).strip()
            cleaned = f"fix(security): {body_part or 'remediate security issue'}"
        else:
            cleaned = base
    if len(cleaned) <= 80:
        return cleaned
    cut = cleaned[:77].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut if len(cut) >= 24 else cleaned[:77].rstrip()) + "..."


def sanitize_public_pr_text(text: str) -> str:
    """Normalize container paths, strip template comments, and drop leaked internal lines."""
    if not text:
        return ""
    cleaned = _HTML_COMMENT_RE.sub("", text)
    cleaned = _CONTAINER_VENV_BIN_RE.sub(r"\1", cleaned)
    cleaned = _CONTAINER_SCRATCH_RE.sub("", cleaned)
    cleaned = _CONTAINER_WORKSPACE_RE.sub("", cleaned)
    cleaned = _CONTAINER_PATCH_TMP_RE.sub("patch", cleaned)
    cleaned = re.sub(r"\bdiff_sha256\b", "patch digest", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\bsynapse-base\b", "base", cleaned, flags=re.IGNORECASE)

    filtered_lines: list[str] = []
    for raw_line in cleaned.splitlines():
        if _INTERNAL_PROSE_LINE_RE.match(raw_line) or _INTERNAL_ACTOR_LINE_RE.match(raw_line):
            continue
        norm_line = _INTERNAL_ACTOR_TOKEN_RE.sub("", raw_line)
        norm_line = _BRACKETED_REPORT_ID_RE.sub("", norm_line)
        norm_line = _INTERNAL_ROLE_TOKEN_RE.sub("", norm_line)
        norm_line = re.sub(r"  +", " ", norm_line).rstrip()
        filtered_lines.append(norm_line)

    result = "\n".join(filtered_lines).strip()
    return re.sub(r"\n{3,}", "\n\n", result)


def build_clean_pr_branch_name(
    pr_title: str,
    finding_title: str,
    report_id: str,
    *,
    used_branches: Mapping[str, str] | None = None,
) -> str:
    """Build a descriptive, open-source ``fix/<slug>`` branch name without internal IDs."""
    source = sanitize_public_pr_title(pr_title, fallback_title=finding_title)
    desc = _CONV_PREFIX_RE.sub("", source, count=1).strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", desc).strip("-")
    if len(slug) > 54:
        cut = slug[:54].rsplit("-", 1)[0].strip("-")
        slug = cut if len(cut) >= 16 else slug[:54].strip("-")
    if not slug:
        short_hash = hashlib.sha256(report_id.encode("utf-8")).hexdigest()[:6]
        slug = f"security-patch-{short_hash}"
    base_branch = f"fix/{slug}"

    taken_by_others = {
        str(b).strip()
        for rid, b in (used_branches or {}).items()
        if rid != report_id and str(b or "").strip()
    }
    if base_branch not in taken_by_others:
        return base_branch
    suffix = 2
    while f"{base_branch}-{suffix}" in taken_by_others:
        suffix += 1
    return f"{base_branch}-{suffix}"


def _format_clean_verification_section(patch_meta: Mapping[str, Any]) -> str:
    verif = patch_meta.get("verification_checks")
    if not isinstance(verif, Mapping):
        return ""
    lines: list[str] = []
    for item in verif.get("results") or ():
        if not isinstance(item, Mapping):
            continue
        cmd = sanitize_public_pr_text(str(item.get("command") or "").strip())
        if not cmd:
            continue
        passed = bool(item.get("passed"))
        timed_out = bool(item.get("timed_out"))
        status = "Passed" if passed else ("Timed out" if timed_out else "Failed")
        lines.append(f"- `{cmd}` — {status}")
    for skipped in verif.get("skipped_checks") or ():
        if not isinstance(skipped, Mapping):
            continue
        kind = str(skipped.get("kind") or "checks").strip()
        reason = sanitize_public_pr_text(str(skipped.get("reason") or "").strip())
        if reason:
            lines.append(f"- *{kind}:* Not run locally ({reason})")
    if not lines:
        return ""
    return "\n".join(lines)


def render_pr_body(
    *,
    finding: dict[str, Any],
    patch_meta: dict[str, Any],
    governance: GovernanceReport,
) -> tuple[str, str]:
    """Render contributor-authored PR title and Markdown body without stub appending."""
    _ = governance
    raw_title = str(finding.get("title") or "Security remediation").strip()
    explicit_pr_title = str(finding.get("fix_pr_title") or patch_meta.get("pr_title") or "").strip()
    pr_title = sanitize_public_pr_title(explicit_pr_title, fallback_title=raw_title)

    raw_body = str(finding.get("fix_pr_body") or patch_meta.get("pr_body") or "").strip()
    cleaned_body = sanitize_public_pr_text(raw_body)
    if cleaned_body:
        return pr_title, cleaned_body.rstrip() + "\n"

    changed = [str(p) for p in (patch_meta.get("changed_files") or ()) if str(p).strip()]
    verif_block = _format_clean_verification_section(patch_meta)
    cwe = str(finding.get("cwe") or "").strip()
    summary_text = sanitize_public_pr_text(
        str(finding.get("remediation_steps") or finding.get("description") or "").strip()
    )
    if not summary_text:
        summary_text = f"Addresses `{raw_title}`."
    if cwe and cwe not in summary_text:
        summary_text = f"{summary_text} ({cwe})"

    lines: list[str] = ["## Summary", "", summary_text, ""]
    if changed:
        lines.extend(["## Changes", ""])
        lines.extend(f"- `{p}`" for p in changed)
        lines.append("")
    if verif_block:
        lines.extend(["## Verification", "", verif_block, ""])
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


def _extract_commit_summary(pr_body: str, finding: Mapping[str, Any]) -> str:
    """Extract a crisp 1-2 sentence commit body with zero internal jargon."""
    clean_body = sanitize_public_pr_text(pr_body)
    paragraphs: list[str] = []
    current: list[str] = []
    in_fence = False
    for raw_line in clean_body.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            if current:
                paragraphs.append(" ".join(current))
                current = []
            continue
        if in_fence:
            continue
        if (
            not stripped
            or bool(re.match(r"^#{1,6}\s+\S", stripped))
            or stripped.startswith(("|", "> [!"))
            or bool(re.match(r"^[-*_]{3,}$", stripped))
            or bool(re.match(r"^[-*]\s+\[[ xX]\]", stripped))
            or bool(re.match(r"^modified\s+files\s*:", stripped, re.IGNORECASE))
        ):
            if current:
                paragraphs.append(" ".join(current))
                current = []
            continue
        current.append(stripped)
    if current:
        paragraphs.append(" ".join(current))
    if paragraphs:
        return paragraphs[0][:300].strip()
    fallback = sanitize_public_pr_text(str(finding.get("description") or "").strip())
    return fallback[:300].strip()


def _git_author_args(target_repo: Path) -> list[str]:
    name = _run_git(target_repo, ["config", "--get", "user.name"], check=False).stdout.decode(
        "utf-8", errors="replace"
    ).strip()
    email = _run_git(target_repo, ["config", "--get", "user.email"], check=False).stdout.decode(
        "utf-8", errors="replace"
    ).strip()
    args: list[str] = []
    if not name:
        args.extend(["-c", "user.name=Security Contributor"])
    if not email:
        args.extend(["-c", "user.email=security@users.noreply.github.com"])
    return args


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
    pr_title: str,
    pr_body: str,
    requires_dco_signoff: bool = False,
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

        summary_para = _extract_commit_summary(pr_body, finding)
        commit_lines = [pr_title]
        if summary_para and summary_para.lower() != pr_title.lower():
            commit_lines.extend(["", summary_para])
        commit_msg = "\n".join(commit_lines)
        author_args = _git_author_args(tmp_wt)
        commit_cmd = [*author_args, "commit", "--no-gpg-sign"]
        if requires_dco_signoff:
            commit_cmd.append("--signoff")
        commit_cmd.extend(["-m", commit_msg])
        _run_git(tmp_wt, commit_cmd)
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
        "contributing_path": (
            str(staged.governance.contributing_path)
            if staged.governance.contributing_path
            else None
        ),
        "requires_dco_signoff": staged.governance.requires_dco_signoff,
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
    """Verify GATE diff hash, commit clean ``fix/<slug>`` in isolated worktree, stage PR."""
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

    pr_title, pr_body = render_pr_body(
        finding=finding, patch_meta=patch_meta, governance=governance
    )
    used_branches = {
        rid: str(rec.get("branch") or "")
        for rid, rec in report_state.list_pr_records().items()
    }
    branch_name = build_clean_pr_branch_name(
        pr_title,
        str(finding.get("title") or ""),
        safe_id,
        used_branches=used_branches,
    )
    rebased, staged_sha, commit_sha = _commit_patch_in_worktree(
        target_repo=target_repo,
        safe_id=safe_id,
        branch_name=branch_name,
        checkout_ref=checkout_ref,
        patch_bytes=patch_bytes,
        expected_sha=expected_sha,
        patch_meta=patch_meta,
        finding=finding,
        pr_title=pr_title,
        pr_body=pr_body,
        requires_dco_signoff=governance.requires_dco_signoff,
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
    "build_clean_pr_branch_name",
    "build_github_app_jwt",
    "git_auth_env",
    "inspect_repo_governance",
    "parse_github_remote",
    "publish_github_pr",
    "render_pr_body",
    "resolve_github_access_token",
    "sanitize_public_pr_text",
    "sanitize_public_pr_title",
    "scrub_secrets",
    "stage_fix_branch_and_proposal",
]
