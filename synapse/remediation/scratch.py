"""Pure-Git container scratch workspace isolation, read-only diff capture, and hunk parsing."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from synapse.remediation.github_auth import (
    _CONTRIBUTING_CANDIDATES,
    _PR_TEMPLATE_CANDIDATES,
)
from synapse.report.state import normalize_repo_relative_path


if TYPE_CHECKING:
    from collections.abc import Sequence

    from agents.sandbox.session import BaseSandboxSession


SCRATCH_ROOT = "/tmp/synapse-scratch"  # noqa: S108  # nosec B108
SHARED_DEPS_ROOT = "/tmp/synapse-deps"  # noqa: S108  # nosec B108
WORKSPACE_ROOT = "/workspace"
SYNAPSE_BASE_TAG = "synapse-base"
_DEP_DIR_CANDIDATES: tuple[str, ...] = (
    "node_modules",
    ".venv",
    "venv",
    "vendor",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
)

_SAFE_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_MAX_HUNK_DISPLAY_CHARS = 2_400
_MAX_REPO_GUIDELINE_CHARS = 3_500

_READ_REPO_GUIDELINES_SCRIPT = """
import json, os, sys
root, contrib_json, tpl_json, limit_raw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
limit = int(limit_raw)

def _find_entry(rel_path, *, exact_only):
    cur = root
    for part in rel_path.split("/"):
        if not os.path.isdir(cur):
            return None
        entries = os.listdir(cur)
        if part in entries:
            cur = os.path.join(cur, part)
            continue
        if exact_only:
            return None
        match = next((e for e in entries if e.lower() == part.lower()), None)
        if match is None:
            return None
        cur = os.path.join(cur, match)
    return cur if os.path.isfile(cur) and not os.path.islink(cur) else None

def _read_capped(p):
    with open(p, encoding="utf-8", errors="replace") as fh:
        text = fh.read().strip()
    rel_out = os.path.relpath(p, root).replace(os.sep, "/")
    if len(text) > limit:
        note = f"\\n... (truncated; inspect {rel_out} in scratch if needed)"
        text = text[:limit].rstrip() + note
    return rel_out, text

def read_first(candidates, *, check_tpl_dir=False):
    for exact_only in (True, False):
        for rel in candidates:
            p = _find_entry(rel, exact_only=exact_only)
            if p is not None:
                return _read_capped(p)
    if check_tpl_dir:
        tpl_dir = os.path.join(root, ".github", "PULL_REQUEST_TEMPLATE")
        if os.path.isdir(tpl_dir):
            mds = sorted(f for f in os.listdir(tpl_dir) if f.lower().endswith(".md"))
            if mds:
                p = os.path.join(tpl_dir, mds[0])
                if os.path.isfile(p) and not os.path.islink(p):
                    return _read_capped(p)
    return "", ""

cp, cc = read_first(json.loads(contrib_json))
tp, tc = read_first(json.loads(tpl_json), check_tpl_dir=True)
sys.stdout.write(json.dumps({
    "contributing_path": cp,
    "contributing_content": cc,
    "pr_template_path": tp,
    "pr_template_content": tc,
}))
"""

_GIT_C_ESCAPES: dict[str, int] = {
    "a": 0x07,
    "b": 0x08,
    "t": 0x09,
    "n": 0x0A,
    "v": 0x0B,
    "f": 0x0C,
    "r": 0x0D,
    '"': ord('"'),
    "\\": ord("\\"),
}

_UNTRACKED_COPY_SCRIPT = """
import os, shutil, stat, subprocess, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
raw = subprocess.check_output(
    [
        "git",
        "-c",
        "safe.directory=*",
        "-C",
        src_root,
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
    ]
)
for token in raw.split(b"\\x00"):
    if not token:
        continue
    rel = os.fsdecode(token)
    src = os.path.join(src_root, rel)
    dst = os.path.join(dst_root, rel)
    if not os.path.lexists(src):
        continue
    parent = os.path.dirname(dst)
    if parent:
        os.makedirs(parent, exist_ok=True)
    st = os.lstat(src)
    if stat.S_ISLNK(st.st_mode):
        if os.path.lexists(dst):
            os.unlink(dst)
        os.symlink(os.readlink(src), dst)
    elif stat.S_ISREG(st.st_mode):
        shutil.copyfile(src, dst)
        try:
            shutil.copymode(src, dst)
        except OSError:
            pass
"""

_TREE_MANIFEST_SCRIPT = """
import hashlib, os, sys
root = sys.argv[1]
entries = []
for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
    dirs[:] = sorted(d for d in dirs if d != ".git")
    for name in sorted(files):
        full = os.path.join(cur, name)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        try:
            size = os.path.getsize(full)
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            entries.append(f"{rel}\\t{size}\\t{h.hexdigest()}")
        except OSError:
            entries.append(f"{rel}\\t-1\\tunreadable")
sys.stdout.write("\\n".join(entries))
"""

_LINK_DEPS_AND_EXCLUDE_SCRIPT = """
import json, os, sys
scratch_dir, _workspace_dir, shared_deps_dir, candidates_json = sys.argv[1:5]
candidates = json.loads(candidates_json)
os.makedirs(shared_deps_dir, exist_ok=True)
linked = []
for rel in candidates:
    dst = os.path.join(scratch_dir, rel)
    if os.path.lexists(dst):
        continue
    # Only link container-native dependencies from shared_deps_dir; never link host
    # /workspace deps whose native binaries/permissions may differ across OS/bind mounts.
    shared_src = os.path.join(shared_deps_dir, rel)
    if os.path.isdir(shared_src):
        os.symlink(shared_src, dst)
        linked.append(rel)

exclude_path = os.path.join(scratch_dir, ".git", "info", "exclude")
if os.path.isdir(os.path.dirname(exclude_path)):
    existing_lines = []
    if os.path.isfile(exclude_path):
        with open(exclude_path, encoding="utf-8", errors="replace") as fh:
            existing_lines = [line.rstrip("\\n") for line in fh]
    existing_set = set(existing_lines)
    additions = [f"/{rel}" for rel in candidates if f"/{rel}" not in existing_set]
    if additions:
        with open(exclude_path, "a", encoding="utf-8") as fh:
            if existing_lines and existing_lines[-1] != "":
                fh.write("\\n")
            for pattern in additions:
                fh.write(f"{pattern}\\n")
sys.stdout.write(json.dumps(linked))
"""

CANONICAL_GIT_DIFF_CONFIG: tuple[str, ...] = (
    "-c",
    "color.diff=never",
    "-c",
    "diff.noprefix=false",
    "-c",
    "diff.mnemonicPrefix=false",
    "-c",
    "diff.renames=true",
    "-c",
    "diff.algorithm=myers",
    "-c",
    "diff.external=",
    "-c",
    "core.quotepath=true",
    "-c",
    "core.autocrlf=false",
)


@dataclass(frozen=True)
class ScratchWorkspaceInfo:
    """Metadata anchoring an isolated MEND scratch copy to an immutable baseline commit."""

    report_id: str
    scratch_dir: str
    workspace_subdir: str
    workspace_dir: str
    host_head_commit: str
    base_commit: str
    is_git_repo: bool
    base_is_dirty: bool
    workspace_baseline_status: str
    contributing_path: str = ""
    contributing_content: str = ""
    pr_template_path: str = ""
    pr_template_content: str = ""
    shared_deps_dir: str = ""
    linked_dep_dirs: tuple[str, ...] = ()


@dataclass(frozen=True)
class DiffCaptureResult:
    """Read-only snapshot of scratch diff, SHA-256 provenance, and workspace integrity."""

    unified_diff: str
    diff_bytes: bytes
    diff_sha256: str
    changed_files: list[str]
    untracked_files: list[str]
    tag_intact: bool
    workspace_dirty_delta: list[str]
    hygiene_warnings: list[str] = field(default_factory=list)
    staged_dep_symlinks: list[str] = field(default_factory=list)


def _validate_component(value: str, *, label: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned or cleaned in (".", "..") or not _SAFE_COMPONENT_RE.match(cleaned):
        raise ValueError(f"Unsafe {label}: {value!r}")
    return cleaned


def _to_bytes(raw: bytes | str | None) -> bytes:
    if raw is None:
        return b""
    if isinstance(raw, bytes):
        return raw
    return raw.encode("utf-8", errors="replace")


def _to_text(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


async def _run_exec(
    sandbox_session: BaseSandboxSession,
    *command: str,
    timeout: float = 60.0,
    check: bool = True,
) -> tuple[int, bytes, str]:
    res = await sandbox_session.exec(*command, timeout=timeout)
    stdout_bytes = _to_bytes(res.stdout)
    stderr_text = _to_text(res.stderr).strip()
    if check and res.exit_code != 0:
        cmd_preview = " ".join(command[:6])
        raise RuntimeError(
            f"Sandbox command failed (exit {res.exit_code}: {cmd_preview}): "
            f"{stderr_text or _to_text(stdout_bytes).strip()}"
        )
    return res.exit_code, stdout_bytes, stderr_text


def resolve_workspace_subdir_for_finding(
    finding: Mapping[str, Any],
    workspace_mounts: Sequence[Mapping[str, Any]],
) -> str:
    """Pick the mounted ``/workspace/<subdir>`` corresponding to *finding*."""
    candidates = [
        m
        for m in workspace_mounts
        if str(m.get("workspace_subdir") or "").strip()
        and str(m.get("workspace_subdir")).strip() != "api-specs"
    ]
    if not candidates:
        candidates = [
            m for m in workspace_mounts if str(m.get("workspace_subdir") or "").strip()
        ]
    if not candidates:
        raise ValueError(
            "No mounted repository/source workspace recorded for this run; "
            "cannot prepare /tmp/synapse-scratch copy."
        )
    if len(candidates) == 1:
        return _validate_component(str(candidates[0]["workspace_subdir"]), label="workspace_subdir")

    hints = [
        str(loc["file"])
        for loc in (finding.get("code_locations") or ())
        if isinstance(loc, Mapping) and loc.get("file")
    ]
    hints.extend(str(finding[key]) for key in ("manifest_path", "target") if finding.get(key))

    for mount in candidates:
        subdir = str(mount["workspace_subdir"]).strip()
        if any(h == subdir or h.startswith(f"{subdir}/") for h in hints):
            return _validate_component(subdir, label="workspace_subdir")
    return _validate_component(str(candidates[0]["workspace_subdir"]), label="workspace_subdir")


async def _configure_scratch_repo(
    sandbox_session: BaseSandboxSession,
    scratch_dir: str,
) -> None:
    settings = (
        ("user.name", "SYNAPSE MEND"),
        ("user.email", "mend@synapse.local"),
        ("color.diff", "never"),
        ("diff.noprefix", "false"),
        ("diff.mnemonicPrefix", "false"),
        ("diff.renames", "true"),
        ("diff.algorithm", "myers"),
        ("core.quotepath", "true"),
        ("core.autocrlf", "false"),
    )
    for key, val in settings:
        await _run_exec(sandbox_session, "git", "-C", scratch_dir, "config", "--local", key, val)


async def _copy_tree_excluding_git(
    sandbox_session: BaseSandboxSession,
    src_dir: str,
    dest_dir: str,
) -> None:
    await _run_exec(sandbox_session, "mkdir", "-p", dest_dir)
    q_src = shlex.quote(src_dir)
    q_dst = shlex.quote(dest_dir)
    script = (
        f"set -o pipefail; [ -d {q_src} ] && "
        f"tar -C {q_src} --exclude=.git -cf - . | tar -C {q_dst} -xf -"
    )
    await _run_exec(sandbox_session, "bash", "-c", script, timeout=120.0)


_APPLY_DIRTY_DIFF_SCRIPT = """
import subprocess, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
diff = subprocess.check_output(
    [
        "git",
        "-c",
        "safe.directory=*",
        "-C",
        src_root,
        "diff",
        "--binary",
        "--no-ext-diff",
        "HEAD",
    ]
)
if diff.strip():
    subprocess.run(
        ["git", "-C", dst_root, "-c", "core.autocrlf=false", "apply"],
        input=diff,
        check=True,
    )
"""


async def _snapshot_tree_manifest(
    sandbox_session: BaseSandboxSession,
    root_dir: str,
) -> str:
    _, out, _ = await _run_exec(
        sandbox_session,
        "python3",
        "-c",
        _TREE_MANIFEST_SCRIPT,
        root_dir,
        timeout=60.0,
    )
    return _to_text(out)


async def _read_repo_pr_guidelines(
    sandbox_session: BaseSandboxSession,
    scratch_dir: str,
) -> tuple[str, str, str, str]:
    """Read bounded ``CONTRIBUTING.md`` and PR template files from *scratch_dir*."""
    rc, out, _ = await _run_exec(
        sandbox_session,
        "python3",
        "-c",
        _READ_REPO_GUIDELINES_SCRIPT,
        scratch_dir,
        json.dumps(_CONTRIBUTING_CANDIDATES),
        json.dumps(_PR_TEMPLATE_CANDIDATES),
        str(_MAX_REPO_GUIDELINE_CHARS),
        check=False,
        timeout=15.0,
    )
    if rc != 0:
        return "", "", "", ""
    try:
        parsed = json.loads(_to_text(out))
    except (ValueError, TypeError):
        return "", "", "", ""
    if not isinstance(parsed, dict):
        return "", "", "", ""
    return (
        str(parsed.get("contributing_path") or ""),
        str(parsed.get("contributing_content") or ""),
        str(parsed.get("pr_template_path") or ""),
        str(parsed.get("pr_template_content") or ""),
    )


async def prepare_scratch_workspace(
    sandbox_session: BaseSandboxSession,
    *,
    report_id: str,
    workspace_subdir: str,
) -> ScratchWorkspaceInfo:
    """Create isolated ``/tmp/synapse-scratch/<report_id>`` anchored cleanly at ``base_commit``."""
    safe_id = _validate_component(report_id, label="report_id")
    safe_subdir = _validate_component(workspace_subdir, label="workspace_subdir")
    workspace_dir = posixpath.join(WORKSPACE_ROOT, safe_subdir)
    scratch_dir = posixpath.join(SCRATCH_ROOT, safe_id)

    await _run_exec(sandbox_session, "rm", "-rf", scratch_dir)
    await _run_exec(sandbox_session, "mkdir", "-p", SCRATCH_ROOT)

    rc_tree, out_tree, _ = await _run_exec(
        sandbox_session,
        "git",
        "-c",
        "safe.directory=*",
        "-C",
        workspace_dir,
        "rev-parse",
        "--is-inside-work-tree",
        check=False,
    )
    rc_head, out_head, _ = await _run_exec(
        sandbox_session,
        "git",
        "-c",
        "safe.directory=*",
        "-C",
        workspace_dir,
        "rev-parse",
        "--verify",
        "HEAD",
        check=False,
    )
    git_readable = rc_tree == 0 and _to_text(out_tree).strip().lower() == "true" and rc_head == 0
    host_head_commit = _to_text(out_head).strip() if git_readable else ""

    is_git_repo = False
    base_is_dirty = False
    workspace_baseline_status = ""

    if git_readable:
        _, out_status, _ = await _run_exec(
            sandbox_session,
            "git",
            "-c",
            "safe.directory=*",
            "-C",
            workspace_dir,
            "status",
            "--porcelain=v1",
            check=False,
        )
        workspace_baseline_status = _to_text(out_status)
        rc_clone, _, _ = await _run_exec(
            sandbox_session,
            "git",
            "-c",
            "safe.directory=*",
            "clone",
            "--no-hardlinks",
            workspace_dir,
            scratch_dir,
            check=False,
            timeout=120.0,
        )
        if rc_clone == 0:
            is_git_repo = True
            await _configure_scratch_repo(sandbox_session, scratch_dir)
            if workspace_baseline_status.strip():
                await _run_exec(
                    sandbox_session,
                    "python3",
                    "-c",
                    _APPLY_DIRTY_DIFF_SCRIPT,
                    workspace_dir,
                    scratch_dir,
                    timeout=120.0,
                )
                await _run_exec(
                    sandbox_session,
                    "python3",
                    "-c",
                    _UNTRACKED_COPY_SCRIPT,
                    workspace_dir,
                    scratch_dir,
                    timeout=120.0,
                )
                await _run_exec(sandbox_session, "git", "-C", scratch_dir, "add", "-A")
                _, scratch_dirty_out, _ = await _run_exec(
                    sandbox_session,
                    "git",
                    "-C",
                    scratch_dir,
                    "status",
                    "--porcelain=v1",
                )
                if _to_text(scratch_dirty_out).strip():
                    await _run_exec(
                        sandbox_session,
                        "git",
                        "-C",
                        scratch_dir,
                        "commit",
                        "--no-gpg-sign",
                        "-m",
                        "synapse scratch baseline (working tree snapshot)",
                    )
                    base_is_dirty = True

    if not is_git_repo:
        await _run_exec(sandbox_session, "rm", "-rf", scratch_dir)
        await _copy_tree_excluding_git(sandbox_session, workspace_dir, scratch_dir)
        rc_init, _, _ = await _run_exec(
            sandbox_session,
            "git",
            "-C",
            scratch_dir,
            "init",
            "-b",
            "synapse-scratch",
            check=False,
        )
        if rc_init != 0:
            await _run_exec(sandbox_session, "git", "-C", scratch_dir, "init")
        await _configure_scratch_repo(sandbox_session, scratch_dir)
        await _run_exec(sandbox_session, "git", "-C", scratch_dir, "add", "-A")
        await _run_exec(
            sandbox_session,
            "git",
            "-C",
            scratch_dir,
            "commit",
            "--no-gpg-sign",
            "--allow-empty",
            "-m",
            "synapse scratch baseline",
        )
        host_head_commit = ""
        workspace_baseline_status = await _snapshot_tree_manifest(sandbox_session, workspace_dir)

    _, out_base, _ = await _run_exec(
        sandbox_session,
        "git",
        "-C",
        scratch_dir,
        "rev-parse",
        "--verify",
        "HEAD",
    )
    base_commit = _to_text(out_base).strip()
    await _run_exec(
        sandbox_session,
        "git",
        "-C",
        scratch_dir,
        "tag",
        "-f",
        SYNAPSE_BASE_TAG,
        base_commit,
    )
    shared_deps_dir = posixpath.join(SHARED_DEPS_ROOT, safe_subdir)
    _, linked_out, _ = await _run_exec(
        sandbox_session,
        "python3",
        "-c",
        _LINK_DEPS_AND_EXCLUDE_SCRIPT,
        scratch_dir,
        workspace_dir,
        shared_deps_dir,
        json.dumps(_DEP_DIR_CANDIDATES),
    )
    linked_dep_dirs = tuple(str(x) for x in json.loads(_to_text(linked_out) or "[]"))
    contrib_path, contrib_text, tpl_path, tpl_text = await _read_repo_pr_guidelines(
        sandbox_session, scratch_dir
    )
    return ScratchWorkspaceInfo(
        report_id=safe_id,
        scratch_dir=scratch_dir,
        workspace_subdir=safe_subdir,
        workspace_dir=workspace_dir,
        host_head_commit=host_head_commit,
        base_commit=base_commit,
        is_git_repo=is_git_repo,
        base_is_dirty=base_is_dirty,
        workspace_baseline_status=workspace_baseline_status,
        contributing_path=contrib_path,
        contributing_content=contrib_text,
        pr_template_path=tpl_path,
        pr_template_content=tpl_text,
        shared_deps_dir=shared_deps_dir,
        linked_dep_dirs=linked_dep_dirs,
    )


async def capture_scratch_diff(
    sandbox_session: BaseSandboxSession,
    scratch_info: ScratchWorkspaceInfo,
) -> DiffCaptureResult:
    """Read-only diff, SHA-256 digest, untracked file check, and workspace guard."""
    _, diff_bytes, _ = await _run_exec(
        sandbox_session,
        "git",
        *CANONICAL_GIT_DIFF_CONFIG,
        "-C",
        scratch_info.scratch_dir,
        "diff",
        "--binary",
        "--no-ext-diff",
        scratch_info.base_commit,
    )
    diff_sha256 = hashlib.sha256(diff_bytes).hexdigest()
    unified_diff = diff_bytes.decode("utf-8", errors="replace")

    _, names_out, _ = await _run_exec(
        sandbox_session,
        "git",
        "-C",
        scratch_info.scratch_dir,
        "diff",
        "--name-only",
        "-z",
        "--no-ext-diff",
        scratch_info.base_commit,
    )
    changed_files = [
        tok.decode("utf-8", errors="replace") for tok in names_out.split(b"\x00") if tok
    ]

    _, status_out, _ = await _run_exec(
        sandbox_session,
        "git",
        "-C",
        scratch_info.scratch_dir,
        "status",
        "--porcelain=v1",
        "-z",
        "-uall",
    )
    untracked_files: list[str] = []
    status_tokens = status_out.split(b"\x00")
    s_idx = 0
    while s_idx < len(status_tokens):
        entry = status_tokens[s_idx]
        s_idx += 1
        if len(entry) < 4:
            continue
        xy = entry[:2].decode("ascii", errors="replace")
        if "R" in xy or "C" in xy:
            s_idx += 1
        if xy == "??":
            untracked_files.append(entry[3:].decode("utf-8", errors="replace"))

    rc_tag, out_tag, _ = await _run_exec(
        sandbox_session,
        "git",
        "-C",
        scratch_info.scratch_dir,
        "rev-parse",
        "--verify",
        "--quiet",
        SYNAPSE_BASE_TAG,
        check=False,
    )
    tag_intact = rc_tag == 0 and _to_text(out_tag).strip() == scratch_info.base_commit

    workspace_dirty_delta: list[str] = []
    if scratch_info.is_git_repo:
        rc_ws, out_ws, _ = await _run_exec(
            sandbox_session,
            "git",
            "-c",
            "safe.directory=*",
            "-C",
            scratch_info.workspace_dir,
            "status",
            "--porcelain=v1",
            check=False,
        )
        if rc_ws == 0:
            baseline_lines = set(scratch_info.workspace_baseline_status.splitlines())
            workspace_dirty_delta = [
                line for line in _to_text(out_ws).splitlines() if line not in baseline_lines
            ]
    else:
        cur_manifest = await _snapshot_tree_manifest(sandbox_session, scratch_info.workspace_dir)
        base_set = set(scratch_info.workspace_baseline_status.splitlines())
        cur_set = set(cur_manifest.splitlines())
        if base_set != cur_set:
            workspace_dirty_delta = sorted(base_set ^ cur_set)

    changed_set = set(changed_files)
    staged_dep_symlinks: list[str] = []
    rc_ls, ls_out, _ = await _run_exec(
        sandbox_session,
        "git",
        "-C",
        scratch_info.scratch_dir,
        "ls-files",
        "-s",
        "-z",
        check=False,
    )
    if rc_ls == 0:
        dep_names = set(_DEP_DIR_CANDIDATES)
        for rec in ls_out.split(b"\x00"):
            if not rec or b"\t" not in rec:
                continue
            meta_raw, path_raw = rec.split(b"\t", 1)
            mode = meta_raw.decode("ascii", errors="replace").split(" ", 1)[0]
            rel_path = path_raw.decode("utf-8", errors="replace")
            if (
                mode == "120000"
                and rel_path in changed_set
                and (rel_path in dep_names or posixpath.basename(rel_path) in dep_names)
            ):
                staged_dep_symlinks.append(rel_path)

    return DiffCaptureResult(
        unified_diff=unified_diff,
        diff_bytes=diff_bytes,
        diff_sha256=diff_sha256,
        changed_files=changed_files,
        untracked_files=untracked_files,
        tag_intact=tag_intact,
        workspace_dirty_delta=workspace_dirty_delta,
        hygiene_warnings=_detect_artifact_hygiene_warnings([*changed_files, *untracked_files]),
        staged_dep_symlinks=staged_dep_symlinks,
    )


_ARTIFACT_DIR_SEGMENTS = frozenset(
    {"venv", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"}
)
_CACHE_FILE_SUFFIXES = (".pyc", ".pyo")


def non_cache_untracked_files(paths: Sequence[str]) -> list[str]:
    """Return untracked scratch paths excluding ephemeral build/test cache artifacts."""
    kept: list[str] = []
    for raw in paths:
        norm = str(raw).replace("\\", "/").strip()
        if not norm:
            continue
        parts = set(norm.split("/"))
        if parts & _ARTIFACT_DIR_SEGMENTS or norm.endswith(_CACHE_FILE_SUFFIXES):
            continue
        kept.append(norm)
    return kept


def _detect_artifact_hygiene_warnings(paths: Sequence[str]) -> list[str]:
    warnings: list[str] = []
    for path_str in paths:
        parts = set(path_str.replace("\\", "/").split("/"))
        matched = sorted(parts & _ARTIFACT_DIR_SEGMENTS)
        if matched:
            warnings.append(
                f"Scratch diff contains environment/cache artifact "
                f"`{path_str}` ({', '.join(matched)})."
            )
    return warnings


async def snapshot_attempt_patch(
    sandbox_session: BaseSandboxSession,
    scratch_info: ScratchWorkspaceInfo,
    attempt_num: int,
    diff_bytes: bytes,
) -> str | None:
    """Persist non-empty candidate patch bytes inside scratch ``.git/`` before retries."""
    if not diff_bytes.strip() or not scratch_info.is_git_repo:
        return None
    patch_path = posixpath.join(
        scratch_info.scratch_dir,
        ".git",
        f"synapse-attempt-{int(attempt_num)}.patch",
    )
    await _run_exec(
        sandbox_session,
        "git",
        *CANONICAL_GIT_DIFF_CONFIG,
        "-C",
        scratch_info.scratch_dir,
        "diff",
        "--binary",
        "--no-ext-diff",
        f"--output={patch_path}",
        scratch_info.base_commit,
    )
    return patch_path


async def cleanup_scratch_workspace(
    sandbox_session: BaseSandboxSession,
    scratch_info: ScratchWorkspaceInfo,
) -> None:
    """Remove ``/tmp/synapse-scratch/<report_id>`` cleanly after remediation finishes."""
    await _run_exec(sandbox_session, "rm", "-rf", scratch_info.scratch_dir, check=False)


def _unescape_git_path(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned.startswith('"') and cleaned.endswith('"'):
        inner = cleaned[1:-1]
        buf = bytearray()
        idx = 0
        length = len(inner)
        while idx < length:
            ch = inner[idx]
            if ch == "\\" and idx + 1 < length:
                nxt = inner[idx + 1]
                if nxt in _GIT_C_ESCAPES:
                    buf.append(_GIT_C_ESCAPES[nxt])
                    idx += 2
                    continue
                oct_digits = inner[idx + 1 : idx + 4]
                if len(oct_digits) == 3 and all("0" <= d <= "7" for d in oct_digits):
                    buf.append(int(oct_digits, 8))
                    idx += 4
                    continue
                buf.extend(nxt.encode("utf-8", errors="replace"))
                idx += 2
                continue
            buf.extend(ch.encode("utf-8", errors="replace"))
            idx += 1
        cleaned = bytes(buf).decode("utf-8", errors="replace")
    for prefix in ("a/", "b/"):
        if cleaned.startswith(prefix):
            return cleaned[2:]
    return cleaned


def _scan_quoted_git_tokens(rest: str) -> list[str]:
    tokens: list[str] = []
    idx, length = 0, len(rest)
    while idx < length:
        while idx < length and rest[idx].isspace():
            idx += 1
        if idx >= length:
            break
        start = idx
        if rest[idx] != '"':
            while idx < length and not rest[idx].isspace():
                idx += 1
            tokens.append(rest[start:idx])
            continue
        idx += 1
        while idx < length:
            if rest[idx] == "\\" and idx + 1 < length:
                idx += 2
            elif rest[idx] == '"':
                idx += 1
                break
            else:
                idx += 1
        tokens.append(rest[start:idx])
    return tokens


def _parse_diff_git_b_path(line: str) -> str | None:
    rest = line[len("diff --git ") :].strip()
    if '"' in rest:
        tokens = _scan_quoted_git_tokens(rest)
        if len(tokens) >= 2:
            return _unescape_git_path(tokens[-1])
    if " b/" in rest:
        _, candidate = rest.rsplit(" b/", 1)
        return _unescape_git_path("b/" + candidate)
    parts = rest.split()
    return _unescape_git_path(parts[-1]) if len(parts) >= 2 else None


def _clip_hunk_text(lines: list[str]) -> tuple[str, bool]:
    joined = "\n".join(lines).rstrip()
    if len(joined) <= _MAX_HUNK_DISPLAY_CHARS:
        return joined, False
    return joined[: _MAX_HUNK_DISPLAY_CHARS - 16] + "\n... (truncated)", True


@dataclass
class _HunkCursor:
    cur_file: str | None = None
    is_new_file: bool = False
    is_binary: bool = False
    in_hunk: bool = False
    old_line: int = 1
    new_line: int = 1
    block_old_start: int | None = None
    block_new_start: int | None = None
    before_lines: list[str] | None = None
    after_lines: list[str] | None = None

    def reset_block(self) -> None:
        self.block_old_start = None
        self.block_new_start = None
        if self.before_lines is not None:
            self.before_lines.clear()
        if self.after_lines is not None:
            self.after_lines.clear()

    def ensure_block_start(self) -> None:
        if self.block_old_start is None:
            self.block_old_start = self.old_line
            self.block_new_start = self.new_line

    def flush_into(self, locations: list[dict[str, Any]]) -> None:
        before = self.before_lines if self.before_lines is not None else []
        after = self.after_lines if self.after_lines is not None else []
        if (
            self.cur_file is None
            or self.is_binary
            or (not before and not after)
            or self.block_old_start is None
        ):
            self.reset_block()
            return
        try:
            rel_file = normalize_repo_relative_path(self.cur_file)
        except ValueError:
            self.reset_block()
            return

        if before:
            start = max(1, self.block_old_start)
            end = start + len(before) - 1
            fix_mode = "replace"
        else:
            anchor_new = self.block_new_start if self.block_new_start is not None else self.new_line
            start = max(1, anchor_new if self.is_new_file else self.block_old_start)
            end = start + max(1, len(after)) - 1
            fix_mode = "insert"

        before_txt, before_trunc = _clip_hunk_text(before)
        after_txt, after_trunc = _clip_hunk_text(after)
        entry: dict[str, Any] = {
            "file": rel_file,
            "start_line": start,
            "end_line": end,
            "label": "Verified remediation hunk",
            "fix_mode": fix_mode,
        }
        if self.is_new_file:
            entry["is_new_file"] = True
        if before_trunc or after_trunc:
            entry["fix_truncated"] = True
        if before_txt:
            entry["fix_before"] = before_txt
        if after_txt or not self.is_new_file:
            entry["fix_after"] = after_txt
        locations.append(entry)
        self.reset_block()


def parse_unified_diff_hunks(unified_diff: str) -> list[dict[str, Any]]:
    """Extract normalized ``fix_locations`` edit blocks from a unified diff for report/SARIF."""
    locations: list[dict[str, Any]] = []
    cur = _HunkCursor(before_lines=[], after_lines=[])

    for line in unified_diff.splitlines():
        if line.startswith("diff --git "):
            cur.flush_into(locations)
            cur.cur_file = _parse_diff_git_b_path(line)
            cur.is_new_file = False
            cur.is_binary = False
            cur.in_hunk = False
        elif line.startswith(("GIT binary patch", "Binary files ")):
            cur.is_binary = True
            cur.in_hunk = False
            cur.reset_block()
        elif line.startswith("--- "):
            cur.is_new_file = line[4:].strip() == "/dev/null"
            cur.in_hunk = False
        elif line.startswith("+++ "):
            raw_new = line[4:].strip()
            if raw_new != "/dev/null":
                cur.cur_file = _unescape_git_path(raw_new)
            cur.in_hunk = False
        elif match := _HUNK_HEADER_RE.match(line):
            cur.flush_into(locations)
            cur.in_hunk = True
            cur.old_line = int(match.group(1))
            cur.new_line = int(match.group(3))
        elif not cur.in_hunk or cur.is_binary or line.startswith("\\ No newline"):
            continue
        elif line.startswith(" ") or line == "":
            cur.flush_into(locations)
            cur.old_line += 1
            cur.new_line += 1
        elif line.startswith("-") and cur.before_lines is not None:
            cur.ensure_block_start()
            cur.before_lines.append(line[1:])
            cur.old_line += 1
        elif line.startswith("+") and cur.after_lines is not None:
            cur.ensure_block_start()
            cur.after_lines.append(line[1:])
            cur.new_line += 1

    cur.flush_into(locations)
    return locations


__all__ = [
    "CANONICAL_GIT_DIFF_CONFIG",
    "SCRATCH_ROOT",
    "SHARED_DEPS_ROOT",
    "SYNAPSE_BASE_TAG",
    "WORKSPACE_ROOT",
    "DiffCaptureResult",
    "ScratchWorkspaceInfo",
    "capture_scratch_diff",
    "cleanup_scratch_workspace",
    "parse_unified_diff_hunks",
    "prepare_scratch_workspace",
    "resolve_workspace_subdir_for_finding",
]
