"""Strictly workspace-contained read-only code inspection tools for CORE and GATE."""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from synapse.tools.nullish import clean_optional
from synapse.tools.output_store import bound_and_store


_DEFAULT_WORKSPACE_DIR = "/workspace"
_MAX_READ_SPAN = 400
_MAX_SCAN_FILE_BYTES = 1_048_576
_SKIP_DIR_NAMES = frozenset({".git", "node_modules", "__pycache__", ".venv", ".mypy_cache"})


def _workspace_root(ctx: RunContextWrapper[Any]) -> Path:
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    raw_root = str(inner.get("workspace_dir") or _DEFAULT_WORKSPACE_DIR).strip()
    return Path(raw_root or _DEFAULT_WORKSPACE_DIR).resolve()


def _resolve_contained_path(root: Path, raw_path: str | None) -> Path:
    cleaned = str(raw_path or ".").strip() or "."
    candidate = Path(cleaned)
    resolved = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
    if not resolved.is_relative_to(root):
        raise PermissionError(f"Path {cleaned!r} escapes authorized workspace root {root}")
    return resolved


def _mount_roots(ctx: RunContextWrapper[Any]) -> dict[str, Path]:
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    mounts = inner.get("workspace_mounts") or ()
    mapping: dict[str, Path] = {}
    for idx, mount in enumerate(mounts):
        if not isinstance(mount, dict):
            continue
        raw_src = mount.get("source") or mount.get("host_path") or mount.get("local_path")
        if not raw_src:
            continue
        src_path = Path(str(raw_src)).resolve()
        subdir = str(mount.get("workspace_subdir") or "").strip().strip("/")
        cpath = str(mount.get("container_path") or mount.get("target") or "").strip()
        if not subdir and cpath.startswith("/workspace/"):
            subdir = cpath.removeprefix("/workspace/").strip("/")
        key = subdir or f"mount_{idx}"
        mapping[key] = src_path
    return mapping


def _resolve_target_with_root(
    ctx: RunContextWrapper[Any], raw_path: str | None
) -> tuple[Path, Path]:
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    explicit_dir = inner.get("workspace_dir")
    cleaned = str(raw_path or ".").strip() or "."
    mount_map = _mount_roots(ctx)
    if mount_map and not explicit_dir:
        norm = cleaned.removeprefix("/workspace/").lstrip("/")
        if norm in ("", ".", "/workspace"):
            if len(mount_map) == 1:
                only = next(iter(mount_map.values()))
                return only, only
            raise PermissionError(
                f"Specify a mounted subdirectory ({', '.join(sorted(mount_map))}) to inspect files."
            )
        head, _, rest = norm.partition("/")
        if head in mount_map:
            mroot = mount_map[head]
            resolved = (mroot / (rest or ".")).resolve()
            if not resolved.is_relative_to(mroot):
                raise PermissionError(f"Path {cleaned!r} escapes authorized mount {mroot}")
            return mroot, resolved
        if len(mount_map) == 1:
            mroot = next(iter(mount_map.values()))
            cand = Path(cleaned)
            resolved = cand.resolve() if cand.is_absolute() else (mroot / cleaned).resolve()
            if not resolved.is_relative_to(mroot):
                raise PermissionError(f"Path {cleaned!r} escapes authorized mount {mroot}")
            return mroot, resolved
        raise PermissionError(f"Path {cleaned!r} is outside mounted workspaces {sorted(mount_map)}")

    root = _workspace_root(ctx)
    return root, _resolve_contained_path(root, cleaned)


def _rel_display(root: Path, path: Path) -> str:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        return str(path)
    return rel or "."


def _err(msg: str) -> str:
    return json.dumps({"success": False, "error": msg}, ensure_ascii=False)


def _iter_workspace_files(
    root: Path,
    base: Path,
    *,
    glob_pat: str | None,
) -> list[Path]:
    if base.is_file():
        return [base]
    collected: list[Path] = []
    for cur_root, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIR_NAMES)
        for fname in sorted(filenames):
            fpath = (Path(cur_root) / fname).resolve()
            if not fpath.is_relative_to(root) or not fpath.is_file():
                continue
            rel = _rel_display(root, fpath)
            if glob_pat and not (
                fnmatch.fnmatch(rel, glob_pat) or fnmatch.fnmatch(fname, glob_pat)
            ):
                continue
            collected.append(fpath)
    return collected


@function_tool(timeout=30)
async def read_file(
    ctx: RunContextWrapper[Any],
    path: str,
    start_line: int = 1,
    end_line: int = 200,
) -> str:
    """Read a bounded line slice from a file inside the authorized workspace."""
    try:
        root, target = _resolve_target_with_root(ctx, path)
    except PermissionError as exc:
        return _err(str(exc))

    if not target.is_file():
        return _err(f"File not found: {_rel_display(root, target)}")

    start = max(1, int(start_line))
    end = max(start, min(int(end_line), start + _MAX_READ_SPAN - 1))
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    sliced = lines[start - 1 : end]
    numbered = "\n".join(f"{start + idx}: {line}" for idx, line in enumerate(sliced))
    payload = json.dumps(
        {
            "success": True,
            "path": _rel_display(root, target),
            "start_line": start,
            "end_line": min(end, len(lines)),
            "total_lines": len(lines),
            "content": numbered,
        },
        ensure_ascii=False,
    )
    return await bound_and_store(payload, max_lines=420, max_bytes=24_576)


@function_tool(timeout=30)
async def list_files(
    ctx: RunContextWrapper[Any],
    subpath: str = ".",
    glob: str | None = None,
    max_results: int = 200,
) -> str:
    """List workspace files safely inside the authorized workspace directory."""
    try:
        root, base = _resolve_target_with_root(ctx, subpath)
    except PermissionError as exc:
        mount_map = _mount_roots(ctx)
        if subpath.strip() in ("", ".", "/workspace") and len(mount_map) > 1:
            listed = [
                f"{sub}/{_rel_display(mroot, f)}"
                for sub, mroot in sorted(mount_map.items())
                for f in _iter_workspace_files(mroot, mroot, glob_pat=clean_optional(glob))
            ]
            limit = max(1, min(int(max_results), 500))
            payload = json.dumps(
                {
                    "success": True,
                    "root": "/workspace",
                    "count": len(listed[:limit]),
                    "truncated": len(listed) > limit,
                    "files": listed[:limit],
                },
                ensure_ascii=False,
            )
            return await bound_and_store(payload, max_lines=520, max_bytes=24_576)
        return _err(str(exc))

    if not base.exists():
        return _err(f"Directory not found: {_rel_display(root, base)}")

    limit = max(1, min(int(max_results), 500))
    files = _iter_workspace_files(root, base, glob_pat=clean_optional(glob))
    rels = [_rel_display(root, f) for f in files[:limit]]
    payload = json.dumps(
        {
            "success": True,
            "root": str(root),
            "count": len(rels),
            "truncated": len(files) > limit,
            "files": rels,
        },
        ensure_ascii=False,
    )
    return await bound_and_store(payload, max_lines=520, max_bytes=24_576)


@function_tool(timeout=45)
async def search_code(
    ctx: RunContextWrapper[Any],
    pattern: str,
    subpath: str = ".",
    glob: str | None = None,
    max_results: int = 100,
) -> str:
    """Search workspace files by regex pattern cleanly without invoking an arbitrary shell."""
    clean_pat = str(pattern or "").strip()
    if not clean_pat or len(clean_pat) > 256:
        return _err("pattern must be 1..256 characters.")

    try:
        root, base = _resolve_target_with_root(ctx, subpath)
        compiled = re.compile(clean_pat)
    except (PermissionError, re.error) as exc:
        return _err(str(exc))

    if not base.exists():
        return _err(f"Search path not found: {_rel_display(root, base)}")

    limit = max(1, min(int(max_results), 250))
    files = _iter_workspace_files(root, base, glob_pat=clean_optional(glob))
    matches: list[dict[str, Any]] = []
    for fpath in files:
        if len(matches) >= limit:
            break
        try:
            if fpath.stat().st_size > _MAX_SCAN_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = _rel_display(root, fpath)
        for lineno, line in enumerate(text.splitlines(), 1):
            if compiled.search(line):
                matches.append({"file": rel, "line": lineno, "text": line[:240]})
                if len(matches) >= limit:
                    break

    payload = json.dumps(
        {
            "success": True,
            "pattern": clean_pat,
            "count": len(matches),
            "truncated": len(matches) >= limit,
            "matches": matches,
        },
        ensure_ascii=False,
    )
    return await bound_and_store(payload, max_lines=300, max_bytes=24_576)


def _parse_ast_grep_lines(root: Path, raw_stdout: bytes, limit: int) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for raw_line in raw_stdout.decode("utf-8", errors="replace").splitlines():
        line_str = raw_line.strip()
        if not line_str:
            continue
        try:
            obj = json.loads(line_str)
        except json.JSONDecodeError:
            continue
        file_str = str(obj.get("file") or "")
        rng = obj.get("range") or {}
        start_line = int((rng.get("start") or {}).get("line") or 0) + 1
        matches.append(
            {
                "file": _rel_display(root, Path(file_str).resolve()) if file_str else "",
                "line": start_line,
                "text": str(obj.get("text") or "")[:240],
            }
        )
        if len(matches) >= limit:
            break
    return matches


async def _exec_ast_grep(cmd: list[str]) -> tuple[bytes | None, str | None]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
    except TimeoutError:
        proc.kill()
        return None, "ast_search timed out after 30s; narrow subpath or pattern."
    if proc.returncode not in (0, 1):
        err_msg = stderr_b.decode("utf-8", errors="replace").strip()[:400]
        return None, f"ast-grep failed (exit {proc.returncode}): {err_msg}"
    return stdout_b, None


@function_tool(timeout=45)
async def ast_search(
    ctx: RunContextWrapper[Any],
    pattern: str,
    subpath: str = ".",
    language: str | None = None,
    max_results: int = 100,
) -> str:
    """Run structural ``ast-grep`` (``sg``) matching inside the authorized workspace."""
    clean_pat = str(pattern or "").strip()
    if not clean_pat:
        return _err("AST pattern cannot be empty.")

    try:
        root, base = _resolve_target_with_root(ctx, subpath)
    except PermissionError as exc:
        return _err(str(exc))

    sg_bin = shutil.which("sg") or shutil.which("ast-grep")
    if not base.exists():
        return _err(f"Search path not found: {_rel_display(root, base)}")
    if not sg_bin:
        return _err("ast-grep (sg) binary is not available on PATH in this environment.")

    cmd = [sg_bin, "run", "--pattern", clean_pat, "--json=stream"]
    clean_lang = clean_optional(language)
    if clean_lang:
        cmd.extend(["--lang", clean_lang])
    cmd.append(str(base))

    stdout_b, exec_err = await _exec_ast_grep(cmd)
    if exec_err is not None or stdout_b is None:
        return _err(exec_err or "ast-grep execution failed.")

    limit = max(1, min(int(max_results), 250))
    matches = _parse_ast_grep_lines(root, stdout_b, limit)
    payload = json.dumps(
        {"success": True, "pattern": clean_pat, "count": len(matches), "matches": matches},
        ensure_ascii=False,
    )
    return await bound_and_store(payload, max_lines=300, max_bytes=24_576)


CODE_TOOLS = [read_file, search_code, list_files, ast_search]

__all__ = [
    "CODE_TOOLS",
    "ast_search",
    "list_files",
    "read_file",
    "search_code",
]
