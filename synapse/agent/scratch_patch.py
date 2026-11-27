"""Scratch-jailed ``apply_patch`` capability for isolated MEND remediation."""

from __future__ import annotations

import base64
import json
import posixpath
from typing import TYPE_CHECKING, Any, Literal

from agents import FunctionTool
from agents.apply_diff import apply_diff
from agents.sandbox.capabilities.capability import Capability
from agents.sandbox.capabilities.tools.apply_patch_tool import (
    _APPLY_PATCH_CUSTOM_TOOL_CONFIG,
    _APPLY_PATCH_CUSTOM_TOOL_DESCRIPTION,
    _parse_custom_tool_input,
)
from agents.tool import CustomTool
from pydantic import Field

from synapse.config.tool_call_arguments import repair_json_arguments
from synapse.report.state import normalize_repo_relative_path
from synapse.tools.output_store import bound_and_store


if TYPE_CHECKING:
    from agents.editor import ApplyPatchOperation
    from agents.sandbox.session import BaseSandboxSession
    from agents.tool import Tool
    from agents.tool_context import ToolContext


_B64_CHUNK_CHARS = 48_000
_NOT_FOUND_MARKER = "__SYNAPSE_NOT_FOUND__"

_JAIL_CONTAIN_SNIPPET = """
import os, sys

def _jail_resolve(root_raw, rel_raw):
    root = os.path.realpath(root_raw)
    candidate = os.path.realpath(os.path.join(root, rel_raw))
    if candidate != root and not candidate.startswith(root + os.sep):
        raise SystemExit(f"symlink or path escapes scratch root: {rel_raw}")
    rel_real = os.path.relpath(candidate, root)
    if rel_real == ".git" or rel_real.startswith(".git" + os.sep):
        raise SystemExit(f"symlink or path targets .git metadata: {rel_raw}")
    return root, candidate
"""

_JAIL_READ_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
_, candidate = _jail_resolve(sys.argv[1], sys.argv[2])
if not os.path.exists(candidate) or os.path.isdir(candidate):
    sys.stderr.write("__SYNAPSE_NOT_FOUND__\\n")
    raise SystemExit(2)
with open(candidate, "rb") as fh:
    sys.stdout.buffer.write(fh.read())
"""
)

_JAIL_WRITE_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
import base64, stat, tempfile

root, candidate = _jail_resolve(sys.argv[1], sys.argv[2])
payload = base64.b64decode(sys.argv[3].encode("ascii"))
move_from_rel = sys.argv[4] if len(sys.argv) > 4 else ""
move_from = None
if move_from_rel:
    _, move_from = _jail_resolve(sys.argv[1], move_from_rel)
parent = os.path.dirname(candidate)
if parent:
    os.makedirs(parent, exist_ok=True)
parent_real = os.path.realpath(parent or root)
if parent_real != root and not parent_real.startswith(root + os.sep):
    raise SystemExit(f"symlink or path escapes scratch root: {sys.argv[2]}")
mode = None
for mode_src in (candidate, move_from):
    if mode_src and os.path.lexists(mode_src) and not os.path.isdir(mode_src):
        mode = stat.S_IMODE(os.lstat(mode_src).st_mode)
        break
fd, tmp_path = tempfile.mkstemp(prefix=".synapse-patch-", dir=parent_real)
try:
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
    if mode is not None:
        os.chmod(tmp_path, mode)
    os.replace(tmp_path, candidate)
except BaseException:
    if os.path.lexists(tmp_path):
        os.unlink(tmp_path)
    raise
if move_from and move_from != candidate and os.path.lexists(move_from):
    os.unlink(move_from)
"""
)

_JAIL_STAGE_INIT_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
import tempfile

root, candidate = _jail_resolve(sys.argv[1], sys.argv[2])
if len(sys.argv) > 3 and sys.argv[3]:
    _jail_resolve(sys.argv[1], sys.argv[3])
parent = os.path.dirname(candidate)
if parent:
    os.makedirs(parent, exist_ok=True)
parent_real = os.path.realpath(parent or root)
if parent_real != root and not parent_real.startswith(root + os.sep):
    raise SystemExit(f"symlink or path escapes scratch root: {sys.argv[2]}")
fd, tmp_path = tempfile.mkstemp(prefix=".synapse-patch-", dir=parent_real)
os.close(fd)
sys.stdout.write(tmp_path)
"""
)

_JAIL_STAGE_APPEND_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
import base64

_, stage_path = _jail_resolve(sys.argv[1], sys.argv[2])
if not os.path.basename(stage_path).startswith(".synapse-patch-"):
    raise SystemExit("invalid staging file")
chunk = base64.b64decode(sys.argv[3].encode("ascii"))
with open(stage_path, "ab") as fh:
    fh.write(chunk)
"""
)

_JAIL_STAGE_COMMIT_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
import stat

_, candidate = _jail_resolve(sys.argv[1], sys.argv[2])
_, stage_path = _jail_resolve(sys.argv[1], sys.argv[3])
if not os.path.basename(stage_path).startswith(".synapse-patch-"):
    raise SystemExit("invalid staging file")
move_from_rel = sys.argv[4] if len(sys.argv) > 4 else ""
move_from = None
if move_from_rel:
    _, move_from = _jail_resolve(sys.argv[1], move_from_rel)
mode = None
for mode_src in (candidate, move_from):
    if mode_src and os.path.lexists(mode_src) and not os.path.isdir(mode_src):
        mode = stat.S_IMODE(os.lstat(mode_src).st_mode)
        break
if mode is not None:
    os.chmod(stage_path, mode)
os.replace(stage_path, candidate)
if move_from and move_from != candidate and os.path.lexists(move_from):
    os.unlink(move_from)
"""
)

_JAIL_STAGE_ABORT_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
_, stage_path = _jail_resolve(sys.argv[1], sys.argv[2])
if os.path.basename(stage_path).startswith(".synapse-patch-") and os.path.lexists(stage_path):
    os.unlink(stage_path)
"""
)

_JAIL_DELETE_SCRIPT = (
    _JAIL_CONTAIN_SNIPPET
    + """
_, candidate = _jail_resolve(sys.argv[1], sys.argv[2])
if not os.path.lexists(candidate) or os.path.isdir(candidate):
    sys.stderr.write("__SYNAPSE_NOT_FOUND__\\n")
    raise SystemExit(2)
os.unlink(candidate)
"""
)


def resolve_scratch_relpath(raw_path: str, scratch_root: str) -> str:
    """Resolve and strictly jail *raw_path* to a relative path inside *scratch_root*."""
    cleaned = str(raw_path or "").strip().replace("\\", "/")
    root_norm = posixpath.normpath(scratch_root.strip())
    if not cleaned:
        raise ValueError("apply_patch path cannot be empty.")
    if cleaned.startswith("/"):
        prefix = f"{root_norm}/"
        if cleaned == root_norm:
            raise ValueError("apply_patch target must be a file inside scratch workspace.")
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
        else:
            raise ValueError(
                f"apply_patch path escapes scratch workspace {root_norm!r}: {raw_path!r} "
                f"(use paths relative to scratch root {root_norm!r}, e.g. 'src/module.ext', "
                "or use exec_command for external /tmp helpers)."
            )
    rel = normalize_repo_relative_path(cleaned)
    if rel == ".git" or rel.startswith(".git/"):
        raise ValueError(f"apply_patch cannot modify .git metadata: {rel!r}")
    return rel


def _extract_result_err(res: Any) -> str:
    raw = getattr(res, "stderr", b"") or getattr(res, "stdout", b"")
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace").strip()
    return str(raw).strip()


def _extract_result_bytes(res: Any) -> bytes:
    raw = getattr(res, "stdout", b"")
    if isinstance(raw, bytes | bytearray):
        return bytes(raw)
    return str(raw).encode("utf-8")


class ScratchApplyPatchEditor:
    """Apply V4A/JSON file patches atomically strictly inside a MEND scratch directory."""

    def __init__(
        self,
        session: BaseSandboxSession,
        *,
        scratch_root: str,
        user: Any = None,
    ) -> None:
        self.session = session
        self.scratch_root = posixpath.normpath(scratch_root.strip())
        self.user = user

    async def _exec_python(self, script: str, *args: str, timeout: float = 30.0) -> Any:
        # Execute via argv (shell=False) outside DockerSandboxSession manifest root (/workspace).
        return await self.session.exec(
            "python3",
            "-c",
            script,
            *args,
            timeout=timeout,
            shell=False,
            user=self.user,
        )

    async def _read_text(self, rel_path: str) -> str:
        res = await self._exec_python(_JAIL_READ_SCRIPT, self.scratch_root, rel_path)
        if res.exit_code != 0:
            err = _extract_result_err(res)
            if _NOT_FOUND_MARKER in err:
                raise FileNotFoundError(f"File not found in scratch workspace: {rel_path}")
            raise ValueError(err or f"Failed reading {rel_path}")
        return _extract_result_bytes(res).decode("utf-8")

    async def _exec_checked_python(
        self,
        script: str,
        *args: str,
        err_prefix: str,
        timeout: float = 30.0,
    ) -> Any:
        res = await self._exec_python(script, *args, timeout=timeout)
        if res.exit_code != 0:
            raise ValueError(_extract_result_err(res) or err_prefix)
        return res

    async def _write_text(
        self,
        rel_path: str,
        text: str,
        *,
        move_from: str | None = None,
    ) -> None:
        b64_payload = base64.b64encode(text.encode("utf-8")).decode("ascii")
        move_arg = move_from or ""
        if len(b64_payload) <= _B64_CHUNK_CHARS:
            await self._exec_checked_python(
                _JAIL_WRITE_SCRIPT,
                self.scratch_root,
                rel_path,
                b64_payload,
                move_arg,
                err_prefix=f"Failed writing {rel_path}",
            )
            return

        init_res = await self._exec_checked_python(
            _JAIL_STAGE_INIT_SCRIPT,
            self.scratch_root,
            rel_path,
            move_arg,
            err_prefix=f"Failed staging {rel_path}",
        )
        stage_path = _extract_result_bytes(init_res).decode("utf-8", errors="replace").strip()
        try:
            for offset in range(0, len(b64_payload), _B64_CHUNK_CHARS):
                chunk = b64_payload[offset : offset + _B64_CHUNK_CHARS]
                await self._exec_checked_python(
                    _JAIL_STAGE_APPEND_SCRIPT,
                    self.scratch_root,
                    stage_path,
                    chunk,
                    err_prefix=f"Failed writing {rel_path}",
                )
            await self._exec_checked_python(
                _JAIL_STAGE_COMMIT_SCRIPT,
                self.scratch_root,
                rel_path,
                stage_path,
                move_arg,
                err_prefix=f"Failed committing {rel_path}",
            )
        except BaseException:
            if stage_path:
                await self._exec_python(_JAIL_STAGE_ABORT_SCRIPT, self.scratch_root, stage_path)
            raise

    async def _delete_file(self, rel_path: str) -> None:
        res = await self._exec_python(_JAIL_DELETE_SCRIPT, self.scratch_root, rel_path)
        if res.exit_code != 0:
            err = _extract_result_err(res)
            if _NOT_FOUND_MARKER in err:
                raise FileNotFoundError(f"File not found in scratch workspace: {rel_path}")
            raise ValueError(err or f"Failed deleting {rel_path}")

    async def apply_operation(self, operation: ApplyPatchOperation) -> str:
        """Validate path containment and apply a single ``ApplyPatchOperation``."""
        rel_path = resolve_scratch_relpath(operation.path, self.scratch_root)
        move_rel = (
            resolve_scratch_relpath(operation.move_to, self.scratch_root)
            if operation.move_to
            else None
        )

        if operation.type == "delete_file":
            await self._delete_file(rel_path)
            return f"Deleted {rel_path}"

        if operation.diff is None:
            raise ValueError(f"Missing diff for {operation.type} on {rel_path}")

        if operation.type == "create_file":
            created = apply_diff("", operation.diff, mode="create")
            await self._write_text(rel_path, created)
            return f"Created {rel_path}"

        if operation.type == "update_file":
            original = await self._read_text(rel_path)
            updated = apply_diff(original, operation.diff, mode="default")
            if move_rel and move_rel != rel_path:
                await self._write_text(move_rel, updated, move_from=rel_path)
                return f"Updated {rel_path}\nMoved {rel_path} to {move_rel}"
            await self._write_text(rel_path, updated)
            return f"Updated {rel_path}"

        raise ValueError(f"Unsupported apply_patch operation: {operation.type}")


def _unwrap_chat_patch_payload(raw_input: str) -> str:
    repaired, _ = repair_json_arguments(raw_input)
    try:
        payload = json.loads(repaired)
    except ValueError:
        return raw_input
    if isinstance(payload, dict):
        patch_val = payload.get("patch")
        if isinstance(patch_val, str):
            return patch_val
        if "type" in payload and "path" in payload:
            return json.dumps(payload, ensure_ascii=False)
    return repaired


class ScratchApplyPatchCapability(Capability):
    """Expose ``apply_patch`` strictly jailed inside a MEND scratch repository."""

    type: Literal["scratch_apply_patch"] = "scratch_apply_patch"
    scratch_root: str
    context_settings: Any = Field(default=None, exclude=True)
    use_responses_api: bool = True

    def tools(self) -> list[Tool]:
        """Build bounded ``apply_patch`` tool targeting ``self.scratch_root``."""
        if self.session is None:
            raise ValueError("ScratchApplyPatchCapability is not bound to a SandboxSession")
        editor = ScratchApplyPatchEditor(
            self.session,
            scratch_root=self.scratch_root,
            user=self.run_as,
        )
        max_lines = getattr(self.context_settings, "tool_output_max_lines", 2_000)
        max_bytes = getattr(self.context_settings, "tool_output_max_bytes", 50 * 1024)

        async def _apply_raw(raw_patch: str) -> str:
            try:
                ops = _parse_custom_tool_input(raw_patch)
                outputs = [await editor.apply_operation(op) for op in ops]
            except Exception as exc:  # noqa: BLE001
                msg = str(exc).strip() or type(exc).__name__
                return f"apply_patch error: {msg}"
            joined = "\n".join(outputs) or "Done."
            return await bound_and_store(joined, max_lines=max_lines, max_bytes=max_bytes)

        async def _invoke_custom(_ctx: ToolContext[Any], raw_input: str) -> str:
            return await _apply_raw(raw_input)

        if self.use_responses_api:
            return [
                CustomTool(
                    name="apply_patch",
                    description=_APPLY_PATCH_CUSTOM_TOOL_DESCRIPTION,
                    format=_APPLY_PATCH_CUSTOM_TOOL_CONFIG["format"],
                    on_invoke_tool=_invoke_custom,
                    needs_approval=False,
                )
            ]

        async def _invoke_fn(_ctx: ToolContext[Any], raw_input: str) -> str:
            return await _apply_raw(_unwrap_chat_patch_payload(raw_input))

        schema: dict[str, Any] = {
            "type": "object",
            "properties": {
                "patch": {
                    "type": "string",
                    "description": (
                        "Patch framed with '*** Begin Patch' and '*** End Patch' using "
                        "'*** Add File:', '*** Update File:', or '*** Delete File:'."
                    ),
                }
            },
            "required": ["patch"],
            "additionalProperties": False,
        }
        return [
            FunctionTool(
                name="apply_patch",
                description=_APPLY_PATCH_CUSTOM_TOOL_DESCRIPTION,
                params_json_schema=schema,
                on_invoke_tool=_invoke_fn,
                strict_json_schema=False,
                needs_approval=False,
            )
        ]


__all__ = [
    "ScratchApplyPatchCapability",
    "ScratchApplyPatchEditor",
    "resolve_scratch_relpath",
]
