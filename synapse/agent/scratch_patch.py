"""Scratch-jailed ``apply_patch`` capability for isolated MEND remediation."""

from __future__ import annotations

import io
import json
import posixpath
from pathlib import Path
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


_JAIL_CHECK_SCRIPT = """
import os, sys
root = os.path.realpath(sys.argv[1])
for rel in sys.argv[2:]:
    if not rel:
        continue
    candidate = os.path.realpath(os.path.join(root, rel))
    if candidate != root and not candidate.startswith(root + os.sep):
        raise SystemExit(f"symlink or path escapes scratch root: {rel}")
    rel_real = os.path.relpath(candidate, root)
    if rel_real == ".git" or rel_real.startswith(".git" + os.sep):
        raise SystemExit(f"symlink or path targets .git metadata: {rel}")
"""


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
                "(apply_patch edits scratch repo files only; use exec_command for /tmp helpers)."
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

    async def _assert_contained(self, *relpaths: str) -> None:
        args = ["python3", "-c", _JAIL_CHECK_SCRIPT, self.scratch_root, *relpaths]
        res = await self.session.exec(*args, timeout=15)
        if res.exit_code != 0:
            raise ValueError(_extract_result_err(res) or "apply_patch containment check failed")

    async def _read_text(self, abs_path: str, display_path: str) -> str:
        try:
            handle = await self.session.read(Path(abs_path), user=self.user)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"File not found in scratch workspace: {display_path}") from exc
        try:
            payload = handle.read()
        finally:
            handle.close()
        if isinstance(payload, bytes | bytearray):
            return bytes(payload).decode("utf-8")
        return str(payload)

    async def _write_text(self, abs_path: str, text: str) -> None:
        parent = posixpath.dirname(abs_path)
        if parent:
            await self.session.mkdir(Path(parent), parents=True, user=self.user)
        await self.session.write(
            Path(abs_path),
            io.BytesIO(text.encode("utf-8")),
            user=self.user,
        )

    async def apply_operation(self, operation: ApplyPatchOperation) -> str:
        """Validate path containment and apply a single ``ApplyPatchOperation``."""
        rel_path = resolve_scratch_relpath(operation.path, self.scratch_root)
        move_rel = (
            resolve_scratch_relpath(operation.move_to, self.scratch_root)
            if operation.move_to
            else None
        )
        await self._assert_contained(*(p for p in (rel_path, move_rel) if p))
        abs_path = posixpath.join(self.scratch_root, rel_path)

        if operation.type == "delete_file":
            await self._read_text(abs_path, rel_path)
            res = await self.session.exec("rm", "-f", "--", abs_path, timeout=15)
            if res.exit_code != 0:
                raise RuntimeError(_extract_result_err(res) or f"Failed deleting {rel_path}")
            return f"Deleted {rel_path}"

        if operation.diff is None:
            raise ValueError(f"Missing diff for {operation.type} on {rel_path}")

        if operation.type == "create_file":
            created = apply_diff("", operation.diff, mode="create")
            await self._write_text(abs_path, created)
            return f"Created {rel_path}"

        if operation.type == "update_file":
            original = await self._read_text(abs_path, rel_path)
            updated = apply_diff(original, operation.diff, mode="default")
            if move_rel and move_rel != rel_path:
                move_abs = posixpath.join(self.scratch_root, move_rel)
                await self._write_text(move_abs, updated)
                await self.session.exec("rm", "-f", "--", abs_path, timeout=15)
                return f"Updated {rel_path}\nMoved {rel_path} to {move_rel}"
            await self._write_text(abs_path, updated)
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
