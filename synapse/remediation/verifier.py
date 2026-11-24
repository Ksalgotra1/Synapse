"""Stack-agnostic unforgeable harness check declaration & execution for MEND -> GATE."""

from __future__ import annotations

import json
import shlex
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from agents import RunContextWrapper, function_tool
from pydantic import BaseModel, Field

from synapse.remediation.scratch import capture_scratch_diff, non_cache_untracked_files


if TYPE_CHECKING:
    from collections.abc import Sequence

    from agents.sandbox.session import BaseSandboxSession

    from synapse.remediation.scratch import ScratchWorkspaceInfo


CheckKind = Literal["lint", "typecheck", "test", "poc_replay"]
_CHECK_KINDS: dict[str, CheckKind] = {
    "lint": "lint",
    "typecheck": "typecheck",
    "test": "test",
    "poc_replay": "poc_replay",
}
_MAX_DECLARED_CHECKS = 8
_DEFAULT_TAIL_CHARS = 4_000


class DeclaredCheckInput(BaseModel):
    """Single verification command declared by MEND to execute inside scratch."""

    kind: CheckKind
    command: str = Field(..., min_length=1, max_length=2000)
    description: str = ""
    timeout_s: int = Field(default=120, ge=5, le=300)


@dataclass(frozen=True)
class CheckExecutionResult:
    """Actual command outcome attested directly by the harness inside the container."""

    kind: CheckKind
    command: str
    description: str
    exit_code: int
    passed: bool
    duration_ms: int
    stdout_tail: str
    stderr_tail: str
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize check execution outcome cleanly to JSON."""
        return {
            "kind": self.kind,
            "command": self.command,
            "description": self.description,
            "exit_code": self.exit_code,
            "passed": self.passed,
            "duration_ms": self.duration_ms,
            "stdout_tail": self.stdout_tail,
            "stderr_tail": self.stderr_tail,
            "timed_out": self.timed_out,
        }


@dataclass(frozen=True)
class HarnessVerificationReport:
    """Consolidated harness attestation passed cleanly into GATE and patch provenance."""

    declared_count: int
    executed_count: int
    all_passed: bool
    pre_diff_sha256: str
    post_diff_sha256: str
    diff_unchanged: bool
    results: list[CheckExecutionResult] = field(default_factory=list)
    diff_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize full verification report for ``patches/<report_id>.json``."""
        return {
            "declared_count": self.declared_count,
            "executed_count": self.executed_count,
            "all_passed": self.all_passed,
            "pre_diff_sha256": self.pre_diff_sha256,
            "post_diff_sha256": self.post_diff_sha256,
            "diff_unchanged": self.diff_unchanged,
            "diff_error": self.diff_error,
            "results": [item.to_dict() for item in self.results],
        }

    def format_for_gate(self) -> str:
        """Format trusted harness output for inclusion inside ``GATE`` prompts."""
        if self.declared_count == 0:
            return (
                "No verification commands were declared by MEND via `record_mend_checks`.\n"
                "Inspect MEND's prose check log critically against actual scratch files."
            )
        lines = [
            f"Declared Checks Executed by Harness: {self.executed_count}/{self.declared_count}",
            f"All Declared Checks Passed: {'YES' if self.all_passed else 'NO'}",
            (
                "Scratch Diff Immutable During Checks: "
                f"{'YES' if self.diff_unchanged else 'NO'} "
                f"(pre={self.pre_diff_sha256[:12]}, post={self.post_diff_sha256[:12]})"
            ),
        ]
        if self.diff_error:
            lines.append(f"Provenance Warning: {self.diff_error}")
        for idx, res in enumerate(self.results, 1):
            badge = "PASS" if res.passed else ("TIMEOUT" if res.timed_out else "FAIL")
            desc = f" — {res.description}" if res.description else ""
            lines.extend(
                [
                    "",
                    (
                        f"[{idx}] {badge} "
                        f"(kind={res.kind}, exit={res.exit_code}, {res.duration_ms}ms){desc}"
                    ),
                    f"Command: `{res.command}`",
                ]
            )
            if res.stdout_tail:
                lines.extend(["Stdout tail:", "```", res.stdout_tail, "```"])
            if res.stderr_tail:
                lines.extend(["Stderr tail:", "```", res.stderr_tail, "```"])
        return "\n".join(lines)


def _decode_tail(raw: bytes | str | None, *, max_chars: int) -> str:
    if raw is None:
        return ""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    stripped = text.strip()
    if len(stripped) <= max_chars:
        return stripped
    return "... (head truncated)\n" + stripped[-max_chars:]


@function_tool
def record_mend_checks(
    ctx: RunContextWrapper[Any],
    checks: list[DeclaredCheckInput],
) -> str:
    """Register verification commands for the harness to re-run inside scratch before GATE."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    role = str(inner.get("role") or "MEND").upper()
    if role != "MEND":
        return json.dumps(
            {"success": False, "error": "record_mend_checks is restricted to the MEND role."},
            ensure_ascii=False,
        )
    if not checks:
        return json.dumps(
            {"success": False, "error": "Provide at least one verification command."},
            ensure_ascii=False,
        )
    if len(checks) > _MAX_DECLARED_CHECKS:
        return json.dumps(
            {
                "success": False,
                "error": f"At most {_MAX_DECLARED_CHECKS} verification checks may be recorded.",
            },
            ensure_ascii=False,
        )

    normalized: list[dict[str, Any]] = []
    for item in checks:
        cmd = item.command.strip()
        if not cmd:
            return json.dumps(
                {"success": False, "error": "Each declared check command must be non-empty."},
                ensure_ascii=False,
            )
        normalized.append(
            {
                "kind": item.kind,
                "command": cmd,
                "description": item.description.strip(),
                "timeout_s": int(item.timeout_s),
            }
        )

    if isinstance(ctx.context, dict):
        ctx.context["_declared_checks"] = normalized
    return json.dumps(
        {
            "success": True,
            "recorded": len(normalized),
            "kinds": [entry["kind"] for entry in normalized],
        },
        ensure_ascii=False,
    )


async def run_harness_checks(
    sandbox_session: BaseSandboxSession,
    scratch_info: ScratchWorkspaceInfo,
    checks: Sequence[Mapping[str, Any]],
    *,
    pre_diff_sha256: str,
    max_output_chars: int = _DEFAULT_TAIL_CHARS,
) -> HarnessVerificationReport:
    """Execute declared MEND verification commands inside scratch and verify diff immutability."""
    entries = [
        dict(c) for c in checks if isinstance(c, Mapping) and str(c.get("command") or "").strip()
    ]
    if not entries:
        return HarnessVerificationReport(
            declared_count=0,
            executed_count=0,
            all_passed=True,
            pre_diff_sha256=pre_diff_sha256,
            post_diff_sha256=pre_diff_sha256,
            diff_unchanged=True,
        )

    q_scratch = shlex.quote(scratch_info.scratch_dir)
    results: list[CheckExecutionResult] = []
    for item in entries:
        kind_raw = str(item.get("kind") or "test")
        kind: CheckKind = _CHECK_KINDS.get(kind_raw, "test")
        cmd = str(item["command"]).strip()
        desc = str(item.get("description") or "").strip()
        timeout_s = max(5, min(300, int(item.get("timeout_s") or 120)))

        wrapped = (
            f"cd {q_scratch} && "
            f"PYTHONDONTWRITEBYTECODE=1 "
            f"PYTEST_ADDOPTS='-o cache_dir=/tmp/synapse-pytest-cache' "
            f"bash -lc {shlex.quote(cmd)}"
        )
        started = time.monotonic()
        try:
            res = await sandbox_session.exec("bash", "-c", wrapped, timeout=float(timeout_s))
            elapsed_ms = int((time.monotonic() - started) * 1000)
            exit_code = int(res.exit_code)
            results.append(
                CheckExecutionResult(
                    kind=kind,
                    command=cmd,
                    description=desc,
                    exit_code=exit_code,
                    passed=(exit_code == 0),
                    duration_ms=elapsed_ms,
                    stdout_tail=_decode_tail(res.stdout, max_chars=max_output_chars),
                    stderr_tail=_decode_tail(res.stderr, max_chars=max_output_chars),
                )
            )
        except TimeoutError:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            results.append(
                CheckExecutionResult(
                    kind=kind,
                    command=cmd,
                    description=desc,
                    exit_code=124,
                    passed=False,
                    duration_ms=elapsed_ms,
                    stdout_tail="",
                    stderr_tail=f"Verification command timed out after {timeout_s}s.",
                    timed_out=True,
                )
            )

    post_capture = await capture_scratch_diff(sandbox_session, scratch_info)
    post_non_cache_untracked = non_cache_untracked_files(post_capture.untracked_files)
    diff_unchanged = (
        post_capture.diff_sha256 == pre_diff_sha256
        and post_capture.tag_intact
        and not post_capture.workspace_dirty_delta
        and not post_non_cache_untracked
    )
    diff_err: str | None = None
    if post_capture.diff_sha256 != pre_diff_sha256:
        diff_err = (
            "Verification command mutated scratch files "
            f"(before={pre_diff_sha256[:12]}, after={post_capture.diff_sha256[:12]})."
        )
    elif not post_capture.tag_intact:
        diff_err = "Baseline tag `synapse-base` was altered during verification checks."
    elif post_capture.workspace_dirty_delta:
        diff_err = (
            "/workspace reference changed during verification checks: "
            f"{post_capture.workspace_dirty_delta[:3]}"
        )
    elif post_non_cache_untracked:
        diff_err = (
            "Verification command left untracked non-cache files in scratch: "
            f"{post_non_cache_untracked[:5]}"
        )

    all_passed = diff_unchanged and all(r.passed for r in results)
    return HarnessVerificationReport(
        declared_count=len(entries),
        executed_count=len(results),
        all_passed=all_passed,
        pre_diff_sha256=pre_diff_sha256,
        post_diff_sha256=post_capture.diff_sha256,
        diff_unchanged=diff_unchanged,
        results=results,
        diff_error=diff_err,
    )


__all__ = [
    "CheckExecutionResult",
    "CheckKind",
    "DeclaredCheckInput",
    "HarnessVerificationReport",
    "record_mend_checks",
    "run_harness_checks",
]
