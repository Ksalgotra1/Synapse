"""Stack-agnostic unforgeable harness check declaration & execution for MEND -> GATE."""

from __future__ import annotations

import json
import re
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
_MAX_SKIPPED_CHECKS = 8
_DEFAULT_TAIL_CHARS = 4_000
_NON_COMMAND_PROSE_RE = re.compile(
    r"^\s*(?:not\s+run\b|n/?a\b|none\b|skipped?\b|unavailable\b|not\s+configured\b)",
    re.IGNORECASE,
)
_TRIVIAL_NON_TEST_RE = re.compile(
    r"^\s*(?:git(?:\s+-C\s+\S+)?\s+(?:diff(?:\s+\S+)*\s+--check|status)\b"
    r"|true\b|:\s*$|echo\b|printf\b|ls\b|pwd\b|cat\b|wc\b)",
    re.IGNORECASE,
)
_TEST_FILE_PATH_RE = re.compile(
    r"(?:(?:^|/)tests?(?:/|$)|(?:^|/)__tests__(?:/|$)|(?:^|/)specs?(?:/|$)"
    r"|\.(?:test|spec)\.[^/]+$|(?:^|/)test_[^/]+\.py$|_test\.(?:py|go|rs|rb)$"
    r"|(?:Test|Spec)\.(?:java|kt|scala|cs|php)$)",
    re.IGNORECASE,
)


def is_test_file_path(path: str) -> bool:
    """Return True when *path* matches standard repository test-file naming conventions."""
    normalized = str(path or "").strip().replace("\\", "/").lstrip("./")
    return bool(normalized and _TEST_FILE_PATH_RE.search(normalized))


class DeclaredCheckInput(BaseModel):
    """Single verification command declared by MEND to execute inside scratch."""

    kind: CheckKind
    command: str = Field(..., min_length=1, max_length=2000)
    description: str = ""
    timeout_s: int = Field(default=120, ge=5, le=300)


class SkippedCheckInput(BaseModel):
    """Verification category intentionally skipped with a concrete reason."""

    kind: CheckKind
    reason: str = Field(..., min_length=3, max_length=500)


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
    skipped_checks: list[dict[str, str]] = field(default_factory=list)
    diff_error: str | None = None
    changed_test_files: list[str] = field(default_factory=list)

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
            "changed_test_files": list(self.changed_test_files),
            "results": [item.to_dict() for item in self.results],
            "skipped_checks": [dict(item) for item in self.skipped_checks],
        }

    def format_for_gate(self) -> str:
        """Format trusted harness output for inclusion inside ``GATE`` prompts."""
        if self.declared_count == 0:
            base = (
                "No verification commands were declared by MEND via `record_mend_checks`.\n"
                "Inspect MEND's prose check log critically against actual scratch files."
            )
            if not self.skipped_checks:
                return base
            skipped_lines = [
                base,
                "",
                "Skipped Checks (unconfigured/not applicable per MEND):",
                *[
                    f"- {item.get('kind', 'test')}: {item.get('reason', '')}"
                    for item in self.skipped_checks
                ],
            ]
            return "\n".join(skipped_lines)
        passing_tests = sum(1 for r in self.results if r.kind == "test" and r.passed)
        passing_replays = sum(1 for r in self.results if r.kind == "poc_replay" and r.passed)
        lines = [
            f"Declared Checks Executed by Harness: {self.executed_count}/{self.declared_count}",
            f"All Declared Checks Passed: {'YES' if self.all_passed else 'NO'}",
            (
                f"Passing Test Commands: {passing_tests} | "
                f"Passing PoC Replay Commands: {passing_replays}"
            ),
            (
                "Changed Test Files: "
                + (", ".join(self.changed_test_files) if self.changed_test_files else "none")
            ),
            (
                "Scratch Diff Immutable During Checks: "
                f"{'YES' if self.diff_unchanged else 'NO'} "
                f"(pre={self.pre_diff_sha256[:12]}, post={self.post_diff_sha256[:12]})"
            ),
        ]
        if self.diff_error:
            lines.append(f"Provenance Warning: {self.diff_error}")
        if self.skipped_checks:
            lines.append("Skipped Checks (unconfigured/not applicable per MEND):")
            lines.extend(
                f"- {item.get('kind', 'test')}: {item.get('reason', '')}"
                for item in self.skipped_checks
            )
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


def _normalize_declared_checks(
    checks: Sequence[DeclaredCheckInput],
) -> tuple[list[dict[str, Any]], str | None]:
    if not checks:
        return [], (
            "checks cannot be empty: provide at least one runnable verification command. "
            "Record real test-runner commands under `kind='test'` and offline hygiene/syntax "
            "checks (such as `git diff --check`) under `kind='lint'`, listing any genuinely "
            "unexecutable suites in `skipped_checks=[{kind, reason}]`."
        )
    if len(checks) > _MAX_DECLARED_CHECKS:
        return [], f"At most {_MAX_DECLARED_CHECKS} verification checks may be recorded."
    normalized: list[dict[str, Any]] = []
    for item in checks:
        cmd = item.command.strip()
        if not cmd:
            return [], "Each declared check command must be non-empty."
        if _NON_COMMAND_PROSE_RE.match(cmd) or "\n" in cmd or "\r" in cmd:
            return [], (
                f"Check command {cmd!r} looks like prose or multi-line text, not a "
                "runnable single-line shell command. Move unconfigured/unrun categories "
                "to `skipped_checks=[{kind, reason}]` instead."
            )
        if item.kind in ("test", "poc_replay") and _TRIVIAL_NON_TEST_RE.match(cmd):
            return [], (
                f"Command {cmd!r} cannot be declared as `kind={item.kind!r}`. Declare an "
                "actual repository test runner under `kind='test'` (or live PoC request replay "
                "under `kind='poc_replay'`), keep hygiene checks like `git diff --check` under "
                "`kind='lint'`, and report genuine blockers in `skipped_checks`."
            )
        normalized.append(
            {
                "kind": item.kind,
                "command": cmd,
                "description": item.description.strip(),
                "timeout_s": int(item.timeout_s),
            }
        )
    return normalized, None


def _normalize_skipped_checks(
    skipped_checks: Sequence[SkippedCheckInput] | None,
) -> tuple[list[dict[str, str]], str | None]:
    skipped_items = list(skipped_checks or ())
    if len(skipped_items) > _MAX_SKIPPED_CHECKS:
        return [], f"At most {_MAX_SKIPPED_CHECKS} skipped check entries may be recorded."
    normalized_skipped: list[dict[str, str]] = []
    for skipped in skipped_items:
        reason_clean = skipped.reason.strip()
        if not reason_clean:
            return [], "Each skipped check entry requires a non-empty reason."
        normalized_skipped.append({"kind": skipped.kind, "reason": reason_clean})
    return normalized_skipped, None


@function_tool
def record_mend_checks(
    ctx: RunContextWrapper[Any],
    checks: list[DeclaredCheckInput],
    skipped_checks: list[SkippedCheckInput] | None = None,
) -> str:
    """Register executable checks and skipped-check reasons for the GATE harness."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    role = str(inner.get("role") or "MEND").upper()
    if role != "MEND":
        return json.dumps(
            {"success": False, "error": "record_mend_checks is restricted to the MEND role."},
            ensure_ascii=False,
        )
    normalized, err = _normalize_declared_checks(checks)
    if err is None:
        normalized_skipped, err = _normalize_skipped_checks(skipped_checks)
    else:
        normalized_skipped = []
    if err is not None:
        return json.dumps({"success": False, "error": err}, ensure_ascii=False)

    if isinstance(ctx.context, dict):
        ctx.context["_declared_checks"] = normalized
        ctx.context["_skipped_checks"] = normalized_skipped
    return json.dumps(
        {
            "success": True,
            "recorded": len(normalized),
            "kinds": [entry["kind"] for entry in normalized],
            "skipped": len(normalized_skipped),
        },
        ensure_ascii=False,
    )


def _build_check_env_preamble(scratch_info: ScratchWorkspaceInfo) -> str:
    """Build shell preamble exposing scratch/shared dep bins and container-global NODE_PATH."""
    q_scratch = shlex.quote(scratch_info.scratch_dir)
    shared_dir = str(getattr(scratch_info, "shared_deps_dir", "") or "").strip()
    path_probe = (
        f"for _d in {q_scratch}/.venv/bin {q_scratch}/venv/bin "
        f"{q_scratch}/node_modules/.bin {q_scratch}/*/node_modules/.bin"
    )
    node_probe = (
        '_NP="/home/pentester/.npm-global/lib/node_modules"; '
        f'[ -d {q_scratch}/node_modules ] && _NP={q_scratch}/node_modules:"$_NP"'
    )
    if shared_dir:
        q_shared = shlex.quote(shared_dir)
        path_probe += (
            f" {q_shared}/.venv/bin {q_shared}/venv/bin "
            f"{q_shared}/node_modules/.bin {q_shared}/*/node_modules/.bin"
        )
        node_probe += f'; [ -d {q_shared}/node_modules ] && _NP={q_shared}/node_modules:"$_NP"'
    path_probe += '; do [ -d "$_d" ] && PATH="$_d:$PATH"; done; export PATH'
    node_probe += '; export NODE_PATH="${NODE_PATH:+$NODE_PATH:}$_NP"'
    return (
        f"cd {q_scratch} && "
        "export PYTHONDONTWRITEBYTECODE=1 && "
        "export PYTEST_ADDOPTS='-o cache_dir=/tmp/synapse-pytest-cache' && "
        f"{path_probe} && {node_probe}"
    )


async def run_harness_checks(
    sandbox_session: BaseSandboxSession,
    scratch_info: ScratchWorkspaceInfo,
    checks: Sequence[Mapping[str, Any]],
    *,
    pre_diff_sha256: str,
    max_output_chars: int = _DEFAULT_TAIL_CHARS,
    skipped_checks: Sequence[Mapping[str, Any]] | None = None,
) -> HarnessVerificationReport:
    """Execute declared MEND verification commands inside scratch and verify diff immutability."""
    skipped_list = [
        {"kind": str(s.get("kind") or "test"), "reason": str(s.get("reason") or "")}
        for s in (skipped_checks or ())
        if isinstance(s, Mapping)
    ]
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
            skipped_checks=skipped_list,
        )

    env_preamble = _build_check_env_preamble(scratch_info)
    results: list[CheckExecutionResult] = []
    for item in entries:
        kind_raw = str(item.get("kind") or "test")
        kind: CheckKind = _CHECK_KINDS.get(kind_raw, "test")
        cmd = str(item["command"]).strip()
        desc = str(item.get("description") or "").strip()
        timeout_s = max(5, min(300, int(item.get("timeout_s") or 120)))

        wrapped = f"{env_preamble} && bash -c {shlex.quote(cmd)}"
        started = time.monotonic()
        try:
            res = await sandbox_session.exec("bash", "-lc", wrapped, timeout=float(timeout_s))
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
        skipped_checks=skipped_list,
        diff_error=diff_err,
    )


__all__ = [
    "CheckExecutionResult",
    "CheckKind",
    "DeclaredCheckInput",
    "HarnessVerificationReport",
    "SkippedCheckInput",
    "is_test_file_path",
    "record_mend_checks",
    "run_harness_checks",
]
