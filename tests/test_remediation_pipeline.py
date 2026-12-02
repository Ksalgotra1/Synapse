"""Offline tests for scratch workspace isolation, pure-Git capture, and MEND <-> GATE."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from agents.items import ModelResponse
from agents.models.interface import Model, ModelProvider
from agents.sandbox.manifest import Manifest
from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
from agents.sandbox.session.sandbox_session_state import SandboxSessionState
from agents.sandbox.snapshot import NoopSnapshot
from agents.sandbox.types import ExecResult
from agents.tool_context import ToolContext
from agents.usage import Usage
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputItemDoneEvent,
    ResponseOutputMessage,
    ResponseOutputText,
)

from synapse.config.settings import RemediationSettings, Settings
from synapse.llm.request_log import TokenCostLedger
from synapse.remediation import (
    capture_scratch_diff,
    parse_unified_diff_hunks,
    prepare_scratch_workspace,
    remediate_finding,
    remediate_findings,
    resolve_workspace_subdir_for_finding,
    run_harness_checks,
)
from synapse.report import ReportState, resolve_run_dir
from synapse.report.sarif import _approved_fixes
from synapse.runtime.egress_sidecar import SharedExclusiveGate
from synapse.runtime.session_manager import build_package_cache_mounts
from synapse.server.events import MissionEventBus


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable

    from synapse.remediation.scratch import ScratchWorkspaceInfo


_AGENT_NAME_RE = re.compile(r"- Agent Name:\s*(.+)")


class _LocalFsSandboxSession(BaseSandboxSession):
    """Test double mapping ``/workspace`` and ``/tmp/synapse-scratch`` onto ``tmp_path``."""

    def __init__(self, workspace_root: Path, scratch_root: Path) -> None:
        self.workspace_root = workspace_root
        self.scratch_root = scratch_root
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.scratch_root.mkdir(parents=True, exist_ok=True)
        self.state = SandboxSessionState(
            type="local-fs",
            snapshot=NoopSnapshot(id="local-fs"),
            manifest=Manifest(root=str(workspace_root)),
        )

    def _translate(self, token: str) -> str:
        updated = token.replace("/tmp/synapse-scratch", str(self.scratch_root))
        return updated.replace("/workspace", str(self.workspace_root))

    def supports_pty(self) -> bool:
        return False

    async def running(self) -> bool:
        return True

    async def _exec_internal(
        self,
        *command: str | Path,
        timeout: float | None = None,
    ) -> ExecResult:
        str_cmd = [str(part) for part in command]
        if len(str_cmd) >= 3 and str_cmd[0] in ("bash", "sh") and str_cmd[1] in ("-c", "-lc"):
            argv = [str_cmd[0], str_cmd[1], self._translate(str_cmd[2])]
        else:
            argv = [self._translate(part) for part in str_cmd]

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout or 30.0)
        return ExecResult(
            stdout=stdout_b,
            stderr=stderr_b,
            exit_code=int(proc.returncode or 0),
        )

    async def mkdir(self, path: Path, *, parents: bool = False, user: Any = None) -> None:
        mapped = Path(self._translate(str(path)))
        mapped.mkdir(parents=parents, exist_ok=True)

    async def read(self, path: Path, *, user: Any = None) -> io.IOBase:
        mapped = Path(self._translate(str(path)))
        return io.BytesIO(mapped.read_bytes())

    async def write(self, path: Path, data: io.IOBase, *, user: Any = None) -> None:
        mapped = Path(self._translate(str(path)))
        mapped.parent.mkdir(parents=True, exist_ok=True)
        mapped.write_bytes(data.read())

    async def persist_workspace(self) -> io.IOBase:
        return io.BytesIO(b"")

    async def hydrate_workspace(self, data: io.IOBase) -> None:
        return None


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
    )


def _init_sample_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "app.py").write_text("def load_item(db, item_id):\n    return db.get(item_id)\n")
    (repo / "old_unused.py").write_text("legacy = True\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial commit")


def _tool_turn(turn_id: str, calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    items: list[Any] = []
    events: list[Any] = []
    for idx, (tool_name, args) in enumerate(calls, start=1):
        call = ResponseFunctionToolCall(
            id=f"fc_{turn_id}_{idx}",
            call_id=f"call_{turn_id}_{idx}",
            name=tool_name,
            arguments=json.dumps(args),
            type="function_call",
        )
        items.append(call)
        events.append(
            ResponseOutputItemDoneEvent(
                type="response.output_item.done",
                item=call,
                output_index=idx - 1,
                sequence_number=idx,
            )
        )
    resp = Response.model_construct(
        id=f"resp_{turn_id}",
        created_at=1.0,
        model="gpt-5",
        object="response",
        output=items,
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
        usage={"input_tokens": 90, "output_tokens": 30, "total_tokens": 120},
    )
    events.append(
        ResponseCompletedEvent(
            type="response.completed",
            response=resp,
            sequence_number=len(events) + 1,
        )
    )
    return events


def _text_turn(turn_id: str, text: str) -> list[Any]:
    msg = ResponseOutputMessage(
        id=f"msg_{turn_id}",
        type="message",
        role="assistant",
        status="completed",
        content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
    )
    resp = Response.model_construct(
        id=f"resp_{turn_id}",
        created_at=1.0,
        model="gpt-5",
        object="response",
        output=[msg],
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
        usage={"input_tokens": 40, "output_tokens": 15, "total_tokens": 55},
    )
    return [
        ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=msg,
            output_index=0,
            sequence_number=1,
        ),
        ResponseCompletedEvent(
            type="response.completed",
            response=resp,
            sequence_number=2,
        ),
    ]


class _RoleTurnModel(Model):
    def __init__(
        self,
        handler: Callable[[str, int, Any], list[Any]],
    ) -> None:
        self._handler = handler
        self._turns: dict[str, int] = {}
        self.tools_by_agent: dict[str, list[str]] = {}

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # type: ignore[override]
        return ModelResponse(output=[], usage=Usage(), response_id="sync")

    async def stream_response(
        self,
        system_instructions: str | None,
        input: Any,  # noqa: A002
        model_settings: Any,
        tools: Any,
        output_schema: Any,
        handoffs: Any,
        tracing: Any,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: Any,
    ) -> AsyncIterator[Any]:
        match = _AGENT_NAME_RE.search(system_instructions or "")
        agent_name = match.group(1).strip() if match else "unknown"
        if agent_name not in self.tools_by_agent:
            self.tools_by_agent[agent_name] = [
                str(getattr(t, "name", t)) for t in (tools or ())
            ]
        turn = self._turns.get(agent_name, 0) + 1
        self._turns[agent_name] = turn
        for ev in self._handler(agent_name, turn, input):
            yield ev


class _StaticProvider(ModelProvider):
    def __init__(self, model: Model) -> None:
        self._model = model

    def get_model(self, _model_name: str | None) -> Model:
        return self._model


async def test_prepare_scratch_handles_ro_git_dirty_tree_worktree_and_nongit(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    # 1. Read-only .git repo with edit, deletion, untracked file, and gitignored vendor dir
    repo_a = ws_root / "app-ro"
    _init_sample_git_repo(repo_a)
    (repo_a / ".gitignore").write_text("node_modules/\n")
    (repo_a / "app.py").write_text("def load_item(db, item_id):\n    return db.fetch(item_id)\n")
    (repo_a / "old_unused.py").unlink()
    (repo_a / "notes.tmp").write_text("existing local edit\n")
    (repo_a / "node_modules" / "heavy").mkdir(parents=True)
    (repo_a / "node_modules" / "heavy" / "index.js").write_text("ignored()\n")

    git_dir = repo_a / ".git"
    ro_paths: list[Path] = []
    for root_str, _, files in os.walk(git_dir):
        root_p = Path(root_str)
        ro_paths.append(root_p)
        for fname in files:
            fpath = root_p / fname
            ro_paths.append(fpath)
            fpath.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    try:
        info_a = await prepare_scratch_workspace(
            sandbox, report_id="vuln-0001", workspace_subdir="app-ro"
        )
        assert info_a.is_git_repo is True
        assert info_a.base_is_dirty is True
        assert len(info_a.base_commit) == 40
        assert (scratch_root / "vuln-0001" / "notes.tmp").read_text() == "existing local edit\n"
        assert not (scratch_root / "vuln-0001" / "old_unused.py").exists()
        nm_scratch = scratch_root / "vuln-0001" / "node_modules"
        # Host /workspace deps must NEVER be symlinked across OS/bind mounts;
        # only container-native /tmp/synapse-deps dirs are linked (checked below).
        assert not nm_scratch.exists()
        assert "node_modules" not in info_a.linked_dep_dirs
        assert (scratch_root / "vuln-0001" / ".git" / "info" / "exclude").is_file()

        cap_a = await capture_scratch_diff(sandbox, info_a)
        assert cap_a.diff_bytes == b""
        assert cap_a.changed_files == []
        assert cap_a.untracked_files == []
        assert cap_a.staged_dep_symlinks == []
        assert cap_a.tag_intact is True
    finally:
        for p in ro_paths:
            if p.is_dir():
                p.chmod(0o755)
            elif p.exists():
                p.chmod(0o644)

    # 2. Broken .git worktree pointer -> non-git baseline snapshot fallback
    repo_wt = ws_root / "broken-wt"
    repo_wt.mkdir()
    (repo_wt / ".git").write_text("gitdir: /nonexistent/host/worktree\n")
    (repo_wt / "server.py").write_text("print('ok')\n")
    info_wt = await prepare_scratch_workspace(
        sandbox, report_id="vuln-0002", workspace_subdir="broken-wt"
    )
    assert info_wt.is_git_repo is False
    assert (scratch_root / "vuln-0002" / "server.py").is_file()

    # 3. Non-git directory fallback & /workspace mutation detection
    plain_dir = ws_root / "plain"
    plain_dir.mkdir()
    (plain_dir / "index.js").write_text("module.exports = {}\n")
    info_plain = await prepare_scratch_workspace(
        sandbox, report_id="vuln-0003", workspace_subdir="plain"
    )
    assert info_plain.is_git_repo is False
    assert len(info_plain.base_commit) == 40
    assert (await capture_scratch_diff(sandbox, info_plain)).workspace_dirty_delta == []
    (plain_dir / "index.js").write_text("module.exports = { tampered: true }\n")
    plain_delta = (await capture_scratch_diff(sandbox, info_plain)).workspace_dirty_delta
    assert any("index.js" in entry for entry in plain_delta)


async def test_capture_scratch_diff_git_edge_cases_and_integrity_checks(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    info = await prepare_scratch_workspace(sandbox, report_id="vuln-0010", workspace_subdir="demo")
    sc = scratch_root / "vuln-0010"

    # Multi-commit + empty file + binary fixture + deleted file + re-edited test + untracked junk
    (sc / "app.py").write_text("def load_item(db, item_id, user_id):\n    return db.get(item_id)\n")
    _git(sc, "commit", "-am", "step 1")

    (sc / "pkg").mkdir()
    (sc / "pkg" / "__init__.py").write_text("")
    (sc / "fixture.bin").write_bytes(b"\x00\x01\x02\xfe\xff")
    (sc / "test_fix.py").write_text("# v1\n")
    _git(sc, "add", "pkg/__init__.py", "fixture.bin", "test_fix.py")
    (sc / "test_fix.py").write_text("def test_idor():\n    assert True\n")
    (sc / "old_unused.py").unlink()
    (sc / "app.db").write_bytes(b"SQLite format 3\x00untracked")
    (sc / "debug.log").write_text("trace output\n")
    (sc / "my dir").mkdir()
    (sc / "my dir" / "caf\u00e9.py").write_text("x = 1\n")
    _git(sc, "add", "my dir/café.py")
    (sc / "caf\u00e9_untracked.log").write_text("utf8\n")

    cap = await capture_scratch_diff(sandbox, info)
    assert cap.tag_intact is True
    assert not cap.workspace_dirty_delta
    assert set(cap.untracked_files) == {"app.db", "debug.log", "café_untracked.log"}
    assert "GIT binary patch" in cap.unified_diff
    assert "pkg/__init__.py" in cap.changed_files
    assert "test_fix.py" in cap.changed_files
    assert "old_unused.py" in cap.changed_files
    assert "my dir/café.py" in cap.changed_files
    assert "app.db" not in cap.unified_diff
    assert "debug.log" not in cap.unified_diff

    _git(sc, "tag", "-f", "synapse-base", "HEAD")
    assert (await capture_scratch_diff(sandbox, info)).tag_intact is False

    (repo / "app.py").write_text("# tampered reference workspace\n")
    mutated_ws = await capture_scratch_diff(sandbox, info)
    assert any("app.py" in line for line in mutated_ws.workspace_dirty_delta)


def test_parse_unified_diff_hunks_handles_add_delete_binary_quotes_and_noeol() -> None:
    diff_text = r"""diff --git "a/my dir/caf\303\251.py" "b/my dir/caf\303\251.py"
--- "a/my dir/caf\303\251.py"
+++ "b/my dir/caf\303\251.py"
@@ -4,7 +4,7 @@ def f():
 ctx_before_1
 ctx_before_2
 ctx_before_3
-    return raw
\ No newline at end of file
+    return safe(raw)
 ctx_after_1
diff --git a/multi.py b/multi.py
--- a/multi.py
+++ b/multi.py
@@ -10,8 +10,11 @@ def handler():
 keep_10
-drop_11
-drop_12
+keep_new_11
+keep_new_12
+keep_new_13
 keep_13
+insert_before_14
 keep_14
diff --git a/tests/test_new.py b/tests/test_new.py
new file mode 100644
--- /dev/null
+++ b/tests/test_new.py
@@ -0,0 +1,2 @@
+def test_ok():
+    assert True
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,1 +0,0 @@
-bad = True
diff --git a/blob.bin b/blob.bin
GIT binary patch
literal 3
Kc${@"""
    hunks = parse_unified_diff_hunks(diff_text)
    assert [h["file"] for h in hunks] == [
        "my dir/café.py",
        "multi.py",
        "multi.py",
        "tests/test_new.py",
        "old.py",
    ]
    assert (hunks[0]["start_line"], hunks[0]["end_line"]) == (7, 7)
    assert hunks[0]["fix_before"] == "    return raw"
    assert hunks[0]["fix_after"] == "    return safe(raw)"
    assert (hunks[1]["start_line"], hunks[1]["end_line"], hunks[1]["fix_mode"]) == (
        11,
        12,
        "replace",
    )
    assert (hunks[2]["start_line"], hunks[2]["fix_mode"]) == (14, "insert")
    assert (hunks[3]["start_line"], hunks[3]["fix_mode"], hunks[3].get("is_new_file")) == (
        1,
        "insert",
        True,
    )
    assert (hunks[4]["start_line"], hunks[4]["end_line"], hunks[4]["fix_after"]) == (1, 1, "")

    sarif_fixes = _approved_fixes(
        {"gate_approved": True, "fix_locations": [hunks[2]], "fix_verification": "ok"}
    )
    ins_rep = sarif_fixes[0]["artifactChanges"][0]["replacements"][0]
    assert ins_rep["deletedRegion"] == {
        "startLine": 14,
        "startColumn": 1,
        "endLine": 14,
        "endColumn": 1,
    }
    assert ins_rep["insertedContent"]["text"] == "insert_before_14\n"

    long_diff = (
        "diff --git a/big.py b/big.py\n--- a/big.py\n+++ b/big.py\n@@ -1,1 +1,1 @@\n-"
        + ("a" * 3000)
        + "\n+"
        + ("b" * 3000)
    )
    big_hunks = parse_unified_diff_hunks(long_diff)
    assert big_hunks[0].get("fix_truncated") is True
    assert _approved_fixes({"gate_approved": True, "fix_locations": big_hunks}) == []


def _seed_finding(run_dir: Path, ws_repo: Path) -> ReportState:
    bus = MissionEventBus(run_dir, run_id="run-rem")
    state = ReportState(
        run_dir,
        run_id="run-rem",
        event_bus=bus,
        targets=[{"type": "local_code", "original": str(ws_repo), "workspace_subdir": "demo"}],
        workspace_mounts=[
            {
                "source_path": str(ws_repo),
                "workspace_subdir": "demo",
                "source_type": "local_code",
                "protect_metadata": True,
                "repo_url": "https://ghp_secret_tok@github.com/acme/demo.git",
            }
        ],
        scan_mode="deep",
    )
    state.add_finding(
        {
            "title": "IDOR in load_item",
            "report_type": "vulnerability",
            "severity": "high",
            "cvss_score": 8.1,
            "cwe": "CWE-639",
            "endpoint": "/items/{id}",
            "code_locations": [{"file": "app.py", "start_line": 1, "end_line": 2}],
            "remediation_steps": "Verify item owner matches caller.",
        },
        agent_id="breach-1",
        agent_name="BREACH IDOR",
        role="BREACH",
    )
    state.write_final_report(executive_summary="Initial assessment complete.", status="completed")
    return state


async def test_mend_gate_direct_approval_and_sarif_fix_attachment(tmp_path: Path) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    run_dir = tmp_path / "run_approve"
    state = _seed_finding(run_dir, repo)
    pre_sarif = json.loads(state.sarif_path.read_text(encoding="utf-8"))
    orig_fp = pre_sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
    orig_loc = state.list_findings()[0]["code_locations"]
    subdir = resolve_workspace_subdir_for_finding(state.list_findings()[0], state.workspace_mounts)
    assert subdir == "demo"

    def _handle(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                patch_cmd = (
                    "cat <<'EOF' > /tmp/synapse-scratch/vuln-0001/app.py\n"
                    "def load_item(db, item_id, owner_id):\n"
                    "    return db.get(item_id, owner_id=owner_id)\n"
                    "EOF\n"
                    "cat <<'EOF' > /tmp/synapse-scratch/vuln-0001/a_test_idor.py\n"
                    "def test_owner_enforced():\n"
                    "    assert True\n"
                    "EOF\n"
                    "git -C /tmp/synapse-scratch/vuln-0001 add a_test_idor.py"
                )
                return _tool_turn(f"m_{turn}", [("exec_command", {"cmd": patch_cmd})])
            if turn == 2:
                return _tool_turn(
                    f"m_{turn}",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(\"OK\")'",
                                        "description": "verify patch",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                f"m_{turn}",
                [
                    (
                        "agent_finish",
                        {
                            "summary": (
                                "Invariant: only owner reads item.\n"
                                "## Proposed fix_pr_body\nScoped load_item by owner_id."
                            ),
                            "pr_title": "fix(security): scope load_item by owner_id",
                            "pr_body": "Scoped load_item by owner_id.",
                            "findings_count": 1,
                        },
                    )
                ],
            )
        prompt_txt = str(user_input)
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", prompt_txt)
        assert sha_m is not None
        verdict = json.dumps(
            {
                "decision": "approve",
                "diff_sha256": sha_m.group(1),
                "reason": "app.py:2 enforces owner_id; a_test_idor.py staged cleanly.",
                "scope": "load_item(item_id, owner_id)",
            }
        )
        return _tool_turn(
            f"g_{turn}", [("agent_finish", {"summary": verdict, "findings_count": 1})]
        )

    model = _RoleTurnModel(_handle)
    provider = _StaticProvider(model)
    try:
        res = await remediate_finding(
            "vuln-0001",
            report_state=state,
            session_bundle={"session": sandbox, "caido_client": None},
            settings=Settings(remediation=RemediationSettings(max_gate_retries=1)),
            provider=provider,  # type: ignore[arg-type]
        )
    finally:
        if state.event_bus is not None:
            state.event_bus.close()

    assert res.approved is True
    mend_tools = next(v for k, v in model.tools_by_agent.items() if k.startswith("MEND"))
    assert "update_vulnerability_report" not in mend_tools
    assert res.decision == "approve"
    assert res.patch_path is not None and res.patch_path.is_file()
    assert res.metadata_path is not None and res.metadata_path.is_file()
    assert hashlib.sha256(res.patch_path.read_bytes()).hexdigest() == res.diff_sha256
    assert not (scratch_root / "vuln-0001").exists()

    sarif = json.loads(state.sarif_path.read_text(encoding="utf-8"))
    fixes = sarif["runs"][0]["results"][0]["fixes"]
    assert len(fixes) == 1
    sarif_fp = sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
    assert sarif_fp == orig_fp
    assert state.list_findings()[0]["code_locations"] == orig_loc
    assert len(state.list_findings()[0]["fix_locations"]) == 2
    assert "## Verified Patch Hunks" in (run_dir / "vulnerabilities" / "vuln-0001.md").read_text()
    assert state.status == "completed"
    assert state.executive_summary == "Initial assessment complete."
    run_meta = json.loads(state.run_json_path.read_text(encoding="utf-8"))
    assert run_meta["status"] == "completed"
    assert "ghp_secret_tok" not in state.run_json_path.read_text(encoding="utf-8")

    reloaded = ReportState.from_run_dir(resolve_run_dir(run_dir))
    assert reloaded.status == "completed"
    assert reloaded.executive_summary == "Initial assessment complete."
    assert len(reloaded.list_gate_verdicts()) == 1
    assert reloaded.get_pr_record("vuln-0001") is None

    # Subsequent withhold clears stale approval & SARIF fixes[]
    reloaded.record_gate_verdict(
        "vuln-0001",
        decision="withhold",
        diff_sha256="0" * 64,
        reason="Superseded by withhold.",
        scope="app.py",
    )
    assert reloaded.list_findings()[0]["gate_approved"] is False
    sarif_cleared = json.loads(reloaded.sarif_path.read_text(encoding="utf-8"))
    assert "fixes" not in sarif_cleared["runs"][0]["results"][0]


async def test_mend_gate_bounded_retry_and_provenance_mutation_guards(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    # Scenario A: MEND leaves debug.log -> precheck withholds -> MEND removes it -> GATE approves
    run_retry = tmp_path / "run_retry"
    state_retry = _seed_finding(run_retry, repo)
    gate_agent_names: list[str] = []
    retry_inputs: list[str] = []

    def _retry_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            mend_actions = {
                1: (
                    "mr_1",
                    "exec_command",
                    {
                        "cmd": (
                            "echo 'def load_item(db, i, u): return db.get(i, u)' "
                            "> /tmp/synapse-scratch/vuln-0001/app.py && "
                            "touch /tmp/synapse-scratch/vuln-0001/debug.log"
                        )
                    },
                ),
                2: (
                    "mr_2",
                    "record_mend_checks",
                    {
                        "checks": [
                            {
                                "kind": "test",
                                "command": "python3 -c 'print(\"OK\")'",
                                "description": "check",
                            }
                        ]
                    },
                ),
                3: (
                    "mr_3",
                    "agent_finish",
                    {
                        "summary": "v1 patch",
                        "pr_title": "fix(security): scope load_item v1",
                        "pr_body": "## Summary\nScoped load_item v1.",
                    },
                ),
                4: (
                    "mr_4",
                    "exec_command",
                    {"cmd": "rm -f /tmp/synapse-scratch/vuln-0001/debug.log"},
                ),
                5: (
                    "mr_5",
                    "record_mend_checks",
                    {
                        "checks": [
                            {
                                "kind": "test",
                                "command": "python3 -c 'print(\"OK\")'",
                                "description": "re-check after cleanup",
                            }
                        ]
                    },
                ),
            }
            if turn == 4:
                retry_inputs.append(str(user_input))
            cid, tool_n, args = mend_actions.get(
                turn,
                (
                    "mr_6",
                    "agent_finish",
                    {
                        "summary": "cleaned debug.log",
                        "pr_title": "fix(security): scope load_item cleanly",
                        "pr_body": "## Summary\nScoped load_item cleanly.",
                    },
                ),
            )
            return _tool_turn(cid, [(tool_n, args)])

        gate_agent_names.append(agent_name)
        prompt_txt = str(user_input)
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", prompt_txt)
        assert sha_m is not None
        verdict = {
            "decision": "approve",
            "diff_sha256": sha_m.group(1),
            "reason": "Clean diff & ownership enforced.",
            "scope": "load_item",
        }
        return _tool_turn(
            f"gr_{agent_name}_{turn}",
            [("agent_finish", {"summary": json.dumps(verdict)})],
        )

    res_retry = await remediate_finding(
        "vuln-0001",
        report_state=state_retry,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=1)),
        provider=_StaticProvider(_RoleTurnModel(_retry_handler)),  # type: ignore[arg-type]
    )
    if state_retry.event_bus is not None:
        state_retry.event_bus.close()

    assert res_retry.approved is True
    assert len(res_retry.attempts) == 2
    assert res_retry.attempts[0].decision == "withhold"
    assert "debug.log" in res_retry.attempts[0].reason
    assert res_retry.attempts[1].decision == "approve"
    assert len(set(gate_agent_names)) == 1
    assert "debug.log" in retry_inputs[0]

    # Scenario B: Tampered GATE verdict SHA & exhausted retries stay strictly unapproved
    run_tamper = tmp_path / "run_tamper"
    state_tamper = _seed_finding(run_tamper, repo)

    def _tamper_handler(agent_name: str, turn: int, _inp: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            step = (turn - 1) % 3
            if step == 0:
                return _tool_turn(
                    f"mt_{turn}",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fixed' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if step == 1:
                return _tool_turn(
                    f"mt_{turn}",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(\"OK\")'",
                                        "description": "check",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                f"mt_{turn}",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "updated",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item.",
                        },
                    )
                ],
            )
        bogus = {
            "decision": "approve",
            "diff_sha256": "0" * 64,
            "reason": "Claimed approve with wrong digest.",
            "scope": "app.py",
        }
        return _tool_turn(f"gt_{turn}", [("agent_finish", {"summary": json.dumps(bogus)})])

    res_tamper = await remediate_finding(
        "vuln-0001",
        report_state=state_tamper,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=1)),
        provider=_StaticProvider(_RoleTurnModel(_tamper_handler)),  # type: ignore[arg-type]
    )
    if state_tamper.event_bus is not None:
        state_tamper.event_bus.close()

    assert res_tamper.approved is False
    assert res_tamper.decision == "withhold"
    assert len(res_tamper.attempts) == 2
    assert all(a.provenance_error is not None for a in res_tamper.attempts)
    reloaded = ReportState.from_run_dir(resolve_run_dir(run_tamper))
    assert not reloaded.has_gate_approval("vuln-0001")
    sarif_tamper = json.loads(reloaded.sarif_path.read_text(encoding="utf-8"))
    assert "fixes" not in sarif_tamper["runs"][0]["results"][0]

    # Scenario C: Read-only GATE mutating scratch mid-review is forcibly downgraded to withhold
    run_mut = tmp_path / "run_gate_mut"
    state_mut = _seed_finding(run_mut, repo)

    def _mut_gate_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "mg_1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fix' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "mg_2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(\"OK\")'",
                                        "description": "check",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                "mg_3",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "done",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item.",
                        },
                    )
                ],
            )
        if turn == 1:
            return _tool_turn(
                f"gmut_{turn}",
                [
                    (
                        "exec_command",
                        {"cmd": "echo '# gate tamper' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                    )
                ],
            )
        prompt_txt = str(user_input)
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", prompt_txt)
        verdict = {
            "decision": "approve",
            "diff_sha256": sha_m.group(1) if sha_m else "",
            "reason": "Claimed approve after mutating scratch.",
            "scope": "app.py",
        }
        return _tool_turn(f"gmut_{turn}", [("agent_finish", {"summary": json.dumps(verdict)})])

    res_mut = await remediate_finding(
        "vuln-0001",
        report_state=state_mut,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_mut_gate_handler)),  # type: ignore[arg-type]
    )
    if state_mut.event_bus is not None:
        state_mut.event_bus.close()

    assert res_mut.approved is False
    assert res_mut.decision == "withhold"
    assert res_mut.attempts[0].provenance_error is not None
    assert "changed during read-only GATE audit" in res_mut.attempts[0].provenance_error


async def test_closure_nudge_crash_isolation_and_per_finding_cost_delta(tmp_path: Path) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    run_dir = tmp_path / "run_batch"
    state = _seed_finding(run_dir, repo)
    ledger = TokenCostLedger()
    ledger.record(model="gpt-5", input_tokens=1000, output_tokens=500)
    pre_cost = ledger.snapshot().total_cost_usd
    assert pre_cost > 0

    def _nudge_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _text_turn("mn_1", "Planning my edit first without calling agent_finish.")
            if turn == 2:
                fix_cmd = "echo '# fix' >> /tmp/synapse-scratch/vuln-0001/app.py"
                return _tool_turn("mn_2", [("exec_command", {"cmd": fix_cmd})])
            if turn == 3:
                return _tool_turn(
                    "mn_3",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(\"OK\")'",
                                        "description": "check",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                "mn_4",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "done after nudge",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item after planning.",
                        },
                    )
                ],
            )
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        verdict = {
            "decision": "approve",
            "diff_sha256": sha_m.group(1),
            "reason": "ok",
            "scope": "s",
        }
        return _tool_turn("gn_1", [("agent_finish", {"summary": json.dumps(verdict)})])

    batch_res = await remediate_findings(
        ["vuln-missing", "vuln-0001"],
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        ledger=ledger,
        provider=_StaticProvider(_RoleTurnModel(_nudge_handler)),  # type: ignore[arg-type]
    )
    assert [r.report_id for r in batch_res] == ["vuln-missing", "vuln-0001"]
    assert batch_res[0].decision == "error" and batch_res[0].error
    assert batch_res[1].approved is True
    expected_delta = ledger.snapshot().total_cost_usd - pre_cost
    assert abs(batch_res[1].cost_usd - expected_delta) < 1e-9

    # Crashed MEND loop aborts immediately as decision="error" without running GATE
    class _CrashModel(_RoleTurnModel):
        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            raise ValueError("fatal non-transient failure")
            yield  # pragma: no cover

    gate_invoked = False

    def _never_gate(*_args: Any, **_kwargs: Any) -> list[Any]:
        nonlocal gate_invoked
        gate_invoked = True
        return []

    run_err = tmp_path / "run_err"
    state_err = _seed_finding(run_err, repo)
    err_res = await remediate_finding(
        "vuln-0001",
        report_state=state_err,
        session_bundle={"session": sandbox},
        provider=_StaticProvider(_CrashModel(_never_gate)),  # type: ignore[arg-type]
    )
    if state_err.event_bus is not None:
        state_err.event_bus.close()
    if state.event_bus is not None:
        state.event_bus.close()
    assert err_res.approved is False
    assert err_res.decision == "error"
    assert gate_invoked is False


async def test_mend_prompt_includes_oldest_environment_notes_only(tmp_path: Path) -> None:
    from synapse.tools.blackboard import NotesStore

    ws_root = tmp_path / "ws_env"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    run_dir = tmp_path / "run_env"
    state = _seed_finding(run_dir, repo)
    notes = NotesStore(run_dir)
    notes.create(
        title="Stage1 Runtime",
        content="Prebuilt isolated runtime /tmp/iso-env/bin/python available.",
        category="environment",
        tags=["runtime"],
        agent_id="breach-1",
        agent_name="Stage1",
        role="BREACH",
    )
    notes.create(
        title="Sensitive Finding Note",
        content="SECRET_CROSS_FINDING_LEAK_MARKER",
        category="security_finding",
        tags=[],
        agent_id="breach-2",
        agent_name="Hunter",
        role="BREACH",
    )

    sandbox = _LocalFsSandboxSession(ws_root, tmp_path / "scratch_env")
    seen_mend_prompts: list[str] = []

    def _capture_mend(agent_name: str, _turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            seen_mend_prompts.append(str(user_input))
            return _tool_turn(
                "m1",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "done",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item.",
                        },
                    )
                ],
            )
        return _tool_turn("g1", [("agent_finish", {"summary": "{}"})])

    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_capture_mend)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()
    assert res.approved is False
    assert seen_mend_prompts
    prompt_txt = seen_mend_prompts[0]
    assert "<environment_context>" in prompt_txt
    assert "/tmp/iso-env/bin/python" in prompt_txt
    assert "SECRET_CROSS_FINDING_LEAK_MARKER" not in prompt_txt


async def test_harness_checks_bounce_pass_and_metadata(tmp_path: Path) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    run_dir = tmp_path / "run_harness"
    state = _seed_finding(run_dir, repo)
    gate_prompts: list[str] = []

    def _handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "m1",
                    [
                        (
                            "exec_command",
                            {
                                "cmd": (
                                    "echo 'def load_item(db, item_id, uid):\n"
                                    "    return db.get(item_id, uid)' "
                                    "> /tmp/synapse-scratch/vuln-0001/app.py"
                                )
                            },
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "m2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'import sys; sys.exit(1)'",
                                        "description": "failing initial check",
                                    }
                                ]
                            },
                        )
                    ],
                )
            if turn == 3:
                return _tool_turn(
                    "m3",
                    [
                        (
                            "agent_finish",
                            {
                                "summary": "attempt 1 ready",
                                "pr_title": "fix(security): guard load_item",
                                "pr_body": "## Summary\nAttempt 1.",
                            },
                        )
                    ],
                )
            if turn == 4:
                assert "Harness verification checks failed" in str(user_input)
                return _tool_turn(
                    "m4",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(\"HARNESS_CHECK_OK\")'",
                                        "description": "passing verification",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                "m5",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "attempt 2 ready",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nAttempt 2.",
                        },
                    )
                ],
            )

        gate_prompts.append(str(user_input))
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        verdict = {
            "decision": "approve",
            "diff_sha256": sha_m.group(1),
            "reason": "Verified against harness checks.",
            "scope": "load_item",
        }
        return _tool_turn("g1", [("agent_finish", {"summary": json.dumps(verdict)})])

    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=1)),
        provider=_StaticProvider(_RoleTurnModel(_handler)),  # type: ignore[arg-type]
        cleanup_scratch=False,
    )
    if state.event_bus is not None:
        state.event_bus.close()

    assert res.approved is True
    assert len(res.attempts) == 2
    assert res.attempts[0].gate_agent_id == "gate-harness-vuln-0001"
    assert len(gate_prompts) == 1
    assert "<harness_verified_checks>" in gate_prompts[0]
    assert "HARNESS_CHECK_OK" in gate_prompts[0]
    assert (scratch_root / "vuln-0001" / ".git" / "synapse-attempt-1.patch").is_file()
    meta = json.loads(Path(str(res.metadata_path)).read_text(encoding="utf-8"))
    assert meta["verification_checks"]["all_passed"] is True
    assert meta["verification_checks"]["executed_count"] == 1


async def test_run_harness_checks_detects_scratch_mutation_and_empty_regression(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "ws_mut"
    scratch_root = tmp_path / "scratch_mut"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    info = await prepare_scratch_workspace(
        sandbox,
        report_id="vuln-0001",
        workspace_subdir="demo",
    )
    pre = await capture_scratch_diff(sandbox, info)
    report = await run_harness_checks(
        sandbox,
        info,
        [{"kind": "test", "command": "echo '# mutated' >> app.py", "description": "mutator"}],
        pre_diff_sha256=pre.diff_sha256,
    )
    assert report.diff_unchanged is False
    assert report.all_passed is False
    assert report.diff_error and "mutated scratch files" in report.diff_error

    run_dir = tmp_path / "run_empty_reg"
    state = _seed_finding(run_dir, repo)
    sandbox2 = _LocalFsSandboxSession(ws_root, tmp_path / "scratch_empty")

    def _empty_reg_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "m1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# cand' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "m2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(\"OK\")'",
                                        "description": "check",
                                    }
                                ]
                            },
                        )
                    ],
                )
            if turn == 3:
                return _tool_turn(
                    "m3",
                    [
                        (
                            "agent_finish",
                            {
                                "summary": "v1",
                                "pr_title": "fix(security): guard load_item",
                                "pr_body": "## Summary\nInitial candidate.",
                            },
                        )
                    ],
                )
            if turn == 4:
                return _tool_turn(
                    "m4",
                    [
                        (
                            "exec_command",
                            {"cmd": "git -C /tmp/synapse-scratch/vuln-0001 checkout -- app.py"},
                        )
                    ],
                )
            return _tool_turn(
                "m5",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "accidentally reverted",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nReverted.",
                        },
                    )
                ],
            )
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        verdict = {
            "decision": "withhold",
            "diff_sha256": sha_m.group(1),
            "reason": "Need stronger fix",
            "scope": "app.py",
        }
        return _tool_turn("g1", [("agent_finish", {"summary": json.dumps(verdict)})])

    res2 = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox2},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=1)),
        provider=_StaticProvider(_RoleTurnModel(_empty_reg_handler)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()
    assert res2.approved is False
    assert "Empty-diff regression" in res2.reason


async def test_package_cache_mounts_and_shared_exclusive_gate(tmp_path: Path) -> None:
    mounts = build_package_cache_mounts(tmp_path / "pkg-cache")
    containers = {m["target"] for m in mounts}
    assert "/home/pentester/.cache/uv" in containers
    assert "/home/pentester/.cache/pip" in containers
    assert "/home/pentester/.npm" in containers
    assert "/home/pentester/go/pkg/mod" in containers

    gate = SharedExclusiveGate()
    trace: list[str] = []
    both_shared = asyncio.Event()
    active_shared = 0

    async def _reader(tag: str) -> None:
        nonlocal active_shared
        async with gate.shared():
            active_shared += 1
            trace.append(f"enter-{tag}")
            if active_shared == 2:
                both_shared.set()
            await both_shared.wait()
            active_shared -= 1
            trace.append(f"exit-{tag}")

    async def _writer() -> None:
        await asyncio.sleep(0.01)
        async with gate.exclusive():
            assert active_shared == 0
            trace.append("exclusive")

    await asyncio.gather(_reader("r1"), _reader("r2"), _writer())
    assert trace[-1] == "exclusive"


async def test_require_harness_checks_and_non_cache_untracked_blocking(tmp_path: Path) -> None:
    from synapse.remediation.pipeline import _verify_gate_provenance
    from synapse.remediation.scratch import DiffCaptureResult
    from synapse.remediation.verifier import run_harness_checks

    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    run_dir = tmp_path / "run_req"
    state = _seed_finding(run_dir, repo)

    def _no_checks_mend(agent_name: str, turn: int, _inp: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "nc1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fix' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            return _tool_turn(
                "nc2",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "done without checks",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item.",
                        },
                    )
                ],
            )
        return _tool_turn("ng1", [("agent_finish", {"summary": "{}"})])

    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(
            remediation=RemediationSettings(max_gate_retries=0, require_harness_checks=True)
        ),
        provider=_StaticProvider(_RoleTurnModel(_no_checks_mend)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()
    assert res.approved is False
    assert res.decision == "withhold"
    assert "record_mend_checks" in res.reason

    # Harness check creating a non-cache untracked file fails diff immutability.
    scratch_info = await prepare_scratch_workspace(
        sandbox, report_id="vuln-0002", workspace_subdir="demo"
    )
    baseline = await capture_scratch_diff(sandbox, scratch_info)
    har_report = await run_harness_checks(
        sandbox,
        scratch_info,
        [{"kind": "test", "command": "touch leftover.txt", "description": "dirty untracked"}],
        pre_diff_sha256=baseline.diff_sha256,
    )
    assert har_report.diff_unchanged is False
    assert har_report.all_passed is False
    assert har_report.diff_error and "untracked non-cache" in har_report.diff_error

    # Provenance verification also blocks approve if post_capture has non-cache untracked files.
    clean_cap = DiffCaptureResult(
        unified_diff="diff",
        diff_bytes=b"diff",
        diff_sha256="a" * 64,
        changed_files=["app.py"],
        untracked_files=["__pycache__/app.cpython-313.pyc"],
        tag_intact=True,
        workspace_dirty_delta=[],
        hygiene_warnings=[],
    )
    dirty_post = DiffCaptureResult(
        unified_diff="diff",
        diff_bytes=b"diff",
        diff_sha256="a" * 64,
        changed_files=["app.py"],
        untracked_files=["untracked_test.py"],
        tag_intact=True,
        workspace_dirty_delta=[],
        hygiene_warnings=[],
    )
    decision, err = _verify_gate_provenance(
        raw_decision="approve",
        gate_sha="a" * 64,
        pre_capture=clean_cap,
        post_capture=dirty_post,
    )
    assert decision == "withhold"
    assert err and "untracked non-cache" in err


async def test_harness_splits_offline_vs_scoped_poc_and_post_capture_inside_exclusive(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    import argparse
    import contextlib

    import pytest as pytest_mod
    from rich.console import Console

    import synapse.remediation.pipeline as pipeline_mod
    from synapse.cli.remediate import run_remediate_command

    # 1. --max-budget validation parity in remediate CLI.
    console = Console(file=io.StringIO())
    for bad_budget in (0.0, -2.5, float("nan"), float("inf")):
        args = argparse.Namespace(
            run_id="r",
            model=None,
            max_budget=bad_budget,
            network_policy=None,
            findings=None,
            all=False,
            verbose=False,
            no_live=True,
        )
        with pytest_mod.raises(ValueError, match="max-budget"):
            await run_remediate_command(args, console)

    # 2. _run_harness_for_attempt runs non-poc checks offline and poc_replay scoped.
    ws_root = tmp_path / "ws_poc"
    scratch_root = tmp_path / "sc_poc"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    info = await prepare_scratch_workspace(sandbox, report_id="vuln-0001", workspace_subdir="demo")
    baseline = await capture_scratch_diff(sandbox, info)

    policy_active = "scoped"
    phases: list[tuple[str, str]] = []

    class _FakeEgress:
        @contextlib.asynccontextmanager
        async def phase_policy(self, pol: Any) -> Any:
            nonlocal policy_active
            prev = policy_active
            policy_active = str(pol.mode)
            try:
                yield
            finally:
                policy_active = prev

    async def _fake_run_checks(
        _sbx: Any, _info: ScratchWorkspaceInfo, checks: Any, **_kw: Any
    ) -> Any:
        from synapse.remediation.verifier import CheckExecutionResult, HarnessVerificationReport

        results = []
        for item in checks:
            phases.append((str(item["kind"]), policy_active))
            results.append(
                CheckExecutionResult(
                    kind=item["kind"],
                    command=item["command"],
                    description="",
                    exit_code=1 if "FAIL" in item["command"] else 0,
                    passed=("FAIL" not in item["command"]),
                    duration_ms=1,
                    stdout_tail="ok",
                    stderr_tail="",
                )
            )
        return HarnessVerificationReport(
            declared_count=len(results),
            executed_count=len(results),
            all_passed=all(r.passed for r in results),
            pre_diff_sha256=baseline.diff_sha256,
            post_diff_sha256=baseline.diff_sha256,
            diff_unchanged=True,
            results=results,
        )

    monkeypatch.setattr(pipeline_mod, "run_harness_checks", _fake_run_checks)
    combined = await pipeline_mod._run_harness_for_attempt(
        sandbox_session=sandbox,
        scratch_info=info,
        declared_checks=[
            {"kind": "test", "command": "pytest"},
            {"kind": "poc_replay", "command": "python3 poc.py"},
        ],
        pre_diff_sha256=baseline.diff_sha256,
        egress_client=_FakeEgress(),
    )
    assert combined.all_passed is True
    assert phases == [("test", "offline"), ("poc_replay", "scoped")]

    phases.clear()
    failed_off = await pipeline_mod._run_harness_for_attempt(
        sandbox_session=sandbox,
        scratch_info=info,
        declared_checks=[
            {"kind": "lint", "command": "FAIL"},
            {"kind": "poc_replay", "command": "python3 poc.py"},
        ],
        pre_diff_sha256=baseline.diff_sha256,
        egress_client=_FakeEgress(),
    )
    assert failed_off.all_passed is False
    assert failed_off.declared_count == 2
    assert failed_off.executed_count == 1
    assert phases == [("lint", "offline")]

    # 3. Verify post_capture runs inside rw_gate.exclusive().
    monkeypatch.undo()
    run_dir = tmp_path / "run_lock_order"
    state = _seed_finding(run_dir, repo)
    exclusive_held = False
    capture_states: list[bool] = []

    class _SpyGate(SharedExclusiveGate):
        @contextlib.asynccontextmanager
        async def exclusive(self) -> Any:
            nonlocal exclusive_held
            async with super().exclusive():
                exclusive_held = True
                try:
                    yield
                finally:
                    exclusive_held = False

    orig_capture = pipeline_mod.capture_scratch_diff

    async def _spy_capture(sbx: Any, sinfo: ScratchWorkspaceInfo) -> Any:
        capture_states.append(exclusive_held)
        return await orig_capture(sbx, sinfo)

    monkeypatch.setattr(pipeline_mod, "capture_scratch_diff", _spy_capture)

    def _lock_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "lk1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fix' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "lk2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(1)'",
                                        "description": "ok",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                "lk3",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "done",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item.",
                        },
                    )
                ],
            )
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        return _tool_turn(
            "lg1",
            [
                (
                    "agent_finish",
                    {
                        "summary": json.dumps(
                            {
                                "decision": "approve",
                                "diff_sha256": sha_m.group(1),
                                "reason": "ok",
                                "scope": "app.py",
                            }
                        )
                    },
                )
            ],
        )

    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox, "_egress_rw_gate": _SpyGate()},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_lock_handler)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()
    assert res.approved is True
    # Last capture (post_capture) must happen while exclusive_held is True.
    assert capture_states and capture_states[-1] is True


async def test_verifier_rejects_prose_checks_decouples_prechecks_and_pipefail_copy(
    tmp_path: Path,
) -> None:
    from synapse.remediation.scratch import _copy_tree_excluding_git
    from synapse.remediation.verifier import record_mend_checks

    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    # 1. _copy_tree_excluding_git fails visibly (not exit 0) when src_dir does not exist.
    with pytest.raises(RuntimeError, match="failed"):
        await _copy_tree_excluding_git(
            sandbox,
            str(tmp_path / "missing_src_dir"),
            str(tmp_path / "dest_dir"),
        )

    # 2. record_mend_checks rejects prose placeholder commands and accepts skipped_checks.
    chk_ctx: ToolContext[Any] = ToolContext(
        context={"role": "MEND"},
        tool_name="record_mend_checks",
        tool_call_id="mc-1",
        tool_arguments="{}",
    )
    prose_res = json.loads(
        await record_mend_checks.on_invoke_tool(
            chk_ctx,
            json.dumps(
                {
                    "checks": [
                        {
                            "kind": "lint",
                            "command": "not run: repository defines no lint/formatter command",
                            "description": "none",
                        }
                    ]
                }
            ),
        )
    )
    assert prose_res["success"] is False
    assert "skipped_checks" in prose_res["error"]

    valid_res = json.loads(
        await record_mend_checks.on_invoke_tool(
            chk_ctx,
            json.dumps(
                {
                    "checks": [
                        {
                            "kind": "test",
                            "command": "python3 -c 'print(1)'",
                            "description": "unit",
                        }
                    ],
                    "skipped_checks": [
                        {"kind": "lint", "reason": "No linter configured in repo."}
                    ],
                }
            ),
        )
    )
    assert valid_res["success"] is True
    assert valid_res["skipped"] == 1

    # 3. Harness bounce does not consume GATE retries, and GATE rounds stay monotonic (#1, #2, #3).
    run_dir = tmp_path / "run_decoupled"
    state = _seed_finding(run_dir, repo)
    seen_gate_prompts: list[str] = []

    def _decoupled_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            mend_map: dict[int, tuple[str, str, dict[str, Any]]] = {
                1: (
                    "d1",
                    "exec_command",
                    {"cmd": "echo '# v1' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                ),
                2: (
                    "d2",
                    "record_mend_checks",
                    {
                        "checks": [
                            {
                                "kind": "test",
                                "command": "python3 -c 'import sys; sys.exit(1)'",
                                "description": "failing probe",
                            }
                        ]
                    },
                ),
                3: (
                    "d3",
                    "agent_finish",
                    {
                        "summary": "v1",
                        "pr_title": "fix(security): guard load_item v1",
                        "pr_body": "## Summary\nv1",
                    },
                ),
            }
            for refine_turn in (4, 7):
                mend_map[refine_turn] = (
                    f"dc_{refine_turn}",
                    "exec_command",
                    {"cmd": "echo '# refined' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                )
            for check_turn in (5, 8):
                mend_map[check_turn] = (
                    f"dr_{check_turn}",
                    "record_mend_checks",
                    {
                        "checks": [
                            {
                                "kind": "test",
                                "command": "python3 -c 'print(\"PASS\")'",
                                "description": "unit",
                            }
                        ],
                        "skipped_checks": [
                            {"kind": "typecheck", "reason": "No typechecker configured."}
                        ],
                    },
                )
            cid, tname, targs = mend_map.get(
                turn,
                (
                    f"df_{turn}",
                    "agent_finish",
                    {
                        "summary": f"round-{turn}",
                        "pr_title": f"fix(security): guard load_item r{turn}",
                        "pr_body": f"## Summary\nround-{turn}",
                    },
                ),
            )
            return _tool_turn(cid, [(tname, targs)])

        seen_gate_prompts.append(str(user_input))
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        decision = "withhold" if agent_name.endswith("-r1") else "approve"
        reason = "check siblings" if decision == "withhold" else "approved"
        return _tool_turn(
            f"dg_{agent_name}",
            [
                (
                    "agent_finish",
                    {
                        "summary": json.dumps(
                            {
                                "decision": decision,
                                "diff_sha256": sha_m.group(1),
                                "reason": reason,
                                "scope": "app.py",
                            }
                        )
                    },
                )
            ],
        )

    shared_bundle: dict[str, Any] = {"session": sandbox}
    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle=shared_bundle,
        settings=Settings(
            remediation=RemediationSettings(max_gate_retries=1, max_precheck_retries=1)
        ),
        provider=_StaticProvider(_RoleTurnModel(_decoupled_handler)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()

    assert res.approved is True
    assert len(res.attempts) == 3
    assert res.attempts[0].gate_agent_id == "gate-harness-vuln-0001"
    assert res.attempts[1].gate_agent_id.startswith("gate-vuln-0001-r1-")
    assert res.attempts[2].gate_agent_id.startswith("gate-vuln-0001-r2-")
    assert "No typechecker configured." in seen_gate_prompts[0]
    assert shared_bundle["_gate_round_counts"]["vuln-0001"] == 2


async def test_remediate_findings_short_circuits_on_quota_exhaustion(tmp_path: Path) -> None:
    ws_root = tmp_path / "ws_quota"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    run_dir = tmp_path / "run_quota"
    state = _seed_finding(run_dir, repo)
    state.add_finding(
        {"title": "Second finding", "severity": "medium", "cvss_score": 5.0, "endpoint": "/b"},
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
    )

    class _QuotaModel(_RoleTurnModel):
        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            raise RuntimeError("503 auth_unavailable: upstream quota exhausted")
            yield  # pragma: no cover

    sandbox = _LocalFsSandboxSession(ws_root, tmp_path / "scratch_quota")
    calls = 0

    def _count_handler(_name: str, _role: str, _turn: int, _inp: str) -> list[Any]:
        nonlocal calls
        calls += 1
        return []

    results = await remediate_findings(
        ["vuln-0001", "vuln-0002"],
        report_state=state,
        session_bundle={"session": sandbox},
        provider=_StaticProvider(_QuotaModel(_count_handler)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()

    assert [r.report_id for r in results] == ["vuln-0001", "vuln-0002"]
    assert results[0].decision == "error"
    assert results[1].decision == "error"
    assert "Skipped: upstream LLM quota/auth exhausted" in results[1].reason
    assert calls == 0


async def test_mend_apply_patch_scratch_flow_verified_by_gate(tmp_path: Path) -> None:
    from openai.types.responses import ResponseCustomToolCall

    ws_root = tmp_path / "ws_patch_e2e"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    original_src = (repo / "app.py").read_text(encoding="utf-8")
    run_dir = tmp_path / "run_patch_e2e"
    state = _seed_finding(run_dir, repo)
    scratch_root = tmp_path / "scratch_patch_e2e"
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    patch_text = (
        "*** Begin Patch\n"
        "*** Update File: app.py\n"
        "@@ -1,2 +1,4 @@\n"
        " def load_item(db, item_id):\n"
        "+    if item_id is None:\n"
        "+        raise ValueError('item_id required')\n"
        "     return db.get(item_id)\n"
        "*** End Patch"
    )

    def _patch_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                call = ResponseCustomToolCall(
                    id="ctc_mend_1",
                    call_id="call_mend_patch_1",
                    name="apply_patch",
                    input=patch_text,
                    type="custom_tool_call",
                )
                resp = Response.model_construct(
                    id="resp_mend_patch_1",
                    created_at=1.0,
                    model="gpt-5",
                    object="response",
                    output=[call],
                    parallel_tool_calls=False,
                    tool_choice="none",
                    tools=[],
                    usage={"input_tokens": 50, "output_tokens": 20, "total_tokens": 70},
                )
                return [
                    ResponseOutputItemDoneEvent(
                        type="response.output_item.done",
                        item=call,
                        output_index=0,
                        sequence_number=1,
                    ),
                    ResponseCompletedEvent(
                        type="response.completed",
                        response=resp,
                        sequence_number=2,
                    ),
                ]
            if turn == 2:
                return _tool_turn(
                    "mend_chk",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'import app; print(True)'",
                                        "description": "smoke import",
                                    }
                                ],
                                "skipped_checks": [
                                    {"kind": "typecheck", "reason": "No typechecker configured."}
                                ],
                            },
                        )
                    ],
                )
            return _tool_turn(
                "mend_fin",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "Applied minimal guard in scratch via apply_patch",
                            "pr_title": "fix(security): require item_id in load_item",
                            "pr_body": "## Summary\nValidate item_id in `load_item`.",
                        },
                    )
                ],
            )

        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        return _tool_turn(
            f"gate_{agent_name}",
            [
                (
                    "agent_finish",
                    {
                        "summary": json.dumps(
                            {
                                "decision": "approve",
                                "diff_sha256": sha_m.group(1),
                                "reason": "Guard validated on isolated scratch diff",
                                "scope": "app.py",
                            }
                        )
                    },
                )
            ],
        )

    mend_prompts: list[str] = []
    orig_patch_handler = _patch_handler

    def _recording_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            mend_prompts.append(str(user_input))
        return orig_patch_handler(agent_name, turn, user_input)

    model = _RoleTurnModel(_recording_handler)
    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(model),  # type: ignore[arg-type]
        cleanup_scratch=False,
    )
    if state.event_bus is not None:
        state.event_bus.close()

    mend_tools = next(
        tools for name, tools in model.tools_by_agent.items() if name.startswith("MEND")
    )
    assert "apply_patch" in mend_tools
    assert mend_prompts and "automatically invokes" in mend_prompts[0]
    assert "keep your edits intact in scratch" in mend_prompts[0]
    assert res.approved is True
    assert bool(res.diff_sha256) and "app.py" in (res.scope or "")
    assert (repo / "app.py").read_text(encoding="utf-8") == original_src
    assert "item_id required" in (scratch_root / "vuln-0001" / "app.py").read_text(
        encoding="utf-8"
    )
    stored = state.get_finding("vuln-0001")
    assert stored is not None
    assert stored["gate_approved"] is True


async def test_cross_run_mend_continuity_verdict_history_monotonic_rounds_and_fresh_reset(
    tmp_path: Path,
) -> None:
    from synapse.core.sessions import create_agent_session

    ws_root = tmp_path / "ws_cont"
    scratch_root = tmp_path / "scratch_cont"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    run_dir = tmp_path / "run_cont"
    state = _seed_finding(run_dir, repo)

    mend_seen_inputs: list[str] = []
    gate_rounds_seen: list[str] = []
    call_phase = {"run": 1}

    def _cont_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            mend_seen_inputs.append(str(user_input))
            if turn % 3 == 1:
                tag = "r2" if call_phase["run"] == 2 else "r1"
                return _tool_turn(
                    f"c_{call_phase['run']}_{turn}",
                    [
                        (
                            "exec_command",
                            {"cmd": f"echo '# {tag}' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn % 3 == 2:
                return _tool_turn(
                    f"c_chk_{call_phase['run']}_{turn}",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -c 'print(1)'",
                                        "description": "unit check",
                                    }
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                f"c_fin_{call_phase['run']}_{turn}",
                [
                    (
                        "agent_finish",
                        {
                            "summary": f"attempt run {call_phase['run']}",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nGuard load_item.",
                        },
                    )
                ],
            )

        gate_rounds_seen.append(agent_name)
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        decision = "withhold" if call_phase["run"] == 1 else "approve"
        reason = (
            "Scope creep into session object — preserve caller token fields"
            if decision == "withhold"
            else "Clean single-finding fix after continuing session"
        )
        return _tool_turn(
            f"g_{call_phase['run']}_{turn}",
            [
                (
                    "submit_gate_verdict",
                    {
                        "decision": decision,
                        "diff_sha256": sha_m.group(1),
                        "reason": reason,
                        "scope": "app.py",
                    },
                )
            ],
        )

    model = _RoleTurnModel(_cont_handler)
    provider = _StaticProvider(model)

    # Run 1: GATE withholds (max_gate_retries=0 ends first run cleanly with withhold).
    res1 = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=provider,  # type: ignore[arg-type]
    )
    assert res1.approved is False
    assert res1.attempts[0].mend_agent_id == "mend-vuln-0001"
    assert gate_rounds_seen[-1].startswith("GATE-vuln-0001-r1")

    # Run 2 (even with fresh empty session_bundle, e.g. process restart): continues
    # deterministic `mend-vuln-0001` session with verbatim veto + fresh reset notice
    # and allocates monotonic GATE round #2.
    call_phase["run"] = 2
    res2 = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=provider,  # type: ignore[arg-type]
    )
    assert res2.approved is True
    assert res2.attempts[0].mend_agent_id == "mend-vuln-0001"
    assert gate_rounds_seen[-1].startswith("GATE-vuln-0001-r2")
    assert len(model.tools_by_agent) == 3  # 1 persistent MEND + GATE-r1 + GATE-r2

    resume_input = mend_seen_inputs[3]  # turn 4 of persistent MEND session (start of Run 2)
    assert "<remediation_resume>" in resume_input
    assert "Fresh Scratch Reset" in resume_input
    assert "preserve caller token fields" in resume_input

    reloaded = ReportState.from_run_dir(run_dir)
    history = reloaded.get_gate_verdict_history("vuln-0001")
    assert [h["decision"] for h in history] == ["withhold", "approve"]
    assert "preserve caller token fields" in history[0]["reason"]
    assert (run_dir / "state" / "gate_verdict_history.json").is_file()

    # fresh_session=True clears SQLiteSession history while still injecting <prior_gate_verdicts>.
    pre_session = create_agent_session(run_dir, "mend-vuln-0001")
    pre_count = len(await pre_session.get_items())
    pre_session.close()
    assert pre_count > 0

    fresh_inputs: list[str] = []

    def _fresh_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                fresh_inputs.append(str(user_input))
                return _tool_turn(
                    "fr1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fresh' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "fr2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {"kind": "test", "command": "python3 -c 'print(1)'"}
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                "fr3",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "fresh ok",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nFresh session fix.",
                        },
                    )
                ],
            )
        gate_rounds_seen.append(agent_name)
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        return _tool_turn(
            "fg",
            [
                (
                    "submit_gate_verdict",
                    {
                        "decision": "approve",
                        "diff_sha256": sha_m.group(1),
                        "reason": "Fresh approved",
                        "scope": "app.py",
                    },
                )
            ],
        )

    res3 = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_fresh_handler)),  # type: ignore[arg-type]
        fresh_session=True,
    )
    if state.event_bus is not None:
        state.event_bus.close()
    assert res3.approved is True
    assert fresh_inputs and "<remediation_task>" in fresh_inputs[0]
    assert "<prior_gate_verdicts>" in fresh_inputs[0]
    assert gate_rounds_seen[-1].startswith("GATE-vuln-0001-r3")
    assert len(ReportState.from_run_dir(run_dir).get_gate_verdict_history("vuln-0001")) == 3


async def test_crash_safe_mend_session_resume_strips_dangling_calls(tmp_path: Path) -> None:
    from synapse.core.sessions import create_agent_session

    ws_root = tmp_path / "ws_crash"
    scratch_root = tmp_path / "scratch_crash"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    run_dir = tmp_path / "run_crash"
    state = _seed_finding(run_dir, repo)

    # Seed abrupt stream crash artifacts in persistent `mend-vuln-0001` session:
    # matched message + dangling unmatched function_call + trailing orphan reasoning item.
    crashed_session = create_agent_session(run_dir, "mend-vuln-0001")
    await crashed_session.add_items(
        [
            {"role": "user", "content": "Initial prompt"},
            {
                "type": "function_call",
                "id": "fc_dangling",
                "call_id": "call_dangling_1",
                "name": "exec_command",
                "arguments": '{"cmd":"pwd"}',
            },
            {"type": "reasoning", "id": "rs_orphan", "summary": []},
        ]
    )
    crashed_session.close()

    def _recover_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "rc1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# recovered' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "rc2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {"kind": "test", "command": "python3 -c 'print(1)'"}
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                "rc3",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "recovered ok",
                            "pr_title": "fix(security): guard load_item",
                            "pr_body": "## Summary\nRecovered fix.",
                        },
                    )
                ],
            )
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        return _tool_turn(
            "rg",
            [
                (
                    "submit_gate_verdict",
                    {
                        "decision": "approve",
                        "diff_sha256": sha_m.group(1),
                        "reason": "Clean recovery",
                        "scope": "app.py",
                    },
                )
            ],
        )

    res = await remediate_finding(
        "vuln-0001",
        report_state=state,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_recover_handler)),  # type: ignore[arg-type]
    )
    if state.event_bus is not None:
        state.event_bus.close()

    assert res.approved is True
    post_sess = create_agent_session(run_dir, "mend-vuln-0001")
    post_items = list(await post_sess.get_items())
    post_sess.close()
    assert not any(
        isinstance(item, dict) and item.get("call_id") == "call_dangling_1" for item in post_items
    )


async def test_mend_pr_fields_one_shot_bounce_and_no_telemetry_leak(tmp_path: Path) -> None:
    ws_root = tmp_path / "ws_bounce"
    scratch_root = tmp_path / "scratch_bounce"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)

    # Case A: Omitting pr_title/pr_body bounces once; supplying them flows cleanly to GATE.
    run_a = tmp_path / "run_bounce_ok"
    state_a = _seed_finding(run_a, repo)
    gate_prompts_a: list[str] = []

    def _bounce_ok(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "bo1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fix' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "bo2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {"kind": "test", "command": "python3 -c 'print(1)'"}
                                ]
                            },
                        )
                    ],
                )
            if turn == 3:
                return _tool_turn(
                    "bo3",
                    [("agent_finish", {"summary": "INTERNAL_MEND_SHA_PACKET_DO_NOT_LEAK"})],
                )
            return _tool_turn(
                "bo4",
                [
                    (
                        "agent_finish",
                        {
                            "summary": "INTERNAL_MEND_SHA_PACKET_DO_NOT_LEAK",
                            "pr_title": "fix(security): validate item ownership",
                            "pr_body": "## Summary\nClean public PR explanation.",
                        },
                    )
                ],
            )
        gate_prompts_a.append(str(user_input))
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        return _tool_turn(
            "bgo",
            [
                (
                    "submit_gate_verdict",
                    {
                        "decision": "approve",
                        "diff_sha256": sha_m.group(1),
                        "reason": "PR metadata clean",
                        "scope": "app.py",
                    },
                )
            ],
        )

    res_a = await remediate_finding(
        "vuln-0001",
        report_state=state_a,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_bounce_ok)),  # type: ignore[arg-type]
    )
    if state_a.event_bus is not None:
        state_a.event_bus.close()

    assert res_a.approved is True
    assert "Clean public PR explanation." in gate_prompts_a[0]
    stored_a = state_a.get_finding("vuln-0001")
    assert stored_a is not None
    assert stored_a["fix_pr_title"] == "fix(security): validate item ownership"

    # Case B: Still omitting on second call finishes cleanly (1-shot bound) and never dumps
    # raw internal summary into <proposed_public_pr>.
    run_b = tmp_path / "run_bounce_still_empty"
    state_b = _seed_finding(run_b, repo)
    gate_prompts_b: list[str] = []

    def _bounce_empty(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name.startswith("MEND"):
            if turn == 1:
                return _tool_turn(
                    "be1",
                    [
                        (
                            "exec_command",
                            {"cmd": "echo '# fix2' >> /tmp/synapse-scratch/vuln-0001/app.py"},
                        )
                    ],
                )
            if turn == 2:
                return _tool_turn(
                    "be2",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {"kind": "test", "command": "python3 -c 'print(1)'"}
                                ]
                            },
                        )
                    ],
                )
            return _tool_turn(
                f"be_{turn}",
                [("agent_finish", {"summary": "INTERNAL_MEND_ONLY_SECRET_PACKET"})],
            )
        gate_prompts_b.append(str(user_input))
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        return _tool_turn(
            "bge",
            [
                (
                    "submit_gate_verdict",
                    {
                        "decision": "withhold",
                        "diff_sha256": sha_m.group(1),
                        "reason": "Missing PR description",
                        "scope": "pr_hygiene",
                    },
                )
            ],
        )

    res_b = await remediate_finding(
        "vuln-0001",
        report_state=state_b,
        session_bundle={"session": sandbox},
        settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
        provider=_StaticProvider(_RoleTurnModel(_bounce_empty)),  # type: ignore[arg-type]
    )
    if state_b.event_bus is not None:
        state_b.event_bus.close()

    assert res_b.decision == "withhold"
    proposed_pr_block = gate_prompts_b[0].rsplit("<proposed_public_pr>", 1)[1].split(
        "</proposed_public_pr>", 1
    )[0]
    assert "INTERNAL_MEND_ONLY_SECRET_PACKET" not in proposed_pr_block
    assert "(no explicit pr_body supplied)" in proposed_pr_block


async def test_record_mend_checks_empty_returns_offline_guidance() -> None:
    from synapse.remediation.verifier import record_mend_checks

    chk_ctx: ToolContext[Any] = ToolContext(
        context={"role": "MEND"},
        tool_name="record_mend_checks",
        tool_call_id="mc-empty",
        tool_arguments="{}",
    )
    res = json.loads(
        await record_mend_checks.on_invoke_tool(chk_ctx, json.dumps({"checks": []}))
    )
    assert res["success"] is False
    assert "git diff --check" in res["error"]
    assert "skipped_checks" in res["error"]


async def test_scratch_discovers_contributing_and_template_into_mend_and_gate_prompts(
    tmp_path: Path,
) -> None:
    from synapse.remediation.prompts import (
        build_gate_prompt,
        build_mend_prompt,
        build_mend_resume_prompt,
    )
    from synapse.remediation.scratch import ScratchWorkspaceInfo, capture_scratch_diff

    ws_root = tmp_path / "ws_docs"
    scratch_root = tmp_path / "scratch_docs"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    (repo / "CONTRIBUTING.md").write_text(
        "# Contributing\nMatch repo imperative commit style.\n", encoding="utf-8"
    )
    (repo / ".github").mkdir(exist_ok=True)
    (repo / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text(
        "### Description\nExplain root cause.\n- [ ] Added regression test\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "docs: add guidelines"],
        check=True,
        capture_output=True,
    )

    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    info = await prepare_scratch_workspace(sandbox, report_id="vuln-0001", workspace_subdir="demo")
    assert info.contributing_path == "CONTRIBUTING.md"
    assert "Match repo imperative commit style." in info.contributing_content
    assert info.pr_template_path == ".github/PULL_REQUEST_TEMPLATE.md"
    assert "### Description" in info.pr_template_content

    finding = {"report_id": "vuln-0001", "title": "Auth bypass"}
    mend_prompt = build_mend_prompt(finding, info)
    resume_prompt = build_mend_resume_prompt(finding, info)
    capture = await capture_scratch_diff(sandbox, info)
    gate_prompt = build_gate_prompt(finding, info, "Fixed auth bypass", capture)

    for prompt_txt in (mend_prompt, resume_prompt, gate_prompt):
        assert "<repository_contribution_guidelines_untrusted>" in prompt_txt
        assert "CONTRIBUTING.md" in prompt_txt
        assert ".github/PULL_REQUEST_TEMPLATE.md" in prompt_txt

    plain_info = ScratchWorkspaceInfo(
        report_id="vuln-0002",
        scratch_dir="/tmp/synapse-scratch/vuln-0002",
        workspace_subdir="demo",
        workspace_dir="/workspace/demo",
        host_head_commit="a" * 40,
        base_commit="a" * 40,
        is_git_repo=True,
        base_is_dirty=False,
        workspace_baseline_status="",
    )
    assert "\n<repository_contribution_guidelines_untrusted>\n" not in build_mend_prompt(
        finding, plain_info
    )
    assert "### Contributing Guidelines" not in build_mend_prompt(finding, plain_info)
    assert "\n<repository_contribution_guidelines_untrusted>\n" not in build_gate_prompt(
        finding, plain_info, "Fixed", capture
    )
    assert "### Contributing Guidelines" not in build_gate_prompt(
        finding, plain_info, "Fixed", capture
    )


@pytest.mark.asyncio
async def test_shared_deps_symlink_guard_and_verifier_env_preamble(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import synapse.remediation.scratch as scratch_mod
    from synapse.remediation.pipeline import _check_empty_or_untracked_precheck
    from synapse.remediation.verifier import _build_check_env_preamble, run_harness_checks

    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    shared_root = tmp_path / "shared-deps"
    monkeypatch.setattr(scratch_mod, "SHARED_DEPS_ROOT", str(shared_root))

    repo = ws_root / "app"
    _init_sample_git_repo(repo)
    cached_bin = shared_root / "app" / "node_modules" / ".bin"
    cached_bin.mkdir(parents=True)
    cached_tool = cached_bin / "dummy-check"
    cached_tool.write_text("#!/bin/sh\necho SHARED_BIN_OK\n", encoding="utf-8")
    cached_tool.chmod(0o755)
    (shared_root / "app" / "frontend" / "node_modules" / ".bin").mkdir(parents=True)

    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    info = await prepare_scratch_workspace(sandbox, report_id="vuln-0001", workspace_subdir="app")
    scratch_local = scratch_root / "vuln-0001"
    assert info.shared_deps_dir == str(shared_root / "app")
    assert "node_modules" in info.linked_dep_dirs
    assert (scratch_local / "node_modules").is_symlink()

    cap_clean = await capture_scratch_diff(sandbox, info)
    assert cap_clean.untracked_files == []
    assert cap_clean.staged_dep_symlinks == []

    # Verifier preamble exposes shared deps and executes env setup inside `bash -lc`
    preamble = _build_check_env_preamble(info)
    assert f"{info.scratch_dir}/*/node_modules/.bin" in preamble
    assert f"{info.shared_deps_dir}/node_modules" in preamble

    hreport = await run_harness_checks(
        sandbox,
        info,
        [{"kind": "lint", "command": "dummy-check", "description": "shared bin on PATH"}],
        pre_diff_sha256=cap_clean.diff_sha256,
    )
    assert hreport.all_passed is True
    assert "SHARED_BIN_OK" in hreport.results[0].stdout_tail

    # Staging a dependency symlink explicitly is caught as staged_dep_symlinks and prechecked
    subprocess.run(
        ["git", "-C", str(scratch_local), "add", "-f", "node_modules"],
        check=True,
        capture_output=True,
    )
    cap_staged = await capture_scratch_diff(sandbox, info)
    assert cap_staged.staged_dep_symlinks == ["node_modules"]

    rep_state = _seed_finding(tmp_path / "run_symlink", repo)
    bounced = _check_empty_or_untracked_precheck(
        report_state=rep_state,
        report_id="vuln-0001",
        attempt_num=1,
        mend_id="mend-vuln-0001",
        pre_capture=cap_staged,
        last_attempt=None,
        mend_summary="summary",
    )
    assert bounced is not None
    rec, _, _, err = bounced
    assert err is None and rec is not None
    assert rec.decision == "withhold"
    assert rec.scope == "staged dependency symlink"


@pytest.mark.asyncio
async def test_mend_prompts_ai_disclosure_and_pr_only_retry_budget(tmp_path: Path) -> None:
    from synapse.config.settings import RemediationSettings, Settings
    from synapse.remediation.pipeline import RemediationAttempt
    from synapse.remediation.prompts import (
        _format_public_model_label,
        build_mend_prompt,
        build_mend_retry_prompt,
    )
    from synapse.remediation.scratch import ScratchWorkspaceInfo

    assert (
        _format_public_model_label("openrouter/anthropic/claude-sonnet-4-6")
        == "claude-sonnet-4-6"
    )

    info = ScratchWorkspaceInfo(
        report_id="vuln-0001",
        scratch_dir="/tmp/synapse-scratch/vuln-0001",
        workspace_subdir="app",
        workspace_dir="/workspace/app",
        host_head_commit="0" * 40,
        base_commit="0" * 40,
        is_git_repo=True,
        base_is_dirty=False,
        workspace_baseline_status="",
        shared_deps_dir="/tmp/synapse-deps/app",
    )
    prompt = build_mend_prompt(
        {"report_id": "vuln-0001", "title": "SQLi", "severity": "high"},
        info,
        model_name="openrouter/anthropic/claude-sonnet-4-6",
    )
    assert "AI Tool Disclosure" in prompt
    assert "`AI coding assistant`" in prompt
    assert "`claude-sonnet-4-6`" in prompt
    assert "required contributor-guideline affirmations" in prompt

    pr_retry = build_mend_retry_prompt(
        RemediationAttempt(
            attempt=1,
            mend_agent_id="mend-vuln-0001",
            gate_agent_id="gate-vuln-0001-r1",
            decision="withhold",
            diff_sha256="a" * 64,
            gate_reported_sha256="a" * 64,
            reason="PR checklist left unchecked.",
            scope="pr_body",
            withhold_category="pr_only",
        ),
        info,
        model_name="openrouter/anthropic/claude-sonnet-4-6",
    )
    assert "IMPORTANT (`pr_only` veto)" in pr_retry
    assert "NO code defects" in pr_retry

    # Separate retry budget: 1 code withhold + 1 pr_only withhold + 1 approve succeeds under (1, 1)
    ws_root = tmp_path / "ws_pr_budget"
    scratch_root = tmp_path / "scratch_pr_budget"
    repo = ws_root / "demo"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    run_dir = tmp_path / "run_pr_budget"
    state = _seed_finding(run_dir, repo)

    mend_calls = 0
    gate_round = 0

    def _pr_budget_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        nonlocal mend_calls, gate_round
        if agent_name.startswith("MEND"):
            mend_calls += 1
            if mend_calls % 2 == 1:
                target_file = Path(scratch_root / "vuln-0001" / "app.py")
                target_file.write_text(f"def load_item(db, item_id):\n    return {mend_calls}\n")
                return _tool_turn(
                    f"m_chk_{turn}",
                    [
                        (
                            "record_mend_checks",
                            {
                                "checks": [
                                    {
                                        "kind": "test",
                                        "command": "python3 -m py_compile app.py",
                                        "description": "compile",
                                    }
                                ],
                                "skipped_checks": [],
                            },
                        )
                    ],
                )
            return _tool_turn(
                f"m_fin_{turn}",
                [
                    (
                        "agent_finish",
                        {
                            "summary": f"Fix v{mend_calls}",
                            "pr_title": "fix: harden item load",
                            "pr_body": f"## Summary\nEnforce check v{mend_calls}.",
                            "findings_count": 1,
                        },
                    )
                ],
            )
        gate_round += 1
        sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(user_input))
        assert sha_m is not None
        if gate_round == 1:
            verdict_args: dict[str, Any] = {
                "decision": "withhold",
                "diff_sha256": sha_m.group(1),
                "reason": "Missing sibling guard.",
                "scope": "app.py",
                "withhold_category": "code",
            }
        elif gate_round == 2:
            verdict_args = {
                "decision": "withhold",
                "diff_sha256": sha_m.group(1),
                "reason": "PR checklist unchecked.",
                "scope": "pr_body",
                "withhold_category": "pr_only",
            }
        else:
            verdict_args = {
                "decision": "approve",
                "diff_sha256": sha_m.group(1),
                "reason": "Clean fix and PR copy.",
                "scope": "app.py",
            }
        return _tool_turn(f"g_{gate_round}", [("submit_gate_verdict", verdict_args)])

    try:
        res = await remediate_finding(
            "vuln-0001",
            report_state=state,
            session_bundle={"session": sandbox, "caido_client": None},
            settings=Settings(
                remediation=RemediationSettings(max_gate_retries=1, max_pr_copy_retries=1)
            ),
            provider=_StaticProvider(_RoleTurnModel(_pr_budget_handler)),  # type: ignore[arg-type]
        )
    finally:
        if state.event_bus is not None:
            state.event_bus.close()
    assert res.approved is True
    assert len(res.attempts) == 3
    assert [a.withhold_category for a in res.attempts] == ["code", "pr_only", ""]


@pytest.mark.asyncio
async def test_verifier_rejects_trivial_test_commands_and_enforces_test_file_execution(
    tmp_path: Path,
) -> None:
    from synapse.remediation.pipeline import _evaluate_harness_prechecks
    from synapse.remediation.scratch import capture_scratch_diff
    from synapse.remediation.verifier import (
        CheckExecutionResult,
        HarnessVerificationReport,
        is_test_file_path,
        record_mend_checks,
    )

    assert is_test_file_path("test/api/user.test.ts") is True
    assert is_test_file_path("tests/test_auth.py") is True
    assert is_test_file_path("pkg/auth/handler_test.go") is True
    assert is_test_file_path("src/server.ts") is False

    # 1. Trivial hygiene/noop commands cannot be declared as kind='test' or kind='poc_replay'.
    chk_ctx: ToolContext[Any] = ToolContext(
        context={"role": "MEND"},
        tool_name="record_mend_checks",
        tool_call_id="mc-trivial",
        tool_arguments="{}",
    )
    for bad_kind in ("test", "poc_replay"):
        for bad_cmd in ("git diff --check", "echo ok", "true"):
            res = json.loads(
                await record_mend_checks.on_invoke_tool(
                    chk_ctx,
                    json.dumps({"checks": [{"kind": bad_kind, "command": bad_cmd}]}),
                )
            )
            assert res["success"] is False, f"Expected reject for {bad_kind}: {bad_cmd}"
            assert bad_kind in res["error"]

    # `git diff --check` IS valid under kind='lint'.
    lint_ok = json.loads(
        await record_mend_checks.on_invoke_tool(
            chk_ctx,
            json.dumps({"checks": [{"kind": "lint", "command": "git diff --check"}]}),
        )
    )
    assert lint_ok["success"] is True

    # 2. Modifying a test file without a passing kind='test' triggers withhold_category='tests'.
    ws_root = tmp_path / "ws_tgate"
    scratch_root = tmp_path / "sc_tgate"
    repo = ws_root / "app"
    _init_sample_git_repo(repo)
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    info = await prepare_scratch_workspace(sandbox, report_id="vuln-0001", workspace_subdir="app")
    cap = await capture_scratch_diff(sandbox, info)
    state = _seed_finding(tmp_path / "run_tgate", repo)

    lint_only_report = HarnessVerificationReport(
        declared_count=1,
        executed_count=1,
        all_passed=True,
        pre_diff_sha256=cap.diff_sha256,
        post_diff_sha256=cap.diff_sha256,
        diff_unchanged=True,
        changed_test_files=["tests/test_auth.py"],
        results=[
            CheckExecutionResult(
                kind="lint",
                command="git diff --check",
                description="diff hygiene",
                exit_code=0,
                passed=True,
                duration_ms=5,
                stdout_tail="",
                stderr_tail="",
            )
        ],
    )
    assert "Changed Test Files: tests/test_auth.py" in lint_only_report.format_for_gate()
    assert "Passing Test Commands: 0" in lint_only_report.format_for_gate()

    bounced = _evaluate_harness_prechecks(
        report_state=state,
        report_id="vuln-0001",
        attempt_num=1,
        mend_id="mend-vuln-0001",
        pre_capture=cap,
        mend_summary="summary",
        harness_report=lint_only_report,
        changed_test_files=["tests/test_auth.py"],
        shared_deps_dir="/tmp/synapse-deps/app",
    )
    assert bounced is not None
    rec, _, _, _ = bounced
    assert rec.decision == "withhold"
    assert rec.withhold_category == "tests"
    assert "tests/test_auth.py" in rec.reason

    with_test_pass = HarnessVerificationReport(
        declared_count=1,
        executed_count=1,
        all_passed=True,
        pre_diff_sha256=cap.diff_sha256,
        post_diff_sha256=cap.diff_sha256,
        diff_unchanged=True,
        changed_test_files=["tests/test_auth.py"],
        results=[
            CheckExecutionResult(
                kind="test",
                command="pytest -q tests/test_auth.py",
                description="focused regression suite",
                exit_code=0,
                passed=True,
                duration_ms=120,
                stdout_tail="3 passed",
                stderr_tail="",
            )
        ],
    )
    assert (
        _evaluate_harness_prechecks(
            report_state=state,
            report_id="vuln-0001",
            attempt_num=2,
            mend_id="mend-vuln-0001",
            pre_capture=cap,
            mend_summary="summary",
            harness_report=with_test_pass,
            changed_test_files=["tests/test_auth.py"],
            shared_deps_dir="/tmp/synapse-deps/app",
        )
        is None
    )
