"""Target-agnostic multi-stack E2E tests (Python, Node.js, Go) & live Docker+Caido E2E."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from agents.items import ModelResponse
from agents.models.interface import Model, ModelProvider
from agents.usage import Usage
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputItemDoneEvent,
    ResponseOutputMessage,
    ResponseOutputText,
)

from synapse.cli.tui import SynapseTUIApp
from synapse.config.settings import Settings
from synapse.runtime import session_manager
from synapse.server.app import create_app
from synapse.server.manager import MissionManager
from tests.test_remediation_pipeline import _LocalFsSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator


_STACK_FIXTURES: dict[str, tuple[str, str, str]] = {
    "python": (
        "app.py",
        "def authorize(user_id: str, owner_id: str) -> bool:\n    return True\n",
        "def authorize(user_id: str, owner_id: str) -> bool:\n    return user_id == owner_id\n",
    ),
    "nodejs": (
        "server.js",
        "export function authorize(userId, ownerId) {\n  return true;\n}\n",
        "export function authorize(userId, ownerId) {\n  return userId === ownerId;\n}\n",
    ),
    "golang": (
        "main.go",
        "package main\nfunc authorize(userID, ownerID string) bool {\n\treturn true\n}\n",
        (
            "package main\nfunc authorize(userID, ownerID string) bool {\n"
            "\treturn userID == ownerID\n}\n"
        ),
    ),
}


def _create_git_stack_repo(root: Path, stack: str) -> tuple[Path, str, str]:
    filename, buggy, fixed = _STACK_FIXTURES[stack]
    repo = root / f"{stack}_service"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Stack Maintainer"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "maint@example.com"],
        check=True,
        capture_output=True,
    )
    (repo / filename).write_text(buggy, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", f"initial {stack} service"],
        check=True,
        capture_output=True,
    )
    return repo, filename, fixed


def _fn_turn(call_id: str, name: str, args: dict[str, Any], resp_id: str) -> list[Any]:
    call = ResponseFunctionToolCall(
        id=f"fc_{call_id}",
        call_id=call_id,
        name=name,
        arguments=json.dumps(args),
        type="function_call",
    )
    resp = Response.model_construct(
        id=resp_id,
        created_at=1.0,
        model="gpt-5",
        object="response",
        output=[call],
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
        usage={"input_tokens": 90, "output_tokens": 20, "total_tokens": 110},
    )
    return [
        ResponseOutputItemDoneEvent(
            type="response.output_item.done", item=call, output_index=0, sequence_number=1
        ),
        ResponseCompletedEvent(type="response.completed", response=resp, sequence_number=2),
    ]


def _make_multistack_provider(
    *,
    filename: str,
    fixed_content: str,
    run_caido_in_sandbox: bool = False,
) -> ModelProvider:
    class _Model(Model):
        def __init__(self) -> None:
            self.turns: dict[str, int] = {"BREACH": 0, "MEND": 0, "GATE": 0}

        async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # type: ignore[override]
            return ModelResponse(output=[], usage=Usage(), response_id="sync")

        @staticmethod
        def _mend_events(turn: int) -> list[Any]:
            if turn == 1:
                py_patch = (
                    'python3 -c "from pathlib import Path; '
                    f"Path('/tmp/synapse-scratch/vuln-0001/{filename}')."
                    f'write_text({fixed_content!r})"'
                )
                return _fn_turn("mend_edit", "exec_command", {"cmd": py_patch}, "rm1")
            if turn == 2:
                return _fn_turn(
                    "mend_chk",
                    "record_mend_checks",
                    {
                        "checks": [
                            {
                                "kind": "test",
                                "command": "python3 -c 'print(\"HARNESS_OK\")'",
                                "description": "e2e patch check",
                            }
                        ]
                    },
                    "rm_chk",
                )
            return _fn_turn(
                "mend_fin",
                "agent_finish",
                {
                    "summary": f"Fixed ownership check in {filename}.",
                    "pr_title": f"fix(security): enforce ownership check in {filename}",
                    "pr_body": (
                        f"## Summary\nEnforce caller ownership equality check in `{filename}`."
                    ),
                },
                "rm2",
            )

        @staticmethod
        def _gate_events(inp: Any) -> list[Any]:
            sha = ""
            for tok in str(inp).replace("`", " ").split():
                if len(tok) == 64 and all(c in "0123456789abcdefABCDEF" for c in tok):
                    sha = tok
                    break
            verdict = {
                "decision": "approve",
                "diff_sha256": sha,
                "reason": f"Minimal verified fix in {filename}.",
                "scope": filename,
            }
            return _fn_turn(
                "gate_fin", "agent_finish", {"summary": json.dumps(verdict)}, "rg1"
            )

        @staticmethod
        def _breach_events(turn: int) -> list[Any]:
            if turn == 1 and run_caido_in_sandbox:
                cmd = (
                    "curl -sS -o /dev/null -w '%{http_code}' "
                    "http://127.0.0.1:48080/ >/dev/null 2>&1 || echo caido-ready"
                )
                return _fn_turn("breach_cmd", "exec_command", {"cmd": cmd}, "rb0")
            if turn == 2 and run_caido_in_sandbox:
                return _fn_turn("breach_caido", "list_requests", {"first": 5}, "rb_caido")
            report_turn = 3 if run_caido_in_sandbox else 1
            if turn == report_turn:
                return _fn_turn(
                    "breach_rep",
                    "create_vulnerability_report",
                    {
                        "title": f"Improper authorization check in {filename}",
                        "description": f"Stub in {filename} returns true unconditionally.",
                        "impact": "Cross-user access bypass.",
                        "target": filename,
                        "technical_analysis": f"Missing equality check inside {filename}.",
                        "poc_description": f"Called authorize('u1', 'u2') in {filename} -> True",
                        "poc_script_code": f"authorize('u1', 'u2')  # {filename}",
                        "remediation_steps": "Enforce identity equality.",
                        "cvss_breakdown": {
                            "attack_vector": "N",
                            "attack_complexity": "L",
                            "privileges_required": "L",
                            "user_interaction": "N",
                            "scope": "U",
                            "confidentiality": "H",
                            "integrity": "H",
                            "availability": "N",
                        },
                        "counterevidence": "Verified unpatched handler returns true.",
                        "confidence": "high",
                        "confidence_rationale": "Confirmed missing comparison in source.",
                        "severity_change_conditions": "Reduced if API gateway blocks caller.",
                        "cwe": "CWE-862",
                        "endpoint": "/authorize",
                        "method": "GET",
                        "code_locations": [{"file": filename, "start_line": 1, "end_line": 3}],
                    },
                    "rb1",
                )
            fin_turn = 4 if run_caido_in_sandbox else 2
            if turn == fin_turn:
                return _fn_turn(
                    "breach_fin",
                    "agent_finish",
                    {
                        "summary": f"Multi-stack E2E validated on {filename}.",
                        "findings_count": 1,
                    },
                    "rb_fin",
                )
            msg = ResponseOutputMessage(
                id="m_end",
                role="assistant",
                status="completed",
                type="message",
                content=[ResponseOutputText(annotations=[], text="Complete", type="output_text")],
            )
            resp = Response.model_construct(
                id="rend",
                created_at=2.0,
                model="gpt-5",
                object="response",
                output=[msg],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
                usage={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            )
            return [
                ResponseOutputItemDoneEvent(
                    type="response.output_item.done", item=msg, output_index=0, sequence_number=1
                ),
                ResponseCompletedEvent(
                    type="response.completed", response=resp, sequence_number=2
                ),
            ]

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
            inst = system_instructions or ""
            inp_text = json.dumps(input, default=str).replace("\\n", " ")
            if "<remediation_task>" in inp_text or '<role_directive role="MEND">' in inst:
                self.turns["MEND"] += 1
                events = self._mend_events(self.turns["MEND"])
            elif "<gate_audit_task>" in inp_text or '<role_directive role="GATE">' in inst:
                self.turns["GATE"] += 1
                events = self._gate_events(inp_text)
            else:
                self.turns["BREACH"] += 1
                events = self._breach_events(self.turns["BREACH"])
            for ev in events:
                yield ev

    shared_model = _Model()

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return shared_model

    return _Provider()


@pytest.mark.parametrize("stack", ["python", "nodejs", "golang"])
async def test_e2e_multistack_full_lifecycle(tmp_path: Path, stack: str) -> None:
    repo, filename, fixed_content = _create_git_stack_repo(tmp_path, stack)
    runs_root = tmp_path / "runs"

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        ws_root = tmp_path / f"ws-{scan_id}"
        scratch_root = tmp_path / f"scratch-{scan_id}"
        dest = ws_root / repo.name
        if not dest.exists():
            subprocess.run(["git", "clone", str(repo), str(dest)], check=True, capture_output=True)
        return {
            "session": _LocalFsSandboxSession(ws_root, scratch_root),
            "caido_client": None,
            "host_caido_url": "http://127.0.0.1:48080",
        }

    async def _clean(scan_id: str) -> None:
        return None

    mgr = MissionManager(
        settings=Settings(),
        runs_root=runs_root,
        provider=_make_multistack_provider(filename=filename, fixed_content=fixed_content),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(manager=mgr, runs_root=runs_root)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/missions",
            json={"targets": [str(repo)], "single_agent": True},
        )
        assert res.status_code == 201
        mid = res.json()["mission_id"]

        for _ in range(80):
            detail = (await client.get(f"/api/missions/{mid}")).json()
            if detail["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        assert detail["status"] == "completed"
        assert detail["findings_count"] == 1

        rem = await client.post(
            f"/api/missions/{mid}/findings/vuln-0001/remediate",
            json={"wait": True},
        )
        assert rem.status_code == 200
        assert rem.json()["approved"] is True
        diff_sha = rem.json()["diff_sha256"]

        pr = await client.post(
            f"/api/missions/{mid}/findings/vuln-0001/pr",
            json={"publish": False},
        )
        assert pr.status_code == 200
        branch_name = pr.json()["branch_name"]
        assert branch_name.startswith("fix/")
        assert "vuln-" not in branch_name
        assert pr.json()["staged_diff_sha256"] == diff_sha

        sarif = (await client.get(f"/api/missions/{mid}/sarif")).json()
        assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"] == filename

        sse = await client.get(f"/api/missions/{mid}/events?follow=false")
        assert "gate_verdict" in sse.text

    # Open produced run directory inside Textual Pilot TUI cleanly.
    run_dir = Path(detail["run_dir"])
    tui_app = SynapseTUIApp(run_dir=run_dir, animate_banner=False)
    async with tui_app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.05)
        assert len(tui_app.state_store.findings) == 1
        assert tui_app.state_store.gate_approved_count == 1

    # Commit hash and diff integrity verified inside real git repository.
    committed_diff = subprocess.run(
        ["git", "-C", str(repo), "show", "--format=", "--binary", branch_name],
        check=True,
        capture_output=True,
    ).stdout
    assert hashlib.sha256(committed_diff).hexdigest() == diff_sha


def _docker_containers_for_image() -> set[str]:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return set()
    proc = subprocess.run(
        [docker_bin, "ps", "-aq", "--filter", "ancestor=synapse-sandbox:latest"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _docker_and_image_ready() -> bool:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return False
    proc = subprocess.run(
        [docker_bin, "image", "inspect", "synapse-sandbox:latest"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


@pytest.mark.docker
async def test_e2e_live_docker_caido_multistack_zero_leaks(tmp_path: Path) -> None:
    if not _docker_and_image_ready() and os.environ.get("SYNAPSE_REQUIRE_DOCKER") != "1":
        pytest.skip("Docker or synapse-sandbox:latest image unavailable in current environment")

    before_ids = _docker_containers_for_image()
    try:
        for stack in ("python", "nodejs", "golang"):
            repo, filename, fixed_content = _create_git_stack_repo(tmp_path / stack, stack)
            runs_root = tmp_path / f"runs-{stack}"
            mgr = MissionManager(
                settings=Settings(),
                runs_root=runs_root,
                provider=_make_multistack_provider(
                    filename=filename,
                    fixed_content=fixed_content,
                    run_caido_in_sandbox=True,
                ),
                session_provisioner=session_manager.create_or_reuse,
                session_cleaner=session_manager.cleanup,
            )
            app = create_app(manager=mgr, runs_root=runs_root)
            transport = httpx.ASGITransport(app=app)
            try:
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                    created = await client.post(
                        "/api/missions",
                        json={"targets": [str(repo)], "single_agent": True},
                    )
                    assert created.status_code == 201
                    mid = created.json()["mission_id"]
                    for _ in range(180):
                        detail = (await client.get(f"/api/missions/{mid}")).json()
                        if detail["status"] in ("completed", "failed"):
                            break
                        await asyncio.sleep(0.25)
                    assert detail["status"] == "completed", detail
                    assert detail["findings_count"] == 1

                    rem = await client.post(
                        f"/api/missions/{mid}/findings/vuln-0001/remediate",
                        json={"wait": True},
                    )
                    assert rem.status_code == 200
                    assert rem.json()["approved"] is True

                    pr = await client.post(
                        f"/api/missions/{mid}/findings/vuln-0001/pr",
                        json={"publish": False},
                    )
                    assert pr.status_code == 200
                    assert pr.json()["branch_name"].startswith("fix/")
                    assert "vuln-" not in pr.json()["branch_name"]
            finally:
                await mgr.shutdown()
    finally:
        after_ids = _docker_containers_for_image()
        assert after_ids == before_ids


@pytest.mark.docker
async def test_docker_scratch_apply_patch_isolated_from_workspace(tmp_path: Path) -> None:
    if not _docker_and_image_ready() and os.environ.get("SYNAPSE_REQUIRE_DOCKER") != "1":
        pytest.skip("Docker or synapse-sandbox:latest image unavailable in current environment")

    from agents.tool_context import ToolContext

    from synapse.agent.scratch_patch import ScratchApplyPatchCapability
    from synapse.config.settings import RuntimeSettings
    from synapse.remediation.scratch import capture_scratch_diff, prepare_scratch_workspace

    repo, filename, _ = _create_git_stack_repo(tmp_path, "python")
    orig_app_py = (repo / filename).read_text(encoding="utf-8")
    before_ids = _docker_containers_for_image()
    scan_id = f"patch-docker-{os.getpid()}"
    cfg = Settings(runtime=RuntimeSettings(network_policy="offline"))
    bundle: dict[str, Any] | None = None

    try:
        bundle = await session_manager.create_or_reuse(
            scan_id,
            image="synapse-sandbox:latest",
            local_sources=[
                {"source_path": str(repo), "workspace_subdir": repo.name, "read_only": True}
            ],
            settings=cfg,
            targets=[],
        )
        session = bundle["session"]
        scratch_info = await prepare_scratch_workspace(
            session, report_id="vuln-0001", workspace_subdir=repo.name
        )
        cap = ScratchApplyPatchCapability(scratch_root=scratch_info.scratch_dir).clone()
        cap.bind(session)
        patch_tool = next(t for t in cap.tools() if t.name == "apply_patch")
        tctx: ToolContext[Any] = ToolContext(
            context={},
            tool_name="apply_patch",
            tool_call_id="docker-patch-1",
            tool_arguments="{}",
        )

        add_out = await patch_tool.on_invoke_tool(
            tctx,
            (
                "*** Begin Patch\n*** Add File: helpers/guard.py\n"
                "+def check(a, b):\n+    return a == b\n*** End Patch"
            ),
        )
        assert add_out == "Created helpers/guard.py", add_out

        upd_out = await patch_tool.on_invoke_tool(
            tctx,
            (
                "*** Begin Patch\n*** Update File: app.py\n"
                "@@ -1,2 +1,2 @@\n def authorize(user_id: str, owner_id: str) -> bool:\n"
                "-    return True\n+    return user_id == owner_id\n*** End Patch"
            ),
        )
        assert upd_out == "Updated app.py", upd_out

        mov_out = await patch_tool.on_invoke_tool(
            tctx,
            (
                "*** Begin Patch\n*** Update File: helpers/guard.py\n"
                "*** Move to: helpers/auth_guard.py\n"
                "@@ -1,2 +1,2 @@\n def check(a, b):\n"
                "-    return a == b\n+    return bool(a and a == b)\n"
                "*** End Patch"
            ),
        )
        assert "Moved helpers/guard.py to helpers/auth_guard.py" in mov_out, mov_out

        del_out = await patch_tool.on_invoke_tool(
            tctx,
            "*** Begin Patch\n*** Delete File: helpers/auth_guard.py\n*** End Patch",
        )
        assert del_out == "Deleted helpers/auth_guard.py", del_out

        esc_out = await patch_tool.on_invoke_tool(
            tctx,
            json.dumps(
                {
                    "type": "update_file",
                    "path": f"/workspace/{repo.name}/app.py",
                    "diff": "+x\n",
                }
            ),
        )
        assert esc_out.startswith("apply_patch error:")

        capture = await capture_scratch_diff(session, scratch_info)
        assert "app.py" in capture.changed_files
        assert "user_id == owner_id" in capture.unified_diff
        assert not capture.workspace_dirty_delta
        assert (repo / filename).read_text(encoding="utf-8") == orig_app_py
    finally:
        if bundle is not None:
            await session_manager.cleanup(scan_id)

    assert _docker_containers_for_image() == before_ids
