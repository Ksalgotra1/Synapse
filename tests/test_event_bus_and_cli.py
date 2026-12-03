"""Integration tests for MissionEventBus, SandboxAgent factory, execution loop, and Rich CLI."""

from __future__ import annotations

import asyncio
import io
import json
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import CustomTool, FunctionTool, Model, ModelProvider
from agents.items import ModelResponse
from agents.models.chatcmpl_converter import Converter
from agents.sandbox.manifest import Manifest
from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
from agents.sandbox.session.sandbox_session_state import SandboxSessionState
from agents.sandbox.snapshot import NoopSnapshot
from agents.sandbox.types import ExecResult
from agents.usage import Usage
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputItemDoneEvent,
    ResponseOutputMessage,
    ResponseOutputText,
    ResponseReasoningSummaryTextDeltaEvent,
    ResponseTextDeltaEvent,
)
from rich.console import Console

from synapse.agent.factory import build_synapse_agent, get_agent_preloaded_skills
from synapse.cli.main import main as cli_main
from synapse.cli.renderer import RichMissionRenderer, replay_events_file
from synapse.config.loader import load_settings
from synapse.config.settings import GitHubSettings, Settings
from synapse.core.execution import AgentLoopResult, AgentRunContext, run_agent_loop
from synapse.core.inputs import build_initial_task_input
from synapse.core.sessions import create_agent_session, scrub_context_images
from synapse.llm.request_log import RequestLogger, TokenCostLedger
from synapse.runtime import session_manager
from synapse.server.events import MissionEventBus


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    import pytest


class _InMemorySandboxSession(BaseSandboxSession):
    """Minimal in-memory BaseSandboxSession for isolated host-side unit tests."""

    def __init__(self, root: Path) -> None:
        self.state = SandboxSessionState(
            type="memory",
            snapshot=NoopSnapshot(id="test"),
            manifest=Manifest(root=str(root)),
        )
        self.files: dict[str, bytes] = {}
        self.commands: list[tuple[Any, ...]] = []

    def supports_pty(self) -> bool:
        return False

    async def running(self) -> bool:
        return True

    async def _exec_internal(
        self,
        *command: str | Path,
        timeout: float | None = None,
    ) -> ExecResult:
        self.commands.append(command)
        joined = " ".join(str(part) for part in command)
        if "sandbox-pty-ok" in joined:
            return ExecResult(stdout=b"sandbox-pty-ok\n", stderr=b"", exit_code=0)
        return ExecResult(stdout=b"ok\n", stderr=b"", exit_code=0)

    async def read(self, path: Path, *, user: Any = None) -> io.IOBase:
        data = self.files.get(str(path))
        if data is None:
            raise FileNotFoundError(str(path))
        return io.BytesIO(data)

    async def write(self, path: Path, data: io.IOBase, *, user: Any = None) -> None:
        self.files[str(path)] = data.read()

    async def persist_workspace(self) -> io.IOBase:
        return io.BytesIO(b"")

    async def hydrate_workspace(self, data: io.IOBase) -> None:
        return None


async def test_event_bus_persistence_subscribe_and_replay(tmp_path) -> None:
    bus = MissionEventBus(tmp_path, run_id="run-1")
    e1 = bus.emit(
        "mission_status",
        agent_id="a1",
        agent_name="BREACH-1",
        role="BREACH",
        data={"message": "boot"},
    )
    e2 = bus.emit(
        "reasoning_delta",
        agent_id="a1",
        agent_name="BREACH-1",
        role="BREACH",
        data={"delta": "think-1"},
    )

    received = []

    async def reader() -> None:
        received.extend([ev async for ev in bus.subscribe(since_id=e1.id)])

    task = asyncio.create_task(reader())
    await asyncio.sleep(0.02)
    e3 = bus.emit(
        "assistant_delta",
        agent_id="a1",
        agent_name="BREACH-1",
        role="BREACH",
        data={"delta": "hi"},
    )
    bus.close()
    await task

    assert [ev.id for ev in received] == [e2.id, e3.id]
    assert [ev.id for ev in bus.replay_since(e1.id)] == [e2.id, e3.id]

    reloaded = MissionEventBus(tmp_path, run_id="run-1")
    assert [ev.id for ev in reloaded.replay_since(0)] == [e1.id, e2.id, e3.id]


async def test_scrub_context_images(tmp_path) -> None:
    session = create_agent_session(tmp_path, "img-agent")
    try:
        items = [
            {
                "role": "user",
                "content": [
                    {"type": "input_text", "text": f"shot-{i}"},
                    {"type": "input_image", "image_url": f"data:image/png;base64,{i}"},
                ],
            }
            for i in range(5)
        ]
        await session.add_items(items)  # type: ignore[arg-type]
        removed = await scrub_context_images(session, max_images=3)
        assert removed == 2
        kept = await session.get_items()
        omitted_count = sum(
            1
            for it in kept
            for part in (it.get("content") or [])
            if isinstance(part, dict) and "image omitted" in str(part.get("text", ""))
        )
        assert omitted_count == 2
    finally:
        session.close()


async def test_factory_role_and_apply_patch_adaptation(tmp_path) -> None:
    import subprocess

    from agents.sandbox.capabilities import Filesystem
    from agents.tool_context import ToolContext

    from synapse.agent.factory import ViewImageCapability
    from synapse.agent.scratch_patch import ScratchApplyPatchCapability
    from synapse.config.settings import ContextSettings

    class _RealScratchSession(BaseSandboxSession):
        def __init__(self, root: Path) -> None:
            self.state = SandboxSessionState(
                type="local",
                snapshot=NoopSnapshot(id="scratch-test"),
                manifest=Manifest(root=str(root)),
            )

        def supports_pty(self) -> bool:
            return False

        async def running(self) -> bool:
            return True

        async def _exec_internal(
            self,
            *command: str | Path,
            timeout: float | None = None,
        ) -> ExecResult:
            proc = subprocess.run(
                [str(c) for c in command],
                capture_output=True,
                timeout=timeout or 15,
                check=False,
            )
            return ExecResult(stdout=proc.stdout, stderr=proc.stderr, exit_code=proc.returncode)

        async def mkdir(self, path: Path, *, parents: bool = False, user: Any = None) -> None:
            path.mkdir(parents=parents, exist_ok=True)

        async def read(self, path: Path, *, user: Any = None) -> io.IOBase:
            return io.BytesIO(path.read_bytes())

        async def write(self, path: Path, data: io.IOBase, *, user: Any = None) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data.read())

        async def persist_workspace(self) -> io.IOBase:
            return io.BytesIO(b"")

        async def hydrate_workspace(self, data: io.IOBase) -> None:
            return None

    inmem_session = _InMemorySandboxSession(tmp_path)

    responses_agent = build_synapse_agent(
        name="Breach-Resp",
        role="BREACH",
        model_name="gpt-5",
        run_as=None,
    )
    control_names = [
        t.name for t in responses_agent.tools if t.name in ("think", "agent_finish", "load_skill")
    ]
    assert control_names == ["think", "agent_finish", "load_skill"]
    preloaded = get_agent_preloaded_skills(responses_agent)
    assert "scan_modes/default" in preloaded
    assert "analysis/severity_calibration" not in preloaded
    assert "coordination/source_aware_whitebox" not in preloaded
    assert "tooling/python" not in preloaded
    assert "analysis/counterevidence" not in preloaded

    breach_cap_tools = []
    for cap in responses_agent.capabilities:
        cloned = cap.clone()
        cloned.bind(inmem_session)
        breach_cap_tools.extend(cloned.tools())
    assert any(isinstance(c, ViewImageCapability) for c in responses_agent.capabilities)
    assert not any(isinstance(c, Filesystem) for c in responses_agent.capabilities)
    assert not any(isinstance(c, ScratchApplyPatchCapability) for c in responses_agent.capabilities)
    assert any(t.name == "view_image" for t in breach_cap_tools)
    assert not any(t.name == "apply_patch" for t in breach_cap_tools)

    exec_tool = next(t for t in breach_cap_tools if t.name == "exec_command")
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="apply_patch",
        tool_call_id="ap-err",
        tool_arguments="{}",
    )
    bad_exec = await exec_tool.on_invoke_tool(tctx, json.dumps({"cmd": 12345}))
    assert isinstance(bad_exec, str) and bad_exec.startswith("exec_command error:")

    for non_patch_role in ("CORE", "GATE"):
        ag = build_synapse_agent(
            name=f"{non_patch_role}-1",
            role=non_patch_role,
            model_name="gpt-5",
            run_as=None,
            scratch_root="/tmp/synapse-scratch/vuln-0001",
        )
        assert not any(isinstance(c, ScratchApplyPatchCapability) for c in ag.capabilities)
        assert not any(isinstance(c, Filesystem) for c in ag.capabilities)

    mend_no_scratch = build_synapse_agent(
        name="Mend-NoScratch",
        role="MEND",
        model_name="gpt-5",
        run_as=None,
    )
    assert not any(isinstance(c, ScratchApplyPatchCapability) for c in mend_no_scratch.capabilities)

    scratch_dir = tmp_path / "synapse-scratch" / "vuln-0001"
    scratch_dir.mkdir(parents=True)
    (scratch_dir / ".git").mkdir()
    (scratch_dir / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    outside_file = tmp_path / "outside.py"
    outside_file.write_text("SECRET = 1\n", encoding="utf-8")
    (scratch_dir / "link_out.py").symlink_to(outside_file)
    (scratch_dir / "link_git").symlink_to(scratch_dir / ".git" / "config")

    real_session = _RealScratchSession(scratch_dir)
    mend_resp = build_synapse_agent(
        name="Mend-Resp",
        role="MEND",
        model_name="gpt-5",
        run_as=None,
        scratch_root=str(scratch_dir),
    )
    patch_cap_resp = next(
        c for c in mend_resp.capabilities if isinstance(c, ScratchApplyPatchCapability)
    )
    patch_cap_resp = patch_cap_resp.clone()
    patch_cap_resp.bind(real_session)
    patch_resp = next(t for t in patch_cap_resp.tools() if t.name == "apply_patch")
    assert isinstance(patch_resp, CustomTool)

    mend_claude = build_synapse_agent(
        name="Mend-Claude",
        role="MEND",
        model_name="claude-sonnet-4-5",
        run_as=None,
        scratch_root=str(scratch_dir),
    )
    patch_cap_claude = next(
        c for c in mend_claude.capabilities if isinstance(c, ScratchApplyPatchCapability)
    )
    patch_cap_claude = patch_cap_claude.clone()
    patch_cap_claude.bind(real_session)
    patch_claude = next(t for t in patch_cap_claude.tools() if t.name == "apply_patch")
    assert isinstance(patch_claude, FunctionTool)
    openai_tool_param = Converter.tool_to_openai(patch_claude)
    assert openai_tool_param["function"]["name"] == "apply_patch"  # type: ignore[index]

    # Valid V4A create, update, move, and delete inside scratch_root work end-to-end.
    res_add = await patch_resp.on_invoke_tool(
        tctx,
        "*** Begin Patch\n*** Add File: app/fix.py\n+def ok():\n+    return True\n*** End Patch",
    )
    assert "Created app/fix.py" in res_add
    assert (scratch_dir / "app" / "fix.py").read_text(encoding="utf-8") == (
        "def ok():\n    return True"
    )

    res_upd = await patch_claude.on_invoke_tool(
        tctx,
        json.dumps(
            {
                "patch": (
                    "*** Begin Patch\n*** Update File: app/fix.py\n*** Move to: app/safe.py\n"
                    "@@ -1,2 +1,2 @@\n def ok():\n-    return True\n+    return False\n"
                    "*** End Patch"
                )
            }
        ),
    )
    assert "Moved app/fix.py to app/safe.py" in res_upd
    assert not (scratch_dir / "app" / "fix.py").exists()
    assert "return False" in (scratch_dir / "app" / "safe.py").read_text(encoding="utf-8")

    res_del = await patch_resp.on_invoke_tool(
        tctx,
        "*** Begin Patch\n*** Delete File: app/safe.py\n*** End Patch",
    )
    assert "Deleted app/safe.py" in res_del
    assert not (scratch_dir / "app" / "safe.py").exists()

    # Path traversal, workspace escape, /tmp escape, .git writes, and symlinks are blocked.
    bad_targets = [
        ("../../../outside.py", "path"),
        ("/workspace/demo/app.py", "escapes scratch"),
        ("/tmp/other-dir/probe.py", "escapes scratch"),
        (".git/config", ".git"),
        ("link_out.py", "escapes scratch root"),
        ("link_git", ".git metadata"),
    ]
    for bad_path, expected_hint in bad_targets:
        bad_out = await patch_resp.on_invoke_tool(
            tctx,
            json.dumps({"type": "create_file", "path": bad_path, "diff": "+owned\n"}),
        )
        assert bad_out.startswith("apply_patch error:")
        assert expected_hint in bad_out.lower()
    assert (scratch_dir / ".git" / "config").read_text(encoding="utf-8") == "[core]\n"
    assert outside_file.read_text(encoding="utf-8") == "SECRET = 1\n"

    # Strict Docker-like manifest guard: session.read/write/mkdir reject any path outside
    # /workspace, proving ScratchApplyPatchEditor never depends on manifest-scoped file I/O.
    class _StrictManifestScratchSession(_RealScratchSession):
        async def mkdir(self, path: Path, *, parents: bool = False, user: Any = None) -> None:
            raise AssertionError(f"manifest path must be relative: {path}")

        async def read(self, path: Path, *, user: Any = None) -> io.IOBase:
            raise AssertionError(f"manifest path must be relative: {path}")

        async def write(self, path: Path, data: io.IOBase, *, user: Any = None) -> None:
            raise AssertionError(f"manifest path must be relative: {path}")

    strict_session = _StrictManifestScratchSession(scratch_dir)
    strict_cap = ScratchApplyPatchCapability(scratch_root=str(scratch_dir))
    strict_cap = strict_cap.clone()
    strict_cap.bind(strict_session)
    strict_patch = next(t for t in strict_cap.tools() if t.name == "apply_patch")

    # Executable bit and literal /workspace / /tmp/synapse-scratch text survive updates + moves,
    # and payloads >48KB base64 traverse the chunked staging path cleanly.
    res_add_script = await strict_patch.on_invoke_tool(
        tctx,
        (
            "*** Begin Patch\n*** Add File: scripts/check.sh\n"
            "+#!/bin/sh\n+echo /workspace\n*** End Patch"
        ),
    )
    assert "Created scripts/check.sh" in res_add_script
    script_file = scratch_dir / "scripts" / "check.sh"
    script_file.chmod(0o755)
    assert (script_file.stat().st_mode & 0o777) == 0o755

    res_upd_script = await strict_patch.on_invoke_tool(
        tctx,
        (
            "*** Begin Patch\n*** Update File: scripts/check.sh\n"
            "@@ -1,2 +1,2 @@\n #!/bin/sh\n-echo /workspace\n"
            "+echo /tmp/synapse-scratch\n*** End Patch"
        ),
    )
    assert "Updated scripts/check.sh" in res_upd_script
    assert script_file.read_text(encoding="utf-8") == "#!/bin/sh\necho /tmp/synapse-scratch"
    assert (script_file.stat().st_mode & 0o777) == 0o755

    large_lines = "\n".join(f"+LINE_{idx:05d} = '{'x' * 32}'" for idx in range(3_500))
    res_big = await strict_patch.on_invoke_tool(
        tctx,
        f"*** Begin Patch\n*** Add File: big_data.py\n{large_lines}\n*** End Patch",
    )
    assert "Created big_data.py" in res_big
    assert (scratch_dir / "big_data.py").stat().st_size > 140_000
    assert not any(p.name.startswith(".synapse-patch-") for p in scratch_dir.iterdir())
    res_del_big = await strict_patch.on_invoke_tool(
        tctx,
        "*** Begin Patch\n*** Delete File: big_data.py\n*** End Patch",
    )
    assert "Deleted big_data.py" in res_del_big

    assert ContextSettings().microcompact_enabled is True


class _FakeStreamingModel(Model):
    def __init__(self) -> None:
        self.turn = 0

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # type: ignore[override]
        return ModelResponse(output=[], usage=Usage(), response_id="resp-sync")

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
        self.turn += 1
        if self.turn == 1:
            yield ResponseReasoningSummaryTextDeltaEvent(
                type="response.reasoning_summary_text.delta",
                delta="Analyzing target directory layout...",
                item_id="rs_1",
                output_index=0,
                summary_index=0,
                sequence_number=1,
            )
            call = ResponseFunctionToolCall(
                id="fc_1",
                call_id="call_exec_1",
                name="exec_command",
                arguments=json.dumps({"cmd": "echo sandbox-pty-ok"}),
                type="function_call",
            )
            yield ResponseOutputItemDoneEvent(
                type="response.output_item.done",
                item=call,
                output_index=1,
                sequence_number=2,
            )
            resp = Response.model_construct(
                id="resp_1",
                created_at=1.0,
                model="gpt-5",
                object="response",
                output=[call],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
                usage={"input_tokens": 120, "output_tokens": 40, "total_tokens": 160},
            )
            yield ResponseCompletedEvent(
                type="response.completed",
                response=resp,
                sequence_number=3,
            )
            return

        yield ResponseTextDeltaEvent(
            type="response.output_text.delta",
            delta="Completed local probe cleanly.",
            item_id="msg_1",
            output_index=0,
            content_index=0,
            logprobs=[],
            sequence_number=1,
        )
        msg = ResponseOutputMessage(
            id="msg_1",
            type="message",
            role="assistant",
            status="completed",
            content=[
                ResponseOutputText(
                    type="output_text",
                    text="Completed local probe cleanly.",
                    annotations=[],
                )
            ],
        )
        finish_call = ResponseFunctionToolCall(
            id="fc_2",
            call_id="call_fin_1",
            name="agent_finish",
            arguments=json.dumps({"summary": "All verified", "findings_count": 0}),
            type="function_call",
        )
        yield ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=msg,
            output_index=0,
            sequence_number=2,
        )
        yield ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=finish_call,
            output_index=1,
            sequence_number=3,
        )
        resp2 = Response.model_construct(
            id="resp_2",
            created_at=2.0,
            model="gpt-5",
            object="response",
            output=[msg, finish_call],
            parallel_tool_calls=False,
            tool_choice="auto",
            tools=[],
            usage={"input_tokens": 150, "output_tokens": 55, "total_tokens": 205},
        )
        yield ResponseCompletedEvent(type="response.completed", response=resp2, sequence_number=4)


class _FakeProvider(ModelProvider):
    def __init__(self, model: Model) -> None:
        self._model = model

    def get_model(self, model_name: str | None) -> Model:
        return self._model


async def test_run_agent_loop_and_rich_renderer(tmp_path) -> None:
    run_dir = tmp_path / "run"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()

    sandbox_session = _InMemorySandboxSession(ws_dir)
    sqlite_session = create_agent_session(run_dir, "breach-root")

    bus = MissionEventBus(run_dir, run_id="agent-loop-test")
    ledger = TokenCostLedger()
    req_logger = RequestLogger(run_dir)
    out_buf = io.StringIO()
    console = Console(file=out_buf, force_terminal=False, width=120)
    renderer = RichMissionRenderer(console=console, verbose=True, live_footer=False, ledger=ledger)
    consumer = asyncio.create_task(renderer.consume(bus))

    try:
        agent = build_synapse_agent(
            name="BREACH Tester",
            role="BREACH",
            model_name="gpt-5",
            run_as=None,
            settings=Settings(),
        )
        initial_input = build_initial_task_input(
            targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
            role="BREACH",
        )
        run_ctx = AgentRunContext(
            run_id="agent-loop-test",
            run_dir=run_dir,
            agent_id="breach-root",
            agent_name="BREACH Tester",
            role="BREACH",
            event_bus=bus,
            ledger=ledger,
            request_logger=req_logger,
            settings=load_settings(),
            model_name="gpt-5",
        )
        result = await run_agent_loop(
            agent=agent,
            session_bundle={"session": sandbox_session, "caido_client": None},
            run_ctx=run_ctx,
            initial_input=initial_input,
            sqlite_session=sqlite_session,
            provider=_FakeProvider(_FakeStreamingModel()),  # type: ignore[arg-type]
        )
        assert result.status == "completed"
        assert result.requests == 2
        assert result.input_tokens == 270
        assert result.output_tokens == 95
        assert result.cost_usd > 0
    finally:
        bus.close()
        await consumer
        renderer.stop()
        sqlite_session.close()

    rendered_text = out_buf.getvalue()
    assert "Thinking [BREACH | BREACH Tester]" in rendered_text
    assert "Analyzing target directory layout..." in rendered_text
    assert "$ echo sandbox-pty-ok" in rendered_text
    assert "sandbox-pty-ok" in rendered_text
    assert "agent_finish" in rendered_text

    replay_buf = io.StringIO()
    count = replay_events_file(bus.events_path, console=Console(file=replay_buf, width=120))
    assert count >= 6
    assert "BREACH Tester" in replay_buf.getvalue()

    bus.emit(
        "tool_call",
        agent_id="a-fmt",
        agent_name="BREACH-Fmt",
        role="BREACH",
        data={
            "tool_name": "load_skill",
            "arguments": {"skills": ["idor"], "resource": "references/r.md"},
        },
    )
    fmt_buf = io.StringIO()
    fmt_renderer = RichMissionRenderer(
        console=Console(file=fmt_buf, force_terminal=False, width=120),
        live_footer=False,
    )
    for ev in bus.replay_since(0):
        fmt_renderer.handle_event(ev)
    assert "load_skill(['idor'], resource='references/r.md')" in fmt_buf.getvalue()

    assert cli_main(["replay", str(bus.events_path)]) == 0


def test_cli_scan_fast_fails_invalid_skills_and_max_turns_before_docker(
    tmp_path: Path, monkeypatch: Any
) -> None:
    target_dir = tmp_path / "repo"
    target_dir.mkdir()

    async def _forbid_docker(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("Docker must not be invoked when CLI validation fails")

    monkeypatch.setattr(session_manager, "create_or_reuse", _forbid_docker)

    run_dir = tmp_path / "should_not_exist"
    started = time.monotonic()
    rc_bad_skill = cli_main(
        [
            "scan",
            str(target_dir),
            "--role",
            "CORE",
            "--skills",
            "sql_injection",
            "--run-dir",
            str(run_dir),
            "--no-live",
        ]
    )
    elapsed = time.monotonic() - started
    assert rc_bad_skill == 1
    assert elapsed < 0.5
    assert not run_dir.exists()

    rc_bad_turns = cli_main(
        [
            "scan",
            str(target_dir),
            "--max-turns",
            "0",
            "--run-dir",
            str(run_dir),
            "--no-live",
        ]
    )
    assert rc_bad_turns == 1
    assert not run_dir.exists()


def test_cli_scan_canonical_run_id_config_passthrough_and_localhost_rewrite(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import synapse.cli.main as cli_main_mod
    import synapse.core.runner as runner_mod

    spec_path = tmp_path / "spec.json"
    spec_path.write_text(
        json.dumps({"openapi": "3.0.0", "info": {"title": "Demo"}, "paths": {}}),
        encoding="utf-8",
    )
    cloned_dir = tmp_path / "cloned_demo"
    cloned_dir.mkdir()

    custom_cfg = Settings(github=GitHubSettings(server_url="https://git.corp.local"))
    load_calls = 0

    def _fake_load_settings() -> Settings:
        nonlocal load_calls
        load_calls += 1
        return custom_cfg

    recorded: dict[str, Any] = {}

    def _fake_clone(repo_url: str, run_name: str, *, token: str | None = None) -> str:
        recorded["clone_url"] = repo_url
        recorded["clone_run_id"] = run_name
        return str(cloned_dir)

    async def _fake_create(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        recorded["create_scan_id"] = scan_id
        recorded["create_settings"] = kwargs.get("settings")
        recorded["local_sources"] = kwargs.get("local_sources")
        return {"session": None, "caido_client": None}

    async def _fake_cleanup(scan_id: str) -> None:
        recorded["cleanup_scan_id"] = scan_id

    async def _fake_loop(**kwargs: Any) -> AgentLoopResult:
        run_ctx = kwargs["run_ctx"]
        recorded["ctx_run_id"] = run_ctx.run_id
        recorded["ctx_role"] = run_ctx.role
        recorded["initial_input"] = kwargs["initial_input"]
        return AgentLoopResult(
            agent_id=run_ctx.agent_id,
            agent_name=run_ctx.agent_name,
            role=run_ctx.role,
            status="completed",
        )

    monkeypatch.setattr(cli_main_mod, "load_settings", _fake_load_settings)
    monkeypatch.setattr(cli_main_mod, "clone_repository", _fake_clone)
    monkeypatch.setattr(session_manager, "create_or_reuse", _fake_create)
    monkeypatch.setattr(session_manager, "cleanup", _fake_cleanup)
    monkeypatch.setattr(runner_mod, "run_agent_loop", _fake_loop)

    run_dir = tmp_path / "run"
    rc = cli_main(
        [
            "scan",
            "acme/demo-repo",
            "http://localhost:8000",
            str(spec_path),
            "--model",
            "gpt-5",
            "--run-dir",
            str(run_dir),
            "--no-live",
        ]
    )
    assert rc == 0
    assert load_calls == 1
    assert recorded["ctx_role"] == "CORE"
    assert recorded["clone_url"] == "https://git.corp.local/acme/demo-repo.git"
    assert (
        recorded["clone_run_id"]
        == recorded["create_scan_id"]
        == recorded["ctx_run_id"]
        == recorded["cleanup_scan_id"]
    )
    assert recorded["create_settings"] is not None
    assert recorded["create_settings"].llm.model == "gpt-5"
    assert "http://host.docker.internal:8000" in recorded["initial_input"]
    assert "http://localhost:8000" not in recorded["initial_input"]
    assert "/workspace/api-specs/spec.json" in recorded["initial_input"]
    assert (run_dir / "penetration_test_report.md").is_file()
    assert (run_dir / "results.sarif").is_file()
    staging_dir = Path(tempfile.gettempdir()) / "synapse_api_specs" / recorded["create_scan_id"]
    assert not staging_dir.exists()


def test_cli_parser_core_default_single_agent_and_renderer_multi_agent(tmp_path: Path) -> None:
    from synapse.cli.main import _build_parser, _resolve_scan_role

    parser = _build_parser()
    default_args = parser.parse_args(["scan", "./repo"])
    assert default_args.role == "CORE"
    assert default_args.single_agent is False
    assert _resolve_scan_role(default_args) == "CORE"

    single_args = parser.parse_args(
        [
            "scan",
            "./repo",
            "--single-agent",
            "--max-agents",
            "10",
            "--max-concurrency",
            "3",
            "--no-dedupe",
        ]
    )
    assert single_args.single_agent is True
    assert _resolve_scan_role(single_args) == "BREACH"
    assert single_args.max_agents == 10
    assert single_args.max_concurrency == 3
    assert single_args.no_dedupe is True

    explicit_core_single = parser.parse_args(["scan", "./repo", "--single-agent", "--role", "CORE"])
    assert _resolve_scan_role(explicit_core_single) == "CORE"

    bus = MissionEventBus(tmp_path / "ev", run_id="multi-ev")
    bus.emit(
        "agent_lifecycle",
        agent_id="core-root",
        agent_name="Core",
        role="CORE",
        data={"status": "running"},
    )
    bus.emit(
        "agent_lifecycle",
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
        data={"status": "queued"},
    )
    bus.emit(
        "agent_lifecycle",
        agent_id="core-root",
        agent_name="Core",
        role="CORE",
        data={"status": "waiting"},
    )
    bus.emit(
        "finding_reported",
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
        data={
            "report_id": "vuln-0001",
            "title": "RCE via SSTI",
            "severity": "critical",
            "cvss_score": 9.8,
            "endpoint": "/render",
        },
    )
    bus.emit(
        "finding_updated",
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
        data={
            "report_id": "vuln-0001",
            "previous_severity": "critical",
            "severity": "high",
            "gate_approved": True,
        },
    )
    bus.emit(
        "gate_verdict",
        agent_id="g1",
        agent_name="GATE",
        role="GATE",
        data={"report_id": "vuln-0001", "decision": "approve", "diff_sha256": "abcdef1234567890"},
    )
    out = io.StringIO()
    renderer = RichMissionRenderer(
        console=Console(file=out, force_terminal=False, width=120),
        live_footer=False,
    )
    for ev in bus.replay_since(0):
        renderer.handle_event(ev)
    assert renderer.findings_count == 1
    assert renderer.severity_counts["critical"] == 0
    assert renderer.severity_counts["high"] == 1
    rendered = out.getvalue()
    assert "RCE via SSTI" in rendered
    assert "GATE APPROVE" in rendered


class _LoadSkillStreamingModel(Model):
    def __init__(self) -> None:
        self.turn = 0
        self.seen_inputs: list[Any] = []

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # type: ignore[override]
        return ModelResponse(output=[], usage=Usage(), response_id="resp-sync")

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
        self.turn += 1
        self.seen_inputs.append(input)
        if self.turn == 1:
            call = ResponseFunctionToolCall(
                id="fc_ls",
                call_id="call_ls_1",
                name="load_skill",
                arguments=json.dumps({"skills": ["analysis/source_aware_discovery"]}),
                type="function_call",
            )
            yield ResponseOutputItemDoneEvent(
                type="response.output_item.done",
                item=call,
                output_index=0,
                sequence_number=1,
            )
            resp1 = Response.model_construct(
                id="resp_ls_1",
                created_at=1.0,
                model="gpt-5",
                object="response",
                output=[call],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
                usage={"input_tokens": 100, "output_tokens": 20, "total_tokens": 120},
            )
            yield ResponseCompletedEvent(
                type="response.completed", response=resp1, sequence_number=2
            )
            return

        finish_call = ResponseFunctionToolCall(
            id="fc_fin_ls",
            call_id="call_fin_ls_1",
            name="agent_finish",
            arguments=json.dumps({"summary": "Done", "findings_count": 0}),
            type="function_call",
        )
        yield ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=finish_call,
            output_index=0,
            sequence_number=1,
        )
        resp2 = Response.model_construct(
            id="resp_ls_2",
            created_at=2.0,
            model="gpt-5",
            object="response",
            output=[finish_call],
            parallel_tool_calls=False,
            tool_choice="auto",
            tools=[],
            usage={"input_tokens": 110, "output_tokens": 15, "total_tokens": 125},
        )
        yield ResponseCompletedEvent(
            type="response.completed", response=resp2, sequence_number=2
        )


async def test_run_agent_loop_propagates_tool_flags_to_runtime_load_skill(
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run_flags"
    ws_dir = tmp_path / "ws_flags"
    ws_dir.mkdir()

    sandbox_session = _InMemorySandboxSession(ws_dir)
    sqlite_session = create_agent_session(run_dir, "breach-flags")
    bus = MissionEventBus(run_dir, run_id="loop-flags")
    ledger = TokenCostLedger()
    req_logger = RequestLogger(run_dir)
    model = _LoadSkillStreamingModel()

    try:
        agent = build_synapse_agent(
            name="BREACH-LoopFlags",
            role="BREACH",
            model_name="gpt-5",
            run_as=None,
            settings=Settings(),
        )
        run_ctx = AgentRunContext(
            run_id="loop-flags",
            run_dir=run_dir,
            agent_id="breach-flags",
            agent_name="BREACH-LoopFlags",
            role="BREACH",
            event_bus=bus,
            ledger=ledger,
            request_logger=req_logger,
            settings=load_settings(),
            model_name="gpt-5",
        )
        result = await run_agent_loop(
            agent=agent,
            session_bundle={"session": sandbox_session, "caido_client": None},
            run_ctx=run_ctx,
            initial_input=build_initial_task_input(
                targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
                role="BREACH",
            ),
            sqlite_session=sqlite_session,
            provider=_FakeProvider(model),  # type: ignore[arg-type]
        )
    finally:
        bus.close()
        sqlite_session.close()

    assert result.status == "completed"
    assert result.requests == 2
    assert run_ctx.tool_flags.get("coverage_tools") is False
    assert run_ctx.tool_flags.get("reporting_tools") is False

    turn2_items = model.seen_inputs[-1]
    ls_output = next(
        item["output"]
        for item in turn2_items
        if isinstance(item, dict)
        and item.get("type") == "function_call_output"
        and item.get("call_id") == "call_ls_1"
    )
    payload = json.loads(ls_output)
    assert payload["success"] is True
    assert payload["results"][0]["skill"] == "analysis/source_aware_discovery"
    content = payload["results"][0]["content"]
    assert "record_coverage" not in content
    assert "create_vulnerability_report" not in content


def test_renderer_formats_load_skill_and_think_cleanly(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_render_clean"
    bus = MissionEventBus(run_dir, run_id="render-clean")
    bus.emit(
        "agent_lifecycle",
        agent_id="b1",
        agent_name="input-runtime",
        role="BREACH",
        data={"status": "running", "model": "gpt-5"},
    )
    bus.emit(
        "tool_call",
        agent_id="b1",
        agent_name="input-runtime",
        role="BREACH",
        data={
            "tool_name": "think",
            "arguments": {"thought": "Inspecting auth boundary carefully."},
        },
    )
    bus.emit(
        "tool_result",
        agent_id="b1",
        agent_name="input-runtime",
        role="BREACH",
        data={"tool_name": "think", "output": '{"recorded": true, "characters": 34}'},
    )
    bus.emit(
        "tool_call",
        agent_id="b1",
        agent_name="input-runtime",
        role="BREACH",
        data={
            "tool_name": "load_skill",
            "arguments": {"skills": ["vulnerabilities/sql_injection"]},
        },
    )
    bus.emit(
        "tool_result",
        agent_id="b1",
        agent_name="input-runtime",
        role="BREACH",
        data={
            "tool_name": "load_skill",
            "output": json.dumps(
                {
                    "success": True,
                    "role": "BREACH",
                    "results": [
                        {
                            "skill": "vulnerabilities/sql_injection",
                            "status": "loaded",
                            "content": "# Huge Skill Markdown\n" + ("x" * 2400),
                        }
                    ],
                }
            ),
        },
    )
    bus.emit(
        "agent_lifecycle",
        agent_id="b1",
        agent_name="input-runtime",
        role="BREACH",
        data={
            "status": "running",
            "skills": ["vulnerabilities/sql_injection"],
            "skills_updated": True,
        },
    )
    bus.close()

    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    replay_events_file(bus.events_path, verbose=True, console=console)
    rendered = buf.getvalue()
    assert "Thinking [BREACH | input-runtime]" in rendered
    assert "Inspecting auth boundary carefully." in rendered
    assert '{"recorded": true' not in rendered
    assert "Loaded 1 skill(s): vulnerabilities/sql_injection (2.4 KB)" in rendered
    assert "# Huge Skill Markdown" not in rendered
    assert rendered.count("◈ running") == 1


def test_renderer_separates_reasoning_headings_and_formats_egress_blocked(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_render_polish"
    bus = MissionEventBus(run_dir, run_id="render-polish")
    bus.emit(
        "reasoning_delta",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
        data={"delta": "**Preparing runtime check**"},
    )
    bus.emit(
        "reasoning_delta",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
        data={"delta": "**Considering follow-up**"},
    )
    bus.emit(
        "tool_call",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
        data={"tool_name": "think", "arguments": {"thought": "Next step"}},
    )
    bus.emit(
        "egress_blocked",
        agent_id="egress-gateway",
        agent_name="Egress Gateway",
        role="EGRESS",
        data={"host": "releases.astral.sh", "port": 443, "reason": "domain_not_in_allowlist"},
    )
    bus.close()

    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    replay_events_file(bus.events_path, verbose=True, console=console)
    rendered = buf.getvalue()
    assert "**Preparing runtime check****Considering follow-up**" not in rendered
    assert "**Preparing runtime check**" in rendered
    assert "**Considering follow-up**" in rendered
    assert "[Egress Blocked] releases.astral.sh:443 (domain_not_in_allowlist)" in rendered
    assert "[Egress Blocked ·" not in rendered


def test_cli_pass3_runtime_and_serve_flags(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from synapse.cli.main import _apply_scan_cli_overrides, _build_parser

    parser = _build_parser()
    scan_args = parser.parse_args(
        [
            "scan",
            str(tmp_path),
            "--exclude-path",
            "/admin/reset",
            "--max-rps",
            "12.5",
            "--child-max-turns",
            "35",
        ]
    )
    cfg = _apply_scan_cli_overrides(Settings(), scan_args)
    assert cfg.runtime.exclude_paths == ["/admin/reset"]
    assert cfg.runtime.max_rps == 12.5
    assert cfg.runtime.child_max_turns == 35

    captured_serve: dict[str, Any] = {}
    monkeypatch.setattr(
        "synapse.cli.main.run_server",
        lambda **kwargs: captured_serve.update(kwargs),
    )
    assert cli_main(["serve", "--host", "0.0.0.0", "--allow-unauthenticated"]) == 0
    assert captured_serve["host"] == "0.0.0.0"
    assert captured_serve["allow_unauthenticated"] is True


def test_cli_resume_parsing_validation_and_param_resolution(tmp_path: Path) -> None:
    import pytest

    from synapse.cli.main import _build_parser, _resolve_resume_launch_params, _validate_scan_args
    from synapse.report.state import ReportState

    parser = _build_parser()
    resumed_args = parser.parse_args(["scan", "--resume", "run-abc"])
    assert resumed_args.resume == "run-abc"
    assert resumed_args.targets == []
    _validate_scan_args(resumed_args, "CORE")

    empty_args = parser.parse_args(["scan"])
    with pytest.raises(ValueError, match="Provide at least one target"):
        _validate_scan_args(empty_args, "CORE")

    both_args = parser.parse_args(["scan", str(tmp_path), "--resume", "run-abc"])
    with pytest.raises(ValueError, match="Do not pass positional targets with --resume"):
        _validate_scan_args(both_args, "CORE")

    run_dir = tmp_path / "run-resume-cfg"
    state = ReportState(run_dir, run_id="run-resume-cfg", scan_mode="deep")
    state.update_resume_config(
        {
            "role": "BREACH",
            "single_agent": True,
            "skills": ["vulnerabilities/sql_injection"],
            "instruction": "Focus on /api/v1",
            "model_name": "gpt-5",
            "is_whitebox": True,
            "max_turns": 42,
            "max_agents": 4,
            "max_concurrency": 2,
            "disable_dedupe": True,
            "runtime": {
                "max_rps": 7.5,
                "exclude_paths": ["/logout"],
            },
        }
    )

    override_args = parser.parse_args(
        [
            "scan",
            "--resume",
            str(run_dir),
            "--model",
            "claude-sonnet-4-5",
            "--max-turns",
            "99",
        ]
    )
    prior, eff_cfg, resolved_role, params = _resolve_resume_launch_params(
        override_args, Settings()
    )
    assert prior.run_id == "run-resume-cfg"
    assert resolved_role == "BREACH"
    assert eff_cfg.runtime.max_rps == 7.5
    assert eff_cfg.runtime.exclude_paths == ["/logout"]
    assert params["single_agent"] is True
    assert params["scan_mode"] == "default"
    assert params["skills"] == ["vulnerabilities/sql_injection"]
    assert params["instruction"] == "Focus on /api/v1"
    assert params["model_name"] == "claude-sonnet-4-5"
    assert params["max_turns"] == 99
    assert params["max_agents"] == 4
    assert params["max_concurrency"] == 2
    assert params["disable_dedupe"] is True

    # Verify --mode CLI flag was stripped and unified defaults apply
    clean_args = parser.parse_args(["scan", str(tmp_path)])
    assert not hasattr(clean_args, "mode")
    default_settings = Settings()
    assert default_settings.runtime.max_agents == 35
    assert default_settings.runtime.child_max_turns == 100


def test_cli_renderer_and_remediation_tables_escape_untrusted_markup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from synapse.cli.remediate import print_remediation_summary, prompt_post_scan_remediation
    from synapse.remediation.pipeline import RemediationResult

    bad = "/rest/order-history[/orders]; [bold]x[/bogus] [red"
    bus = MissionEventBus(tmp_path / "run_markup", run_id="markup")
    bus.emit(
        "tool_call",
        agent_id="breach-01",
        agent_name=f"Hunter {bad}",
        role="BREACH",
        data={"tool_name": "think", "arguments": {"thought": f"probe {bad}"}},
    )
    bus.close()

    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=300)
    replay_events_file(bus.events_path, verbose=True, console=console)
    assert f"[BREACH | Hunter {bad}]" in buf.getvalue()

    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=300)
    result = RemediationResult(
        report_id="vuln-[/x]",
        approved=False,
        decision="withhold",
        diff_sha256="",
        patch_path=None,
        metadata_path=None,
        attempts=[],
        reason=bad,
        scope="",
        reviewer_agent_id=None,
        cost_usd=0.0,
    )
    print_remediation_summary(console, [result])
    rendered = buf.getvalue()
    assert "vuln-[/x]" in rendered
    assert bad[:70] in rendered

    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=300)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "none")
    chosen = prompt_post_scan_remediation(
        console,
        [{"report_id": "vuln-[/x]", "severity": "high", "title": bad, "endpoint": bad}],
    )
    assert chosen == []
    assert buf.getvalue().count(bad) >= 2
