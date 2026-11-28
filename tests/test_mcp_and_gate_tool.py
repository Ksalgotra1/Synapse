"""Tests for ManagedMCPPool, role MCP scoping, submit_gate_verdict, and GATE cutover."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

import pytest
from agents.models.interface import Model, ModelProvider
from agents.tool_context import ToolContext
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputItemDoneEvent,
)

from synapse.agent.factory import build_synapse_agent
from synapse.config.settings import RemediationSettings, RuntimeSettings, Settings
from synapse.remediation.pipeline import _diff_blast_radius_advisory, remediate_finding
from synapse.remediation.prompts import build_gate_prompt
from synapse.remediation.scratch import DiffCaptureResult, ScratchWorkspaceInfo
from synapse.report import ReportState
from synapse.runtime import mcp_loader
from synapse.runtime.mcp_loader import ManagedMCPPool, load_mcp_server_specs
from synapse.server.events import MissionEventBus
from synapse.tools.agents_graph import submit_gate_verdict
from tests.test_remediation_pipeline import _LocalFsSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable
    from pathlib import Path


def _tool_ctx(extra: dict[str, Any], tool_name: str = "submit_gate_verdict") -> ToolContext[Any]:
    return ToolContext(
        context=extra,
        tool_name=tool_name,
        tool_call_id="tc-gate-1",
        tool_arguments="{}",
    )


def test_mcp_loader_parses_env_filters_and_isolates_roles(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    monkeypatch.setenv("MCP_DEMO_KEY", "secret-val")
    cfg_file = tmp_path / "mcp.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "ghidra": {
                        "command": "ghidra-mcp",
                        "args": ["--token", "${MCP_DEMO_KEY}"],
                        "env": {"AUTH": "Bearer ${MCP_DEMO_KEY}"},
                        "allowed_tools": ["decompile_function", "list_functions"],
                        "description": "Ghidra read-only",
                    },
                    "burp": {
                        "transport": "http",
                        "url": "http://127.0.0.1:9999/mcp",
                        "headers": {"Authorization": "Bearer ${MCP_DEMO_KEY}"},
                    },
                    "disabled_srv": {"enabled": False, "command": "noop"},
                }
            }
        ),
        encoding="utf-8",
    )
    cfg = Settings(runtime=RuntimeSettings(mcp_config=str(cfg_file)))
    specs = load_mcp_server_specs(cfg)
    assert [s.name for s in specs] == ["ghidra", "burp"]
    assert specs[0].args == ("--token", "secret-val")
    assert specs[0].env == {"AUTH": "Bearer secret-val"}
    assert specs[0].allowed_tools == ("decompile_function", "list_functions")
    assert specs[1].headers == {"Authorization": "Bearer secret-val"}

    missing_cfg = Settings(runtime=RuntimeSettings(mcp_config=str(tmp_path / "absent.json")))
    with pytest.raises(FileNotFoundError):
        load_mcp_server_specs(missing_cfg)


async def test_managed_mcp_pool_skips_unreachable_and_gates_roles(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    cfg_file = tmp_path / "mcp.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "ok_srv": {"command": "echo", "args": ["ok"], "description": "Healthy MCP"},
                    "dead_srv": {"url": "http://127.0.0.1:1/unreachable", "timeout": 1},
                }
            }
        ),
        encoding="utf-8",
    )

    class _FakeServer:
        def __init__(self, spec_name: str, should_fail: bool) -> None:
            self.name = spec_name
            self.should_fail = should_fail
            self.connected = False
            self.cleaned = False

        async def connect(self) -> None:
            if self.should_fail:
                raise ConnectionError("unreachable")
            self.connected = True

        async def cleanup(self) -> None:
            self.cleaned = True

    created: dict[str, _FakeServer] = {}

    def _fake_instantiate(spec: Any) -> Any:
        srv = _FakeServer(spec.name, should_fail=(spec.name == "dead_srv"))
        created[spec.name] = srv
        return srv

    monkeypatch.setattr(mcp_loader, "_instantiate_mcp_server", _fake_instantiate)
    cfg = Settings(runtime=RuntimeSettings(mcp_config=str(cfg_file)))
    async with ManagedMCPPool.from_settings(cfg) as pool:
        assert pool.connected_names == ["ok_srv"]
        assert len(pool.servers) == 1
        assert "Healthy MCP" in (pool.prompt_notes() or "")
        core_agent = build_synapse_agent(
            name="core",
            role="CORE",
            mcp_servers=pool.servers,
            run_as=None,
        )
        breach_agent = build_synapse_agent(
            name="breach",
            role="BREACH",
            mcp_servers=pool.servers,
            run_as=None,
        )
        mend_agent = build_synapse_agent(
            name="mend",
            role="MEND",
            mcp_servers=pool.servers,
            run_as=None,
        )
        gate_agent = build_synapse_agent(
            name="gate",
            role="GATE",
            mcp_servers=pool.servers,
            run_as=None,
        )
        assert len(core_agent.mcp_servers) == 1
        assert len(breach_agent.mcp_servers) == 1
        assert mend_agent.mcp_servers == []
        assert gate_agent.mcp_servers == []
    assert created["ok_srv"].cleaned is True
    assert created["dead_srv"].cleaned is True


async def test_submit_gate_verdict_tool_validation_and_offline_cutover(tmp_path: Path) -> None:
    state = ReportState(tmp_path / "tool_unit", run_id="r-gv")
    state.add_finding(
        {
            "title": "SQLi",
            "report_type": "vulnerability",
            "severity": "high",
            "description": "SQLi",
            "technical_analysis": "Raw query",
            "impact": "Data leak",
            "remediation_steps": "Parameterize",
            "poc_description": "PoC",
            "poc_script_code": "curl",
        },
        agent_id="breach-1",
        agent_name="BREACH",
        role="BREACH",
    )
    bad_role = json.loads(
        await submit_gate_verdict.on_invoke_tool(
            _tool_ctx({"role": "BREACH", "agent_id": "b1", "agent_name": "BREACH"}),
            json.dumps(
                {
                    "decision": "approve",
                    "diff_sha256": "a" * 64,
                    "reason": "ok",
                }
            ),
        )
    )
    assert bad_role["success"] is False

    gate_bad_ctx = {
        "role": "GATE",
        "agent_id": "g1",
        "agent_name": "GATE",
        "report_id": "vuln-0001",
    }
    bad_sha = json.loads(
        await submit_gate_verdict.on_invoke_tool(
            _tool_ctx(gate_bad_ctx),
            json.dumps(
                {
                    "decision": "approve",
                    "diff_sha256": "",
                    "reason": "looks good",
                }
            ),
        )
    )
    assert bad_sha["success"] is False

    ok_ctx: dict[str, Any] = {
        "role": "GATE",
        "agent_id": "g1",
        "agent_name": "GATE",
        "report_state": state,
        "report_id": "vuln-0001",
        "auto_record_gate_verdict": True,
    }
    good = json.loads(
        await submit_gate_verdict.on_invoke_tool(
            _tool_ctx(ok_ctx),
            json.dumps(
                {
                    "decision": "approve",
                    "diff_sha256": "b" * 64,
                    "reason": "Checked diff and callers.",
                    "scope": "db.py:12",
                }
            ),
        )
    )
    assert good["success"] is True
    assert ok_ctx["_gate_verdict"]["decision"] == "approve"
    assert state.get_gate_verdict("vuln-0001") is not None


async def test_remediate_finding_uses_typed_verdict_offline_phase_and_blast_advisory(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "workspace"
    scratch_root = tmp_path / "scratch"
    run_dir = tmp_path / "run"
    repo = ws_root / "app"
    repo.mkdir(parents=True)
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    (repo / "app.py").write_text("def load(x):\n    return x\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )

    bus = MissionEventBus(run_dir, run_id="r-rem")
    state = ReportState(
        run_dir,
        run_id="r-rem",
        event_bus=bus,
        workspace_mounts=[{"workspace_subdir": "app", "host_source_path": str(repo)}],
    )
    state.add_finding(
        {
            "title": "Missing owner check",
            "report_type": "vulnerability",
            "severity": "high",
            "description": "IDOR",
            "technical_analysis": "No check",
            "impact": "Unauthorized read",
            "remediation_steps": "Check owner",
            "poc_description": "GET /item/2",
            "poc_script_code": "curl",
            "code_locations": [{"file": "app.py", "start_line": 1, "end_line": 2}],
        },
        agent_id="breach-1",
        agent_name="BREACH",
        role="BREACH",
    )
    sandbox = _LocalFsSandboxSession(ws_root, scratch_root)
    observed_modes: list[str] = []

    class _FakeEgressClient:
        @asynccontextmanager
        async def phase_policy(self, temporary_policy: Any) -> AsyncIterator[None]:
            observed_modes.append(temporary_policy.mode)
            yield

        async def drain_blocked(self) -> list[dict[str, Any]]:
            return [{"host": "exfil.attacker", "port": 443, "reason": "offline_mode"}]

    def _tool_turn(call_id: str, name: str, args: dict[str, Any]) -> list[Any]:
        item = ResponseFunctionToolCall(
            id=f"fc_{call_id}",
            call_id=call_id,
            type="function_call",
            name=name,
            arguments=json.dumps(args),
            status="completed",
        )
        resp = Response.model_construct(
            id=f"r_{call_id}",
            created_at=1.0,
            model="gpt-5",
            object="response",
            output=[item],
            parallel_tool_calls=False,
            tool_choice="auto",
            tools=[],
            status="completed",
        )
        return [
            ResponseOutputItemDoneEvent(
                type="response.output_item.done",
                item=item,
                output_index=0,
                sequence_number=0,
            ),
            ResponseCompletedEvent(type="response.completed", response=resp, sequence_number=1),
        ]

    class _RemModel(Model):
        def __init__(self) -> None:
            self.turns: dict[str, int] = {}

        async def get_response(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

        async def stream_response(
            self,
            system_instructions: str | None,
            input: Any,  # noqa: A002
            *args: Any,
            **kwargs: Any,
        ) -> AsyncIterator[Any]:
            m = re.search(r"- Agent Name:\s*(.+)", system_instructions or "")
            name = m.group(1).strip() if m else "unknown"
            t = self.turns.get(name, 0) + 1
            self.turns[name] = t
            if name.startswith("MEND"):
                if t == 1:
                    evs = _tool_turn(
                        "m1",
                        "exec_command",
                        {
                            "cmd": (
                                "python3 -c \"p='/tmp/synapse-scratch/vuln-0001/app.py'; "
                                "open(p, 'w').write("
                                "'def load(x, owner):\\n    return owner(x)\\n')\""
                            )
                        },
                    )
                elif t == 2:
                    evs = _tool_turn(
                        "m_chk",
                        "record_mend_checks",
                        {
                            "checks": [
                                {
                                    "kind": "test",
                                    "command": "python3 -c 'print(\"OK\")'",
                                    "description": "smoke verify",
                                }
                            ]
                        },
                    )
                else:
                    evs = _tool_turn(
                        "m2",
                        "agent_finish",
                        {
                            "summary": (
                                "Fixed owner check.\n"
                                "## Proposed fix_pr_body\nEnforce owner check."
                            ),
                            "pr_title": "fix(security): enforce owner check in load",
                            "pr_body": "## Summary\nEnforce owner check before loading resource.",
                            "findings_count": 1,
                        },
                    )
            else:
                sha_m = re.search(r"Authoritative diff_sha256:\s*([0-9a-f]{64})", str(input))
                assert sha_m is not None
                evs = _tool_turn(
                    "g1",
                    "submit_gate_verdict",
                    {
                        "decision": "approve",
                        "diff_sha256": sha_m.group(1),
                        "reason": "Typed GATE approval verified.",
                        "scope": "app.py",
                    },
                )
            for ev in evs:
                yield ev

    class _Provider(ModelProvider):
        def __init__(self, handler: Callable[[], Model]) -> None:
            self._m = handler()

        def get_model(self, _model_name: str | None) -> Model:
            return self._m

    try:
        res = await remediate_finding(
            "vuln-0001",
            report_state=state,
            session_bundle={
                "session": sandbox,
                "caido_client": None,
                "egress_client": _FakeEgressClient(),
            },
            settings=Settings(remediation=RemediationSettings(max_gate_retries=0)),
            event_bus=bus,
            provider=_Provider(_RemModel),
        )
    finally:
        bus.close()

    assert res.approved is True
    assert observed_modes == ["offline", "offline"]
    events = bus.replay_since(0)
    assert any(ev.type == "egress_blocked" and ev.role == "GATE" for ev in events)

    # Verify blast-radius advisory fires above threshold (>8 files or >300 diff lines)
    wide_capture = DiffCaptureResult(
        diff_bytes=b"",
        unified_diff="\n".join(f"+added line {i}" for i in range(305)),
        diff_sha256=hashlib.sha256(b"wide").hexdigest(),
        changed_files=[f"f{i}.py" for i in range(9)],
        untracked_files=[],
        tag_intact=True,
        workspace_dirty_delta=[],
    )
    advisory = _diff_blast_radius_advisory(wide_capture)
    assert advisory is not None
    assert "9 files modified" in advisory
    assert "305 diff lines changed" in advisory
    gate_prompt = build_gate_prompt(
        {"report_id": "vuln-0001"},
        ScratchWorkspaceInfo(
            report_id="vuln-0001",
            workspace_subdir="app",
            workspace_dir="/workspace/app",
            scratch_dir="/tmp/synapse-scratch/vuln-0001",
            is_git_repo=True,
            base_commit="0" * 40,
            host_head_commit="0" * 40,
            base_is_dirty=False,
            workspace_baseline_status="",
        ),
        "mend summary",
        wide_capture,
        advisory=advisory,
    )
    assert "<diff_advisory>" in gate_prompt
    assert "BLAST-RADIUS ADVISORY" in gate_prompt


@pytest.mark.asyncio
async def test_submit_gate_verdict_persists_withhold_category() -> None:
    inner: dict[str, Any] = {
        "agent_id": "gate-vuln-0001",
        "agent_name": "GATE",
        "role": "GATE",
        "report_id": "vuln-0001",
    }
    ctx = _tool_ctx(inner)
    raw = await submit_gate_verdict.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "decision": "withhold",
                "diff_sha256": "a" * 64,
                "reason": "PR body left HTML comment stub.",
                "scope": "pr_body only",
                "withhold_category": "pr_only",
            }
        ),
    )
    payload = json.loads(raw)
    assert payload["success"] is True
    assert payload["verdict"]["decision"] == "withhold"
    assert payload["verdict"]["withhold_category"] == "pr_only"
    assert inner["_gate_verdict"]["withhold_category"] == "pr_only"
