"""Tests for UsageBudgetHooks, pause/resume/budget endpoints, salvage, and stream resilience."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx
import litellm
from agents import RunContextWrapper
from agents.models.interface import Model, ModelProvider
from agents.tool_context import ToolContext
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputItemDoneEvent,
    ResponseOutputMessage,
    ResponseOutputRefusal,
    ResponseUsage,
)
from openai.types.responses.response_usage import InputTokensDetails, OutputTokensDetails

from synapse.agent.factory import _configure_shell_tools, build_synapse_agent
from synapse.config.models import DEFAULT_MODEL_RETRY, is_responses_api_model
from synapse.config.settings import LlmSettings, Settings
from synapse.core.agents import AgentCoordinator
from synapse.core.execution import AgentRunContext, _salvage_stream_to_session, run_agent_loop
from synapse.core.hooks import (
    BudgetExceededError,
    BudgetPausedError,
    MissionBudgetController,
    SubagentBudgetReservedError,
    UsageBudgetHooks,
)
from synapse.core.inputs import make_model_settings
from synapse.core.sessions import create_agent_session
from synapse.llm.request_log import TokenCostLedger
from synapse.report.state import ReportState
from synapse.server.app import create_app
from synapse.server.events import MissionEventBus
from synapse.server.manager import MissionManager
from synapse.tools.agents_graph import finish_scan, stop_agent
from synapse.tools.blackboard import CoverageStore
from synapse.tools.reporting import create_vulnerability_report, list_reports
from tests.test_remediation_pipeline import _LocalFsSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable
    from pathlib import Path


def _completed_event(
    *,
    output: list[Any],
    input_tokens: int = 100,
    output_tokens: int = 50,
    resp_id: str = "resp-1",
) -> ResponseCompletedEvent:
    resp = Response.model_construct(
        id=resp_id,
        created_at=1.0,
        model="gpt-5",
        object="response",
        output=output,
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
        status="completed",
        usage=ResponseUsage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
            input_tokens_details=InputTokensDetails.model_validate(
                {"cached_tokens": 0, "cache_write_tokens": 0}
            ),
            output_tokens_details=OutputTokensDetails(reasoning_tokens=0),
        ),
    )
    return ResponseCompletedEvent(type="response.completed", response=resp, sequence_number=99)


def _tool_call_events(name: str, args: dict[str, Any], *, call_id: str = "call_1") -> list[Any]:
    item = ResponseFunctionToolCall(
        id=f"fc_{call_id}",
        call_id=call_id,
        type="function_call",
        name=name,
        arguments=json.dumps(args),
        status="completed",
    )
    return [
        ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=item,
            output_index=0,
            sequence_number=1,
        ),
        _completed_event(output=[item], resp_id=f"resp_{call_id}"),
    ]


class _ScriptedModel(Model):
    def __init__(self, handler: Callable[[int, Any], Any]) -> None:
        self._handler = handler
        self._calls = 0

    async def get_response(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def stream_response(
        self,
        system_instructions: str | None,
        input: Any,  # noqa: A002
        *args: Any,
        **kwargs: Any,
    ) -> AsyncIterator[Any]:
        self._calls += 1
        out = self._handler(self._calls, input)
        if isinstance(out, BaseException):
            raise out
        for ev in out:
            if isinstance(ev, BaseException):
                raise ev
            yield ev


class _StaticProvider(ModelProvider):
    def __init__(self, model: Model) -> None:
        self._model = model

    def get_model(self, _model_name: str | None) -> Model:
        return self._model


async def test_usage_budget_hooks_stop_subagent_reserve_pause_and_soft_turns(
    tmp_path: Path,
) -> None:
    bus = MissionEventBus(tmp_path, run_id="r-hooks")
    ledger = TokenCostLedger(LlmSettings(input_cost_per_mtok=2.0))
    ctrl = MissionBudgetController(max_budget_usd=1.0, budget_policy="stop")
    hooks = UsageBudgetHooks(ctrl, max_turns=10, soft_turn_limit=10)
    agent = build_synapse_agent(name="root", role="CORE", run_as=None)
    hook_state: dict[str, Any] = {}
    root_ctx: dict[str, Any] = {
        "agent_id": "core-root",
        "agent_name": "SYNAPSE Core",
        "role": "CORE",
        "ledger": ledger,
        "budget_controller": ctrl,
        "event_bus": bus,
        "is_root": True,
        "soft_turn_limit": 10,
        "_hook_state": hook_state,
    }
    wrapper = RunContextWrapper(context=root_ctx)

    # $0.72 -> NOTICE (70% band), injected once per band
    ledger.record(model="gpt-5", input_tokens=360_000)
    items_1: list[Any] = []
    await hooks.on_llm_start(wrapper, agent, None, items_1)
    assert any("NOTICE" in str(m.get("content")) for m in items_1)

    items_1b: list[Any] = []
    await hooks.on_llm_start(wrapper, agent, None, items_1b)
    assert not any("budget usage" in str(m.get("content")) for m in items_1b)

    # $0.86 -> URGENT (85% band)
    ledger.record(model="gpt-5", input_tokens=70_000)
    items_2: list[Any] = []
    await hooks.on_llm_start(wrapper, agent, None, items_2)
    assert any("URGENT" in str(m.get("content")) for m in items_2)

    # Subagent crosses 90% reserve -> SubagentBudgetReservedError
    ledger.record(model="gpt-5", input_tokens=25_000)  # total $0.91
    sub_ctx = {
        **root_ctx,
        "agent_id": "breach-1",
        "role": "BREACH",
        "is_root": False,
        "_hook_state": {},
    }
    try:
        await hooks.on_llm_start(RunContextWrapper(context=sub_ctx), agent, None, [])
        raise AssertionError("Expected SubagentBudgetReservedError")
    except SubagentBudgetReservedError:
        pass

    # Root still gets 95% CRITICAL warning before 100% BudgetExceededError
    ledger.record(model="gpt-5", input_tokens=20_000)  # total $0.95
    items_3: list[Any] = []
    await hooks.on_llm_start(wrapper, agent, None, items_3)
    assert any("CRITICAL" in str(m.get("content")) for m in items_3)

    # Soft turn limit warning at turn 7/10 (turns 1..4 already ran -> advance 3 more)
    await hooks.on_llm_start(wrapper, agent, None, [])
    await hooks.on_llm_start(wrapper, agent, None, [])
    turn7_items: list[Any] = []
    await hooks.on_llm_start(wrapper, agent, None, turn7_items)
    assert any("Soft turn budget: 7/10" in str(m.get("content")) for m in turn7_items)

    # Reaching $1.00 -> BudgetExceededError
    ledger.record(model="gpt-5", input_tokens=25_000)  # $1.00
    try:
        await hooks.on_llm_start(wrapper, agent, None, [])
        raise AssertionError("Expected BudgetExceededError")
    except BudgetExceededError:
        pass

    # Pause policy never leaks budget info into prompts and raises BudgetPausedError silently
    pause_ctrl = MissionBudgetController(max_budget_usd=0.50, budget_policy="pause")
    pause_hooks = UsageBudgetHooks(pause_ctrl, max_turns=20)
    pause_ctx = {**root_ctx, "budget_controller": pause_ctrl, "_hook_state": {}}
    pause_items: list[Any] = []
    try:
        wrapper_p = RunContextWrapper(context=pause_ctx)
        await pause_hooks.on_llm_start(wrapper_p, agent, None, pause_items)
        raise AssertionError("Expected BudgetPausedError")
    except BudgetPausedError as paused:
        assert paused.operator_pause is False
    assert pause_items == []
    bus.close()


async def test_pause_resume_parks_and_completes_agent_loop(tmp_path: Path) -> None:
    bus = MissionEventBus(tmp_path, run_id="r-pause")
    llm_cfg = LlmSettings(input_cost_per_mtok=2.0)
    ledger = TokenCostLedger(llm_cfg)
    ctrl = MissionBudgetController(max_budget_usd=0.50, budget_policy="pause")
    session = create_agent_session(tmp_path, "breach-pause")
    agent = build_synapse_agent(name="breach-pause", role="BREACH", run_as=None)

    def _turn(call_num: int, _inp: Any) -> list[Any]:
        if call_num == 1:
            # First call spends $0.60 (> $0.50 limit), so turn 2 parks in on_llm_start.
            return [
                ResponseOutputItemDoneEvent(
                    type="response.output_item.done",
                    item=ResponseFunctionToolCall(
                        id="fc_think",
                        call_id="c_think",
                        type="function_call",
                        name="think",
                        arguments=json.dumps({"thought": "checking target"}),
                        status="completed",
                    ),
                    output_index=0,
                    sequence_number=1,
                ),
                _completed_event(
                    output=[],
                    input_tokens=300_000,
                    output_tokens=0,
                    resp_id="resp-pause-1",
                ),
            ]
        return _tool_call_events(
            "agent_finish",
            {"summary": "Resumed cleanly after budget increase", "findings_count": 0},
            call_id="c_done",
        )

    ctx = AgentRunContext(
        run_id="r-pause",
        run_dir=tmp_path,
        agent_id="breach-pause",
        agent_name="breach-pause",
        role="BREACH",
        event_bus=bus,
        ledger=ledger,
        settings=Settings(llm=llm_cfg),
        budget_controller=ctrl,
    )

    async def _unpause_when_parked() -> None:
        for _ in range(100):
            if ctrl.paused:
                break
            await asyncio.sleep(0.01)
        assert ctrl.paused is True
        ctrl.resume(max_budget_usd=2.0)

    resumer = asyncio.create_task(_unpause_when_parked())
    sandbox = _LocalFsSandboxSession(tmp_path / "ws_pause", tmp_path / "sc_pause")
    result = await run_agent_loop(
        agent=agent,
        run_ctx=ctx,
        initial_input="Start pause/resume test.",
        session_bundle={"session": sandbox},
        sqlite_session=session,
        provider=_StaticProvider(_ScriptedModel(_turn)),
        max_turns=6,
    )
    await resumer
    bus.close()
    assert result.status == "completed"
    events = bus.replay_since(0)
    assert any(ev.type == "budget_status" and ev.data.get("stage") == "PAUSED" for ev in events)


async def test_salvage_refusal_image_stripping_and_shutdown_race(tmp_path: Path) -> None:
    # 1. _salvage_stream_to_session preserves completed items and drops dangling call + reasoning.
    salvage_sess = create_agent_session(tmp_path / "salv", "a1")
    fake_stream = type(
        "_FakeStream",
        (),
        {
            "to_input_list": staticmethod(
                lambda: [
                    {"role": "user", "content": "probe"},
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "ok"}],
                    },
                    {"type": "reasoning", "id": "r1", "summary": []},
                    {
                        "type": "function_call",
                        "call_id": "dangling-call",
                        "name": "think",
                        "arguments": "{}",
                    },
                ]
            )
        },
    )()
    await _salvage_stream_to_session(salvage_sess, [], fake_stream, "a1")
    saved = await salvage_sess.get_items()
    assert len(saved) == 2
    assert not any(isinstance(x, dict) and x.get("call_id") == "dangling-call" for x in saved)

    # 2. HTTP-200 structured refusal triggers neutral rewrite & succeeds on retry.
    bus = MissionEventBus(tmp_path / "refusal", run_id="r-refusal")
    agent = build_synapse_agent(name="breach-ref", role="BREACH", run_as=None)
    sess = create_agent_session(tmp_path / "refusal", "b1")
    seen_inputs: list[Any] = []

    def _refusal_then_finish(call_num: int, inp: Any) -> list[Any]:
        seen_inputs.append(inp)
        if call_num == 1:
            refusal_msg = ResponseOutputMessage(
                id="msg_ref",
                type="message",
                role="assistant",
                status="completed",
                content=[ResponseOutputRefusal(type="refusal", refusal="Safety policy trigger")],
            )
            return [_completed_event(output=[refusal_msg], resp_id="resp-ref")]
        return _tool_call_events(
            "agent_finish",
            {"summary": "Recovered from refusal", "findings_count": 0},
            call_id="c_ref_ok",
        )

    sandbox_ref = _LocalFsSandboxSession(tmp_path / "ws_ref", tmp_path / "sc_ref")
    res_ref = await run_agent_loop(
        agent=agent,
        run_ctx=AgentRunContext(
            run_id="r-refusal",
            run_dir=tmp_path / "refusal",
            agent_id="b1",
            agent_name="breach-ref",
            role="BREACH",
            event_bus=bus,
            ledger=TokenCostLedger(),
            settings=Settings(),
        ),
        initial_input="Test exploit payload",
        session_bundle={"session": sandbox_ref},
        sqlite_session=sess,
        provider=_StaticProvider(_ScriptedModel(_refusal_then_finish)),
        max_turns=4,
    )
    assert res_ref.status == "completed"
    assert len(seen_inputs) == 2

    # 3. HTTP-400 image rejection strips SQLite images and retries cleanly.
    img_sess = create_agent_session(tmp_path / "img", "b2")
    await img_sess.add_items(
        [
            {
                "role": "user",
                "content": [
                    {"type": "input_text", "text": "screenshot"},
                    {"type": "input_image", "image_url": "data:image/png;base64,AAAA"},
                ],
            }
        ]
    )

    class _ImgRejectError(Exception):
        status_code = 400

    def _img_err_then_finish(call_num: int, _inp: Any) -> Any:
        if call_num == 1:
            return _ImgRejectError("Model does not support image_url inputs")
        return _tool_call_events(
            "agent_finish",
            {"summary": "Image stripped retry succeeded", "findings_count": 0},
            call_id="c_img_ok",
        )

    img_ctx = AgentRunContext(
        run_id="r-img",
        run_dir=tmp_path / "img",
        agent_id="b2",
        agent_name="breach-img",
        role="BREACH",
        event_bus=bus,
        ledger=TokenCostLedger(),
        settings=Settings(),
    )
    res_img = await run_agent_loop(
        agent=agent,
        run_ctx=img_ctx,
        initial_input="Analyze UI",
        session_bundle={"session": sandbox_ref},
        sqlite_session=img_sess,
        provider=_StaticProvider(_ScriptedModel(_img_err_then_finish)),
        max_turns=4,
    )
    assert res_img.status == "completed"
    assert img_ctx.supports_images is False
    scrubbed_items = await img_sess.get_items()
    assert "input_image" not in json.dumps(scrubbed_items)

    # 4. LiteLLM "after shutdown" RuntimeError on stream teardown does not crash run_agent_loop.
    class _ShutdownStreamModel(Model):
        async def get_response(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            for ev in _tool_call_events(
                "agent_finish",
                {"summary": "Completed before executor shutdown", "findings_count": 0},
                call_id="c_shut",
            ):
                yield ev
            raise RuntimeError("cannot schedule new futures after shutdown")

    res_shut = await run_agent_loop(
        agent=agent,
        run_ctx=AgentRunContext(
            run_id="r-shut",
            run_dir=tmp_path / "shut",
            agent_id="b3",
            agent_name="breach-shut",
            role="BREACH",
            event_bus=bus,
            ledger=TokenCostLedger(),
            settings=Settings(),
        ),
        initial_input="Finish despite shutdown",
        session_bundle={"session": sandbox_ref},
        sqlite_session=create_agent_session(tmp_path / "shut", "b3"),
        provider=_StaticProvider(_ShutdownStreamModel()),
        max_turns=4,
    )
    assert res_shut.status == "completed"
    bus.close()


def test_catalog_api_type_routing_and_default_model_retry(monkeypatch: Any) -> None:
    fake_cost = {
        "gpt-resp-only": {"supported_endpoints": ["/v1/responses"]},
        "gpt-chat-only": {"supported_endpoints": ["/v1/chat/completions"]},
    }
    monkeypatch.setattr(litellm, "model_cost", fake_cost)
    cfg = Settings(llm=LlmSettings(api_type=None))
    assert is_responses_api_model("gpt-resp-only", cfg) is True
    assert is_responses_api_model("gpt-chat-only", cfg) is False

    ms = make_model_settings(cfg, role="BREACH", model_name="gpt-resp-only")
    assert ms.retry is DEFAULT_MODEL_RETRY


async def test_fastapi_pause_resume_and_budget_endpoints(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("print('hi')\n", encoding="utf-8")
    runs_root = tmp_path / "runs"

    @dataclass
    class _DummySession:
        def supports_pty(self) -> bool:
            return False

    gate_hold = asyncio.Event()

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "session": _LocalFsSandboxSession(
                tmp_path / f"ws-{scan_id}",
                tmp_path / f"sc-{scan_id}",
            ),
            "caido_client": None,
            "host_caido_url": None,
        }

    async def _clean(scan_id: str) -> None:
        return None

    class _TwoTurnModel(Model):
        def __init__(self) -> None:
            self.calls = 0

        async def get_response(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            self.calls += 1
            if self.calls == 1:
                for ev in _tool_call_events("think", {"thought": "step 1"}, call_id="c1"):
                    yield ev
                await gate_hold.wait()
                return
            for ev in _tool_call_events(
                "finish_scan",
                {"executive_summary": "Done after resume"},
                call_id="c2",
            ):
                yield ev

    mgr = MissionManager(
        settings=Settings(),
        runs_root=runs_root,
        provider=_StaticProvider(_TwoTurnModel()),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(manager=mgr, runs_root=runs_root)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/missions",
            json={"targets": [str(repo)], "single_agent": False, "max_budget_usd": 5.0},
        )
        assert resp.status_code == 201
        mid = resp.json()["mission_id"]

        b_get = await client.get(f"/api/missions/{mid}/budget")
        assert b_get.status_code == 200
        assert b_get.json()["max_budget_usd"] == 5.0
        assert b_get.json()["paused"] is False

        p_res = await client.post(f"/api/missions/{mid}/pause")
        assert p_res.status_code == 200
        assert p_res.json()["paused"] is True

        gate_hold.set()
        b_upd = await client.post(
            f"/api/missions/{mid}/budget",
            json={"max_budget_usd": 10.0, "auto_resume": False},
        )
        assert b_upd.status_code == 200
        assert b_upd.json()["max_budget_usd"] == 10.0
        assert b_upd.json()["paused"] is True

        r_res = await client.post(f"/api/missions/{mid}/resume", json={"max_budget_usd": 12.0})
        assert r_res.status_code == 200
        assert r_res.json()["paused"] is False
        assert r_res.json()["max_budget_usd"] == 12.0

        for _ in range(80):
            detail = (await client.get(f"/api/missions/{mid}")).json()
            if detail["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        assert detail["status"] == "completed"


async def test_coordinator_reserve_guard_stop_snapshot_and_finish_scan_reconcile(
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run_reconcile"
    report_state = ReportState(run_dir, run_id="run-reconcile")
    coverage_store = CoverageStore(run_dir)
    ledger = TokenCostLedger(LlmSettings(input_cost_per_mtok=2.0))
    ctrl = MissionBudgetController(max_budget_usd=5.0, budget_policy="stop")

    coord = AgentCoordinator(
        run_id="run-reconcile",
        run_dir=run_dir,
        settings=Settings(),
        report_state=report_state,
        coverage_store=coverage_store,
        ledger=ledger,
        budget_controller=ctrl,
        session_bundle={"session": _LocalFsSandboxSession(tmp_path / "ws", tmp_path / "sc")},
    )
    root_sess = create_agent_session(run_dir, "core-root")
    coord.register_root(
        agent_id="core-root",
        name="SYNAPSE Core",
        role="CORE",
        task="Orchestrate",
        session=root_sess,
    )

    core_ctx_map = {
        "agent_id": "core-root",
        "agent_name": "SYNAPSE Core",
        "role": "CORE",
        "coordinator": coord,
        "report_state": report_state,
        "coverage_store": coverage_store,
    }

    # Simulate CORE checking reports while none are filed yet.
    initial_reports = json.loads(
        await list_reports.on_invoke_tool(
            ToolContext(
                context=core_ctx_map,
                tool_name="list_reports",
                tool_call_id="c_lr_1",
                tool_arguments="{}",
            ),
            "{}",
        )
    )
    assert initial_reports["count"] == 0

    # Spawn one child while under reserve, then push spend past 90% ($4.50).
    child = await coord.spawn_child(parent_id="core-root", name="worker-1", task="Check")
    ledger.record(model="gpt-5", input_tokens=2_300_000, cached_input_tokens=0, output_tokens=0)

    try:
        await coord.spawn_child(parent_id="core-root", name="worker-2", task="Too late")
        raise AssertionError("Expected spawn_child to reject past 90% budget reserve")
    except RuntimeError as exc:
        assert "90%" in str(exc)
        assert "worker-2" in str(exc)

    # File a finding on behalf of a child after CORE's earlier list_reports() call.
    finding_payload = json.dumps(
        {
            "title": "Public debug passwords",
            "description": "Plaintext creds exposed",
            "impact": "Account takeover",
            "target": "http://127.0.0.1:5000",
            "technical_analysis": "No auth check on debug route.",
            "poc_description": "GET /_debug",
            "poc_script_code": "curl http://127.0.0.1:5000/_debug",
            "remediation_steps": "Remove route",
            "cvss_breakdown": {
                "attack_vector": "N",
                "attack_complexity": "L",
                "privileges_required": "N",
                "user_interaction": "N",
                "scope": "U",
                "confidentiality": "H",
                "integrity": "N",
                "availability": "N",
            },
            "counterevidence": "Tested authenticated vs unauthenticated.",
            "confidence": "high",
            "confidence_rationale": "Direct credential disclosure.",
            "severity_change_conditions": "N/A",
        }
    )
    filed = json.loads(
        await create_vulnerability_report.on_invoke_tool(
            ToolContext(
                context={
                    "agent_id": child.agent_id,
                    "agent_name": child.name,
                    "role": "BREACH",
                    "report_state": report_state,
                },
                tool_name="create_vulnerability_report",
                tool_call_id="c_rep_1",
                tool_arguments=finding_payload,
            ),
            finding_payload,
        )
    )
    assert filed["report_id"] == "vuln-0001"

    # stop_agent returns current ledger snapshot so parent immediately sees filed findings.
    stop_args = json.dumps({"agent_id": child.agent_id, "reason": "Budget closeout"})
    stop_res = json.loads(
        await stop_agent.on_invoke_tool(
            ToolContext(
                context=core_ctx_map,
                tool_name="stop_agent",
                tool_call_id="c_stop_1",
                tool_arguments=stop_args,
            ),
            stop_args,
        )
    )
    assert stop_res["success"] is True
    assert stop_res["findings_count"] == 1
    assert stop_res["report_ids"] == ["vuln-0001"]

    # Calling finish_scan before refreshing list_reports() catches stale snapshot once.
    stale_args = json.dumps({"executive_summary": "No findings."})
    stale_fin = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=core_ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_fin_1",
                tool_arguments=stale_args,
            ),
            stale_args,
        )
    )
    assert stale_fin["success"] is False
    assert "vuln-0001" in stale_fin["error"]

    refreshed = json.loads(
        await list_reports.on_invoke_tool(
            ToolContext(
                context=core_ctx_map,
                tool_name="list_reports",
                tool_call_id="c_lr_2",
                tool_arguments="{}",
            ),
            "{}",
        )
    )
    assert refreshed["count"] == 1

    ok_args = json.dumps({"executive_summary": "Verified 1 HIGH finding."})
    ok_fin = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=core_ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_fin_2",
                tool_arguments=ok_args,
            ),
            ok_args,
        )
    )
    assert ok_fin["success"] is True
    assert ok_fin["findings_count"] == 1
    assert ok_fin["report_ids"] == ["vuln-0001"]

    wakeup_txt = AgentCoordinator.format_wakeup_prompt(
        {
            "timed_out": False,
            "messages": [],
            "agents": [],
            "findings": [{"report_id": "vuln-0001", "severity": "high", "title": "Debug leak"}],
        }
    )
    assert "Filed Findings (1): vuln-0001 [HIGH] Debug leak" in wakeup_txt
    root_sess.close()


def test_make_model_settings_reasoning_summary_config() -> None:
    default_ms = make_model_settings(Settings(), model_name="gpt-5")
    assert default_ms.reasoning is not None
    assert default_ms.reasoning.summary == "detailed"

    concise_cfg = Settings(llm=LlmSettings(model="gpt-5", reasoning_summary="concise"))
    concise_ms = make_model_settings(concise_cfg, model_name="gpt-5")
    assert concise_ms.reasoning is not None
    assert concise_ms.reasoning.summary == "concise"


async def test_configure_shell_tools_rewrites_abs_workdir_and_catches_value_error(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from agents import FunctionTool

    seen_payloads: list[dict[str, Any]] = []
    raise_value_error = False

    async def _fake_exec(_ctx: Any, raw: str) -> str:
        seen_payloads.append(json.loads(raw))
        if raise_value_error:
            raise ValueError("manifest path must be relative: rel-bad")
        return "Process exited with code 0\nOutput:\nok"

    exec_tool = FunctionTool(
        name="exec_command",
        description="exec",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=_fake_exec,
        strict_json_schema=False,
    )
    toolset = SimpleNamespace(exec_command=exec_tool, write_stdin=None)
    _configure_shell_tools(toolset, context_settings=Settings().context)  # type: ignore[arg-type]

    res1 = await exec_tool.on_invoke_tool(
        ToolContext(
            context={},
            tool_name="exec_command",
            tool_call_id="c-abs-wd",
            tool_arguments="{}",
        ),
        json.dumps({"cmd": "pytest -q", "workdir": "/tmp/vampi-reset test"}),
    )
    assert "ok" in res1
    assert "workdir" not in seen_payloads[0]
    assert seen_payloads[0]["cmd"] == "cd '/tmp/vampi-reset test' && pytest -q"

    raise_value_error = True
    res2 = await exec_tool.on_invoke_tool(
        ToolContext(
            context={},
            tool_name="exec_command",
            tool_call_id="c-val-err",
            tool_arguments="{}",
        ),
        json.dumps({"cmd": "pwd", "workdir": "bad/rel"}),
    )
    assert res2 == "exec_command error: manifest path must be relative: rel-bad"


async def test_emit_stopped_on_cancel_and_turn_clock_reset(tmp_path: Path) -> None:
    import time as _time
    from types import SimpleNamespace

    from agents import RawResponsesStreamEvent, RunItemStreamEvent
    from agents.items import ToolCallOutputItem

    from synapse.core.execution import _drain_stream_events, _emit_stopped_on_cancel

    run_dir = tmp_path / "cancel_metrics"
    bus = MissionEventBus(run_dir, run_id="r-cancel")
    ctx = AgentRunContext(
        run_id="r-cancel",
        run_dir=run_dir,
        agent_id="b-cancel",
        agent_name="BREACH Cancel",
        role="BREACH",
        event_bus=bus,
        ledger=TokenCostLedger(),
        settings=Settings(),
    )
    ctx._agent_requests = 3
    ctx._agent_cost_usd = 0.42
    _emit_stopped_on_cancel(ctx)
    bus.close()

    events = [ev for ev in bus.replay_since(0) if ev.type == "agent_lifecycle"]
    assert events[-1].data["status"] == "stopped"
    assert events[-1].data["requests"] == 3
    assert abs(float(events[-1].data["cost_usd"]) - 0.42) < 1e-9

    # _drain_stream_events resets turn_clock on response.created and tool_output completion.
    t0 = _time.monotonic() - 25.0
    clock = [t0]

    class _DummyAgent:
        pass

    dummy_agent = _DummyAgent()

    class _FakeStreamRes:
        async def stream_events(self) -> AsyncIterator[Any]:
            yield RawResponsesStreamEvent(data=SimpleNamespace(type="response.created"))  # type: ignore[arg-type]
            yield RunItemStreamEvent(
                name="tool_output",
                item=ToolCallOutputItem(
                    agent=dummy_agent,  # type: ignore[arg-type]
                    raw_item={"type": "function_call_output", "call_id": "c1", "output": "ok"},  # type: ignore[arg-type]
                    output="ok",
                ),
            )

    await _drain_stream_events(
        _FakeStreamRes(),
        run_ctx=ctx,
        model_name="gpt-5",
        call_id_to_name={"c1": "think"},
        turn_clock=clock,
    )
    assert clock[0] > t0 + 10.0


async def test_wakeup_telemetry_pause_isolation_and_finish_scan_coverage_advisory(
    tmp_path: Path,
) -> None:
    from synapse.core.execution import _PERSISTENT_TOOL_CTX_KEYS
    from synapse.tools.agents_graph import wait_for_agents

    assert "_finish_gap_watermark" in _PERSISTENT_TOOL_CTX_KEYS
    assert "_finish_advisory_fired_reasons" in _PERSISTENT_TOOL_CTX_KEYS
    wait_props = wait_for_agents.params_json_schema["properties"]
    assert wait_props["timeout_seconds"]["default"] == 300

    run_dir = tmp_path / "run_telemetry"
    cov = CoverageStore(run_dir)
    for i in range(3):
        cov.record(
            surface=f"/api/surface_{i}",
            outcome="needs_follow_up",
            evidence="Pending probe",
            category="authorization",
            agent_id="breach-1",
            agent_name="B1",
            role="BREACH",
        )

    ledger = TokenCostLedger(LlmSettings(input_cost_per_mtok=2.0))
    ledger.record(model="gpt-5", input_tokens=150_000)  # $0.30 / $10.00 (3.0%)
    stop_ctrl = MissionBudgetController(max_budget_usd=10.0, budget_policy="stop")

    coord = AgentCoordinator(
        run_id="r-tel",
        run_dir=run_dir,
        settings=Settings(),
        coverage_store=cov,
        ledger=ledger,
        budget_controller=stop_ctrl,
        max_agents=10,
        max_concurrency=4,
    )
    root_sess = create_agent_session(run_dir, "core-root")
    coord.register_root(
        agent_id="core-root", name="Core", role="CORE", task="Root", session=root_sess
    )

    # Simulate an active child + a stalled child for format_wakeup_prompt telemetry.
    coord.record_agent_activity("core-root", turns_used=4, last_tool="wait_for_agents")
    snap = coord.graph_snapshot()
    assert snap["telemetry"]["agents"]["remaining"] == 9
    assert snap["telemetry"]["budget"]["pct_used"] == 3.0
    assert snap["telemetry"]["coverage"]["needs_follow_up"] == 3

    active_wake = AgentCoordinator.format_wakeup_prompt(
        {
            "timed_out": True,
            "messages": [],
            "agents": [
                {
                    "agent_id": "core-root",
                    "role": "CORE",
                    "status": "running",
                    "parent_id": None,
                },
                {
                    "agent_id": "breach-01-aaa",
                    "role": "BREACH",
                    "status": "running",
                    "parent_id": "core-root",
                    "turns_used": 18,
                    "max_turns": 80,
                    "last_tool": "exec_command",
                    "idle_seconds": 4,
                },
            ],
            "findings": [],
            "telemetry": snap["telemetry"],
        }
    )
    assert "actively progressing" in active_wake
    assert (
        "breach-01-aaa(BREACH): running [turn 18/80, last tool exec_command 4s ago]"
        in active_wake
    )
    assert (
        "Mission Headroom: agents 1/10 (9 available, concurrency 4) "
        "| budget $0.30/$10.00 (3.0% used)"
    ) in active_wake
    assert (
        "Coverage Ledger (3): reported=0, ruled_out=0, no_issue_found=0"
        in active_wake
    )
    assert "Open needs_follow_up sample:" not in active_wake
    assert "finish_scan" not in active_wake  # never urge finish_scan while children run

    stalled_wake = AgentCoordinator.format_wakeup_prompt(
        {
            "timed_out": True,
            "messages": [],
            "agents": [
                {
                    "agent_id": "breach-02-bbb",
                    "role": "BREACH",
                    "status": "running",
                    "parent_id": "core-root",
                    "turns_used": 10,
                    "max_turns": 80,
                    "last_tool": "exec_command",
                    "idle_seconds": 120,
                }
            ],
            "findings": [],
        }
    )
    assert "breach-02-bbb idle 120s" in stalled_wake

    # Spawn a recon child so recon_only_gap triggers (needs_follow_up rows alone no longer block).
    from synapse.core.agents import AgentNode

    coord._nodes["breach-recon"] = AgentNode(
        agent_id="breach-recon",
        name="recon",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="Recon",
        skills=[],
        status="completed",
    )

    # Pause policy must NEVER leak budget numbers into telemetry, wakeups, or finish_scan advisory.
    pause_ctrl = MissionBudgetController(max_budget_usd=10.0, budget_policy="pause")
    coord_pause = AgentCoordinator(
        run_id="r-pause-tel",
        run_dir=run_dir,
        settings=Settings(),
        coverage_store=cov,
        ledger=ledger,
        budget_controller=pause_ctrl,
        max_agents=10,
        max_concurrency=4,
    )
    coord_pause._nodes["breach-recon"] = AgentNode(
        agent_id="breach-recon",
        name="recon",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="Recon",
        skills=[],
        status="completed",
    )
    assert "budget" not in coord_pause.mission_telemetry()
    pause_wake = AgentCoordinator.format_wakeup_prompt(
        {
            "timed_out": False,
            "messages": [],
            "agents": [],
            "telemetry": coord_pause.mission_telemetry(),
        }
    )
    assert "budget $" not in pause_wake

    pause_ctx_map: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord_pause,
        "coverage_store": cov,
        "budget_controller": pause_ctrl,
        "ledger": ledger,
    }
    adv_pause = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=pause_ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_adv_p",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert adv_pause["success"] is False
    assert adv_pause["advisory"] is True
    assert "budget $" not in adv_pause["error"]

    # Stop policy: 1st finish_scan after only recon child & <70% budget advises once; 2nd passes.
    stop_ctx_map: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord,
        "coverage_store": cov,
        "budget_controller": stop_ctrl,
        "ledger": ledger,
    }
    fin_1 = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=stop_ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_adv_1",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert fin_1["success"] is False
    assert fin_1["advisory"] is True
    assert fin_1["recon_only_gap"] is True
    assert "budget $0.30/$10.00" in fin_1["error"]

    fin_2 = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=stop_ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_adv_2",
                tool_arguments='{"executive_summary": "Concluding despite blockers"}',
            ),
            '{"executive_summary": "Concluding despite blockers"}',
        )
    )
    assert fin_2["success"] is True

    # >=70% spent skips advisory immediately on 1st attempt.
    ledger.record(model="gpt-5", input_tokens=3_500_000)  # total $7.30 (73%)
    high_budget_ctx: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord,
        "coverage_store": cov,
        "budget_controller": stop_ctrl,
        "ledger": ledger,
    }
    fin_high = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=high_budget_ctx,
                tool_name="finish_scan",
                tool_call_id="c_adv_hi",
                tool_arguments='{"executive_summary": "High spend wrap"}',
            ),
            '{"executive_summary": "High spend wrap"}',
        )
    )
    assert fin_high["success"] is True
    root_sess.close()


async def test_enriched_wakeup_unread_notes_and_depth_headroom_advisory(
    tmp_path: Path,
) -> None:
    from synapse.core.agents import AgentNode
    from synapse.core.execution import _PERSISTENT_TOOL_CTX_KEYS
    from synapse.tools.blackboard import NotesStore, list_notes

    assert "_last_notes_seen_ids" in _PERSISTENT_TOOL_CTX_KEYS
    assert "_finish_unread_notes_watermark" in _PERSISTENT_TOOL_CTX_KEYS

    run_dir = tmp_path / "run_enriched_advisory"
    notes_store = NotesStore(run_dir)
    notes_store.create(
        title="Attack-Surface Map",
        content="Endpoints mapped",
        category="environment",
        tags=["recon"],
        agent_id="breach-1",
        agent_name="surface-recon",
        role="BREACH",
    )

    ledger = TokenCostLedger(LlmSettings(input_cost_per_mtok=2.0))
    ledger.record(model="gpt-5", input_tokens=150_000)  # $0.30 / $10.00 (3.0%)
    stop_ctrl = MissionBudgetController(max_budget_usd=10.0, budget_policy="stop")

    coord = AgentCoordinator(
        run_id="r-depth",
        run_dir=run_dir,
        settings=Settings(),
        notes_store=notes_store,
        ledger=ledger,
        budget_controller=stop_ctrl,
        has_web_target=True,
        max_agents=35,
        max_concurrency=6,
    )
    root_sess = create_agent_session(run_dir, "core-root")
    coord.register_root(
        agent_id="core-root", name="Core", role="CORE", task="Root", session=root_sess
    )
    coord._nodes["breach-1"] = AgentNode(
        agent_id="breach-1",
        name="surface-recon",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="Recon",
        skills=["reconnaissance/web_surface_discovery"],
        status="completed",
        turns_used=19,
        max_turns=100,
    )
    coord._nodes["breach-2"] = AgentNode(
        agent_id="breach-2",
        name="sqli-hunter",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="SQLi",
        skills=["vulnerabilities/sql_injection"],
        status="completed",
        turns_used=18,
        max_turns=100,
    )
    coord._nodes["breach-3"] = AgentNode(
        agent_id="breach-3",
        name="auth-hunter",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="Auth",
        skills=["vulnerabilities/authentication_jwt"],
        status="completed",
        turns_used=15,
        max_turns=100,
    )

    telemetry = coord.mission_telemetry()
    wake_msg = AgentCoordinator.format_wakeup_prompt(
        {
            "timed_out": False,
            "messages": [],
            "agents": [],
            "telemetry": telemetry,
        }
    )
    assert "Shared Notes (1):" in wake_msg
    assert "Vulnerability Skills Assessed (2):" in wake_msg
    assert "Low-Turn Completed Children (<25% turns):" in wake_msg
    assert "sqli-hunter (18/100)" in wake_msg

    # Pause policy redaction still hides budget figures when enriched telemetry runs.
    pause_ctrl = MissionBudgetController(max_budget_usd=10.0, budget_policy="pause")
    coord_pause = AgentCoordinator(
        run_id="r-pause-depth",
        run_dir=run_dir,
        settings=Settings(),
        notes_store=notes_store,
        ledger=ledger,
        budget_controller=pause_ctrl,
        has_web_target=True,
        max_agents=35,
    )
    pause_wake = AgentCoordinator.format_wakeup_prompt(
        {
            "timed_out": False,
            "messages": [],
            "agents": [],
            "telemetry": coord_pause.mission_telemetry(),
        }
    )
    assert "budget $" not in pause_wake

    # 1. Unread-notes guard fires once when child note was never read via list_notes().
    ctx_map: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord,
        "notes_store": notes_store,
        "budget_controller": stop_ctrl,
        "ledger": ledger,
    }
    res_unread = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_unread",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert res_unread["success"] is False
    assert len(res_unread["unread_notes"]) == 1

    # Reading list_notes() populates _last_notes_seen_ids cleanly.
    await list_notes.on_invoke_tool(
        ToolContext(
            context=ctx_map,
            tool_name="list_notes",
            tool_call_id="c_ln",
            tool_arguments="{}",
        ),
        "{}",
    )
    assert len(ctx_map["_last_notes_seen_ids"]) == 1

    # 2. Next finish_scan hits target-agnostic reconciliation_gap advisory (premature children).
    res_depth = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_depth",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert res_depth["success"] is False
    assert res_depth["advisory"] is True
    assert res_depth["reconciliation_gap"] is True
    assert any("sqli-hunter (18/100)" in c for c in res_depth["premature_children"])

    # 3. Calling finish_scan again with unchanged watermark succeeds cleanly.
    res_pass = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_pass",
                tool_arguments='{"executive_summary": "Done after review"}',
            ),
            '{"executive_summary": "Done after review"}',
        )
    )
    assert res_pass["success"] is True

    # 4. Watermark re-arms cleanly if a new sibling note is added for Wave 2.
    notes_store.create(
        title="Wave 2 Admin Pivot",
        content="Discovered /internal/admin token",
        category="pivot",
        tags=["admin"],
        agent_id="breach-2",
        agent_name="sqli-hunter",
        role="BREACH",
    )
    res_rearmed = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=ctx_map,
                tool_name="finish_scan",
                tool_call_id="c_rearm",
                tool_arguments='{"executive_summary": "Attempt before wave 2 read"}',
            ),
            '{"executive_summary": "Attempt before wave 2 read"}',
        )
    )
    assert res_rearmed["success"] is False
    assert len(res_rearmed["unread_notes"]) == 1

    # Verify pause budget redaction on reconciliation_gap (isolated silent children).
    pause_notes = NotesStore(tmp_path / "run_pause_depth")
    pause_notes.create(
        title="Stage 1 Target Surface",
        content="Discovered /api/items and /api/auth/login",
        category="environment",
        tags=["recon"],
        agent_id="breach-1",
        agent_name="stage1-recon",
        role="BREACH",
    )
    coord_pause._notes_store = pause_notes
    coord_pause._nodes = dict(coord._nodes)
    pause_ctx: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord_pause,
        "notes_store": pause_notes,
        "budget_controller": pause_ctrl,
        "ledger": ledger,
        "_last_notes_seen_ids": [n["note_id"] for n in pause_notes.list_notes()],
    }
    res_pause_depth = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=pause_ctx,
                tool_name="finish_scan",
                tool_call_id="c_pause_depth",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert res_pause_depth["reconciliation_gap"] is True
    assert "budget $" not in res_pause_depth["error"]

    # Verify open_gaps_with_headroom fires once when >=12 slots remain & >=2 needs_follow_up rows
    # exist (even when >8 children have completed so depth_headroom_gap no longer triggers).
    cov_open = CoverageStore(tmp_path / "run_open_gaps")
    for idx in range(2):
        cov_open.record(
            surface=f"/api/follow_up_{idx}",
            outcome="needs_follow_up",
            evidence="Interrupted workflow",
            category="business_logic",
            agent_id="breach-1",
            agent_name="logic-hunter",
            role="BREACH",
        )
    coord_open = AgentCoordinator(
        run_id="r-open-gaps",
        run_dir=tmp_path / "run_open_gaps",
        settings=Settings(),
        coverage_store=cov_open,
        ledger=ledger,
        budget_controller=stop_ctrl,
        has_web_target=False,
        max_agents=35,
    )
    coord_open.register_root(
        agent_id="core-root", name="Core", role="CORE", task="Root", session=root_sess
    )
    for idx in range(10):
        cid = f"breach-done-{idx}"
        coord_open._nodes[cid] = AgentNode(
            agent_id=cid,
            name=f"hunter-{idx}",
            role="BREACH",
            parent_id="core-root",
            depth=1,
            task="Test",
            skills=["vulnerabilities/idor"],
            status="completed",
            turns_used=30,
            max_turns=100,
        )
    open_ctx: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord_open,
        "coverage_store": cov_open,
        "budget_controller": stop_ctrl,
        "ledger": ledger,
    }
    res_open_1 = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=open_ctx,
                tool_name="finish_scan",
                tool_call_id="c_open_1",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert res_open_1["success"] is False
    assert res_open_1["advisory"] is True
    assert res_open_1["open_gaps_with_headroom"] is True
    assert res_open_1["open_follow_up_surfaces"] == ["/api/follow_up_0", "/api/follow_up_1"]

    res_open_2 = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=open_ctx,
                tool_name="finish_scan",
                tool_call_id="c_open_2",
                tool_arguments='{"executive_summary": "Final summary"}',
            ),
            '{"executive_summary": "Final summary"}',
        )
    )
    assert res_open_2["success"] is True

    # Pause budget redaction also holds for open_gaps_with_headroom.
    coord_open_pause = AgentCoordinator(
        run_id="r-open-pause",
        run_dir=tmp_path / "run_open_gaps",
        settings=Settings(),
        coverage_store=cov_open,
        ledger=ledger,
        budget_controller=pause_ctrl,
        has_web_target=False,
        max_agents=35,
    )
    coord_open_pause._nodes = dict(coord_open._nodes)
    open_pause_ctx: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord_open_pause,
        "coverage_store": cov_open,
        "budget_controller": pause_ctrl,
        "ledger": ledger,
    }
    res_open_pause = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=open_pause_ctx,
                tool_name="finish_scan",
                tool_call_id="c_open_pause",
                tool_arguments='{"executive_summary": "Done"}',
            ),
            '{"executive_summary": "Done"}',
        )
    )
    assert res_open_pause["open_gaps_with_headroom"] is True
    assert "budget $" not in res_open_pause["error"]

    # 5. Completed low-turn children with a published note are NOT flagged as silent
    #    premature exits, and soft advisories never re-bounce after acting on open_gaps.
    noted_dir = tmp_path / "run_noted_children"
    noted_cov = CoverageStore(noted_dir)
    for idx in range(2):
        noted_cov.record(
            surface=f"/api/retry_{idx}",
            outcome="needs_follow_up",
            evidence="Needs retry",
            category="idor",
            agent_id="breach-old",
            agent_name="old-hunter",
            role="BREACH",
        )
    noted_notes = NotesStore(noted_dir)
    noted_notes.create(
        title="Retry negative-control closure",
        content="Verified auth guard blocks cross-tenant access.",
        category="audit",
        tags=["negative-control"],
        agent_id="breach-low-noted",
        agent_name="retry-noted",
        role="BREACH",
    )
    coord_noted = AgentCoordinator(
        run_id="r-noted-clean",
        run_dir=noted_dir,
        settings=Settings(),
        coverage_store=noted_cov,
        notes_store=noted_notes,
        ledger=ledger,
        budget_controller=stop_ctrl,
        has_web_target=False,
        max_agents=35,
    )
    coord_noted.register_root(
        agent_id="core-root", name="Core", role="CORE", task="Root", session=root_sess
    )
    for cid, nm, tu in (
        ("breach-low-noted", "retry-noted", 18),
        ("breach-full-1", "hunter-full", 35),
        ("breach-full-2", "hunter-full-2", 32),
    ):
        coord_noted._nodes[cid] = AgentNode(
            agent_id=cid,
            name=nm,
            role="BREACH",
            parent_id="core-root",
            depth=1,
            task="Validate",
            skills=["vulnerabilities/idor"],
            status="completed",
            turns_used=tu,
            max_turns=100,
        )
    noted_ctx: dict[str, Any] = {
        "agent_id": "core-root",
        "role": "CORE",
        "coordinator": coord_noted,
        "coverage_store": noted_cov,
        "notes_store": noted_notes,
        "budget_controller": stop_ctrl,
        "ledger": ledger,
        "_last_notes_seen_ids": [n["note_id"] for n in noted_notes.list_notes()],
    }
    first_adv = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=noted_ctx,
                tool_name="finish_scan",
                tool_call_id="c_noted_1",
                tool_arguments='{"executive_summary": "Check soft advisory"}',
            ),
            '{"executive_summary": "Check soft advisory"}',
        )
    )
    assert first_adv["success"] is False
    assert first_adv["reconciliation_gap"] is False
    assert first_adv["premature_children"] == []
    assert first_adv["open_gaps_with_headroom"] is True

    # Simulate spawning a clean follow-up child that adds a new note (mutating child count &
    # adding a 3rd follow-up row); hard unread-notes guard fires, then after list_notes(),
    # finish_scan completes cleanly without re-bouncing for the same soft advisory class.
    coord_noted._nodes["breach-followup-2"] = AgentNode(
        agent_id="breach-followup-2",
        name="followup-2",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="Re-verify",
        skills=["vulnerabilities/business_logic"],
        status="completed",
        turns_used=19,
        max_turns=100,
    )
    noted_notes.create(
        title="Followup 2 closure",
        content="Runtime control blocks negative quantity.",
        category="audit",
        tags=["closure"],
        agent_id="breach-followup-2",
        agent_name="followup-2",
        role="BREACH",
    )
    noted_cov.record(
        surface="/api/retry_2",
        outcome="needs_follow_up",
        evidence="Runtime gated",
        category="business_logic",
        agent_id="core-root",
        agent_name="Core",
        role="CORE",
    )
    unread_res = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=noted_ctx,
                tool_name="finish_scan",
                tool_call_id="c_noted_unread",
                tool_arguments='{"executive_summary": "Retry finish"}',
            ),
            '{"executive_summary": "Retry finish"}',
        )
    )
    assert unread_res["success"] is False
    assert len(unread_res["unread_notes"]) == 1

    await list_notes.on_invoke_tool(
        ToolContext(
            context=noted_ctx,
            tool_name="list_notes",
            tool_call_id="c_noted_ln",
            tool_arguments="{}",
        ),
        "{}",
    )
    final_ok = json.loads(
        await finish_scan.on_invoke_tool(
            ToolContext(
                context=noted_ctx,
                tool_name="finish_scan",
                tool_call_id="c_noted_done",
                tool_arguments='{"executive_summary": "Done after follow-up review"}',
            ),
            '{"executive_summary": "Done after follow-up review"}',
        )
    )
    assert final_ok["success"] is True
    assert final_ok["status"] == "scan_finished"
    root_sess.close()


async def test_usage_budget_hooks_repeated_tool_error_circuit_breaker() -> None:
    from types import SimpleNamespace

    from agents import RunContextWrapper

    from synapse.core.hooks import UsageBudgetHooks

    hooks = UsageBudgetHooks(max_turns=50)
    ctx_map: dict[str, Any] = {"role": "BREACH", "agent_id": "b-cb"}
    wrap = RunContextWrapper(ctx_map)
    fake_agent: Any = SimpleNamespace(name="B1")
    fake_tool: Any = SimpleNamespace(name="view_request")

    for req_id in ("101", "102"):
        await hooks.on_tool_end(
            wrap,
            fake_agent,
            fake_tool,
            json.dumps({"success": False, "error": f"view_request failed: Request {req_id} bad"}),
        )
    items: list[Any] = [{"role": "user", "content": "probe"}]
    await hooks.on_llm_start(wrap, fake_agent, None, items)
    assert len(items) == 1

    # 3rd consecutive normalized identical error triggers circuit breaker
    await hooks.on_tool_end(
        wrap,
        fake_agent,
        fake_tool,
        json.dumps({"success": False, "error": "view_request failed: Request 103 bad"}),
    )
    await hooks.on_llm_start(wrap, fake_agent, None, items)
    assert len(items) == 2
    assert "[Tool Circuit Breaker]" in items[-1]["content"]
    assert "`view_request` failed 3x consecutively" in items[-1]["content"]

    # Subsequent success resets streak cleanly
    await hooks.on_tool_end(wrap, fake_agent, fake_tool, json.dumps({"success": True}))
    await hooks.on_tool_end(
        wrap,
        fake_agent,
        fake_tool,
        json.dumps({"success": False, "error": "view_request failed: Request 104 bad"}),
    )
    items_after: list[Any] = [{"role": "user", "content": "probe2"}]
    await hooks.on_llm_start(wrap, fake_agent, None, items_after)
    assert len(items_after) == 1
