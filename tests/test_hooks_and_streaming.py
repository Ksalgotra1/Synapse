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

from synapse.agent.factory import build_synapse_agent
from synapse.config.models import DEFAULT_MODEL_RETRY, is_responses_api_model
from synapse.config.settings import LlmSettings, Settings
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
from synapse.server.app import create_app
from synapse.server.events import MissionEventBus
from synapse.server.manager import MissionManager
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
    ledger = TokenCostLedger()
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
    ledger = TokenCostLedger()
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
        settings=Settings(),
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
