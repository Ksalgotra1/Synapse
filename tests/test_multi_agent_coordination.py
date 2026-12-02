"""Offline tests for hierarchical CORE -> BREACH orchestration, mailboxes, and isolation."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from typing import TYPE_CHECKING, Any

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
    ResponseTextDeltaEvent,
)

from synapse.config.settings import LlmSettings, RuntimeSettings, Settings
from synapse.core.agents import AgentCoordinator
from synapse.core.execution import AgentLoopResult
from synapse.core.inputs import build_child_task_input, build_initial_task_input
from synapse.core.mission_handle import LiveMissionHandle
from synapse.core.runner import run_synapse_scan
from synapse.core.sessions import clone_session_history, create_agent_session
from synapse.llm.request_log import TokenCostLedger
from synapse.report import ReportState
from synapse.server.events import MissionEventBus
from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
from synapse.tools.threat_model import ThreatModelStore
from tests.test_event_bus_and_cli import _InMemorySandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable
    from pathlib import Path


_AGENT_NAME_RE = re.compile(r"- Agent Name:\s*(.+)")


def _extract_agent_name(system_instructions: str | None) -> str:
    match = _AGENT_NAME_RE.search(system_instructions or "")
    return match.group(1).strip() if match else "unknown"


def _tool_response_events(
    turn_id: str,
    calls: list[tuple[str, dict[str, Any]]],
) -> list[Any]:
    events: list[Any] = []
    output_items: list[Any] = []
    for idx, (tool_name, args) in enumerate(calls, start=1):
        call = ResponseFunctionToolCall(
            id=f"fc_{turn_id}_{idx}",
            call_id=f"call_{turn_id}_{idx}",
            name=tool_name,
            arguments=json.dumps(args),
            type="function_call",
        )
        output_items.append(call)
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
        output=output_items,
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
        usage={"input_tokens": 100, "output_tokens": 35, "total_tokens": 135},
    )
    events.append(
        ResponseCompletedEvent(
            type="response.completed",
            response=resp,
            sequence_number=len(events) + 1,
        )
    )
    return events


def _text_response_events(turn_id: str, text: str) -> list[Any]:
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
        usage={"input_tokens": 50, "output_tokens": 15, "total_tokens": 65},
    )
    return [
        ResponseTextDeltaEvent(
            type="response.output_text.delta",
            delta=text,
            item_id=f"msg_{turn_id}",
            output_index=0,
            content_index=0,
            logprobs=[],
            sequence_number=1,
        ),
        ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=msg,
            output_index=0,
            sequence_number=2,
        ),
        ResponseCompletedEvent(
            type="response.completed",
            response=resp,
            sequence_number=3,
        ),
    ]


class _ScriptedRouterModel(Model):
    def __init__(
        self,
        handler: Callable[[str, int, Any], AsyncIterator[Any] | list[Any]],
        *,
        on_request: Callable[[str, int, str | None, Any], None] | None = None,
    ) -> None:
        self._handler = handler
        self._on_request = on_request
        self._turns: dict[str, int] = {}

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
        agent_name = _extract_agent_name(system_instructions)
        turn = self._turns.get(agent_name, 0) + 1
        self._turns[agent_name] = turn
        if self._on_request is not None:
            self._on_request(agent_name, turn, system_instructions, input)
        result = self._handler(agent_name, turn, input)
        if isinstance(result, list):
            for ev in result:
                yield ev
        else:
            async for ev in result:
                yield ev


class _FakeProvider(ModelProvider):
    def __init__(self, model: Model) -> None:
        self._model = model

    def get_model(self, _model_name: str | None) -> Model:
        return self._model


@pytest.mark.asyncio
async def test_hierarchical_core_to_two_breach_mission_and_artifacts(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()

    seen_wakeup_prompts: list[str] = []

    def _core_turn(turn: int, user_input: Any) -> list[Any]:
        core_actions: dict[int, list[tuple[str, dict[str, Any]]]] = {
            1: [
                (
                    "save_threat_model",
                    {
                        "target": "ws://app",
                        "content": "Unauthenticated API exposes order & search surfaces.",
                    },
                ),
                (
                    "create_agent",
                    {
                        "name": "BREACH IDOR",
                        "role": "BREACH",
                        "skills": ["vulnerabilities/idor"],
                        "task": "Validate IDOR on /api/orders/{id}",
                    },
                ),
                (
                    "create_agent",
                    {
                        "name": "BREACH SQLi",
                        "role": "BREACH",
                        "skills": ["vulnerabilities/sql_injection"],
                        "task": "Validate SQLi on /api/search",
                    },
                ),
            ],
            2: [("finish_scan", {"executive_summary": "Premature attempt"})],
            3: [("wait_for_agents", {"reason": "Await BREACH specialists"})],
        }
        if turn in core_actions:
            return _tool_response_events(f"core_{turn}", core_actions[turn])
        if turn == 4:
            seen_wakeup_prompts.append(str(user_input))
            return _tool_response_events(
                "core_4",
                [
                    ("list_reports", {}),
                    ("get_threat_model", {"target": "ws://app"}),
                    (
                        "record_coverage",
                        {
                            "surface": "GET /api/orders/{id}",
                            "outcome": "reported",
                            "evidence": "IDOR confirmed by BREACH IDOR",
                            "category": "idor",
                        },
                    ),
                    (
                        "record_coverage",
                        {
                            "surface": "XSS",
                            "outcome": "no_issue_found",
                            "evidence": "Output properly encoded",
                            "category": "xss",
                        },
                    ),
                    (
                        "save_threat_model",
                        {
                            "target": "ws://app",
                            "content": (
                                "Unauthenticated API exposes order IDOR and search SQLi."
                            ),
                        },
                    ),
                    (
                        "finish_scan",
                        {
                            "executive_summary": (
                                "Confirmed IDOR and SQLi via independent BREACH specialists."
                            )
                        },
                    ),
                ],
            )
        return _tool_response_events(
            f"core_{turn}",
            [
                (
                    "finish_scan",
                    {
                        "executive_summary": (
                            "Confirmed IDOR and SQLi via independent BREACH specialists."
                        )
                    },
                )
            ],
        )

    def _breach_turn(agent_name: str, turn: int) -> list[Any]:
        if turn > 1:
            return _tool_response_events(
                f"{agent_name}_{turn}",
                [
                    (
                        "agent_finish",
                        {"summary": f"Filed finding ({agent_name})", "findings_count": 1},
                    )
                ],
            )
        if agent_name == "BREACH IDOR":
            return _tool_response_events(
                "idor_1",
                [
                    (
                        "create_note",
                        {
                            "category": "pivot",
                            "title": "Tenant A/B Token Pivot",
                            "content": "Verified /api/orders/{id} accepts cross-tenant token.",
                        },
                    ),
                    (
                        "create_vulnerability_report",
                        {
                            "title": "Cross-Tenant Order IDOR",
                            "description": "GET /api/orders/{id} leaks foreign order records.",
                            "impact": "Unauthorized disclosure of customer PII.",
                            "target": "ws://app",
                            "technical_analysis": "No tenant_id check in SQL query.",
                            "poc_description": "Fetch order 204 using tenant A bearer.",
                            "poc_script_code": "curl -s http://app/api/orders/204",
                            "remediation_steps": "Enforce tenant_id predicate on query.",
                            "cvss_breakdown": {
                                "attack_vector": "N",
                                "attack_complexity": "L",
                                "privileges_required": "L",
                                "user_interaction": "N",
                                "scope": "U",
                                "confidentiality": "H",
                                "integrity": "N",
                                "availability": "N",
                            },
                            "counterevidence": "Tested control ID owned by tenant A.",
                            "confidence": "high",
                            "confidence_rationale": "Deterministic cross-tenant read.",
                            "severity_change_conditions": "Escalates if PUT exists.",
                            "endpoint": "/api/orders/{id}",
                            "code_locations": [{"file": "src/orders.py", "start_line": 22}],
                        },
                    ),
                ],
            )
        return _tool_response_events(
            "sqli_1",
            [
                (
                    "create_vulnerability_report",
                    {
                        "title": "Union SQL Injection in Search",
                        "description": "/api/search concatenates query parameter raw.",
                        "impact": "Database read compromise.",
                        "target": "ws://app",
                        "technical_analysis": "Unsanitized f-string SQL query.",
                        "poc_description": "Injected UNION SELECT version() payload.",
                        "poc_script_code": "curl -s 'http://app/api/search?q=1%27'",
                        "remediation_steps": "Use parameterized cursor bindings.",
                        "cvss_breakdown": {
                            "attack_vector": "N",
                            "attack_complexity": "L",
                            "privileges_required": "N",
                            "user_interaction": "N",
                            "scope": "U",
                            "confidentiality": "H",
                            "integrity": "H",
                            "availability": "N",
                        },
                        "counterevidence": "Verified error vs valid control query.",
                        "confidence": "high",
                        "confidence_rationale": "PostgreSQL version leaked.",
                        "severity_change_conditions": (
                            "Critical if stacked queries enabled."
                        ),
                        "endpoint": "/api/search",
                        "code_locations": [{"file": "src/search.py", "start_line": 14}],
                    },
                ),
            ],
        )

    def _script(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name == "SYNAPSE Core":
            return _core_turn(turn, user_input)
        return _breach_turn(agent_name, turn)

    result = await run_synapse_scan(
        targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
        run_dir=run_dir,
        run_id="coord-e2e",
        role="CORE",
        single_agent=False,
        disable_dedupe=True,
        settings=Settings(),
        session_bundle={"session": _InMemorySandboxSession(ws_dir)},
        provider=_FakeProvider(_ScriptedRouterModel(_script)),
        run_as=None,
    )

    assert result.status == "completed"
    assert result.findings_count == 2
    assert result.agents_count == 3
    assert "Confirmed IDOR and SQLi" in result.executive_summary
    assert result.report_md_path.is_file()
    assert result.sarif_path.is_file()
    assert result.vulns_json_path.is_file()
    assert (run_dir / "state" / "agents.json").is_file()
    assert (run_dir / "state" / "agents.db").is_file()
    assert seen_wakeup_prompts and "[Agent Coordination Wakeup]" in seen_wakeup_prompts[0]

    agents_data = json.loads((run_dir / "state" / "agents.json").read_text(encoding="utf-8"))
    assert len(agents_data["agents"]) == 3
    tm = ThreatModelStore(run_dir).get("ws://app")
    assert tm is not None and tm["amendments"] == []


@pytest.mark.asyncio
async def test_child_crash_and_max_turns_prevent_parent_wait_deadlock(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-deadlock"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()

    def _script(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        if agent_name == "SYNAPSE Core":
            if turn == 1:
                return _tool_response_events(
                    "c1",
                    [
                        (
                            "create_agent",
                            {"name": "BREACH Crasher", "role": "BREACH", "task": "Crash cleanly"},
                        ),
                        (
                            "create_agent",
                            {
                                "name": "BREACH MaxTurns",
                                "role": "BREACH",
                                "task": "Run forever past max_turns",
                            },
                        ),
                    ],
                )
            agents_file = run_dir / "state" / "agents.json"
            still_running = False
            if agents_file.is_file():
                snap = json.loads(agents_file.read_text(encoding="utf-8"))
                still_running = any(
                    a["role"] != "CORE" and a["status"] in ("queued", "running", "waiting")
                    for a in snap.get("agents", [])
                )
            if turn == 2 or still_running:
                return _tool_response_events(f"c{turn}", [("wait_for_agents", {"reason": "Sync"})])
            return _tool_response_events(
                f"c{turn}",
                [("finish_scan", {"executive_summary": "Woke up despite child failures."})],
            )
        if agent_name == "BREACH Crasher":
            raise ValueError("non-transient simulated child crash")
        # Exceeds max_turns=6 by repeatedly calling think without finishing.
        return _tool_response_events(f"m{turn}", [("think", {"thought": "looping"})])

    res = await asyncio.wait_for(
        run_synapse_scan(
            targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
            run_dir=run_dir,
            run_id="deadlock-check",
            max_turns=6,
            disable_dedupe=True,
            settings=Settings(),
            session_bundle={"session": _InMemorySandboxSession(ws_dir)},
            provider=_FakeProvider(_ScriptedRouterModel(_script)),
            run_as=None,
        ),
        timeout=10.0,
    )
    assert res.status == "completed"
    agents_data = json.loads((run_dir / "state" / "agents.json").read_text(encoding="utf-8"))
    statuses = {a["name"]: a["status"] for a in agents_data["agents"]}
    assert statuses["BREACH Crasher"] == "failed"
    assert statuses["BREACH MaxTurns"] == "failed"


@pytest.mark.asyncio
async def test_mend_gate_force_isolation_and_clone_strips_unmatched_calls(tmp_path: Path) -> None:
    # 1) Direct clone_session_history test: drop unmatched/orchestration calls + tail reasoning.
    parent_s = create_agent_session(tmp_path, "parent")
    child_s = create_agent_session(tmp_path, "child")
    await parent_s.add_items(
        [
            {"role": "user", "content": "Investigate"},
            {"type": "function_call", "call_id": "call_done", "name": "think", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "call_done", "output": "ok"},
            {
                "type": "function_call",
                "call_id": "call_orch",
                "name": "create_agent",
                "arguments": '{"name":"helper"}',
            },
            {"type": "function_call_output", "call_id": "call_orch", "output": '{"success":true}'},
            {"type": "reasoning", "id": "rs_orphan", "summary": []},
            {
                "type": "function_call",
                "call_id": "call_spawn_inflight",
                "name": "exec_command",
                "arguments": "{}",
            },
        ]  # type: ignore[arg-type]
    )
    copied = await clone_session_history(parent_s, child_s)
    assert copied == 3
    cloned_items = await child_s.get_items()
    assert len(cloned_items) == 3
    assert all(it.get("call_id") != "call_spawn_inflight" for it in cloned_items)
    assert all(it.get("call_id") != "call_orch" for it in cloned_items)
    assert all(it.get("id") != "rs_orphan" for it in cloned_items)
    parent_s.close()
    child_s.close()

    # 2) Live coordinator enforcing cross-role (CORE -> BREACH) & MEND/GATE inherit_context=False
    # while allowing same-role BREACH -> BREACH inheritance (with orchestration calls stripped).
    run_dir = tmp_path / "run-isolation"
    coord = AgentCoordinator(
        run_id="iso",
        run_dir=run_dir,
        settings=Settings(),
        session_bundle={"session": _InMemorySandboxSession(tmp_path)},
        provider=_FakeProvider(
            _ScriptedRouterModel(
                lambda _n, _t, _i: _tool_response_events(
                    "iso", [("agent_finish", {"summary": "OK"})]
                )
            )
        ),
        run_as=None,
    )
    root_s = create_agent_session(run_dir, "core-root")
    await root_s.add_items([{"role": "user", "content": "Root history message"}])  # type: ignore[arg-type]
    coord.register_root(agent_id="core-root", name="Core", role="CORE", task="Root", session=root_s)

    try:
        breach_node = await coord.spawn_child(
            parent_id="core-root",
            name="BREACH CrossRole",
            task="Follow up",
            role="BREACH",
            inherit_context=True,
        )
        await coord._sessions[breach_node.agent_id].add_items(
            [
                {"role": "user", "content": "BREACH finding detail"},
                {
                    "type": "function_call",
                    "call_id": "b_orch",
                    "name": "wait_for_agents",
                    "arguments": '{"reason":"wait"}',
                },
                {"type": "function_call_output", "call_id": "b_orch", "output": "{}"},
            ]  # type: ignore[arg-type]
        )
        peer_breach = await coord.spawn_child(
            parent_id=breach_node.agent_id,
            name="BREACH SameRole",
            task="Deep dive",
            role="BREACH",
            inherit_context=True,
        )
        with pytest.raises(ValueError, match="remediation pipeline"):
            await coord.spawn_child(
                parent_id="core-root",
                name="MEND Isolated",
                task="Patch",
                role="MEND",
                inherit_context=True,
                report_id="vuln-0001",
            )
        with pytest.raises(ValueError, match="remediation pipeline"):
            await coord.spawn_child(
                parent_id="core-root",
                name="GATE Isolated",
                task="Review",
                role="GATE",
                inherit_context=True,
                report_id="vuln-0001",
            )
        assert breach_node.inherit_context is False
        assert peer_breach.inherit_context is True

        breach_items = await coord._sessions[breach_node.agent_id].get_items()
        assert not any("Root history message" in str(it) for it in breach_items)
        peer_items = await coord._sessions[peer_breach.agent_id].get_items()
        assert any("BREACH finding detail" in str(it) for it in peer_items)
        assert not any("b_orch" in str(it) for it in peer_items)
    finally:
        await coord.shutdown_all()
        root_s.close()


@pytest.mark.asyncio
async def test_recursive_stop_agent_cancels_parent_and_descendant(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-stop"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()

    def _core_stop_turn(turn: int) -> AsyncIterator[Any] | list[Any]:
        if turn == 1:
            return _tool_response_events(
                "sc1",
                [("create_agent", {"name": "BREACH Leader", "role": "BREACH", "task": "Lead"})],
            )
        if turn == 2:
            return _text_response_events("sc2", "Checking hierarchy")
        if turn == 3:
            async def _delayed_stop() -> AsyncIterator[Any]:
                await asyncio.sleep(0.15)
                snapshot = json.loads(
                    (run_dir / "state" / "agents.json").read_text(encoding="utf-8")
                )
                leader_id = next(
                    a["agent_id"] for a in snapshot["agents"] if a["name"] == "BREACH Leader"
                )
                for ev in _tool_response_events(
                    "sc3",
                    [("stop_agent", {"agent_id": leader_id, "reason": "Scope narrowed"})],
                ):
                    yield ev

            return _delayed_stop()
        return _tool_response_events(
            f"sc{turn}",
            [("finish_scan", {"executive_summary": "Stopped subtree cleanly."})],
        )

    def _script(agent_name: str, turn: int, _inp: Any) -> AsyncIterator[Any] | list[Any]:
        if agent_name == "SYNAPSE Core":
            return _core_stop_turn(turn)
        if agent_name == "BREACH Leader":
            if turn == 1:
                return _tool_response_events(
                    "bl1",
                    [("create_agent", {"name": "BREACH Worker", "role": "BREACH", "task": "Work"})],
                )
            return _tool_response_events("bl2", [("wait_for_agents", {"reason": "Wait worker"})])

        async def _slow_worker() -> AsyncIterator[Any]:
            await asyncio.sleep(30.0)
            for ev in _tool_response_events("bw1", [("agent_finish", {"summary": "Late"})]):
                yield ev

        return _slow_worker()

    res = await asyncio.wait_for(
        run_synapse_scan(
            targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
            run_dir=run_dir,
            run_id="stop-tree",
            disable_dedupe=True,
            settings=Settings(),
            session_bundle={"session": _InMemorySandboxSession(ws_dir)},
            provider=_FakeProvider(_ScriptedRouterModel(_script)),
            run_as=None,
        ),
        timeout=10.0,
    )
    assert res.status == "completed"
    snapshot = json.loads((run_dir / "state" / "agents.json").read_text(encoding="utf-8"))
    statuses = {a["name"]: a["status"] for a in snapshot["agents"]}
    assert statuses["BREACH Leader"] == "stopped"
    assert statuses["BREACH Worker"] == "stopped"
    assert CoverageStore(run_dir).path.name == "coverage.json"
    assert NotesStore(run_dir).path.name == "notes.json"
    assert TodosStore(run_dir).path.name == "todos.json"


@pytest.mark.asyncio
async def test_wait_for_agents_releases_semaphore_preventing_deadlock(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-wait-release"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()

    def _script(agent_name: str, turn: int, _inp: Any) -> list[Any]:
        script_map: dict[tuple[str, int], tuple[str, list[tuple[str, dict[str, Any]]]]] = {
            ("SYNAPSE Core", 1): (
                "c1",
                [("create_agent", {"name": "BREACH Leader", "role": "BREACH", "task": "Lead"})],
            ),
            ("SYNAPSE Core", 2): ("c2", [("wait_for_agents", {"reason": "Await tree"})]),
            ("BREACH Leader", 1): (
                "l1",
                [
                    (
                        "create_agent",
                        {"name": "BREACH Leaf", "role": "BREACH", "task": "Run check"},
                    )
                ],
            ),
            ("BREACH Leader", 2): ("l2", [("wait_for_agents", {"reason": "Await leaf"})]),
        }
        if (agent_name, turn) in script_map:
            tid, calls = script_map[(agent_name, turn)]
            return _tool_response_events(tid, calls)
        if agent_name == "SYNAPSE Core":
            return _tool_response_events(
                f"c{turn}",
                [("finish_scan", {"executive_summary": "Completed without semaphore deadlock."})],
            )
        summary = "Leader done after leaf." if agent_name == "BREACH Leader" else "Leaf done."
        tag = "l" if agent_name == "BREACH Leader" else "leaf"
        return _tool_response_events(f"{tag}{turn}", [("agent_finish", {"summary": summary})])

    # max_concurrency=1 would deadlock forever unless wait_for_agents releases the parent's slot.
    res = await asyncio.wait_for(
        run_synapse_scan(
            targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
            run_dir=run_dir,
            run_id="wait-slot-release",
            max_concurrency=1,
            disable_dedupe=True,
            settings=Settings(),
            session_bundle={"session": _InMemorySandboxSession(ws_dir)},
            provider=_FakeProvider(_ScriptedRouterModel(_script)),
            run_as=None,
        ),
        timeout=5.0,
    )
    assert res.status == "completed"
    assert res.agents_count == 3


@pytest.mark.asyncio
async def test_operator_steer_preempts_hung_llm_stream_immediately(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-hung-steer"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    hung_started = asyncio.Event()
    seen_steered: list[str] = []

    def _script(agent_name: str, turn: int, user_input: Any) -> AsyncIterator[Any] | list[Any]:
        if agent_name == "SYNAPSE Core" and turn == 1:

            async def _hung_stream() -> AsyncIterator[Any]:
                hung_started.set()
                await asyncio.sleep(30.0)
                for ev in _text_response_events("late", "Should not reach"):
                    yield ev

            return _hung_stream()

        seen_steered.append(str(user_input))
        return _tool_response_events(
            f"steer_{turn}",
            [("finish_scan", {"executive_summary": "Aborted hung stream and finished cleanly."})],
        )

    bus = MissionEventBus(run_dir, run_id="hung-steer")
    handle = LiveMissionHandle(
        run_id="hung-steer",
        run_dir=run_dir,
        event_bus=bus,
        ledger=TokenCostLedger(),
    )

    async def _send_steer() -> None:
        await hung_started.wait()
        await asyncio.sleep(0.05)
        handle.steer("core-root", "Stop waiting on hung model and wrap up.")

    steer_task = asyncio.create_task(_send_steer())
    try:
        res = await asyncio.wait_for(
            run_synapse_scan(
                targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
                run_dir=run_dir,
                run_id="hung-steer",
                disable_dedupe=True,
                settings=Settings(),
                event_bus=bus,
                session_bundle={"session": _InMemorySandboxSession(ws_dir)},
                provider=_FakeProvider(_ScriptedRouterModel(_script)),
                run_as=None,
                mission_handle=handle,
            ),
            timeout=4.0,
        )
    finally:
        await steer_task
        bus.close()

    assert res.status == "completed"
    assert seen_steered and "Stop waiting on hung model" in seen_steered[0]


@pytest.mark.asyncio
async def test_operator_steer_defers_during_active_tool_call(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-active-tool-steer"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    tool_started = asyncio.Event()
    allow_tool_finish = asyncio.Event()
    tool_completed = False
    seen_turn2: list[tuple[str, str]] = []

    class _BlockingToolSandbox(_InMemorySandboxSession):
        async def _exec_internal(self, *command: str | Path, timeout: float | None = None) -> Any:
            nonlocal tool_completed
            joined = " ".join(str(part) for part in command)
            if "DEFER_HOLD" in joined:
                tool_started.set()
                await allow_tool_finish.wait()
                tool_completed = True
                return await super()._exec_internal("echo sandbox-pty-ok", timeout=timeout)
            return await super()._exec_internal(*command, timeout=timeout)

    def _on_request(_agent_name: str, turn: int, instructions: str | None, user_input: Any) -> None:
        if turn >= 2:
            seen_turn2.append((instructions or "", json.dumps(user_input, default=str)))

    def _script(agent_name: str, turn: int, _user_input: Any) -> list[Any]:
        if agent_name == "SYNAPSE BREACH" and turn == 1:
            return _tool_response_events("t1", [("exec_command", {"cmd": "echo DEFER_HOLD"})])
        return _tool_response_events(
            f"t{turn}",
            [
                (
                    "agent_finish",
                    {"summary": "Finished after active tool and steer.", "findings_count": 0},
                )
            ],
        )

    bus = MissionEventBus(run_dir, run_id="active-tool-steer")
    handle = LiveMissionHandle(
        run_id="active-tool-steer",
        run_dir=run_dir,
        event_bus=bus,
        ledger=TokenCostLedger(),
    )

    async def _steer_while_tool_running() -> None:
        await tool_started.wait()
        await asyncio.sleep(0.05)
        handle.steer("breach-root", "Focus on report summary after tool.")
        await asyncio.sleep(0.05)
        assert tool_completed is False
        assert not seen_turn2
        allow_tool_finish.set()

    steer_task = asyncio.create_task(_steer_while_tool_running())
    try:
        res = await asyncio.wait_for(
            run_synapse_scan(
                targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
                run_dir=run_dir,
                run_id="active-tool-steer",
                role="BREACH",
                single_agent=True,
                disable_dedupe=True,
                settings=Settings(),
                event_bus=bus,
                session_bundle={"session": _BlockingToolSandbox(ws_dir)},
                provider=_FakeProvider(_ScriptedRouterModel(_script, on_request=_on_request)),
                run_as=None,
                mission_handle=handle,
            ),
            timeout=5.0,
        )
    finally:
        if not steer_task.done():
            steer_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await steer_task
        bus.close()

    assert res.status == "completed"
    assert tool_completed is True
    assert seen_turn2
    turn2_inst, turn2_inp = seen_turn2[0]
    assert "sandbox-pty-ok" in turn2_inp
    assert "[LIVE OPERATOR / COORDINATION MESSAGES]" in turn2_inp
    assert "Focus on report summary after tool." in turn2_inp
    assert "[LIVE OPERATOR / COORDINATION MESSAGES]" not in turn2_inst


def test_task_input_renders_diff_mcp_excluded_and_child_workspace_fields() -> None:
    initial = build_initial_task_input(
        targets=[{"type": "local_code", "original": "/tmp/app", "workspace_subdir": "app"}],
        diff_scope="diff --git a/app.py b/app.py",
        mcp_connections=[{"name": "semgrep-mcp", "purpose": "Static rules"}],
        excluded_paths=["/admin/reset", "POST /dangerous/*"],
    )
    assert "## Diff Scope Context" in initial
    assert "diff --git a/app.py b/app.py" in initial
    assert "semgrep-mcp" in initial
    assert "## Excluded Paths (DO NOT CALL)" in initial
    assert "/admin/reset" in initial

    child_txt = build_child_task_input(
        task="Audit API routes",
        parent_name="SYNAPSE Core",
        role="BREACH",
        targets=[
            {
                "type": "web_url",
                "original": "http://127.0.0.1:5000",
                "workspace_subdir": "api",
            }
        ],
        excluded_paths=["/logout", "DELETE /items/*"],
        max_rps=4.5,
    )
    assert "http://127.0.0.1:5000" in child_txt
    assert "(workspace: /workspace/api)" in child_txt
    assert "Excluded Paths (DO NOT CALL):" in child_txt
    assert "  - /logout" in child_txt
    assert "Max Request Rate: 4.5 req/s per host" in child_txt


@pytest.mark.asyncio
async def test_root_finalize_persists_completed_and_child_max_turns_capped(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_dir = tmp_path / "run-root-cap"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    seen_child_max_turns: list[int] = []

    import synapse.core.agents as agents_mod

    orig_run_agent_loop = agents_mod.run_agent_loop

    async def _recording_loop(**kwargs: Any) -> Any:
        run_ctx = kwargs["run_ctx"]
        if not run_ctx.is_root:
            seen_child_max_turns.append(int(kwargs["max_turns"]))
        return await orig_run_agent_loop(**kwargs)

    monkeypatch.setattr(agents_mod, "run_agent_loop", _recording_loop)

    def _script(agent_name: str, turn: int, _inp: Any) -> list[Any]:
        if agent_name == "SYNAPSE Core":
            if turn == 1:
                return _tool_response_events(
                    "c1",
                    [
                        (
                            "create_agent",
                            {"name": "BREACH Worker", "role": "BREACH", "task": "Check endpoint"},
                        ),
                        ("wait_for_agents", {"reason": "Wait child"}),
                    ],
                )
            return _tool_response_events(
                f"c{turn}", [("finish_scan", {"executive_summary": "All done."})]
            )
        return _tool_response_events("b1", [("agent_finish", {"summary": "Worker ok"})])

    res = await run_synapse_scan(
        targets=[{"type": "local_code", "original": str(ws_dir), "workspace_subdir": "ws"}],
        run_dir=run_dir,
        run_id="root-cap",
        max_turns=250,
        settings=Settings(runtime=RuntimeSettings(child_max_turns=12)),
        session_bundle={"session": _InMemorySandboxSession(ws_dir)},
        provider=_FakeProvider(_ScriptedRouterModel(_script)),
        run_as=None,
    )
    assert res.status == "completed"
    assert seen_child_max_turns == [12]

    agents_doc = json.loads((run_dir / "state" / "agents.json").read_text(encoding="utf-8"))
    root_rows = [row for row in agents_doc["agents"] if row["agent_id"] == "core-root"]
    assert root_rows and root_rows[0]["status"] == "completed"
    assert "All done." in str(root_rows[0].get("summary") or "")


@pytest.mark.asyncio
async def test_stop_agent_ancestor_guard_finish_scan_reconcile_and_cumulative_turns(
    tmp_path: Path,
) -> None:
    from agents.tool_context import ToolContext

    from synapse.core.execution import AgentRunContext, run_agent_loop
    from synapse.core.hooks import LLM_TURN_KEY
    from synapse.report.state import ReportState
    from synapse.tools.agents_graph import finish_scan, stop_agent
    from synapse.tools.reporting import list_reports

    run_dir = tmp_path / "run-guards"
    coord = AgentCoordinator(
        run_id="guards",
        run_dir=run_dir,
        settings=Settings(runtime=RuntimeSettings(exclude_paths=["/logout"], max_rps=3.5)),
        session_bundle={"session": _InMemorySandboxSession(tmp_path)},
        provider=_FakeProvider(
            _ScriptedRouterModel(
                lambda _n, _t, _i: _tool_response_events(
                    "g", [("wait_for_agents", {"reason": "p"})]
                )
            )
        ),
        run_as=None,
    )
    rs = create_agent_session(run_dir, "core-root")
    coord.register_root(agent_id="core-root", name="Core", role="CORE", task="Root", session=rs)
    try:
        b1 = await coord.spawn_child(parent_id="core-root", name="B1", task="t1", role="BREACH")
        b2 = await coord.spawn_child(parent_id="core-root", name="B2", task="t2", role="BREACH")
        await asyncio.sleep(0.05)
        b1_items = await coord._sessions[b1.agent_id].get_items()
        assert any("/logout" in str(it) and "3.5 req/s" in str(it) for it in b1_items)
        with pytest.raises(PermissionError, match="ancestor"):
            await coord.stop_agent(requester_id=b1.agent_id, target_agent_id=b2.agent_id)
        stop_ctx: ToolContext[Any] = ToolContext(
            context={"role": "BREACH", "agent_id": b1.agent_id, "coordinator": coord},
            tool_name="stop_agent",
            tool_call_id="sa_perm",
            tool_arguments=json.dumps({"agent_id": b2.agent_id}),
        )
        stop_err = json.loads(
            await stop_agent.on_invoke_tool(stop_ctx, json.dumps({"agent_id": b2.agent_id}))
        )
        assert stop_err["success"] is False
        assert "ancestor" in stop_err["error"]
        stopped = await coord.stop_agent(requester_id="core-root", target_agent_id=b2.agent_id)
        assert b2.agent_id in stopped
    finally:
        await coord.shutdown_all()
        rs.close()

    # finish_scan rejects first attempt when unseen findings exist, then approves after.
    rstate = ReportState(run_dir / "rep", run_id="rep")
    rstate.add_finding(
        {
            "title": "Finding 1",
            "report_type": "vulnerability",
            "severity": "low",
            "cwe": "CWE-79",
        },
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
    )
    f_ctx: ToolContext[Any] = ToolContext(
        context={"role": "CORE", "agent_id": "core", "report_state": rstate},
        tool_name="finish_scan",
        tool_call_id="fs1",
        tool_arguments='{"executive_summary":"Initial"}',
    )
    first_finish = json.loads(
        await finish_scan.on_invoke_tool(f_ctx, '{"executive_summary":"Initial"}')
    )
    assert first_finish["success"] is False
    await list_reports.on_invoke_tool(f_ctx, "{}")
    second_finish = json.loads(
        await finish_scan.on_invoke_tool(f_ctx, '{"executive_summary":"Reconciled"}')
    )
    assert second_finish["success"] is True

    # Cumulative max_turns persists across resume cycles via LLM_TURN_KEY.
    class _WaitLoopModel(_ScriptedRouterModel):
        def __init__(self) -> None:
            super().__init__(
                lambda _n, _t, _i: _tool_response_events(
                    f"turn-{self.turns.get('Loop', 0)}",
                    [("load_skill", {"skill_name": "nonexistent_for_turn_step"})],
                )
            )

    loop_ctx = AgentRunContext(
        run_id="cum",
        run_dir=run_dir / "cum",
        agent_id="core",
        agent_name="Loop",
        role="CORE",
        is_root=True,
        extra={LLM_TURN_KEY: 2},
    )
    from synapse.agent.factory import build_synapse_agent
    from synapse.tools.load_skill import load_skill

    ag = build_synapse_agent(
        name="Loop",
        role="CORE",
        model_name="gpt-5",
        extra_tools=[load_skill],
        include_proxy_tools=False,
    )
    wait_model = _WaitLoopModel()
    loop_res = await run_agent_loop(
        agent=ag,
        run_ctx=loop_ctx,
        initial_input="check",
        max_turns=2,
        provider=_FakeProvider(wait_model),
    )
    assert loop_res.status == "completed"
    assert loop_res.requests == 0
    assert loop_ctx.extra[LLM_TURN_KEY] == 2


async def test_root_finalization_emits_single_completed_lifecycle_event(tmp_path: Path) -> None:
    from synapse.core.runner import _finalize_root_node

    run_dir = tmp_path / "run_root_once"
    bus = MissionEventBus(run_dir, run_id="root-once")
    coord = AgentCoordinator(
        run_id="root-once",
        run_dir=run_dir,
        settings=Settings(),
        event_bus=bus,
        provider=_FakeProvider(_ScriptedRouterModel(lambda _n, _t, _i: [])),
        report_state=ReportState(run_dir, run_id="root-once"),
    )
    root_sess = create_agent_session(run_dir, "core-root")
    coord.register_root(
        agent_id="core-root",
        name="SYNAPSE Core",
        role="CORE",
        task="Full scan",
        session=root_sess,
    )
    try:
        # Simulate run_agent_loop having already emitted completed lifecycle for SYNAPSE Core.
        bus.emit(
            "agent_lifecycle",
            agent_id="core-root",
            agent_name="SYNAPSE Core",
            role="CORE",
            data={"status": "completed", "cost_usd": 1.25, "requests": 5},
        )
        root_res = AgentLoopResult(
            agent_id="core-root",
            agent_name="SYNAPSE Core",
            role="CORE",
            status="completed",
            final_output="All checks done.",
        )
        _finalize_root_node(
            coord,
            root_result=root_res,
            root_ctx_extra={"_executive_summary": "All checks done."},
            root_cancelled=False,
            root_exc_error=None,
        )
        # Exception fallback (root_result=None) still emits one terminal lifecycle event.
        _finalize_root_node(
            coord,
            root_result=None,
            root_ctx_extra={},
            root_cancelled=False,
            root_exc_error="boom",
        )
    finally:
        await coord.shutdown_all()
        root_sess.close()
        bus.close()

    events = [
        json.loads(line)
        for line in bus.events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    core_lifecycle = [
        ev
        for ev in events
        if ev.get("type") == "agent_lifecycle" and ev.get("agent_id") == "core-root"
    ]
    assert [ev["data"]["status"] for ev in core_lifecycle] == ["completed", "failed"]
    assert coord.get_node("core-root").summary == "All checks done."  # type: ignore[union-attr]


@pytest.mark.asyncio
async def test_sanitize_session_for_resume_strips_dangling_and_keeps_matched(
    tmp_path: Path,
) -> None:
    from synapse.core.sessions import sanitize_session_for_resume

    session = create_agent_session(tmp_path / "run_san", "agent-san")
    try:
        await session.add_items(
            [
                {"role": "user", "content": "scan"},
                {
                    "type": "function_call",
                    "call_id": "ok_1",
                    "name": "exec_command",
                    "arguments": "{}",
                },
                {"type": "function_call_output", "call_id": "ok_1", "output": "ok"},
                {
                    "role": "assistant",
                    "content": "checking",
                    "tool_calls": [
                        {
                            "id": "chat_ok",
                            "type": "function",
                            "function": {"name": "a", "arguments": "{}"},
                        },
                        {
                            "id": "chat_bad",
                            "type": "function",
                            "function": {"name": "b", "arguments": "{}"},
                        },
                    ],
                },
                {"role": "tool", "tool_call_id": "chat_ok", "content": "done"},
                {
                    "type": "function_call",
                    "call_id": "dangling_1",
                    "name": "exec_command",
                    "arguments": "{}",
                },
                {
                    "type": "reasoning",
                    "id": "rs_orphan",
                    "summary": [{"type": "summary_text", "text": "..."}],
                },
            ]  # type: ignore[arg-type]
        )
        dropped = await sanitize_session_for_resume(session)
        assert dropped == 3
        kept = list(await session.get_items())
        assert len(kept) == 5
        assert kept[1]["call_id"] == "ok_1"  # type: ignore[typeddict-item]
        assert len(kept[3]["tool_calls"]) == 1  # type: ignore[typeddict-item]
        assert kept[3]["tool_calls"][0]["id"] == "chat_ok"  # type: ignore[typeddict-item]
    finally:
        session.close()


@pytest.mark.asyncio
async def test_crash_resume_single_and_multi_agent_roundtrip(tmp_path: Path) -> None:
    from synapse.llm.request_log import RequestLogger

    # 1) Single-agent resume hydrates prior spend, sanitizes calls, and enforces budget.
    single_dir = tmp_path / "run_single_resume"
    single_state = ReportState(single_dir, run_id="single-resume", scan_mode="standard")
    single_state.add_finding(
        {"title": "Prior XSS", "severity": "medium", "cwe": "CWE-79"},
        agent_id="breach-root",
        agent_name="SYNAPSE BREACH",
        role="BREACH",
    )
    single_log = RequestLogger(single_dir)
    single_log.log(
        agent_id="breach-root",
        role="BREACH",
        model="gpt-5",
        latency_ms=10.0,
        status="ok",
        input_tokens=100,
        output_tokens=20,
        cost_usd=1.20,
    )
    single_sess = create_agent_session(single_dir, "breach-root")
    await single_sess.add_items(
        [
            {"role": "user", "content": "INITIAL_PROMPT_DO_NOT_DUP"},
            {
                "type": "function_call",
                "call_id": "done_1",
                "name": "exec_command",
                "arguments": "{}",
            },
            {"type": "function_call_output", "call_id": "done_1", "output": "ok"},
            {
                "type": "function_call",
                "call_id": "crash_1",
                "name": "exec_command",
                "arguments": "{}",
            },
            {"type": "reasoning", "id": "rs_crash", "summary": []},
        ]  # type: ignore[arg-type]
    )
    single_sess.close()

    seen_single_inputs: list[str] = []

    def _single_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        _ = (agent_name, turn)
        seen_single_inputs.append(str(user_input))
        return _tool_response_events(
            "res_s1",
            [("agent_finish", {"summary": "Resumed single finished", "findings_summary": "1"})],
        )

    ws_single = tmp_path / "ws_single"
    ws_single.mkdir()
    res_single = await run_synapse_scan(
        targets=[{"type": "local_code", "name": "app", "path": str(ws_single)}],
        run_dir=single_dir,
        run_id="single-resume",
        workspace_mounts=[
            {"name": "app", "container_path": "/workspace/app", "host_path": str(ws_single)}
        ],
        role="BREACH",
        single_agent=True,
        is_whitebox=True,
        settings=Settings(llm=LlmSettings(max_budget_usd=1.10)),
        session_bundle={"session": _InMemorySandboxSession(tmp_path)},
        provider=_FakeProvider(_ScriptedRouterModel(_single_handler)),
        resume=True,
    )
    assert res_single.status == "stopped"
    assert res_single.total_cost_usd >= 1.20
    assert res_single.findings_count == 1
    assert not seen_single_inputs

    # Verify with sufficient budget it resumes without duplicating initial prompt.
    res_single_ok = await run_synapse_scan(
        targets=[{"type": "local_code", "name": "app", "path": str(ws_single)}],
        run_dir=single_dir,
        run_id="single-resume",
        workspace_mounts=[
            {"name": "app", "container_path": "/workspace/app", "host_path": str(ws_single)}
        ],
        role="BREACH",
        single_agent=True,
        is_whitebox=True,
        settings=Settings(llm=LlmSettings(max_budget_usd=5.0)),
        session_bundle={"session": _InMemorySandboxSession(tmp_path)},
        provider=_FakeProvider(_ScriptedRouterModel(_single_handler)),
        resume=True,
    )
    assert res_single_ok.status == "completed"
    assert any("Mission resumed after interruption" in txt for txt in seen_single_inputs)

    # 2) Multi-agent crash resume: restores graph, skips done, respawns active/queued.
    multi_dir = tmp_path / "run_multi_resume"
    ws_multi = tmp_path / "ws_multi"
    ws_multi.mkdir()
    ReportState(multi_dir, run_id="multi-resume", scan_mode="standard")
    seed_bus = MissionEventBus(multi_dir, run_id="multi-resume")
    seed_coord = AgentCoordinator(
        run_id="multi-resume",
        run_dir=multi_dir,
        settings=Settings(),
        event_bus=seed_bus,
        provider=_FakeProvider(_ScriptedRouterModel(lambda _n, _t, _i: [])),
    )
    core_sess = create_agent_session(multi_dir, "core-root")
    await core_sess.add_items([{"role": "user", "content": "root task"}])  # type: ignore[arg-type]
    seed_coord.register_root(
        agent_id="core-root",
        name="SYNAPSE Core",
        role="CORE",
        task="root task",
        session=core_sess,
    )
    done_node = seed_coord._nodes["breach-done"] = seed_coord.get_node("core-root").__class__(
        agent_id="breach-done",
        name="BREACH Done",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="already finished",
        status="completed",
        summary="done previously",
    )
    seed_coord._inboxes[done_node.agent_id] = []
    seed_coord._nodes["breach-active"] = seed_coord.get_node("core-root").__class__(
        agent_id="breach-active",
        name="BREACH Active",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="active task",
        skills=["vulnerabilities/idor"],
        status="running",
    )
    seed_coord._inboxes["breach-active"] = []
    seed_coord._nodes["breach-queued"] = seed_coord.get_node("core-root").__class__(
        agent_id="breach-queued",
        name="BREACH Queued",
        role="BREACH",
        parent_id="core-root",
        depth=1,
        task="queued task",
        skills=["vulnerabilities/xss"],
        status="queued",
    )
    seed_coord._inboxes["breach-queued"] = []
    seed_coord._next_child_seq = 3
    seed_coord.send_message(
        sender_id="breach-done",
        target_agent_id="core-root",
        message="Found endpoint /api/items before interruption",
    )
    seed_coord._persist_locked()
    active_sess = create_agent_session(multi_dir, "breach-active")
    await active_sess.add_items(
        [
            {"role": "user", "content": "active earlier"},
            {
                "type": "function_call",
                "call_id": "hang_1",
                "name": "exec_command",
                "arguments": "{}",
            },
        ]  # type: ignore[arg-type]
    )
    active_sess.close()
    core_sess.close()
    seed_bus.close()

    invoked_agents: list[str] = []

    def _multi_resume_handler(agent_name: str, turn: int, user_input: Any) -> list[Any]:
        _ = (turn, user_input)
        invoked_agents.append(agent_name)
        if agent_name == "SYNAPSE Core":
            if turn == 1:
                return _tool_response_events(
                    "core_res_1",
                    [("wait_for_agents", {"reason": "Await respawned BREACH children"})],
                )
            return _tool_response_events(
                "core_res_2",
                [("finish_scan", {"executive_summary": "Resumed multi-agent scan complete."})],
            )
        return _tool_response_events(
            f"child_{agent_name}_{turn}",
            [
                (
                    "agent_finish",
                    {"summary": f"{agent_name} resumed & completed", "findings_summary": "0"},
                )
            ],
        )

    res_multi = await run_synapse_scan(
        targets=[{"type": "local_code", "name": "app", "path": str(ws_multi)}],
        run_dir=multi_dir,
        run_id="multi-resume",
        workspace_mounts=[
            {"name": "app", "container_path": "/workspace/app", "host_path": str(ws_multi)}
        ],
        role="CORE",
        single_agent=False,
        is_whitebox=True,
        session_bundle={"session": _InMemorySandboxSession(tmp_path)},
        provider=_FakeProvider(_ScriptedRouterModel(_multi_resume_handler)),
        resume=True,
    )
    assert res_multi.status == "completed"
    assert res_multi.agents_count == 4
    assert "BREACH Done" not in invoked_agents
    assert "BREACH Active" in invoked_agents
    assert "BREACH Queued" in invoked_agents
    assert "SYNAPSE Core" in invoked_agents
    snap = json.loads((multi_dir / "state" / "agents.json").read_text(encoding="utf-8"))
    assert snap["root_id"] == "core-root"
    assert snap["next_child_seq"] >= 3


@pytest.mark.asyncio
async def test_spawn_child_rollback_on_failure_and_telemetry_coarse_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import synapse.core.agents as agents_mod
    from synapse.tools.blackboard import CoverageStore

    run_dir = tmp_path / "run_rollback"
    cov = CoverageStore(run_dir)
    rep = ReportState(run_dir, run_id="rollback-test", scan_mode="standard")
    coord = AgentCoordinator(
        run_id="rollback-test",
        run_dir=run_dir,
        settings=Settings(),
        coverage_store=cov,
        report_state=rep,
        provider=_FakeProvider(_ScriptedRouterModel(lambda _n, _t, _i: [])),
    )
    root_sess = create_agent_session(run_dir, "core-root")
    coord.register_root(
        agent_id="core-root",
        name="SYNAPSE Core",
        role="CORE",
        task="root task",
        session=root_sess,
    )

    with pytest.raises(ValueError):
        await coord.spawn_child(
            parent_id="core-root",
            name="BadSkill",
            task="should fail validation before mutation",
            skills=["vulnerabilities/definitely_not_a_real_skill"],
        )
    assert len(coord._nodes) == 1
    assert coord._next_child_seq == 1

    def _boom_session(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("disk session creation failed")

    monkeypatch.setattr(agents_mod, "create_agent_session", _boom_session)
    with pytest.raises(RuntimeError, match="disk session creation failed"):
        await coord.spawn_child(
            parent_id="core-root",
            name="SessionFail",
            task="rollback registered node",
            skills=[],
        )
    assert len(coord._nodes) == 1
    assert list(coord._inboxes.keys()) == ["core-root"]

    cov.record(
        surface="/api/users",
        category="idor",
        outcome="reported",
        evidence="ok",
        report_id="vuln-0001",
        agent_id="b1",
        agent_name="BREACH",
        role="BREACH",
    )
    telem_clean = coord.mission_telemetry()
    assert telem_clean["coverage"] == {
        "total": 1,
        "reported": 1,
        "ruled_out": 0,
        "no_issue_found": 0,
        "not_applicable": 0,
        "needs_follow_up": 0,
    }
    assert telem_clean["dependency_reports"] == 0
    assert "coarse=" not in "\n".join(AgentCoordinator._format_telemetry_lines(telem_clean))

    cov.record(
        surface="XSS",
        category="xss",
        outcome="no_issue_found",
        evidence="clean",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
    )
    telem_safe = coord.mission_telemetry()
    assert telem_safe["coverage"]["no_issue_found"] == 1
    assert "Coverage Ledger (2): reported=1, ruled_out=0, no_issue_found=1" in "\n".join(
        AgentCoordinator._format_telemetry_lines(telem_safe)
    )


@pytest.mark.asyncio
async def test_phase2_wait_mode_all_and_reset_dynamic_loaded_skills(tmp_path: Path) -> None:
    from synapse.core.sessions import create_agent_session
    from synapse.tools.agents_graph import wait_for_agents

    run_dir = tmp_path / "run_wait_all"
    bus = MissionEventBus(run_dir, run_id="wait-all")
    coord = AgentCoordinator(
        run_id="wait-all",
        run_dir=run_dir,
        settings=Settings(),
        event_bus=bus,
        report_state=ReportState(run_dir, run_id="wait-all"),
    )
    root_sess = create_agent_session(run_dir, "core-root")
    try:
        coord.register_root(
            agent_id="core-root", name="CORE", role="CORE", task="Root", session=root_sess
        )
        with coord._lock:
            from synapse.core.agents import AgentNode

            coord._nodes["b1"] = AgentNode(
                agent_id="b1", name="B1", role="BREACH", parent_id="core-root",
                depth=1, task="Very long task " * 100, skills=["vulnerabilities/xss"],
                requested_skills=["vulnerabilities/xss"], status="running",
            )
            coord._nodes["b2"] = AgentNode(
                agent_id="b2", name="B2", role="BREACH", parent_id="core-root",
                depth=1, task="T2", skills=[], requested_skills=[], status="running",
            )
        from agents.tool_context import ToolContext

        ctx = ToolContext(
            context={
                "run_dir": str(run_dir),
                "agent_id": "core-root",
                "role": "CORE",
                "coordinator": coord,
            },
            tool_name="wait_for_agents",
            tool_call_id="c-wait-all",
            tool_arguments="{}",
        )
        wait_res = json.loads(
            await wait_for_agents.on_invoke_tool(
                ctx, json.dumps({"reason": "Wave 1", "agent_ids": ["b1", "b2"], "wait_mode": "all"})
            )
        )
        assert wait_res["status"] == "waiting"
        assert wait_res["wait_mode"] == "all"

        wake_evt = coord._wake_events["core-root"]
        with coord._lock:
            coord._nodes["b1"].status = "completed"
            coord._notify_waiters_locked("b1")
        assert wake_evt.is_set() is False

        with coord._lock:
            coord._nodes["b2"].status = "completed"
            coord._notify_waiters_locked("b2")
        assert wake_evt.is_set() is True

        wake_payload = await coord.await_wakeup("core-root")
        b1_row = next(a for a in wake_payload["agents"] if a["agent_id"] == "b1")
        assert "task" not in b1_row
        assert "summary_preview" in b1_row

        coord.record_loaded_skills("b1", ["vulnerabilities/idor"])
        assert "vulnerabilities/idor" in coord.get_node("b1").skills  # type: ignore[union-attr]
        reset_list = coord.reset_dynamic_loaded_skills("b1")
        assert reset_list == ["vulnerabilities/xss"]
    finally:
        root_sess.close()
        bus.close()
