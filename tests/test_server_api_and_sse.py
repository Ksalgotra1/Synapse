"""Tests for FastAPI REST endpoints, native SSE streaming/reconnect, steering, & lifecycle."""

from __future__ import annotations

import asyncio
import json
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import fastapi.routing
import fastapi.sse
import httpx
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
    ResponseReasoningSummaryTextDeltaEvent,
)

from synapse.config.settings import GitHubSettings, ServerSettings, Settings
from synapse.server.app import create_app
from synapse.server.manager import MissionManager
from tests.test_remediation_pipeline import _LocalFsSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path


@dataclass
class _CapturedSSEEvent:
    event_id: str | None
    event_type: str | None
    data: str | None
    comment: str | None = None


class _ASGIStreamDriver:
    """Direct ASGI incremental reader supporting infinite SSE streams & explicit disconnect."""

    def __init__(
        self,
        app: Any,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._app = app
        self._path, _, raw_query = path.partition("?")
        self._query = raw_query.encode("ascii")
        self._headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in (headers or {}).items()
        ]
        self._chunk_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._started = asyncio.Event()
        self._disconnect = asyncio.Event()
        self.status_code: int = 0
        self.response_headers: dict[str, str] = {}
        self._buffer = ""
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": self._path,
            "raw_path": self._path.encode("ascii"),
            "query_string": self._query,
            "headers": self._headers,
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 50000),
            "root_path": "",
        }
        sent_request = False

        async def receive() -> dict[str, Any]:
            nonlocal sent_request
            if not sent_request:
                sent_request = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await self._disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            mtype = message["type"]
            if mtype == "http.response.start":
                self.status_code = int(message["status"])
                self.response_headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in message.get("headers") or ()
                }
                self._started.set()
            elif mtype == "http.response.body":
                body = message.get("body", b"")
                if body:
                    await self._chunk_queue.put(body)
                if not message.get("more_body", False):
                    await self._chunk_queue.put(None)

        async def _runner() -> None:
            try:
                await self._app(scope, receive, send)
            finally:
                self._started.set()
                await self._chunk_queue.put(None)

        self._task = asyncio.create_task(_runner())
        await asyncio.wait_for(self._started.wait(), timeout=5.0)

    async def next_frame(self, timeout: float = 5.0) -> _CapturedSSEEvent | None:
        while True:
            sep_idx = self._buffer.find("\n\n")
            if sep_idx != -1:
                block = self._buffer[:sep_idx]
                self._buffer = self._buffer[sep_idx + 2 :]
                return _parse_sse_block(block)
            chunk = await asyncio.wait_for(self._chunk_queue.get(), timeout=timeout)
            if chunk is None:
                if self._buffer.strip():
                    rem = self._buffer
                    self._buffer = ""
                    return _parse_sse_block(rem)
                return None
            self._buffer += chunk.decode("utf-8", errors="replace").replace("\r\n", "\n")

    async def aclose(self) -> None:
        self._disconnect.set()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)


def _parse_sse_block(block: str) -> _CapturedSSEEvent:
    eid: str | None = None
    etype: str | None = None
    data_lines: list[str] = []
    comments: list[str] = []
    for line in block.splitlines():
        if line.startswith(":"):
            comments.append(line[1:].strip())
        elif line.startswith("id:"):
            eid = line[3:].strip()
        elif line.startswith("event:"):
            etype = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    return _CapturedSSEEvent(
        event_id=eid,
        event_type=etype,
        data="\n".join(data_lines) if data_lines else None,
        comment="\n".join(comments) if comments else None,
    )


def _init_git_repo(repo: Path, filename: str, content: str) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    (repo / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )


class _ScriptedServerModel(Model):
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.call_count = 0
        self.seen_instructions: list[str] = []
        self.seen_inputs: list[Any] = []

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
        self.call_count += 1
        self.seen_instructions.append(system_instructions or "")
        self.seen_inputs.append(input)
        async for ev in self._handler(self.call_count, system_instructions or "", input):
            yield ev


class _RoleRoutingProvider(ModelProvider):
    def __init__(self, handler_factory: Any) -> None:
        self._handler_factory = handler_factory
        self._models: dict[str, Model] = {}

    def get_model(self, model_name: str | None) -> Model:
        key = str(model_name or "default")
        if key not in self._models:
            self._models[key] = self._handler_factory(model_name)
        return self._models[key]


def _tool_turn(call_id: str, name: str, args: dict[str, Any], *, resp_id: str) -> list[Any]:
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
        usage={"input_tokens": 100, "output_tokens": 25, "total_tokens": 125},
    )
    return [
        ResponseReasoningSummaryTextDeltaEvent(
            type="response.reasoning_summary_text.delta",
            delta="Inspecting endpoint...",
            item_id=f"rs_{call_id}",
            output_index=0,
            sequence_number=0,
            summary_index=0,
        ),
        ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=call,
            output_index=0,
            sequence_number=1,
        ),
        ResponseCompletedEvent(type="response.completed", response=resp, sequence_number=2),
    ]


def _text_turn(text: str, *, resp_id: str) -> list[Any]:
    msg = ResponseOutputMessage(
        id=f"msg_{resp_id}",
        role="assistant",
        status="completed",
        type="message",
        content=[ResponseOutputText(annotations=[], text=text, type="output_text")],
    )
    resp = Response.model_construct(
        id=resp_id,
        created_at=2.0,
        model="gpt-5",
        object="response",
        output=[msg],
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
        usage={"input_tokens": 80, "output_tokens": 15, "total_tokens": 95},
    )
    return [
        ResponseOutputItemDoneEvent(
            type="response.output_item.done",
            item=msg,
            output_index=0,
            sequence_number=1,
        ),
        ResponseCompletedEvent(type="response.completed", response=resp, sequence_number=2),
    ]


def _make_full_lifecycle_provider(target_repo: Path) -> _RoleRoutingProvider:
    role_turns: dict[str, int] = {"BREACH": 0, "MEND": 0, "GATE": 0}

    async def _breach_turns(turn: int, _inst: str, _inp: Any) -> AsyncIterator[Any]:
        if turn == 1:
            for item in _tool_turn(
                "b_tm",
                "save_threat_model",
                {"target": str(target_repo), "content": "Threat model: API endpoints"},
                resp_id="r_b1",
            ):
                yield item
        elif turn == 2:
            for item in _tool_turn(
                "b_cov",
                "record_coverage",
                {
                    "surface": "/items/{id}",
                    "outcome": "needs_follow_up",
                    "evidence": "Checking auth boundary",
                },
                resp_id="r_b2",
            ):
                yield item
        elif turn == 3:
            for item in _tool_turn(
                "b_note",
                "create_note",
                {"title": "Recon", "content": "Found route handler", "category": "recon"},
                resp_id="r_b3",
            ):
                yield item
        elif turn == 4:
            for item in _tool_turn(
                "b_vuln",
                "create_vulnerability_report",
                {
                    "title": "Missing ownership validation on item lookup",
                    "description": "Caller can read other owners records.",
                    "impact": "Unauthorized data exposure.",
                    "target": str(target_repo),
                    "technical_analysis": "handler.py does not compare caller user with owner.",
                    "poc_description": "GET /items/2 as user 1 returns 200 OK.",
                    "poc_script_code": "assert handle('u1', 'u2') is True",
                    "remediation_steps": "Enforce owner == current_user.",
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
                    "counterevidence": "Verified unpatched response lacks ownership check.",
                    "confidence": "high",
                    "confidence_rationale": "Direct assertion reproduced missing authZ check.",
                    "severity_change_conditions": "Reduced if proxy enforces object ACL.",
                    "cwe": "CWE-639",
                    "endpoint": "/items/{id}",
                    "method": "GET",
                    "code_locations": [
                        {"file": "handler.py", "start_line": 1, "end_line": 3}
                    ],
                },
                resp_id="r_b4",
            ):
                yield item
        elif turn == 5:
            for item in _tool_turn(
                "b_fin",
                "agent_finish",
                {"summary": "Assessment complete with 1 confirmed finding.", "findings_count": 1},
                resp_id="r_b5",
            ):
                yield item
        else:
            for item in _text_turn("Complete", resp_id="r_b_end"):
                yield item

    def _factory(_model_name: str | None) -> Model:
        async def _dispatch(_turn: int, inst: str, inp: Any) -> AsyncIterator[Any]:
            inp_text = json.dumps(inp, default=str)
            if "<remediation_task>" in inp_text or '<role_directive role="MEND">' in inst:
                role_turns["MEND"] += 1
                mturn = role_turns["MEND"]
                if mturn == 1:
                    cmd = (
                        'python3 -c "from pathlib import Path; '
                        "p = Path('/tmp/synapse-scratch/vuln-0001/handler.py'); "
                        "p.write_text('def handle(user, owner):\\n    return user == owner\\n')\""
                    )
                    for item in _tool_turn(
                        "m_edit", "exec_command", {"cmd": cmd}, resp_id="r_m1"
                    ):
                        yield item
                else:
                    for item in _tool_turn(
                        "m_fin",
                        "agent_finish",
                        {
                            "summary": (
                                "Enforced ownership check.\n\n"
                                "## Suggested PR Summary\nRequire matching owner."
                            )
                        },
                        resp_id="r_m2",
                    ):
                        yield item
                return
            if "<gate_audit_task>" in inp_text or '<role_directive role="GATE">' in inst:
                role_turns["GATE"] += 1
                sha = ""
                for tok in inp_text.replace("\\n", " ").replace("`", " ").split():
                    if len(tok) == 64 and all(c in "0123456789abcdefABCDEF" for c in tok):
                        sha = tok
                        break
                verdict = {
                    "decision": "approve",
                    "diff_sha256": sha,
                    "reason": "Ownership validation is minimal and preserves valid callers.",
                    "scope": "handler.py",
                }
                for item in _tool_turn(
                    "g_fin",
                    "agent_finish",
                    {"summary": json.dumps(verdict)},
                    resp_id="r_g1",
                ):
                    yield item
                return
            role_turns["BREACH"] += 1
            async for item in _breach_turns(role_turns["BREACH"], inst, inp):
                yield item

        return _ScriptedServerModel(_dispatch)

    return _RoleRoutingProvider(_factory)


async def test_healthz_mission_artifacts_remediate_and_pr(tmp_path: Path) -> None:
    repo = tmp_path / "target_repo"
    _init_git_repo(repo, "handler.py", "def handle(user, owner):\n    return True\n")
    runs_root = tmp_path / "runs"
    cleaned_sessions: list[str] = []

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        ws_root = tmp_path / f"ws-{scan_id}"
        scratch_root = tmp_path / f"scratch-{scan_id}"
        sub = ws_root / repo.name
        if not sub.exists():
            subprocess.run(
                ["git", "clone", str(repo), str(sub)],
                check=True,
                capture_output=True,
            )
        return {
            "session": _LocalFsSandboxSession(ws_root, scratch_root),
            "caido_client": None,
            "host_caido_url": "http://127.0.0.1:49999",
        }

    async def _clean(scan_id: str) -> None:
        cleaned_sessions.append(scan_id)

    mgr = MissionManager(
        settings=Settings(),
        runs_root=runs_root,
        provider=_make_full_lifecycle_provider(repo),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(manager=mgr, runs_root=runs_root)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        h = await client.get("/healthz")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        create_resp = await client.post(
            "/api/missions",
            json={"targets": [str(repo)], "single_agent": True},
        )
        assert create_resp.status_code == 201
        mid = create_resp.json()["mission_id"]

        for _ in range(80):
            detail = await client.get(f"/api/missions/{mid}")
            if detail.json()["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        detail_json = detail.json()
        assert detail_json["status"] == "completed"
        assert detail_json["findings_count"] == 1
        assert detail_json["has_report"] is True
        assert detail_json["has_sarif"] is True
        assert detail_json["ledger"]["requests"] >= 5

        listed = await client.get("/api/missions")
        assert any(m["mission_id"] == mid for m in listed.json())

        findings = await client.get(f"/api/missions/{mid}/findings")
        assert findings.status_code == 200
        assert findings.json()["total"] == 1

        bb = await client.get(f"/api/missions/{mid}/blackboard")
        assert bb.status_code == 200
        assert len(bb.json()["threat_models"]) == 1
        assert len(bb.json()["coverage"]) == 1
        assert len(bb.json()["notes"]) == 1

        md = await client.get(f"/api/missions/{mid}/report")
        assert md.status_code == 200
        assert "Missing ownership validation" in md.text

        sarif = await client.get(f"/api/missions/{mid}/sarif")
        assert sarif.status_code == 200
        assert sarif.json()["version"] == "2.1.0"

        rem_resp = await client.post(
            f"/api/missions/{mid}/findings/vuln-0001/remediate",
            json={"wait": True},
        )
        assert rem_resp.status_code == 200
        rem_data = rem_resp.json()
        assert rem_data["approved"] is True
        assert len(rem_data["diff_sha256"]) == 64

        fdetail = await client.get(f"/api/missions/{mid}/findings/vuln-0001")
        assert fdetail.status_code == 200
        assert "return user == owner" in (fdetail.json()["patch_diff"] or "")

        pr_resp = await client.post(
            f"/api/missions/{mid}/findings/vuln-0001/pr",
            json={"publish": False},
        )
        assert pr_resp.status_code == 200
        pr_data = pr_resp.json()
        assert pr_data["branch_name"] == "synapse/fix-vuln-0001"
        assert pr_data["status"] == "staged"

        # Completed SSE replay returns finite stream via standard httpx ASGITransport.
        sse_replay = await client.get(f"/api/missions/{mid}/events?follow=false")
        assert sse_replay.status_code == 200
        assert "finding_reported" in sse_replay.text
        assert "gate_verdict" in sse_replay.text

    assert len(cleaned_sessions) >= 2


async def test_sse_live_stream_keepalive_reconnect_and_disconnect(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    repo = tmp_path / "sse_repo"
    _init_git_repo(repo, "app.py", "x = 1\n")
    runs_root = tmp_path / "runs"

    gate_open = asyncio.Event()

    async def _slow_core(turn: int, _inst: str, _inp: Any) -> AsyncIterator[Any]:
        await gate_open.wait()
        for item in _tool_turn(
            f"f_{turn}",
            "finish_scan",
            {"executive_summary": "Done"},
            resp_id=f"r_{turn}",
        ):
            yield item

    model_instance = _ScriptedServerModel(_slow_core)

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return model_instance

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "session": _LocalFsSandboxSession(tmp_path / "ws", tmp_path / "scratch"),
            "caido_client": None,
            "host_caido_url": "http://127.0.0.1:48080",
        }

    async def _clean(scan_id: str) -> None:
        return None

    monkeypatch.setattr(fastapi.sse, "_PING_INTERVAL", 0.05)
    monkeypatch.setattr(fastapi.routing, "_PING_INTERVAL", 0.05)

    mgr = MissionManager(
        settings=Settings(),
        runs_root=runs_root,
        provider=_Provider(),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(manager=mgr, runs_root=runs_root)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/missions",
            json={"targets": [str(repo)], "single_agent": True, "role": "CORE"},
        )
        mid = resp.json()["mission_id"]

    await asyncio.sleep(0.05)
    bus = mgr._missions[mid].bus

    stream1 = _ASGIStreamDriver(app, f"/api/missions/{mid}/events")
    await stream1.start()
    assert stream1.status_code == 200
    assert stream1.response_headers["content-type"].startswith("text/event-stream")
    assert stream1.response_headers["cache-control"] == "no-cache"
    assert stream1.response_headers["x-accel-buffering"] == "no"

    first_frame = await stream1.next_frame(timeout=3.0)
    assert first_frame is not None
    last_id = int(first_frame.event_id or "1")

    bus.emit(
        "mission_status",
        agent_id="mission",
        agent_name="SYNAPSE",
        role="CORE",
        data={"status": "probing", "message": "live check"},
    )
    live_frame = await stream1.next_frame(timeout=3.0)
    assert live_frame is not None and live_frame.data is not None
    assert "live check" in live_frame.data or int(live_frame.event_id or 0) > last_id
    while live_frame is not None:
        if live_frame.event_id:
            last_id = int(live_frame.event_id)
        if live_frame.data and "live check" in live_frame.data:
            break
        live_frame = await stream1.next_frame(timeout=3.0)

    # Verify keepalive comment ping while generator idles.
    ping_frame = await stream1.next_frame(timeout=2.0)
    assert ping_frame is not None
    assert ping_frame.comment == "ping"

    # Explicit client disconnect tears down EventBus subscriber cleanly.
    await stream1.aclose()
    await asyncio.sleep(0.05)
    assert len(bus._subscribers) == 0

    # Reconnect with Last-Event-ID replays strictly unseen future events without duplicates.
    missed_ev = bus.emit(
        "finding_reported",
        agent_id="core-root",
        agent_name="CORE",
        role="CORE",
        data={"report_id": "vuln-0099", "title": "After reconnect", "severity": "medium"},
    )
    stream2 = _ASGIStreamDriver(
        app,
        f"/api/missions/{mid}/events",
        headers={"Last-Event-ID": str(last_id)},
    )
    await stream2.start()
    gate_open.set()
    seen_ids: list[int] = []
    while True:
        ev = await stream2.next_frame(timeout=3.0)
        if ev is None:
            break
        if ev.event_id:
            seen_ids.append(int(ev.event_id))
        if ev.event_id == str(missed_ev.id) and bus.is_closed:
            break
    await stream2.aclose()
    assert all(eid > last_id for eid in seen_ids)
    assert missed_ev.id in seen_ids
    await mgr.shutdown()


async def test_live_midturn_steering_single_agent_and_wait_for_user(tmp_path: Path) -> None:
    repo = tmp_path / "steer_repo"
    _init_git_repo(repo, "app.py", "x = 1\n")
    runs_root = tmp_path / "runs"

    hold_tool = asyncio.Event()
    tool_started = asyncio.Event()
    prompt_asked = asyncio.Event()
    seen_inst: list[str] = []
    seen_prompt_answer: list[str] = []

    async def _steering_turns(turn: int, inst: str, inp: Any) -> AsyncIterator[Any]:
        seen_inst.append(inst)
        if turn == 1:
            # First call a shell tool, pause inside session.exec so operator can steer mid-streak!
            for item in _tool_turn(
                "s_1", "exec_command", {"cmd": "echo WAIT_HOLD"}, resp_id="rs_1"
            ):
                yield item
        elif turn == 2:
            # Verify mid-turn instruction arrived on the very next turn inside the same cycle!
            for item in _tool_turn(
                "s_ask",
                "wait_for_user",
                {"prompt": "Provide staging tenant slug", "reason": "RBAC test"},
                resp_id="rs_2",
            ):
                yield item
        elif turn == 3:
            seen_prompt_answer.append(json.dumps(inp))
            for item in _tool_turn(
                "s_fin",
                "finish_scan",
                {"executive_summary": "Done after operator steering"},
                resp_id="rs_3",
            ):
                yield item
        else:
            for item in _text_turn("Done", resp_id="rs_done"):
                yield item

    class _SteerSandbox(_LocalFsSandboxSession):
        async def _exec_internal(self, *command: str | Path, timeout: float | None = None) -> Any:
            if "WAIT_HOLD" in " ".join(str(c) for c in command):
                tool_started.set()
                await hold_tool.wait()
            return await super()._exec_internal(*command, timeout=timeout)

    shared_steer_model = _ScriptedServerModel(_steering_turns)

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return shared_steer_model

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "session": _SteerSandbox(tmp_path / "ws_s", tmp_path / "sc_s"),
            "caido_client": None,
            "host_caido_url": "http://127.0.0.1:48080",
        }

    async def _clean(scan_id: str) -> None:
        return None

    mgr = MissionManager(
        settings=Settings(),
        runs_root=runs_root,
        provider=_Provider(),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(manager=mgr, runs_root=runs_root)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/missions",
            json={
                "targets": [str(repo)],
                "single_agent": True,
                "role": "CORE",
                "interactive": True,
            },
        )
        mid = resp.json()["mission_id"]

        await asyncio.wait_for(tool_started.wait(), timeout=5.0)
        steer_resp = await client.post(
            f"/api/missions/{mid}/agents/core-root/steer",
            json={"message": "Prioritize multi-tenant header checks", "priority": "urgent"},
        )
        assert steer_resp.status_code == 200
        assert steer_resp.json()["mode"] == "single_agent_inbox"
        hold_tool.set()

        # Wait until agent hits wait_for_user interactive pause.
        for _ in range(100):
            d = (await client.get(f"/api/missions/{mid}")).json()
            if d.get("pending_user_prompt") is not None:
                prompt_asked.set()
                break
            await asyncio.sleep(0.02)
        assert prompt_asked.is_set()

        reply_resp = await client.post(
            f"/api/missions/{mid}/agents/core-root/steer",
            json={"message": "tenant=acme-staging"},
        )
        assert reply_resp.status_code == 200
        assert reply_resp.json()["mode"] == "user_input_response"

        for _ in range(100):
            final = (await client.get(f"/api/missions/{mid}")).json()
            if final["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        assert final["status"] == "completed"
        assert any("[LIVE OPERATOR / COORDINATION MESSAGES]" in i for i in seen_inst)
        assert any("Prioritize multi-tenant header checks" in i for i in seen_inst)
        assert any("acme-staging" in s for s in seen_prompt_answer)

        # Steering an inactive mission returns 409 Conflict cleanly.
        stale = await client.post(
            f"/api/missions/{mid}/agents/core-root/steer",
            json={"message": "too late"},
        )
        assert stale.status_code == 409


async def test_server_security_guards_auth_cancel_and_lifespan_cleanup(tmp_path: Path) -> None:
    repo = tmp_path / "sec_repo"
    _init_git_repo(repo, "app.py", "x = 1\n")
    runs_root = tmp_path / "runs"
    cleaned: list[str] = []
    block_scan = asyncio.Event()

    async def _blocking_turns(turn: int, _inst: str, _inp: Any) -> AsyncIterator[Any]:
        await block_scan.wait()
        for item in _text_turn("done", resp_id="r"):
            yield item

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return _ScriptedServerModel(_blocking_turns)

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "session": _LocalFsSandboxSession(tmp_path / "w", tmp_path / "s"),
            "caido_client": None,
        }

    async def _clean(scan_id: str) -> None:
        cleaned.append(scan_id)

    cfg = Settings(
        server=ServerSettings(api_key="top-secret-token", cors_origins=["*"]),
        github=GitHubSettings(token=None),
    )
    mgr = MissionManager(
        settings=cfg,
        runs_root=runs_root,
        provider=_Provider(),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(settings=cfg, runs_root=runs_root, manager=mgr)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # /healthz remains accessible while /api/* enforces API key.
        assert (await client.get("/healthz")).status_code == 200
        assert (await client.get("/api/missions")).status_code == 401
        headers = {"Authorization": "Bearer top-secret-token"}
        assert (await client.get("/api/missions", headers=headers)).status_code == 200

        # Path traversal & invalid identifier IDs rejected cleanly.
        trav = await client.get("/api/missions/..%2Fetc/findings", headers=headers)
        assert trav.status_code in (400, 404)
        bad_id = await client.get("/api/missions/bad$id/findings", headers=headers)
        assert bad_id.status_code == 400
        assert (await client.get("/api/missions/nonexistent", headers=headers)).status_code == 404

        created = await client.post(
            "/api/missions",
            headers=headers,
            json={"targets": [str(repo)], "single_agent": True, "role": "CORE"},
        )
        mid = created.json()["mission_id"]
        await asyncio.sleep(0.05)

        cancelled = await client.post(f"/api/missions/{mid}/cancel", headers=headers)
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "stopped"

    # Explicit shutdown reaps everything cleanly even if tasks are still open.
    await mgr.shutdown()
    assert mid in cleaned


async def test_async_remediation_202_security_md_policy_block_and_wait_wakeup(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "policy_repo"
    _init_git_repo(repo, "handler.py", "def handle(user, owner):\n    return True\n")
    (repo / "SECURITY.md").write_text(
        "# Security Policy\nPlease report vulnerabilities privately via security@example.com.\n"
        "Do NOT open public pull requests or issues for unpatched flaws.\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "SECURITY.md"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add security policy"],
        check=True,
        capture_output=True,
    )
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

    # 1. Async 202 remediation + SECURITY.md private disclosure policy enforcement.
    mgr = MissionManager(
        settings=Settings(),
        runs_root=runs_root,
        provider=_make_full_lifecycle_provider(repo),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = create_app(manager=mgr, runs_root=runs_root)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/missions",
            json={"targets": [str(repo)], "single_agent": True},
        )
        mid = resp.json()["mission_id"]
        for _ in range(80):
            d = (await client.get(f"/api/missions/{mid}")).json()
            if d["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        assert d["status"] == "completed"

        queued_rem = await client.post(
            f"/api/missions/{mid}/findings/vuln-0001/remediate",
            json={"wait": False},
        )
        assert queued_rem.status_code == 202
        assert queued_rem.json()["status"] == "queued"

        for _ in range(100):
            fdetail = (await client.get(f"/api/missions/{mid}/findings/vuln-0001")).json()
            if fdetail.get("gate_verdict") and fdetail["gate_verdict"]["decision"] == "approve":
                break
            await asyncio.sleep(0.02)
        assert fdetail["gate_verdict"]["decision"] == "approve"

        sse = await client.get(f"/api/missions/{mid}/events?follow=false")
        assert "gate_verdict" in sse.text

        blocked_pr = await client.post(
            f"/api/missions/{mid}/findings/vuln-0001/pr",
            json={"publish": True},
        )
        assert blocked_pr.status_code == 200
        pr_json = blocked_pr.json()
        assert pr_json["blocked_by_policy"] is True
        assert pr_json["status"] == "blocked_by_security_policy"
    await mgr.shutdown()

    # 2. Multi-agent waiting CORE wakeup via operator steer endpoint.
    child_gate = asyncio.Event()
    role_turns = {"CORE": 0, "BREACH": 0}

    def _core_events(cturn: int) -> list[Any]:
        if cturn == 1:
            return _tool_turn(
                "ca_1",
                "create_agent",
                {"name": "Slow-Worker", "task": "Inspect auth", "role": "BREACH"},
                resp_id="rc1",
            )
        if cturn == 2:
            return _tool_turn(
                "cw_1",
                "wait_for_agents",
                {"reason": "Waiting for worker", "timeout_seconds": 60},
                resp_id="rc2",
            )
        if cturn == 3:
            child_gate.set()
            return _tool_turn(
                "cw_2",
                "wait_for_agents",
                {"reason": "Waiting for worker completion", "timeout_seconds": 60},
                resp_id="rc3",
            )
        if cturn == 4:
            return _tool_turn(
                "cf_1",
                "finish_scan",
                {"executive_summary": "Woken cleanly by operator steer"},
                resp_id="rc4",
            )
        return _text_turn("Done", resp_id="rc_done")

    def _multi_factory(_model_name: str | None) -> Model:
        async def _dispatch(_turn: int, inst: str, _inp: Any) -> AsyncIterator[Any]:
            if '<role_directive role="CORE">' in inst:
                role_turns["CORE"] += 1
                for item in _core_events(role_turns["CORE"]):
                    yield item
                return

            role_turns["BREACH"] += 1
            bturn = role_turns["BREACH"]
            await child_gate.wait()
            ev_list = (
                _tool_turn(
                    "bf_1",
                    "agent_finish",
                    {"summary": "Worker complete", "findings_count": 0},
                    resp_id="rb1",
                )
                if bturn == 1
                else _text_turn("Done", resp_id="rb_done")
            )
            for item in ev_list:
                yield item

        return _ScriptedServerModel(_dispatch)

    mgr2 = MissionManager(
        settings=Settings(),
        runs_root=tmp_path / "runs2",
        provider=_RoleRoutingProvider(_multi_factory),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app2 = create_app(manager=mgr2, runs_root=tmp_path / "runs2")
    transport2 = httpx.ASGITransport(app=app2)
    async with httpx.AsyncClient(transport=transport2, base_url="http://test") as client2:
        created = await client2.post(
            "/api/missions",
            json={"targets": [str(repo)], "single_agent": False, "role": "CORE"},
        )
        mid2 = created.json()["mission_id"]

        for _ in range(100):
            info = (await client2.get(f"/api/missions/{mid2}")).json()
            core_nodes = [a for a in info["agents"]["agents"] if a["agent_id"] == "core-root"]
            if core_nodes and core_nodes[0]["status"] == "waiting":
                break
            await asyncio.sleep(0.02)
        assert core_nodes[0]["status"] == "waiting"

        wake = await client2.post(
            f"/api/missions/{mid2}/agents/core-root/steer",
            json={"message": "Conclude after worker check"},
        )
        assert wake.status_code == 200
        assert wake.json()["mode"] == "mailbox"
        assert wake.json()["woke_recipient"] is True

        for _ in range(100):
            done = (await client2.get(f"/api/missions/{mid2}")).json()
            if done["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        assert done["status"] == "completed"
    await mgr2.shutdown()
