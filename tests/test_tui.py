"""Unit tests & headless Textual 8.2.8 Pilot tests for SYNAPSE interactive TUI."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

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
from textual.widgets import Collapsible, DataTable, Input, Static, TabbedContent, Tree

from synapse.cli.main import main as cli_main
from synapse.cli.tui import MAX_MOUNTED_BLOCKS, LiveScanConfig, SynapseTUIApp
from synapse.cli.tui_banner import format_unified_diff, render_dot_matrix_wordmark
from synapse.cli.tui_modals import FindingDetailModal, PRPublishModal
from synapse.cli.tui_state import TUIStateStore, append_reasoning_delta, parse_slash_command
from synapse.config.settings import Settings
from synapse.report.writer import atomic_write_json
from synapse.server.events import MissionEvent, MissionEventBus
from tests.test_remediation_pipeline import _LocalFsSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path


def test_dot_matrix_banner_unified_diff_and_slash_commands() -> None:
    hero = render_dot_matrix_wordmark("SYNAPSE", phase=0, compact=False, color=True)
    assert len(hero.plain.splitlines()) == 7
    compact = render_dot_matrix_wordmark("SYNAPSE", phase=2, compact=True, color=False)
    assert len(compact.plain.splitlines()) == 4

    diff_txt = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-return True\n"
        "+return owner == user\n"
    )
    rendered_diff = format_unified_diff(diff_txt).plain
    assert "1      - return True" in rendered_diff
    assert "     1 + return owner == user" in rendered_diff

    cmd = parse_slash_command('/steer breach-01 "test /admin route"')
    assert cmd.is_command is True
    assert cmd.name == "steer"
    assert cmd.args == ["breach-01", "test /admin route"]
    assert parse_slash_command("focus on SSRF next").is_command is False


def test_tui_state_store_delta_coalescing_caido_and_eviction() -> None:
    store = TUIStateStore(run_id="run-tui-unit", max_entries=5)
    store.ingest_event(
        MissionEvent(
            id=1,
            timestamp="t1",
            run_id="run-tui-unit",
            type="reasoning_delta",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={"delta": "Checking "},
        )
    )
    store.ingest_event(
        MissionEvent(
            id=2,
            timestamp="t2",
            run_id="run-tui-unit",
            type="reasoning_delta",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={"delta": "auth header"},
        )
    )
    preview = store.live_preview_snapshot("b1")
    assert preview is not None and "Checking auth header" in preview[2]

    store.ingest_event(
        MissionEvent(
            id=3,
            timestamp="t3",
            run_id="run-tui-unit",
            type="tool_result",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={
                "tool_name": "list_requests",
                "output": json.dumps(
                    {
                        "success": True,
                        "entries": [
                            {
                                "request": {
                                    "id": "18",
                                    "method": "GET",
                                    "path": "/api/orders/1042",
                                },
                                "response": {"status_code": 200},
                            }
                        ],
                    }
                ),
            },
        )
    )
    assert len(store.caido_rows) == 1
    assert store.caido_rows[0].path == "/api/orders/1042"

    for idx in range(10):
        store.ingest_event(
            MissionEvent(
                id=10 + idx,
                timestamp=f"t{idx}",
                run_id="run-tui-unit",
                type="finding_reported",
                agent_id="b1",
                agent_name="BREACH-1",
                role="BREACH",
                data={
                    "report_id": f"vuln-{idx:04d}",
                    "title": f"Finding {idx}",
                    "severity": "critical" if idx % 2 == 0 else "low",
                },
            )
        )
    assert len(store.trace_entries) == 5
    sorted_f = store.sorted_findings()
    assert sorted_f[0]["severity"] == "critical"


def _seed_rich_run_dir(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_json(
        run_dir / "run.json",
        {
            "run_id": run_dir.name,
            "status": "completed",
            "scan_mode": "standard",
            "findings_count": 2,
            "severity_counts": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
        },
    )
    atomic_write_json(
        run_dir / "state" / "agents.json",
        {
            "run_id": run_dir.name,
            "agents": [
                {
                    "agent_id": "core-root",
                    "name": "SYNAPSE Core",
                    "role": "CORE",
                    "parent_id": None,
                    "depth": 0,
                    "skills": [],
                    "status": "completed",
                },
                {
                    "agent_id": "breach-01",
                    "name": "Auth Hunter",
                    "role": "BREACH",
                    "parent_id": "core-root",
                    "depth": 1,
                    "skills": ["vulnerabilities/idor"],
                    "status": "completed",
                },
            ],
        },
    )
    atomic_write_json(
        run_dir / "state" / "threat_models.json",
        {
            "target": {
                "target": "target",
                "content": "# Threat Model\n- AuthZ boundary on `/api/orders/{id}`",
                "amendments": [],
            }
        },
    )
    atomic_write_json(
        run_dir / "state" / "coverage.json",
        [
            {
                "coverage_id": "cov-0001",
                "surface": "GET /api/orders/{id}",
                "outcome": "reported",
                "report_id": "vuln-0001",
            }
        ],
    )
    atomic_write_json(
        run_dir / "state" / "notes.json",
        {"note-1": {"title": "Session note", "category": "recon", "content": "JWT HS256"}},
    )
    (run_dir / "patches").mkdir(exist_ok=True)
    patch_file = run_dir / "patches" / "vuln-0001.patch"
    patch_file.write_text(
        "diff --git a/orders.py b/orders.py\n@@ -1,1 +1,2 @@\n-allow()\n+check_owner()\n",
        encoding="utf-8",
    )
    atomic_write_json(
        run_dir / "state" / "gate_verdicts.json",
        {
            "vuln-0001": {
                "decision": "approve",
                "diff_sha256": "a" * 64,
                "reason": "Clean owner check verified.",
            }
        },
    )
    atomic_write_json(
        run_dir / "vulnerabilities.json",
        [
            {
                "report_id": "vuln-0002",
                "title": "Reflected XSS",
                "severity": "high",
                "endpoint": "/search",
            },
            {
                "report_id": "vuln-0001",
                "title": "BOLA on /api/orders/{id}",
                "severity": "critical",
                "cvss_score": 9.1,
                "cwe": "CWE-639",
                "endpoint": "GET /api/orders/{id}",
                "poc": "User B fetched order 1042 -> 200 OK",
                "patch_path": str(patch_file),
                "diff_sha256": "a" * 64,
                "gate_approved": True,
            },
        ],
    )
    bus = MissionEventBus(run_dir, run_id=run_dir.name)
    bus.emit(
        "reasoning_delta",
        agent_id="breach-01",
        agent_name="Auth Hunter",
        role="BREACH",
        data={"delta": "Checking ownership check on /api/orders/1042"},
    )
    bus.emit(
        "tool_result",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
        data={"tool_name": "save_threat_model", "output": '{"success": true}'},
    )
    bus.emit(
        "finding_reported",
        agent_id="breach-01",
        agent_name="Auth Hunter",
        role="BREACH",
        data={
            "report_id": "vuln-0001",
            "title": "BOLA on /api/orders/{id}",
            "severity": "critical",
        },
    )
    bus.close()


async def test_tui_pilot_replay_filtering_tabs_theme_and_diff_modal(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-replay"
    _seed_rich_run_dir(run_dir)

    app = SynapseTUIApp(run_dir=run_dir, animate_banner=False)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause(0.1)

        tree = app.query_one("#agent-tree", Tree)
        assert len(tree.root.children) == 1
        assert len(tree.root.children[0].children) == 1

        # Findings DataTable is sorted Critical before High.
        tbl = app.query_one("#findings-table", DataTable)
        assert tbl.row_count == 2
        first_row = tbl.get_row("vuln-0001")
        assert first_row[1] == "CRIT"
        assert first_row[3] == "\u2713"

        # Toggle sidebar & verbose blocks & theme switching.
        await pilot.press("b")
        assert app.query_one("#sidebar").has_class("hidden")
        await pilot.press("b")
        assert not app.query_one("#sidebar").has_class("hidden")

        await pilot.press("v")
        assert app.verbose_mode is True
        assert all(not col.collapsed for col in app.query(Collapsible))

        await pilot.press("ctrl+t")
        assert app.theme == "tokyo-night"

        # Switch Blackboard tabs via digits 2..5.
        await pilot.press("2")
        assert app.query_one("#drawer-tabs", TabbedContent).active == "tab-threat"
        await pilot.press("3")
        assert app.query_one("#coverage-table", DataTable).row_count == 1
        await pilot.press("5")
        assert app.query_one("#drawer-tabs", TabbedContent).active == "tab-notes"

        # Agent tree filtering switches trace entries cleanly.
        breach_node = tree.root.children[0].children[0]
        tree.select_node(breach_node)
        await pilot.pause(0.1)
        items = app.query_one("#trace-items").children
        assert len(items) >= 1

        # Opening FindingDetailModal shows diff and dismisses cleanly across timer ticks.
        app.open_finding_modal("vuln-0001")
        await pilot.pause(0.25)
        assert isinstance(app.screen, FindingDetailModal)
        assert app.screen.query_one("#finding-modal-diff", Static) is not None
        await pilot.press("escape")
        await pilot.pause(0.05)

        # Opening PRPublishModal on 'p'.
        await pilot.press("1")
        await pilot.press("p")
        await pilot.pause(0.05)
        assert isinstance(app.screen, PRPublishModal)
        await pilot.press("escape")


async def test_tui_pilot_live_streaming_wait_for_user_and_warm_cleanup(tmp_path: Path) -> None:
    repo = tmp_path / "tui_live_repo"
    repo.mkdir()
    run_dir = tmp_path / "run-live"
    cleaned_ids: list[str] = []

    class _LiveModel(Model):
        def __init__(self) -> None:
            self.turn = 0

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
            self.turn += 1
            if self.turn == 1:
                call = ResponseFunctionToolCall(
                    id="fc_ask",
                    call_id="call_ask_1",
                    name="wait_for_user",
                    arguments=json.dumps(
                        {"prompt": "Provide staging tenant", "reason": "Auth scope"}
                    ),
                    type="function_call",
                )
                resp = Response.model_construct(
                    id="r1",
                    created_at=1.0,
                    model="gpt-5",
                    object="response",
                    output=[call],
                    parallel_tool_calls=False,
                    tool_choice="auto",
                    tools=[],
                    usage={"input_tokens": 50, "output_tokens": 10, "total_tokens": 60},
                )
                yield ResponseReasoningSummaryTextDeltaEvent(
                    type="response.reasoning_summary_text.delta",
                    delta="Need tenant slug from operator...",
                    item_id="rs_live_1",
                    output_index=0,
                    sequence_number=0,
                    summary_index=0,
                )
                yield ResponseOutputItemDoneEvent(
                    type="response.output_item.done",
                    item=call,
                    output_index=0,
                    sequence_number=1,
                )
                yield ResponseCompletedEvent(
                    type="response.completed", response=resp, sequence_number=2
                )
                return
            if self.turn == 2:
                fin = ResponseFunctionToolCall(
                    id="fc_fin",
                    call_id="call_fin_1",
                    name="finish_scan",
                    arguments=json.dumps({"executive_summary": "Live TUI scan finished cleanly"}),
                    type="function_call",
                )
                resp2 = Response.model_construct(
                    id="r2",
                    created_at=2.0,
                    model="gpt-5",
                    object="response",
                    output=[fin],
                    parallel_tool_calls=False,
                    tool_choice="auto",
                    tools=[],
                    usage={"input_tokens": 60, "output_tokens": 10, "total_tokens": 70},
                )
                yield ResponseOutputItemDoneEvent(
                    type="response.output_item.done",
                    item=fin,
                    output_index=0,
                    sequence_number=1,
                )
                yield ResponseCompletedEvent(
                    type="response.completed", response=resp2, sequence_number=2
                )
                return
            msg = ResponseOutputMessage(
                id="m3",
                role="assistant",
                status="completed",
                type="message",
                content=[ResponseOutputText(annotations=[], text="done", type="output_text")],
            )
            resp3 = Response.model_construct(
                id="r3",
                created_at=3.0,
                model="gpt-5",
                object="response",
                output=[msg],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
                usage={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            )
            yield ResponseOutputItemDoneEvent(
                type="response.output_item.done", item=msg, output_index=0, sequence_number=1
            )
            yield ResponseCompletedEvent(
                type="response.completed", response=resp3, sequence_number=2
            )

    shared_live_model = _LiveModel()

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return shared_live_model

    async def _provision(scan_id: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "session": _LocalFsSandboxSession(tmp_path / "ws_tui", tmp_path / "sc_tui"),
            "caido_client": None,
            "host_caido_url": "http://127.0.0.1:48080",
        }

    async def _clean(scan_id: str) -> None:
        cleaned_ids.append(scan_id)

    cfg = LiveScanConfig(
        raw_targets=[str(repo)],
        run_dir=run_dir,
        run_id="run-live-tui",
        role="CORE",
        single_agent=True,
        settings=Settings(),
        provider=_Provider(),
        session_provisioner=_provision,
        session_cleaner=_clean,
    )
    app = SynapseTUIApp(live_scan_config=cfg, animate_banner=False)
    async with app.run_test(size=(140, 42)) as pilot:
        # Wait for wait_for_user amber banner to appear.
        banner = app.query_one("#user-prompt-banner", Static)
        for _ in range(80):
            if banner.has_class("active"):
                break
            await pilot.pause(0.02)
        assert banner.has_class("active")

        steer_input = app.query_one("#steer-input", Input)
        steer_input.focus()
        steer_input.value = "acme-staging"
        await pilot.press("enter")

        for _ in range(80):
            if app.state_store.status == "completed":
                break
            await pilot.pause(0.02)
        assert app.state_store.status == "completed"

        # Slash commands /help & /agents work cleanly inside live TUI.
        steer_input.value = "/help"
        await pilot.press("enter")
        await pilot.pause(0.05)

    assert "run-live-tui" in cleaned_ids


def test_cli_tui_missing_run_and_serve_dispatch(tmp_path: Path, monkeypatch: Any) -> None:
    rc_missing = cli_main(["tui", "does-not-exist", "--runs-dir", str(tmp_path)])
    assert rc_missing == 1

    served: dict[str, Any] = {}

    def _fake_serve(**kwargs: Any) -> None:
        served.update(kwargs)

    monkeypatch.setattr("synapse.cli.main.run_server", _fake_serve)
    rc_serve = cli_main(["serve", "--host", "127.0.0.1", "--port", "9123", "--api-key", "abc"])
    assert rc_serve == 0
    assert served["host"] == "127.0.0.1"
    assert served["port"] == 9123
    assert served["api_key"] == "abc"


def test_tui_state_store_assistant_delta_coalescing_and_pty_formatting() -> None:
    store = TUIStateStore(run_id="run-delta-coalesce")
    for idx, chunk in enumerate(("Plan ", "step 1"), start=1):
        emitted = store.ingest_event(
            MissionEvent(
                id=idx,
                timestamp=f"t{idx}",
                run_id="run-delta-coalesce",
                type="reasoning_delta",
                agent_id="core-root",
                agent_name="SYNAPSE Core",
                role="CORE",
                data={"delta": chunk},
            )
        )
        assert emitted == []

    tokens = ("Check ", "the ", "repo ", "scope ", "and ", "map ", "all ", "auth ", "routes", ".")
    for offset, tok in enumerate(tokens, start=10):
        emitted = store.ingest_event(
            MissionEvent(
                id=offset,
                timestamp=f"t{offset}",
                run_id="run-delta-coalesce",
                type="assistant_delta",
                agent_id="core-root",
                agent_name="SYNAPSE Core",
                role="CORE",
                data={"delta": tok},
            )
        )
        if offset == 10:
            assert len(emitted) == 1
            assert emitted[0].kind == "thinking"
            assert emitted[0].body == "Plan step 1"
        else:
            assert emitted == []

    final_cards = store.ingest_event(
        MissionEvent(
            id=30,
            timestamp="t30",
            run_id="run-delta-coalesce",
            type="assistant_message",
            agent_id="core-root",
            agent_name="SYNAPSE Core",
            role="CORE",
            data={"content": "".join(tokens)},
        )
    )
    assert len(final_cards) == 1
    assert final_cards[0].kind == "assistant"
    assert [e.kind for e in store.trace_entries] == ["thinking", "assistant"]

    # assistant_delta followed directly by tool_call flushes 1 coalesced assistant card.
    for offset, tok in enumerate(("Calling ", "exec ", "now"), start=40):
        assert (
            store.ingest_event(
                MissionEvent(
                    id=offset,
                    timestamp=f"t{offset}",
                    run_id="run-delta-coalesce",
                    type="assistant_delta",
                    agent_id="b1",
                    agent_name="BREACH-1",
                    role="BREACH",
                    data={"delta": tok},
                )
            )
            == []
        )
    poll_cards = store.ingest_event(
        MissionEvent(
            id=50,
            timestamp="t50",
            run_id="run-delta-coalesce",
            type="tool_call",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={
                "tool_name": "write_stdin",
                "arguments": {"session_id": 78434, "chars": ""},
            },
        )
    )
    assert [c.kind for c in poll_cards] == ["assistant", "tool_call"]
    assert poll_cards[0].body == "Calling exec now"
    assert poll_cards[1].title == "poll PTY #78434"

    # Subsequent assistant_message matching already-flushed delta is deduplicated.
    dup_cards = store.ingest_event(
        MissionEvent(
            id=50_000,
            timestamp="t50b",
            run_id="run-delta-coalesce",
            type="assistant_message",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={"content": "Calling exec now"},
        )
    )
    assert dup_cards == []

    ctrl_cards = store.ingest_event(
        MissionEvent(
            id=51,
            timestamp="t51",
            run_id="run-delta-coalesce",
            type="tool_call",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={
                "tool_name": "write_stdin",
                "arguments": {"session_id": 78434, "chars": "\x03"},
            },
        )
    )
    assert ctrl_cards[0].title == "$ stdin #78434: ^C"

    res_cards = store.ingest_event(
        MissionEvent(
            id=52,
            timestamp="t52",
            run_id="run-delta-coalesce",
            type="tool_result",
            agent_id="b1",
            agent_name="BREACH-1",
            role="BREACH",
            data={
                "tool_name": "exec_command",
                "output": (
                    "Chunk ID: ff8485\nWall time: 1.6s\nProcess exited with code 1\n"
                    "Output:\nTraceback (most recent call last):"
                ),
            },
        )
    )
    assert "(exit 1)" in res_cards[0].title
    assert "Traceback" in res_cards[0].title


async def test_tui_pilot_eviction_over_max_mounted_blocks_stays_responsive() -> None:
    app = SynapseTUIApp(animate_banner=False)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause(0.05)
        for idx in range(1, MAX_MOUNTED_BLOCKS + 36):
            app._ingest_and_mount(
                MissionEvent(
                    id=idx,
                    timestamp=f"t{idx}",
                    run_id="welcome",
                    type="assistant_message",
                    agent_id="b1",
                    agent_name="BREACH-1",
                    role="BREACH",
                    data={"content": f"Verified step {idx} cleanly."},
                )
            )
        await pilot.pause(0.1)
        assert len(app._mounted_trace_widgets) == MAX_MOUNTED_BLOCKS
        assert len(app.query_one("#trace-items").children) <= MAX_MOUNTED_BLOCKS

        # Ensure UI remains fully interactive after crossing MAX_MOUNTED_BLOCKS.
        await pilot.press("2")
        assert app.query_one("#drawer-tabs", TabbedContent).active == "tab-threat"
        await pilot.press("b")
        assert app.query_one("#sidebar").has_class("hidden")
        await pilot.press("b")
        assert not app.query_one("#sidebar").has_class("hidden")
        await pilot.press("ctrl+t")
        assert app.theme == "tokyo-night"


async def test_tui_continuous_core_chat_work_groups_skills_and_egress_alerts(
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run-continuous-chat"
    _seed_rich_run_dir(run_dir)
    atomic_write_json(
        run_dir / "state" / "agents.json",
        {
            "run_id": run_dir.name,
            "agents": [
                {
                    "agent_id": "core-root",
                    "name": "SYNAPSE Core",
                    "role": "CORE",
                    "parent_id": None,
                    "depth": 0,
                    "skills": ["analysis/counterevidence", "analysis/severity_calibration"],
                    "status": "running",
                },
                {
                    "agent_id": "breach-01",
                    "name": "input-runtime",
                    "role": "BREACH",
                    "parent_id": "core-root",
                    "depth": 1,
                    "skills": ["analysis/zero_day_hunting"],
                    "status": "running",
                },
            ],
        },
    )
    bus = MissionEventBus(run_dir, run_id=run_dir.name)
    bus.emit(
        "reasoning_delta",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
        data={"delta": "Mapping target attack surface"},
    )
    bus.emit(
        "assistant_message",
        agent_id="core-root",
        agent_name="SYNAPSE Core",
        role="CORE",
        data={"content": "Threat model built; delegated input-runtime."},
    )
    for idx in range(1, 5):
        bus.emit(
            "tool_call",
            agent_id="breach-01",
            agent_name="input-runtime",
            role="BREACH",
            data={"tool_name": "exec_command", "arguments": {"cmd": f"echo step {idx}"}},
        )
        bus.emit(
            "tool_result",
            agent_id="breach-01",
            agent_name="input-runtime",
            role="BREACH",
            data={
                "tool_name": "exec_command",
                "output": f"Process exited with code 0\nOutput:\nok {idx}",
            },
        )
    bus.emit(
        "tool_call",
        agent_id="breach-01",
        agent_name="input-runtime",
        role="BREACH",
        data={
            "tool_name": "load_skill",
            "arguments": {"skills": ["vulnerabilities/sql_injection"]},
        },
    )
    bus.emit(
        "tool_result",
        agent_id="breach-01",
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
                            "content": "# SQLi\n" + ("x" * 1800),
                        }
                    ],
                }
            ),
        },
    )
    bus.emit(
        "agent_lifecycle",
        agent_id="breach-01",
        agent_name="input-runtime",
        role="BREACH",
        data={
            "status": "running",
            "skills": ["analysis/zero_day_hunting", "vulnerabilities/sql_injection"],
            "skills_updated": True,
        },
    )
    bus.emit(
        "egress_blocked",
        agent_id="egress-gateway",
        agent_name="Egress Gateway",
        role="CORE",
        data={"host": "releases.astral.sh", "port": 443, "reason": "domain_not_allowlisted"},
    )
    bus.close()

    app = SynapseTUIApp(run_dir=run_dir, animate_banner=False)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause(0.1)
        assert app._selected_agent_id == "core-root"
        skills_text = app.query_one("#skills-strip", Static).render().plain
        assert "analysis/counterevidence" in skills_text
        assert app.state_store.egress_blocked_count == 1
        trace_widgets = app.query_one("#trace-items").children
        assert any(
            "Egress Blocked" in w.render().plain
            for w in trace_widgets
            if isinstance(w, Static)
        )
        assert any(
            "vuln-0001" in w.render().plain
            for w in trace_widgets
            if isinstance(w, Static)
        )

        # Switch to BREACH specialist -> consecutive tool/skill steps collapse into Worked groups.
        tree = app.query_one("#agent-tree", Tree)
        breach_node = tree.root.children[0].children[0]
        tree.select_node(breach_node)
        await pilot.pause(0.1)
        breach_skills = app.query_one("#skills-strip", Static).render().plain
        assert "vulnerabilities/sql_injection" in breach_skills
        work_groups = list(app.query(Collapsible))
        assert len(work_groups) >= 1
        assert all("Worked" in str(col.title) for col in work_groups)
        await pilot.press("v")
        assert all(not col.collapsed for col in app.query(Collapsible))


def test_reasoning_delta_spacing_egress_exclusion_and_clean_finding_updates() -> None:
    joined = append_reasoning_delta("**Preparing runtime check**", "**Considering follow-up**")
    assert joined == "**Preparing runtime check**\n\n**Considering follow-up**"
    mid_bold = append_reasoning_delta("**Checking", " auth**")
    assert mid_bold == "**Checking auth**"
    inline_bold = append_reasoning_delta("Inspecting ", "**app.py**")
    assert inline_bold == "Inspecting **app.py**"

    store = TUIStateStore(run_id="tui-polish")
    store.ingest_event(
        MissionEvent(
            id=1,
            timestamp="2026-01-01T00:00:01Z",
            run_id="tui-polish",
            type="agent_lifecycle",
            agent_id="core-root",
            agent_name="SYNAPSE Core",
            role="CORE",
            data={"status": "running"},
        )
    )
    store.ingest_event(
        MissionEvent(
            id=2,
            timestamp="2026-01-01T00:00:02Z",
            run_id="tui-polish",
            type="agent_lifecycle",
            agent_id="b-retry",
            agent_name="Exposure controls retry",
            role="BREACH",
            data={"status": "stopped", "parent_id": "core-root", "depth": 1},
        )
    )
    store.ingest_event(
        MissionEvent(
            id=3,
            timestamp="2026-01-01T00:00:03Z",
            run_id="tui-polish",
            type="egress_blocked",
            agent_id="egress-gateway",
            agent_name="Egress Gateway",
            role="CORE",
            data={"host": "api.caido.io", "port": 443, "reason": "domain_not_in_allowlist"},
        )
    )
    store.ingest_event(
        MissionEvent(
            id=4,
            timestamp="2026-01-01T00:00:04Z",
            run_id="tui-polish",
            type="finding_reported",
            agent_id="b-retry",
            agent_name="Exposure controls retry",
            role="BREACH",
            data={"report_id": "vuln-0007", "title": "Email ReDoS", "severity": "medium"},
        )
    )
    minor_entries = store.ingest_event(
        MissionEvent(
            id=5,
            timestamp="2026-01-01T00:00:05Z",
            run_id="tui-polish",
            type="finding_updated",
            agent_id="b-retry",
            agent_name="Exposure controls retry",
            role="BREACH",
            data={
                "report_id": "vuln-0007",
                "title": "Email ReDoS",
                "previous_severity": "medium",
                "severity": "medium",
                "cvss_score": 4.3,
                "gate_approved": False,
            },
        )
    )
    material_entries = store.ingest_event(
        MissionEvent(
            id=6,
            timestamp="2026-01-01T00:00:06Z",
            run_id="tui-polish",
            type="finding_updated",
            agent_id="b-retry",
            agent_name="Exposure controls retry",
            role="BREACH",
            data={
                "report_id": "vuln-0007",
                "title": "Email ReDoS",
                "previous_severity": "medium",
                "severity": "high",
                "gate_approved": True,
            },
        )
    )

    assert "egress-gateway" not in store.agents
    egress_entry = next(e for e in store.trace_entries if e.kind == "egress_blocked")
    assert egress_entry.role == "EGRESS"

    assert len(minor_entries) == 1
    assert minor_entries[0].kind == "finding_update"
    assert "{'report_id'" not in minor_entries[0].body
    assert "report details refined" in minor_entries[0].body
    assert minor_entries[0] not in store.entries_for_filter("core-root")

    assert len(material_entries) == 1
    assert material_entries[0].kind == "finding"
    assert "Severity: MEDIUM -> HIGH" in material_entries[0].body
    assert "GATE approved" in material_entries[0].body
    assert material_entries[0] in store.entries_for_filter("core-root")

    stopped_label = SynapseTUIApp._format_agent_label(store.agents["b-retry"]).plain
    assert "■ stopped" in stopped_label


async def test_tui_remediate_queues_multiple_presses_without_cancelling(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    import synapse.cli.tui as tui_mod

    run_dir = tmp_path / "run-queue-rem"
    _seed_rich_run_dir(run_dir)

    started_1 = asyncio.Event()
    release_1 = asyncio.Event()
    done_2 = asyncio.Event()
    order: list[str] = []
    cancelled_first = False

    async def _fake_remediate_findings(report_ids: list[str], **_kwargs: Any) -> list[Any]:
        nonlocal cancelled_first
        rid = report_ids[0]
        if rid == "vuln-0001":
            started_1.set()
            try:
                await release_1.wait()
            except asyncio.CancelledError:
                cancelled_first = True
                raise
        order.append(rid)
        if rid == "vuln-0002":
            done_2.set()
        return [
            type(
                "_Res",
                (),
                {"report_id": rid, "approved": False, "decision": "withhold"},
            )()
        ]

    monkeypatch.setattr(tui_mod, "remediate_findings", _fake_remediate_findings)
    app = SynapseTUIApp(run_dir=run_dir, animate_banner=False)
    async with app.run_test(size=(140, 42)) as pilot:
        app._warm_session_bundle = {"session": object()}
        tbl = app.query_one("#findings-table", DataTable)
        tbl.move_cursor(row=0)
        app._selected_report_id = "vuln-0001"
        await pilot.press("r")
        await asyncio.wait_for(started_1.wait(), timeout=2.0)

        # Pressing 'r' again for vuln-0002 queues cleanly instead of cancelling vuln-0001.
        app._selected_report_id = "vuln-0002"
        tbl.move_cursor(row=1)
        await pilot.press("r")
        await pilot.press("r")
        assert len(app._remediation_queue) == 1

        release_1.set()
        await asyncio.wait_for(done_2.wait(), timeout=2.0)
        await pilot.pause(0.05)

    assert cancelled_first is False
    assert order == ["vuln-0001", "vuln-0002"]


async def test_tui_refresh_live_caido_unwraps_request_node_and_flat_fallback(
    tmp_path: Path,
) -> None:
    from datetime import UTC, datetime
    from types import SimpleNamespace

    run_dir = tmp_path / "run-caido-poll"
    _seed_rich_run_dir(run_dir)
    created_ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    fake_conn = SimpleNamespace(
        edges=[
            SimpleNamespace(
                node=SimpleNamespace(
                    request=SimpleNamespace(
                        id="88",
                        method="POST",
                        path="/api/login",
                        created_at=created_ts,
                    ),
                    response=SimpleNamespace(status_code=200),
                )
            ),
            SimpleNamespace(
                node=SimpleNamespace(
                    id="89",
                    method="GET",
                    path="/health",
                    response=SimpleNamespace(status_code=204),
                )
            ),
        ]
    )

    app = SynapseTUIApp(run_dir=run_dir, animate_banner=False)
    app._warm_session_bundle = {
        "caido_client": SimpleNamespace(
            peek=lambda: SimpleNamespace(
                requests=SimpleNamespace(
                    query=lambda: SimpleNamespace(
                        descending=lambda *_a: SimpleNamespace(
                            first=lambda _n: SimpleNamespace(
                                execute=lambda: asyncio.sleep(0, result=fake_conn)
                            )
                        )
                    )
                )
            )
        )
    }

    async def _fake_list_requests(_c: Any, first: int = 30) -> Any:
        return fake_conn

    import synapse.cli.tui as tui_mod

    orig_list = tui_mod.list_requests_with_client
    tui_mod.list_requests_with_client = _fake_list_requests  # type: ignore[assignment]
    try:
        async with app.run_test(size=(120, 36)):
            worker = app._refresh_live_caido_worker()
            await worker.wait()
    finally:
        tui_mod.list_requests_with_client = orig_list

    rows = app.state_store.live_caido_rows
    assert len(rows) == 2
    assert (rows[0].request_id, rows[0].method, rows[0].path, rows[0].status_code) == (
        "88",
        "POST",
        "/api/login",
        "200",
    )
    assert rows[0].timestamp == created_ts.isoformat()
    assert (rows[1].request_id, rows[1].method, rows[1].path, rows[1].status_code) == (
        "89",
        "GET",
        "/health",
        "204",
    )


_ADVERSARIAL_MARKUP = "/rest/order-history[/orders]; [bold]x[/bogus] [red"


async def test_tui_adversarial_rich_markup_never_crashes(tmp_path: Path) -> None:
    """Agent- and target-controlled text with stray Rich tags must render literally."""
    from rich.text import Text

    bad = _ADVERSARIAL_MARKUP
    run_dir = tmp_path / "run-markup"
    _seed_rich_run_dir(run_dir)
    atomic_write_json(
        run_dir / "state" / "agents.json",
        {
            "run_id": run_dir.name,
            "agents": [
                {
                    "agent_id": "core-root",
                    "name": "SYNAPSE Core",
                    "role": "CORE",
                    "parent_id": None,
                    "depth": 0,
                    "skills": [],
                    "status": "completed",
                },
                {
                    "agent_id": "breach-01",
                    "name": f"Hunter {bad}",
                    "role": "BREACH",
                    "parent_id": "core-root",
                    "depth": 1,
                    "skills": [f"vulnerabilities/{bad}"],
                    "status": "completed",
                },
            ],
        },
    )
    atomic_write_json(
        run_dir / "state" / "coverage.json",
        [
            {
                "coverage_id": "cov-[/x]",
                "surface": bad,
                "outcome": "[/bad]reported",
                "report_id": "vuln-[/z]",
            }
        ],
    )
    atomic_write_json(
        run_dir / "state" / "gate_verdicts.json",
        {"vuln-0001": {"decision": "[/bogus]withhold", "diff_sha256": "a" * 64, "reason": bad}},
    )
    atomic_write_json(
        run_dir / "vulnerabilities.json",
        [
            {
                "report_id": "vuln-0001",
                "title": bad,
                "severity": "critical",
                "endpoint": bad,
                "gate_approved": False,
            }
        ],
    )
    bus = MissionEventBus(run_dir, run_id=run_dir.name)
    bus.emit(
        "user_input_requested",
        agent_id="breach-01",
        agent_name=f"Hunter {bad}",
        role="BREACH",
        data={"prompt": bad, "reason": bad},
    )
    bus.emit(
        "tool_call",
        agent_id="breach-01",
        agent_name=f"Hunter {bad}",
        role="BREACH",
        data={"tool_name": "exec_command", "arguments": {"cmd": f"curl {bad}"}},
    )
    bus.emit(
        "finding_reported",
        agent_id="breach-01",
        agent_name=f"Hunter {bad}",
        role="BREACH",
        data={"report_id": "vuln-0001", "title": bad, "severity": "critical"},
    )
    bus.close()

    app = SynapseTUIApp(run_dir=run_dir, animate_banner=False)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause(0.2)

        findings = app.query_one("#findings-table", DataTable)
        row = findings.get_row("vuln-0001")
        assert Text.from_markup(row[2]).plain == bad[:36]
        assert Text.from_markup(row[3]).plain == "[/bogus]withhold"

        coverage = app.query_one("#coverage-table", DataTable)
        cov_row = coverage.get_row_at(0)
        assert Text.from_markup(cov_row[0]).plain == "cov-[/x]"
        assert Text.from_markup(cov_row[1]).plain == "[/bad]reported"
        assert Text.from_markup(cov_row[2]).plain == bad[:36]
        assert Text.from_markup(cov_row[3]).plain == "vuln-[/z]"

        banner = app.query_one("#user-prompt-banner", Static)
        assert banner.has_class("active")

        tree = app.query_one("#agent-tree", Tree)
        tree.select_node(tree.root.children[0].children[0])
        await pilot.pause(0.1)

        for key in ("v", "1", "2", "3", "4", "5", "v"):
            await pilot.press(key)
            await pilot.pause(0.05)

        app.open_finding_modal("vuln-0001")
        await pilot.pause(0.25)
        assert isinstance(app.screen, FindingDetailModal)
        await pilot.press("escape")
        await pilot.pause(0.05)

        await pilot.press("1")
        await pilot.press("p")
        await pilot.pause(0.05)
        assert isinstance(app.screen, PRPublishModal)
        await pilot.press("escape")
        await pilot.pause(0.1)
        assert app.is_running
