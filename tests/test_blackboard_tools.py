"""Offline verification of threat model, blackboard, reporting, and agent-graph tools."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from agents.tool_context import ToolContext

from synapse.config.settings import IntegrationSettings, Settings
from synapse.report import ReportState
from synapse.tools import proxy as proxy_pkg
from synapse.tools.agents_graph import (
    agent_finish,
    create_agent,
    finish_scan,
    send_message_to_agent,
    stop_agent,
    view_agent_graph,
    wait_for_agents,
)
from synapse.tools.proxy import caido_api
from synapse.tools.registry import build_mission_tools
from synapse.tools.reporting import (
    create_dependency_report,
    create_vulnerability_report,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)
from synapse.tools.state_tools import (
    CoverageStore,
    NotesStore,
    TodosStore,
    create_note,
    create_todo,
    delete_note,
    get_note,
    list_coverage,
    list_notes,
    list_todos,
    mark_todo_done,
    record_coverage,
    update_coverage,
    update_note,
    update_todo,
    wait_for_user,
    web_search,
)
from synapse.tools.threat_model import (
    ThreatModelStore,
    amend_threat_model,
    get_threat_model,
    save_threat_model,
)


if TYPE_CHECKING:
    from pathlib import Path


def _tool_ctx(
    extra: dict[str, Any],
    *,
    tool_name: str = "test_tool",
) -> ToolContext[dict[str, Any]]:
    return ToolContext(
        context=extra,
        tool_name=tool_name,
        tool_call_id="tc-1",
        tool_arguments="{}",
    )


@pytest.mark.asyncio
async def test_threat_model_lifecycle_and_amendment_folding(tmp_path: Path) -> None:
    store = ThreatModelStore(tmp_path)
    core_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "core",
            "agent_name": "SYNAPSE Core",
            "role": "CORE",
            "threat_model_store": store,
        }
    )
    breach_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-1",
            "agent_name": "BREACH Auth",
            "role": "BREACH",
            "threat_model_store": store,
        }
    )

    initial = json.loads(
        await get_threat_model.on_invoke_tool(core_ctx, json.dumps({"target": "app://demo"}))
    )
    assert initial["success"] is True
    assert initial["exists"] is False

    saved = json.loads(
        await save_threat_model.on_invoke_tool(
            core_ctx,
            json.dumps({"target": "app://demo", "content": "# Attackers\n- External anon"}),
        )
    )
    assert saved["success"] is True

    amended = json.loads(
        await amend_threat_model.on_invoke_tool(
            breach_ctx,
            json.dumps(
                {
                    "target": "app://demo",
                    "addendum": "Observed /internal/admin reachable via header bypass",
                }
            ),
        )
    )
    assert amended["success"] is True
    assert amended["total_amendments"] == 1

    fetched = json.loads(
        await get_threat_model.on_invoke_tool(core_ctx, json.dumps({"target": "app://demo"}))
    )
    assert fetched["exists"] is True
    assert len(fetched["amendments"]) == 1
    assert fetched["amendments"][0]["author_agent_id"] == "breach-1"

    refolded = json.loads(
        await save_threat_model.on_invoke_tool(
            core_ctx,
            json.dumps(
                {
                    "target": "app://demo",
                    "content": "# Attackers\n- External anon\n- Verified admin header bypass",
                }
            ),
        )
    )
    assert refolded["cleared_amendments"] == 1
    assert store.get("app://demo")["amendments"] == []  # type: ignore[index]


@pytest.mark.asyncio
async def test_threat_model_composite_resolution_discovery_and_isolation(tmp_path: Path) -> None:
    store = ThreatModelStore(tmp_path)
    core_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "core",
            "agent_name": "SYNAPSE Core",
            "role": "CORE",
            "threat_model_store": store,
        }
    )
    breach_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-1",
            "agent_name": "BREACH Browser",
            "role": "BREACH",
            "threat_model_store": store,
        }
    )

    empty_get = json.loads(await get_threat_model.on_invoke_tool(breach_ctx, "{}"))
    assert empty_get["success"] is True
    assert empty_get["exists"] is False
    assert empty_get["available_targets"] == []

    canonical_key = "/workspace/webapp + http://host.docker.internal:3000"
    await save_threat_model.on_invoke_tool(
        core_ctx,
        json.dumps({"target": canonical_key, "content": "# Hybrid Surface\n- SPA + API"}),
    )

    for variant in (
        "http://host.docker.internal:3000",
        "http://host.docker.internal:3000/",
        "http://host.docker.internal:3000 Web SPA",
        "/workspace/webapp",
        "http://host.docker.internal:3000 /workspace/webapp",
    ):
        hit = json.loads(
            await get_threat_model.on_invoke_tool(breach_ctx, json.dumps({"target": variant}))
        )
        assert hit["exists"] is True, variant
        assert hit["target"] == canonical_key
        assert hit["requested_target"] == variant
        assert hit["available_targets"] == [canonical_key]

    omitted = json.loads(await get_threat_model.on_invoke_tool(breach_ctx, "{}"))
    assert omitted["exists"] is True
    assert omitted["target"] == canonical_key

    # Unrelated target or prefix lookalike must NEVER match another target's model.
    for unrelated in (
        "https://other.example:8443",
        "http://host.docker.internal:3000.evil.com",
    ):
        miss = json.loads(
            await get_threat_model.on_invoke_tool(breach_ctx, json.dumps({"target": unrelated}))
        )
        assert miss["exists"] is False, unrelated
        assert miss["available_targets"] == [canonical_key]

    # Child amend via bare URL lands on CORE's canonical key rather than creating an orphan.
    amended = json.loads(
        await amend_threat_model.on_invoke_tool(
            breach_ctx,
            json.dumps(
                {
                    "target": "http://host.docker.internal:3000",
                    "addendum": "DOM XSS sink verified",
                }
            ),
        )
    )
    assert amended["success"] is True
    assert amended["target"] == canonical_key
    assert amended["total_amendments"] == 1
    assert list(store.all_models().keys()) == [canonical_key]

    # Saving under an overlapping variant still succeeds (non-blocking) and warns cleanly.
    forked = json.loads(
        await save_threat_model.on_invoke_tool(
            breach_ctx,
            json.dumps(
                {
                    "target": "http://host.docker.internal:3000 (fork)",
                    "content": "# Forked notes",
                }
            ),
        )
    )
    assert forked["success"] is True
    assert forked.get("warnings")

    # Multi-model store refuses ambiguous match on shared token and lists available_targets.
    ambig = json.loads(
        await get_threat_model.on_invoke_tool(
            breach_ctx, json.dumps({"target": "http://host.docker.internal:3000"})
        )
    )
    assert ambig["exists"] is False
    assert len(ambig["available_targets"]) == 2
    multi_omitted = json.loads(await get_threat_model.on_invoke_tool(breach_ctx, "{}"))
    assert multi_omitted["exists"] is True
    assert len(multi_omitted["models"]) == 2


@pytest.mark.asyncio
async def test_notes_todos_isolation_and_immutable_coverage_history(tmp_path: Path) -> None:
    notes_store = NotesStore(tmp_path)
    todos_store = TodosStore(tmp_path)
    cov_store = CoverageStore(tmp_path)

    ctx_a = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-a",
            "agent_name": "BREACH A",
            "role": "BREACH",
            "notes_store": notes_store,
            "todos_store": todos_store,
            "coverage_store": cov_store,
        }
    )
    ctx_b = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-b",
            "agent_name": "BREACH B",
            "role": "BREACH",
            "notes_store": notes_store,
            "todos_store": todos_store,
            "coverage_store": cov_store,
        }
    )

    note = json.loads(
        await create_note.on_invoke_tool(
            ctx_a,
            json.dumps(
                {
                    "title": "Tenant Token",
                    "content": "Extracted bearer token for tenant B",
                    "category": "credential",
                    "tags": ["auth", "tenant-b"],
                }
            ),
        )
    )
    nid = note["note_id"]
    listed_b = json.loads(
        await list_notes.on_invoke_tool(ctx_b, json.dumps({"search": "tenant"}))
    )
    assert listed_b["count"] == 1
    got_note = json.loads(await get_note.on_invoke_tool(ctx_b, json.dumps({"note_id": nid})))
    assert got_note["title"] == "Tenant Token"
    upd_note = json.loads(
        await update_note.on_invoke_tool(
            ctx_a,
            json.dumps({"note_id": nid, "category": "recon"}),
        )
    )
    assert upd_note["category"] == "recon"
    del_note = json.loads(await delete_note.on_invoke_tool(ctx_a, json.dumps({"note_id": nid})))
    assert del_note["success"]

    todo_a = json.loads(
        await create_todo.on_invoke_tool(
            ctx_a,
            json.dumps({"title": "Test /api/orders IDOR", "priority": "high"}),
        )
    )
    tid = todo_a["todo_id"]
    # Isolated by default for agent B, visible when include_all_agents=True.
    assert json.loads(await list_todos.on_invoke_tool(ctx_b, "{}"))["count"] == 0
    all_todos = json.loads(
        await list_todos.on_invoke_tool(ctx_b, json.dumps({"include_all_agents": True}))
    )
    assert all_todos["count"] == 1
    done_b = json.loads(
        await mark_todo_done.on_invoke_tool(ctx_b, json.dumps({"todo_id": tid}))
    )
    assert done_b["success"] is False
    upd_todo = json.loads(
        await update_todo.on_invoke_tool(
            ctx_a,
            json.dumps({"todo_id": tid, "status": "in_progress"}),
        )
    )
    assert upd_todo["status"] == "in_progress"
    done_a = json.loads(
        await mark_todo_done.on_invoke_tool(ctx_a, json.dumps({"todo_id": tid}))
    )
    assert done_a["status"] == "done"

    cov = json.loads(
        await record_coverage.on_invoke_tool(
            ctx_a,
            json.dumps(
                {
                    "surface": "POST /api/export",
                    "outcome": "needs_follow_up",
                    "evidence": "Pending live browser CSRF test",
                    "category": "csrf",
                }
            ),
        )
    )
    cid = cov["coverage_id"]
    cov2 = json.loads(
        await update_coverage.on_invoke_tool(
            ctx_b,
            json.dumps(
                {
                    "coverage_id": cid,
                    "outcome": "ruled_out",
                    "evidence": "Verified SameSite=Strict and X-CSRF-Token check",
                }
            ),
        )
    )
    assert cov2["outcome"] == "ruled_out"
    assert len(cov2["history"]) == 2
    assert cov2["history"][0]["outcome"] == "needs_follow_up"
    ruled_out = json.loads(
        await list_coverage.on_invoke_tool(ctx_a, json.dumps({"outcome": "ruled_out"}))
    )
    assert ruled_out["count"] == 1


@pytest.mark.asyncio
async def test_reporting_tools_caido_guard_gate_enforcement_and_dedupe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report_state = ReportState(tmp_path, run_id="run-report")

    class _FakeGraphQL:
        def __init__(self, known: set[str]) -> None:
            self.known = known

        async def query(self, _q: str, variables: dict[str, Any]) -> dict[str, Any]:
            rid = str(variables.get("id") or "")
            return {"request": {"id": rid} if rid in self.known else None}

    class _FakeCaido:
        def __init__(self, known: set[str]) -> None:
            self.graphql = _FakeGraphQL(known)

    base_payload: dict[str, Any] = {
        "title": "Cross-Tenant Order IDOR",
        "description": "GET /api/orders/{id} exposes foreign tenant invoices.",
        "impact": "Full read disclosure of customer PII and billing metadata.",
        "target": "http://127.0.0.1:8080",
        "technical_analysis": "Missing tenant ownership filter on order lookup.",
        "poc_description": "Request foreign order ID 204 as Tenant A.",
        "poc_script_code": "curl -H 'Authorization: Bearer A' http://127.0.0.1:8080/api/orders/204",
        "remediation_steps": "Filter query strictly by authenticated tenant_id.",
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
        "counterevidence": (
            "Tested control order owned by Tenant A; Tenant B token returns foreign PII."
        ),
        "confidence": "high",
        "confidence_rationale": "Reproduced cleanly across two independent requests.",
        "severity_change_conditions": "Escalates to High/Critical if write endpoints share helper.",
        "http_exchange_ids": [101, 999],
        "endpoint": "/api/orders/{id}",
        "method": "GET",
        "cwe": "CWE-639",
        "code_locations": [{"file": "src/orders.py", "start_line": 42, "end_line": 48}],
    }

    caido_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "run_id": "run-report",
            "agent_id": "breach-1",
            "agent_name": "BREACH IDOR",
            "role": "BREACH",
            "report_state": report_state,
            "caido_client": _FakeCaido({"101", "102"}),
            "disable_dedupe": True,
        }
    )

    # 1) Reject fabricated request_id 999 when Caido is live.
    rejected_id = json.loads(
        await create_vulnerability_report.on_invoke_tool(caido_ctx, json.dumps(base_payload))
    )
    assert rejected_id["success"] is False
    assert "999" in rejected_id["error"]

    # 2) Reject fix_after at initial create time.
    fix_early = {
        **base_payload,
        "http_exchange_ids": [101, 102],
        "code_locations": [
            {
                "file": "src/orders.py",
                "start_line": 42,
                "end_line": 48,
                "fix_after": "return get_order_for_tenant(user.tenant_id, oid)",
            }
        ],
    }
    rejected_fix = json.loads(
        await create_vulnerability_report.on_invoke_tool(caido_ctx, json.dumps(fix_early))
    )
    assert rejected_fix["success"] is False
    assert "fix_after" in rejected_fix["error"]

    # 3) Valid live Caido IDs persist vuln-0001.
    valid_payload = {**base_payload, "http_exchange_ids": [101, 102]}
    created = json.loads(
        await create_vulnerability_report.on_invoke_tool(caido_ctx, json.dumps(valid_payload))
    )
    assert created["success"] is True
    assert created["report_id"] == "vuln-0001"
    assert created["severity"] == "medium"

    # 4) Offline Caido degrades cleanly to warning when reporting new finding.
    offline_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "run_id": "run-report",
            "agent_id": "breach-2",
            "agent_name": "BREACH Offline",
            "role": "BREACH",
            "report_state": report_state,
            "caido_client": None,
            "disable_dedupe": True,
        }
    )
    offline_payload = {
        **valid_payload,
        "title": "SQL Injection in Search",
        "endpoint": "/api/search",
        "code_locations": [{"file": "src/search.py", "start_line": 12}],
    }
    created_offline = json.loads(
        await create_vulnerability_report.on_invoke_tool(offline_ctx, json.dumps(offline_payload))
    )
    assert created_offline["success"] is True
    assert created_offline["warnings"]

    # 5) update_vulnerability_report enforces fix_verification AND GATE approval before fix_after.
    no_gate_update = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            caido_ctx,
            json.dumps(
                {
                    "report_id": "vuln-0001",
                    "code_locations": fix_early["code_locations"],
                    "fix_verification": "pytest passed",
                }
            ),
        )
    )
    assert no_gate_update["success"] is False
    assert "GATE" in no_gate_update["error"]

    report_state.record_gate_verdict(
        "vuln-0001",
        decision="approve",
        diff_sha256="deadbeef1234",
        reason="Verified tenant scoping cleanly",
    )
    approved_update = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            caido_ctx,
            json.dumps(
                {
                    "report_id": "vuln-0001",
                    "code_locations": fix_early["code_locations"],
                    "fix_verification": (
                        "pytest + ruff passed; Caido PoC replay blocked (403); diff=deadbeef1234"
                    ),
                }
            ),
        )
    )
    assert approved_update["success"] is True
    assert approved_update["gate_approved"] is True

    # 6) Dependency CVE reporting & dedupe.
    dep_payload = {
        "cve": "CVE-2024-99999",
        "package_name": "urllib3",
        "installed_version": "1.26.4",
        "fixed_version": "1.26.19",
        "manifest_path": "requirements.txt",
        "ecosystem": "pypi",
        "advisory_cvss": 7.5,
        "reachability": "reachable",
        "reachability_evidence": "src/fetcher.py:19 imports PoolManager for outbound proxy.",
        "remediation_steps": "Upgrade urllib3>=1.26.19",
        "technical_analysis": "Header smuggling across redirects.",
    }
    dep1 = json.loads(
        await create_dependency_report.on_invoke_tool(caido_ctx, json.dumps(dep_payload))
    )
    assert dep1["success"] is True
    dep_dup = json.loads(
        await create_dependency_report.on_invoke_tool(caido_ctx, json.dumps(dep_payload))
    )
    assert dep_dup["success"] is True
    assert dep_dup["duplicate"] is True
    assert dep_dup["duplicate_of"] == dep1["report_id"]

    # 7) list_reports / get_report / delete_vulnerability_report.
    listed = json.loads(await list_reports.on_invoke_tool(caido_ctx, "{}"))
    assert listed["count"] == 3
    got = json.loads(
        await get_report.on_invoke_tool(caido_ctx, json.dumps({"report_id": "vuln-0001"}))
    )
    assert got["report"]["gate_approved"] is True
    deleted = json.loads(
        await delete_vulnerability_report.on_invoke_tool(
            caido_ctx,
            json.dumps({"report_id": "vuln-0002", "reason": "Duplicate lab endpoint"}),
        )
    )
    assert deleted["success"] is True
    assert json.loads(await list_reports.on_invoke_tool(caido_ctx, "{}"))["count"] == 2
    assert caido_api is not None and proxy_pkg is not None
    monkeypatch.undo()


@pytest.mark.asyncio
async def test_web_search_and_wait_for_user_and_agent_graph_guardrails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeResp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return self._payload

    calls: list[str] = []

    async def _fake_post(_self: Any, url: str, **_kwargs: Any) -> _FakeResp:
        calls.append(url)
        return _FakeResp(
            {
                "results": [
                    {
                        "title": "Advisory",
                        "url": "https://example.org",
                        "text": "CVE details",
                    }
                ]
            }
        )

    monkeypatch.setattr(httpx.AsyncClient, "post", _fake_post)

    no_key_ctx = _tool_ctx({"run_dir": str(tmp_path)})
    missing_res = json.loads(
        await web_search.on_invoke_tool(no_key_ctx, json.dumps({"query": "flask cve"}))
    )
    assert missing_res["success"] is False

    exa_settings = Settings(integrations=IntegrationSettings(exa_api_key="exa-secret"))
    exa_ctx = _tool_ctx({"run_dir": str(tmp_path), "settings": exa_settings})
    exa_res = json.loads(
        await web_search.on_invoke_tool(exa_ctx, json.dumps({"query": "werkzeug pin"}))
    )
    assert exa_res["success"] is True
    assert exa_res["provider"] == "exa"
    assert calls[-1] == "https://api.exa.ai/search"

    headless_wait = json.loads(
        await wait_for_user.on_invoke_tool(no_key_ctx, json.dumps({"prompt": "OTP?"}))
    )
    assert headless_wait["success"] is False
    cb_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "interactive": True,
            "user_input_callback": lambda prompt, _r: f"123456 ({prompt})",
        }
    )
    cb_res = json.loads(await wait_for_user.on_invoke_tool(cb_ctx, json.dumps({"prompt": "OTP?"})))
    assert cb_res["success"] is True
    assert "123456" in cb_res["response"]

    # Fake coordinator verifying agent_graph guardrails in isolation.
    @dataclass
    class _Node:
        agent_id: str
        name: str
        role: str
        status: str = "running"
        skills: list[str] = None  # type: ignore[assignment]
        report_id: str | None = None

        def __post_init__(self) -> None:
            if self.skills is None:
                self.skills = []

    class _FakeCoord:
        def __init__(self) -> None:
            self.spawned: list[dict[str, Any]] = []
            self.active = ["breach-1"]

        async def spawn_child(self, **kwargs: Any) -> _Node:
            self.spawned.append(kwargs)
            return _Node(
                agent_id="mend-1",
                name=str(kwargs["name"]),
                role=str(kwargs["role"]),
                skills=list(kwargs.get("skills") or []),
                report_id=kwargs.get("report_id"),
            )

        def running_children(self, _agent_id: str) -> list[str]:
            return list(self.active)

        def graph_snapshot(self) -> dict[str, Any]:
            return {"agents": [{"agent_id": "core", "role": "CORE"}], "edges": []}

        def send_message(self, **kwargs: Any) -> dict[str, Any]:
            return {"message_id": "msg-1", "delivered_to": kwargs["target_agent_id"]}

        def prepare_wait(self, **kwargs: Any) -> dict[str, Any]:
            return {"status": "waiting", "reason": kwargs["reason"], "waiting_for": self.active}

        async def stop_agent(self, **kwargs: Any) -> list[str]:
            self.active.clear()
            return [str(kwargs["target_agent_id"])]

    coord = _FakeCoord()
    gctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "core",
            "agent_name": "SYNAPSE Core",
            "role": "CORE",
            "coordinator": coord,
        }
    )

    nested_core_raw = await create_agent.on_invoke_tool(
        gctx,
        json.dumps({"name": "Nested", "task": "bad", "role": "CORE"}),
    )
    assert "Invalid JSON input" in nested_core_raw or "CORE" in nested_core_raw

    # Blocks direct MEND/GATE spawning via create_agent; forces isolation on CORE -> BREACH.
    mend_spawn = json.loads(
        await create_agent.on_invoke_tool(
            gctx,
            json.dumps(
                {
                    "name": "MEND Fixer",
                    "task": "Fix vuln-0001",
                    "role": "MEND",
                    "inherit_context": True,
                    "report_id": "vuln-0001",
                }
            ),
        )
    )
    assert mend_spawn["success"] is False
    assert "remediation pipeline" in mend_spawn["error"]

    cross_breach_spawn = json.loads(
        await create_agent.on_invoke_tool(
            gctx,
            json.dumps(
                {
                    "name": "BREACH Hunter",
                    "task": "Audit routes",
                    "role": "BREACH",
                    "inherit_context": True,
                }
            ),
        )
    )
    assert cross_breach_spawn["success"] is True
    assert cross_breach_spawn["inherit_context"] is False
    assert cross_breach_spawn["forced_isolated"] is True
    assert coord.spawned[-1]["inherit_context"] is False

    # Cannot finish_scan while running children exist.
    blocked_finish = json.loads(
        await finish_scan.on_invoke_tool(gctx, json.dumps({"executive_summary": "Done"}))
    )
    assert blocked_finish["success"] is False
    assert "breach-1" in blocked_finish["running_children"]

    assert json.loads(await view_agent_graph.on_invoke_tool(gctx, "{}"))["success"] is True
    assert (
        json.loads(
            await send_message_to_agent.on_invoke_tool(
                gctx,
                json.dumps({"target_agent_id": "breach-1", "message": "Focus /api/orders"}),
            )
        )["success"]
        is True
    )
    wait_res = json.loads(
        await wait_for_agents.on_invoke_tool(gctx, json.dumps({"reason": "sync"}))
    )
    assert wait_res["status"] == "waiting"
    assert (
        json.loads(await stop_agent.on_invoke_tool(gctx, json.dumps({"agent_id": "breach-1"})))[
            "stopped_agent_ids"
        ]
        == ["breach-1"]
    )
    scan_done = json.loads(
        await finish_scan.on_invoke_tool(gctx, json.dumps({"executive_summary": "All done"}))
    )
    assert scan_done["status"] == "scan_finished"

    breach_finish_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-1",
            "agent_name": "BREACH-1",
            "role": "BREACH",
            "coordinator": coord,
        }
    )
    assert (
        json.loads(
            await agent_finish.on_invoke_tool(
                breach_finish_ctx,
                json.dumps({"summary": "Completed IDOR pass", "findings_count": 1}),
            )
        )["status"]
        == "finished"
    )


def test_build_mission_tools_role_and_flag_composition() -> None:
    core_names = {t.name for t in build_mission_tools(role="CORE")}
    assert {
        "create_agent",
        "save_threat_model",
        "record_coverage",
        "list_reports",
        "update_vulnerability_report",
        "delete_vulnerability_report",
    } <= core_names
    assert "create_vulnerability_report" not in core_names
    assert "wait_for_user" not in core_names

    core_single = {
        t.name for t in build_mission_tools(role="CORE", single_agent=True, interactive=True)
    }
    assert "create_agent" not in core_single
    assert "wait_for_user" in core_single

    breach_names = {t.name for t in build_mission_tools(role="BREACH", has_web_search=True)}
    assert {
        "create_vulnerability_report",
        "create_dependency_report",
        "get_threat_model",
        "create_note",
        "web_search",
    } <= breach_names
    assert "record_coverage" not in breach_names
    assert "update_coverage" not in breach_names
    assert "list_coverage" not in breach_names
    assert "create_todo" not in breach_names
    assert "save_threat_model" not in breach_names
    assert "amend_threat_model" not in breach_names

    breach_single = {t.name for t in build_mission_tools(role="BREACH", single_agent=True)}
    assert {"record_coverage", "save_threat_model", "amend_threat_model"} <= breach_single

    mend_names = {t.name for t in build_mission_tools(role="MEND")}
    assert {"get_report", "update_vulnerability_report", "create_agent"} <= mend_names
    assert "create_vulnerability_report" not in mend_names

    gate_names = {t.name for t in build_mission_tools(role="GATE")}
    assert gate_names == {"get_report", "list_reports", "submit_gate_verdict"}

    leaf_breach_names = {
        t.name
        for t in build_mission_tools(role="BREACH", single_agent=False, can_spawn_children=False)
    }
    assert {"send_message_to_agent", "view_agent_graph", "create_vulnerability_report"} <= (
        leaf_breach_names
    )
    assert "create_agent" not in leaf_breach_names
    assert "wait_for_agents" not in leaf_breach_names
    assert "save_threat_model" not in leaf_breach_names
    assert "record_coverage" not in leaf_breach_names


@pytest.mark.asyncio
async def test_operator_stop_agent_and_send_message_terminal_self_guards(tmp_path: Path) -> None:
    from synapse.core.agents import AgentCoordinator, AgentNode
    from synapse.core.sessions import create_agent_session
    from synapse.report.state import ReportState
    from synapse.server.events import MissionEventBus
    from synapse.tools.agents_graph import send_message_to_agent

    bus = MissionEventBus(tmp_path, run_id="op-stop")
    coord = AgentCoordinator(
        run_id="op-stop",
        run_dir=tmp_path,
        settings=Settings(),
        event_bus=bus,
        report_state=ReportState(tmp_path, run_id="op-stop"),
    )
    root_sess = create_agent_session(tmp_path, "core-root")
    try:
        coord.register_root(
            agent_id="core-root", name="CORE", role="CORE", task="Root", session=root_sess
        )
        coord._nodes["breach-a"] = AgentNode(
            agent_id="breach-a",
            name="BREACH-A",
            role="BREACH",
            parent_id="core-root",
            depth=1,
            task="Subtask",
            skills=[],
            status="running",
        )
        ctx_root = _tool_ctx(
            {
                "run_dir": str(tmp_path),
                "agent_id": "core-root",
                "agent_name": "CORE",
                "role": "CORE",
                "coordinator": coord,
            }
        )
        self_msg = json.loads(
            await send_message_to_agent.on_invoke_tool(
                ctx_root,
                json.dumps({"target_agent_id": "core-root", "message": "hello self"}),
            )
        )
        assert self_msg["success"] is False
        assert "self" in self_msg["error"].lower()

        stopped = await coord.stop_agent(
            requester_id="operator", target_agent_id="breach-a", reason="operator abort"
        )
        assert stopped == ["breach-a"]

        term_msg = json.loads(
            await send_message_to_agent.on_invoke_tool(
                ctx_root,
                json.dumps({"target_agent_id": "breach-a", "message": "late msg"}),
            )
        )
        assert term_msg["success"] is False
        assert "stopped" in term_msg["error"]
    finally:
        root_sess.close()
        bus.close()


def test_create_vulnerability_report_schema_excludes_fix_fields() -> None:
    create_defs = create_vulnerability_report.params_json_schema.get("$defs") or {}
    loc_props = create_defs["FindingCodeLocationInput"]["properties"]
    assert "fix_after" not in loc_props
    assert "fix_before" not in loc_props

    update_defs = update_vulnerability_report.params_json_schema.get("$defs") or {}
    update_props = update_defs["CodeLocationInput"]["properties"]
    assert "fix_after" in update_props
    assert "fix_before" in update_props


@pytest.mark.asyncio
async def test_coverage_reported_without_report_id_emits_warning(tmp_path: Path) -> None:
    cov_store = CoverageStore(tmp_path)
    ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-xss",
            "agent_name": "BREACH XSS",
            "role": "BREACH",
            "coverage_store": cov_store,
        }
    )

    rec_missing = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "surface": "#/search?q=",
                    "outcome": "reported",
                    "evidence": "DOM XSS proved via agent-browser",
                }
            ),
        )
    )
    assert rec_missing["success"] is True
    assert any("without a linked report_id" in w for w in rec_missing.get("warnings", []))

    rec_linked = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "surface": "#/profile",
                    "outcome": "reported",
                    "evidence": "Filed report",
                    "report_id": "vuln-0001",
                }
            ),
        )
    )
    assert rec_linked["success"] is True
    assert "warnings" not in rec_linked

    upd_still_missing = json.loads(
        await update_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "coverage_id": rec_missing["coverage_id"],
                    "outcome": "reported",
                    "evidence": "Still missing report_id",
                }
            ),
        )
    )
    assert any("without a linked report_id" in w for w in upd_still_missing.get("warnings", []))

    upd_linked = json.loads(
        await update_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "coverage_id": rec_missing["coverage_id"],
                    "outcome": "reported",
                    "evidence": "Linked after filing",
                    "report_id": "vuln-0002",
                }
            ),
        )
    )
    assert upd_linked["report_id"] == "vuln-0002"
    assert "warnings" not in upd_linked

    upd_preserves_link = json.loads(
        await update_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "coverage_id": rec_missing["coverage_id"],
                    "outcome": "reported",
                    "evidence": "Refined evidence notes",
                }
            ),
        )
    )
    assert upd_preserves_link["report_id"] == "vuln-0002"
    assert "warnings" not in upd_preserves_link


@pytest.mark.asyncio
async def test_coverage_attack_classes_coarse_warnings_and_whitebox_sca_advisory(
    tmp_path: Path,
) -> None:
    from synapse.report import ReportState
    from synapse.tools.agents_graph import _check_open_coverage_advisory
    from synapse.tools.blackboard import is_coarse_coverage_surface, list_coverage

    assert is_coarse_coverage_surface("/api/a, /api/b, /api/c, /api/d") is True
    assert is_coarse_coverage_surface("POST /api/Users") is False

    cov_store = CoverageStore(tmp_path)
    rep_state = ReportState(tmp_path, run_id="cov-sca-gap", scan_mode="standard")
    ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "breach-1",
            "agent_name": "BREACH-1",
            "role": "BREACH",
            "coverage_store": cov_store,
            "report_state": rep_state,
        }
    )

    rec_classes = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "surface": "POST /api/Users",
                    "category": "access_control",
                    "outcome": "reported",
                    "evidence": "Privileged role accepted",
                    "report_id": "vuln-0001",
                    "attack_classes_tested": ["mass_assignment", "SQLi", "sqli", "  "],
                }
            ),
        )
    )
    assert rec_classes["success"] is True
    assert rec_classes["attack_classes_tested"] == ["mass_assignment", "sqli"]

    rec_coarse_1 = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "surface": "/api/a, /api/b, /api/c, /api/d",
                    "category": "misc",
                    "outcome": "no_issue_found",
                    "evidence": "Four packed routes",
                }
            ),
        )
    )
    assert rec_coarse_1["success"] is True
    assert any("Coarse multi-surface coverage entry" in w for w in rec_coarse_1.get("warnings", []))

    rec_coarse_2 = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "surface": "/r1, /r2, /r3, /r4",
                    "category": "misc",
                    "outcome": "ruled_out",
                    "evidence": "Four packed routes",
                }
            ),
        )
    )
    assert rec_coarse_2["success"] is True

    listed = json.loads(await list_coverage.on_invoke_tool(ctx, json.dumps({})))
    assert listed["entries"][0]["attack_classes_tested"] == ["mass_assignment", "sqli"]

    class _DummyCoord:
        is_whitebox = True
        coverage_store = cov_store
        budget_controller = None
        ledger = None

        @staticmethod
        def remaining_agent_slots() -> int:
            return 5

        @staticmethod
        def graph_snapshot() -> dict[str, Any]:
            return {
                "agents": [
                    {"role": "BREACH", "name": "recon", "status": "completed", "skills": []},
                    {"role": "BREACH", "name": "sqli", "status": "completed", "skills": []},
                ]
            }

    core_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "core-root",
            "agent_name": "CORE",
            "role": "CORE",
            "coordinator": _DummyCoord(),
            "coverage_store": cov_store,
            "report_state": rep_state,
        }
    )
    advisory_raw = _check_open_coverage_advisory(
        dict(core_ctx.context), core_ctx, _DummyCoord()  # type: ignore[arg-type]
    )
    assert advisory_raw is not None
    advisory = json.loads(advisory_raw)
    assert advisory["advisory"] is True
    assert advisory["sca_gap"] is True
    assert advisory["recon_only_gap"] is False

    # Verify recon_only_gap triggers when <= 1 BREACH child ran, even with non-whitebox.
    class _ReconOnlyCoord(_DummyCoord):
        is_whitebox = False

        @staticmethod
        def graph_snapshot() -> dict[str, Any]:
            return {
                "agents": [
                    {"role": "BREACH", "name": "recon", "status": "completed", "skills": []},
                ]
            }

    recon_ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "core-root",
            "agent_name": "CORE",
            "role": "CORE",
            "coordinator": _ReconOnlyCoord(),
            "coverage_store": cov_store,
            "report_state": rep_state,
        }
    )
    recon_raw = _check_open_coverage_advisory(
        dict(recon_ctx.context), recon_ctx, _ReconOnlyCoord()  # type: ignore[arg-type]
    )
    assert recon_raw is not None
    assert json.loads(recon_raw)["recon_only_gap"] is True


def test_build_child_task_input_enriches_context_and_preserves_defaults() -> None:
    from synapse.core.inputs import build_child_task_input

    minimal = build_child_task_input(
        task="Probe SQLi",
        parent_name="SYNAPSE Core",
        role="BREACH",
    )
    assert "<delegated_task>" in minimal
    assert "Probe SQLi" in minimal

    enriched = build_child_task_input(
        task="Exhaust IDOR endpoints",
        parent_name="SYNAPSE Core",
        role="BREACH",
        skills=["vulnerabilities/idor", "protocols/rest_api"],
        max_turns=100,
        is_whitebox=False,
        is_hybrid_mode=False,
        available_notes=[
            {
                "note_id": "note-abc123",
                "category": "environment",
                "title": "Attack-Surface Map",
            }
        ],
    )
    assert "Assessment Mode: black-box (live target only)" in enriched
    assert "Turn Budget: 100 turns" in enriched
    assert "Assigned Specialist Skills: vulnerabilities/idor, protocols/rest_api" in enriched
    assert "note-abc123 [environment] Attack-Surface Map" in enriched


@pytest.mark.asyncio
async def test_phase2_compact_blackboard_upsert_get_coverage_and_pinning(tmp_path: Path) -> None:
    from synapse.core.inputs import build_child_task_input
    from synapse.tools.blackboard import get_coverage

    notes_store = NotesStore(tmp_path)
    cov_store = CoverageStore(tmp_path)
    ctx = _tool_ctx(
        {
            "run_dir": str(tmp_path),
            "agent_id": "core-root",
            "agent_name": "CORE",
            "role": "CORE",
            "notes_store": notes_store,
            "coverage_store": cov_store,
        }
    )

    n1 = json.loads(
        await create_note.on_invoke_tool(
            ctx,
            json.dumps({"title": "App Env", "content": "PORT=8080", "category": "environment"}),
        )
    )
    compact_list = json.loads(await list_notes.on_invoke_tool(ctx, "{}"))
    assert "content" not in compact_list["notes"][0]
    assert compact_list["notes"][0]["content_preview"] == "PORT=8080"
    assert (
        json.loads(
            await list_notes.on_invoke_tool(ctx, json.dumps({"unread_only": True}))
        )["count"]
        == 0
    )

    n2 = json.loads(
        await create_note.on_invoke_tool(
            ctx,
            json.dumps({"title": "Creds", "content": "user=alice", "category": "credential"}),
        )
    )
    unread_only = json.loads(
        await list_notes.on_invoke_tool(ctx, json.dumps({"unread_only": True}))
    )
    assert unread_only["count"] == 1
    ctx.context["_last_notes_seen_ids"] = []
    _ = json.loads(
        await get_note.on_invoke_tool(ctx, json.dumps({"note_id": n2["note_id"]}))
    )
    assert n2["note_id"] in ctx.context["_last_notes_seen_ids"]
    appended = json.loads(
        await update_note.on_invoke_tool(
            ctx,
            json.dumps({"note_id": n1["note_id"], "content": "PID=1234", "append": True}),
        )
    )
    assert appended["content"] == "PORT=8080\n\nPID=1234"

    c1 = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "target": "https://app.test",
                    "surface": "/api/items",
                    "category": "idor",
                    "outcome": "needs_follow_up",
                    "evidence": "Initial probe",
                }
            ),
        )
    )
    c2 = json.loads(
        await record_coverage.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "target": "https://app.test",
                    "surface": "/api/items",
                    "category": "idor",
                    "outcome": "ruled_out",
                    "evidence": "Verified owner check enforces tenant match",
                }
            ),
        )
    )
    assert c2["coverage_id"] == c1["coverage_id"]
    assert len(c2["history"]) == 2

    compact_cov = json.loads(await list_coverage.on_invoke_tool(ctx, "{}"))
    assert compact_cov["count"] == 1
    assert "history" not in compact_cov["entries"][0]
    assert compact_cov["entries"][0]["history_count"] == 2
    full_cov = json.loads(
        await get_coverage.on_invoke_tool(ctx, json.dumps({"coverage_id": c1["coverage_id"]}))
    )
    assert len(full_cov["history"]) == 2

    notes_many = [
        {"note_id": "env-1", "category": "environment", "title": "Runtime Env"},
        *[
            {"note_id": f"gen-{i}", "category": "recon", "title": f"Recon {i}"}
            for i in range(18)
        ],
    ]
    child_inp = build_child_task_input(
        task="Audit",
        parent_name="CORE",
        role="BREACH",
        instruction="Focus only on tenant isolation",
        diff_scope="src/auth.py",
        available_notes=notes_many,
    )
    assert "env-1 [environment] Runtime Env" in child_inp
    assert "Focus only on tenant isolation" in child_inp
    assert "src/auth.py" in child_inp
