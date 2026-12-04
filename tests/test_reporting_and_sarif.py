"""Unit tests for CVSS 3.1 math, report persistence, semantic dedupe, and SARIF 2.1.0."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any, Self

import pytest
from agents.tool_context import ToolContext

from synapse.config.settings import LlmSettings, Settings
from synapse.report import (
    SARIF_SCHEMA_URL,
    CvssBreakdown,
    ReportState,
    build_sarif_log,
    check_deterministic_duplicate,
    check_duplicate_finding,
    compute_cvss31,
    normalize_repo_relative_path,
    score_to_severity,
    validate_code_locations,
)
from synapse.report.dedupe import _select_comparison_candidates
from synapse.report.writer import render_executive_report, render_finding_markdown
from synapse.server.events import MissionEventBus
from synapse.tools.reporting import (
    create_dependency_report,
    create_vulnerability_report,
    update_vulnerability_report,
)
from synapse.tools.threat_model import ThreatModelStore


if TYPE_CHECKING:
    from pathlib import Path


def test_cvss31_computation_normalization_and_validation() -> None:
    score, severity, vector = compute_cvss31(
        {
            "attack_vector": "NETWORK",
            "attack_complexity": "low",
            "privileges_required": "none",
            "user_interaction": "N",
            "scope": "unchanged",
            "confidentiality": "high",
            "integrity": "HIGH",
            "availability": "H",
        }
    )
    assert score == 9.8
    assert severity == "critical"
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    med_model = CvssBreakdown(
        attack_vector="N",
        attack_complexity="L",
        privileges_required="L",
        user_interaction="N",
        scope="U",
        confidentiality="L",
        integrity="L",
        availability="N",
    )
    med_score, med_sev, _ = compute_cvss31(med_model)
    assert 4.0 <= med_score < 7.0
    assert med_sev == "medium"
    assert score_to_severity(0.0) == "info"
    assert score_to_severity(3.5) == "low"

    with pytest.raises(ValueError, match="Invalid CVSS metric"):
        compute_cvss31({**med_model.model_dump(), "attack_vector": "INVALID"})


def test_repo_relative_path_and_code_location_validation() -> None:
    assert normalize_repo_relative_path("./src/routes/orders.py") == "src/routes/orders.py"
    assert normalize_repo_relative_path(r"src\app\main.py") == "src/app/main.py"

    bad_paths = ("", "/etc/passwd", "C:\\app\\x.py", "../secret.py", "src/../../x.py", "a\x00b")
    for bad_path in bad_paths:
        with pytest.raises(ValueError):
            normalize_repo_relative_path(bad_path)

    valid = validate_code_locations(
        [
            {
                "file": "app/orders.py",
                "start_line": 14,
                "end_line": 18,
                "snippet": "return db.get(order_id)",
                "label": "missing ownership check",
            }
        ]
    )
    assert valid[0]["file"] == "app/orders.py"
    with pytest.raises(ValueError, match="start_line <= end_line"):
        validate_code_locations([{"file": "app/orders.py", "start_line": 20, "end_line": 10}])


async def test_deduplication_deterministic_llm_and_fail_open() -> None:
    existing_dep = [
        {
            "report_id": "vuln-0001",
            "report_type": "dependency",
            "cve": "CVE-2024-12345",
            "package_name": "pyyaml",
            "manifest_path": "requirements.txt",
        }
    ]
    det_dep = check_deterministic_duplicate(
        {
            "report_type": "dependency",
            "cve": "cve-2024-12345",
            "package_name": "PyYAML",
            "manifest_path": "./requirements.txt",
        },
        existing_dep,
    )
    assert det_dep.is_duplicate is True
    assert det_dep.duplicate_of == "vuln-0001"
    assert det_dep.method == "deterministic"

    # Same package/CVE in another workspace manifest is separate.
    det_other_manifest = check_deterministic_duplicate(
        {
            "report_type": "dependency",
            "cve": "CVE-2024-12345",
            "package_name": "pyyaml",
            "manifest_path": "services/worker/requirements.txt",
        },
        existing_dep,
    )
    assert det_other_manifest.is_duplicate is False

    existing_vuln = [
        {
            "report_id": "vuln-0002",
            "report_type": "vulnerability",
            "title": "SQL injection in order search",
            "cwe": "CWE-89",
            "endpoint": "/api/orders",
            "code_locations": [{"file": "api/orders.py", "start_line": 42, "end_line": 44}],
        }
    ]
    distinct_bug_same_url = {
        "report_type": "vulnerability",
        "title": "IDOR on order retrieval",
        "cwe": "CWE-639",
        "endpoint": "/api/orders",
        "code_locations": [{"file": "api/orders.py", "start_line": 18, "end_line": 22}],
    }
    assert (
        check_deterministic_duplicate(distinct_bug_same_url, existing_vuln).is_duplicate is False
    )

    async def _dup_judge(_sys: str, _usr: str) -> str:
        return json.dumps(
            {
                "is_duplicate": True,
                "duplicate_of": "vuln-0002",
                "confidence": 0.92,
                "reason": "Same unparameterized SQL sink in api/orders.py:42.",
            }
        )

    sem_dup = await check_duplicate_finding(
        {
            "report_type": "vulnerability",
            "title": "Blind SQLi in /api/orders filter",
            "cwe": "CWE-89",
            "endpoint": "https://app.local/api/orders?q=test",
            "code_locations": [{"file": "api/orders.py", "start_line": 43, "end_line": 43}],
        },
        existing_vuln,
        llm_judge=_dup_judge,
    )
    assert sem_dup.is_duplicate is True
    assert sem_dup.duplicate_of == "vuln-0002"
    assert sem_dup.method == "llm"

    async def _broken_judge(_sys: str, _usr: str) -> str:
        raise TimeoutError("upstream dedupe timeout")

    fail_open = await check_duplicate_finding(
        distinct_bug_same_url,
        existing_vuln,
        llm_judge=_broken_judge,
    )
    assert fail_open.is_duplicate is False
    assert fail_open.warning and "unavailable" in fail_open.warning

    no_key_cfg = Settings(llm=LlmSettings(api_key=None))
    no_key = await check_duplicate_finding(
        distinct_bug_same_url,
        existing_vuln,
        settings=no_key_cfg,
    )
    assert no_key.is_duplicate is False


def test_report_state_lifecycle_events_gate_verdicts_and_sarif(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    bus = MissionEventBus(run_dir, run_id="run-sarif")
    try:
        state = ReportState(run_dir, run_id="run-sarif", event_bus=bus, scan_mode="deep")
        f1 = state.add_finding(
            {
                "title": "IDOR on GET /api/orders/{id}",
                "report_type": "vulnerability",
                "severity": "high",
                "cvss_score": 8.2,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                "cwe": "CWE-639",
                "endpoint": "/api/orders/102",
                "method": "GET",
                "confidence": "high",
                "description": "Any logged-in user can read peer orders.",
                "technical_analysis": "Missing tenant predicate on query.",
                "impact": "Cross-tenant PII exposure.",
                "remediation_steps": "Filter query by authenticated user_id.",
                "poc_description": "Replayed GET /api/orders/102 with peer JWT.",
                "counterevidence": "Checked auth middleware; only checks valid JWT.",
                "severity_change_conditions": "Unauthenticated exposure raises to critical.",
                "http_exchange_ids": ["1", "2"],
                "code_locations": [
                    {
                        "file": "app/orders.py",
                        "start_line": 22,
                        "end_line": 24,
                        "snippet": "return db.get_order(order_id)",
                        "label": "vulnerable query",
                    },
                    {
                        "file": "app/router.py",
                        "start_line": 9,
                        "end_line": 9,
                        "snippet": "@router.get('/api/orders/{order_id}')",
                        "label": "route entrypoint",
                    },
                ],
            },
            agent_id="breach-1",
            agent_name="IDOR Hunter",
            role="BREACH",
        )
        assert f1["report_id"] == "vuln-0001"
        assert (state.vulns_dir / "vuln-0001.md").is_file()
        assert state.sarif_path.is_file()

        sarif_before = json.loads(state.sarif_path.read_text(encoding="utf-8"))
        assert sarif_before["$schema"] == SARIF_SCHEMA_URL
        assert sarif_before["version"] == "2.1.0"
        res0 = sarif_before["runs"][0]["results"][0]
        rule0_props = sarif_before["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
        assert res0["level"] == "error"
        assert "CWE-639" in rule0_props["tags"]
        assert rule0_props["security-severity"] == "8.2"
        assert "relatedLocations" in res0
        assert "primaryLocationLineHash" in res0["partialFingerprints"]
        assert "fixes" not in res0

        # Record GATE approval and attach fix -> SARIF now includes fixes[].
        assert state.has_gate_approval("vuln-0001") is False
        state.record_gate_verdict(
            "vuln-0001",
            decision="approve",
            diff_sha256="a" * 64,
            reason="Verified tenant filter and callers.",
            scope="GET /api/orders/{id}",
            reviewer_agent_id="gate-1",
        )
        assert state.has_gate_approval("vuln-0001") is True

        updated = state.update_finding(
            "vuln-0001",
            {
                "fix_verification": "pytest passed + Caido replay blocked (403).",
                "code_locations": [
                    {
                        "file": "app/orders.py",
                        "start_line": 22,
                        "end_line": 24,
                        "snippet": "return db.get_order(order_id)",
                        "fix_before": "return db.get_order(order_id)",
                        "fix_after": "return db.get_order(order_id, owner_id=user.id)",
                    }
                ],
            },
            agent_id="mend-1",
            agent_name="MEND Engineer",
            role="MEND",
        )
        assert updated["gate_approved"] is True
        sarif_after = build_sarif_log(state.list_findings())
        fixes = sarif_after["runs"][0]["results"][0]["fixes"]
        assert fixes[0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"] == (
            "return db.get_order(order_id, owner_id=user.id)"
        )

        # Resume-safe reload continues monotonic vuln-0002 sequence.
        reloaded = ReportState(run_dir, run_id="run-sarif", event_bus=bus)
        f2 = reloaded.add_finding(
            {
                "title": "Reflected XSS in search",
                "severity": "medium",
                "cvss_score": 6.1,
                "cwe": "CWE-79",
                "endpoint": "/search",
            },
            agent_id="breach-2",
            agent_name="XSS Hunter",
            role="BREACH",
        )
        assert f2["report_id"] == "vuln-0002"
        assert reloaded.severity_counts()["high"] == 1
        assert reloaded.severity_counts()["medium"] == 1

        report_md, _ = reloaded.write_final_report(
            executive_summary="Completed security assessment.",
            threat_models={"target": {"content": "Web API threat model", "revision": 1}},
            coverage_entries=[
                {
                    "coverage_id": "cov-0001",
                    "surface": "/api/orders/{id}",
                    "vulnerability_class": "IDOR",
                    "outcome": "reported",
                    "agent_name": "IDOR Hunter",
                    "evidence": "Reported as vuln-0001",
                }
            ],
        )
        assert "Completed security assessment." in report_md.read_text(encoding="utf-8")

        reloaded.delete_finding(
            "vuln-0002", "Duplicate edge case", agent_id="c", agent_name="C", role="CORE"
        )
        assert len(reloaded.list_findings()) == 1
        assert not (reloaded.vulns_dir / "vuln-0002.md").exists()

        ev_types = [ev.type for ev in bus.replay_since(0)]
        assert "finding_reported" in ev_types
        assert "gate_verdict" in ev_types
        assert "finding_updated" in ev_types
        assert "finding_deleted" in ev_types
    finally:
        bus.close()


def test_sarif_tag_limit_and_severity_ordering() -> None:
    sarif = build_sarif_log(
        [
            {
                "report_id": "vuln-0009",
                "title": "Multi-CWE parser flaw",
                "severity": "info",
                "cvss_score": 0.0,
                "cwe": " ".join(f"CWE-{10 + i}" for i in range(15)),
            }
        ]
    )
    tags = sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert len(tags) <= 10
    assert sarif["runs"][0]["results"][0]["level"] == "note"


@pytest.mark.asyncio
async def test_pass1_threat_model_rev_writer_sarif_lock_and_dedupe(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-pass1"
    tm = ThreatModelStore(run_dir)
    e1, _ = tm.save("ws://app", "Initial model", agent_id="c1", agent_name="Core", role="CORE")
    e2, _ = tm.save("ws://app", "Refined model", agent_id="c1", agent_name="Core", role="CORE")
    assert (e1["revision"], e2["revision"]) == (1, 2)

    tm.amend("ws://app", "Added auth boundary", agent_id="b1", agent_name="AuthB", role="BREACH")
    models = tm.all_models()

    # Pre-GATE rendered report omits Verified Fix even if stray fix_after exists.
    base_finding = {
        "report_id": "vuln-0001",
        "report_type": "vulnerability",
        "title": "Pre-GATE flaw",
        "severity": "high",
        "cvss_score": 8.0,
        "gate_approved": False,
        "fix_verification": "Must not appear yet",
        "code_locations": [
            {"file": "app.py", "start_line": 1, "fix_before": "a", "fix_after": "b"}
        ],
    }
    dep_finding = {
        "report_id": "vuln-0002",
        "report_type": "dependency",
        "title": "CVE-2026-0001",
        "severity": "medium",
        "cvss_score": 5.3,
        "cve": "CVE-2026-0001",
        "package_name": "pkg",
        "installed_version": "1.0.0",
        "ecosystem": "pypi",
        "manifest_path": "requirements.txt",
        "reachability": "reachable",
    }
    coverage = [
        {
            "coverage_id": "cov-0001",
            "surface": "/login",
            "category": "authn",
            "outcome": "tested_clean",
            "updated_by": {"agent_name": "AuthHunter"},
            "evidence": "Verified",
        }
    ]
    md_before = render_executive_report(
        run_meta={"run_id": "r1", "status": "completed", "severity_counts": {"high": 1}},
        findings=[base_finding, dep_finding],
        threat_models=models,
        coverage_entries=coverage,
        executive_summary="Summary.",
    )
    assert "**Verified Fix:**" not in md_before
    assert "(`pypi`)" in render_finding_markdown(dep_finding)
    assert "**AuthB**: Added auth boundary" in md_before
    assert "| `cov-0001` | `/login` | `authn` | `tested_clean` | AuthHunter |" in md_before

    # Truncated SARIF fix hunks omit partial fixes[] from SARIF output.
    truncated_sarif = build_sarif_log(
        [
            {
                **base_finding,
                "gate_approved": True,
                "code_locations": [
                    {
                        "file": "app.py",
                        "start_line": 1,
                        "fix_before": "a",
                        "fix_after": "b",
                        "fix_truncated": True,
                    }
                ],
            }
        ]
    )
    assert "fixes" not in truncated_sarif["runs"][0]["results"][0]

    # create_vulnerability_report rejects fix_before-only code locations pre-GATE.
    state = ReportState(run_dir, run_id="r1")
    assert isinstance(state.filing_lock(), asyncio.Lock)
    payload = json.dumps(
        {
            "title": "SQLi",
            "description": "d",
            "impact": "i",
            "target": "http://localhost",
            "technical_analysis": "t",
            "poc_description": "p",
            "poc_script_code": "curl",
            "remediation_steps": "fix",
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
            "counterevidence": "ctrl",
            "confidence": "high",
            "confidence_rationale": "ok",
            "severity_change_conditions": "none",
            "code_locations": [{"file": "app.py", "start_line": 1, "fix_before": "bad()"}],
        }
    )
    tool_ctx: ToolContext[Any] = ToolContext(
        context={"report_state": state, "agent_id": "b1", "agent_name": "B1", "role": "BREACH"},
        tool_name="create_vulnerability_report",
        tool_call_id="c1",
        tool_arguments=payload,
    )
    res_raw = await create_vulnerability_report.on_invoke_tool(tool_ctx, payload)
    created_res = json.loads(res_raw)
    assert created_res["success"] is True
    created_finding = state.get_finding(created_res["report_id"])
    assert created_finding is not None
    assert "fix_before" not in created_finding["code_locations"][0]

    upd_payload = json.dumps(
        {
            "report_id": created_res["report_id"],
            "fix_verification": "attempted without gate",
            "code_locations": [{"file": "app.py", "start_line": 1, "fix_before": "bad()"}],
        }
    )
    upd_ctx: ToolContext[Any] = ToolContext(
        context={"report_state": state, "agent_id": "m1", "agent_name": "M1", "role": "MEND"},
        tool_name="update_vulnerability_report",
        tool_call_id="c2",
        tool_arguments=upd_payload,
    )
    upd_res = json.loads(await update_vulnerability_report.on_invoke_tool(upd_ctx, upd_payload))
    assert upd_res["success"] is False
    assert "GATE" in upd_res["error"]

    # _select_comparison_candidates keeps older same-endpoint/CWE matches beyond newest window.
    existing = [
        {"report_id": f"vuln-{i:04d}", "cwe": "CWE-639" if i == 0 else "CWE-79", "endpoint": "/a"}
        for i in range(30)
    ]
    selected = _select_comparison_candidates(
        {"cwe": "CWE-639", "endpoint": "/other"}, existing, max_items=5
    )
    assert any(item["report_id"] == "vuln-0000" for item in selected)


@pytest.mark.asyncio
async def test_http_confidence_cap_dedupe_accounting_and_sarif_grouping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import litellm

    from synapse.llm.request_log import TokenCostLedger

    bus = MissionEventBus(tmp_path / "run_cap", run_id="cap")
    try:
        state = ReportState(tmp_path / "run_cap", run_id="cap", event_bus=bus)
        payload = json.dumps(
            {
                "title": "Unverified SQLi Claim",
                "description": "Pattern found without HTTP replay.",
                "impact": "DB read",
                "target": "app.py",
                "technical_analysis": "String concatenation",
                "poc_description": "Sent GET /users?id=1'",
                "poc_script_code": "curl https://app.local/users",
                "remediation_steps": "Parameterize",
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
                "counterevidence": "None checked",
                "confidence": "high",
                "confidence_rationale": "Looks vulnerable",
                "severity_change_conditions": "None",
                "cwe": "CWE-89",
                "endpoint": "https://app.local/users",
                "method": "GET",
                "code_locations": [{"file": "app.py", "start_line": 10}],
            }
        )
        tctx: ToolContext[Any] = ToolContext(
            context={"report_state": state, "agent_id": "b1", "agent_name": "B1", "role": "BREACH"},
            tool_name="create_vulnerability_report",
            tool_call_id="c_cap",
            tool_arguments=payload,
        )
        created = json.loads(await create_vulnerability_report.on_invoke_tool(tctx, payload))
        assert created["success"] is True
        saved = state.get_finding(created["report_id"])
        assert saved is not None
        assert saved["confidence"] == "medium"
        assert saved["unverified_http_evidence"] is True

        # SARIF groups multiple hunks on one file and sets startColumn=1 for replace-mode regions.
        state.record_gate_verdict(
            created["report_id"],
            decision="approve",
            diff_sha256="a" * 64,
            reason="ok",
            scope="app.py",
            reviewer_agent_id="g1",
            reviewer_agent_name="G1",
        )
        state.update_finding(
            created["report_id"],
            {
                "fix_locations": [
                    {"file": "app.py", "start_line": 10, "end_line": 11, "fix_after": "safe1()\n"},
                    {"file": "app.py", "start_line": 30, "end_line": 30, "fix_after": "safe2()\n"},
                ],
                "fix_verification": "Verified via tests.",
                "diff_sha256": "a" * 64,
            },
            agent_id="m1",
            agent_name="M1",
            role="MEND",
        )
        sarif_doc = build_sarif_log(state.list_findings())
        changes = sarif_doc["runs"][0]["results"][0]["fixes"][0]["artifactChanges"]
        assert len(changes) == 1
        assert len(changes[0]["replacements"]) == 2
        assert changes[0]["replacements"][0]["deletedRegion"]["startColumn"] == 1
    finally:
        bus.close()

    # Semantic dedupe retries transient failures, omits temperature on reasoning models.
    calls: list[dict[str, Any]] = []

    class _Usage:
        prompt_tokens = 120
        completion_tokens = 30
        prompt_tokens_details = type("_In", (), {"cached_tokens": 20})()
        completion_tokens_details = type("_Out", (), {"reasoning_tokens": 10})()

    class _Resp:
        def __init__(self) -> None:
            self.usage = _Usage()
            self.choices = [
                type(
                    "_Ch",
                    (),
                    {
                        "message": type(
                            "_Msg",
                            (),
                            {
                                "content": json.dumps(
                                    {
                                        "is_duplicate": False,
                                        "duplicate_of": None,
                                        "confidence": 0.9,
                                        "reason": "Distinct bug.",
                                    }
                                )
                            },
                        )()
                    },
                )()
            ]

    async def _fake_acompletion(**kwargs: Any) -> Any:
        calls.append(dict(kwargs))
        if len(calls) == 1:
            raise TimeoutError("transient timeout")
        return _Resp()

    monkeypatch.setattr(litellm, "acompletion", _fake_acompletion)
    ledger = TokenCostLedger(LlmSettings())
    dedupe_cfg = Settings(llm=LlmSettings(model="o3-mini", api_key="sk-test"))
    verdict = await check_duplicate_finding(
        {"title": "XSS", "cwe": "CWE-79", "endpoint": "/x", "report_type": "vulnerability"},
        [{"report_id": "vuln-0001", "title": "SQLi", "cwe": "CWE-89", "endpoint": "/x"}],
        settings=dedupe_cfg,
        ledger=ledger,
    )
    assert verdict.is_duplicate is False
    assert len(calls) == 2
    assert "temperature" not in calls[0]
    snap = ledger.snapshot()
    assert snap.requests == 1
    assert snap.input_tokens == 120
    assert snap.output_tokens == 30
    assert snap.reasoning_tokens == 10


@pytest.mark.asyncio
async def test_section1_reporting_cap_sarif_fingerprint_withhold_and_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    from synapse.utils.redaction import redact_text
    from synapse.utils.secret_files import append_secret_line

    # 1. update_vulnerability_report enforces HTTP confidence cap and clears flag once attached.
    bus = MissionEventBus(tmp_path / "run_upd_cap", run_id="upd-cap")
    try:
        state = ReportState(tmp_path / "run_upd_cap", run_id="upd-cap", event_bus=bus)
        added = state.add_finding(
            {
                "title": "SQLi on /users",
                "report_type": "vulnerability",
                "severity": "high",
                "cvss_score": 7.5,
                "endpoint": "/users",
                "method": "GET",
                "confidence": "medium",
                "unverified_http_evidence": True,
                "code_locations": [{"file": "app.py", "start_line": 10}],
            },
            agent_id="b1",
            agent_name="B1",
            role="BREACH",
        )
        rid = added["report_id"]

        no_id_args = json.dumps({"report_id": rid, "confidence": "high"})
        ctx_no_id: ToolContext[Any] = ToolContext(
            context={"report_state": state, "agent_id": "b1", "agent_name": "B1", "role": "BREACH"},
            tool_name="update_vulnerability_report",
            tool_call_id="u_cap1",
            tool_arguments=no_id_args,
        )
        r1 = json.loads(await update_vulnerability_report.on_invoke_tool(ctx_no_id, no_id_args))
        assert r1["success"] is True
        saved1 = state.get_finding(rid)
        assert saved1 is not None
        assert saved1["confidence"] == "medium"
        assert saved1["unverified_http_evidence"] is True

        with_id_args = json.dumps(
            {"report_id": rid, "confidence": "high", "http_exchange_ids": [42]}
        )
        ctx_with_id: ToolContext[Any] = ToolContext(
            context={"report_state": state, "agent_id": "b1", "agent_name": "B1", "role": "BREACH"},
            tool_name="update_vulnerability_report",
            tool_call_id="u_cap2",
            tool_arguments=with_id_args,
        )
        r2 = json.loads(await update_vulnerability_report.on_invoke_tool(ctx_with_id, with_id_args))
        assert r2["success"] is True
        saved2 = state.get_finding(rid)
        assert saved2 is not None
        assert saved2["confidence"] == "high"
        assert saved2["unverified_http_evidence"] is False

        # 2. SARIF fingerprint survives line shifts yet separates distinct findings in one file.
        fp_l10 = build_sarif_log([saved2])["runs"][0]["results"][0]["partialFingerprints"][
            "primaryLocationLineHash"
        ]
        shifted = {**saved2, "code_locations": [{"file": "app.py", "start_line": 95}]}
        fp_l95 = build_sarif_log([shifted])["runs"][0]["results"][0]["partialFingerprints"][
            "primaryLocationLineHash"
        ]
        other_ep = {**saved2, "endpoint": "/orders"}
        fp_other = build_sarif_log([other_ep])["runs"][0]["results"][0]["partialFingerprints"][
            "primaryLocationLineHash"
        ]
        assert fp_l10 == fp_l95
        assert fp_l10 != fp_other

        # 3. GATE withhold clears fix_verification, fix_pr_body, inline fix hunks, and patch files.
        state.patches_dir.mkdir(parents=True, exist_ok=True)
        patch_file = state.patches_dir / f"{rid}.patch"
        meta_file = state.patches_dir / f"{rid}.json"
        patch_file.write_text("diff --git a/app.py b/app.py\n", encoding="utf-8")
        meta_file.write_text("{}", encoding="utf-8")
        state.record_gate_verdict(
            rid,
            decision="approve",
            diff_sha256="a" * 64,
            reason="ok",
            scope="/users",
        )
        state.update_finding(
            rid,
            {
                "fix_verification": "pytest passed",
                "fix_pr_body": "Closes vuln",
                "diff_sha256": "a" * 64,
                "patch_path": str(patch_file),
                "code_locations": [
                    {"file": "app.py", "start_line": 10, "fix_before": "bad", "fix_after": "good"}
                ],
            },
            agent_id="m1",
            agent_name="M1",
            role="MEND",
        )
        state.record_gate_verdict(
            rid,
            decision="withhold",
            diff_sha256="b" * 64,
            reason="Re-opened",
            scope="/users",
        )
        cleared = state.get_finding(rid)
        assert cleared is not None
        assert cleared["gate_approved"] is False
        for gone in (
            "diff_sha256",
            "patch_path",
            "fix_locations",
            "fix_verification",
            "fix_pr_body",
        ):
            assert gone not in cleared
        assert "fix_before" not in cleared["code_locations"][0]
        assert "fix_after" not in cleared["code_locations"][0]
        assert not patch_file.exists()
        assert not meta_file.exists()
    finally:
        bus.close()

    # 4. append_secret_line does not double-close fd on write failure.
    closed_fds: list[int] = []
    orig_close = os.close

    def _spy_close(fd: int) -> None:
        closed_fds.append(fd)
        orig_close(fd)

    class _FailingHandle:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def write(self, _data: str) -> int:
            raise OSError("disk full")

    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(os, "fdopen", lambda _fd, *_a, **_kw: _FailingHandle())
    try:
        with pytest.raises(OSError, match="disk full"):
            append_secret_line(tmp_path / "sec.log", "line\n")
        assert closed_fds == []
    finally:
        monkeypatch.undo()

    # 5. redact_text scrubs newly synced secret keys and respects live env changes.
    for idx, key in enumerate(
        (
            "DEDUPE_LLM_API_KEY",
            "GITHUB_APP_PRIVATE_KEY",
            "SYNAPSE_EGRESS_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        )
    ):
        val = f"secret_val_sync_{idx}_abcdefgh"
        assert val in redact_text(f"leak={val}")
        monkeypatch.setenv(key, val)
        assert val not in redact_text(f"leak={val}")


async def test_reporting_cwe_validation_and_normalization(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_cwe"
    state = ReportState(run_dir, run_id="cwe-test")
    ctx = ToolContext(
        context={
            "role": "BREACH",
            "agent_id": "b1",
            "agent_name": "Breaker",
            "report_state": state,
        },
        tool_name="create_vulnerability_report",
        tool_call_id="cwe-1",
        tool_arguments="{}",
    )
    bad_payload = json.dumps(
        {
            "title": "Public admin registration",
            "description": "Users can set admin flag.",
            "impact": "Full admin takeover.",
            "target": "http://127.0.0.1:5000",
            "technical_analysis": "Mass assignment sets admin boolean.",
            "poc_description": "Register with admin=true.",
            "poc_script_code": "curl -X POST http://127.0.0.1:5000/register",
            "remediation_steps": "Ignore admin field during public signup.",
            "cvss_breakdown": {
                "attack_vector": "N",
                "attack_complexity": "L",
                "privileges_required": "N",
                "user_interaction": "N",
                "scope": "U",
                "confidentiality": "H",
                "integrity": "H",
                "availability": "H",
            },
            "counterevidence": "Confirmed admin column flips in DB.",
            "confidence": "high",
            "confidence_rationale": "Reproduced end to end.",
            "severity_change_conditions": "None.",
            "cwe": "CWE-赋值",
        }
    )
    bad_res = json.loads(await create_vulnerability_report.on_invoke_tool(ctx, bad_payload))
    assert bad_res["success"] is False
    assert "Invalid cwe" in bad_res["error"]

    good_payload = json.loads(bad_payload)
    good_payload["cwe"] = "cwe-915"
    good_res = json.loads(
        await create_vulnerability_report.on_invoke_tool(ctx, json.dumps(good_payload))
    )
    assert good_res["success"] is True
    stored = state.get_finding(good_res["report_id"])
    assert stored is not None and stored["cwe"] == "CWE-915"

    bad_upd = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps({"report_id": good_res["report_id"], "cwe": "XSS"}),
        )
    )
    assert bad_upd["success"] is False
    assert "Invalid cwe" in bad_upd["error"]

    good_upd = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps({"report_id": good_res["report_id"], "cwe": "269"}),
        )
    )
    assert good_upd["success"] is True
    stored_after = state.get_finding(good_res["report_id"])
    assert stored_after is not None and stored_after["cwe"] == "CWE-269"

    dep_bad = json.loads(
        await create_dependency_report.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "cve": "CVE-2024-0001",
                    "package_name": "flask",
                    "installed_version": "2.0.0",
                    "manifest_path": "requirements.txt",
                    "ecosystem": "pypi",
                    "advisory_cvss": 7.5,
                    "reachability": "reachable",
                    "reachability_evidence": "Imported in app.py:1",
                    "remediation_steps": "Upgrade flask",
                    "technical_analysis": "Vulnerable dependency version",
                    "cwe": "CWE-??",
                }
            ),
        )
    )
    assert dep_bad["success"] is False
    assert "Invalid cwe" in dep_bad["error"]


@pytest.mark.asyncio
async def test_cvss_zero_and_http_evidence_cap_actionable_warnings(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_zero_warn"
    state = ReportState(run_dir, run_id="zero-warn")
    ctx = ToolContext(
        context={
            "role": "BREACH",
            "agent_id": "b1",
            "agent_name": "Breaker",
            "report_state": state,
        },
        tool_name="create_vulnerability_report",
        tool_call_id="zero-1",
        tool_arguments="{}",
    )
    zero_payload = {
        "title": "Unvalidated external redirect",
        "description": "Redirect parameter forwards victims to arbitrary origins.",
        "impact": "Enables credential phishing via trusted domain.",
        "target": "http://127.0.0.1:8080",
        "technical_analysis": "No allowlist check on redirect query param.",
        "poc_description": "GET /redirect?to=https://attacker.invalid",
        "poc_script_code": "curl -i 'http://127.0.0.1:8080/redirect?to=https://attacker.invalid'",
        "remediation_steps": "Enforce same-origin or host allowlist check.",
        "cvss_breakdown": {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "R",
            "scope": "U",
            "confidentiality": "N",
            "integrity": "N",
            "availability": "N",
        },
        "counterevidence": "Confirmed redirect without token leakage.",
        "confidence": "high",
        "confidence_rationale": "Observed 302 Location header.",
        "severity_change_conditions": "Escalates if token leaks in referrer.",
        "cwe": "CWE-601",
        "endpoint": "/redirect",
        "method": "GET",
    }
    res_zero = json.loads(
        await create_vulnerability_report.on_invoke_tool(ctx, json.dumps(zero_payload))
    )
    assert res_zero["success"] is True
    assert res_zero["severity"] == "info"
    assert res_zero["cvss_score"] == 0.0
    assert any(
        "C:N/I:N/A:N" in w and "update_vulnerability_report" in w for w in res_zero["warnings"]
    )
    assert any("list_requests()" in w for w in res_zero["warnings"])

    upd_still_zero = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "report_id": res_zero["report_id"],
                    "cvss_breakdown": zero_payload["cvss_breakdown"],
                }
            ),
        )
    )
    assert any("C:N/I:N/A:N" in w for w in upd_still_zero["warnings"])

    upd_calibrated = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "report_id": res_zero["report_id"],
                    "cvss_breakdown": {**zero_payload["cvss_breakdown"], "integrity": "L"},
                }
            ),
        )
    )
    assert upd_calibrated["severity"] in ("low", "medium")
    assert upd_calibrated["cvss_score"] > 0.0
    assert not any("C:N/I:N/A:N" in w for w in upd_calibrated["warnings"])

    nonzero_payload = {
        **zero_payload,
        "title": "Low-impact redirect with integrity L",
        "endpoint": "/redirect-low",
        "cvss_breakdown": {
            **zero_payload["cvss_breakdown"],
            "privileges_required": "H",
            "integrity": "L",
        },
    }
    res_nonzero = json.loads(
        await create_vulnerability_report.on_invoke_tool(ctx, json.dumps(nonzero_payload))
    )
    assert res_nonzero["severity"] == "low"
    assert not any("C:N/I:N/A:N" in w for w in res_nonzero["warnings"])
    upd_desc = update_vulnerability_report.description or ""
    assert "objective metric/evidence mismatches" in upd_desc
    assert "avoid speculative CVSS rewrites" in upd_desc


@pytest.mark.asyncio
async def test_phase3_dedupe_evidence_archival_non_http_cap_and_list_reports(
    tmp_path: Path,
) -> None:
    from synapse.tools.reporting import list_reports

    # 1. Deterministic dedupe handles query params, GraphQL ops, HTTP methods, and versions.
    existing = [
        {
            "report_id": "vuln-0001",
            "report_type": "vulnerability",
            "cwe": "CWE-862",
            "target": "http://127.0.0.1:8080",
            "endpoint": "/api/admin?action=export",
            "method": "GET",
            "code_locations": [{"file": "app/admin.py", "start_line": 12}],
        },
        {
            "report_id": "vuln-0002",
            "report_type": "vulnerability",
            "cwe": "CWE-639",
            "target": "http://127.0.0.1:8080",
            "endpoint": "/graphql",
            "method": "POST",
            "poc_description": '{"operationName": "GetUserOrders"}',
            "code_locations": [{"file": "app/gql.py", "start_line": 30}],
        },
        {
            "report_id": "vuln-0003",
            "report_type": "dependency",
            "cve": "CVE-2024-1111",
            "package_name": "urllib3",
            "installed_version": "1.26.4",
            "manifest_path": "requirements.txt",
        },
    ]
    assert check_deterministic_duplicate(
        {
            "report_type": "vulnerability",
            "cwe": "CWE-862",
            "target": "http://127.0.0.1:8080",
            "endpoint": "/api/admin?action=delete",
            "method": "GET",
            "code_locations": [{"file": "app/admin.py", "start_line": 12}],
        },
        existing,
    ).is_duplicate is False
    assert check_deterministic_duplicate(
        {
            "report_type": "vulnerability",
            "cwe": "CWE-862",
            "target": "http://127.0.0.1:8080",
            "endpoint": "/api/admin?action=export",
            "method": "POST",
            "code_locations": [{"file": "app/admin.py", "start_line": 12}],
        },
        existing,
    ).is_duplicate is False
    assert check_deterministic_duplicate(
        {
            "report_type": "vulnerability",
            "cwe": "CWE-639",
            "target": "http://127.0.0.1:8080",
            "endpoint": "/graphql",
            "method": "POST",
            "poc_description": '{"operationName": "DeleteUserOrder"}',
            "code_locations": [{"file": "app/gql.py", "start_line": 30}],
        },
        existing,
    ).is_duplicate is False
    assert check_deterministic_duplicate(
        {
            "report_type": "dependency",
            "cve": "CVE-2024-1111",
            "package_name": "urllib3",
            "installed_version": "1.26.5",
            "manifest_path": "requirements.txt",
        },
        existing,
    ).is_duplicate is False

    # 2. Caido evidence inspection rejects blocked/empty/502 exchanges and archives valid evidence.
    class _EvidenceGraphQL:
        async def query(self, _q: str, variables: dict[str, Any]) -> dict[str, Any]:
            rid = str(variables.get("id") or "")
            if rid == "10":
                return {
                    "request": {
                        "id": "10",
                        "host": "target.local",
                        "port": 8080,
                        "method": "GET",
                        "path": "/api/secret",
                        "query": "",
                        "isTls": False,
                        "raw": "GET /api/secret HTTP/1.1\r\nHost: target.local\r\n\r\n",
                        "response": {
                            "statusCode": 200,
                            "raw": (
                                "HTTP/1.1 200 OK\r\n"
                                'Content-Type: application/json\r\n\r\n{"ok":true}'
                            ),
                        },
                    }
                }
            if rid == "11":
                return {
                    "request": {
                        "id": "11",
                        "response": {
                            "statusCode": 403,
                            "raw": (
                                "HTTP/1.1 403 Forbidden\r\n"
                                "X-Synapse-Egress: blocked\r\n\r\nblocked"
                            ),
                        },
                    }
                }
            if rid == "12":
                return {"request": {"id": "12", "response": None}}
            if rid == "13":
                return {
                    "request": {
                        "id": "13",
                        "response": {
                            "statusCode": 502,
                            "raw": (
                                "HTTP/1.1 502 Bad Gateway\r\n"
                                "X-Synapse-Egress: upstream-error\r\n\r\nerr"
                            ),
                        },
                    }
                }
            return {"request": None}

    class _EvidenceCaido:
        graphql = _EvidenceGraphQL()

    state = ReportState(tmp_path / "run_p3", run_id="run-p3")
    ev_ctx = ToolContext(
        context={
            "run_dir": str(tmp_path / "run_p3"),
            "run_id": "run-p3",
            "agent_id": "b1",
            "agent_name": "BREACH-P3",
            "role": "BREACH",
            "report_state": state,
            "caido_client": _EvidenceCaido(),
            "disable_dedupe": True,
        },
        tool_name="create_vulnerability_report",
        tool_call_id="c-p3",
        tool_arguments="{}",
    )
    base_finding = {
        "title": "Unauthenticated secret endpoint",
        "description": "GET /api/secret exposes config",
        "impact": "Reads internal secret",
        "target": "http://target.local:8080",
        "technical_analysis": "No auth middleware",
        "poc_description": "curl http://target.local:8080/api/secret",
        "poc_script_code": "curl http://target.local:8080/api/secret",
        "remediation_steps": "Require auth",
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
        "counterevidence": "Tested unauthenticated control and authenticated session.",
        "confidence": "high",
        "confidence_rationale": "Captured live HTTP 200 JSON.",
        "severity_change_conditions": "N/A",
        "cwe": "CWE-862",
        "endpoint": "/api/secret",
        "method": "GET",
        "code_locations": [{"file": "app/routes.py", "start_line": 44}],
    }
    for bad_id, keyword in ((11, "blocked"), (12, "no captured HTTP response"), (13, "502")):
        bad = json.loads(
            await create_vulnerability_report.on_invoke_tool(
                ev_ctx, json.dumps({**base_finding, "http_exchange_ids": [bad_id]})
            )
        )
        assert bad["success"] is False
        assert keyword in bad["error"]

    good = json.loads(
        await create_vulnerability_report.on_invoke_tool(
            ev_ctx, json.dumps({**base_finding, "http_exchange_ids": [10]})
        )
    )
    assert good["success"] is True
    archived_file = state.run_dir / "evidence" / "exchange-10.json"
    assert archived_file.is_file()
    assert json.loads(archived_file.read_text(encoding="utf-8"))["status_code"] == 200

    # 3. Non-HTTP protocol finding keeps high confidence without Caido IDs.
    grpc_res = json.loads(
        await create_vulnerability_report.on_invoke_tool(
            ev_ctx,
            json.dumps(
                {
                    **base_finding,
                    "title": "gRPC metadata auth bypass",
                    "target": "grpc://127.0.0.1:50051",
                    "endpoint": "/pkg.AdminService/GetSecret",
                    "method": "GRPC",
                    "http_exchange_ids": None,
                }
            ),
        )
    )
    assert grpc_res["success"] is True
    assert not grpc_res["warnings"]

    # 4. list_reports includes enriched fields.
    listed = json.loads(await list_reports.on_invoke_tool(ev_ctx, "{}"))
    assert listed["count"] == 2
    first = listed["reports"][0]
    assert first["cwe"] == "CWE-862"
    assert first["method"] == "GET"
    assert first["confidence"] == "high"
    assert first["http_exchange_ids"] == [10]
    assert first["primary_location"] == "app/routes.py:44"


@pytest.mark.asyncio
async def test_create_vulnerability_report_dom_method_preserves_high_confidence(
    tmp_path: Path,
) -> None:
    state = ReportState(tmp_path / "run_dom", run_id="run-dom")
    ctx = ToolContext(
        context={
            "run_dir": str(tmp_path / "run_dom"),
            "run_id": "run-dom",
            "agent_id": "b-dom",
            "agent_name": "BREACH-DOM",
            "role": "BREACH",
            "report_state": state,
            "disable_dedupe": True,
        },
        tool_name="create_vulnerability_report",
        tool_call_id="c-dom",
        tool_arguments="{}",
    )
    res = json.loads(
        await create_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "title": "Client-side SPA DOM XSS in search fragment",
                    "description": "Untrusted query renders into innerHTML in SPA search view.",
                    "impact": "Executes arbitrary JS in victim browser origin.",
                    "target": "http://target.local:3000",
                    "technical_analysis": (
                        "Verified DOM node creation + window.__xss=1 in Chromium."
                    ),
                    "poc_description": "Open http://target.local:3000/#/search?q=<img ...>",
                    "poc_script_code": "agent-browser open 'http://target.local:3000/#/search?q=..'",
                    "remediation_steps": "Avoid bypassSecurityTrustHtml and encode search text.",
                    "cvss_breakdown": {
                        "attack_vector": "N",
                        "attack_complexity": "L",
                        "privileges_required": "N",
                        "user_interaction": "R",
                        "scope": "C",
                        "confidentiality": "L",
                        "integrity": "L",
                        "availability": "N",
                    },
                    "counterevidence": "Inert text control verified in Chromium.",
                    "confidence": "high",
                    "confidence_rationale": "Executed JS marker verified in headless Chromium.",
                    "severity_change_conditions": "Stored persistence would elevate severity.",
                    "cwe": "CWE-79",
                    "endpoint": "/#/search?q=",
                    "method": "DOM",
                    "http_exchange_ids": [],
                }
            ),
        )
    )
    assert res["success"] is True, res
    assert not res["warnings"]
    stored = state.get_finding(res["report_id"])
    assert stored is not None
    assert stored["confidence"] == "high"
    assert not stored.get("unverified_http_evidence")
