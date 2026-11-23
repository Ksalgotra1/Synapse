"""Unit tests for CVSS 3.1 math, report persistence, semantic dedupe, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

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
from synapse.server.events import MissionEventBus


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
