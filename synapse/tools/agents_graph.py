"""Agent graph orchestration tools and coordinator-aware completion sentinels."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, Literal, cast

from agents import RunContextWrapper, function_tool

from synapse.tools.blackboard import is_coarse_coverage_surface
from synapse.tools.nullish import clean_optional


if TYPE_CHECKING:
    from synapse.core.agents import AgentCoordinator
    from synapse.report.state import ReportState


ChildRole = Literal["BREACH", "MEND", "GATE"]
MessageKind = Literal["information", "instruction", "query"]
MessagePriority = Literal["normal", "high", "urgent"]
WithholdCategory = Literal["code", "tests", "compatibility", "pr_only", "provenance"]

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def _actor_meta(ctx: RunContextWrapper[Any]) -> tuple[dict[str, Any], str, str, str]:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return (
        inner,
        str(inner.get("agent_id") or "agent"),
        str(inner.get("agent_name") or "SYNAPSE"),
        str(inner.get("role") or "BREACH"),
    )


def _get_coordinator(ctx: RunContextWrapper[Any]) -> AgentCoordinator | None:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return cast("AgentCoordinator | None", inner.get("coordinator"))


def _no_coordinator() -> str:
    return json.dumps(
        {
            "success": False,
            "error": "Multi-agent coordinator unavailable in single-agent mode.",
        },
        ensure_ascii=False,
    )


def extract_gate_verdict_json(raw: str) -> dict[str, Any] | None:
    """Extract a ``{"decision": "approve" | "withhold", ...}`` JSON object from GATE output."""
    text = raw.strip()
    if not text:
        return None
    candidates = [text]
    fenced = _JSON_BLOCK_RE.search(text)
    if fenced:
        candidates.insert(0, fenced.group(1))
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            candidates.append(text[start : end + 1])

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            if "decision" in parsed:
                return parsed
            nested_verdict = parsed.get("verdict")
            if isinstance(nested_verdict, dict) and "decision" in nested_verdict:
                return nested_verdict
            nested = parsed.get("summary")
            if isinstance(nested, dict) and "decision" in nested:
                return nested
            if isinstance(nested, str) and nested.strip() and nested.strip() != candidate.strip():
                resolved = extract_gate_verdict_json(nested)
                if resolved is not None:
                    return resolved
    return None


_extract_gate_verdict_json = extract_gate_verdict_json


def _validate_child_role(role: str) -> tuple[str | None, str | None]:
    norm_role = str(role).strip().upper()
    if norm_role == "CORE":
        return None, (
            "Only one root CORE orchestrator exists per mission; spawn BREACH specialists."
        )
    if norm_role in ("MEND", "GATE"):
        return None, f"{norm_role} agents may only be launched by the remediation pipeline."
    if norm_role != "BREACH":
        return None, f"Unsupported child role {role!r}."
    return norm_role, None


@function_tool
async def create_agent(
    ctx: RunContextWrapper[Any],
    task: str,
    name: str,
    role: ChildRole = "BREACH",
    skills: list[str] | None = None,
    inherit_context: bool = False,
    report_id: str | None = None,
) -> str:
    """Spawn a specialized child agent (``BREACH``, ``MEND``, or ``GATE``) cleanly.

    Cross-role spawns (``CORE`` -> ``BREACH``) and remediation roles (``MEND`` / ``GATE``)
    always run with isolated history (``inherit_context=False``); pass context via the
    Threat Model, shared Notes, and a self-contained ``task`` brief.
    """
    inner, caller_id, _, caller_role = _actor_meta(ctx)
    coordinator = inner.get("coordinator")
    if coordinator is None:
        return _no_coordinator()

    clean_name = str(name or "").strip()
    clean_task = str(task or "").strip()
    if not clean_name or not clean_task:
        return json.dumps(
            {"success": False, "error": "Both name and task are required to create a subagent."},
            ensure_ascii=False,
        )

    norm_role, role_error = _validate_child_role(role)
    if role_error or norm_role is None:
        return json.dumps({"success": False, "error": role_error}, ensure_ascii=False)

    cross_role = caller_role.strip().upper() != norm_role
    force_isolate = norm_role in ("MEND", "GATE") or cross_role
    forced_isolated = force_isolate and bool(inherit_context)
    effective_inherit = False if force_isolate else bool(inherit_context)

    try:
        node = await coordinator.spawn_child(
            parent_id=caller_id,
            name=clean_name,
            task=clean_task,
            role=norm_role,
            skills=list(skills or []),
            inherit_context=effective_inherit,
            report_id=clean_optional(report_id),
        )
    except (ValueError, RuntimeError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)

    return json.dumps(
        {
            "success": True,
            "agent_id": node.agent_id,
            "name": node.name,
            "role": node.role,
            "status": node.status,
            "inherit_context": effective_inherit,
            "forced_isolated": forced_isolated,
            "skills": list(node.skills),
            "report_id": node.report_id,
        },
        ensure_ascii=False,
    )


@function_tool
def view_agent_graph(ctx: RunContextWrapper[Any]) -> str:
    """Inspect all spawned agents, parent-child topology, statuses, and summary counts."""
    coordinator = _get_coordinator(ctx)
    if coordinator is None:
        return _no_coordinator()
    return json.dumps({"success": True, **coordinator.graph_snapshot()}, ensure_ascii=False)


@function_tool
def send_message_to_agent(
    ctx: RunContextWrapper[Any],
    target_agent_id: str,
    message: str,
    message_type: MessageKind = "information",
    priority: MessagePriority = "normal",
) -> str:
    """Deliver a direct mailbox message to *target_agent_id* and wake it if waiting."""
    _, caller_id, _, _ = _actor_meta(ctx)
    coordinator = _get_coordinator(ctx)
    if coordinator is None:
        return _no_coordinator()

    target_id = str(target_agent_id or "").strip()
    body = str(message or "").strip()
    if not target_id or not body:
        return json.dumps(
            {"success": False, "error": "Both target_agent_id and message are required."},
            ensure_ascii=False,
        )

    try:
        delivered = coordinator.send_message(
            sender_id=caller_id,
            target_agent_id=target_id,
            message=body,
            message_type=message_type,
            priority=priority,
        )
    except (KeyError, ValueError, PermissionError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)

    return json.dumps({"success": True, **delivered}, ensure_ascii=False)


@function_tool
def wait_for_agents(
    ctx: RunContextWrapper[Any],
    reason: str,
    agent_ids: list[str] | None = None,
    timeout_seconds: int = 300,
) -> str:
    """Block until child agents finish or deliver an inbox message without burning tokens."""
    _, caller_id, _, _ = _actor_meta(ctx)
    coordinator = _get_coordinator(ctx)
    if coordinator is None:
        return _no_coordinator()

    clean_reason = str(reason or "").strip() or "Waiting for subagent completion or updates"
    bounded_timeout = max(1, min(int(timeout_seconds), 600))
    try:
        outcome = coordinator.prepare_wait(
            agent_id=caller_id,
            reason=clean_reason,
            target_agent_ids=agent_ids,
            timeout_seconds=bounded_timeout,
        )
    except (KeyError, ValueError, PermissionError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)

    return json.dumps({"success": True, **outcome}, ensure_ascii=False)


def _ledger_snapshot_meta(inner: dict[str, Any]) -> dict[str, Any]:
    report_state = inner.get("report_state")
    coverage_store = inner.get("coverage_store")
    findings = report_state.list_findings() if report_state is not None else []
    report_ids = [str(f.get("report_id") or "") for f in findings]
    meta: dict[str, Any] = {
        "findings_count": len(report_ids),
        "report_ids": report_ids,
        "findings": [
            {
                "report_id": f.get("report_id"),
                "severity": f.get("severity"),
                "title": f.get("title"),
            }
            for f in findings
        ],
    }
    if coverage_store is not None:
        meta["coverage_count"] = len(coverage_store.list_entries())
    return meta


@function_tool
async def stop_agent(
    ctx: RunContextWrapper[Any],
    agent_id: str,
    reason: str = "Stopped by parent agent",
) -> str:
    """Gracefully cancel a running child agent and all of its active descendants."""
    _, caller_id, _, _ = _actor_meta(ctx)
    coordinator = _get_coordinator(ctx)
    if coordinator is None:
        return _no_coordinator()

    target_id = str(agent_id or "").strip()
    if not target_id:
        return json.dumps({"success": False, "error": "agent_id is required."}, ensure_ascii=False)

    try:
        stopped_ids = await coordinator.stop_agent(
            requester_id=caller_id,
            target_agent_id=target_id,
            reason=str(reason or "").strip() or "Stopped by parent agent",
        )
    except (KeyError, ValueError, PermissionError) as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)

    inner = ctx.context if isinstance(ctx.context, dict) else {}
    snapshot_meta = _ledger_snapshot_meta(inner)
    return json.dumps(
        {
            "success": True,
            "stopped_agent_ids": stopped_ids,
            "count": len(stopped_ids),
            **snapshot_meta,
        },
        ensure_ascii=False,
    )


def _record_gate_verdict_to_state(
    inner: dict[str, Any],
    *,
    verdict: dict[str, Any],
    agent_id: str,
    agent_name: str,
    report_state: ReportState | None,
    bound_report_id: str | None,
) -> None:
    if report_state is None or not inner.get("auto_record_gate_verdict", False):
        return
    target_report = clean_optional(verdict.get("report_id")) or bound_report_id
    if not target_report:
        return
    decision_norm = str(verdict.get("decision") or "").strip().lower()
    decision: Literal["approve", "withhold"] = (
        "approve" if decision_norm == "approve" else "withhold"
    )
    report_state.record_gate_verdict(
        target_report,
        decision=decision,
        diff_sha256=str(verdict.get("diff_sha256") or ""),
        reason=str(verdict.get("reason") or ""),
        scope=str(verdict.get("scope") or ""),
        reviewer_agent_id=agent_id,
        reviewer_agent_name=agent_name,
    )


@function_tool
def submit_gate_verdict(
    ctx: RunContextWrapper[Any],
    decision: Literal["approve", "withhold"],
    diff_sha256: str,
    reason: str,
    scope: str = "",
    report_id: str | None = None,
    withhold_category: WithholdCategory | None = None,
) -> str:
    """Submit the structured GATE remediation verdict and conclude review."""
    inner, agent_id, agent_name, role = _actor_meta(ctx)
    if role != "GATE":
        return json.dumps(
            {
                "success": False,
                "error": "submit_gate_verdict is restricted to GATE reviewers.",
            },
            ensure_ascii=False,
        )

    decision_norm = str(decision).strip().lower()
    if decision_norm not in ("approve", "withhold"):
        return json.dumps(
            {
                "success": False,
                "error": 'decision must be "approve" or "withhold".',
            },
            ensure_ascii=False,
        )
    clean_reason = str(reason or "").strip()
    if not clean_reason:
        return json.dumps(
            {"success": False, "error": "reason cannot be empty."},
            ensure_ascii=False,
        )
    clean_sha = str(diff_sha256 or "").strip()
    if decision_norm == "approve" and not clean_sha:
        return json.dumps(
            {
                "success": False,
                "error": 'diff_sha256 is required when decision="approve".',
            },
            ensure_ascii=False,
        )

    coordinator = inner.get("coordinator")
    report_state: ReportState | None = inner.get("report_state")
    bound_report_id = clean_optional(inner.get("report_id"))
    if coordinator is not None and bound_report_id is None:
        node = coordinator.get_node(agent_id) if hasattr(coordinator, "get_node") else None
        if node is not None:
            bound_report_id = clean_optional(getattr(node, "report_id", None))

    verdict: dict[str, Any] = {
        "decision": decision_norm,
        "diff_sha256": clean_sha,
        "reason": clean_reason,
        "scope": str(scope or "").strip(),
        "report_id": clean_optional(report_id) or bound_report_id,
    }
    clean_cat = str(withhold_category or "").strip().lower()
    if decision_norm == "withhold" and clean_cat in (
        "code",
        "tests",
        "compatibility",
        "pr_only",
        "provenance",
    ):
        verdict["withhold_category"] = clean_cat
    _record_gate_verdict_to_state(
        inner,
        verdict=verdict,
        agent_id=agent_id,
        agent_name=agent_name,
        report_state=report_state,
        bound_report_id=bound_report_id,
    )
    serialized = json.dumps(verdict, ensure_ascii=False)
    if isinstance(ctx.context, dict):
        ctx.context["_gate_verdict"] = verdict
        ctx.context["_finish_summary"] = serialized
    return json.dumps(
        {"status": "finished", "success": True, "verdict": verdict},
        ensure_ascii=False,
    )


def _store_finish_context(
    ctx: RunContextWrapper[Any],
    *,
    clean_summary: str,
    clean_pr_title: str | None,
    clean_pr_body: str | None,
    findings_count: int,
) -> dict[str, Any]:
    if isinstance(ctx.context, dict):
        ctx.context["_finish_summary"] = clean_summary
        if clean_pr_title is not None:
            ctx.context["_finish_pr_title"] = clean_pr_title
        if clean_pr_body is not None:
            ctx.context["_finish_pr_body"] = clean_pr_body
    payload: dict[str, Any] = {
        "status": "finished",
        "success": True,
        "summary": clean_summary,
        "findings_count": int(findings_count),
    }
    if clean_pr_title is not None:
        payload["pr_title"] = clean_pr_title
    if clean_pr_body is not None:
        payload["pr_body"] = clean_pr_body
    return payload


def _check_mend_pr_bounce(
    inner: dict[str, Any],
    ctx: RunContextWrapper[Any],
    *,
    role: str,
    clean_pr_title: str | None,
    clean_pr_body: str | None,
) -> str | None:
    if (
        role != "MEND"
        or not bool(inner.get("require_mend_pr_fields", False))
        or inner.get("_mend_pr_missing_bounced_once")
    ):
        return None
    missing_pr = [
        name
        for name, val in (("pr_title", clean_pr_title), ("pr_body", clean_pr_body))
        if val is None
    ]
    if not missing_pr:
        return None
    if isinstance(ctx.context, dict):
        ctx.context["_mend_pr_missing_bounced_once"] = True
    return json.dumps(
        {
            "success": False,
            "missing_fields": missing_pr,
            "error": (
                f"MEND must supply clean public PR fields ({', '.join(missing_pr)}) "
                "to agent_finish(summary=..., pr_title=..., pr_body=...). Keep GATE "
                "provenance in `summary`, put a concise repo-native title (<=78 chars) "
                "in `pr_title`, and put a maintainer-ready Markdown PR description in "
                "`pr_body` (zero MEND/GATE/SYNAPSE/Caido/agent-browser/finding-ID/"
                "diff_sha256//tmp jargon)."
            ),
        },
        ensure_ascii=False,
    )


@function_tool
def agent_finish(
    ctx: RunContextWrapper[Any],
    summary: str,
    findings_count: int = 0,
    pr_title: str | None = None,
    pr_body: str | None = None,
) -> str:
    """Complete a BREACH, MEND, or GATE agent assignment and hand back the summary.

    For ``MEND``, supply both ``pr_title`` (concise repo-native open-source PR title,
    ``<= 78`` chars, zero internal jargon) and ``pr_body`` (maintainer-ready Markdown PR
    description matching repo conventions with zero internal agent/scanner/proxy terms).
    """
    inner, agent_id, agent_name, role = _actor_meta(ctx)
    clean_summary = str(summary or "").strip()
    if not clean_summary:
        return json.dumps(
            {"success": False, "error": "summary cannot be empty when finishing."},
            ensure_ascii=False,
        )

    coordinator = inner.get("coordinator")
    if coordinator is not None:
        running = coordinator.running_children(agent_id)
        if running:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"Cannot finish while child subagents are active: {running}. "
                        "Call wait_for_agents(...) or inspect view_agent_graph() first."
                    ),
                    "running_children": running,
                },
                ensure_ascii=False,
            )

    report_state: ReportState | None = inner.get("report_state")
    bound_report_id = clean_optional(inner.get("report_id"))
    if coordinator is not None and bound_report_id is None:
        node = coordinator.get_node(agent_id) if hasattr(coordinator, "get_node") else None
        if node is not None:
            bound_report_id = clean_optional(getattr(node, "report_id", None))

    if role == "GATE" and (bound_report_id is not None or report_state is not None):
        verdict = _extract_gate_verdict_json(clean_summary)
        decision_norm = str(verdict.get("decision") or "").strip().lower() if verdict else ""
        if verdict is None or decision_norm not in ("approve", "withhold"):
            if bound_report_id is not None:
                return json.dumps(
                    {
                        "success": False,
                        "error": (
                            'GATE verdict must be valid JSON with "decision": "approve" | '
                            '"withhold", "diff_sha256", and "reason".'
                        ),
                    },
                    ensure_ascii=False,
                )
        else:
            if isinstance(ctx.context, dict):
                ctx.context["_gate_verdict"] = verdict
            _record_gate_verdict_to_state(
                inner,
                verdict=verdict,
                agent_id=agent_id,
                agent_name=agent_name,
                report_state=report_state,
                bound_report_id=bound_report_id,
            )

    clean_pr_title = clean_optional(pr_title)
    clean_pr_body = clean_optional(pr_body)
    bounce_err = _check_mend_pr_bounce(
        inner,
        ctx,
        role=role,
        clean_pr_title=clean_pr_title,
        clean_pr_body=clean_pr_body,
    )
    if bounce_err is not None:
        return bounce_err

    payload = _store_finish_context(
        ctx,
        clean_summary=clean_summary,
        clean_pr_title=clean_pr_title,
        clean_pr_body=clean_pr_body,
        findings_count=findings_count,
    )
    return json.dumps(payload, ensure_ascii=False)


_OPEN_COVERAGE_ADVISORY_MIN_ROWS = 2
_OPEN_COVERAGE_ADVISORY_MAX_BUDGET_FRAC = 0.70
_SCA_TOKENS = ("sca", "dependency", "trivy", "retire", "cve")


def _advisory_budget_note(
    inner: dict[str, Any],
    coordinator: AgentCoordinator,
) -> tuple[bool, str]:
    ctrl = inner.get("budget_controller") or getattr(coordinator, "budget_controller", None)
    ledger = inner.get("ledger") or getattr(coordinator, "ledger", None)
    if (
        ctrl is None
        or ctrl.max_budget_usd is None
        or ledger is None
        or ctrl.budget_policy != "stop"
    ):
        return True, ""
    spent = float(ledger.snapshot().total_cost_usd)
    limit = float(ctrl.max_budget_usd)
    if limit > 0 and (spent / limit) >= _OPEN_COVERAGE_ADVISORY_MAX_BUDGET_FRAC:
        return False, ""
    pct = (100.0 * spent / limit) if limit > 0 else 0.0
    return True, f", budget ${spent:.2f}/${limit:.2f} ({pct:.1f}% used)"


def _has_whitebox_sca_gap(
    *,
    inner: dict[str, Any],
    coordinator: AgentCoordinator,
    all_entries: list[dict[str, Any]],
) -> bool:
    if not bool(getattr(coordinator, "is_whitebox", False)) or len(all_entries) < 3:
        return False
    report_state = inner.get("report_state")
    if report_state is None:
        return False
    findings = report_state.list_findings()
    if any(str(f.get("report_type") or "") == "dependency" for f in findings):
        return False
    return not any(
        any(
            tok in str(row.get(k) or "").lower()
            for k in ("category", "surface")
            for tok in _SCA_TOKENS
        )
        for row in all_entries
    )


def _check_open_coverage_advisory(
    inner: dict[str, Any],
    ctx: RunContextWrapper[Any],
    coordinator: AgentCoordinator | None,
) -> str | None:
    coverage_store = inner.get("coverage_store")
    remaining_fn = getattr(coordinator, "remaining_agent_slots", None)
    if (
        coordinator is None
        or inner.get("_finish_open_coverage_advised_once")
        or coverage_store is None
        or not callable(remaining_fn)
    ):
        return None
    remaining_slots = int(remaining_fn())
    if remaining_slots < 1:
        return None
    within_budget, budget_note = _advisory_budget_note(inner, coordinator)
    if not within_budget:
        return None

    all_entries = coverage_store.list_entries()
    open_rows = [r for r in all_entries if r.get("outcome") == "needs_follow_up"]
    coarse_rows = (
        [
            r
            for r in all_entries
            if r.get("outcome") in ("reported", "no_issue_found", "ruled_out")
            and is_coarse_coverage_surface(str(r.get("surface") or ""))
        ]
        if remaining_slots >= 3
        else []
    )
    sca_gap = remaining_slots >= 3 and _has_whitebox_sca_gap(
        inner=inner, coordinator=coordinator, all_entries=all_entries
    )
    if len(open_rows) < _OPEN_COVERAGE_ADVISORY_MIN_ROWS and len(coarse_rows) < 2 and not sca_gap:
        return None

    if isinstance(ctx.context, dict):
        ctx.context["_finish_open_coverage_advised_once"] = True

    advisory_bits: list[str] = []
    if len(open_rows) >= _OPEN_COVERAGE_ADVISORY_MIN_ROWS:
        preview = [
            f"{r.get('coverage_id')}: {str(r.get('surface') or '')[:80]}" for r in open_rows[:8]
        ]
        advisory_bits.append(
            f"{len(open_rows)} rows remain in `needs_follow_up`: {'; '.join(preview)}"
        )
    if len(coarse_rows) >= 2:
        c_ids = [str(r.get("coverage_id") or "") for r in coarse_rows[:6]]
        advisory_bits.append(
            f"{len(coarse_rows)} coarse multi-route rows ({', '.join(c_ids)}) "
            "were closed cleanly/reported without per-route breakdown"
        )
    if sca_gap:
        advisory_bits.append(
            "no dependency/SCA coverage or `create_dependency_report` pass was recorded "
            "on this white-box scan"
        )
    return json.dumps(
        {
            "success": False,
            "advisory": True,
            "open_needs_follow_up_count": len(open_rows),
            "open_coverage_ids": [str(r.get("coverage_id") or "") for r in open_rows],
            "coarse_coverage_count": len(coarse_rows),
            "sca_gap": sca_gap,
            "remaining_agent_slots": remaining_slots,
            "error": (
                "Advisory check before finishing while mission headroom is available "
                f"({remaining_slots} agent slots remaining{budget_note}): "
                + " | ".join(advisory_bits)
                + ". Dispatch a focused Wave-2 class sweep / atomic follow-up worker where gaps "
                "remain (reusing `update_coverage`), or call `finish_scan` again to conclude "
                "immediately."
            ),
        },
        ensure_ascii=False,
    )


@function_tool
def finish_scan(ctx: RunContextWrapper[Any], executive_summary: str) -> str:
    """Conclude the root CORE orchestration mission after all child agents complete."""
    inner, agent_id, _, role = _actor_meta(ctx)
    if role != "CORE":
        return json.dumps(
            {
                "success": False,
                "error": (
                    "finish_scan is restricted to the root CORE agent; "
                    "call agent_finish instead."
                ),
            },
            ensure_ascii=False,
        )

    clean_summary = str(executive_summary or "").strip()
    if not clean_summary:
        return json.dumps(
            {"success": False, "error": "executive_summary cannot be empty."},
            ensure_ascii=False,
        )

    coordinator = inner.get("coordinator")
    if coordinator is not None:
        running = coordinator.running_children(agent_id)
        if running:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"Cannot finish scan while child agents are active: {running}. "
                        "Call wait_for_agents(...) until all child agents complete."
                    ),
                    "running_children": running,
                },
                ensure_ascii=False,
            )

    snapshot_meta = _ledger_snapshot_meta(inner)
    report_ids: list[str] = snapshot_meta["report_ids"]
    seen_ids = inner.get("_last_reports_seen_ids")
    if (
        report_ids
        and (seen_ids is None or seen_ids != report_ids)
        and not inner.get("_finish_stale_rejected_once")
    ):
        if isinstance(ctx.context, dict):
            ctx.context["_finish_stale_rejected_once"] = True
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"New findings were filed since your last list_reports() call "
                    f"({len(report_ids)} total: {report_ids}). Call list_reports() and "
                    "unfiltered list_coverage() to reconcile before calling finish_scan."
                ),
                "findings_count": len(report_ids),
                "report_ids": report_ids,
            },
            ensure_ascii=False,
        )

    advisory_err = _check_open_coverage_advisory(inner, ctx, coordinator)
    if advisory_err is not None:
        return advisory_err

    if isinstance(ctx.context, dict):
        ctx.context["_executive_summary"] = clean_summary

    return json.dumps(
        {
            "status": "scan_finished",
            "success": True,
            "executive_summary": clean_summary,
            "findings_count": len(report_ids),
            "report_ids": report_ids,
        },
        ensure_ascii=False,
    )


AGENT_GRAPH_TOOLS = [
    create_agent,
    view_agent_graph,
    send_message_to_agent,
    wait_for_agents,
    stop_agent,
]

__all__ = [
    "AGENT_GRAPH_TOOLS",
    "ChildRole",
    "MessageKind",
    "MessagePriority",
    "WithholdCategory",
    "agent_finish",
    "create_agent",
    "finish_scan",
    "send_message_to_agent",
    "stop_agent",
    "submit_gate_verdict",
    "view_agent_graph",
    "wait_for_agents",
]
