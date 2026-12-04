"""Agent graph orchestration tools and coordinator-aware completion sentinels."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, Literal, cast

from agents import RunContextWrapper, function_tool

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


WaitMode = Literal["any", "all"]


@function_tool
def wait_for_agents(
    ctx: RunContextWrapper[Any],
    reason: str,
    agent_ids: list[str] | None = None,
    timeout_seconds: int = 300,
    wait_mode: WaitMode = "any",
) -> str:
    """Block until child agents finish (`any` or `all`) or deliver an inbox message."""
    _, caller_id, _, _ = _actor_meta(ctx)
    coordinator = _get_coordinator(ctx)
    if coordinator is None:
        return _no_coordinator()

    clean_reason = str(reason or "").strip() or "Waiting for subagent completion or updates"
    bounded_timeout = max(1, min(int(timeout_seconds), 600))
    normalized_mode: WaitMode = "all" if str(wait_mode).strip().lower() == "all" else "any"
    try:
        outcome = coordinator.prepare_wait(
            agent_id=caller_id,
            reason=clean_reason,
            target_agent_ids=agent_ids,
            timeout_seconds=bounded_timeout,
            wait_mode=normalized_mode,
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


_OPEN_COVERAGE_ADVISORY_MAX_BUDGET_FRAC = 0.70
_SCA_TOKENS = ("sca", "dependency", "trivy", "retire", "cve")
_TM_PATH_RE = re.compile(r"(?:`(/[^\s`'\"]{2,100})`|(?<=[\s(])(/[A-Za-z0-9._/{}:-]{3,80}))")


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


def _coordinator_breach_children(coordinator: AgentCoordinator) -> list[dict[str, Any]]:
    snap_fn = getattr(coordinator, "graph_snapshot", None)
    if not callable(snap_fn):
        return []
    snap = snap_fn()
    agents = snap.get("agents") if isinstance(snap, dict) else None
    if not isinstance(agents, list):
        return []
    return [
        a
        for a in agents
        if isinstance(a, dict) and str(a.get("role") or "").upper() == "BREACH"
    ]


def _has_whitebox_sca_gap(
    *,
    inner: dict[str, Any],
    coordinator: AgentCoordinator,
    all_entries: list[dict[str, Any]],
    breach_children: list[dict[str, Any]],
) -> bool:
    if not bool(getattr(coordinator, "is_whitebox", False)):
        return False
    report_state = inner.get("report_state")
    findings = report_state.list_findings() if report_state is not None else []
    if not findings and len(breach_children) < 2 and len(all_entries) < 3:
        return False
    if any(str(f.get("report_type") or "") == "dependency" for f in findings):
        return False
    cov_has_sca = any(
        any(
            tok in str(row.get(k) or "").lower()
            for k in ("category", "surface")
            for tok in _SCA_TOKENS
        )
        for row in all_entries
    )
    child_has_sca = any(
        "dependency_cve_scanning" in " ".join(str(s) for s in (c.get("skills") or ())).lower()
        or any(tok in str(c.get("name") or "").lower() for tok in _SCA_TOKENS)
        for c in breach_children
    )
    return not (cov_has_sca or child_has_sca)


def _min_headroom_slots(coordinator: AgentCoordinator) -> int:
    max_agents = max(1, int(getattr(coordinator, "max_agents", 35) or 35))
    return max(3, int(max_agents * 0.2))


def _extract_uncovered_threat_model_surfaces(
    *,
    inner: dict[str, Any],
    all_entries: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    breach_children: list[dict[str, Any]],
) -> list[str]:
    store = inner.get("threat_model_store")
    if store is None:
        return []
    all_fn = getattr(store, "all_models", None)
    if not callable(all_fn):
        return []
    models = all_fn()
    if not isinstance(models, dict) or not models:
        return []

    tm_surfaces: list[str] = []
    seen_tm: set[str] = set()
    for entry in models.values():
        if not isinstance(entry, dict):
            continue
        blob = str(entry.get("content") or "")
        for amend in entry.get("amendments") or ():
            if isinstance(amend, dict):
                blob += "\n" + str(amend.get("addendum") or "")
        for match in _TM_PATH_RE.finditer(blob):
            tok = (match.group(1) or match.group(2) or "").strip().rstrip(".,;:)")
            norm = tok.lower()
            if len(norm) >= 3 and norm not in seen_tm:
                seen_tm.add(norm)
                tm_surfaces.append(tok)

    if not tm_surfaces:
        return []

    covered_corpus = " ".join(
        [
            str(row.get("surface") or "") + " " + str(row.get("category") or "")
            for row in all_entries
        ]
        + [
            str(f.get("endpoint") or "") + " " + str(f.get("title") or "")
            for f in findings
        ]
        + [
            str(c.get("name") or "") + " " + str(c.get("task") or "")
            for c in breach_children
        ]
    ).lower()
    uncovered = [surf for surf in tm_surfaces if surf.lower() not in covered_corpus]
    return uncovered if len(uncovered) >= 2 else []


def _check_mission_reconciliation_gap(
    *,
    inner: dict[str, Any],
    coordinator: AgentCoordinator,
    all_entries: list[dict[str, Any]],
    breach_children: list[dict[str, Any]],
    remaining_slots: int,
    recon_only_gap: bool,
) -> tuple[bool, list[str], list[str]]:
    if recon_only_gap or remaining_slots < _min_headroom_slots(coordinator):
        return False, [], []

    completed_nodes = [
        c for c in breach_children if str(c.get("status") or "").lower() == "completed"
    ]
    report_state = inner.get("report_state") or getattr(coordinator, "report_state", None)
    findings = report_state.list_findings() if report_state is not None else []
    agent_ids_with_findings = {
        str((f.get("reported_by") or {}).get("agent_id") or "")
        for f in findings
    }
    agent_ids_with_cov = {
        str((row.get("created_by") or {}).get("agent_id") or "")
        for row in all_entries
        if str(row.get("outcome") or "").strip().lower()
        in ("reported", "ruled_out", "no_issue_found")
    }
    notes_store = inner.get("notes_store") or getattr(coordinator, "notes_store", None)
    notes_list = notes_store.list_notes() if notes_store is not None else []
    agent_ids_with_notes = {
        str((note.get("created_by") or {}).get("agent_id") or "")
        for note in notes_list
        if isinstance(note, dict)
    }
    covered_agent_ids = {
        aid for aid in (agent_ids_with_findings | agent_ids_with_cov | agent_ids_with_notes) if aid
    }

    premature_children: list[str] = []
    for child in completed_nodes:
        aid = str(child.get("agent_id") or "")
        turns_used = child.get("turns_used")
        max_turns = child.get("max_turns")
        if (
            isinstance(turns_used, int)
            and isinstance(max_turns, int)
            and max_turns >= 20
            and 0 < turns_used < (max_turns * 0.25)
            and aid not in covered_agent_ids
        ):
            name = str(child.get("name") or aid or "child")
            premature_children.append(f"{name} ({turns_used}/{max_turns})")

    uncovered_tm_surfaces = _extract_uncovered_threat_model_surfaces(
        inner=inner,
        all_entries=all_entries,
        findings=findings,
        breach_children=breach_children,
    )
    should_advise = len(premature_children) >= 2 or len(uncovered_tm_surfaces) >= 2
    return should_advise, uncovered_tm_surfaces, premature_children


def _check_unread_notes_before_finish(
    inner: dict[str, Any],
    ctx: RunContextWrapper[Any],
    caller_id: str,
) -> str | None:
    notes_store = inner.get("notes_store")
    if notes_store is None:
        return None
    child_notes = [
        n
        for n in notes_store.list_notes()
        if str((n.get("created_by") or {}).get("agent_id") or "") != caller_id
        and n.get("note_id")
    ]
    if not child_notes:
        return None
    seen = {str(x) for x in (inner.get("_last_notes_seen_ids") or ()) if x}
    unread = [n for n in child_notes if str(n.get("note_id") or "") not in seen]
    if not unread:
        return None
    unread_watermark = sorted(str(n.get("note_id") or "") for n in unread)
    if inner.get("_finish_unread_notes_watermark") == unread_watermark:
        return None
    if isinstance(ctx.context, dict):
        ctx.context["_finish_unread_notes_watermark"] = unread_watermark
    unread_meta = [
        {
            "note_id": n.get("note_id"),
            "category": n.get("category"),
            "title": n.get("title"),
        }
        for n in unread
    ]
    labels = ", ".join(
        f"{item['note_id']} ({item['title']})" for item in unread_meta[:8]
    )
    return json.dumps(
        {
            "success": False,
            "unread_notes": unread_meta,
            "error": (
                f"Unread sibling notes exist since your last list_notes() call ({labels}). "
                "Call list_notes() / get_note() to review newly discovered attack-surface routes, "
                "tokens, and pivots before deciding whether to dispatch Stage-3 follow-ups or "
                "call finish_scan."
            ),
        },
        ensure_ascii=False,
    )


def _check_open_gaps_with_headroom(
    *,
    coordinator: AgentCoordinator,
    all_entries: list[dict[str, Any]],
    remaining_slots: int,
    recon_only_gap: bool,
) -> tuple[bool, list[str]]:
    if recon_only_gap or remaining_slots < _min_headroom_slots(coordinator):
        return False, []
    open_surfaces = [
        str(row.get("surface") or "").strip()
        for row in all_entries
        if str(row.get("outcome") or "").strip().lower() == "needs_follow_up"
        and str(row.get("surface") or "").strip()
    ]
    return len(open_surfaces) >= 2, open_surfaces


def _build_open_coverage_advisory_bits(
    *,
    completed_breach: int,
    recon_only_gap: bool,
    sca_gap: bool,
    reconciliation_gap: bool,
    uncovered_tm_surfaces: list[str],
    premature_children: list[str],
    open_gaps_with_headroom: bool,
    open_follow_up_surfaces: list[str],
) -> list[str]:
    advisory_bits: list[str] = []
    if recon_only_gap:
        advisory_bits.append(
            f"only {completed_breach} BREACH child completed so far without Stage-2 "
            "specialist follow-through"
        )
    if sca_gap:
        advisory_bits.append(
            "no dependency/SCA specialist or `create_dependency_report` pass was recorded "
            "on this white-box scan"
        )
    if reconciliation_gap:
        parts: list[str] = []
        if uncovered_tm_surfaces:
            sample_tm = ", ".join(uncovered_tm_surfaces[:6])
            parts.append(
                f"{len(uncovered_tm_surfaces)} Threat Model surface(s) show zero child/coverage "
                f"mapping ({sample_tm})"
            )
        if premature_children:
            parts.append(
                "children exited below 25% turn budget with zero findings or ruled-out proof: "
                + ", ".join(premature_children)
            )
        advisory_bits.append("; ".join(parts))
    if open_gaps_with_headroom:
        sample = ", ".join(open_follow_up_surfaces[:5])
        advisory_bits.append(
            f"{len(open_follow_up_surfaces)} open `needs_follow_up` coverage surface(s) "
            f"remain unclosed ({sample})"
        )
    return advisory_bits


def _check_open_coverage_advisory(
    inner: dict[str, Any],
    ctx: RunContextWrapper[Any],
    coordinator: AgentCoordinator | None,
) -> str | None:
    remaining_fn = getattr(coordinator, "remaining_agent_slots", None)
    if coordinator is None or not callable(remaining_fn):
        return None
    remaining_slots = int(remaining_fn())
    if remaining_slots < 3:
        return None
    within_budget, budget_note = _advisory_budget_note(inner, coordinator)
    if not within_budget:
        return None

    coverage_store = inner.get("coverage_store")
    all_entries = coverage_store.list_entries() if coverage_store is not None else []
    breach_children = _coordinator_breach_children(coordinator)
    completed_breach = sum(
        1 for c in breach_children if str(c.get("status") or "").lower() == "completed"
    )
    fired_reasons: set[str] = {
        str(x) for x in (inner.get("_finish_advisory_fired_reasons") or ()) if x
    }
    raw_recon_only_gap = (
        len(breach_children) > 0 and completed_breach <= 1 and remaining_slots >= 3
    )
    recon_only_gap = raw_recon_only_gap and "recon_only_gap" not in fired_reasons
    sca_gap = (
        _has_whitebox_sca_gap(
            inner=inner,
            coordinator=coordinator,
            all_entries=all_entries,
            breach_children=breach_children,
        )
        and "sca_gap" not in fired_reasons
    )
    raw_rec_gap, uncovered_tm_surfaces, premature_children = _check_mission_reconciliation_gap(
        inner=inner,
        coordinator=coordinator,
        all_entries=all_entries,
        breach_children=breach_children,
        remaining_slots=remaining_slots,
        recon_only_gap=raw_recon_only_gap,
    )
    reconciliation_gap = raw_rec_gap and "reconciliation_gap" not in fired_reasons
    if not reconciliation_gap:
        uncovered_tm_surfaces = []
        premature_children = []
    raw_open_gaps, open_follow_up_surfaces = _check_open_gaps_with_headroom(
        coordinator=coordinator,
        all_entries=all_entries,
        remaining_slots=remaining_slots,
        recon_only_gap=raw_recon_only_gap,
    )
    open_gaps_with_headroom = raw_open_gaps and "open_gaps_with_headroom" not in fired_reasons
    if not open_gaps_with_headroom:
        open_follow_up_surfaces = []
    if (
        not recon_only_gap
        and not sca_gap
        and not reconciliation_gap
        and not open_gaps_with_headroom
    ):
        return None

    gap_watermark = {
        "completed_breach": completed_breach,
        "recon_only_gap": recon_only_gap,
        "sca_gap": sca_gap,
        "tm": uncovered_tm_surfaces[:10],
        "premature": premature_children[:10],
        "follow_up": open_follow_up_surfaces[:10],
    }
    if inner.get("_finish_gap_watermark") == gap_watermark:
        return None

    newly_fired = {
        key
        for key, active in (
            ("recon_only_gap", recon_only_gap),
            ("sca_gap", sca_gap),
            ("reconciliation_gap", reconciliation_gap),
            ("open_gaps_with_headroom", open_gaps_with_headroom),
        )
        if active
    }
    if isinstance(ctx.context, dict):
        ctx.context["_finish_gap_watermark"] = gap_watermark
        ctx.context["_finish_advisory_fired_reasons"] = sorted(fired_reasons | newly_fired)

    advisory_bits = _build_open_coverage_advisory_bits(
        completed_breach=completed_breach,
        recon_only_gap=recon_only_gap,
        sca_gap=sca_gap,
        reconciliation_gap=reconciliation_gap,
        uncovered_tm_surfaces=uncovered_tm_surfaces,
        premature_children=premature_children,
        open_gaps_with_headroom=open_gaps_with_headroom,
        open_follow_up_surfaces=open_follow_up_surfaces,
    )
    return json.dumps(
        {
            "success": False,
            "advisory": True,
            "recon_only_gap": recon_only_gap,
            "sca_gap": sca_gap,
            "reconciliation_gap": reconciliation_gap,
            "uncovered_threat_model_surfaces": uncovered_tm_surfaces,
            "premature_children": premature_children,
            "open_gaps_with_headroom": open_gaps_with_headroom,
            "open_follow_up_surfaces": open_follow_up_surfaces,
            "remaining_agent_slots": remaining_slots,
            "error": (
                "Advisory check before finishing while mission headroom is available "
                f"({remaining_slots} agent slots remaining{budget_note}): "
                + " | ".join(advisory_bits)
                + ". Dispatch targeted specialist or Stage-3 follow-up coverage from "
                "`<delegatable_skills>`, or call `finish_scan` again to conclude after "
                "reconciling reports and Threat Model."
            ),
        },
        ensure_ascii=False,
    )


def _precheck_finish_reconcile(
    inner: dict[str, Any],
    ctx: RunContextWrapper[Any],
    coordinator: AgentCoordinator | None,
    caller_id: str,
    report_ids: list[str],
) -> str | None:
    if coordinator is not None:
        running = coordinator.running_children(caller_id)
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
                    f"({len(report_ids)} total: {report_ids}). Call list_reports() to "
                    "reconcile, deduplicate, and finalize your Threat Model and class coverage "
                    "before calling finish_scan."
                ),
                "findings_count": len(report_ids),
                "report_ids": report_ids,
            },
            ensure_ascii=False,
        )

    unread_notes_err = _check_unread_notes_before_finish(inner, ctx, caller_id)
    if unread_notes_err is not None:
        return unread_notes_err

    return _check_open_coverage_advisory(inner, ctx, coordinator)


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
    snapshot_meta = _ledger_snapshot_meta(inner)
    report_ids: list[str] = snapshot_meta["report_ids"]
    blocker_err = _precheck_finish_reconcile(inner, ctx, coordinator, agent_id, report_ids)
    if blocker_err is not None:
        return blocker_err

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
