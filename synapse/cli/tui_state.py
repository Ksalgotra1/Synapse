"""Pure-Python reactive TUI state store, Caido parser, and slash-command parser."""

from __future__ import annotations

import json
import shlex
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from synapse.llm.request_log import TokenCostSnapshot, summarize_request_log
from synapse.server.events import MissionEvent


if TYPE_CHECKING:
    from pathlib import Path


SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_TERMINAL_STATUSES = frozenset({"completed", "failed", "stopped"})
_CAIDO_TOOL_NAMES = frozenset(
    {
        "list_requests",
        "view_request",
        "repeat_request",
        "list_sitemap",
        "view_sitemap_entry",
        "scope_rules",
    }
)


@dataclass
class AgentRecord:
    """Tracked agent node state for the sidebar Agent Tree."""

    agent_id: str
    name: str
    role: str
    parent_id: str | None = None
    depth: int = 0
    status: str = "queued"
    skills: list[str] = field(default_factory=list)
    model: str | None = None
    error: str | None = None
    gate_verdict: str | None = None


@dataclass(frozen=True)
class TraceEntry:
    """Normalized trace item rendered inside the TUI Main Trace Pane."""

    entry_id: str
    event_id: int
    timestamp: str
    agent_id: str
    agent_name: str
    role: str
    kind: str
    title: str
    body: str
    collapsible: bool = False


@dataclass(frozen=True)
class CaidoRow:
    """HTTP proxy exchange row displayed in the sidebar Caido Traffic tab."""

    request_id: str
    method: str
    path: str
    status_code: str
    source: str
    timestamp: str


@dataclass(frozen=True)
class ParsedCommand:
    """Parsed slash command from the bottom TUI steering bar."""

    name: str
    args: list[str]
    raw_tail: str
    is_command: bool


def parse_slash_command(raw_text: str) -> ParsedCommand:
    """Parse ``/command ...`` strings safely while preserving plain steering text."""
    stripped = str(raw_text or "").strip()
    if not stripped.startswith("/"):
        return ParsedCommand(name="", args=[], raw_tail=stripped, is_command=False)
    body = stripped[1:].strip()
    if not body:
        return ParsedCommand(name="help", args=[], raw_tail="", is_command=True)
    parts = body.split(None, 1)
    cmd_name = parts[0].lower()
    raw_tail = parts[1].strip() if len(parts) > 1 else ""
    try:
        tokens = shlex.split(raw_tail)
    except ValueError:
        tokens = raw_tail.split()
    return ParsedCommand(name=cmd_name, args=tokens, raw_tail=raw_tail, is_command=True)


class TUIStateStore:
    """Thread-agnostic in-memory state model hydrated by ``MissionEvent`` streams or disk runs."""

    def __init__(self, *, run_id: str = "synapse", max_entries: int = 5000) -> None:
        self.run_id = run_id
        self.status = "starting"
        self.phase = "initializing"
        self.model_name: str | None = None
        self.caido_url: str | None = None
        self.started_monotonic = time.monotonic()

        self.agents: dict[str, AgentRecord] = {}
        self.agent_order: list[str] = []
        self.trace_entries: deque[TraceEntry] = deque(maxlen=max_entries)
        self.findings: dict[str, dict[str, Any]] = {}
        self.gate_verdicts: dict[str, dict[str, Any]] = {}
        self.pr_records: dict[str, dict[str, Any]] = {}
        self.caido_rows: deque[CaidoRow] = deque(maxlen=250)
        self.live_caido_rows: list[CaidoRow] = []

        self.severity_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        self.tool_calls = 0
        self.caido_calls = 0
        self.gate_approved_count = 0
        self.pr_count = 0
        self.last_event_id = 0
        self.pending_user_prompt: dict[str, Any] | None = None
        self.disk_ledger: TokenCostSnapshot | None = None

        self._thinking_buffers: dict[str, tuple[str, str, int, str, str]] = {}
        self._assistant_buffers: dict[str, tuple[str, str, int, str, str]] = {}
        self._entry_seq = 1
        self.live_dirty = False
        self.tree_dirty = False
        self.findings_dirty = False
        self.caido_dirty = False

    def _next_entry_id(self) -> str:
        eid = f"trace-{self._entry_seq}"
        self._entry_seq += 1
        return eid

    def _ensure_agent(
        self,
        agent_id: str,
        *,
        name: str,
        role: str,
    ) -> AgentRecord:
        existing = self.agents.get(agent_id)
        if existing is not None:
            if name and existing.name in ("", agent_id):
                existing.name = name
            if role and not existing.role:
                existing.role = role
            return existing
        rec = AgentRecord(
            agent_id=agent_id,
            name=name or agent_id,
            role=role or "BREACH",
        )
        self.agents[agent_id] = rec
        self.agent_order.append(agent_id)
        self.tree_dirty = True
        return rec

    def _append_trace(
        self,
        *,
        event: MissionEvent | None = None,
        agent_id: str,
        agent_name: str,
        role: str,
        kind: str,
        title: str,
        body: str,
        collapsible: bool = False,
    ) -> TraceEntry:
        item = TraceEntry(
            entry_id=self._next_entry_id(),
            event_id=event.id if event is not None else self.last_event_id,
            timestamp=event.timestamp if event is not None else "",
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
            kind=kind,
            title=title,
            body=body,
            collapsible=collapsible,
        )
        self.trace_entries.append(item)
        return item

    def flush_agent(self, agent_id: str) -> list[TraceEntry]:
        """Flush any buffered thinking and assistant deltas for *agent_id*."""
        flushed: list[TraceEntry] = []
        think_buf = self._thinking_buffers.pop(agent_id, None)
        if think_buf is not None:
            name, role, ev_id, ts, text = think_buf
            cleaned = text.strip()
            if cleaned:
                flushed.append(
                    self._append_trace(
                        event=MissionEvent(
                            id=ev_id,
                            timestamp=ts,
                            run_id=self.run_id,
                            type="reasoning_delta",
                            agent_id=agent_id,
                            agent_name=name,
                            role=role,
                        ),
                        agent_id=agent_id,
                        agent_name=name,
                        role=role,
                        kind="thinking",
                        title=f"Thinking \u00b7 {role} {name or agent_id}",
                        body=cleaned,
                        collapsible=True,
                    )
                )
        asst_buf = self._assistant_buffers.pop(agent_id, None)
        if asst_buf is not None:
            name, role, ev_id, ts, text = asst_buf
            cleaned = text.strip()
            if cleaned:
                flushed.append(
                    self._append_trace(
                        event=MissionEvent(
                            id=ev_id,
                            timestamp=ts,
                            run_id=self.run_id,
                            type="assistant_delta",
                            agent_id=agent_id,
                            agent_name=name,
                            role=role,
                        ),
                        agent_id=agent_id,
                        agent_name=name,
                        role=role,
                        kind="assistant",
                        title=f"[{role}] {name or agent_id}",
                        body=cleaned,
                        collapsible=False,
                    )
                )
        self.live_dirty = True
        return flushed

    def flush_all(self) -> list[TraceEntry]:
        """Flush all pending thinking and assistant delta buffers."""
        committed: list[TraceEntry] = []
        for aid in list(self._thinking_buffers):
            committed.extend(self.flush_agent(aid))
        for aid in list(self._assistant_buffers):
            committed.extend(self.flush_agent(aid))
        return committed

    def _recompute_severity_counts(self) -> None:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for item in self.findings.values():
            sev = str(item.get("severity") or "info").lower()
            if sev in counts:
                counts[sev] += 1
        self.severity_counts = counts

    def _ingest_passive_caido(self, tool_name: str, output: str, ts: str) -> None:
        if tool_name not in _CAIDO_TOOL_NAMES:
            return
        try:
            parsed = json.loads(output)
        except ValueError:
            return
        if not isinstance(parsed, dict) or not parsed.get("success", True):
            return
        entries = parsed.get("entries")
        if isinstance(entries, list):
            for entry in entries[:30]:
                if not isinstance(entry, dict):
                    continue
                raw_req = entry.get("request")
                req: dict[str, Any] = raw_req if isinstance(raw_req, dict) else entry
                raw_resp = entry.get("response")
                resp: dict[str, Any] = raw_resp if isinstance(raw_resp, dict) else {}
                rid = str(req.get("id") or entry.get("id") or "")
                method = str(req.get("method") or "GET")
                path = str(req.get("path") or entry.get("url") or "/")
                code = str(resp.get("status_code") or req.get("status_code") or "-")
                self.caido_rows.append(
                    CaidoRow(
                        request_id=rid or "-",
                        method=method,
                        path=path,
                        status_code=code,
                        source=tool_name,
                        timestamp=ts,
                    )
                )
            self.caido_dirty = True

    def _handle_lifecycle(self, event: MissionEvent) -> list[TraceEntry]:
        flushed = self.flush_agent(event.agent_id)
        rec = self._ensure_agent(event.agent_id, name=event.agent_name, role=event.role)
        status_val = str(event.data.get("status") or rec.status)
        rec.status = status_val
        if event.data.get("parent_id") is not None:
            rec.parent_id = str(event.data["parent_id"])
        if event.data.get("depth") is not None:
            rec.depth = int(event.data["depth"])
        if isinstance(event.data.get("skills"), list):
            rec.skills = [str(s) for s in event.data["skills"]]
        if event.data.get("model"):
            rec.model = str(event.data["model"])
            if not self.model_name:
                self.model_name = rec.model
        if event.data.get("error"):
            rec.error = str(event.data["error"])
        self.tree_dirty = True
        self.phase = status_val
        err_suffix = f" ({rec.error})" if rec.error else ""
        flushed.append(
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind="lifecycle",
                title=f"[{event.role}] {event.agent_name or event.agent_id} -> {status_val}",
                body=f"Agent {event.agent_id} status={status_val}{err_suffix}",
            )
        )
        return flushed

    def _handle_tool_call(self, event: MissionEvent) -> list[TraceEntry]:
        flushed = self.flush_agent(event.agent_id)
        self.tool_calls += 1
        tool_name = str(event.data.get("tool_name") or "tool")
        args = event.data.get("arguments")
        if tool_name in _CAIDO_TOOL_NAMES:
            self.caido_calls += 1
            self.phase = "caido"
            kind = "caido"
            title = f"[Caido] {tool_name}"
        elif tool_name in ("exec_command", "write_stdin"):
            self.phase = "shell"
            kind = "tool_call"
            cmd = args.get("cmd", "") if isinstance(args, dict) else str(args or "")
            title = f"$ {cmd[:90]}" if cmd else f"$ {tool_name}"
        else:
            kind = "tool_call"
            title = f"{tool_name}"
        body = (
            json.dumps(args, indent=2, ensure_ascii=False)
            if isinstance(args, dict)
            else str(args or "")
        )
        flushed.append(
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind=kind,
                title=title,
                body=body,
                collapsible=len(body) > 120 or "\n" in body,
            )
        )
        return flushed

    def _handle_finding_event(self, event: MissionEvent) -> list[TraceEntry]:
        etype = event.type
        rid = str(event.data.get("report_id") or "")
        if etype == "finding_reported":
            if rid:
                self.findings[rid] = {**event.data}
                self._recompute_severity_counts()
                self.findings_dirty = True
            sev = str(event.data.get("severity") or "info").upper()
            title_txt = str(event.data.get("title") or "Finding")
            surface = str(event.data.get("endpoint") or "")
            body = f"{title_txt}" + (f"\nSurface: {surface}" if surface else "")
            title = f"[{sev}] {rid} \u00b7 {title_txt}"
            kind = "finding"
        elif etype == "finding_updated":
            if rid and rid in self.findings:
                self.findings[rid].update(event.data)
            self._recompute_severity_counts()
            self.findings_dirty = True
            title = f"Updated {rid}"
            body = str(event.data)
            kind = "finding"
        else:
            if rid:
                self.findings.pop(rid, None)
            self._recompute_severity_counts()
            self.findings_dirty = True
            title = f"Retracted {rid}"
            body = str(event.data.get("reason") or "")
            kind = "finding_deleted"
        return [
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind=kind,
                title=title,
                body=body,
            )
        ]

    def _handle_gate_or_pr(self, event: MissionEvent) -> list[TraceEntry]:
        rid = str(event.data.get("report_id") or "")
        if event.type == "gate_verdict":
            decision = str(event.data.get("decision") or "withhold").lower()
            if decision == "approve":
                self.gate_approved_count += 1
            if rid:
                self.gate_verdicts[rid] = dict(event.data)
                if rid in self.findings:
                    self.findings[rid]["gate_approved"] = decision == "approve"
            if event.agent_id in self.agents:
                self.agents[event.agent_id].gate_verdict = decision.upper()
                self.tree_dirty = True
            self.findings_dirty = True
            sha = str(event.data.get("diff_sha256") or "")[:12]
            reason = str(event.data.get("reason") or "")
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role="GATE",
                    kind="gate_verdict",
                    title=f"[GATE {decision.upper()}] {rid} \u00b7 sha256:{sha}",
                    body=reason,
                    collapsible=len(reason) > 160,
                )
            ]

        status_val = str(event.data.get("status") or "staged")
        if status_val == "published":
            self.pr_count += 1
        if rid:
            self.pr_records[rid] = dict(event.data)
        self.findings_dirty = True
        branch = str(event.data.get("branch") or "")
        url = str(event.data.get("pr_url") or event.data.get("proposal_md_path") or "")
        return [
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind="pr_status",
                title=f"[PR {status_val.upper()}] {rid} {branch}".strip(),
                body=url or str(event.data.get("message") or ""),
            )
        ]

    def _handle_delta_event(self, event: MissionEvent) -> list[TraceEntry]:
        delta = str(event.data.get("delta") or "")
        flushed: list[TraceEntry] = []
        if event.type == "assistant_delta":
            flushed = self.flush_agent(event.agent_id)
            buf = self._assistant_buffers
        else:
            buf = self._thinking_buffers
        prev = buf.get(
            event.agent_id,
            (event.agent_name, event.role, event.id, event.timestamp, ""),
        )
        buf[event.agent_id] = (event.agent_name, event.role, prev[2], prev[3], prev[4] + delta)
        self.live_dirty = True
        return flushed

    def _handle_tool_result_event(self, event: MissionEvent) -> list[TraceEntry]:
        tname = str(event.data.get("tool_name") or "")
        output = str(event.data.get("output") or "").strip()
        self._ingest_passive_caido(tname, output, event.timestamp)
        if not output:
            return []
        return [
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind="caido" if tname in _CAIDO_TOOL_NAMES else "tool_result",
                title=f"Output \u00b7 {tname or 'tool'}",
                body=output,
                collapsible=True,
            )
        ]

    def _handle_policy_or_status_event(self, event: MissionEvent) -> list[TraceEntry]:
        etype = event.type
        if etype == "egress_blocked":
            host = str(event.data.get("host") or "?")
            port = event.data.get("port")
            dest = f"{host}:{port}" if port else host
            reason = str(event.data.get("reason") or "blocked")
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role=event.role,
                    kind="finding",
                    title=f"Egress Blocked \u00b7 {dest}",
                    body=reason,
                )
            ]
        if etype == "budget_status":
            stage = str(event.data.get("stage") or "NOTICE").upper()
            msg = str(event.data.get("message") or "")
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role=event.role,
                    kind="mission",
                    title=f"Budget \u00b7 {stage}",
                    body=msg,
                )
            ]
        st = str(event.data.get("status") or "")
        if st and event.agent_id == "mission":
            self.status = st
        msg = str(event.data.get("message") or st or "")
        if not msg:
            return []
        self.phase = msg
        return [
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind="mission",
                title="Mission Status",
                body=msg,
            )
        ]

    def _handle_misc_event(self, event: MissionEvent) -> list[TraceEntry]:
        etype = event.type
        if etype == "assistant_message":
            self.flush_agent(event.agent_id)
            text = str(event.data.get("content") or "").strip()
            if not text:
                return []
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role=event.role,
                    kind="assistant",
                    title=f"[{event.role}] {event.agent_name or event.agent_id}",
                    body=text,
                )
            ]
        if etype == "operator_message":
            if event.data.get("mode") == "user_input_response":
                self.pending_user_prompt = None
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role="OPERATOR",
                    kind="operator",
                    title=f"Operator -> {event.agent_name or event.agent_id}",
                    body=str(event.data.get("message") or ""),
                )
            ]
        if etype == "user_input_requested":
            self.pending_user_prompt = dict(event.data)
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role=event.role,
                    kind="user_prompt",
                    title=f"INPUT REQUESTED \u00b7 {event.agent_name or event.agent_id}",
                    body=str(event.data.get("prompt") or ""),
                )
            ]
        return self._handle_policy_or_status_event(event)

    def ingest_event(self, event: MissionEvent) -> list[TraceEntry]:
        """Consume one ``MissionEvent`` and return any newly finalized ``TraceEntry`` items."""
        self.last_event_id = max(self.last_event_id, event.id)
        if event.agent_id and event.agent_id != "mission":
            self._ensure_agent(event.agent_id, name=event.agent_name, role=event.role)

        etype = event.type
        if etype in ("reasoning_delta", "assistant_delta"):
            res = self._handle_delta_event(event)
        elif etype == "tool_call":
            res = self._handle_tool_call(event)
        elif etype == "tool_result":
            res = self._handle_tool_result_event(event)
        elif etype == "agent_lifecycle":
            res = self._handle_lifecycle(event)
        elif etype in ("finding_reported", "finding_updated", "finding_deleted"):
            res = self._handle_finding_event(event)
        elif etype in ("gate_verdict", "pr_status"):
            res = self._handle_gate_or_pr(event)
        else:
            res = self._handle_misc_event(event)
        return res

    def entries_for_filter(
        self,
        selected_agent_id: str | None,
        *,
        limit: int = 300,
    ) -> list[TraceEntry]:
        """Return recent trace entries filtered by *selected_agent_id* (or all)."""
        if not selected_agent_id or selected_agent_id == "all":
            items = list(self.trace_entries)
        else:
            items = [e for e in self.trace_entries if e.agent_id == selected_agent_id]
        if len(items) > limit:
            return items[-limit:]
        return items

    def sorted_findings(self) -> list[dict[str, Any]]:
        """Return findings ordered by severity (Critical -> Info) then report ID."""
        return sorted(
            self.findings.values(),
            key=lambda item: (
                SEVERITY_RANK.get(str(item.get("severity") or "info").lower(), 9),
                str(item.get("report_id") or ""),
            ),
        )

    def live_preview_snapshot(self, selected_agent_id: str | None) -> tuple[str, str, str] | None:
        """Return ``(role, agent_label, preview_text)`` for currently streaming deltas."""
        candidates = list(self._thinking_buffers.items()) + list(self._assistant_buffers.items())
        if not candidates:
            return None
        for aid, (_name, role, _eid, _ts, txt) in reversed(candidates):
            if selected_agent_id and selected_agent_id not in ("all", aid):
                continue
            cleaned = txt.strip()
            if not cleaned:
                continue
            tail = cleaned[-260:] if len(cleaned) > 260 else cleaned
            rec = self.agents.get(aid)
            label = rec.name if rec is not None else aid
            return role, label, tail
        return None

    def append_local_note(self, title: str, body: str, *, kind: str = "mission") -> TraceEntry:
        """Append a local TUI operator/command feedback entry into the trace stream."""
        return self._append_trace(
            agent_id="operator",
            agent_name="SYNAPSE",
            role="OPERATOR",
            kind=kind,
            title=title,
            body=body,
        )

    @staticmethod
    def _read_json_safe(path: Path) -> Any:
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            return None

    def _hydrate_agents_file(self, run_dir: Path) -> None:
        raw_agents = self._read_json_safe(run_dir / "state" / "agents.json")
        if not isinstance(raw_agents, dict):
            return
        for item in raw_agents.get("agents") or []:
            if not isinstance(item, dict) or not item.get("agent_id"):
                continue
            aid = str(item["agent_id"])
            rec = self._ensure_agent(
                aid,
                name=str(item.get("name") or aid),
                role=str(item.get("role") or "BREACH"),
            )
            rec.parent_id = item.get("parent_id")
            rec.depth = int(item.get("depth") or 0)
            rec.status = str(item.get("status") or rec.status)
            if isinstance(item.get("skills"), list):
                rec.skills = [str(s) for s in item["skills"]]

    def hydrate_from_run_dir(self, run_dir: Path) -> int:
        """Load persisted mission artifacts and ``events.jsonl`` for replay/attach mode."""
        meta = self._read_json_safe(run_dir / "run.json")
        if isinstance(meta, dict):
            self.run_id = str(meta.get("run_id") or self.run_id)
            self.status = str(meta.get("status") or self.status)
        self._hydrate_agents_file(run_dir)

        replayed = 0
        events_path = run_dir / "events.jsonl"
        if events_path.is_file():
            for raw_line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except ValueError:
                    continue
                if isinstance(parsed, dict) and "id" in parsed and "type" in parsed:
                    self.ingest_event(MissionEvent.from_dict(parsed))
                    replayed += 1
        self.flush_all()

        raw_vulns = self._read_json_safe(run_dir / "vulnerabilities.json")
        if isinstance(raw_vulns, list):
            for item in raw_vulns:
                if isinstance(item, dict) and item.get("report_id"):
                    self.findings[str(item["report_id"])] = item
            self._recompute_severity_counts()

        for path, dest in (
            (run_dir / "state" / "gate_verdicts.json", self.gate_verdicts),
            (run_dir / "state" / "pr_records.json", self.pr_records),
        ):
            parsed = self._read_json_safe(path)
            if isinstance(parsed, dict):
                dest.update({str(k): dict(v) for k, v in parsed.items() if isinstance(v, dict)})

        self.disk_ledger = summarize_request_log(run_dir)
        self.tree_dirty = True
        self.findings_dirty = True
        return replayed


__all__ = [
    "SEVERITY_RANK",
    "AgentRecord",
    "CaidoRow",
    "ParsedCommand",
    "TUIStateStore",
    "TraceEntry",
    "parse_slash_command",
]
