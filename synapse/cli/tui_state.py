"""Pure-Python reactive TUI state store, Caido parser, and slash-command parser."""

from __future__ import annotations

import json
import re
import shlex
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from synapse.llm.request_log import TokenCostSnapshot, summarize_request_log
from synapse.server.events import MissionEvent


if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from synapse.server.events import EventType


SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_TERMINAL_STATUSES = frozenset({"completed", "failed", "stopped"})
_NON_AGENT_IDS = frozenset({"mission", "egress-gateway", "operator"})
_EXIT_CODE_RE = re.compile(r"Process exited with code (\d+)")
_RUNNING_SID_RE = re.compile(r"Process running with session ID (\d+)")
_PTY_META_PREFIXES = (
    "Chunk ID:",
    "Wall time:",
    "Process exited with",
    "Process running with",
    "Output:",
    "Original token count:",
)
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
        self.egress_blocked_count = 0
        self.last_event_id = 0
        self.pending_user_prompt: dict[str, Any] | None = None
        self.disk_ledger: TokenCostSnapshot | None = None

        self._thinking_buffers: dict[str, tuple[str, str, int, str, str]] = {}
        self._assistant_buffers: dict[str, tuple[str, str, int, str, str]] = {}
        self._last_flushed_assistant: dict[str, str] = {}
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

    def _flush_delta_buffer(
        self,
        buf: dict[str, tuple[str, str, int, str, str]],
        agent_id: str,
        *,
        event_type: EventType,
        kind: str,
        collapsible: bool,
    ) -> list[TraceEntry]:
        """Pop and finalize one buffered delta stream for *agent_id*."""
        raw_buf = buf.pop(agent_id, None)
        if raw_buf is None:
            return []
        name, role, ev_id, ts, text = raw_buf
        self.live_dirty = True
        cleaned = text.strip()
        if not cleaned:
            return []
        if kind == "assistant":
            self._last_flushed_assistant[agent_id] = cleaned
        label = name or agent_id
        title = f"Thinking \u00b7 {role} {label}" if kind == "thinking" else f"[{role}] {label}"
        return [
            self._append_trace(
                event=MissionEvent(
                    id=ev_id,
                    timestamp=ts,
                    run_id=self.run_id,
                    type=event_type,
                    agent_id=agent_id,
                    agent_name=name,
                    role=role,
                ),
                agent_id=agent_id,
                agent_name=name,
                role=role,
                kind=kind,
                title=title,
                body=cleaned,
                collapsible=collapsible,
            )
        ]

    def _flush_thinking(self, agent_id: str) -> list[TraceEntry]:
        """Flush buffered reasoning deltas for *agent_id* inline in the chat stream."""
        return self._flush_delta_buffer(
            self._thinking_buffers,
            agent_id,
            event_type="reasoning_delta",
            kind="thinking",
            collapsible=False,
        )

    def _flush_assistant(self, agent_id: str) -> list[TraceEntry]:
        """Flush buffered assistant text deltas for *agent_id* into one assistant card."""
        return self._flush_delta_buffer(
            self._assistant_buffers,
            agent_id,
            event_type="assistant_delta",
            kind="assistant",
            collapsible=False,
        )

    def flush_agent(self, agent_id: str) -> list[TraceEntry]:
        """Flush any buffered thinking and assistant deltas for *agent_id*."""
        return self._flush_thinking(agent_id) + self._flush_assistant(agent_id)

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
        if event.data.get("skills_updated"):
            return flushed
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

    @staticmethod
    def _format_write_stdin_title(args: Any) -> str:
        if not isinstance(args, dict):
            raw = str(args or "").strip()
            return f"$ stdin: {raw[:70]}" if raw else "poll PTY"
        session_id = args.get("session_id")
        chars = str(args.get("chars") or "")
        if not chars:
            return f"poll PTY #{session_id}" if session_id is not None else "poll PTY"
        preview = (
            chars.replace("\x03", "^C")
            .replace("\x04", "^D")
            .replace("\r", "")
            .replace("\n", "\u21b5")
            .strip()
        )
        prefix = f"$ stdin #{session_id}" if session_id is not None else "$ stdin"
        return f"{prefix}: {preview[:70]}" if preview else prefix

    @staticmethod
    def _summarize_tool_output(tool_name: str, output: str) -> str:
        tname = tool_name or "tool"
        exit_match = _EXIT_CODE_RE.search(output)
        run_match = _RUNNING_SID_RE.search(output)
        if exit_match is not None:
            status_part = f" (exit {exit_match.group(1)})"
        elif run_match is not None:
            status_part = f" (running #{run_match.group(1)})"
        else:
            status_part = ""

        lines = output.splitlines()
        payload_lines = lines
        for idx, line in enumerate(lines):
            if line.strip() == "Output:":
                payload_lines = lines[idx + 1 :]
                break

        preview = ""
        for candidate in (payload_lines, lines):
            for raw_line in candidate:
                stripped = raw_line.strip()
                if not stripped or stripped.startswith(_PTY_META_PREFIXES):
                    continue
                preview = " ".join(stripped.split())
                break
            if preview:
                break

        if len(preview) > 60:
            preview = preview[:57] + "..."
        base = f"Output \u00b7 {tname}{status_part}"
        return f"{base} \u2014 {preview}" if preview else base

    @staticmethod
    def _format_load_skill_results_list(raw_results: list[Any], fallback: str) -> tuple[str, str]:
        loaded_lines: list[str] = []
        loaded_names: list[str] = []
        cached_names: list[str] = []
        total_chars = 0
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            sname = str(item.get("skill") or "")
            st = str(item.get("status") or "")
            clen = len(str(item.get("content") or ""))
            if st == "loaded":
                loaded_names.append(sname)
                total_chars += clen
                loaded_lines.append(f"- {sname} (loaded, {clen / 1000.0:.1f} KB)")
            else:
                cached_names.append(sname)
                loaded_lines.append(f"- {sname} ({st or 'cached'})")
        if loaded_names:
            preview = ", ".join(loaded_names[:3]) + (
                f" +{len(loaded_names) - 3}" if len(loaded_names) > 3 else ""
            )
            title = (
                f"Loaded {len(loaded_names)} skill(s): {preview} "
                f"({total_chars / 1000.0:.1f} KB)"
            )
            return title, "\n".join(loaded_lines)
        if cached_names:
            return f"Already loaded: {', '.join(cached_names[:4])}", "\n".join(loaded_lines)
        return "Output \u00b7 load_skill", fallback

    @classmethod
    def _format_load_skill_result(cls, output: str) -> tuple[str, str]:
        try:
            parsed = json.loads(output)
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            return "Output \u00b7 load_skill", output
        if not parsed.get("success", True):
            err = str(parsed.get("error") or output[:140])
            return f"load_skill failed \u2014 {err[:60]}", err
        resource = parsed.get("resource")
        if isinstance(resource, str) and resource:
            sk = str(parsed.get("skill") or "")
            st = str(parsed.get("status") or "")
            kb = len(str(parsed.get("content") or "")) / 1000.0
            if st == "already_loaded":
                return f"Already loaded {sk} ({resource})", f"{sk}::{resource}"
            return f"Loaded {sk} ({resource}, {kb:.1f} KB)", f"{sk}::{resource} ({kb:.1f} KB)"
        raw_results = parsed.get("results")
        if isinstance(raw_results, list):
            return cls._format_load_skill_results_list(raw_results, output)
        return "Output \u00b7 load_skill", output

    def _handle_tool_call(self, event: MissionEvent) -> list[TraceEntry]:
        flushed = self.flush_agent(event.agent_id)
        self.tool_calls += 1
        tool_name = str(event.data.get("tool_name") or "tool")
        args = event.data.get("arguments")
        if tool_name == "think":
            raw_thought = args.get("thought", "") if isinstance(args, dict) else str(args or "")
            cleaned_thought = str(raw_thought).strip()
            if cleaned_thought:
                flushed.append(
                    self._append_trace(
                        event=event,
                        agent_id=event.agent_id,
                        agent_name=event.agent_name,
                        role=event.role,
                        kind="thinking",
                        title=f"Thinking \u00b7 {event.role} {event.agent_name or event.agent_id}",
                        body=cleaned_thought,
                        collapsible=False,
                    )
                )
            return flushed
        collapsible = True
        if tool_name in _CAIDO_TOOL_NAMES:
            self.caido_calls += 1
            self.phase = "caido"
            kind = "caido"
            title = f"[Caido] {tool_name}"
        elif tool_name == "load_skill":
            kind = "skill_load"
            if isinstance(args, dict):
                raw_skills = args.get("skills") or args.get("skill_name") or []
                sk_list = (
                    [str(s) for s in raw_skills]
                    if isinstance(raw_skills, list)
                    else [str(raw_skills)]
                )
                res = args.get("resource")
                suffix = f" ({res})" if res else ""
                title = f"load_skill: {', '.join(sk_list)}{suffix}" if sk_list else "load_skill"
            else:
                title = "load_skill"
        elif tool_name == "exec_command":
            self.phase = "shell"
            kind = "tool_call"
            cmd = args.get("cmd", "") if isinstance(args, dict) else str(args or "")
            title = f"$ {cmd[:90]}" if cmd else "$ exec_command"
        elif tool_name == "write_stdin":
            self.phase = "shell"
            kind = "tool_call"
            title = self._format_write_stdin_title(args)
        else:
            kind = "tool_call"
            title = f"{tool_name}"
        body = (
            json.dumps(args, indent=2, ensure_ascii=False)
            if isinstance(args, dict)
            else str(args or "")
        )
        collapsible = len(body) > 120 or "\n" in body
        flushed.append(
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind=kind,
                title=title,
                body=body,
                collapsible=collapsible,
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
            prev_sev = str(event.data.get("previous_severity") or "").upper()
            new_sev = str(event.data.get("severity") or "").upper()
            title_txt = str(event.data.get("title") or "").strip()
            cvss = event.data.get("cvss_score")
            gate_ok = bool(event.data.get("gate_approved"))
            material = (bool(prev_sev) and bool(new_sev) and prev_sev != new_sev) or gate_ok
            title = f"Updated {rid} \u00b7 {title_txt}" if title_txt else f"Updated {rid}"
            details: list[str] = []
            if prev_sev and new_sev and prev_sev != new_sev:
                details.append(f"Severity: {prev_sev} -> {new_sev}")
            elif new_sev:
                sev_part = f"Severity: {new_sev}"
                if cvss is not None:
                    sev_part += f" (CVSS {cvss})"
                details.append(sev_part)
            if gate_ok:
                details.append("GATE approved")
            elif not material:
                details.append("report details refined")
            body = " \u00b7 ".join(details) if details else "Report updated"
            kind = "finding" if material else "finding_update"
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
        if event.type == "assistant_delta":
            flushed = self._flush_thinking(event.agent_id)
            self._last_flushed_assistant.pop(event.agent_id, None)
            buf = self._assistant_buffers
        else:
            flushed = self._flush_assistant(event.agent_id)
            buf = self._thinking_buffers
        prev = buf.get(
            event.agent_id,
            (event.agent_name, event.role, event.id, event.timestamp, ""),
        )
        next_text = (
            append_reasoning_delta(prev[4], delta)
            if event.type == "reasoning_delta"
            else prev[4] + delta
        )
        buf[event.agent_id] = (event.agent_name, event.role, prev[2], prev[3], next_text)
        self.live_dirty = True
        return flushed

    def _handle_tool_result_event(self, event: MissionEvent) -> list[TraceEntry]:
        tname = str(event.data.get("tool_name") or "")
        if tname == "think":
            return []
        output = str(event.data.get("output") or "").strip()
        self._ingest_passive_caido(tname, output, event.timestamp)
        if not output:
            return []
        if tname == "load_skill":
            sk_title, sk_body = self._format_load_skill_result(output)
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role=event.role,
                    kind="skill_load",
                    title=sk_title,
                    body=sk_body,
                    collapsible=True,
                )
            ]
        return [
            self._append_trace(
                event=event,
                agent_id=event.agent_id,
                agent_name=event.agent_name,
                role=event.role,
                kind="caido" if tname in _CAIDO_TOOL_NAMES else "tool_result",
                title=self._summarize_tool_output(tname, output),
                body=output,
                collapsible=True,
            )
        ]

    def _handle_policy_or_status_event(self, event: MissionEvent) -> list[TraceEntry]:
        etype = event.type
        if etype == "egress_blocked":
            self.egress_blocked_count += 1
            host = str(event.data.get("host") or "?")
            port = event.data.get("port")
            dest = f"{host}:{port}" if port else host
            reason = str(event.data.get("reason") or "blocked")
            return [
                self._append_trace(
                    event=event,
                    agent_id=event.agent_id,
                    agent_name=event.agent_name,
                    role="EGRESS",
                    kind="egress_blocked",
                    title=f"\u2298 Egress Blocked \u00b7 {dest}",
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
            flushed = self._flush_thinking(event.agent_id)
            if self._assistant_buffers.pop(event.agent_id, None) is not None:
                self.live_dirty = True
            last_flushed = self._last_flushed_assistant.pop(event.agent_id, None)
            text = str(event.data.get("content") or "").strip()
            if text and text != last_flushed:
                flushed.append(
                    self._append_trace(
                        event=event,
                        agent_id=event.agent_id,
                        agent_name=event.agent_name,
                        role=event.role,
                        kind="assistant",
                        title=f"[{event.role}] {event.agent_name or event.agent_id}",
                        body=text,
                    )
                )
            return flushed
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
        if event.agent_id and event.agent_id not in _NON_AGENT_IDS:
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
        items = [e for e in self.trace_entries if entry_matches_agent_filter(e, selected_agent_id)]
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


_GLOBAL_TRACE_KINDS = frozenset({"egress_blocked"})
_CORE_INLINE_ALERT_KINDS = frozenset(
    {"finding", "finding_deleted", "gate_verdict", "pr_status"}
)


def append_reasoning_delta(existing: str, delta: str) -> str:
    """Append a reasoning chunk, separating adjacent ``**Heading**`` summaries with blank lines."""
    if not existing or not delta:
        return existing + delta
    if (
        existing.count("**") % 2 == 0
        and not existing.endswith("\n")
        and not delta.startswith("\n")
        and delta.lstrip().startswith("**")
        and (existing.rstrip().endswith("**") or not existing[-1].isspace())
    ):
        return f"{existing.rstrip()}\n\n{delta.lstrip()}"
    return existing + delta


def entry_matches_agent_filter(entry: TraceEntry, selected_agent_id: str | None) -> bool:
    """Return True if *entry* belongs in the trace stream for *selected_agent_id*."""
    if not selected_agent_id or selected_agent_id == "all":
        return True
    if entry.agent_id == "operator" or entry.kind in _GLOBAL_TRACE_KINDS:
        return True
    if selected_agent_id == "core-root" and entry.kind in _CORE_INLINE_ALERT_KINDS:
        return True
    return entry.agent_id == selected_agent_id


def format_work_entry_line(entry: TraceEntry, *, include_agent: bool = False) -> str:
    """Format one concise single-line summary inside a collapsible ``Worked`` group."""
    prefix = ""
    if include_agent and entry.role and entry.role != "mission":
        prefix = f"[{entry.role} \u00b7 {entry.agent_name or entry.agent_id}] "
    kind = entry.kind
    if kind == "skill_load":
        icon = "\U0001f4da "
    elif kind == "caido":
        icon = "\u21c4 "
    elif kind == "lifecycle":
        icon = "\u25c8 "
    elif kind == "finding_update":
        icon = "\u21bb "
    elif kind == "tool_result":
        icon = "\u21b3 "
    elif kind == "tool_call" and not (
        entry.title.startswith("$") or entry.title.startswith("poll PTY")
    ):
        icon = "\u2699 "
    else:
        icon = ""
    return f"{prefix}{icon}{entry.title}"


def format_work_group_summary(entries: Sequence[TraceEntry]) -> str:
    """Build a crisp header label for consecutive intermediate work entries."""
    if not entries:
        return "Worked"
    calls = sum(1 for e in entries if e.kind == "tool_call")
    results = sum(1 for e in entries if e.kind == "tool_result")
    caido = sum(1 for e in entries if e.kind == "caido")
    skills = sum(1 for e in entries if e.kind == "skill_load")
    life = sum(1 for e in entries if e.kind == "lifecycle")

    tools = calls or results
    parts: list[str] = []
    if tools:
        parts.append(f"{tools} tool{'s' if tools != 1 else ''}")
    if caido:
        parts.append(f"{caido} Caido")
    if skills:
        parts.append(f"{skills} skill op{'s' if skills != 1 else ''}")
    if life and not parts:
        parts.append(f"{life} status")
    summary = " \u00b7 ".join(parts) if parts else f"{len(entries)} steps"
    if len(entries) == 1:
        tail = entries[0].title[:70]
        return f"Worked \u00b7 {summary} \u2014 {tail}"
    return f"Worked \u00b7 {summary}"


__all__ = [
    "SEVERITY_RANK",
    "AgentRecord",
    "CaidoRow",
    "ParsedCommand",
    "TUIStateStore",
    "TraceEntry",
    "append_reasoning_delta",
    "entry_matches_agent_filter",
    "format_work_entry_line",
    "format_work_group_summary",
    "parse_slash_command",
]
