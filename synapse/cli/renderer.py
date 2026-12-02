"""Rich live streaming renderer for reasoning tokens, PTY I/O, and Caido traffic."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

from synapse.cli.tui_state import append_reasoning_delta
from synapse.llm.request_log import format_cost_usd
from synapse.server.events import MissionEvent


if TYPE_CHECKING:
    from pathlib import Path

    from synapse.llm.request_log import TokenCostLedger
    from synapse.server.events import MissionEventBus


ROLE_STYLES: dict[str, tuple[str, str]] = {
    "CORE": ("bold cyan", "CORE"),
    "BREACH": ("bold magenta", "BREACH"),
    "MEND": ("bold blue", "MEND"),
    "GATE": ("bold green", "GATE"),
}

_SEVERITY_STYLES: dict[str, tuple[str, str]] = {
    "critical": ("bold bright_red", "red"),
    "high": ("bold red", "red"),
    "medium": ("bold yellow", "yellow"),
    "low": ("bold cyan", "cyan"),
    "info": ("dim white", "bright_black"),
}

_TERMINAL_AGENT_STATUSES = frozenset({"completed", "failed", "stopped"})


def _preview_lines(text: str, *, max_lines: int, from_tail: bool = False) -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    if from_tail:
        tail = "\n".join(lines[-max_lines:])
        return f"… ({len(lines) - max_lines} earlier lines)\n{tail}"
    head = "\n".join(lines[:max_lines])
    return f"{head}\n… ({len(lines) - max_lines} more lines)"


def _format_role_badge(role: str, agent_name: str) -> Text:
    style, label = ROLE_STYLES.get(role.upper(), ("bold white", role.upper() or "AGENT"))
    txt = Text()
    txt.append(f"[{label}]", style=style)
    if agent_name:
        txt.append(f" {agent_name}", style="bold")
    return txt


class RichMissionRenderer:
    """Renders ``MissionEvent`` streams to a Rich terminal with a pinned footer."""

    def __init__(
        self,
        *,
        console: Console | None = None,
        verbose: bool = False,
        live_footer: bool = True,
        ledger: TokenCostLedger | None = None,
    ) -> None:
        self.console = console or Console()
        self.verbose = verbose
        self.live_footer = live_footer
        self.ledger = ledger
        self.started_at = time.monotonic()

        self.active_agents: dict[str, str] = {}
        self.agents_by_id: dict[str, dict[str, str]] = {}
        self.caido_count = 0
        self.tool_calls = 0
        self.findings_count = 0
        self.gate_approved_count = 0
        self.pr_count = 0
        self.severity_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        self._last_phase = "initializing"
        self._thinking_buffers: dict[str, tuple[str, str, str]] = {}
        self._assistant_buffers: dict[str, tuple[str, str, str]] = {}
        self._last_flushed_assistant: dict[str, str] = {}
        self._live: Live | None = None

    def start(self) -> None:
        """Start the pinned Rich Live status footer if enabled and terminal-capable."""
        if self.live_footer and self._live is None:
            self._live = Live(
                self.render_footer(),
                console=self.console,
                refresh_per_second=6,
                transient=True,
            )
            self._live.start()

    def stop(self) -> None:
        """Flush buffered reasoning/text and close any active Live footer cleanly."""
        self.flush_all()
        if self._live is not None:
            self._live.stop()
            self._live = None

    def _print(self, renderable: Any) -> None:
        if self._live is not None:
            self._live.console.print(renderable)
            self._live.update(self.render_footer())
        else:
            self.console.print(renderable)

    def _refresh_footer(self) -> None:
        if self._live is not None:
            self._live.update(self.render_footer())

    def render_footer(self) -> Panel:
        """Build the compact pinned status footer summarizing mission telemetry."""
        elapsed = time.monotonic() - self.started_at
        role_counts: dict[str, int] = {}
        for role in self.active_agents.values():
            role_counts[role] = role_counts.get(role, 0) + 1
        roles_str = (
            " · ".join(f"{cnt} {r}" for r, cnt in sorted(role_counts.items())) or "idle"
        )
        in_tok = cached_tok = out_tok = 0
        cost = 0.0
        has_est = False
        if self.ledger is not None:
            snap = self.ledger.snapshot()
            in_tok = snap.input_tokens
            cached_tok = snap.cached_input_tokens
            out_tok = snap.output_tokens
            cost = snap.total_cost_usd
            has_est = snap.has_estimated_cost

        footer_text = Text()
        total_seen = len(self.agents_by_id) or len(self.active_agents)
        footer_text.append(
            f"Agents: {len(self.active_agents)}/{total_seen} ({roles_str})",
            style="cyan",
        )
        footer_text.append(f"  |  Phase: {self._last_phase}", style="white")
        sev_summary = (
            f"C:{self.severity_counts['critical']} "
            f"H:{self.severity_counts['high']} "
            f"M:{self.severity_counts['medium']} "
            f"L:{self.severity_counts['low']}"
        )
        footer_text.append(f"  |  Findings: {self.findings_count} ({sev_summary})", style="red")
        footer_text.append(f"  |  Tools: {self.tool_calls}", style="magenta")
        footer_text.append(f"  |  Caido: {self.caido_count}", style="yellow")
        footer_text.append(
            f"  |  Tokens In:{in_tok} (Cache:{cached_tok}) Out:{out_tok}",
            style="dim",
        )
        footer_text.append(
            f"  |  {format_cost_usd(cost, has_estimated_cost=has_est)}",
            style="green",
        )
        footer_text.append(f"  |  {elapsed:.1f}s", style="dim")
        return Panel(footer_text, border_style="bright_black", padding=(0, 1))

    def _flush_thinking(self, agent_id: str) -> None:
        buf = self._thinking_buffers.pop(agent_id, None)
        if buf is None:
            return
        agent_name, role, text = buf
        cleaned = text.strip()
        if not cleaned:
            return
        max_lines = 12 if role.upper() == "CORE" else 6
        shown = (
            cleaned
            if self.verbose
            else _preview_lines(cleaned, max_lines=max_lines, from_tail=True)
        )
        title = Text(f"🧠 Thinking [{role} | {agent_name or agent_id}]")
        panel = Panel(
            Text(shown, style="dim italic"),
            title=title,
            title_align="left",
            border_style="bright_black",
            padding=(0, 1),
        )
        self._print(panel)

    def _flush_assistant(self, agent_id: str) -> None:
        buf = self._assistant_buffers.pop(agent_id, None)
        if buf is None:
            return
        agent_name, role, text = buf
        cleaned = text.strip()
        if not cleaned:
            return
        self._last_flushed_assistant[agent_id] = cleaned
        badge = _format_role_badge(role, agent_name)
        badge.append("\n" + cleaned)
        self._print(badge)

    def flush_all(self) -> None:
        """Flush any open thinking or assistant delta buffers to output."""
        for aid in list(self._thinking_buffers):
            self._flush_thinking(aid)
        for aid in list(self._assistant_buffers):
            self._flush_assistant(aid)

    def _render_think_tool_call(self, event: MissionEvent, args: Any) -> None:
        raw_thought = args.get("thought", "") if isinstance(args, dict) else str(args or "")
        cleaned = str(raw_thought).strip()
        if not cleaned:
            return
        max_lines = 12 if event.role.upper() == "CORE" else 6
        shown = cleaned if self.verbose else _preview_lines(cleaned, max_lines=max_lines)
        panel = Panel(
            Text(shown, style="dim italic"),
            title=Text(f"🧠 Thinking [{event.role} | {event.agent_name or event.agent_id}]"),
            title_align="left",
            border_style="bright_black",
            padding=(0, 1),
        )
        self._print(panel)

    def _render_tool_call(self, event: MissionEvent) -> None:
        self._flush_thinking(event.agent_id)
        self._flush_assistant(event.agent_id)
        self.tool_calls += 1

        tool_name = str(event.data.get("tool_name") or "tool")
        args = event.data.get("arguments")
        badge = _format_role_badge(event.role, event.agent_name)

        if tool_name == "exec_command":
            self._last_phase = "shell"
            cmd = args.get("cmd", "") if isinstance(args, dict) else str(args or "")
            tty = bool(args.get("tty")) if isinstance(args, dict) else False
            suffix = " [tty]" if tty else ""
            badge.append(f"  $ {cmd}{suffix}", style="bold yellow")
            self._print(badge)
            return

        if tool_name == "write_stdin":
            sid = args.get("session_id", "?") if isinstance(args, dict) else "?"
            chars = args.get("chars", "") if isinstance(args, dict) else str(args or "")
            badge.append(f"  [TTY #{sid}] > {chars!r}", style="yellow")
            self._print(badge)
            return

        if tool_name in {
            "list_requests",
            "view_request",
            "repeat_request",
            "list_sitemap",
            "view_sitemap_entry",
            "scope_rules",
        }:
            self.caido_count += 1
            self._last_phase = "caido"
            badge.append(f"  ⇄ [Caido] {tool_name}({args})", style="bold cyan")
            self._print(badge)
            return

        if tool_name == "think":
            self._render_think_tool_call(event, args)
            return

        self._render_generic_tool_call(badge, tool_name, args)

    def _render_generic_tool_call(self, badge: Text, tool_name: str, args: Any) -> None:
        if tool_name == "load_skill":
            if isinstance(args, dict):
                target = args.get("skills") or args.get("skill_name") or ""
                res = args.get("resource")
                suffix = f", resource={res!r}" if res else ""
                badge.append(f"  📚 load_skill({target}{suffix})", style="blue")
            else:
                badge.append(f"  📚 load_skill({args or ''})", style="blue")
            self._print(badge)
            return

        if tool_name == "apply_patch":
            badge.append("  ✎ apply_patch", style="green")
            self._print(badge)
            return

        coord_fmt = self._format_coordination_tool_call(tool_name, args)
        if coord_fmt is not None:
            text_part, style = coord_fmt
            badge.append(text_part, style=style)
            self._print(badge)
            return

        args_preview = str(args or "")
        if not self.verbose and len(args_preview) > 140:
            args_preview = args_preview[:137] + "..."
        badge.append(f"  ⚙ {tool_name}({args_preview})", style="white")
        self._print(badge)

    @staticmethod
    def _format_coordination_tool_call(tool_name: str, args: Any) -> tuple[str, str] | None:
        if tool_name in {"create_agent", "wait_for_agents", "stop_agent"}:
            target = (
                args.get("name") or args.get("agent_id") or args.get("reason") or ""
                if isinstance(args, dict)
                else ""
            )
            icon = {"create_agent": "🤖", "wait_for_agents": "⏳", "stop_agent": "⏹"}[tool_name]
            return f"  {icon} {tool_name}({target})", "bold cyan"
        if tool_name in {
            "save_threat_model",
            "amend_threat_model",
            "record_coverage",
            "update_coverage",
        }:
            icon = "🛡" if "threat_model" in tool_name else "📊"
            label = (
                args.get("target") or args.get("surface") or args.get("coverage_id") or ""
                if isinstance(args, dict)
                else ""
            )
            return f"  {icon} {tool_name}({label})", "blue"
        return None

    def _render_tool_result(self, event: MissionEvent) -> None:
        tool_name = str(event.data.get("tool_name") or "")
        output = str(event.data.get("output") or "").strip()
        if not output:
            self._refresh_footer()
            return

        if tool_name == "think":
            self._refresh_footer()
            return

        if tool_name == "load_skill":
            summary = self._summarize_load_skill_output(output)
            self._print(Text(f"  📚 {summary}", style="blue"))
            return

        if tool_name in {"exec_command", "write_stdin"}:
            shown = output if self.verbose else _preview_lines(output, max_lines=10)
            failed = "Process exited with code " in output and "code 0" not in output
            style = "red" if failed else "dim"
            panel = Panel(
                Text(shown, style=style),
                border_style="bright_black",
                padding=(0, 1),
            )
            self._print(panel)
            return

        if tool_name in {
            "list_requests",
            "view_request",
            "repeat_request",
            "list_sitemap",
            "view_sitemap_entry",
            "scope_rules",
        }:
            summary = self._summarize_caido_output(tool_name, output)
            self._print(Text(f"  ⇄ {summary}", style="cyan"))
            return

        if self.verbose or len(output) <= 220:
            self._print(Text(f"  ↳ {output}", style="dim"))
        else:
            self._print(Text(f"  ↳ {output[:217]}...", style="dim"))

    @staticmethod
    def _summarize_skill_results_list(raw_results: list[Any]) -> str:
        items = [r for r in raw_results if isinstance(r, dict)]
        loaded_names = [str(r.get("skill") or "") for r in items if r.get("status") == "loaded"]
        cached_names = [str(r.get("skill") or "") for r in items if r.get("status") != "loaded"]
        total_chars = sum(
            len(str(r.get("content") or "")) for r in items if r.get("status") == "loaded"
        )
        parts: list[str] = []
        if loaded_names:
            parts.append(
                f"Loaded {len(loaded_names)} skill(s): {', '.join(loaded_names)} "
                f"({total_chars / 1000.0:.1f} KB)"
            )
        if cached_names:
            parts.append(f"already loaded: {', '.join(cached_names)}")
        return "; ".join(parts)

    @classmethod
    def _summarize_load_skill_output(cls, output: str) -> str:
        try:
            parsed = json.loads(output)
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            return _preview_lines(output, max_lines=2)
        summary = ""
        if not parsed.get("success", True):
            summary = f"load_skill error: {parsed.get('error', output[:120])}"
        elif isinstance(parsed.get("resource"), str) and parsed["resource"]:
            sk = str(parsed.get("skill") or "")
            res = parsed["resource"]
            kb = len(str(parsed.get("content") or "")) / 1000.0
            summary = (
                f"Already loaded resource {sk} ({res})"
                if parsed.get("status") == "already_loaded"
                else f"Loaded resource {sk} ({res}, {kb:.1f} KB)"
            )
        elif isinstance(parsed.get("results"), list):
            summary = cls._summarize_skill_results_list(parsed["results"])
        return summary or _preview_lines(output, max_lines=2)

    @staticmethod
    def _summarize_caido_output(tool_name: str, output: str) -> str:
        try:
            parsed = json.loads(output)
        except ValueError:
            return _preview_lines(output, max_lines=4)
        if not isinstance(parsed, dict):
            return _preview_lines(output, max_lines=4)
        if not parsed.get("success", True):
            return f"[Caido {tool_name} error] {parsed.get('error', output[:120])}"
        if "entries" in parsed and isinstance(parsed["entries"], list):
            count = len(parsed["entries"])
            sample = ""
            if count:
                first_req = parsed["entries"][0].get("request", {})
                if isinstance(first_req, dict):
                    sample = (
                        f" | latest: #{first_req.get('id')} "
                        f"{first_req.get('method')} {first_req.get('path')}"
                    )
            return f"[Caido {tool_name}] {count} entries{sample}"
        return _preview_lines(output, max_lines=4)

    def _handle_lifecycle_event(self, event: MissionEvent) -> None:
        if event.data.get("skills_updated"):
            status = str(event.data.get("status") or "")
            self.agents_by_id[event.agent_id] = {
                "name": event.agent_name,
                "role": event.role,
                "status": status or "running",
            }
            return
        self.flush_all()
        status = str(event.data.get("status") or "")
        self._last_phase = status or self._last_phase
        self.agents_by_id[event.agent_id] = {
            "name": event.agent_name,
            "role": event.role,
            "status": status or "unknown",
        }
        line = _format_role_badge(event.role, event.agent_name)
        if status in ("queued", "running", "created"):
            self.active_agents[event.agent_id] = event.role
            model = event.data.get("model", "")
            marker = "◷" if status == "queued" else "◈"
            line.append(
                f"  {marker} {status}" + (f" (model={model})" if model else ""),
                style="cyan" if status == "queued" else "green",
            )
            self._print(line)
            return
        if status == "waiting":
            self.active_agents[event.agent_id] = event.role
            line.append("  ⏸ waiting (zero-token pause)", style="yellow")
            self._print(line)
            return
        if status in _TERMINAL_AGENT_STATUSES:
            self.active_agents.pop(event.agent_id, None)
        err = event.data.get("error")
        style = (
            "bold red"
            if status == "failed"
            else ("yellow" if status == "stopped" else "bold green")
        )
        msg = f"  ◆ {status}" + (f": {err}" if err else "")
        line.append(msg, style=style)
        self._print(line)

    def _render_gate_verdict(self, event: MissionEvent) -> None:
        decision = str(event.data.get("decision") or "").upper()
        rid = str(event.data.get("report_id") or "")
        digest = str(event.data.get("diff_sha256") or "")[:12]
        scope = str(event.data.get("scope") or "").strip()
        reason = str(event.data.get("reason") or "").strip()
        if decision == "APPROVE":
            self.gate_approved_count += 1
        text_style = "bold green" if decision == "APPROVE" else "bold red"
        border_style = "green" if decision == "APPROVE" else "red"
        body = Text(f"⚖ [GATE {decision}] {rid} diff={digest}", style=text_style)
        if scope:
            body.append(f"\nScope: {scope}", style="white")
        if reason:
            shown_reason = reason if self.verbose else reason[:240]
            body.append(f"\nReason: {shown_reason}", style="dim")
        self._print(Panel(body, border_style=border_style, padding=(0, 1)))

    def _render_pr_status(self, event: MissionEvent) -> None:
        status_val = str(event.data.get("status") or "staged")
        rid = str(event.data.get("report_id") or "")
        branch = str(event.data.get("branch") or "")
        pr_url = str(event.data.get("pr_url") or "")
        proposal_path = str(event.data.get("proposal_md_path") or "")
        msg = str(event.data.get("message") or "")
        draft_tag = " [DRAFT]" if event.data.get("draft") else ""
        if status_val == "published":
            self.pr_count += 1
            style, border = "bold green", "green"
        elif status_val == "blocked_by_security_policy":
            style, border = "bold yellow", "yellow"
        else:
            style, border = "bold cyan", "cyan"
        body = Text(
            f"⎇ [PR {status_val.upper()}{draft_tag}] {rid} branch={branch}",
            style=style,
        )
        if pr_url:
            body.append(f"\nURL: {pr_url}", style="bold green")
        if proposal_path:
            body.append(f"\nProposal: {proposal_path}", style="dim")
        if msg:
            body.append(f"\nNote: {msg}", style="yellow")
        self._print(Panel(body, border_style=border, padding=(0, 1)))

    def _render_report_event(self, event: MissionEvent) -> None:
        etype = event.type
        if etype == "finding_reported":
            self.findings_count += 1
            sev = str(event.data.get("severity") or "info").lower()
            if sev in self.severity_counts:
                self.severity_counts[sev] += 1
            text_style, border_style = _SEVERITY_STYLES.get(sev, ("bold red", "red"))
            rid = str(event.data.get("report_id") or "")
            title = str(event.data.get("title") or "Finding")
            cvss = event.data.get("cvss_score")
            endpoint = event.data.get("endpoint") or ""
            suffix = f" (CVSS {cvss})" if cvss is not None else ""
            loc = f"\nEndpoint: {endpoint}" if endpoint else ""
            self._print(
                Panel(
                    Text(f"[{sev.upper()}] {rid} {title}{suffix}{loc}".strip(), style=text_style),
                    border_style=border_style,
                    padding=(0, 1),
                )
            )
            return
        if etype == "finding_updated":
            prev_sev = str(event.data.get("previous_severity") or "").lower()
            new_sev = str(event.data.get("severity") or "").lower()
            if prev_sev != new_sev:
                if prev_sev in self.severity_counts and self.severity_counts[prev_sev] > 0:
                    self.severity_counts[prev_sev] -= 1
                if new_sev in self.severity_counts:
                    self.severity_counts[new_sev] += 1
            rid = str(event.data.get("report_id") or "")
            gate_ok = " [GATE approved]" if event.data.get("gate_approved") else ""
            self._print(
                Text(f"  ↻ Updated {rid} ({new_sev.upper()}){gate_ok}", style="cyan")
            )
            return
        if etype == "finding_deleted":
            if self.findings_count > 0:
                self.findings_count -= 1
            sev = str(event.data.get("severity") or "info").lower()
            if sev in self.severity_counts and self.severity_counts[sev] > 0:
                self.severity_counts[sev] -= 1
            rid = str(event.data.get("report_id") or "")
            reason = str(event.data.get("reason") or "")
            self._print(Text(f"  ✕ Retracted {rid}: {reason}", style="dim yellow"))
            return
        if etype == "gate_verdict":
            self._render_gate_verdict(event)
            return
        if etype == "pr_status":
            self._render_pr_status(event)

    def _handle_assistant_message(self, event: MissionEvent) -> None:
        self._flush_thinking(event.agent_id)
        if event.agent_id in self._assistant_buffers:
            self._flush_assistant(event.agent_id)
            self._last_flushed_assistant.pop(event.agent_id, None)
            return
        last_flushed = self._last_flushed_assistant.pop(event.agent_id, None)
        text = str(event.data.get("content") or "").strip()
        if text and text != last_flushed:
            badge = _format_role_badge(event.role, event.agent_name)
            badge.append("\n" + text)
            self._print(badge)

    def _handle_control_or_policy_event(self, event: MissionEvent) -> None:
        etype = event.type
        if etype == "operator_message":
            self.flush_all()
            msg = str(event.data.get("message") or "")
            woke = " (woke agent)" if event.data.get("woke_recipient") else ""
            target_label = event.agent_name or event.agent_id
            self._print(Text(f"> [OPERATOR -> {target_label}]{woke} {msg}", style="bold blue"))
        elif etype == "user_input_requested":
            self.flush_all()
            prompt_txt = str(event.data.get("prompt") or "")
            self._print(
                Text(
                    f"⚡ [INPUT REQUESTED · {event.role} {event.agent_name}] {prompt_txt}",
                    style="bold yellow",
                )
            )
        elif etype == "egress_blocked":
            self.flush_all()
            host = str(event.data.get("host") or "")
            port = event.data.get("port")
            dest = f"{host}:{port}" if port else host
            reason = str(event.data.get("reason") or "blocked")
            self._print(
                Text(
                    f"⊘ [Egress Blocked] {dest} ({reason})",
                    style="bold red",
                )
            )
        elif etype == "budget_status":
            self.flush_all()
            stage = str(event.data.get("stage") or "NOTICE").upper()
            msg = str(event.data.get("message") or "")
            style = "bold red" if stage in ("CRITICAL", "EXCEEDED") else "bold yellow"
            self._print(Text(f"💰 [Budget · {stage}] {msg}", style=style))
        elif etype == "mission_status":
            msg = str(event.data.get("message") or event.data.get("status") or "")
            if msg:
                self._last_phase = msg
                self._print(Text(f"● {msg}", style="bold cyan"))

    def handle_event(self, event: MissionEvent) -> None:
        """Process one ``MissionEvent`` and update terminal output & footer state."""
        etype = event.type
        if etype in ("reasoning_delta", "assistant_delta"):
            delta = str(event.data.get("delta") or "")
            buffers = (
                self._thinking_buffers
                if etype == "reasoning_delta"
                else self._assistant_buffers
            )
            if etype == "assistant_delta":
                self._flush_thinking(event.agent_id)
                self._last_flushed_assistant.pop(event.agent_id, None)
            prev = buffers.get(event.agent_id, (event.agent_name, event.role, ""))
            next_text = (
                append_reasoning_delta(prev[2], delta)
                if etype == "reasoning_delta"
                else prev[2] + delta
            )
            buffers[event.agent_id] = (event.agent_name, event.role, next_text)
            self._refresh_footer()
        elif etype == "assistant_message":
            self._handle_assistant_message(event)
        elif etype == "tool_call":
            self._render_tool_call(event)
        elif etype == "tool_result":
            self._render_tool_result(event)
        elif etype == "agent_lifecycle":
            self._handle_lifecycle_event(event)
        elif etype in (
            "finding_reported",
            "finding_updated",
            "finding_deleted",
            "gate_verdict",
            "pr_status",
        ):
            self._render_report_event(event)
        else:
            self._handle_control_or_policy_event(event)

    async def consume(self, bus: MissionEventBus, *, since_id: int = 0) -> None:
        """Consume all events from *bus* starting after *since_id* until closed."""
        async for event in bus.subscribe(since_id=since_id):
            self.handle_event(event)
        self.flush_all()


def replay_events_file(
    events_path: Path,
    *,
    verbose: bool = False,
    console: Console | None = None,
) -> int:
    """Replay an existing ``events.jsonl`` file through ``RichMissionRenderer``."""
    renderer = RichMissionRenderer(console=console, verbose=verbose, live_footer=False)
    count = 0
    for raw_line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parsed = json.loads(line)
        renderer.handle_event(MissionEvent.from_dict(parsed))
        count += 1
    renderer.flush_all()
    return count
