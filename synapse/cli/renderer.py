"""Rich live streaming renderer for reasoning tokens, PTY I/O, and Caido traffic."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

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
        self.caido_count = 0
        self.tool_calls = 0
        self.findings_count = 0
        self._last_phase = "initializing"
        self._thinking_buffers: dict[str, tuple[str, str, str]] = {}
        self._assistant_buffers: dict[str, tuple[str, str, str]] = {}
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
        if self.ledger is not None:
            snap = self.ledger.snapshot()
            in_tok = snap.input_tokens
            cached_tok = snap.cached_input_tokens
            out_tok = snap.output_tokens
            cost = snap.total_cost_usd

        footer_text = Text()
        footer_text.append(f"Agents: {roles_str}", style="cyan")
        footer_text.append(f"  |  Phase: {self._last_phase}", style="white")
        footer_text.append(f"  |  Tools: {self.tool_calls}", style="magenta")
        footer_text.append(f"  |  Caido: {self.caido_count}", style="yellow")
        footer_text.append(
            f"  |  Tokens In:{in_tok} (Cache:{cached_tok}) Out:{out_tok}",
            style="dim",
        )
        footer_text.append(f"  |  ${cost:.4f}", style="green")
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
        shown = cleaned if self.verbose else _preview_lines(cleaned, max_lines=6, from_tail=True)
        title = f"🧠 Thinking [{role} | {agent_name or agent_id}]"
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
        badge = _format_role_badge(role, agent_name)
        badge.append("\n" + cleaned)
        self._print(badge)

    def flush_all(self) -> None:
        """Flush any open thinking or assistant delta buffers to output."""
        for aid in list(self._thinking_buffers):
            self._flush_thinking(aid)
        for aid in list(self._assistant_buffers):
            self._flush_assistant(aid)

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

        args_preview = str(args or "")
        if not self.verbose and len(args_preview) > 140:
            args_preview = args_preview[:137] + "..."
        badge.append(f"  ⚙ {tool_name}({args_preview})", style="white")
        self._print(badge)

    def _render_tool_result(self, event: MissionEvent) -> None:
        tool_name = str(event.data.get("tool_name") or "")
        output = str(event.data.get("output") or "").strip()
        if not output:
            self._refresh_footer()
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
        self.flush_all()
        status = str(event.data.get("status") or "")
        self._last_phase = status or self._last_phase
        line = _format_role_badge(event.role, event.agent_name)
        if status in ("running", "created"):
            self.active_agents[event.agent_id] = event.role
            model = event.data.get("model", "")
            line.append(
                f"  ◈ {status}" + (f" (model={model})" if model else ""),
                style="green",
            )
            self._print(line)
            return
        self.active_agents.pop(event.agent_id, None)
        err = event.data.get("error")
        style = "bold red" if status == "failed" else "bold green"
        msg = f"  ◆ {status}" + (f": {err}" if err else "")
        line.append(msg, style=style)
        self._print(line)

    def _handle_assistant_message(self, event: MissionEvent) -> None:
        self._flush_thinking(event.agent_id)
        if event.agent_id in self._assistant_buffers:
            self._flush_assistant(event.agent_id)
            return
        text = str(event.data.get("content") or "").strip()
        if text:
            badge = _format_role_badge(event.role, event.agent_name)
            badge.append("\n" + text)
            self._print(badge)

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
            prev = buffers.get(event.agent_id, (event.agent_name, event.role, ""))
            buffers[event.agent_id] = (event.agent_name, event.role, prev[2] + delta)
            self._refresh_footer()
        elif etype == "assistant_message":
            self._handle_assistant_message(event)
        elif etype == "tool_call":
            self._render_tool_call(event)
        elif etype == "tool_result":
            self._render_tool_result(event)
        elif etype == "agent_lifecycle":
            self._handle_lifecycle_event(event)
        elif etype == "finding_reported":
            self.findings_count += 1
            title = str(event.data.get("title") or "Finding")
            severity = str(event.data.get("severity") or "UNKNOWN").upper()
            self._print(
                Panel(
                    Text(f"[{severity}] {title}", style="bold red"),
                    border_style="red",
                    padding=(0, 1),
                )
            )
        elif etype == "mission_status":
            msg = str(event.data.get("message") or event.data.get("status") or "")
            if msg:
                self._last_phase = msg
                self._print(Text(f"● {msg}", style="bold cyan"))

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
