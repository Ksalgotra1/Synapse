"""Interactive 2026 split-pane Textual 8.2.8 TUI for live SYNAPSE operations and replay."""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, TypeVar

from rich.markup import escape
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.command import Hit, Hits, Provider
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import (
    Collapsible,
    DataTable,
    Footer,
    Input,
    Markdown,
    Static,
    TabbedContent,
    TabPane,
    Tree,
)

from synapse.cli.tui_banner import (
    AVAILABLE_THEMES,
    SYNAPSE_OBSIDIAN_THEME,
    SynapseWordmark,
    format_role_pill,
    render_dot_matrix_wordmark,
)
from synapse.cli.tui_modals import FindingDetailModal, PRPublishModal, QuitConfirmModal
from synapse.cli.tui_state import (
    AgentRecord,
    CaidoRow,
    TraceEntry,
    TUIStateStore,
    entry_matches_agent_filter,
    format_work_entry_line,
    format_work_group_summary,
    parse_slash_command,
)
from synapse.config.loader import load_settings
from synapse.core.mission_handle import LiveMissionHandle
from synapse.core.mission_setup import (
    cleanup_run_staging,
    prepare_mission_targets,
    remount_sources_for_cold_run,
    resolve_token_for_repo_url,
)
from synapse.core.runner import run_synapse_scan
from synapse.llm.request_log import TokenCostLedger, format_cost_usd, summarize_request_log
from synapse.remediation.github_pr import publish_github_pr, stage_fix_branch_and_proposal
from synapse.remediation.pipeline import remediate_findings
from synapse.report.state import ReportState
from synapse.runtime import session_manager
from synapse.server.events import MissionEvent, MissionEventBus
from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore
from synapse.tools.proxy.caido_api import list_requests_with_client
from synapse.tools.proxy.tools import serialized_caido_call
from synapse.tools.threat_model import ThreatModelStore


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path

    from agents.models.interface import ModelProvider
    from textual.timer import Timer
    from textual.widgets.tree import TreeNode

    from synapse.config.settings import Settings
    from synapse.skills import RoleType


_NodeT = TypeVar("_NodeT", bound=Widget)
MAX_MOUNTED_BLOCKS = 300
_MAX_WORK_GROUP_ITEMS = 20
_WORK_KINDS = frozenset(
    {"tool_call", "tool_result", "caido", "skill_load", "lifecycle", "finding_update"}
)
_BRAILLE_FRAMES = (
    "\u280b",
    "\u2819",
    "\u2839",
    "\u2838",
    "\u283c",
    "\u2834",
    "\u2826",
    "\u2827",
    "\u2807",
    "\u280f",
)
_STATUS_GLYPHS: dict[str, tuple[str, str]] = {
    "running": ("\u25cf", "#34D399"),
    "waiting": ("\u23f8", "#F59E0B"),
    "queued": ("\u25f7", "#38BDF8"),
    "starting": ("\u25f7", "#38BDF8"),
    "completed": ("\u2713", "#34D399"),
    "failed": ("\u2715", "#EF4444"),
    "stopped": ("\u25a0", "#94A3B8"),
}
_TAB_BY_DIGIT: dict[str, str] = {
    "1": "tab-findings",
    "2": "tab-threat",
    "3": "tab-coverage",
    "4": "tab-caido",
    "5": "tab-notes",
}


def _safe_markup_text(value: Any, *, max_len: int | None = None) -> str:
    """Return ``value`` as a ``str`` that Textual renders literally.

    ``DataTable`` parses any ``str`` cell containing ``[`` as Rich markup, so agent- and
    target-controlled text (surfaces, titles, paths) must be truncated first and escaped
    second; truncating after escaping could split a backslash from the bracket it protects.
    """
    raw = "" if value is None else str(value)
    if max_len is not None:
        raw = raw[:max_len]
    return escape(raw)


class _WorkGroupCollapsible(Collapsible):
    """Inline collapsible group collapsing consecutive tool/skill/lifecycle work."""

    def __init__(
        self,
        initial_entries: list[TraceEntry],
        *,
        collapsed: bool,
        include_agent: bool,
    ) -> None:
        self.entries: list[TraceEntry] = list(initial_entries)
        self._include_agent = include_agent
        self._body_static = Static(self._render_body(), classes="work-group-body")
        super().__init__(
            self._body_static,
            title=escape(format_work_group_summary(self.entries)),
            collapsed=collapsed,
            classes="trace-card trace-work-group",
        )

    def _render_body(self) -> Text:
        txt = Text()
        for idx, item in enumerate(self.entries):
            if idx:
                txt.append("\n")
            line = format_work_entry_line(item, include_agent=self._include_agent)
            style = (
                "#38BDF8"
                if item.kind == "caido"
                else ("#60A5FA" if item.kind == "skill_load" else "#CBD5E1")
            )
            txt.append(line, style=style)
        return txt

    def append_entry(self, entry: TraceEntry, *, include_agent: bool) -> None:
        """Append one work item and refresh both summary title and body in place."""
        self._include_agent = include_agent
        self.entries.append(entry)
        self.title = escape(format_work_group_summary(self.entries))
        self._body_static.update(self._render_body())


@dataclass
class LiveScanConfig:
    """Configuration handed from ``synapse scan --tui`` into ``SynapseTUIApp``."""

    raw_targets: list[str]
    run_dir: Path
    run_id: str
    role: RoleType = "CORE"
    single_agent: bool = False
    scan_mode: str = "default"
    skills: list[str] = field(default_factory=list)
    instruction: str | None = None
    model: str | None = None
    scope_mode: str = "auto"
    diff_base: str | None = None
    max_turns: int = 500
    max_agents: int | None = None
    max_concurrency: int | None = None
    no_dedupe: bool = False
    auto_remediate: bool = False
    auto_pr: bool = False
    draft_pr: bool = False
    max_gate_retries: int | None = None
    resume: bool = False
    settings: Settings | None = None
    provider: ModelProvider | None = None
    session_provisioner: Callable[..., Awaitable[dict[str, Any]]] | None = None
    session_cleaner: Callable[[str], Awaitable[None]] | None = None


class SynapseCommandProvider(Provider):
    """Fuzzy ``Ctrl+P`` Command Palette integration for SYNAPSE TUI actions."""

    async def discover(self) -> Hits:
        """Yield default command palette suggestions when opened empty."""
        app = self.app
        if not isinstance(app, SynapseTUIApp):
            return
        for title, fn, help_txt in app.palette_commands():
            yield Hit(1.0, title, fn, help=help_txt)

    async def search(self, query: str) -> Hits:
        """Yield fuzzy-matched SYNAPSE TUI commands."""
        matcher = self.matcher(query)
        app = self.app
        if not isinstance(app, SynapseTUIApp):
            return
        for title, fn, help_txt in app.palette_commands():
            score = matcher.match(title)
            if score > 0:
                yield Hit(score, matcher.highlight(title), fn, help=help_txt)


class SynapseTUIApp(App[int]):
    """Elite split-pane Textual TUI for live scans, steering, remediation, and replay."""

    TITLE = "SYNAPSE"
    COMMANDS = App.COMMANDS | {SynapseCommandProvider}

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("b", "toggle_sidebar", "Sidebar"),
        Binding("v", "toggle_verbose", "Verbose"),
        Binding("r", "remediate_selected", "Remediate"),
        Binding("p", "pr_selected", "GitHub PR"),
        Binding("slash", "focus_steer", "Steer"),
        Binding("escape", "focus_tree", "Focus Tree", show=False),
        Binding("ctrl+t", "cycle_theme", "Theme"),
        Binding("1", "select_tab('tab-findings')", "Findings"),
        Binding("2", "select_tab('tab-threat')", "Threat"),
        Binding("3", "select_tab('tab-coverage')", "Coverage"),
        Binding("4", "select_tab('tab-caido')", "Caido"),
        Binding("5", "select_tab('tab-notes')", "Notes"),
        Binding("q", "request_quit", "Quit"),
    ]

    DEFAULT_CSS = """
    Screen {
        background: $background;
        color: $foreground;
        layout: vertical;
    }
    #top-bar {
        height: 5;
        padding: 0 1;
        border-bottom: solid #242D40;
        background: $background;
    }
    #brand-wordmark {
        width: auto;
        height: 4;
        margin-right: 2;
    }
    #top-meta {
        width: 1fr;
        height: 4;
        content-align: left middle;
    }
    #body-split {
        height: 1fr;
        padding: 0 1;
    }
    #sidebar {
        width: 38%;
        min-width: 30;
        height: 1fr;
        margin-right: 1;
    }
    #sidebar.hidden {
        display: none;
    }
    #agents-card {
        height: 43%;
        background: $surface;
        border: round #242D40;
        border-title-color: #94A3B8;
        padding: 0 1;
        margin-bottom: 1;
    }
    #drawer-card {
        height: 57%;
        background: $surface;
        border: round #242D40;
        padding: 0 1;
    }
    #drawer-tabs {
        height: 1fr;
    }
    #trace-card {
        width: 1fr;
        height: 1fr;
        background: $surface;
        border: round #242D40;
        border-title-color: #94A3B8;
        padding: 0 1;
    }
    #skills-strip {
        height: auto;
        max-height: 2;
        padding: 0 1;
        margin-bottom: 1;
        color: #94A3B8;
        border-bottom: solid #1E293B;
    }
    #trace-scroll {
        height: 1fr;
    }
    #trace-items {
        height: auto;
    }
    .trace-card {
        margin-bottom: 1;
        padding: 0 1;
        background: #141A28;
        border-left: thick #334155;
    }
    .trace-thinking {
        background: transparent;
        border-left: solid #475569;
        color: #94A3B8;
        margin-bottom: 0;
        padding: 0 1;
    }
    .trace-assistant {
        background: transparent;
        border-left: none;
        padding: 0 1;
        margin-bottom: 1;
    }
    .trace-work-group {
        margin-bottom: 1;
        padding: 0;
        background: #0F1522;
        border-left: solid #334155;
    }
    .work-group-body {
        width: 1fr;
        color: #CBD5E1;
        padding: 0 1;
    }
    .trace-egress_blocked {
        background: #2A1215;
        border-left: thick #EF4444;
    }
    .trace-caido {
        background: #0D202D;
        border-left: thick #38BDF8;
    }
    .trace-finding {
        background: #281319;
        border-left: thick #EF4444;
    }
    .trace-finding_deleted {
        background: #231D12;
        border-left: thick #F59E0B;
    }
    .trace-gate_verdict {
        background: #0E261E;
        border-left: thick #34D399;
    }
    .trace-pr_status {
        background: #141C32;
        border-left: thick #818CF8;
    }
    .trace-operator {
        background: #102438;
        border-left: thick #38BDF8;
    }
    .trace-user_prompt {
        background: #291E0B;
        border-left: thick #F59E0B;
    }
    .trace-body {
        width: 1fr;
        color: #CBD5E1;
    }
    #live-preview {
        display: none;
        padding: 0 1;
        margin-bottom: 1;
        background: #101624;
        border-left: thick #38BDF8;
        color: #94A3B8;
    }
    #live-preview.active {
        display: block;
    }
    #user-prompt-banner {
        display: none;
        margin: 0 1;
        padding: 0 1;
        background: #1B160C;
        border: round #F59E0B;
        color: #FDE68A;
        height: auto;
    }
    #user-prompt-banner.active {
        display: block;
    }
    #steer-input {
        margin: 0 1;
        border: round #242D40;
        background: #0F141F;
    }
    #steer-input:focus {
        border: round #38BDF8;
    }
    #telemetry-bar {
        height: 1;
        padding: 0 2;
        background: #0E131D;
        color: #94A3B8;
    }
    DataTable {
        height: 1fr;
    }
    """

    def __init__(
        self,
        *,
        run_dir: Path | None = None,
        live_scan_config: LiveScanConfig | None = None,
        verbose: bool = False,
        theme_name: str = "synapse-obsidian",
        animate_banner: bool = True,
    ) -> None:
        super().__init__()
        self.run_dir = live_scan_config.run_dir if live_scan_config else run_dir
        self.live_scan_config = live_scan_config
        self.verbose_mode = verbose
        self._initial_theme = (
            theme_name if theme_name in AVAILABLE_THEMES else "synapse-obsidian"
        )
        self._animate_banner = animate_banner

        initial_run_id = (
            live_scan_config.run_id
            if live_scan_config is not None
            else (self.run_dir.name if self.run_dir is not None else "welcome")
        )
        self.state_store = TUIStateStore(run_id=initial_run_id)
        self.live_handle: LiveMissionHandle | None = None
        self.live_bus: MissionEventBus | None = None
        self._warm_session_bundle: dict[str, Any] | None = None
        self._warm_session_id: str | None = None
        self._ephemeral_session_ids: set[str] = set()
        self._remediation_lock = asyncio.Lock()
        self._remediation_queue: list[tuple[str, bool, bool]] = []
        self._active_remediation_id: str | None = None
        self._remediation_worker_active = False
        self._mission_active = live_scan_config is not None
        self._remediating = False
        self._cleaning_up = False
        self._ui_timers: list[Timer] = []
        self._mounted_trace_widgets: deque[Widget] = deque()
        self._tail_offset = 0
        self._spinner_step = 0
        self._selected_agent_id: str | None = None
        self._user_selected_agent = False
        self._selected_report_id: str | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="top-bar"):
            yield SynapseWordmark(compact=True, animate=self._animate_banner, id="brand-wordmark")
            yield Static("initializing...", id="top-meta")
        with Horizontal(id="body-split"):
            with Vertical(id="sidebar"):
                with Vertical(id="agents-card"):
                    yield Tree("All Agents", id="agent-tree")
                with (
                    Vertical(id="drawer-card"),
                    TabbedContent(initial="tab-findings", id="drawer-tabs"),
                ):
                    with TabPane("Findings", id="tab-findings"):
                        yield DataTable(id="findings-table", cursor_type="row")
                    with TabPane("Threat", id="tab-threat"), VerticalScroll():
                        yield Markdown("No threat model saved yet.", id="threat-md")
                    with TabPane("Coverage", id="tab-coverage"):
                        yield DataTable(id="coverage-table", cursor_type="row")
                    with TabPane("Caido", id="tab-caido"):
                        yield DataTable(id="caido-table", cursor_type="row")
                    with TabPane("Notes", id="tab-notes"), VerticalScroll():
                        yield Markdown("No shared notes recorded.", id="notes-md")
            with Vertical(id="trace-card"):
                yield Static("", id="skills-strip")
                with VerticalScroll(id="trace-scroll"):
                    yield Vertical(id="trace-items")
                    yield Static("", id="live-preview")
        yield Static("", id="user-prompt-banner", markup=False)
        yield Input(
            placeholder=(
                "\u276f Steer selected agent or type /help  /steer  /remediate  /pr  "
                "/threat-model  /coverage"
            ),
            id="steer-input",
        )
        yield Static("SYNAPSE ready", id="telemetry-bar", markup=False)
        yield Footer()

    def palette_commands(self) -> list[tuple[str, Callable[[], Any], str]]:
        """Return commands exposed via ``Ctrl+P`` Command Palette."""
        return [
            ("Remediate Finding (MEND <-> GATE)", self.action_remediate_selected, "r"),
            ("Publish Per-Exploit GitHub PR", self.action_pr_selected, "p"),
            ("Inspect Selected Finding Diff", self.action_inspect_selected_finding, "Enter"),
            ("Steer Selected Agent", self.action_focus_steer, "/"),
            ("Inspect Findings Table", lambda: self.action_select_tab("tab-findings"), "1"),
            ("Inspect Threat Model Blackboard", lambda: self.action_select_tab("tab-threat"), "2"),
            ("Inspect Coverage Ledger", lambda: self.action_select_tab("tab-coverage"), "3"),
            ("Inspect Caido HTTP Proxy Traffic", lambda: self.action_select_tab("tab-caido"), "4"),
            ("Inspect Shared Notes & Todos", lambda: self.action_select_tab("tab-notes"), "5"),
            ("Toggle Collapsible Sidebar", self.action_toggle_sidebar, "b"),
            ("Toggle Expanded Tool & Thinking Blocks", self.action_toggle_verbose, "v"),
            ("Switch Color Theme", self.action_cycle_theme, "Ctrl+T"),
        ]

    def on_mount(self) -> None:
        """Initialize themes, table columns, timers, and launch live/replay workflows."""
        self.register_theme(SYNAPSE_OBSIDIAN_THEME)
        self.theme = self._initial_theme

        self.query_one("#agents-card", Vertical).border_title = "AGENTS"
        self.query_one("#trace-card", Vertical).border_title = "TRACE \u00b7 Viewing All Agents"

        findings_tbl = self.query_one("#findings-table", DataTable)
        findings_tbl.add_columns("ID", "Sev", "Title", "GATE", "PR")
        self.query_one("#coverage-table", DataTable).add_columns(
            "ID", "Outcome", "Surface", "Finding"
        )
        self.query_one("#caido-table", DataTable).add_columns(
            "ID", "Method", "Path", "Status", "Source"
        )

        self._ui_timers.append(self.set_interval(0.1, self._tick_live_preview))
        self._ui_timers.append(self.set_interval(2.0, self._tick_blackboards))

        if self.live_scan_config is not None:
            self._launch_live_scan_worker()
        elif self.run_dir is not None and self.run_dir.exists():
            self._hydrate_initial_run_dir()
            if self.state_store.status in ("running", "starting", "queued"):
                self._ui_timers.append(self.set_interval(0.5, self._poll_tail_events))
        else:
            hero = render_dot_matrix_wordmark("SYNAPSE", phase=0, compact=False)
            self.state_store.append_local_note(
                "SYNAPSE Ready",
                f"{hero.plain}\nRun `synapse scan <target> --tui` or `synapse tui <run_id>`.",
                kind="mission",
            )
            self._rebuild_filtered_trace()
        self._refresh_header_and_telemetry()
        self.query_one("#agent-tree", Tree).focus()

    def _hydrate_initial_run_dir(self) -> None:
        assert self.run_dir is not None
        self.state_store.hydrate_from_run_dir(self.run_dir)
        if not self._user_selected_agent and "core-root" in self.state_store.agents:
            self._selected_agent_id = "core-root"
        events_path = self.run_dir / "events.jsonl"
        if events_path.is_file():
            self._tail_offset = events_path.stat().st_size
        self._sync_all_views()
        self._refresh_blackboard_views_sync()

    def _poll_tail_events(self) -> None:
        if self._cleaning_up or not self.is_running:
            return
        if self.run_dir is None or self.live_scan_config is not None:
            return
        events_path = self.run_dir / "events.jsonl"
        if not events_path.is_file():
            return
        size = events_path.stat().st_size
        if size <= self._tail_offset:
            return
        with events_path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self._tail_offset)
            chunk = fh.read()
            self._tail_offset = fh.tell()
        for raw_line in chunk.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except ValueError:
                continue
            if isinstance(parsed, dict) and "id" in parsed and "type" in parsed:
                self._ingest_and_mount(MissionEvent.from_dict(parsed))

    @staticmethod
    async def _prepare_tui_scan_inputs(
        cfg_spec: LiveScanConfig,
        cfg: Settings,
        run_id: str,
        run_dir: Path,
    ) -> tuple[
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        bool,
        bool,
        str | None,
    ]:
        if cfg_spec.resume:
            prior = ReportState.from_run_dir(run_dir)
            re_sources, re_mounts = await remount_sources_for_cold_run(
                prior.workspace_mounts,
                temp_session_id=run_id,
                cfg=cfg,
            )
            scope_targets = list(prior.targets)
            is_wb = any(t.get("type") == "local_code" for t in scope_targets) or bool(re_sources)
            return scope_targets, re_mounts, re_sources, is_wb, bool(cfg_spec.diff_base), None

        prepared = await prepare_mission_targets(
            cfg_spec.raw_targets,
            cfg=cfg,
            scope_mode=cfg_spec.scope_mode,
            diff_base=cfg_spec.diff_base,
            run_id=run_id,
        )
        return (
            list(prepared.scope_targets),
            list(prepared.persisted_mounts),
            list(prepared.local_sources),
            prepared.is_whitebox,
            prepared.is_diff_scoped,
            prepared.diff_text,
        )

    async def _maybe_auto_remediate_tui(
        self,
        cfg_spec: LiveScanConfig,
        cfg: Settings,
        run_dir: Path,
    ) -> None:
        listed = ReportState.from_run_dir(run_dir).list_findings()
        ids = [str(f["report_id"]) for f in listed]
        if ids:
            await self._execute_remediation_ids(
                ids,
                auto_pr=bool(cfg_spec.auto_pr or cfg.remediation.auto_pr),
                draft_pr=cfg_spec.draft_pr,
            )

    def _init_tui_mission_handle(
        self,
        cfg_spec: LiveScanConfig,
    ) -> tuple[Settings, Path, str, MissionEventBus, TokenCostLedger, LiveMissionHandle]:
        cfg = cfg_spec.settings or load_settings()
        if cfg_spec.model:
            cfg = cfg.model_copy(
                update={"llm": cfg.llm.model_copy(update={"model": cfg_spec.model})}
            )
        run_dir = cfg_spec.run_dir
        run_dir.mkdir(parents=True, exist_ok=True)
        run_id = cfg_spec.run_id
        bus = MissionEventBus(run_dir, run_id=run_id)
        ledger = TokenCostLedger(cfg.llm)
        if cfg_spec.resume:
            ledger.hydrate(summarize_request_log(run_dir))
        handle = LiveMissionHandle(
            run_id=run_id,
            run_dir=run_dir,
            event_bus=bus,
            ledger=ledger,
            status="starting",
            scan_mode=cfg_spec.scan_mode,
            role=cfg_spec.role,
            model_name=(cfg_spec.model or cfg.llm.model_for_role(cfg_spec.role)),
        )
        self.live_bus = bus
        self.live_handle = handle
        self._consume_bus_worker(bus)
        return cfg, run_dir, run_id, bus, ledger, handle

    @work(group="mission", exclusive=True)
    async def _launch_live_scan_worker(self) -> None:
        cfg_spec = self.live_scan_config
        assert cfg_spec is not None
        cfg, run_dir, run_id, bus, ledger, handle = self._init_tui_mission_handle(cfg_spec)

        provisioner = cfg_spec.session_provisioner or session_manager.create_or_reuse
        try:
            (
                scope_targets,
                persisted_mounts,
                local_sources,
                is_whitebox,
                is_diff_scoped,
                diff_scope_txt,
            ) = await self._prepare_tui_scan_inputs(cfg_spec, cfg, run_id, run_dir)
            handle.targets = scope_targets
            handle.workspace_mounts = persisted_mounts
            root_id = f"{cfg_spec.role.lower()}-root"
            root_name = "SYNAPSE Core" if cfg_spec.role == "CORE" else f"SYNAPSE {cfg_spec.role}"

            def _status_sink(msg: str) -> None:
                if not bus.is_closed:
                    bus.emit(
                        "mission_status",
                        agent_id=root_id,
                        agent_name=root_name,
                        role=cfg_spec.role,
                        data={"status": "provisioning", "message": msg},
                    )

            self._warm_session_id = run_id
            session_bundle = await provisioner(
                run_id,
                image=cfg.runtime.image,
                local_sources=local_sources,
                status_sink=_status_sink,
                settings=cfg,
                targets=scope_targets,
                run_dir=run_dir,
            )
            self._warm_session_bundle = session_bundle
            if session_bundle.get("host_caido_url"):
                url = str(session_bundle["host_caido_url"])
                handle.caido_url = url
                self.state_store.caido_url = url

            scan_res = await run_synapse_scan(
                targets=scope_targets,
                run_dir=run_dir,
                run_id=run_id,
                workspace_mounts=persisted_mounts,
                instruction=cfg_spec.instruction,
                role=cfg_spec.role,
                single_agent=cfg_spec.single_agent,
                scan_mode=cfg_spec.scan_mode,
                skills=cfg_spec.skills,
                is_whitebox=is_whitebox,
                is_diff_scoped=is_diff_scoped,
                diff_scope=diff_scope_txt,
                model_name=cfg_spec.model,
                max_turns=cfg_spec.max_turns,
                max_agents=cfg_spec.max_agents,
                max_concurrency=cfg_spec.max_concurrency,
                disable_dedupe=cfg_spec.no_dedupe,
                interactive=True,
                settings=cfg,
                event_bus=bus,
                session_bundle=session_bundle,
                caido_client=session_bundle.get("caido_client"),
                provider=cfg_spec.provider,
                ledger=ledger,
                mission_handle=handle,
                resume=cfg_spec.resume,
            )
            if (
                (cfg_spec.auto_remediate or cfg.remediation.auto_remediate)
                and scan_res.status == "completed"
                and scan_res.findings_count > 0
            ):
                await self._maybe_auto_remediate_tui(cfg_spec, cfg, run_dir)
        except asyncio.CancelledError:
            self.state_store.status = "stopped"
            raise
        except Exception as exc:  # noqa: BLE001
            self.state_store.status = "failed"
            entry = self.state_store.append_local_note(
                "Mission Error",
                f"{type(exc).__name__}: {exc}",
                kind="finding",
            )
            self._mount_entry_if_visible(entry)
        finally:
            self._mission_active = False
            handle.cancel_pending_prompt()
            self._refresh_header_and_telemetry()

    @work(group="events", exclusive=True)
    async def _consume_bus_worker(self, bus: MissionEventBus) -> None:
        async for event in bus.subscribe(since_id=self.state_store.last_event_id):
            self._ingest_and_mount(event)
        for entry in self.state_store.flush_all():
            self._mount_entry_if_visible(entry)
        self._refresh_header_and_telemetry()

    def _ingest_and_mount(self, event: MissionEvent) -> None:
        new_entries = self.state_store.ingest_event(event)
        for entry in new_entries:
            self._mount_entry_if_visible(entry)
        if self.state_store.tree_dirty:
            self._rebuild_agent_tree()
            self.state_store.tree_dirty = False
        if self.state_store.findings_dirty:
            self._rebuild_findings_table()
            self.state_store.findings_dirty = False
        if self.state_store.caido_dirty:
            self._rebuild_caido_table()
            self.state_store.caido_dirty = False
        if new_entries or event.type not in ("assistant_delta", "reasoning_delta"):
            self._update_user_prompt_banner()
            self._refresh_header_and_telemetry()

    def _sync_all_views(self) -> None:
        self._rebuild_agent_tree()
        self._rebuild_findings_table()
        self._rebuild_caido_table()
        self._update_trace_header_and_skills()
        self._rebuild_filtered_trace()
        self._update_user_prompt_banner()
        self._refresh_header_and_telemetry()

    def _entry_matches_filter(self, entry: TraceEntry) -> bool:
        return entry_matches_agent_filter(entry, self._selected_agent_id)

    def _update_trace_header_and_skills(self) -> None:
        trace_card = self._main_widget("#trace-card", Vertical)
        strip = self._main_widget("#skills-strip", Static)
        aid = self._selected_agent_id
        rec = self.state_store.agents.get(aid) if aid else None
        if rec is not None:
            if trace_card is not None:
                trace_card.border_title = escape(f"{rec.role} \u00b7 {rec.name}")
            if strip is not None:
                txt = Text()
                txt.append(f"Skills ({len(rec.skills)}): ", style="bold #94A3B8")
                if rec.skills:
                    for idx, sk in enumerate(rec.skills):
                        if idx:
                            txt.append("  ")
                        txt.append(f" {sk} ", style="#38BDF8 on #1E293B")
                else:
                    txt.append("none loaded yet", style="dim #64748B")
                strip.update(txt)
        else:
            if trace_card is not None:
                label = aid if aid else "Viewing All Agents"
                trace_card.border_title = escape(f"TRACE \u00b7 {label}")
            if strip is not None:
                strip.update(
                    Text(
                        "All Agents \u00b7 select an agent in AGENTS for chat & skills",
                        style="dim #64748B",
                    )
                )

    def _build_trace_widget(self, entry: TraceEntry) -> Widget:
        include_agent = self._selected_agent_id is None
        if entry.kind in _WORK_KINDS:
            return _WorkGroupCollapsible(
                [entry],
                collapsed=not self.verbose_mode,
                include_agent=include_agent,
            )
        if entry.kind == "thinking":
            txt = Text()
            if include_agent and entry.role and entry.role != "mission":
                txt.append_text(format_role_pill(entry.role))
                txt.append(f" {entry.agent_name or entry.agent_id} ", style="bold #94A3B8")
            txt.append((entry.body or entry.title).strip(), style="italic #94A3B8")
            return Static(txt, classes="trace-card trace-thinking")
        if entry.kind == "assistant":
            txt = Text()
            if include_agent and entry.role and entry.role != "mission":
                txt.append_text(format_role_pill(entry.role))
                txt.append(f" {entry.agent_name or entry.agent_id}\n", style="bold #E2E8F0")
            txt.append((entry.body or entry.title).strip(), style="#F8FAFC")
            return Static(txt, classes="trace-card trace-assistant")
        if entry.collapsible:
            title = entry.title
            if entry.role and entry.role != "mission":
                agent_label = entry.agent_name or entry.agent_id
                title = f"[{entry.role} \u00b7 {agent_label}] {entry.title}"
            body_txt = Text(entry.body, style="#CBD5E1")
            return Collapsible(
                Static(body_txt, classes="trace-body"),
                title=escape(title),
                collapsed=not self.verbose_mode,
                classes=f"trace-card trace-{entry.kind}",
            )
        txt = Text()
        if entry.role and entry.role != "mission":
            txt.append_text(format_role_pill(entry.role))
            txt.append(" ")
        txt.append(entry.title, style="bold #F8FAFC")
        if entry.body and entry.body != entry.title:
            txt.append(f"\n{entry.body}", style="#CBD5E1")
        return Static(txt, classes=f"trace-card trace-{entry.kind}")

    def _main_widget(self, selector: str, expect_type: type[_NodeT]) -> _NodeT | None:
        """Query a widget on the root dashboard screen safely while modals open or close."""
        if self._cleaning_up or not self.is_running or not self.screen_stack:
            return None
        try:
            return self.screen_stack[0].query_one(selector, expect_type)
        except NoMatches:
            return None

    def _mount_entry_if_visible(self, entry: TraceEntry) -> None:
        if not self._entry_matches_filter(entry):
            return
        container = self._main_widget("#trace-items", Vertical)
        if container is None:
            return
        include_agent = self._selected_agent_id is None
        if (
            entry.kind in _WORK_KINDS
            and self._mounted_trace_widgets
            and isinstance(self._mounted_trace_widgets[-1], _WorkGroupCollapsible)
            and len(self._mounted_trace_widgets[-1].entries) < _MAX_WORK_GROUP_ITEMS
        ):
            self._mounted_trace_widgets[-1].append_entry(entry, include_agent=include_agent)
        else:
            widget = self._build_trace_widget(entry)
            container.mount(widget)
            self._mounted_trace_widgets.append(widget)
            while len(self._mounted_trace_widgets) > MAX_MOUNTED_BLOCKS:
                self._mounted_trace_widgets.popleft().remove()
        scroll = self._main_widget("#trace-scroll", VerticalScroll)
        if scroll is not None:
            scroll.scroll_end(animate=False)

    def _rebuild_filtered_trace(self) -> None:
        container = self._main_widget("#trace-items", Vertical)
        if container is None:
            return
        entries = self.state_store.entries_for_filter(
            self._selected_agent_id,
            limit=MAX_MOUNTED_BLOCKS,
        )
        include_agent = self._selected_agent_id is None
        widgets: list[Widget] = []
        work_batch: list[TraceEntry] = []

        def _flush_work_batch() -> None:
            if not work_batch:
                return
            widgets.append(
                _WorkGroupCollapsible(
                    work_batch,
                    collapsed=not self.verbose_mode,
                    include_agent=include_agent,
                )
            )
            work_batch.clear()

        for item in entries:
            if item.kind in _WORK_KINDS:
                work_batch.append(item)
                if len(work_batch) >= _MAX_WORK_GROUP_ITEMS:
                    _flush_work_batch()
            else:
                _flush_work_batch()
                widgets.append(self._build_trace_widget(item))
        _flush_work_batch()

        with self.batch_update():
            container.remove_children()
            self._mounted_trace_widgets.clear()
            if widgets:
                container.mount_all(widgets)
                self._mounted_trace_widgets.extend(widgets)
        scroll = self._main_widget("#trace-scroll", VerticalScroll)
        if scroll is not None:
            scroll.scroll_end(animate=False)

    @staticmethod
    def _format_agent_label(rec: AgentRecord) -> Text:
        status_key = rec.status.lower()
        glyph, color = _STATUS_GLYPHS.get(status_key, ("\u25cb", "#94A3B8"))
        lbl = Text()
        lbl.append_text(format_role_pill(rec.role))
        name_style = "dim #94A3B8" if status_key == "stopped" else "bold #E2E8F0"
        lbl.append(f" {rec.name} ", style=name_style)
        lbl.append(glyph, style=f"bold {color}")
        if status_key == "stopped":
            lbl.append(" stopped", style="dim #94A3B8")
        if rec.skills:
            lbl.append(f" ({len(rec.skills)}sk)", style="dim #94A3B8")
        if rec.gate_verdict:
            v_col = "#34D399" if rec.gate_verdict == "APPROVE" else "#EF4444"
            lbl.append(f" [{rec.gate_verdict}]", style=f"bold {v_col}")
        return lbl

    def _rebuild_agent_tree(self) -> None:
        tree = self._main_widget("#agent-tree", Tree)
        if tree is None:
            return
        agents = self.state_store.agents
        auto_switched = False
        if (
            not self._user_selected_agent
            and self._selected_agent_id is None
            and "core-root" in agents
        ):
            self._selected_agent_id = "core-root"
            auto_switched = True
        with self.batch_update():
            tree.clear()
            tree.root.label = f"All Agents ({len(agents)})"
            tree.root.data = "all"
            node_map: dict[str, TreeNode[Any]] = {}
            ordered = [agents[aid] for aid in self.state_store.agent_order if aid in agents]
            for rec in ordered:
                parent_node = (
                    node_map.get(rec.parent_id, tree.root) if rec.parent_id else tree.root
                )
                node_map[rec.agent_id] = parent_node.add(
                    self._format_agent_label(rec),
                    data=rec.agent_id,
                    expand=True,
                )
            tree.root.expand()
        self._update_trace_header_and_skills()
        if auto_switched:
            self._rebuild_filtered_trace()

    def _rebuild_findings_table(self) -> None:
        table = self._main_widget("#findings-table", DataTable)
        if table is None:
            return
        sorted_items = self.state_store.sorted_findings()
        with self.batch_update():
            table.clear(columns=False)
            for item in sorted_items:
                rid = str(item.get("report_id") or "")
                sev = str(item.get("severity") or "info").upper()[:4]
                title = _safe_markup_text(item.get("title"), max_len=36)
                verdict = self.state_store.gate_verdicts.get(rid)
                gate_txt = (
                    "\u2713"
                    if item.get("gate_approved")
                    else (str(verdict.get("decision") or "-") if verdict else "-")
                )
                pr = self.state_store.pr_records.get(rid)
                pr_txt = str(pr.get("status") or "-") if pr else "-"
                table.add_row(
                    _safe_markup_text(rid),
                    _safe_markup_text(sev),
                    title,
                    _safe_markup_text(gate_txt),
                    _safe_markup_text(pr_txt),
                    key=rid,
                )
        if not self._selected_report_id and sorted_items:
            self._selected_report_id = str(sorted_items[0].get("report_id") or "") or None

    def _rebuild_caido_table(self) -> None:
        table = self._main_widget("#caido-table", DataTable)
        if table is None:
            return
        combined: list[CaidoRow] = list(self.state_store.live_caido_rows) + list(
            self.state_store.caido_rows
        )
        seen: set[str] = set()
        with self.batch_update():
            table.clear(columns=False)
            for row in combined[-80:]:
                dedupe_key = f"{row.request_id}:{row.method}:{row.path}"
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                table.add_row(
                    _safe_markup_text(row.request_id),
                    _safe_markup_text(row.method),
                    _safe_markup_text(row.path, max_len=42),
                    _safe_markup_text(row.status_code),
                    _safe_markup_text(row.source),
                )

    def _update_user_prompt_banner(self) -> None:
        banner = self._main_widget("#user-prompt-banner", Static)
        if banner is None:
            return
        pending = self.state_store.pending_user_prompt
        if self.live_handle is not None and self.live_handle.pending_user_prompt is not None:
            pending = self.live_handle.pending_user_prompt.to_dict()
        if pending is None:
            banner.remove_class("active")
            banner.update("")
            return
        agent_lbl = str(pending.get("agent_name") or pending.get("agent_id") or "Agent")
        role_lbl = str(pending.get("role") or "BREACH")
        prompt_txt = str(pending.get("prompt") or "")
        reason_txt = str(pending.get("reason") or "").strip()
        msg = f"\u26a1 INPUT REQUESTED \u00b7 [{role_lbl}] {agent_lbl}\n{prompt_txt}"
        if reason_txt:
            msg += f"\nReason: {reason_txt}"
        banner.update(msg)
        banner.add_class("active")

    def _tick_live_preview(self) -> None:
        if self._cleaning_up or not self.is_running:
            return
        self._refresh_header_and_telemetry()
        preview_widget = self._main_widget("#live-preview", Static)
        if preview_widget is None:
            return
        preview = self.state_store.live_preview_snapshot(self._selected_agent_id)
        if preview is None:
            if preview_widget.has_class("active"):
                preview_widget.remove_class("active")
                preview_widget.update("")
            self.state_store.live_dirty = False
            return
        self._spinner_step = (self._spinner_step + 1) % len(_BRAILLE_FRAMES)
        spinner = _BRAILLE_FRAMES[self._spinner_step]
        role, agent_lbl, tail = preview
        txt = Text()
        txt.append(f"{spinner} ", style="bold #38BDF8")
        txt.append_text(format_role_pill(role))
        txt.append(f" {agent_lbl}: ", style="bold #E2E8F0")
        txt.append(tail, style="italic #94A3B8")
        preview_widget.update(txt)
        preview_widget.add_class("active")
        self.state_store.live_dirty = False

    def _tick_blackboards(self) -> None:
        if self._cleaning_up or not self.is_running:
            return
        self._refresh_blackboard_views_sync()
        if (
            self._warm_session_bundle is not None
            and hasattr(self._warm_session_bundle.get("caido_client"), "peek")
        ):
            self._refresh_live_caido_worker()

    def _refresh_blackboard_views_sync(self) -> None:
        if self._cleaning_up or not self.is_running:
            return
        if self.run_dir is None or not self.run_dir.exists():
            return
        handle = self.live_handle
        tm = (
            handle.threat_model_store
            if handle and handle.threat_model_store
            else ThreatModelStore(self.run_dir)
        )
        cov = (
            handle.coverage_store
            if handle and handle.coverage_store
            else CoverageStore(self.run_dir)
        )
        notes = handle.notes_store if handle and handle.notes_store else NotesStore(self.run_dir)
        todos = handle.todos_store if handle and handle.todos_store else TodosStore(self.run_dir)

        models = tm.all_models()
        if models:
            tm_parts: list[str] = []
            for tgt, entry in models.items():
                tm_parts.append(f"## {tgt}\n\n{entry.get('content', '')}\n")
                tm_parts.extend(
                    f"> **Amendment ({amend.get('author_agent_name', 'Agent')}):** "
                    f"{amend.get('addendum', '')}\n"
                    for amend in entry.get("amendments") or []
                )
            threat_md = self._main_widget("#threat-md", Markdown)
            if threat_md is not None:
                threat_md.update("\n".join(tm_parts))

        cov_entries = cov.list_entries()
        cov_table = self._main_widget("#coverage-table", DataTable)
        if cov_table is not None:
            with self.batch_update():
                cov_table.clear(columns=False)
                for item in cov_entries:
                    cov_table.add_row(
                        _safe_markup_text(item.get("coverage_id")),
                        _safe_markup_text(item.get("outcome")),
                        _safe_markup_text(item.get("surface"), max_len=36),
                        _safe_markup_text(item.get("report_id") or "-"),
                    )

        notes_list = notes.list_notes()
        todos_list = todos.list_todos(agent_id="", include_all_agents=True)
        note_sections = [
            f"### {n.get('title', 'Note')} (`{n.get('category', 'general')}`)\n\n"
            f"{n.get('content', '')}\n"
            for n in notes_list
        ]
        if todos_list:
            note_sections.append("### Todos\n")
            note_sections.extend(
                f"- [{t.get('status', 'pending')}] **{t.get('title', '')}**"
                for t in todos_list
            )
        if note_sections:
            notes_md = self._main_widget("#notes-md", Markdown)
            if notes_md is not None:
                notes_md.update("\n".join(note_sections))

    @work(group="caido-poll", exclusive=True)
    async def _refresh_live_caido_worker(self) -> None:
        handle_caido = (
            self._warm_session_bundle.get("caido_client")
            if self._warm_session_bundle is not None
            else None
        )
        if handle_caido is None or not hasattr(handle_caido, "peek"):
            return
        client = handle_caido.peek()
        if client is None:
            return
        try:
            conn = await serialized_caido_call(
                client,
                lambda c: list_requests_with_client(c, first=30),
            )
        except Exception:  # noqa: BLE001
            return
        rows: list[CaidoRow] = []
        for edge in getattr(conn, "edges", ()) or ():
            node = getattr(edge, "node", None)
            if node is None:
                continue
            req = getattr(node, "request", None) or node
            resp = getattr(node, "response", None)
            code = str(getattr(resp, "status_code", "-") or "-") if resp is not None else "-"
            created_at = getattr(req, "created_at", None)
            ts_str = (
                created_at.isoformat()
                if created_at is not None and hasattr(created_at, "isoformat")
                else str(created_at or "")
            )
            rows.append(
                CaidoRow(
                    request_id=str(getattr(req, "id", "-")),
                    method=str(getattr(req, "method", "GET")),
                    path=str(getattr(req, "path", "/")),
                    status_code=code,
                    source="caido-live",
                    timestamp=ts_str,
                )
            )
        self.state_store.live_caido_rows = rows
        self._rebuild_caido_table()

    def _current_telemetry(self) -> tuple[int, int, int, float, bool, str, str]:
        if self.live_handle is not None:
            snap = self.live_handle.ledger.snapshot()
            caido_u = self.live_handle.resolve_caido_url() or self.state_store.caido_url or "-"
            model = self.live_handle.model_name or self.state_store.model_name or "-"
            return (
                snap.input_tokens,
                snap.cached_input_tokens,
                snap.output_tokens,
                snap.total_cost_usd,
                snap.has_estimated_cost,
                model,
                caido_u,
            )
        dl = self.state_store.disk_ledger
        return (
            dl.input_tokens if dl else 0,
            dl.cached_input_tokens if dl else 0,
            dl.output_tokens if dl else 0,
            dl.total_cost_usd if dl else 0.0,
            dl.has_estimated_cost if dl else False,
            self.state_store.model_name or "-",
            self.state_store.caido_url or "-",
        )

    def _refresh_header_and_telemetry(self) -> None:
        if self._cleaning_up or not self.is_running:
            return
        in_tok, cached_tok, out_tok, cost, has_est, model, caido_u = self._current_telemetry()
        cost_str = format_cost_usd(cost, has_estimated_cost=has_est)
        elapsed = int(max(0.0, time.monotonic() - self.state_store.started_monotonic))
        mm, ss = divmod(elapsed, 60)
        sev = self.state_store.severity_counts
        st_upper = self.state_store.status.upper()
        st_col = "#34D399" if st_upper in ("RUNNING", "COMPLETED") else "#F59E0B"

        top = Text()
        top.append("v0.1 \u00b7 autonomous security   ", style="dim #94A3B8")
        top.append(f"{self.state_store.run_id}   ", style="bold #E2E8F0")
        top.append(f" {st_upper} ", style=f"bold #0B0E14 on {st_col}")
        top.append(f"   model: {model}\n", style="#CBD5E1")
        top.append(f" C:{sev['critical']} ", style="bold #FFFFFF on #DC2626")
        top.append(" ")
        top.append(f" H:{sev['high']} ", style="bold #FFFFFF on #EA580C")
        top.append(" ")
        top.append(f" M:{sev['medium']} ", style="bold #0B0E14 on #F59E0B")
        top.append(" ")
        top.append(f" L:{sev['low']} ", style="bold #0B0E14 on #38BDF8")
        top.append(
            f"   Caido {caido_u}   |   {cost_str}   |   {mm:02d}:{ss:02d}",
            style="#94A3B8",
        )
        top_meta = self._main_widget("#top-meta", Static)
        if top_meta is not None:
            top_meta.update(top)

        active_cnt = sum(
            1
            for a in self.state_store.agents.values()
            if a.status in ("running", "waiting", "queued")
        )
        total_agents = len(self.state_store.agents)
        blk = self.state_store.egress_blocked_count
        blk_part = f"  |  Egress Blk:{blk}" if blk else ""
        tele = (
            f"Agents: {active_cnt}/{total_agents}  |  Findings: {len(self.state_store.findings)}"
            f"{blk_part}"
            f"  |  GATE Approved: {self.state_store.gate_approved_count}"
            f"  |  PRs: {self.state_store.pr_count}"
            f"  |  Tokens In:{in_tok} (Cache:{cached_tok}) Out:{out_tok}"
            f"  |  {cost_str}  |  Theme:{self.theme}"
        )
        telemetry_bar = self._main_widget("#telemetry-bar", Static)
        if telemetry_bar is not None:
            telemetry_bar.update(tele)

    def on_tree_node_selected(self, event: Tree.NodeSelected[Any]) -> None:
        """Filter the Main Trace Pane immediately when selecting an agent in the Tree."""
        selected = str(event.node.data or "all")
        self._user_selected_agent = True
        self._selected_agent_id = None if selected == "all" else selected
        self._update_trace_header_and_skills()
        self._rebuild_filtered_trace()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Track the currently highlighted finding row for ``r``/``p`` hotkeys."""
        if event.data_table.id == "findings-table" and event.row_key.value:
            self._selected_report_id = str(event.row_key.value)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Open the Finding Detail & Diff modal when pressing Enter/clicking a row."""
        if event.data_table.id == "findings-table" and event.row_key.value:
            self.open_finding_modal(str(event.row_key.value))

    def _resolve_target_finding_id(self, explicit_id: str | None = None) -> str | None:
        if explicit_id and explicit_id.strip():
            return explicit_id.strip()
        if self._selected_report_id and self._selected_report_id in self.state_store.findings:
            return self._selected_report_id
        sorted_items = self.state_store.sorted_findings()
        if sorted_items:
            return str(sorted_items[0].get("report_id") or "") or None
        return None

    def open_finding_modal(self, report_id: str) -> None:
        """Open ``FindingDetailModal`` for *report_id* with full PoC & verified diff."""
        finding = self.state_store.findings.get(report_id)
        if finding is None and self.run_dir is not None:
            with contextlib.suppress(Exception):
                finding = ReportState.from_run_dir(self.run_dir).get_finding(report_id)
        if finding is None:
            self._log_operator_notice("Findings", f"Finding {report_id!r} not found.")
            return
        self._selected_report_id = report_id
        patch_diff: str | None = None
        if self.run_dir is not None:
            patch_path = self.run_dir / "patches" / f"{report_id}.patch"
            if patch_path.is_file():
                patch_diff = patch_path.read_text(encoding="utf-8", errors="replace")
        modal = FindingDetailModal(
            finding=finding,
            gate_verdict=self.state_store.gate_verdicts.get(report_id),
            pr_record=self.state_store.pr_records.get(report_id),
            patch_diff=patch_diff,
        )
        self.push_screen(modal, lambda act: self._handle_finding_modal_result(report_id, act))

    def _handle_finding_modal_result(self, report_id: str, action: str | None) -> None:
        if action == "remediate":
            self._launch_remediation_worker([report_id])
        elif action == "publish_pr":
            self._launch_pr_worker(report_id, publish=True, draft=False)
        elif action == "draft_pr":
            self._launch_pr_worker(report_id, publish=True, draft=True)

    def _log_operator_notice(self, title: str, body: str, *, kind: str = "operator") -> None:
        entry = self.state_store.append_local_note(title, body, kind=kind)
        self._mount_entry_if_visible(entry)

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        """Handle plain-text operator steering or slash commands from the steering bar."""
        if event.input.id != "steer-input":
            return
        raw_text = event.value.strip()
        event.input.value = ""
        if not raw_text:
            return
        parsed = parse_slash_command(raw_text)
        if parsed.is_command:
            await self._dispatch_slash_command(parsed.name, parsed.args, parsed.raw_tail)
            return
        target = self._selected_agent_id or (
            self.live_handle.root_agent_id if self.live_handle else None
        )
        self._deliver_steering(target, raw_text)

    def _deliver_steering(self, target_agent_id: str | None, message: str) -> None:
        if self.live_handle is None or not self._mission_active:
            self._log_operator_notice(
                "Steering Unavailable",
                "No live mission running to receive steering messages.",
                kind="finding_deleted",
            )
            return
        try:
            outcome = self.live_handle.steer(target_agent_id, message)
        except (KeyError, ValueError) as exc:
            self._log_operator_notice("Steering Failed", str(exc), kind="finding")
            return
        self._update_user_prompt_banner()
        if self.live_bus is None:
            self._log_operator_notice(
                f"Operator -> {outcome['delivered_to']}",
                message,
            )

    def _handle_findings_slash(self, args: list[str]) -> None:
        if args:
            self.open_finding_modal(args[0])
            return
        self.action_select_tab("tab-findings")
        summary = [
            f"{f.get('report_id')} [{str(f.get('severity')).upper()}] {f.get('title')}"
            for f in self.state_store.sorted_findings()
        ]
        self._log_operator_notice("Findings", "\n".join(summary) or "No findings reported.")

    def _handle_remediate_slash(self, args: list[str]) -> None:
        if not args or args[0].lower() == "all":
            target_ids = [
                str(f.get("report_id"))
                for f in self.state_store.sorted_findings()
                if f.get("report_id")
            ]
        else:
            target_ids = [
                rid.strip() for part in args for rid in part.split(",") if rid.strip()
            ]
        if not target_ids:
            self._log_operator_notice("Remediate", "No findings available to remediate.")
            return
        self._launch_remediation_worker(target_ids)

    def _handle_pr_slash(self, args: list[str]) -> None:
        if not args:
            self._log_operator_notice(
                "Usage", "/pr <report_id> [--publish] [--draft] [--force-publish]"
            )
            return
        flags = set(args[1:])
        self._launch_pr_worker(
            args[0],
            publish="--publish" in flags,
            draft="--draft" in flags,
            force_publish="--force-publish" in flags,
        )

    def _handle_pause_slash(self) -> None:
        if self.live_handle is None:
            self._log_operator_notice("Pause", "No active live mission handle.")
            return
        try:
            st = self.live_handle.pause()
            self._log_operator_notice(
                "Paused",
                f"Mission paused (spent ${st['spent_usd']:.4f}). Use /resume to continue.",
            )
        except (RuntimeError, ValueError) as exc:
            self._log_operator_notice("Pause Failed", str(exc), kind="finding")

    def _handle_resume_slash(self, args: list[str]) -> None:
        if self.live_handle is None:
            self._log_operator_notice("Resume", "No active live mission handle.")
            return
        new_budget: float | None = None
        if args:
            try:
                new_budget = float(args[0].lstrip("$"))
            except ValueError:
                self._log_operator_notice("Usage", "/resume [new_budget_usd]", kind="finding")
                return
        try:
            st = self.live_handle.resume(max_budget_usd=new_budget)
            lim = (
                f"${st['max_budget_usd']:.2f}"
                if st["max_budget_usd"] is not None
                else "unlimited"
            )
            self._log_operator_notice("Resumed", f"Mission resumed (budget ceiling: {lim}).")
        except (RuntimeError, ValueError) as exc:
            self._log_operator_notice("Resume Failed", str(exc), kind="finding")

    def _handle_budget_slash(self, args: list[str]) -> None:
        if self.live_handle is None:
            self._log_operator_notice("Budget", "No active live mission handle.")
            return
        if not args:
            st = self.live_handle.budget_status()
            lim = (
                f"${st['max_budget_usd']:.2f}"
                if st["max_budget_usd"] is not None
                else "unlimited"
            )
            msg = (
                f"Spent ${st['spent_usd']:.4f} / {lim} "
                f"(policy={st['budget_policy']}, paused={st['paused']})"
            )
            self._log_operator_notice("Budget Status", msg)
            return
        try:
            amount = float(args[0].lstrip("$"))
            st = self.live_handle.set_budget(amount, auto_resume=True)
            self._log_operator_notice(
                "Budget Updated",
                f"Shared budget limit set to ${st['max_budget_usd']:.2f}.",
            )
        except (RuntimeError, ValueError) as exc:
            self._log_operator_notice("Budget Failed", str(exc), kind="finding")

    def _handle_steer_slash(self, args: list[str], raw_tail: str) -> None:
        if len(args) < 2:
            self._log_operator_notice("Usage", "/steer <agent_id> <message>")
            return
        msg_body = raw_tail.split(None, 1)[1].strip() if " " in raw_tail else ""
        self._deliver_steering(args[0], msg_body)

    def _handle_theme_slash(self, args: list[str]) -> None:
        if args and args[0] in AVAILABLE_THEMES:
            self.theme = args[0]
        else:
            self.action_cycle_theme()
        self._refresh_header_and_telemetry()

    async def _dispatch_slash_command(
        self,
        cmd: str,
        args: list[str],
        raw_tail: str,
    ) -> None:
        tab_shortcuts = {
            "threat-model": "tab-threat",
            "threat": "tab-threat",
            "coverage": "tab-coverage",
            "caido": "tab-caido",
            "notes": "tab-notes",
        }
        if cmd in tab_shortcuts:
            self.action_select_tab(tab_shortcuts[cmd])
            return
        if cmd == "stop":
            await self._handle_stop_slash(args)
            return
        sync_handlers: dict[str, Callable[[], Any]] = {
            "help": lambda: self._log_operator_notice(
                "Slash Commands",
                "/agents  /steer <id> <msg>  /stop <id>  /pause  /resume [usd]  /budget <usd>  "
                "/findings [id]  /remediate <id|all>  /pr <id> [--publish] [--draft] "
                "[--force-publish]  /threat-model  /coverage  /caido  /notes  /verbose  "
                "/theme [name]",
            ),
            "pause": self._handle_pause_slash,
            "resume": lambda: self._handle_resume_slash(args),
            "budget": lambda: self._handle_budget_slash(args),
            "agents": lambda: self._log_operator_notice(
                "Agents",
                "\n".join(
                    f"{aid} [{a.role}] {a.name} \u2014 {a.status}"
                    for aid, a in self.state_store.agents.items()
                )
                or "No agents registered yet.",
            ),
            "steer": lambda: self._handle_steer_slash(args, raw_tail),
            "findings": lambda: self._handle_findings_slash(args),
            "remediate": lambda: self._handle_remediate_slash(args),
            "pr": lambda: self._handle_pr_slash(args),
            "verbose": self.action_toggle_verbose,
            "theme": lambda: self._handle_theme_slash(args),
        }
        handler = sync_handlers.get(cmd)
        if handler is not None:
            handler()
            return
        self._log_operator_notice("Unknown Command", f"Type /help for usage (got /{cmd}).")

    async def _handle_stop_slash(self, args: list[str]) -> None:
        if not args or self.live_handle is None:
            self._log_operator_notice("Usage", "/stop <agent_id>")
            return
        try:
            stopped = await self.live_handle.stop_agent(args[0])
            self._log_operator_notice("Stopped Agents", ", ".join(stopped))
        except (KeyError, RuntimeError, ValueError) as exc:
            self._log_operator_notice("Stop Failed", str(exc), kind="finding")

    def _enqueue_remediation_ids(
        self,
        report_ids: list[str],
        *,
        auto_pr: bool = False,
        draft_pr: bool = False,
    ) -> list[str]:
        """Append unseen *report_ids* FIFO without cancelling active remediations."""
        known_ids = {item[0] for item in self._remediation_queue}
        if self._active_remediation_id:
            known_ids.add(self._active_remediation_id)

        added: list[str] = []
        for raw_id in report_ids:
            rid = raw_id.strip()
            if rid and rid not in known_ids:
                known_ids.add(rid)
                self._remediation_queue.append((rid, auto_pr, draft_pr))
                added.append(rid)
        return added

    def _launch_remediation_worker(
        self,
        report_ids: list[str],
        *,
        auto_pr: bool = False,
        draft_pr: bool = False,
    ) -> None:
        """Enqueue *report_ids* FIFO and drain them sequentially without cancelling active runs."""
        added = self._enqueue_remediation_ids(report_ids, auto_pr=auto_pr, draft_pr=draft_pr)
        if not added:
            self._log_operator_notice("Remediate", "Selected finding is already active or queued.")
            return
        if self._remediation_worker_active:
            self._log_operator_notice(
                "Queued Remediation",
                f"Queued {', '.join(added)} (#{len(self._remediation_queue)} in queue).",
            )
            return

        self._remediation_worker_active = True
        self._drain_remediation_queue_worker()

    async def _execute_remediation_ids(
        self,
        report_ids: list[str],
        *,
        auto_pr: bool = False,
        draft_pr: bool = False,
    ) -> None:
        """Enqueue *report_ids* and await sequential queue drain if not already active."""
        added = self._enqueue_remediation_ids(report_ids, auto_pr=auto_pr, draft_pr=draft_pr)
        if not added or self._remediation_worker_active:
            return
        self._remediation_worker_active = True
        await self._drain_remediation_queue()

    async def _prepare_remediation_runtime(
        self,
        cfg: Settings,
        cfg_spec: LiveScanConfig | None,
    ) -> tuple[
        MissionEventBus,
        bool,
        ReportState,
        dict[str, Any] | None,
        list[dict[str, Any]] | None,
        str | None,
        Callable[[str], Awaitable[Any]],
    ]:
        assert self.run_dir is not None
        owns_bus = self.live_bus is None or self.live_bus.is_closed
        bus = (
            self.live_bus
            if self.live_bus is not None and not self.live_bus.is_closed
            else MissionEventBus(self.run_dir, run_id=self.state_store.run_id)
        )
        if owns_bus:
            self.live_bus = bus
            self._consume_bus_worker(bus)

        report_state = (
            self.live_handle.report_state
            if self.live_handle is not None and self.live_handle.report_state is not None
            else ReportState.from_run_dir(self.run_dir, event_bus=bus)
        )
        if report_state.event_bus is not bus:
            report_state.event_bus = bus
        provisioner = (
            cfg_spec.session_provisioner
            if cfg_spec and cfg_spec.session_provisioner
            else session_manager.create_or_reuse
        )
        cleaner = (
            cfg_spec.session_cleaner
            if cfg_spec and cfg_spec.session_cleaner
            else session_manager.cleanup
        )
        session_bundle = None if self._mission_active else self._warm_session_bundle
        active_mounts: list[dict[str, Any]] | None = None
        temp_session_id: str | None = None
        if session_bundle is None:
            temp_session_id = f"tui-rem-{self.state_store.run_id}-{uuid.uuid4().hex[:6]}"
            local_sources, mounted = await remount_sources_for_cold_run(
                report_state.workspace_mounts,
                temp_session_id=temp_session_id,
                cfg=cfg,
            )
            if not local_sources:
                self._log_operator_notice(
                    "Remediation Skipped",
                    "No remountable local directory or git repository in run.json.",
                    kind="finding",
                )
                return bus, owns_bus, report_state, None, None, None, cleaner
            active_mounts = mounted
            self._ephemeral_session_ids.add(temp_session_id)
            session_bundle = await provisioner(
                temp_session_id,
                image=cfg.runtime.image,
                local_sources=local_sources,
                targets=report_state.targets,
                run_dir=self.run_dir,
                settings=cfg,
            )
        return bus, owns_bus, report_state, session_bundle, active_mounts, temp_session_id, cleaner

    @work(group="remediate", exclusive=False)
    async def _drain_remediation_queue_worker(self) -> None:
        await self._drain_remediation_queue()

    async def _remediate_queued_item(
        self,
        rid: str,
        *,
        auto_pr: bool,
        draft_pr: bool,
        report_state: ReportState,
        session_bundle: dict[str, Any],
        active_mounts: list[dict[str, Any]] | None,
        cfg: Settings,
        cfg_spec: LiveScanConfig | None,
        bus: MissionEventBus,
        ledger: TokenCostLedger,
    ) -> None:
        """Run MEND <-> GATE remediation (and optional draft PR) for one queued *rid*."""
        try:
            results = await remediate_findings(
                [rid],
                report_state=report_state,
                session_bundle=session_bundle,
                workspace_mounts=active_mounts,
                settings=cfg,
                event_bus=bus,
                model_name=cfg_spec.model if cfg_spec else None,
                max_gate_retries=cfg_spec.max_gate_retries if cfg_spec else None,
                provider=cfg_spec.provider if cfg_spec else None,
                ledger=ledger,
            )
            for res in results:
                if res.approved and (auto_pr or cfg.remediation.auto_pr):
                    await self._run_pr_action(
                        res.report_id,
                        publish=False,
                        draft=draft_pr,
                        force_publish=False,
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._log_operator_notice(
                "Remediation Error",
                f"{rid}: {type(exc).__name__}: {exc}",
                kind="finding",
            )
        self._rebuild_findings_table()

    async def _drain_remediation_queue(self) -> None:
        if self.run_dir is None or not self.run_dir.exists():
            self._remediation_queue.clear()
            self._remediation_worker_active = False
            self._log_operator_notice("Remediate", "No active run directory available.")
            return

        restart_drain = False
        async with self._remediation_lock:
            self._remediating = True
            cfg_spec = self.live_scan_config
            cfg = (cfg_spec.settings if cfg_spec and cfg_spec.settings else None) or load_settings()
            temp_session_id: str | None = None
            bus: MissionEventBus | None = None
            owns_bus = False
            cleaner: Callable[[str], Awaitable[Any]] = session_manager.cleanup
            try:
                (
                    bus,
                    owns_bus,
                    report_state,
                    session_bundle,
                    active_mounts,
                    temp_session_id,
                    cleaner,
                ) = await self._prepare_remediation_runtime(cfg, cfg_spec)
                if session_bundle is None:
                    self._remediation_queue.clear()
                    return
                ledger = self.live_handle.ledger if self.live_handle else TokenCostLedger(cfg.llm)
                while self._remediation_queue and not self._cleaning_up:
                    rid, auto_pr, draft_pr = self._remediation_queue.pop(0)
                    self._active_remediation_id = rid
                    await self._remediate_queued_item(
                        rid,
                        auto_pr=auto_pr,
                        draft_pr=draft_pr,
                        report_state=report_state,
                        session_bundle=session_bundle,
                        active_mounts=active_mounts,
                        cfg=cfg,
                        cfg_spec=cfg_spec,
                        bus=bus,
                        ledger=ledger,
                    )
            finally:
                self._active_remediation_id = None
                self._remediating = False
                if temp_session_id is not None:
                    with contextlib.suppress(Exception):
                        await cleaner(temp_session_id)
                    self._ephemeral_session_ids.discard(temp_session_id)
                    cleanup_run_staging(temp_session_id)
                if owns_bus and bus is not None:
                    bus.close()
                    if self.live_bus is bus:
                        self.live_bus = None
                self._remediation_worker_active = False
                if self._remediation_queue and not self._cleaning_up:
                    self._remediation_worker_active = True
                    restart_drain = True

        if restart_drain:
            self._drain_remediation_queue_worker()

    @work(group="pr", exclusive=True)
    async def _launch_pr_worker(
        self,
        report_id: str,
        *,
        publish: bool,
        draft: bool,
        force_publish: bool = False,
    ) -> None:
        await self._run_pr_action(
            report_id,
            publish=publish,
            draft=draft,
            force_publish=force_publish,
        )

    async def _run_pr_action(
        self,
        report_id: str,
        *,
        publish: bool,
        draft: bool,
        force_publish: bool,
    ) -> None:
        if self.run_dir is None or not self.run_dir.exists():
            self._log_operator_notice("PR Error", "No active run directory available.")
            return
        cfg = (
            self.live_scan_config.settings
            if self.live_scan_config and self.live_scan_config.settings
            else None
        ) or load_settings()
        owns_bus = self.live_bus is None or self.live_bus.is_closed
        bus = (
            self.live_bus
            if self.live_bus is not None and not self.live_bus.is_closed
            else MissionEventBus(self.run_dir, run_id=self.state_store.run_id)
        )
        report_state = (
            self.live_handle.report_state
            if self.live_handle is not None and self.live_handle.report_state is not None
            else ReportState.from_run_dir(self.run_dir, event_bus=bus)
        )
        if report_state.event_bus is not bus:
            report_state.event_bus = bus
        try:
            if publish:
                pub = await publish_github_pr(
                    report_state=report_state,
                    report_id=report_id,
                    draft=draft,
                    force_publish=force_publish,
                    settings=cfg,
                )
                self._log_operator_notice("GitHub PR", pub.message, kind="pr_status")
            else:
                clone_token: str | None = None
                for mount in report_state.workspace_mounts:
                    repo_url = str(mount.get("repo_url") or "").strip()
                    if repo_url:
                        clone_token = await resolve_token_for_repo_url(repo_url, cfg=cfg)
                        if clone_token:
                            break
                staged = await asyncio.to_thread(
                    stage_fix_branch_and_proposal,
                    report_state=report_state,
                    report_id=report_id,
                    token=clone_token,
                )
                self._log_operator_notice(
                    "Branch Staged",
                    f"{staged.branch_name} ({staged.commit_sha[:10]}) -> {staged.proposal_md_path}",
                    kind="pr_status",
                )
            self._rebuild_findings_table()
        except Exception as exc:  # noqa: BLE001
            self._log_operator_notice("PR Failed", str(exc), kind="finding")
        finally:
            if owns_bus:
                bus.close()

    def action_toggle_sidebar(self) -> None:
        """Toggle visibility of the left sidebar."""
        self.query_one("#sidebar", Vertical).toggle_class("hidden")

    def action_toggle_verbose(self) -> None:
        """Expand or collapse all ``Collapsible`` trace blocks."""
        self.verbose_mode = not self.verbose_mode
        for col in self.query(Collapsible):
            col.collapsed = not self.verbose_mode

    def action_cycle_theme(self) -> None:
        """Cycle across curated dark themes cleanly."""
        cur = self.theme if self.theme in AVAILABLE_THEMES else AVAILABLE_THEMES[0]
        next_idx = (AVAILABLE_THEMES.index(cur) + 1) % len(AVAILABLE_THEMES)
        self.theme = AVAILABLE_THEMES[next_idx]
        self._refresh_header_and_telemetry()

    def action_select_tab(self, tab_id: str) -> None:
        """Switch the sidebar drawer tab."""
        self.query_one("#drawer-tabs", TabbedContent).active = tab_id

    def action_focus_steer(self) -> None:
        """Focus the bottom steering input bar."""
        self.query_one("#steer-input", Input).focus()

    def action_focus_tree(self) -> None:
        """Return keyboard focus from steering input back to the navigation tree."""
        self.query_one("#agent-tree", Tree).focus()

    def action_inspect_selected_finding(self) -> None:
        """Open detail & diff modal for the currently selected finding."""
        rid = self._resolve_target_finding_id()
        if rid:
            self.open_finding_modal(rid)

    def action_remediate_selected(self) -> None:
        """Trigger ``MEND <-> GATE`` remediation for the selected finding."""
        rid = self._resolve_target_finding_id()
        if not rid:
            self._log_operator_notice("Remediate", "No finding selected to remediate.")
            return
        self._launch_remediation_worker([rid])

    def action_pr_selected(self) -> None:
        """Open PR action modal for the selected finding."""
        rid = self._resolve_target_finding_id()
        if not rid:
            self._log_operator_notice("GitHub PR", "No finding selected for PR staging.")
            return
        finding = self.state_store.findings.get(rid, {})
        verdict = self.state_store.gate_verdicts.get(rid, {})
        pr_rec = self.state_store.pr_records.get(rid, {})
        diff_sha = str(verdict.get("diff_sha256") or finding.get("diff_sha256") or "")
        modal = PRPublishModal(
            report_id=rid,
            title=str(finding.get("title") or rid),
            diff_sha256=diff_sha,
            branch_name=str(pr_rec.get("branch") or ""),
        )

        def _on_choice(choice: dict[str, Any] | None) -> None:
            if choice is not None:
                self._launch_pr_worker(
                    rid,
                    publish=bool(choice.get("publish")),
                    draft=bool(choice.get("draft")),
                )

        self.push_screen(modal, _on_choice)

    async def action_request_quit(self) -> None:
        """Prompt for confirmation when a mission/remediation is active, else exit cleanly."""
        if self._mission_active or self._remediating:
            self.push_screen(QuitConfirmModal(), self._on_quit_confirmed)
            return
        await self._shutdown_workers_and_sessions()
        self.exit(0)

    def _on_quit_confirmed(self, confirmed: bool | None) -> None:
        if confirmed:
            self._mission_active = False
            self._remediating = False
            self.run_worker(self._shutdown_and_exit(), exclusive=False)

    async def _shutdown_and_exit(self) -> None:
        await self._shutdown_workers_and_sessions()
        self.exit(0)

    async def _shutdown_workers_and_sessions(self) -> None:
        if self._cleaning_up:
            return
        self._cleaning_up = True
        self._remediation_queue.clear()
        self._active_remediation_id = None
        self._remediation_worker_active = False
        for timer in self._ui_timers:
            with contextlib.suppress(Exception):
                timer.stop()
        self._ui_timers.clear()
        if self.live_handle is not None:
            self.live_handle.cancel_pending_prompt()
        self.workers.cancel_all()
        if self.live_bus is not None:
            self.live_bus.close()
        cleaner = (
            self.live_scan_config.session_cleaner
            if self.live_scan_config and self.live_scan_config.session_cleaner
            else session_manager.cleanup
        )
        if self._warm_session_id:
            with contextlib.suppress(Exception):
                await cleaner(self._warm_session_id)
            cleanup_run_staging(self._warm_session_id)
            self._warm_session_id = None
            self._warm_session_bundle = None
        for sid in list(self._ephemeral_session_ids):
            with contextlib.suppress(Exception):
                await cleaner(sid)
            cleanup_run_staging(sid)
        self._ephemeral_session_ids.clear()

    async def on_unmount(self) -> None:
        """Guarantee warm and ephemeral sandboxes are cleaned up on exit."""
        await self._shutdown_workers_and_sessions()


__all__ = ["MAX_MOUNTED_BLOCKS", "LiveScanConfig", "SynapseCommandProvider", "SynapseTUIApp"]
