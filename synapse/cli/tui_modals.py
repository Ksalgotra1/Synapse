"""Interactive Textual modals for finding diffs, PR publishing, and safe shutdown."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from rich.text import Text
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Markdown, Static

from synapse.cli.tui_banner import format_severity_pill, format_unified_diff
from synapse.remediation.github_pr import build_clean_pr_branch_name


if TYPE_CHECKING:
    from textual.app import ComposeResult


class FindingDetailModal(ModalScreen[str | None]):
    """Elevated modal showing PoC evidence, Caido refs, GATE verdict, and unified patch diff."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "close_modal", "Close"),
        Binding("r", "remediate", "Remediate"),
        Binding("p", "publish_pr", "Publish PR"),
        Binding("d", "draft_pr", "Draft PR"),
    ]

    DEFAULT_CSS = """
    FindingDetailModal {
        align: center middle;
        background: #05070B 78%;
    }
    #finding-modal-card {
        width: 82%;
        height: 86%;
        background: #131926;
        border: round #2E3A52;
        padding: 1 2;
    }
    #finding-modal-header {
        height: auto;
        margin-bottom: 1;
    }
    #finding-modal-meta {
        background: #0E131E;
        border: round #242D40;
        padding: 0 1;
        height: auto;
        margin-bottom: 1;
    }
    #finding-modal-scroll {
        height: 1fr;
    }
    #finding-modal-diff {
        background: #0B0E14;
        border: round #242D40;
        padding: 1;
        margin-top: 1;
    }
    #finding-modal-governance {
        background: #0D261C;
        border: round #1E5A3D;
        padding: 0 1;
        height: auto;
        margin-top: 1;
    }
    #finding-modal-actions {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    #finding-modal-actions Button {
        margin-left: 1;
    }
    """

    def __init__(
        self,
        *,
        finding: dict[str, Any],
        gate_verdict: dict[str, Any] | None = None,
        pr_record: dict[str, Any] | None = None,
        patch_diff: str | None = None,
    ) -> None:
        self.finding = dict(finding)
        self.gate_verdict = dict(gate_verdict) if gate_verdict else None
        self.pr_record = dict(pr_record) if pr_record else None
        self.patch_diff = patch_diff
        super().__init__()

    def _resolve_branch_and_status(self, rid: str, title: str) -> tuple[str, str]:
        pr_title_hint = str(self.finding.get("fix_pr_title") or "").strip()
        default_branch = build_clean_pr_branch_name(pr_title_hint, title, rid)
        branch = str((self.pr_record or {}).get("branch") or default_branch)
        pr_status = str((self.pr_record or {}).get("status") or "not staged")
        return branch, pr_status

    def compose(self) -> ComposeResult:
        rid = str(self.finding.get("report_id") or "vuln-0000")
        sev = str(self.finding.get("severity") or "info")
        title = str(self.finding.get("title") or "Untitled Finding")
        cvss = self.finding.get("cvss_score")
        cwe = str(self.finding.get("cwe") or "-")
        endpoint = str(self.finding.get("endpoint") or self.finding.get("manifest_path") or "-")
        exchanges = ", ".join(f"#{x}" for x in (self.finding.get("http_exchange_ids") or [])) or "-"

        gate_decision = str(
            (self.gate_verdict or {}).get("decision")
            or ("approve" if self.finding.get("gate_approved") else "pending")
        ).upper()
        diff_sha = str(
            (self.gate_verdict or {}).get("diff_sha256")
            or self.finding.get("diff_sha256")
            or "-"
        )
        branch, pr_status = self._resolve_branch_and_status(rid, title)

        header_txt = Text()
        header_txt.append_text(format_severity_pill(sev))
        header_txt.append(f"  {rid} \u2014 {title}", style="bold #FFFFFF")
        if cvss is not None:
            header_txt.append(f"   CVSS {cvss}", style="bold #CBD5E1 on #1E293B")
        header_txt.append(f"   {cwe}", style="#94A3B8 on #1E293B")
        if gate_decision == "APPROVE":
            header_txt.append("   \u2713 GATE APPROVE ", style="bold #0B0E14 on #34D399")
        else:
            header_txt.append(f"   GATE {gate_decision} ", style="bold #E2E8F0 on #334155")

        meta_txt = (
            f"Endpoint: {endpoint}  |  Caido Evidence: {exchanges}  |  "
            f"GATE SHA-256: {diff_sha[:12]}  |  Branch: {branch} ({pr_status})"
        )
        md_sections: list[str] = ["### Proof of Concept & Impact", ""]
        if self.finding.get("description"):
            md_sections.extend([str(self.finding["description"]), ""])
        if self.finding.get("technical_analysis"):
            md_sections.extend([str(self.finding["technical_analysis"]), ""])
        poc_text = (
            self.finding.get("poc_script_code")
            or self.finding.get("poc_description")
            or self.finding.get("poc")
        )
        if poc_text:
            if self.finding.get("poc_description") and self.finding.get("poc_script_code"):
                md_sections.extend([str(self.finding["poc_description"]), ""])
            md_sections.extend(["```", str(poc_text), "```", ""])
        if self.finding.get("fix_verification"):
            md_sections.extend(
                ["### Fix Verification Notes", "", str(self.finding["fix_verification"]), ""]
            )

        diff_text = self._resolve_diff_text()
        with Vertical(id="finding-modal-card"):
            yield Static(header_txt, id="finding-modal-header")
            yield Static(meta_txt, id="finding-modal-meta", markup=False)
            with VerticalScroll(id="finding-modal-scroll"):
                yield Markdown("\n".join(md_sections))
                if diff_text:
                    yield Static(format_unified_diff(diff_text), id="finding-modal-diff")
            gov_msg = (
                (self.gate_verdict or {}).get("reason")
                or "Run [r] MEND <-> GATE to generate and verify an isolated scratch patch."
            )
            yield Static(
                f"Verification: {str(gov_msg)[:180]}",
                id="finding-modal-governance",
                markup=False,
            )
            with Horizontal(id="finding-modal-actions"):
                yield Button("[r] Remediate MEND <-> GATE", id="btn-remediate")
                yield Button("[p] Publish GitHub PR", id="btn-pr", variant="primary")
                yield Button("[d] Open Draft PR", id="btn-draft")
                yield Button("[Esc] Close", id="btn-close")

    def _resolve_diff_text(self) -> str:
        if self.patch_diff and self.patch_diff.strip():
            return self.patch_diff
        patch_path = str(self.finding.get("patch_path") or "").strip()
        if patch_path and Path(patch_path).is_file():
            return Path(patch_path).read_text(encoding="utf-8", errors="replace")
        return ""

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle modal button actions."""
        mapping = {
            "btn-remediate": "remediate",
            "btn-pr": "publish_pr",
            "btn-draft": "draft_pr",
            "btn-close": None,
        }
        if event.button.id in mapping:
            self.dismiss(mapping[event.button.id])

    def action_close_modal(self) -> None:
        """Dismiss finding modal without triggering an action."""
        self.dismiss(None)

    def action_remediate(self) -> None:
        """Dismiss modal and start MEND <-> GATE remediation."""
        self.dismiss("remediate")

    def action_publish_pr(self) -> None:
        """Dismiss modal and open PR publish workflow."""
        self.dismiss("publish_pr")

    def action_draft_pr(self) -> None:
        """Dismiss modal and publish PR as draft."""
        self.dismiss("draft_pr")


class PRPublishModal(ModalScreen[dict[str, Any] | None]):
    """Confirm staging local clean fix branch or publishing GitHub PR."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "cancel", "Cancel")
    ]

    DEFAULT_CSS = """
    PRPublishModal {
        align: center middle;
        background: #05070B 78%;
    }
    #pr-modal-card {
        width: 72;
        height: auto;
        background: #131926;
        border: round #38BDF8;
        padding: 1 2;
    }
    #pr-modal-actions {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    #pr-modal-actions Button {
        margin-left: 1;
    }
    """

    def __init__(
        self,
        *,
        report_id: str,
        title: str,
        diff_sha256: str,
        branch_name: str = "",
    ) -> None:
        self.report_id = report_id
        self.finding_title = title
        self.diff_sha256 = diff_sha256
        self.branch_name = branch_name or build_clean_pr_branch_name("", title, report_id)
        super().__init__()

    def compose(self) -> ComposeResult:
        with Vertical(id="pr-modal-card"):
            yield Label(
                f"Per-Exploit Branch & PR \u2014 {self.report_id}",
                classes="modal-title",
                markup=False,
            )
            yield Static(
                f"Finding: {self.finding_title}\n"
                f"Branch:  {self.branch_name}\n"
                f"GATE SHA-256: {self.diff_sha256[:16] or '-'}",
                id="pr-modal-info",
                markup=False,
            )
            with Horizontal(id="pr-modal-actions"):
                yield Button("Stage Local Branch", id="btn-stage")
                yield Button("Publish Draft PR (Recommended)", id="btn-draft-pr", variant="primary")
                yield Button("Publish Open PR", id="btn-open-pr")
                yield Button("Cancel", id="btn-cancel-pr")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Return chosen PR action payload."""
        bid = event.button.id
        if bid == "btn-stage":
            self.dismiss({"publish": False, "draft": False})
        elif bid == "btn-open-pr":
            self.dismiss({"publish": True, "draft": False})
        elif bid == "btn-draft-pr":
            self.dismiss({"publish": True, "draft": True})
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        """Cancel PR modal."""
        self.dismiss(None)


class QuitConfirmModal(ModalScreen[bool]):
    """Confirm exit when a live scan or remediation worker is still active."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "stay", "Stay"),
        Binding("y", "confirm_quit", "Quit"),
    ]

    DEFAULT_CSS = """
    QuitConfirmModal {
        align: center middle;
        background: #05070B 78%;
    }
    #quit-modal-card {
        width: 56;
        height: auto;
        background: #131926;
        border: round #F59E0B;
        padding: 1 2;
    }
    #quit-modal-actions {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    #quit-modal-actions Button {
        margin-left: 1;
    }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="quit-modal-card"):
            yield Label("Mission still active — terminate sandbox and exit?")
            with Horizontal(id="quit-modal-actions"):
                yield Button("Quit & Cleanup", id="btn-quit-yes", variant="error")
                yield Button("Stay", id="btn-quit-no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Confirm or abort quit."""
        self.dismiss(result=(event.button.id == "btn-quit-yes"))

    def action_stay(self) -> None:
        """Abort quit."""
        self.dismiss(result=False)

    def action_confirm_quit(self) -> None:
        """Confirm quit."""
        self.dismiss(result=True)


__all__ = ["FindingDetailModal", "PRPublishModal", "QuitConfirmModal"]
