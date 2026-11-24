"""2026 obsidian visual system, shimmering pixel dot-matrix wordmark, and diff formatter."""

from __future__ import annotations

import os
from typing import Any

from rich.text import Text
from textual.theme import Theme
from textual.widgets import Static


SYNAPSE_OBSIDIAN_THEME = Theme(
    name="synapse-obsidian",
    primary="#38BDF8",
    secondary="#818CF8",
    warning="#F59E0B",
    error="#EF4444",
    success="#34D399",
    accent="#F43F5E",
    foreground="#E2E8F0",
    background="#0B0E14",
    surface="#111622",
    panel="#161C2C",
    dark=True,
)

AVAILABLE_THEMES: tuple[str, ...] = (
    "synapse-obsidian",
    "tokyo-night",
    "catppuccin-mocha",
    "nord",
    "dracula",
    "gruvbox",
)

ROLE_HEX_COLORS: dict[str, tuple[str, str]] = {
    "CORE": ("#38BDF8", "#0F293A"),
    "BREACH": ("#F43F5E", "#2D121D"),
    "MEND": ("#818CF8", "#1B1E3B"),
    "GATE": ("#34D399", "#0E2920"),
    "OPERATOR": ("#F59E0B", "#2B200B"),
    "EGRESS": ("#FB7185", "#3B1219"),
}

SEVERITY_HEX_COLORS: dict[str, tuple[str, str]] = {
    "critical": ("#FFFFFF", "#DC2626"),
    "high": ("#FFFFFF", "#EA580C"),
    "medium": ("#0B0E14", "#F59E0B"),
    "low": ("#0B0E14", "#38BDF8"),
    "info": ("#CBD5E1", "#334155"),
}

_FONT_5X7: dict[str, tuple[str, ...]] = {
    "S": (
        "01111",
        "10000",
        "10000",
        "01110",
        "00001",
        "00001",
        "11110",
    ),
    "Y": (
        "10001",
        "10001",
        "01010",
        "00100",
        "00100",
        "00100",
        "00100",
    ),
    "N": (
        "10001",
        "11001",
        "10101",
        "10011",
        "10001",
        "10001",
        "10001",
    ),
    "A": (
        "01110",
        "10001",
        "10001",
        "11111",
        "10001",
        "10001",
        "10001",
    ),
    "P": (
        "11110",
        "10001",
        "10001",
        "11110",
        "10000",
        "10000",
        "10000",
    ),
    "E": (
        "11111",
        "10000",
        "10000",
        "11110",
        "10000",
        "10000",
        "11111",
    ),
    " ": (
        "000",
        "000",
        "000",
        "000",
        "000",
        "000",
        "000",
    ),
}

_PIXEL_SHADES: tuple[str, ...] = (
    "#FFFFFF",
    "#E2E8F0",
    "#CBD5E1",
    "#94A3B8",
    "#FFFFFF",
    "#38BDF8",
    "#CBD5E1",
    "#64748B",
)


def _pixel_color(row: int, col: int, phase: int) -> str:
    idx = (row * 3 + col + phase) % len(_PIXEL_SHADES)
    return _PIXEL_SHADES[idx]


def _glyph_matrix(text: str) -> list[str]:
    upper = (text or "SYNAPSE").strip().upper() or "SYNAPSE"
    rows = ["" for _ in range(7)]
    for ch_idx, ch in enumerate(upper):
        glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
        if ch_idx > 0:
            for r in range(7):
                rows[r] += "0"
        for r in range(7):
            rows[r] += glyph[r]
    return rows


def _render_compact_matrix(grid: list[str], *, phase: int, use_color: bool) -> Text:
    out = Text(no_wrap=True)
    pair_rows = ((0, 1), (2, 3), (4, 5), (6, -1))
    width = len(grid[0]) if grid else 0
    for p_idx, (top_r, bot_r) in enumerate(pair_rows):
        if p_idx > 0:
            out.append("\n")
        for c_idx in range(width):
            top_on = grid[top_r][c_idx] == "1"
            bot_on = bot_r >= 0 and grid[bot_r][c_idx] == "1"
            if top_on and bot_on:
                glyph, color_row = "\u2588", top_r
            elif top_on:
                glyph, color_row = "\u2580", top_r
            elif bot_on:
                glyph, color_row = "\u2584", bot_r
            else:
                out.append(" ")
                continue
            out.append(glyph, style=_pixel_color(color_row, c_idx, phase) if use_color else "bold")
    return out


def render_dot_matrix_wordmark(
    text: str = "SYNAPSE",
    *,
    phase: int = 0,
    compact: bool = False,
    color: bool | None = None,
) -> Text:
    """Render *text* in an obsidian-palette square-pixel dot-matrix display font."""
    use_color = (not bool(os.environ.get("NO_COLOR"))) if color is None else bool(color)
    grid = _glyph_matrix(text)
    if compact:
        return _render_compact_matrix(grid, phase=phase, use_color=use_color)

    out = Text(no_wrap=True)
    for r_idx, row_bits in enumerate(grid):
        if r_idx > 0:
            out.append("\n")
        for c_idx, bit in enumerate(row_bits):
            if bit == "1":
                style = _pixel_color(r_idx, c_idx, phase) if use_color else "bold"
                out.append("\u25a0", style=style)
            else:
                out.append(" ")
    return out


class SynapseWordmark(Static):
    """Animated pixel dot-matrix SYNAPSE header widget."""

    def __init__(
        self,
        text: str = "SYNAPSE",
        *,
        compact: bool = True,
        animate: bool = True,
        **kwargs: Any,
    ) -> None:
        self._brand_text = text
        self._compact = compact
        self._shimmer_enabled = animate
        self._phase = 0
        super().__init__(
            render_dot_matrix_wordmark(text, phase=0, compact=compact),
            **kwargs,
        )

    def on_mount(self) -> None:
        """Start subtle LED shimmer animation when mounted inside an active terminal."""
        if self._shimmer_enabled and not os.environ.get("NO_COLOR"):
            self.set_interval(0.35, self.advance_shimmer)

    def advance_shimmer(self) -> None:
        """Advance pixel shimmer phase cleanly."""
        self._phase = (self._phase + 1) % len(_PIXEL_SHADES)
        self.update(
            render_dot_matrix_wordmark(
                self._brand_text,
                phase=self._phase,
                compact=self._compact,
            )
        )


def format_role_pill(role: str) -> Text:
    """Return a styled pill badge for ``CORE``, ``BREACH``, ``MEND``, ``GATE``, or ``OPERATOR``."""
    upper = str(role or "AGENT").strip().upper()
    fg, bg = ROLE_HEX_COLORS.get(upper, ("#E2E8F0", "#1E293B"))
    return Text(f" {upper} ", style=f"bold {fg} on {bg}")


def format_severity_pill(severity: str) -> Text:
    """Return a high-contrast severity pill badge."""
    lower = str(severity or "info").strip().lower()
    fg, bg = SEVERITY_HEX_COLORS.get(lower, ("#CBD5E1", "#334155"))
    return Text(f" {lower.upper()} ", style=f"bold {fg} on {bg}")


def _parse_hunk_header_nums(line: str, old_line: int, new_line: int) -> tuple[int, int]:
    parts = line.split("@@")
    if len(parts) < 2:
        return old_line, new_line
    for tok in parts[1].strip().split():
        if tok.startswith("-"):
            old_line = int(tok[1:].split(",")[0] or 0)
        elif tok.startswith("+"):
            new_line = int(tok[1:].split(",")[0] or 0)
    return old_line, new_line


def _append_diff_line(
    rendered: Text,
    line: str,
    old_line: int,
    new_line: int,
) -> tuple[int, int]:
    if line.startswith(("diff --git", "index ", "--- ", "+++ ")):
        rendered.append(line, style="bold #94A3B8")
        return old_line, new_line
    if line.startswith("@@"):
        rendered.append(line, style="bold #38BDF8 on #0F1E2E")
        return _parse_hunk_header_nums(line, old_line, new_line)
    if line.startswith("-"):
        num_label = f"{old_line:>4}      - " if old_line else "          - "
        rendered.append(num_label, style="#F87171 on #2A1215")
        rendered.append(line[1:], style="#FCA5A5 on #2A1215")
        return (old_line + 1 if old_line else 0), new_line
    if line.startswith("+"):
        num_label = f"     {new_line:>4} + " if new_line else "          + "
        rendered.append(num_label, style="#34D399 on #0D261C")
        rendered.append(line[1:], style="#86EFAC on #0D261C")
        return old_line, (new_line + 1 if new_line else 0)
    if line.startswith("\\"):
        rendered.append(line, style="dim italic")
        return old_line, new_line
    body = line[1:] if line.startswith(" ") else line
    prefix = f"{old_line:>4} {new_line:>4}   " if old_line or new_line else "            "
    rendered.append(prefix, style="#64748B")
    rendered.append(body, style="#CBD5E1")
    return (old_line + 1 if old_line else 0), (new_line + 1 if new_line else 0)


def format_unified_diff(diff_text: str) -> Text:
    """Render a unified git diff with dual line numbers and subtle semantic highlights."""
    rendered = Text()
    if not diff_text.strip():
        rendered.append("No verified patch diff recorded.", style="dim italic")
        return rendered

    old_line = 0
    new_line = 0
    for idx, line in enumerate(diff_text.splitlines()):
        if idx > 0:
            rendered.append("\n")
        old_line, new_line = _append_diff_line(rendered, line, old_line, new_line)
    return rendered


__all__ = [
    "AVAILABLE_THEMES",
    "ROLE_HEX_COLORS",
    "SEVERITY_HEX_COLORS",
    "SYNAPSE_OBSIDIAN_THEME",
    "SynapseWordmark",
    "format_role_pill",
    "format_severity_pill",
    "format_unified_diff",
    "render_dot_matrix_wordmark",
]
