"""Bound oversized tool results before they enter agent history.

Oversized outputs spill to ``/tmp/synapse-tool-output/<id>.txt`` inside
the container; agents see a balanced head+tail preview plus the spill path.
"""

from __future__ import annotations

import logging
import re
import uuid
from contextvars import ContextVar, Token
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


logger = logging.getLogger(__name__)

_TRUNCATION_NOTICE = "[... {lines} lines ({bytes} bytes) truncated ...]"
_WORKSPACE_SPILL_NOTICE = (
    "[... {lines} lines ({bytes} bytes) truncated — full output saved to {path} "
    "in the sandbox; read it with exec_command (e.g. `sed -n`, `grep`, `cat`) ...]"
)

SPILL_DIR = "/tmp/synapse-tool-output"  # noqa: S108
WORKSPACE_SPILL_DIR = SPILL_DIR

_SAMPLE_WORKSPACE_PATH = f"{SPILL_DIR}/{'0' * 32}.txt"

_ANSI_SGR_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

if TYPE_CHECKING:
    SpillWriter = Callable[[str, str], Awaitable[str | None]]

_SPILL_WRITER: ContextVar[SpillWriter | None] = ContextVar(
    "_synapse_spill_writer",
    default=None,
)


def configure_spill_writer(writer: SpillWriter | None) -> Token[SpillWriter | None]:
    """Bind *writer* in the current async execution context and return its reset token."""
    return _SPILL_WRITER.set(writer)


def reset_spill_writer(token: Token[SpillWriter | None]) -> None:
    """Restore the previous async-context spill writer cleanly."""
    _SPILL_WRITER.reset(token)


def sanitize_terminal_noise(text: str) -> str:
    """Strip ANSI escape sequences and collapse carriage-return progress overwrites."""
    if "\x1b" in text:
        text = _ANSI_OSC_RE.sub("", text)
        text = _ANSI_SGR_RE.sub("", text)
    if "\r" not in text:
        return text
    cleaned_lines: list[str] = []
    for raw_line in text.split("\n"):
        if "\r" in raw_line:
            segments = raw_line.split("\r")
            # Keep the last non-empty progress segment (or empty if trailing \r only).
            final_seg = next((seg for seg in reversed(segments) if seg), "")
            cleaned_lines.append(final_seg)
        else:
            cleaned_lines.append(raw_line)
    return "\n".join(cleaned_lines)


def _byte_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _take_prefix(text: str, max_bytes: int) -> str:
    budget = 0
    out: list[str] = []
    for char in text:
        size = len(char.encode("utf-8"))
        if budget + size > max_bytes:
            break
        out.append(char)
        budget += size
    prefix = "".join(out)
    nl_pos = prefix.rfind("\n")
    if nl_pos > 0 and nl_pos >= int(len(prefix) * 0.75):
        return prefix[:nl_pos]
    return prefix


def _take_suffix(text: str, max_bytes: int) -> str:
    budget = 0
    out: list[str] = []
    for char in reversed(text):
        size = len(char.encode("utf-8"))
        if budget + size > max_bytes:
            break
        out.append(char)
        budget += size
    out.reverse()
    suffix = "".join(out)
    nl_pos = suffix.find("\n")
    if nl_pos >= 0 and (len(suffix) - (nl_pos + 1)) >= int(len(suffix) * 0.75):
        return suffix[nl_pos + 1 :]
    return suffix


def _head_tail(
    text: str,
    max_lines: int,
    max_bytes: int,
    *,
    notice_templates: tuple[str, ...] = (_TRUNCATION_NOTICE,),
) -> tuple[str, str, int, int] | None:
    lines = text.split("\n")
    total_bytes = _byte_len(text)
    if len(lines) <= max_lines and total_bytes <= max_bytes:
        return None

    notice_overhead = (
        max(
            _byte_len(
                template.format(
                    lines=len(lines),
                    bytes=total_bytes,
                    path=_SAMPLE_WORKSPACE_PATH,
                )
            )
            for template in notice_templates
        )
        + 4
    )
    byte_budget = max(2, max_bytes - notice_overhead)

    head_lines = max(1, max_lines // 2)
    tail_lines = max_lines - head_lines
    head = "\n".join(lines[:head_lines])
    tail = "\n".join(lines[len(lines) - tail_lines :]) if tail_lines > 0 else ""

    half_bytes = max(1, byte_budget // 2)
    if _byte_len(head) > half_bytes:
        head = _take_prefix(head, half_bytes)
    if tail and _byte_len(tail) > half_bytes:
        tail = _take_suffix(tail, half_bytes)

    kept_lines = len(head.split("\n")) + (len(tail.split("\n")) if tail else 0)
    dropped_lines = max(0, len(lines) - kept_lines)
    dropped_bytes = max(0, total_bytes - _byte_len(head) - _byte_len(tail))
    return head, tail, dropped_lines, dropped_bytes


def _join(head: str, tail: str, notice: str) -> str:
    return f"{head}\n\n{notice}\n\n{tail}" if tail else f"{head}\n\n{notice}"


def bound_text(text: str, *, max_lines: int, max_bytes: int) -> str:
    """Return cleaned *text* unchanged when within budget, else a newline-snapped preview."""
    cleaned = sanitize_terminal_noise(text)
    parts = _head_tail(cleaned, max_lines, max_bytes)
    if parts is None:
        return cleaned
    head, tail, dropped_lines, dropped_bytes = parts
    return _join(head, tail, _TRUNCATION_NOTICE.format(lines=dropped_lines, bytes=dropped_bytes))


async def bound_and_store(text: str, *, max_lines: int, max_bytes: int) -> str:
    """Bound cleaned *text* and spill complete output to ``/tmp/synapse-tool-output``."""
    cleaned = sanitize_terminal_noise(text)
    parts = _head_tail(
        cleaned,
        max_lines,
        max_bytes,
        notice_templates=(_WORKSPACE_SPILL_NOTICE, _TRUNCATION_NOTICE),
    )
    if parts is None:
        return cleaned
    head, tail, dropped_lines, dropped_bytes = parts

    writer = _SPILL_WRITER.get()
    if writer is not None:
        path = await writer(uuid.uuid4().hex, text)
        if path is not None:
            notice = _WORKSPACE_SPILL_NOTICE.format(
                lines=dropped_lines, bytes=dropped_bytes, path=path
            )
            return _join(head, tail, notice)

    return _join(head, tail, _TRUNCATION_NOTICE.format(lines=dropped_lines, bytes=dropped_bytes))


__all__ = [
    "SPILL_DIR",
    "WORKSPACE_SPILL_DIR",
    "bound_and_store",
    "bound_text",
    "configure_spill_writer",
    "reset_spill_writer",
    "sanitize_terminal_noise",
]
