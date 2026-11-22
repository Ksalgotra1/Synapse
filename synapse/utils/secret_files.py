"""Atomic owner-only secret file creation helpers."""

from __future__ import annotations

import contextlib
import os
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from pathlib import Path


SECRET_FILE_MODE = 0o600


def write_secret_text(path: Path, text: str) -> None:
    """Atomically write *text* to *path* with mode ``0o600``."""
    path.parent.mkdir(parents=True, exist_ok=True)

    tmp = path.with_suffix(path.suffix + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()

    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, SECRET_FILE_MODE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException as exc:
        _cleanup_tmp(tmp, exc)
        raise

    try:
        tmp.replace(path)
    except BaseException as exc:
        _cleanup_tmp(tmp, exc)
        raise


def _cleanup_tmp(tmp: Path, cause: BaseException) -> None:
    """Delete the temporary secret file; surface errors if cleanup fails."""
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    except OSError as cleanup_exc:
        message = (
            f"Could not store secret to {tmp}, and temporary cleanup failed."
        )
        raise OSError(message) from (cause or cleanup_exc)
