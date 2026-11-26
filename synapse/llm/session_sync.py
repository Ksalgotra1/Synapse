"""Concurrency-safe atomic SQLiteSession replacement and per-session write locking."""

from __future__ import annotations

import asyncio
import logging
import threading
import weakref
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Sequence


logger = logging.getLogger(__name__)

_SESSION_LOCKS: weakref.WeakKeyDictionary[Any, asyncio.Lock] = weakref.WeakKeyDictionary()
_SESSION_LOCKS_GUARD = threading.Lock()


@asynccontextmanager
async def session_write_lock(session: Any) -> AsyncIterator[None]:
    """Serialize read-modify-clear-add sequences against *session*."""
    with _SESSION_LOCKS_GUARD:
        lock = _SESSION_LOCKS.get(session)
        if lock is None:
            lock = asyncio.Lock()
            _SESSION_LOCKS[session] = lock
    async with lock:
        yield


async def replace_session_items(
    session: Any,
    new_items: Sequence[Any],
    *,
    expected_len: int | None = None,
) -> bool:
    """Atomically replace session items with rollback recovery and CAS ``expected_len`` guard."""
    async with session_write_lock(session):
        original = list(await session.get_items())
        if expected_len is not None and len(original) != expected_len:
            logger.warning(
                "Skipping session rewrite: expected %d items, observed %d",
                expected_len,
                len(original),
            )
            return False
        await session.clear_session()
        try:
            if new_items:
                await session.add_items(list(new_items))
        except Exception:
            logger.exception("Session rewrite failed; restoring original %d items", len(original))
            await session.clear_session()
            if original:
                await session.add_items(original)
            raise
    return True


__all__ = [
    "replace_session_items",
    "session_write_lock",
]
