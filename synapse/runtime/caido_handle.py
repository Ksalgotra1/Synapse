"""Handle for an in-flight asynchronous Caido client bootstrap."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from caido_sdk_client import Client


logger = logging.getLogger(__name__)


class CaidoBootstrapHandle:
    """Resolves to the connected Caido client once bootstrap finishes."""

    def __init__(self, task: asyncio.Task[Client]) -> None:
        self._task = task

    async def get(self) -> Client:
        """Wait for bootstrap and return the client (shielded per caller)."""
        return await asyncio.shield(self._task)

    def peek(self) -> Client | None:
        """Return the client immediately if bootstrap already succeeded."""
        if self._task.done() and not self._task.cancelled() and self._task.exception() is None:
            return self._task.result()
        return None

    async def aclose(self) -> None:
        """Cancel an in-flight bootstrap or close the initialized client."""
        if not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            return
        client = self.peek()
        if client is not None:
            with contextlib.suppress(Exception):
                await client.aclose()
