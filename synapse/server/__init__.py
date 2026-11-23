"""SYNAPSE control plane event bus and optional REST/SSE server."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from synapse.server.events import EVENT_TYPES, EventType, MissionEvent, MissionEventBus


if TYPE_CHECKING:
    from synapse.server.app import create_app, run_server
    from synapse.server.manager import MissionManager


def __getattr__(name: str) -> Any:
    if name in ("create_app", "run_server"):
        app = importlib.import_module("synapse.server.app")
        return getattr(app, name)
    if name == "MissionManager":
        manager = importlib.import_module("synapse.server.manager")
        return manager.MissionManager
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "EVENT_TYPES",
    "EventType",
    "MissionEvent",
    "MissionEventBus",
    "MissionManager",
    "create_app",
    "run_server",
]
