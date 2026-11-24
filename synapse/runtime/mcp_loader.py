"""Read-only optional MCP client loader for ``CORE`` and ``BREACH`` agents."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self, cast

from agents.mcp import (
    MCPServer,
    MCPServerStdio,
    MCPServerStdioParams,
    MCPServerStreamableHttp,
    MCPServerStreamableHttpParams,
    create_static_tool_filter,
)


if TYPE_CHECKING:
    from synapse.config.settings import Settings


logger = logging.getLogger(__name__)

DEFAULT_MCP_CONFIG_PATH = Path("~/.synapse/mcp-servers.json")
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass(frozen=True)
class MCPServerSpec:
    """Validated MCP server configuration entry parsed from ``mcp-servers.json``."""

    name: str
    transport: Literal["stdio", "http"]
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    allowed_tools: tuple[str, ...] | None = None
    description: str = ""
    timeout: float = 10.0


def _expand_env_str(raw: str) -> str:
    return _ENV_VAR_RE.sub(lambda m: os.environ.get(m.group(1), ""), raw)


def _expand_str_mapping(raw: Any, *, field_name: str, server_name: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise TypeError(f"MCP server {server_name!r} field {field_name!r} must be an object.")
    return {str(k): _expand_env_str(str(v)) for k, v in raw.items()}


def _parse_allowed_tools(raw: Any, *, server_name: str) -> tuple[str, ...] | None:
    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, str | bytes):
        raise TypeError(f"MCP server {server_name!r} 'allowed_tools' must be a list of names.")
    cleaned = tuple(str(item).strip() for item in raw if str(item).strip())
    return cleaned or None


def _parse_server_entry(name: str, entry: Any) -> MCPServerSpec | None:
    if not isinstance(entry, Mapping):
        raise TypeError(f"MCP server {name!r} configuration must be a JSON object.")
    if entry.get("enabled") is False:
        return None

    raw_transport = str(entry.get("transport") or "").strip().lower()
    command = str(entry.get("command") or "").strip() or None
    url = str(entry.get("url") or "").strip() or None
    if not raw_transport:
        raw_transport = "stdio" if command else ("http" if url else "")
    if raw_transport not in ("stdio", "http"):
        raise ValueError(f"MCP server {name!r} must specify stdio 'command' or http 'url'.")
    if raw_transport == "stdio" and not command:
        raise ValueError(f"MCP stdio server {name!r} requires non-empty 'command'.")
    if raw_transport == "http" and not url:
        raise ValueError(f"MCP http server {name!r} requires non-empty 'url'.")

    raw_args = entry.get("args") or ()
    if isinstance(raw_args, str | bytes) or not isinstance(raw_args, Sequence):
        raise TypeError(f"MCP server {name!r} 'args' must be a list of strings.")
    args = tuple(_expand_env_str(str(a)) for a in raw_args)
    env = _expand_str_mapping(entry.get("env"), field_name="env", server_name=name)
    headers = _expand_str_mapping(entry.get("headers"), field_name="headers", server_name=name)
    allowed_tools = _parse_allowed_tools(entry.get("allowed_tools"), server_name=name)
    raw_timeout = entry.get("timeout", 10.0)
    timeout = max(1.0, float(raw_timeout))
    raw_cwd = str(entry.get("cwd") or "").strip() or None
    return MCPServerSpec(
        name=name,
        transport=cast("Literal['stdio', 'http']", raw_transport),
        command=command,
        args=args,
        env=env,
        cwd=raw_cwd,
        url=url,
        headers=headers,
        allowed_tools=allowed_tools,
        description=str(entry.get("description") or "").strip(),
        timeout=timeout,
    )


def load_mcp_server_specs(settings: Settings | None = None) -> list[MCPServerSpec]:
    """Load validated ``MCPServerSpec`` entries from explicit or default config JSON."""
    raw_explicit = settings.runtime.mcp_config if settings is not None else None
    if raw_explicit:
        config_path = Path(raw_explicit).expanduser()
        if not config_path.is_file():
            raise FileNotFoundError(f"MCP config file not found: {config_path}")
        raw_text = config_path.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
    else:
        default_path = DEFAULT_MCP_CONFIG_PATH.expanduser()
        if not default_path.is_file():
            return []
        try:
            payload = json.loads(default_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning("Ignoring unreadable default MCP config %s: %s", default_path, exc)
            return []

    if not isinstance(payload, Mapping):
        raise TypeError("MCP configuration root must be a JSON object.")
    raw_servers = payload.get("mcpServers") or {}
    if not isinstance(raw_servers, Mapping):
        raise TypeError("MCP configuration 'mcpServers' field must be an object.")

    specs: list[MCPServerSpec] = []
    for raw_name, raw_entry in raw_servers.items():
        clean_name = str(raw_name).strip()
        if not clean_name:
            continue
        spec = _parse_server_entry(clean_name, raw_entry)
        if spec is not None:
            specs.append(spec)
    return specs


def _instantiate_mcp_server(spec: MCPServerSpec) -> MCPServer:
    tool_filter = (
        create_static_tool_filter(allowed_tool_names=list(spec.allowed_tools))
        if spec.allowed_tools
        else None
    )
    if spec.transport == "stdio":
        stdio_params: MCPServerStdioParams = {"command": spec.command or ""}
        if spec.args:
            stdio_params["args"] = list(spec.args)
        if spec.env:
            stdio_params["env"] = dict(spec.env)
        if spec.cwd:
            stdio_params["cwd"] = spec.cwd
        return MCPServerStdio(
            params=stdio_params,
            cache_tools_list=True,
            name=spec.name,
            client_session_timeout_seconds=spec.timeout,
            tool_filter=tool_filter,
        )

    http_params: MCPServerStreamableHttpParams = {
        "url": spec.url or "",
        "timeout": spec.timeout,
    }
    if spec.headers:
        http_params["headers"] = dict(spec.headers)
    return MCPServerStreamableHttp(
        params=http_params,
        cache_tools_list=True,
        name=spec.name,
        client_session_timeout_seconds=spec.timeout,
        tool_filter=tool_filter,
    )


class ManagedMCPPool:
    """Async lifecycle pool managing optional read-only MCP connections per mission."""

    def __init__(self, specs: Sequence[MCPServerSpec] = ()) -> None:
        self._specs = list(specs)
        self._connected: list[tuple[MCPServerSpec, MCPServer]] = []

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> ManagedMCPPool:
        """Build a ``ManagedMCPPool`` from explicit or default MCP JSON config."""
        return cls(load_mcp_server_specs(settings))

    @property
    def servers(self) -> list[MCPServer]:
        """Return currently connected ``MCPServer`` instances."""
        return [srv for _, srv in self._connected]

    @property
    def connected_names(self) -> list[str]:
        """Return names of connected MCP servers."""
        return [spec.name for spec, _ in self._connected]

    def connection_summaries(self) -> list[dict[str, str]]:
        """Return structured ``{name, purpose}`` descriptors for ``scope.jinja``."""
        return [
            {"name": spec.name, "purpose": spec.description}
            for spec, _ in self._connected
        ]

    def prompt_notes(self) -> str | None:
        """Render a concise summary line for ``<runtime_context>`` if servers are live."""
        if not self._connected:
            return None
        bits = [
            f"{spec.name} ({spec.description})" if spec.description else spec.name
            for spec, _ in self._connected
        ]
        return "Connected MCP tool servers: " + ", ".join(bits)

    async def connect_all(self) -> list[MCPServer]:
        """Connect each configured MCP server with fault tolerance on unreachable hosts."""
        if not self._specs:
            return []
        for spec in self._specs:
            srv = _instantiate_mcp_server(spec)
            srv_any: Any = srv
            try:
                await asyncio.wait_for(srv_any.connect(), timeout=spec.timeout)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to connect MCP server %r (%s); skipping.", spec.name, exc)
                with contextlib.suppress(Exception):
                    await srv_any.cleanup()
                continue
            self._connected.append((spec, srv))
        return self.servers

    async def close_all(self) -> None:
        """Disconnect all connected MCP servers cleanly."""
        for _, srv in reversed(self._connected):
            srv_any: Any = srv
            with contextlib.suppress(Exception):
                await srv_any.cleanup()
        self._connected.clear()

    async def __aenter__(self) -> Self:
        await self.connect_all()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close_all()


__all__ = [
    "DEFAULT_MCP_CONFIG_PATH",
    "MCPServerSpec",
    "ManagedMCPPool",
    "load_mcp_server_specs",
]
