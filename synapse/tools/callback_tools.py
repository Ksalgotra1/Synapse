"""OAST / out-of-band HTTP callback collector tools (local loopback HTTP + interactsh support)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from synapse.tools.nullish import clean_optional


logger = logging.getLogger(__name__)
_MAX_BODY_PREVIEW = 1024
_MAX_HITS_PER_TOKEN = 100


class CallbackStore:
    """Thread-safe local HTTP callback collector and hit ledger for OOB/SSRF proof."""

    def __init__(self, run_dir: Path | None = None) -> None:
        self.run_dir = run_dir
        self._lock = threading.Lock()
        self._tokens: dict[str, dict[str, Any]] = {}
        self._hits: list[dict[str, Any]] = []
        self._server: asyncio.Server | None = None
        self._port: int | None = None
        self._server_lock: asyncio.Lock | None = None

    async def ensure_local_server(self) -> int:
        if self._server is not None and self._port is not None:
            return self._port
        if self._server_lock is None:
            self._server_lock = asyncio.Lock()
        async with self._server_lock:
            if self._server is not None and self._port is not None:
                return self._port
            server = await asyncio.start_server(
                self._handle_http_conn, host="127.0.0.1", port=0
            )
            sockets = server.sockets
            if not sockets:
                server.close()
                await server.wait_closed()
                raise RuntimeError("Failed to bind local callback server socket.")
            self._server = server
            self._port = int(sockets[0].getsockname()[1])
            return self._port

    async def aclose(self) -> None:
        server = self._server
        self._server = None
        self._port = None
        if server is not None:
            server.close()
            with contextlib.suppress(Exception):
                await server.wait_closed()

    def ingest_raw_http(self, raw: bytes, *, remote_addr: str = "") -> dict[str, Any]:
        """Parse and record an incoming raw HTTP callback request into the hit ledger."""
        text = raw.decode("utf-8", errors="replace")
        head, sep, body = text.partition("\r\n\r\n")
        if not sep:
            head, _, body = text.partition("\n\n")
        lines = head.splitlines()
        first = lines[0].split(" ") if lines else ["GET", "/"]
        method = first[0] if len(first) >= 1 else "GET"
        target = first[1] if len(first) >= 2 else "/"
        path_part, _, query_part = target.partition("?")
        headers: dict[str, str] = {}
        for line in lines[1:30]:
            if ":" in line:
                hk, hv = line.split(":", 1)
                headers[hk.strip().lower()] = hv.strip()

        token = self._match_token(path_part)
        hit = {
            "token": token,
            "method": method.upper(),
            "path": path_part,
            "query": query_part,
            "headers": headers,
            "body_preview": body[:_MAX_BODY_PREVIEW],
            "remote_addr": remote_addr,
            "received_at": datetime.now(UTC).isoformat(),
        }
        with self._lock:
            token_count = sum(1 for h in self._hits if h["token"] == token)
            if token is None or token_count < _MAX_HITS_PER_TOKEN:
                self._hits.append(hit)
        return hit

    async def _handle_http_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(8192), timeout=2.0)
            peer = writer.get_extra_info("peername")
            remote_addr = str(peer[0]) if isinstance(peer, tuple) and peer else ""
            self.ingest_raw_http(raw, remote_addr=remote_addr)

            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            writer.write(resp)
            await writer.drain()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Callback listener connection error: %s", exc)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def _match_token(self, path_part: str) -> str | None:
        parts = [p for p in path_part.split("/") if p]
        with self._lock:
            for part in parts:
                if part in self._tokens:
                    return part
        return parts[-1] if parts else None

    def register_token(self, *, label: str, agent_id: str) -> str:
        token = f"cb-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._tokens[token] = {
                "token": token,
                "label": label,
                "agent_id": agent_id,
                "created_at": datetime.now(UTC).isoformat(),
            }
        return token

    def query_hits(self, token: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if token is None:
                return [dict(h) for h in self._hits]
            return [dict(h) for h in self._hits if h.get("token") == token]


def _callback_store(ctx: RunContextWrapper[Any]) -> CallbackStore:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    existing = inner.get("callback_store") or inner.get("_cached_callback_store")
    if isinstance(existing, CallbackStore):
        return existing
    raw_dir = inner.get("run_dir")
    created = CallbackStore(Path(str(raw_dir)) if raw_dir else None)
    if isinstance(ctx.context, dict):
        ctx.context["_cached_callback_store"] = created
    return created


@function_tool(timeout=30)
async def create_callback_url(
    ctx: RunContextWrapper[Any],
    label: str = "probe",
    use_target_local_alias: bool = False,
) -> str:
    """Create a unique OOB HTTP callback URL backed by the mission callback collector."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    agent_id = str(inner.get("agent_id") or "agent")
    store = _callback_store(ctx)
    token = store.register_token(label=(clean_optional(label) or "probe"), agent_id=agent_id)

    external_base = clean_optional(os.environ.get("SYNAPSE_OAST_BASE_URL"))
    if external_base:
        url = f"{external_base.rstrip('/')}/{token}"
        return json.dumps(
            {"success": True, "token": token, "callback_url": url, "mode": "external_oast"},
            ensure_ascii=False,
        )

    port = await store.ensure_local_server()
    host = "target.local" if use_target_local_alias else "127.0.0.1"
    url = f"http://{host}:{port}/cb/{token}"
    return json.dumps(
        {
            "success": True,
            "token": token,
            "callback_url": url,
            "port": port,
            "mode": "local_http",
        },
        ensure_ascii=False,
    )


@function_tool(timeout=30)
async def poll_callbacks(
    ctx: RunContextWrapper[Any],
    token: str | None = None,
    wait_seconds: float = 0.0,
) -> str:
    """Poll recorded out-of-band HTTP callback hits, optionally filtered by *token*."""
    store = _callback_store(ctx)
    clean_tok = clean_optional(token)
    delay = max(0.0, min(float(wait_seconds), 10.0))
    if delay > 0.0 and not store.query_hits(clean_tok):
        deadline = asyncio.get_running_loop().time() + delay
        while asyncio.get_running_loop().time() < deadline:
            if store.query_hits(clean_tok):
                break
            await asyncio.sleep(0.1)

    hits = store.query_hits(clean_tok)
    return json.dumps(
        {"success": True, "count": len(hits), "token": clean_tok, "hits": hits},
        ensure_ascii=False,
    )


CALLBACK_TOOLS = [create_callback_url, poll_callbacks]

__all__ = [
    "CALLBACK_TOOLS",
    "CallbackStore",
    "create_callback_url",
    "poll_callbacks",
]
