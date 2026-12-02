"""Dual-homed egress gateway sidecar (outbound proxy, Caido tunnel, & control plane)."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import ipaddress
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit


if __package__:
    from synapse.runtime.egress_policy import (
        EgressPolicy,
        check_destination,
        check_request_path,
        is_authorized_target_destination,
        is_blocked_ip,
        normalize_host,
    )
else:
    from egress_policy import (  # type: ignore[import-not-found, no-redef]
        EgressPolicy,
        check_destination,
        check_request_path,
        is_authorized_target_destination,
        is_blocked_ip,
        normalize_host,
    )


_MAX_HEADER_BYTES = 262_144
_MAX_BODY_BYTES = 1_048_576
_PIPE_CHUNK = 65_536
logger = logging.getLogger(__name__)
_HOST_GATEWAY_ALLOWED_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "::1/128",
)


class EgressBlockedError(PermissionError):
    """Raised when an outbound connection violates the active ``EgressPolicy``."""

    def __init__(self, host: str, port: int, reason: str, *, resolved_ip: str = "") -> None:
        self.host = host
        self.port = port
        self.reason = reason
        self.resolved_ip = resolved_ip
        super().__init__(f"Egress blocked to {host}:{port} ({reason})")


@dataclass(frozen=True)
class BlockedEgressRecord:
    """Recorded denied egress attempt exposed over the control API."""

    seq: int
    timestamp: str
    method: str
    host: str
    port: int
    reason: str
    resolved_ip: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize record to JSON-compatible dictionary."""
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "method": self.method,
            "host": self.host,
            "port": self.port,
            "reason": self.reason,
            "resolved_ip": self.resolved_ip,
        }


async def _pipe_streams(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    try:
        while True:
            chunk = await reader.read(_PIPE_CHUNK)
            if not chunk:
                if writer.can_write_eof():
                    with contextlib.suppress(OSError, RuntimeError):
                        writer.write_eof()
                break
            writer.write(chunk)
            await writer.drain()
    except (OSError, asyncio.CancelledError):
        pass


async def _relay_bidirectional(
    client_r: asyncio.StreamReader,
    client_w: asyncio.StreamWriter,
    up_r: asyncio.StreamReader,
    up_w: asyncio.StreamWriter,
    *,
    stop_on_upstream_eof: bool = False,
) -> None:
    """Relay streams two-way while preserving half-close until relay finishes."""
    c2u = asyncio.create_task(_pipe_streams(client_r, up_w))
    u2c = asyncio.create_task(_pipe_streams(up_r, client_w))
    try:
        if stop_on_upstream_eof:
            await u2c
        else:
            await asyncio.gather(c2u, u2c)
    finally:
        for task in (c2u, u2c):
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        with contextlib.suppress(OSError):
            up_w.close()
        with contextlib.suppress(OSError):
            client_w.close()


def _parse_connect_target(target: str) -> tuple[str, int] | None:
    raw = str(target or "").strip()
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1:
            return None
        host = raw[1:end_bracket]
        rem = raw[end_bracket + 1 :]
        if not rem.startswith(":") or not rem[1:].isdigit():
            return None
        return host, int(rem[1:])
    host, sep, port_s = raw.rpartition(":")
    if not sep or not port_s.isdigit():
        return None
    return host, int(port_s)


def _split_headers_and_body_prefix(raw: bytes) -> tuple[str, list[str], bytes]:
    head_bytes, _, body_prefix = raw.partition(b"\r\n\r\n")
    text = head_bytes.decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    return lines[0], lines[1:], body_prefix


def _host_header_hostname(header_lines: list[str]) -> str | None:
    for line in header_lines:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "host":
            raw_val = value.strip()
            if raw_val.startswith("["):
                end_b = raw_val.find("]")
                return raw_val[1:end_b] if end_b != -1 else raw_val
            host_only = raw_val.rsplit(":", 1)[0] if raw_val.count(":") == 1 else raw_val
            return host_only.strip()
    return None


def _is_websocket_upgrade(header_lines: list[str]) -> bool:
    has_upgrade_tok = False
    has_ws = False
    for line in header_lines:
        name, sep, value = line.partition(":")
        if not sep:
            continue
        low_name = name.strip().lower()
        low_val = value.strip().lower()
        if low_name == "connection" and "upgrade" in low_val:
            has_upgrade_tok = True
        elif low_name == "upgrade" and "websocket" in low_val:
            has_ws = True
    return has_upgrade_tok and has_ws


def _rebuild_http_request(
    method: str,
    path_with_query: str,
    version: str,
    header_lines: list[str],
    *,
    websocket_upgrade: bool = False,
) -> bytes:
    out_lines = [f"{method} {path_with_query} {version}"]
    for line in header_lines:
        name, sep, _ = line.partition(":")
        if not sep:
            continue
        low = name.strip().lower()
        if low in ("proxy-connection", "proxy-authenticate", "proxy-authorization", "keep-alive"):
            continue
        if low == "connection" and not websocket_upgrade:
            continue
        out_lines.append(line)
    if not websocket_upgrade:
        out_lines.append("Connection: close")
    return ("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1")


class _HostRateLimiter:
    """Async per-(host, port) pacer enforcing optional ``policy.max_rps``."""

    def __init__(self) -> None:
        self._locks: dict[tuple[str, int], asyncio.Lock] = {}
        self._next_allowed: dict[tuple[str, int], float] = {}

    async def acquire(self, host: str, port: int, max_rps: float | None) -> None:
        if max_rps is None or max_rps <= 0:
            return
        key = (normalize_host(host), port)
        lock = self._locks.setdefault(key, asyncio.Lock())
        interval = 1.0 / float(max_rps)
        async with lock:
            now = time.monotonic()
            ready_at = self._next_allowed.get(key, now)
            if ready_at > now:
                await asyncio.sleep(ready_at - now)
                now = time.monotonic()
            self._next_allowed[key] = now + interval


async def resolve_and_validate_ip(
    host: str,
    port: int,
    policy: EgressPolicy,
) -> tuple[socket.AddressFamily, str]:
    """Resolve *host* once and validate all IPs against SSRF/IMDS/DNS-rebinding rules."""
    allowed, reason = check_destination(host, port, policy)
    if not allowed:
        raise EgressBlockedError(host, port, reason)

    norm_host = normalize_host(host)
    if not norm_host:
        raise EgressBlockedError(host, port, "invalid_hostname")

    try:
        ip_obj = ipaddress.ip_address(norm_host)
    except ValueError:
        return await _resolve_hostname_checked(norm_host, port, policy)

    blocked, block_reason = is_blocked_ip(norm_host, allowed_cidrs=policy.allowed_cidrs)
    if blocked:
        raise EgressBlockedError(
            norm_host,
            port,
            block_reason or "ip_blocked",
            resolved_ip=norm_host,
        )
    fam = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    return fam, norm_host


async def _resolve_hostname_checked(
    norm_host: str,
    port: int,
    policy: EgressPolicy,
) -> tuple[socket.AddressFamily, str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise EgressBlockedError(norm_host, port, f"dns_resolution_failed:{exc}") from exc
    if not infos:
        raise EgressBlockedError(norm_host, port, "dns_no_records")

    chosen: tuple[socket.AddressFamily, str] | None = None
    for family, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        # host.docker.internal:<exact_port> is explicitly allowlisted for local host testing;
        # still reject IMDS/link-local addresses.
        cidrs = (
            _HOST_GATEWAY_ALLOWED_CIDRS
            if norm_host == "host.docker.internal"
            else policy.allowed_cidrs
        )
        blocked, block_reason = is_blocked_ip(ip_str, allowed_cidrs=cidrs)
        if blocked:
            raise EgressBlockedError(
                norm_host,
                port,
                f"dns_rebinding_blocked:{block_reason}",
                resolved_ip=ip_str,
            )
        if chosen is None or (
            norm_host == "host.docker.internal"
            and chosen[0] == socket.AF_INET6
            and family == socket.AF_INET
        ):
            chosen = (family, ip_str)
    if chosen is None:
        raise EgressBlockedError(norm_host, port, "dns_no_records")
    return chosen


class EgressGatewayServer:
    """Async multi-listener sidecar providing proxy, Caido tunnel, and policy control API."""

    def __init__(
        self,
        *,
        policy: EgressPolicy,
        internal_host: str,
        bridge_host: str,
        proxy_port: int = 3128,
        control_port: int = 3129,
        caido_port: int = 48080,
        caido_upstream_host: str = "synapse-kali",
        caido_upstream_port: int = 48080,
        control_token: str = "",
        connect_timeout: float = 10.0,
    ) -> None:
        self._lock = threading.RLock()
        self._policy = policy
        self.internal_host = internal_host
        self.bridge_host = bridge_host
        self.proxy_port = proxy_port
        self.control_port = control_port
        self.caido_port = caido_port
        self.caido_upstream_host = caido_upstream_host
        self.caido_upstream_port = caido_upstream_port
        self._control_token = control_token
        self.connect_timeout = connect_timeout

        self._blocked: deque[BlockedEgressRecord] = deque(maxlen=500)
        self._seq = 0
        self._servers: list[asyncio.Server] = []
        self._rate_limiter = _HostRateLimiter()

    @property
    def policy(self) -> EgressPolicy:
        with self._lock:
            return self._policy

    def set_policy(self, new_policy: EgressPolicy) -> None:
        with self._lock:
            self._policy = new_policy

    def _record_blocked(self, method: str, exc: EgressBlockedError) -> None:
        with self._lock:
            self._seq += 1
            self._blocked.append(
                BlockedEgressRecord(
                    seq=self._seq,
                    timestamp=datetime.now(UTC).isoformat(),
                    method=method,
                    host=exc.host,
                    port=exc.port,
                    reason=exc.reason,
                    resolved_ip=exc.resolved_ip,
                )
            )

    def blocked_since(self, since_seq: int = 0) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            items = [r.to_dict() for r in self._blocked if r.seq > since_seq]
            return items, self._seq

    @staticmethod
    async def _send_http_error(
        writer: asyncio.StreamWriter,
        status_code: int,
        message: str,
    ) -> None:
        label = "Forbidden" if status_code == 403 else "Bad Gateway"
        egress_hdr = "blocked" if status_code == 403 else "upstream-error"
        body = message.encode("utf-8", errors="replace")
        head = (
            f"HTTP/1.1 {status_code} {label}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"X-Synapse-Egress: {egress_hdr}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        with contextlib.suppress(OSError):
            writer.write(head + body)
            await writer.drain()
            writer.close()

    async def _dial_with_retry(
        self,
        ip_str: str,
        port: int,
        family: socket.AddressFamily,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        last_exc: OSError | TimeoutError | None = None
        for attempt in range(2):
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(ip_str, port, family=family),
                    timeout=self.connect_timeout,
                )
            except (OSError, TimeoutError) as exc:
                last_exc = exc
                if attempt == 0:
                    await asyncio.sleep(0.15)
        assert last_exc is not None
        raise last_exc

    async def _open_validated_upstream(
        self,
        *,
        method: str,
        host: str,
        port: int,
        policy: EgressPolicy,
        writer: asyncio.StreamWriter,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        try:
            fam, ip_str = await resolve_and_validate_ip(host, port, policy)
            await self._rate_limiter.acquire(host, port, policy.max_rps)
            return await self._dial_with_retry(ip_str, port, fam)
        except EgressBlockedError as exc:
            self._record_blocked(method, exc)
            await self._send_http_error(writer, 403, f"SYNAPSE egress blocked: {exc.reason}")
        except (OSError, TimeoutError) as exc:
            detail = str(exc) or type(exc).__name__
            await self._send_http_error(writer, 502, f"upstream dial failed: {detail}")
        return None

    async def _handle_connect_tunnel(
        self,
        target: str,
        policy: EgressPolicy,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        parsed_conn = _parse_connect_target(target)
        if parsed_conn is None:
            await self._send_http_error(writer, 400, "invalid CONNECT target")
            return
        host, port = parsed_conn
        upstream = await self._open_validated_upstream(
            method="CONNECT",
            host=host,
            port=port,
            policy=policy,
            writer=writer,
        )
        if upstream is None:
            return
        up_r, up_w = upstream
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await _relay_bidirectional(reader, writer, up_r, up_w)

    async def _handle_http_forward(
        self,
        *,
        method: str,
        target: str,
        version: str,
        header_lines: list[str],
        body_prefix: bytes,
        policy: EgressPolicy,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        sp = urlsplit(target)
        if sp.scheme.lower() != "http" or not sp.hostname:
            blocked_exc = EgressBlockedError(target, 80, "unsupported_proxy_scheme")
            self._record_blocked(method, blocked_exc)
            await self._send_http_error(writer, 403, "SYNAPSE egress blocked: invalid http URI")
            return
        host = sp.hostname
        port = sp.port or 80
        host_hdr = _host_header_hostname(header_lines)
        if (
            host_hdr is not None
            and normalize_host(host_hdr) != normalize_host(host)
            and not is_authorized_target_destination(host, port, policy)
        ):
            blocked_exc = EgressBlockedError(host, port, "host_header_mismatch")
            self._record_blocked(method, blocked_exc)
            await self._send_http_error(writer, 403, "SYNAPSE egress blocked: Host mismatch")
            return

        path_allowed, path_reason = check_request_path(method, sp.path or "/", policy)
        if not path_allowed:
            blocked_exc = EgressBlockedError(host, port, path_reason)
            self._record_blocked(method, blocked_exc)
            await self._send_http_error(writer, 403, f"SYNAPSE egress blocked: {path_reason}")
            return

        upstream = await self._open_validated_upstream(
            method=method,
            host=host,
            port=port,
            policy=policy,
            writer=writer,
        )
        if upstream is None:
            return
        up_r, up_w = upstream
        rel_path = sp.path or "/"
        if sp.query:
            rel_path += f"?{sp.query}"
        ws_upgrade = _is_websocket_upgrade(header_lines)
        outbound_head = _rebuild_http_request(
            method,
            rel_path,
            version,
            header_lines,
            websocket_upgrade=ws_upgrade,
        )
        up_w.write(outbound_head + body_prefix)
        await up_w.drain()
        await _relay_bidirectional(
            reader,
            writer,
            up_r,
            up_w,
            stop_on_upstream_eof=(not ws_upgrade),
        )

    async def _handle_proxy_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            if len(raw) > _MAX_HEADER_BYTES:
                await self._send_http_error(writer, 400, "headers too large")
                return
        except (asyncio.IncompleteReadError, TimeoutError, asyncio.LimitOverrunError, OSError):
            with contextlib.suppress(OSError):
                writer.close()
            return

        req_line, header_lines, body_prefix = _split_headers_and_body_prefix(raw)
        parts = req_line.split()
        if len(parts) < 2:
            with contextlib.suppress(OSError):
                writer.close()
            return
        method = parts[0].upper()
        target = parts[1]
        version = parts[2] if len(parts) > 2 else "HTTP/1.1"
        active_policy = self.policy

        if method == "CONNECT":
            await self._handle_connect_tunnel(target, active_policy, reader, writer)
            return
        await self._handle_http_forward(
            method=method,
            target=target,
            version=version,
            header_lines=header_lines,
            body_prefix=body_prefix,
            policy=active_policy,
            reader=reader,
            writer=writer,
        )

    async def _handle_caido_tunnel(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            up_r, up_w = await asyncio.wait_for(
                asyncio.open_connection(self.caido_upstream_host, self.caido_upstream_port),
                timeout=self.connect_timeout,
            )
        except (OSError, TimeoutError):
            with contextlib.suppress(OSError):
                writer.close()
            return
        await _relay_bidirectional(reader, writer, up_r, up_w)

    async def _send_control_json(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: dict[str, Any],
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        status_text = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found"}.get(
            status_code, "Error"
        )
        head = (
            f"HTTP/1.1 {status_code} {status_text}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(raw)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        with contextlib.suppress(OSError):
            writer.write(head + raw)
            await writer.drain()
            writer.close()

    def _authorized_control_headers(self, header_lines: list[str]) -> bool:
        expected = self._control_token
        if not expected:
            return True
        for line in header_lines:
            name, sep, val = line.partition(":")
            if sep and name.strip().lower() == "authorization":
                raw = val.strip()
                if raw.lower().startswith("bearer "):
                    return hmac.compare_digest(raw[7:].strip(), expected)
        return False

    async def _handle_put_policy(
        self,
        header_lines: list[str],
        body_prefix: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        content_len = 0
        for line in header_lines:
            name, sep, val = line.partition(":")
            if sep and name.strip().lower() == "content-length" and val.strip().isdigit():
                content_len = int(val.strip())
                break
        if content_len > _MAX_BODY_BYTES:
            await self._send_control_json(writer, 400, {"error": "body too large"})
            return
        rem = max(0, content_len - len(body_prefix))
        try:
            tail = await asyncio.wait_for(reader.readexactly(rem), timeout=10.0) if rem else b""
        except (asyncio.IncompleteReadError, TimeoutError, OSError):
            with contextlib.suppress(OSError):
                writer.close()
            return
        body_bytes = body_prefix + tail
        try:
            parsed = json.loads(body_bytes.decode("utf-8"))
            updated = EgressPolicy.from_dict(parsed)
        except (ValueError, TypeError) as exc:
            await self._send_control_json(writer, 400, {"error": str(exc)})
            return
        self.set_policy(updated)
        await self._send_control_json(writer, 200, updated.to_dict())

    async def _route_control_request(
        self,
        *,
        method: str,
        raw_path: str,
        header_lines: list[str],
        body_prefix: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        sp = urlsplit(raw_path)
        path = sp.path
        if method == "GET" and path == "/healthz":
            with self._lock:
                mode = self._policy.mode
                bcount = len(self._blocked)
            await self._send_control_json(
                writer,
                200,
                {"ok": True, "mode": mode, "blocked_count": bcount},
            )
            return
        if method == "GET" and path == "/policy":
            await self._send_control_json(writer, 200, self.policy.to_dict())
            return
        if method == "PUT" and path == "/policy":
            await self._handle_put_policy(header_lines, body_prefix, reader, writer)
            return
        if method == "GET" and path == "/blocked":
            since_raw = parse_qs(sp.query).get("since", ["0"])[0]
            since = int(since_raw) if since_raw.isdigit() else 0
            events, next_seq = self.blocked_since(since)
            await self._send_control_json(writer, 200, {"events": events, "next_seq": next_seq})
            return
        await self._send_control_json(writer, 404, {"error": "not_found"})

    async def _handle_control_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except (asyncio.IncompleteReadError, TimeoutError, asyncio.LimitOverrunError, OSError):
            with contextlib.suppress(OSError):
                writer.close()
            return
        req_line, header_lines, body_prefix = _split_headers_and_body_prefix(raw)
        parts = req_line.split()
        if len(parts) < 2:
            with contextlib.suppress(OSError):
                writer.close()
            return
        method, raw_path = parts[0].upper(), parts[1]
        if not self._authorized_control_headers(header_lines):
            await self._send_control_json(writer, 401, {"error": "unauthorized"})
            return
        await self._route_control_request(
            method=method,
            raw_path=raw_path,
            header_lines=header_lines,
            body_prefix=body_prefix,
            reader=reader,
            writer=writer,
        )

    async def start(self) -> None:
        """Bind proxy (:3128 internal), Caido tunnel (:48080 bridge), and control (:3129 bridge)."""
        stream_limit = 262_144
        proxy_srv = await asyncio.start_server(
            self._handle_proxy_client,
            self.internal_host,
            self.proxy_port,
            limit=stream_limit,
        )
        ctrl_srv = await asyncio.start_server(
            self._handle_control_client,
            self.bridge_host,
            self.control_port,
            limit=stream_limit,
        )
        caido_srv = await asyncio.start_server(
            self._handle_caido_tunnel,
            self.bridge_host,
            self.caido_port,
            limit=stream_limit,
        )
        self._servers = [proxy_srv, ctrl_srv, caido_srv]
        self.proxy_port = int(proxy_srv.sockets[0].getsockname()[1])
        self.control_port = int(ctrl_srv.sockets[0].getsockname()[1])
        self.caido_port = int(caido_srv.sockets[0].getsockname()[1])

    async def close(self) -> None:
        """Stop all listeners cleanly."""
        for srv in self._servers:
            srv.close()
        for srv in self._servers:
            with contextlib.suppress(Exception):
                await srv.wait_closed()
        self._servers.clear()


def _detect_dual_homed_ips() -> tuple[str, str]:
    """Detect ``(bridge_ip, internal_ip)`` cleanly inside a dual-homed Docker sidecar."""
    env_bridge = os.environ.get("SYNAPSE_EGRESS_BRIDGE_IP", "").strip()
    env_internal = os.environ.get("SYNAPSE_EGRESS_INTERNAL_IP", "").strip()
    if env_bridge and env_internal:
        return env_bridge, env_internal

    ip_bin = shutil.which("ip") or "/sbin/ip"
    default_dev = ""
    try:
        route_raw = subprocess.check_output(  # noqa: S603
            [ip_bin, "-4", "-j", "route", "show", "default"],
            text=True,
        )
        routes = json.loads(route_raw)
        if routes and isinstance(routes, list):
            default_dev = str(routes[0].get("dev") or "")
    except Exception as exc:  # noqa: BLE001
        logger.debug("Default route lookup failed in sidecar: %s", exc)
        default_dev = ""

    bridge_ip = env_bridge
    internal_ip = env_internal
    try:
        addr_raw = subprocess.check_output(  # noqa: S603
            [ip_bin, "-4", "-j", "addr", "show"],
            text=True,
        )
        ifaces = json.loads(addr_raw)
        for iface in ifaces:
            ifname = str(iface.get("ifname") or "")
            if ifname == "lo":
                continue
            for info in iface.get("addr_info") or ():
                if info.get("family") != "inet":
                    continue
                local_ip = str(info.get("local") or "")
                if not local_ip or local_ip.startswith("127."):
                    continue
                if ifname == default_dev and not bridge_ip:
                    bridge_ip = local_ip
                elif ifname != default_dev and not internal_ip:
                    internal_ip = local_ip
    except Exception as exc:  # noqa: BLE001
        logger.debug("Interface IP lookup failed in sidecar: %s", exc)

    return (bridge_ip or "127.0.0.1"), (internal_ip or bridge_ip or "127.0.0.1")


async def _run_entrypoint() -> None:
    raw_policy = os.environ.get("SYNAPSE_EGRESS_POLICY_JSON", "{}")
    policy = EgressPolicy.from_dict(json.loads(raw_policy))
    token = os.environ.get("SYNAPSE_EGRESS_TOKEN", "").strip()
    proxy_port = int(os.environ.get("SYNAPSE_EGRESS_PROXY_PORT", "3128"))
    control_port = int(os.environ.get("SYNAPSE_EGRESS_CONTROL_PORT", "3129"))
    caido_port = int(os.environ.get("SYNAPSE_CAIDO_TUNNEL_PORT", "48080"))
    caido_host = os.environ.get("SYNAPSE_CAIDO_UPSTREAM_HOST", "synapse-kali").strip()
    caido_up_port = int(os.environ.get("SYNAPSE_CAIDO_UPSTREAM_PORT", "48080"))

    # Wait briefly for Docker to attach the second (--internal) NIC if connected post-start.
    bridge_ip, internal_ip = "127.0.0.1", "127.0.0.1"
    for _ in range(50):
        bridge_ip, internal_ip = _detect_dual_homed_ips()
        if internal_ip != bridge_ip or os.environ.get("SYNAPSE_EGRESS_INTERNAL_IP"):
            break
        await asyncio.sleep(0.1)

    server = EgressGatewayServer(
        policy=policy,
        internal_host=internal_ip,
        bridge_host=bridge_ip,
        proxy_port=proxy_port,
        control_port=control_port,
        caido_port=caido_port,
        caido_upstream_host=caido_host,
        caido_upstream_port=caido_up_port,
        control_token=token,
    )
    await server.start()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)
    try:
        await stop_event.wait()
    finally:
        await server.close()


if __name__ == "__main__":
    asyncio.run(_run_entrypoint())
