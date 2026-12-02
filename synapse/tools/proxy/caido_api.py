"""Shared Caido proxy helpers and sandbox-importable ``caido_api`` module."""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
import os
import posixpath
import re
import threading
import time
import urllib.request
import weakref
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlsplit, urlunparse


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    import httpx
    from caido_sdk_client import Client
    from caido_sdk_client import Client as CaidoClient
    from caido_sdk_client.types import ConnectionInfoInput


RequestPart = Literal["request", "response"]
SortBy = Literal[
    "timestamp",
    "host",
    "method",
    "path",
    "status_code",
    "response_time",
    "response_size",
    "source",
]
SortOrder = Literal["asc", "desc"]
ScopeAction = Literal["get", "list", "create", "update", "delete"]
SitemapDepth = Literal["DIRECT", "ALL"]
_SITEMAP_PAGE_SIZE = 30

_DEFAULT_CAIDO_URL = "http://127.0.0.1:48080"
_LOOP_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)
_LOOP_CLIENTS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, Client]] = (
    weakref.WeakKeyDictionary()
)
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _loop_lock_and_cache() -> tuple[asyncio.Lock, dict[str, Client]]:
    loop = asyncio.get_running_loop()
    lock = _LOOP_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _LOOP_LOCKS[loop] = lock
    cache = _LOOP_CLIENTS.get(loop)
    if cache is None:
        cache = {}
        _LOOP_CLIENTS[loop] = cache
    return lock, cache
_REQ_FIELD_MAP: dict[SortBy, tuple[str, str]] = {
    "timestamp": ("req", "created_at"),
    "host": ("req", "host"),
    "method": ("req", "method"),
    "path": ("req", "path"),
    "source": ("req", "source"),
    "status_code": ("resp", "code"),
    "response_time": ("resp", "roundtrip"),
    "response_size": ("resp", "length"),
}


def caido_url() -> str:
    return os.environ.get("SYNAPSE_CAIDO_URL", _DEFAULT_CAIDO_URL).rstrip("/")


def _graphql_url() -> str:
    base_url = caido_url()
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid Caido URL: {base_url}")
    return f"{base_url}/graphql"


def _login_as_guest() -> str:
    body = json.dumps({"query": "mutation { loginAsGuest { token { accessToken } } }"}).encode(
        "utf-8"
    )
    req = urllib.request.Request(  # noqa: S310
        _graphql_url(),
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=10) as resp:  # nosec B310
        payload = json.loads(resp.read())
    return str(payload["data"]["loginAsGuest"]["token"]["accessToken"])


def _env_excluded_paths() -> list[str]:
    raw = os.environ.get("SYNAPSE_EXCLUDED_PATHS_JSON", "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    return [str(item).strip() for item in parsed if str(item).strip()]


def _env_max_rps() -> float | None:
    raw = os.environ.get("SYNAPSE_MAX_RPS", "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    return val if val > 0 else None


def _normalize_http_path(raw_url_or_path: str) -> str:
    raw = str(raw_url_or_path or "/").strip() or "/"
    if _URL_SCHEME_RE.match(raw):
        path = urlsplit(raw).path or "/"
    else:
        path = raw.split("#", 1)[0].split("?", 1)[0] or "/"
    for _ in range(2):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    collapsed = re.sub(r"/+", "/", path.replace("\\", "/"))
    norm = posixpath.normpath(collapsed)
    if norm in ("", ".", "/"):
        return "/"
    return "/" + norm.lstrip("/")


def check_excluded_path(
    method: str,
    raw_url_or_path: str,
    excluded_paths: Sequence[str] | None = None,
) -> tuple[bool, str]:
    """Check *method* and *raw_url_or_path* against configured excluded path patterns."""
    rules = list(excluded_paths) if excluded_paths is not None else _env_excluded_paths()
    if not rules:
        return True, "path_allowed"
    norm_method = str(method or "GET").strip().upper()
    norm_path = _normalize_http_path(raw_url_or_path)
    for raw_rule in rules:
        rule = str(raw_rule or "").strip()
        if not rule:
            continue
        parts = rule.split(None, 1)
        if len(parts) == 2 and parts[0].isalpha():
            rule_method, rule_glob = parts[0].upper(), parts[1].strip()
            if rule_method not in ("*", norm_method):
                continue
        else:
            rule_glob = rule
        if any(ch in rule_glob for ch in "*?["):
            matched = fnmatch.fnmatchcase(norm_path, rule_glob)
        else:
            norm_rule = _normalize_http_path(rule_glob)
            prefix = norm_rule.rstrip("/")
            matched = norm_path == norm_rule or (
                bool(prefix) and norm_path.startswith(prefix + "/")
            )
        if matched:
            return False, f"excluded_path:{rule}"
    return True, "path_allowed"


class _HostRatePacer:
    """Thread-safe per-(host, port) minimum-interval pacer for sync/async HTTP clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_allowed: dict[tuple[str, int], float] = {}

    def _reserve_delay(self, url: str, max_rps: float | None) -> float:
        if max_rps is None or max_rps <= 0:
            return 0.0
        parsed = urlsplit(str(url or ""))
        host = (parsed.hostname or "").lower()
        if not host:
            return 0.0
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        port = int(parsed.port or default_port)
        interval = 1.0 / float(max_rps)
        key = (host, port)
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next_allowed.get(key, now))
            self._next_allowed[key] = scheduled + interval
            return max(0.0, scheduled - now)

    def acquire_sync(self, url: str, max_rps: float | None) -> None:
        delay = self._reserve_delay(url, max_rps)
        if delay > 0:
            time.sleep(delay)

    async def acquire_async(self, url: str, max_rps: float | None) -> None:
        delay = self._reserve_delay(url, max_rps)
        if delay > 0:
            await asyncio.sleep(delay)


_HOST_PACER = _HostRatePacer()


async def pace_request_async(url: str, max_rps: float | None = None) -> None:
    """Await any per-host pacing delay required by *max_rps* or ``SYNAPSE_MAX_RPS``."""
    effective_rps = max_rps if (max_rps is not None and max_rps > 0) else _env_max_rps()
    await _HOST_PACER.acquire_async(url, effective_rps)


def make_http_client(
    *,
    timeout: float = 15.0,
    verify: str | bool | None = None,
    follow_redirects: bool = False,
    **kwargs: Any,
) -> httpx.Client:
    """Return a synchronous ``httpx.Client`` pinned to Caido (ignores ``NO_PROXY``)."""
    import httpx as httpx_mod

    ca_path = "/app/certs/ca.crt"
    resolved_verify: str | bool = (
        verify if verify is not None else (ca_path if Path(ca_path).exists() else True)
    )
    user_hooks = dict(kwargs.pop("event_hooks", None) or {})
    request_hooks = list(user_hooks.get("request") or ())

    def _guardrail_request_hook(request: httpx_mod.Request) -> None:
        allowed, reason = check_excluded_path(request.method, str(request.url))
        if not allowed:
            raise PermissionError(f"Blocked by mission excluded_paths guardrail: {reason}")
        _HOST_PACER.acquire_sync(str(request.url), _env_max_rps())

    user_hooks["request"] = [_guardrail_request_hook, *request_hooks]
    return httpx_mod.Client(
        proxy=caido_url(),
        trust_env=False,
        verify=resolved_verify,
        timeout=timeout,
        follow_redirects=follow_redirects,
        event_hooks=user_hooks,
        **kwargs,
    )


async def _new_client() -> Client:
    from caido_sdk_client import Client, TokenAuthOptions

    token = await asyncio.to_thread(_login_as_guest)
    client = Client(caido_url(), auth=TokenAuthOptions(token=token))
    await client.connect()
    return client


async def get_client() -> Client:
    """Return the cached Caido SDK client for the active loop, creating one under lock if absent."""
    lock, cache = _loop_lock_and_cache()
    async with lock:
        client = cache.get("default")
        if client is None:
            client = await _new_client()
            cache["default"] = client
        return client


async def call_with_client[T](fn: Callable[[Client], Awaitable[T]]) -> T:
    """Serialize *fn* over the per-loop Caido GraphQL transport lock."""
    lock, cache = _loop_lock_and_cache()
    async with lock:
        client = cache.get("default")
        if client is None:
            client = await _new_client()
            cache["default"] = client
        return await fn(client)


async def close_client() -> None:
    lock, cache = _loop_lock_and_cache()
    async with lock:
        client = cache.pop("default", None)
    if client is not None:
        await client.aclose()


async def list_requests_with_client(
    client: CaidoClient,
    *,
    httpql_filter: str | None = None,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> Any:
    builder = client.request.list().first(first)
    if httpql_filter:
        builder = builder.filter(httpql_filter)
    if after:
        builder = builder.after(after)
    if scope_id:
        builder = builder.scope(scope_id)
    target, field = _REQ_FIELD_MAP[sort_by]
    builder = (builder.descending if sort_order == "desc" else builder.ascending)(target, field)
    return await builder.execute()


async def get_request_with_client(
    client: CaidoClient,
    request_id: str,
    *,
    part: RequestPart = "request",
) -> Any:
    del part
    from caido_sdk_client.types import RequestGetOptions

    opts = RequestGetOptions(request_raw=True, response_raw=True)
    return await client.request.get(request_id, opts)


_FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})


def build_raw_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str,
) -> tuple[ConnectionInfoInput, bytes]:
    """Serialize an HTTP/1.1 request, clearing stale framing headers per RFC 7230."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")
    is_tls = parsed.scheme.lower() == "https"
    host = parsed.hostname or ""
    port = parsed.port or (443 if is_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    final_headers = {**headers}
    final_headers.setdefault("Host", parsed.netloc)
    final_headers.setdefault(
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    )
    final_headers = {k: v for k, v in final_headers.items() if k.lower() not in _FRAMING_HEADERS}
    if body:
        final_headers["Content-Length"] = str(len(body.encode("utf-8")))

    from caido_sdk_client.types import ConnectionInfoInput

    lines = [f"{method.upper()} {path} HTTP/1.1"]
    lines.extend(f"{k}: {v}" for k, v in final_headers.items())
    raw = ("\r\n".join(lines) + "\r\n\r\n" + body).encode("utf-8")
    return ConnectionInfoInput(host=host, port=port, is_tls=is_tls), raw


_RESPONSE_BODY_MAX_CHARS = 8192


def parse_raw_response(raw_bytes: bytes | None) -> dict[str, Any] | None:
    """Parse raw HTTP response bytes into status/headers/bounded body."""
    if not raw_bytes:
        return None
    try:
        head, _, body_bytes = raw_bytes.partition(b"\r\n\r\n")
        if not body_bytes and b"\n\n" in raw_bytes:
            head, _, body_bytes = raw_bytes.partition(b"\n\n")
        lines = head.decode("iso-8859-1", errors="replace").splitlines()
        if not lines:
            return None
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[1].isdigit():
            return None
        status_code = int(status_parts[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
        body_text = body_bytes.decode("utf-8", errors="replace")
        body_truncated = len(body_text) > _RESPONSE_BODY_MAX_CHARS
        if body_truncated:
            body_text = body_text[:_RESPONSE_BODY_MAX_CHARS]
        return {
            "status_code": status_code,
            "length": len(body_bytes),
            "headers": headers,
            "body": body_text,
            "body_truncated": body_truncated,
        }
    except Exception:  # noqa: BLE001
        return None


_SUPPORTED_MODIFICATION_KEYS = frozenset(
    {"method", "url", "path", "params", "query", "raw_query", "headers", "body", "cookies"}
)


def _validate_modification_keys(modifications: dict[str, Any]) -> None:
    unknown = sorted(set(modifications) - _SUPPORTED_MODIFICATION_KEYS)
    if unknown:
        supported = ", ".join(sorted(_SUPPORTED_MODIFICATION_KEYS))
        raise ValueError(
            f"Unsupported modifications key(s): {', '.join(unknown)}. Supported keys: {supported}"
        )


def parse_raw_request(raw_content: str) -> dict[str, Any]:
    """Parse raw HTTP/1.x request text into method, url_path, headers, and body."""
    lines = raw_content.splitlines()
    if not lines:
        raise ValueError("Empty raw request")
    first = lines[0].strip()
    if " " not in first:
        raise ValueError("Invalid request line format")
    method, rest = first.split(" ", 1)
    url_path = rest.rsplit(" HTTP/", 1)[0] if " HTTP/" in rest else rest.split(" ", 1)[0]
    if not method or not url_path:
        raise ValueError("Invalid request line format")

    parsed_headers: dict[str, str] = {}
    body_start = len(lines)
    for i, line in enumerate(lines[1:], 1):
        if line.strip() == "":
            body_start = i + 1
            break
        if ":" in line:
            key, value = line.split(":", 1)
            parsed_headers[key.strip()] = value.strip()

    body = "\n".join(lines[body_start:]) if body_start < len(lines) else ""
    return {"method": method, "url_path": url_path, "headers": parsed_headers, "body": body}


def full_url_from_components(
    original: Any,
    components: dict[str, Any],
    modifications: dict[str, Any],
) -> str:
    _validate_modification_keys(modifications)
    if "url" in modifications:
        return str(modifications["url"])
    headers = components["headers"]
    host_header = headers.get("Host") or headers.get("host") or original.host
    scheme = "https" if original.is_tls else "http"
    if "path" in modifications:
        raw_path = str(modifications["path"])
        if not raw_path.startswith("/"):
            raw_path = f"/{raw_path}"
        return f"{scheme}://{host_header}{raw_path}"
    return f"{scheme}://{host_header}{components['url_path']}"


def _apply_query_modifications(final_url: str, modifications: dict[str, Any]) -> str:
    if "raw_query" in modifications:
        raw_q = str(modifications["raw_query"]).lstrip("?")
        return urlunparse(urlparse(final_url)._replace(query=raw_q))
    query_override = modifications.get("query")
    if isinstance(query_override, str):
        return urlunparse(urlparse(final_url)._replace(query=query_override.lstrip("?")))

    merged_updates: dict[str, Any] = {}
    if isinstance(modifications.get("params"), dict):
        merged_updates.update(modifications["params"])
    if isinstance(query_override, dict):
        merged_updates.update(query_override)
    if not merged_updates:
        return final_url

    parsed = urlparse(final_url)
    existing = {
        k: v[0] if v else ""
        for k, v in parse_qs(parsed.query, keep_blank_values=True).items()
    }
    for key, val in merged_updates.items():
        if val is None:
            existing.pop(key, None)
        else:
            existing[key] = str(val)
    return urlunparse(parsed._replace(query=urlencode(existing, quote_via=quote)))


def _apply_header_modifications(headers: dict[str, str], updates: dict[str, Any]) -> None:
    for key, val in updates.items():
        key_lower = str(key).lower()
        for existing_key in [k for k in headers if k.lower() == key_lower]:
            headers.pop(existing_key, None)
        if val is not None:
            headers[str(key)] = str(val)


def _apply_cookie_modifications(headers: dict[str, str], updates: dict[str, Any]) -> None:
    cookies: dict[str, str] = {}
    existing_cookie = headers.get("Cookie") or headers.get("cookie")
    if existing_cookie:
        for cookie in existing_cookie.split(";"):
            if "=" in cookie:
                k, v = cookie.split("=", 1)
                cookies[k.strip()] = v.strip()
    for key, val in updates.items():
        if val is None:
            cookies.pop(key, None)
        else:
            cookies[key] = str(val)
    headers.pop("cookie", None)
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    else:
        headers.pop("Cookie", None)


def apply_modifications(
    components: dict[str, Any],
    modifications: dict[str, Any],
    full_url: str,
) -> dict[str, Any]:
    """Overlay url, path, query/params, raw_query, headers, body, and cookies onto a request."""
    _validate_modification_keys(modifications)
    headers = dict(components["headers"])
    body = components["body"]
    final_url = _apply_query_modifications(full_url, modifications)

    if isinstance(modifications.get("headers"), dict):
        _apply_header_modifications(headers, modifications["headers"])
    if "body" in modifications:
        raw_body = modifications["body"]
        if isinstance(raw_body, dict | list):
            body = json.dumps(raw_body, ensure_ascii=False)
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        else:
            body = str(raw_body)
    if isinstance(modifications.get("cookies"), dict):
        _apply_cookie_modifications(headers, modifications["cookies"])

    return {
        "method": str(modifications.get("method") or components["method"]),
        "url": final_url,
        "headers": headers,
        "body": body,
    }


logger = logging.getLogger(__name__)

_REPLAY_SEND_TIMEOUT_SECONDS = 30.0
_REPLAY_POLL_INITIAL_DELAY_SECONDS = 3.0
_REPLAY_POLL_INTERVAL_SECONDS = 0.50


def _normalize_replay_status(status: Any) -> str:
    if hasattr(status, "value"):
        return str(status.value)
    return str(status)


async def _poll_replay_session_entry(session: Any) -> Any:
    """Fallback poll for replay completion when WS task events lag or drop."""
    await asyncio.sleep(_REPLAY_POLL_INITIAL_DELAY_SECONDS)
    while True:
        try:
            conn = await session.entries().last(5).execute()
            for edge in reversed(getattr(conn, "edges", ()) or ()):
                entry = edge.node
                if (
                    getattr(entry, "response", None) is not None
                    or getattr(entry, "error", None) is not None
                ):
                    return entry
        except Exception as exc:  # noqa: BLE001
            logger.debug("Caido replay entry poll retrying after transient error: %s", exc)
        await asyncio.sleep(_REPLAY_POLL_INTERVAL_SECONDS)


def _extract_entry_request_id(entry: Any) -> str | None:
    req = getattr(entry, "request", None)
    req_id = getattr(req, "id", None) if req is not None else None
    return str(req_id) if req_id not in (None, "") else None


def _replay_result_from_entry(session_id: str, entry: Any, started: float) -> dict[str, Any]:
    elapsed_ms = int((time.time() - started) * 1000)
    response = getattr(entry, "response", None)
    response_raw = getattr(response, "raw", None) if response is not None else None
    entry_error = getattr(entry, "error", None)
    return {
        "session_id": session_id,
        "request_id": _extract_entry_request_id(entry),
        "status": "ERROR" if entry_error else "DONE",
        "error": entry_error,
        "elapsed_ms": elapsed_ms,
        "response_raw": response_raw,
    }


def _replay_result_from_send(session_id: str, result: Any, started: float) -> dict[str, Any]:
    elapsed_ms = int((time.time() - started) * 1000)
    entry = getattr(result, "entry", None)
    response = getattr(entry, "response", None) if entry is not None else None
    response_raw = getattr(response, "raw", None) if response is not None else None
    return {
        "session_id": session_id,
        "request_id": _extract_entry_request_id(entry),
        "status": _normalize_replay_status(result.status),
        "error": result.error,
        "elapsed_ms": elapsed_ms,
        "response_raw": response_raw,
    }


async def replay_send_raw(
    client: CaidoClient,
    *,
    raw: bytes,
    connection: ConnectionInfoInput,
) -> dict[str, Any]:
    """Send raw HTTP bytes through Caido replay and capture status/response."""
    from caido_sdk_client.types import ReplaySendOptions

    started = time.time()
    session = await client.replay.sessions.create()
    session_id = str(session.id)
    opts = ReplaySendOptions(raw=raw, connection=connection)
    send_task: asyncio.Task[Any] = asyncio.create_task(client.replay.send(session.id, opts))
    tasks: list[asyncio.Task[Any]] = [send_task]
    poll_task: asyncio.Task[Any] | None = None
    if callable(getattr(session, "entries", None)):
        poll_task = asyncio.create_task(_poll_replay_session_entry(session))
        tasks.append(poll_task)

    try:
        done, _ = await asyncio.wait(
            tasks,
            timeout=_REPLAY_SEND_TIMEOUT_SECONDS,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            elapsed_ms = int((time.time() - started) * 1000)
            return {
                "session_id": session_id,
                "request_id": None,
                "status": "ERROR",
                "error": (
                    f"Caido replay dispatch did not complete within "
                    f"{_REPLAY_SEND_TIMEOUT_SECONDS:.0f}s — verify target host/port reachability."
                ),
                "elapsed_ms": elapsed_ms,
                "response_raw": None,
            }
        if send_task in done:
            try:
                result = send_task.result()
            except Exception as exc:
                if "Transport is already connected" not in str(exc):
                    raise
                if poll_task is not None and not poll_task.done():
                    poll_task.cancel()
                    await asyncio.gather(poll_task, return_exceptions=True)
                await asyncio.sleep(0.25)
                result = await client.replay.send(session.id, opts)
            return _replay_result_from_send(session_id, result, started)
        assert poll_task is not None
        return _replay_result_from_entry(session_id, poll_task.result(), started)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def scope_list(client: CaidoClient) -> Any:
    return await client.scope.list()


async def scope_get(client: CaidoClient, scope_id: str) -> Any:
    return await client.scope.get(scope_id)


async def scope_create(
    client: CaidoClient,
    *,
    name: str,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
) -> Any:
    from caido_sdk_client.types import CreateScopeOptions

    return await client.scope.create(
        CreateScopeOptions(
            name=name,
            allowlist=list(allowlist or []),
            denylist=list(denylist or []),
        ),
    )


async def scope_update(
    client: CaidoClient,
    scope_id: str,
    *,
    name: str,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
) -> Any:
    from caido_sdk_client.types import UpdateScopeOptions

    return await client.scope.update(
        scope_id,
        UpdateScopeOptions(
            name=name,
            allowlist=list(allowlist or []),
            denylist=list(denylist or []),
        ),
    )


async def scope_delete(client: CaidoClient, scope_id: str) -> None:
    await client.scope.delete(scope_id)


async def list_requests(
    *,
    httpql_filter: str | None = None,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> Any:
    return await call_with_client(
        lambda client: list_requests_with_client(
            client,
            httpql_filter=httpql_filter,
            first=first,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,
            scope_id=scope_id,
        )
    )


async def view_request(request_id: str, *, part: RequestPart = "request") -> Any:
    return await call_with_client(
        lambda client: get_request_with_client(client, request_id, part=part)
    )


async def repeat_request(
    request_id: str,
    *,
    modifications: dict[str, Any] | None = None,
) -> dict[str, Any]:
    mods = modifications or {}

    async def _run(client: CaidoClient) -> dict[str, Any]:
        result = await get_request_with_client(client, request_id, part="request")
        if result is None or result.request.raw is None:
            raise ValueError(f"Request {request_id} not found")

        original = result.request
        raw_str = result.request.raw.decode("utf-8", errors="replace")
        components = parse_raw_request(raw_str)
        full_url = full_url_from_components(original, components, mods)
        modified = apply_modifications(components, mods, full_url)
        allowed, reason = check_excluded_path(str(modified["method"]), str(modified["url"]))
        if not allowed:
            raise PermissionError(f"Blocked by mission excluded_paths guardrail: {reason}")
        await pace_request_async(str(modified["url"]))
        connection, raw = build_raw_request(
            method=modified["method"],
            url=modified["url"],
            headers=modified["headers"],
            body=modified["body"],
        )
        return await replay_send_raw(client, raw=raw, connection=connection)

    return await call_with_client(_run)


async def scope_rules(
    action: ScopeAction,
    *,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> Any:
    async def _run(client: CaidoClient) -> Any:
        return await _scope_rules_with_client(
            client,
            action,
            allowlist=allowlist,
            denylist=denylist,
            scope_id=scope_id,
            scope_name=scope_name,
        )

    return await call_with_client(_run)


async def _scope_rules_with_client(
    client: CaidoClient,
    action: ScopeAction,
    *,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> Any:
    if action == "list":
        return await scope_list(client)
    if action == "get":
        if not scope_id:
            raise ValueError("scope_id required for get")
        return await scope_get(client, scope_id)
    if action == "create":
        if not scope_name:
            raise ValueError("scope_name required for create")
        return await scope_create(
            client,
            name=scope_name,
            allowlist=allowlist,
            denylist=denylist,
        )
    if action == "update":
        if not scope_id or not scope_name:
            raise ValueError("scope_id and scope_name required for update")
        return await scope_update(
            client,
            scope_id,
            name=scope_name,
            allowlist=allowlist,
            denylist=denylist,
        )
    if action == "delete":
        if not scope_id:
            raise ValueError("scope_id required for delete")
        await scope_delete(client, scope_id)
        return {"deleted": scope_id}
    raise ValueError(f"Unknown action: {action}")


_SITEMAP_ROOTS_QUERY = """
query GetSitemapRoots($scopeId: ID) {
    sitemapRootEntries(scopeId: $scopeId) {
        edges { node {
            id kind label hasDescendants
            metadata { ... on SitemapEntryMetadataDomain { isTls port } }
            request { method path response { statusCode } }
        } }
        count { value }
    }
}
"""

_SITEMAP_DESCENDANTS_QUERY = """
query GetSitemapDescendants($parentId: ID!, $depth: SitemapDescendantsDepth!) {
    sitemapDescendantEntries(parentId: $parentId, depth: $depth) {
        edges { node {
            id kind label hasDescendants
            request { method path response { statusCode } }
        } }
        count { value }
    }
}
"""

_SITEMAP_ENTRY_QUERY = """
query GetSitemapEntry($id: ID!) {
    sitemapEntry(id: $id) {
        id kind label hasDescendants
        metadata { ... on SitemapEntryMetadataDomain { isTls port } }
        request { method path response { statusCode length roundtripTime } }
        requests(first: 30, order: {by: CREATED_AT, ordering: DESC}) {
            edges { node { method path response { statusCode length } } }
            count { value }
        }
    }
}
"""


def _clean_sitemap_metadata(node: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {
        "id": node["id"],
        "kind": node["kind"],
        "label": node["label"],
        "has_descendants": node["hasDescendants"],
    }
    meta = node.get("metadata")
    if isinstance(meta, dict) and (meta.get("isTls") is not None or meta.get("port")):
        meta_out: dict[str, Any] = {}
        if meta.get("isTls") is not None:
            meta_out["is_tls"] = meta["isTls"]
        if meta.get("port"):
            meta_out["port"] = meta["port"]
        cleaned["metadata"] = meta_out
    return cleaned


def _clean_sitemap_request_summary(req: dict[str, Any] | None) -> dict[str, Any] | None:
    if not req:
        return None
    out: dict[str, Any] = {}
    if req.get("method"):
        out["method"] = req["method"]
    if req.get("path"):
        out["path"] = req["path"]
    resp = req.get("response") or {}
    if resp.get("statusCode"):
        out["status_code"] = resp["statusCode"]
    return out or None


def _clean_sitemap_response(resp: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if resp.get("statusCode"):
        out["status_code"] = resp["statusCode"]
    if resp.get("length"):
        out["length"] = resp["length"]
    if resp.get("roundtripTime"):
        out["roundtrip_ms"] = resp["roundtripTime"]
    return out


async def list_sitemap_with_client(
    client: CaidoClient,
    *,
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
    page_size: int = _SITEMAP_PAGE_SIZE,
) -> dict[str, Any]:
    """Browse Caido's discovered hierarchical sitemap."""
    if parent_id:
        raw = await client.graphql.query(
            _SITEMAP_DESCENDANTS_QUERY,
            variables={"parentId": parent_id, "depth": depth},
        )
        data = raw.get("sitemapDescendantEntries") or {}
    else:
        raw = await client.graphql.query(
            _SITEMAP_ROOTS_QUERY,
            variables={"scopeId": scope_id},
        )
        data = raw.get("sitemapRootEntries") or {}

    edges = data.get("edges") or []
    total = (data.get("count") or {}).get("value", 0)
    skip = max(0, (page - 1) * page_size)
    sliced = [edge["node"] for edge in edges[skip : skip + page_size]]

    cleaned: list[dict[str, Any]] = []
    for node in sliced:
        entry = _clean_sitemap_metadata(node)
        summary = _clean_sitemap_request_summary(node.get("request"))
        if summary:
            entry["request"] = summary
        cleaned.append(entry)

    total_pages = (total + page_size - 1) // page_size if total else 0
    return {
        "success": True,
        "entries": cleaned,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "total_count": total,
        "has_more": page < total_pages,
    }


async def view_sitemap_entry_with_client(
    client: CaidoClient,
    entry_id: str,
) -> dict[str, Any]:
    raw = await client.graphql.query(_SITEMAP_ENTRY_QUERY, variables={"id": entry_id})
    entry = raw.get("sitemapEntry")
    if not entry:
        return {"success": False, "error": f"Sitemap entry {entry_id} not found"}

    cleaned = _clean_sitemap_metadata(entry)
    primary = entry.get("request") or {}
    if primary:
        primary_clean: dict[str, Any] = {}
        if primary.get("method"):
            primary_clean["method"] = primary["method"]
        if primary.get("path"):
            primary_clean["path"] = primary["path"]
        if primary.get("response"):
            primary_clean["response"] = _clean_sitemap_response(primary["response"])
        if primary_clean:
            cleaned["request"] = primary_clean

    related = entry.get("requests") or {}
    related_edges = related.get("edges") or []
    related_nodes = [edge["node"] for edge in related_edges]
    related_clean = [
        summary
        for summary in (_clean_sitemap_request_summary(n) for n in related_nodes)
        if summary is not None
    ]
    cleaned["related_requests"] = {
        "requests": related_clean,
        "total_count": (related.get("count") or {}).get("value", 0),
    }
    return {"success": True, "entry": cleaned}


async def list_sitemap(
    *,
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
    page_size: int = _SITEMAP_PAGE_SIZE,
) -> dict[str, Any]:
    return await call_with_client(
        lambda client: list_sitemap_with_client(
            client,
            scope_id=scope_id,
            parent_id=parent_id,
            depth=depth,
            page=page,
            page_size=page_size,
        )
    )


async def view_sitemap_entry(entry_id: str) -> dict[str, Any]:
    return await call_with_client(lambda client: view_sitemap_entry_with_client(client, entry_id))


__all__ = [
    "RequestPart",
    "ScopeAction",
    "SitemapDepth",
    "SortBy",
    "SortOrder",
    "apply_modifications",
    "build_raw_request",
    "caido_url",
    "close_client",
    "full_url_from_components",
    "get_client",
    "list_requests",
    "list_sitemap",
    "make_http_client",
    "parse_raw_request",
    "parse_raw_response",
    "repeat_request",
    "scope_rules",
    "view_request",
    "view_sitemap_entry",
]
