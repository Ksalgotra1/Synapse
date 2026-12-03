"""Caido proxy host-side @function_tool wrappers around caido_api."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import functools
import inspect
import json
import logging
import re
import time
from collections.abc import Mapping
from dataclasses import is_dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

import httpx as httpx_mod
from agents import RunContextWrapper, function_tool
from caido_sdk_client import BaseError

from synapse.runtime.caido_handle import CaidoBootstrapHandle
from synapse.runtime.egress_policy import EgressPolicy, check_request_path
from synapse.tools.nullish import clean_optional
from synapse.tools.output_store import bound_and_store
from synapse.tools.proxy import caido_api
from synapse.tools.proxy.caido_api import (
    RequestPart,
    SitemapDepth,
    SortBy,
    SortOrder,
)


logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from caido_sdk_client import Client


ScopeAction = Literal["get", "list", "create", "update", "delete"]

_CAIDO_CALL_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    WeakKeyDictionary()
)


def _caido_call_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _CAIDO_CALL_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _CAIDO_CALL_LOCKS[loop] = lock
    return lock


async def _ctx_client(ctx: RunContextWrapper[Any]) -> Client | None:
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    client: Client | CaidoBootstrapHandle | None = inner.get("caido_client")
    if isinstance(client, CaidoBootstrapHandle):
        try:
            return await client.get()
        except Exception:
            logger.warning("Caido bootstrap failed; proxy tools unavailable", exc_info=True)
            return None
    return client


async def _reset_caido_transport(client: Any) -> None:
    gql_client = getattr(client, "graphql", None)
    http_client = getattr(gql_client, "_http_client", None) or getattr(
        gql_client, "_client", None
    )
    transport = getattr(http_client, "transport", None)
    close_fn = getattr(transport, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            res = close_fn()
            if inspect.isawaitable(res):
                await res


async def serialized_caido_call[T](client: Client, fn: Callable[[Client], Awaitable[T]]) -> T:
    """Serialize any Caido GraphQL call over the running event loop lock."""
    async with _caido_call_lock():
        try:
            return await fn(client)
        except Exception as exc:
            if "Transport is already connected" not in str(exc):
                raise
            logger.debug("Caido GraphQL transport still connected; resetting and retrying once")
            await _reset_caido_transport(client)
            await asyncio.sleep(0.2)
            return await fn(client)


async def _call[T](client: Client, fn: Callable[[Client], Awaitable[T]]) -> T:
    return await serialized_caido_call(client, fn)


_REQUEST_EXISTS_QUERY = "query RequestExists($id: ID!) { request(id: $id) { id } }"
_REQUEST_EVIDENCE_QUERY = (
    "query InspectRequestEvidence($id: ID!) { "
    "request(id: $id) { id host port method path query isTls raw response { statusCode raw } } }"
)
_REQUEST_EXISTS_ATTEMPTS = 2
_MAX_ARCHIVE_RAW_CHARS = 16_384


def _decode_raw_bytes(raw_val: Any) -> bytes:
    if raw_val is None:
        return b""
    if isinstance(raw_val, bytes | bytearray):
        return bytes(raw_val)
    if isinstance(raw_val, str):
        if (
            raw_val.startswith(
                ("HTTP/", "GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "OPTIONS ", "HEAD ")
            )
            or "\r\n" in raw_val
            or "\n" in raw_val
        ):
            return raw_val.encode("utf-8", errors="replace")
        try:
            return base64.b64decode(raw_val, validate=True)
        except Exception:  # noqa: BLE001
            return raw_val.encode("utf-8", errors="replace")
    return str(raw_val).encode("utf-8", errors="replace")


async def _fetch_request_evidence(client: Client, request_id: str) -> dict[str, Any] | None:
    data = await client.graphql.query(_REQUEST_EVIDENCE_QUERY, {"id": request_id})
    return dict(data) if isinstance(data, Mapping) else None


def _extract_egress_header(parsed_resp: Mapping[str, Any] | None) -> str:
    if not parsed_resp or not isinstance(parsed_resp.get("headers"), Mapping):
        return ""
    for hk, hv in parsed_resp["headers"].items():
        if str(hk).lower() == "x-synapse-egress":
            return str(hv).strip().lower()
    return ""


async def _query_request_with_retries(client: Client, request_id: str) -> dict[str, Any] | None:
    for attempt in range(1, _REQUEST_EXISTS_ATTEMPTS + 1):
        try:
            return await _call(
                client,
                functools.partial(_fetch_request_evidence, request_id=request_id),
            )
        except Exception:
            if attempt == _REQUEST_EXISTS_ATTEMPTS:
                raise
    return None


def _evaluate_request_evidence_node(
    request_id: str,
    req_node: Mapping[str, Any],
) -> tuple[bool, dict[str, Any] | None, str | None]:
    if "response" not in req_node:
        return True, None, None
    resp_node = req_node.get("response")
    if resp_node is None:
        return False, None, (
            "has no captured HTTP response in Caido (request failed or never completed)"
        )

    resp_map = resp_node if isinstance(resp_node, Mapping) else {}
    status_code = resp_map.get("statusCode")
    raw_resp_bytes = _decode_raw_bytes(resp_map.get("raw"))
    parsed_resp = caido_api.parse_raw_response(raw_resp_bytes) if raw_resp_bytes else None
    egress_hdr = _extract_egress_header(parsed_resp)
    if egress_hdr == "blocked":
        return False, None, "was blocked by SYNAPSE egress policy (X-Synapse-Egress: blocked)"
    if status_code == 502 and egress_hdr == "upstream-error":
        return False, None, (
            "is a synthetic Caido/egress 502 upstream error, not a target response"
        )

    req_raw_text = _decode_raw_bytes(req_node.get("raw")).decode("utf-8", errors="replace")
    resp_raw_text = raw_resp_bytes.decode("utf-8", errors="replace")
    record = {
        "request_id": str(req_node.get("id") or request_id),
        "host": req_node.get("host"),
        "port": req_node.get("port"),
        "method": req_node.get("method"),
        "path": req_node.get("path"),
        "query": req_node.get("query"),
        "is_tls": req_node.get("isTls"),
        "status_code": status_code,
        "request_raw": req_raw_text[:_MAX_ARCHIVE_RAW_CHARS],
        "response_raw": resp_raw_text[:_MAX_ARCHIVE_RAW_CHARS],
    }
    return True, record, None


async def inspect_request_evidence(
    ctx: RunContextWrapper[Any],
    request_ids: list[str],
) -> tuple[set[str], list[dict[str, Any]], dict[str, str]]:
    """Verify request IDs exist, reject blocked/empty/502 exchanges, and build archival payloads."""
    if not request_ids:
        return set(), [], {}

    client = await _ctx_client(ctx)
    if client is None:
        raise RuntimeError("Caido client is not available")

    found: set[str] = set()
    archived: list[dict[str, Any]] = []
    rejected: dict[str, str] = {}
    for request_id in request_ids:
        data = await _query_request_with_retries(client, request_id)
        req_node = data.get("request") if isinstance(data, Mapping) else None
        if not isinstance(req_node, Mapping):
            continue
        ok, record, reason = _evaluate_request_evidence_node(request_id, req_node)
        if reason is not None:
            rejected[request_id] = reason
            continue
        if ok:
            found.add(request_id)
            if record is not None:
                archived.append(record)
    return found, archived, rejected


async def _request_exists(client: Client, request_id: str) -> bool:
    data = await client.graphql.query(_REQUEST_EXISTS_QUERY, {"id": request_id})
    return bool(data) and data.get("request") is not None


async def existing_request_ids(
    ctx: RunContextWrapper[Any],
    request_ids: list[str],
) -> set[str]:
    """Return subset of *request_ids* confirmed present in the active Caido project."""
    if not request_ids:
        return set()

    client = await _ctx_client(ctx)
    if client is None:
        raise RuntimeError("Caido client is not available")

    existing: set[str] = set()
    for request_id in request_ids:
        for attempt in range(1, _REQUEST_EXISTS_ATTEMPTS + 1):
            try:
                exists = await _call(
                    client,
                    functools.partial(_request_exists, request_id=request_id),
                )
            except Exception:
                if attempt == _REQUEST_EXISTS_ATTEMPTS:
                    raise
                continue
            if exists:
                existing.add(request_id)
            break
    return existing


def _to_tool_json(value: Any) -> Any:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return {k: _to_tool_json(v) for k, v in dataclasses.asdict(value).items()}
    if hasattr(value, "model_dump"):
        return _to_tool_json(value.model_dump())
    if isinstance(value, dict):
        return {str(k): _to_tool_json(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [_to_tool_json(v) for v in value]
    return str(value)


def _no_client() -> str:
    return json.dumps(
        {"success": False, "error": "Caido client not available in run context"},
        ensure_ascii=False,
        default=str,
    )


def _err(name: str, exc: Exception) -> str:
    if isinstance(exc, BaseError):
        logger.warning("%s failed", name, exc_info=True)
    else:
        logger.exception("%s failed", name)
    detail = str(exc).strip()
    err_txt = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    return json.dumps(
        {"success": False, "error": f"{name} failed: {err_txt}"},
        ensure_ascii=False,
        default=str,
    )


_GRAPHQL_OP_RE = re.compile(
    r"(?:operationName[\"']?\s*[:=]\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)"
    r"|(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|\{))"
)


def _extract_graphql_op_name(path: str | None, *sources: str | None) -> str | None:
    if "graphql" not in str(path or "").lower():
        return None
    for src in sources:
        raw = str(src or "")
        if not raw:
            continue
        match = _GRAPHQL_OP_RE.search(raw)
        if match is not None:
            op = match.group(1) or match.group(2)
            if op:
                return op
    return None


@function_tool(timeout=120)
async def list_requests(
    ctx: RunContextWrapper[Any],
    httpql_filter: str | None = None,
    first: int = 25,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> str:
    """List captured HTTP requests from the Caido proxy filtered by HTTPQL."""
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    httpql_filter = clean_optional(httpql_filter)
    after = clean_optional(after)
    scope_id = clean_optional(scope_id)

    try:
        connection = await _call(
            client,
            lambda client: caido_api.list_requests_with_client(
                client,
                httpql_filter=httpql_filter,
                first=first,
                after=after,
                sort_by=sort_by,
                sort_order=sort_order,
                scope_id=scope_id,
            ),
        )

        entries = []
        for edge in connection.edges:
            req = edge.node.request
            resp = edge.node.response
            response_payload: dict[str, Any] | None = None
            if resp is not None:
                response_payload = {
                    "id": resp.id,
                    "status_code": resp.status_code,
                    "length": resp.length,
                    "created_at": resp.created_at.isoformat(),
                }
                if resp.roundtrip_time:
                    response_payload["roundtrip_ms"] = resp.roundtrip_time
            req_entry: dict[str, Any] = {
                "id": req.id,
                "host": req.host,
                "port": req.port,
                "method": req.method,
                "path": req.path,
                "query": req.query,
                "is_tls": req.is_tls,
                "created_at": req.created_at.isoformat(),
            }
            gql_op = _extract_graphql_op_name(req.path, req.query)
            if gql_op:
                req_entry["graphql_operation"] = gql_op
            entries.append(
                {
                    "request": req_entry,
                    "response": response_payload,
                },
            )

        serialized = json.dumps(
            {
                "success": True,
                "entries": entries,
                "page_info": {
                    "has_next_page": connection.page_info.has_next_page,
                    "has_previous_page": connection.page_info.has_previous_page,
                    "start_cursor": connection.page_info.start_cursor,
                    "end_cursor": connection.page_info.end_cursor,
                },
            },
            ensure_ascii=False,
            default=str,
        )
        return await bound_and_store(serialized, max_lines=400, max_bytes=24_576)
    except Exception as exc:  # noqa: BLE001
        return _err("list_requests", exc)


def _extract_view_request_content(
    result: Any,
    *,
    request_id: str,
    part: RequestPart,
) -> tuple[str, list[str]] | dict[str, Any]:
    req_raw = result.request.raw if result.request is not None else None
    resp_raw = result.response.raw if result.response is not None else None
    if part == "request":
        if req_raw is None:
            return {"success": False, "error": f"No raw request for {request_id}"}
        return req_raw.decode("utf-8", errors="replace"), []
    if part == "response":
        if resp_raw is None:
            return {"success": False, "error": f"No raw response for {request_id}"}
        return caido_api.decode_raw_http_response_text(resp_raw)
    if req_raw is None and resp_raw is None:
        return {"success": False, "error": f"No raw both for {request_id}"}
    parts_out: list[str] = []
    decoded_steps: list[str] = []
    if req_raw is not None:
        parts_out.append("=== REQUEST ===\n" + req_raw.decode("utf-8", errors="replace"))
    if resp_raw is not None:
        resp_text, decoded_steps = caido_api.decode_raw_http_response_text(resp_raw)
        parts_out.append("=== RESPONSE ===\n" + resp_text)
    return "\n\n".join(parts_out), decoded_steps


@function_tool(timeout=60)
async def view_request(
    ctx: RunContextWrapper[Any],
    request_id: str,
    part: RequestPart = "request",
    search_pattern: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> str:
    """View raw request or response bytes (line-paginated or regex searched)."""
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    search_pattern = clean_optional(search_pattern)

    try:
        result = await _call(
            client,
            lambda client: caido_api.get_request_with_client(client, request_id, part=part),
        )
        if result is None:
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )

        extracted = _extract_view_request_content(result, request_id=request_id, part=part)
        if isinstance(extracted, dict):
            return json.dumps(extracted, ensure_ascii=False, default=str)
        content, decoded_steps = extracted

        if search_pattern:
            res = _format_search_hits(content, search_pattern)
            if decoded_steps and isinstance(res, dict):
                res["decoded_from"] = decoded_steps
            return json.dumps(res, ensure_ascii=False, default=str)

        page_res = _format_text_page(content, page=page, page_size=page_size)
        if decoded_steps:
            page_res["decoded_from"] = decoded_steps
        return json.dumps(page_res, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("view_request", exc)


_MAX_SEARCH_PATTERN_CHARS = 256
_MAX_SEARCH_CONTENT_CHARS = 250_000
_MAX_SEARCH_ELAPSED_S = 0.5
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*][^()]*\)\s*[+*?{]")


def _format_search_hits(content: str, pattern: str) -> dict[str, Any]:
    if len(pattern) > _MAX_SEARCH_PATTERN_CHARS:
        return {
            "success": False,
            "error": f"Regex pattern exceeds {_MAX_SEARCH_PATTERN_CHARS}-character limit.",
        }
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return {
            "success": False,
            "error": "Rejected regex with nested quantifiers to prevent ReDoS.",
        }
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        return {"success": False, "error": f"Invalid regex: {exc}"}

    truncated = len(content) > _MAX_SEARCH_CONTENT_CHARS
    scanned = content[:_MAX_SEARCH_CONTENT_CHARS] if truncated else content
    deadline = time.monotonic() + _MAX_SEARCH_ELAPSED_S
    hits = []
    timed_out = False
    for match in regex.finditer(scanned):
        if time.monotonic() > deadline:
            timed_out = True
            break
        start, end = match.span()
        hits.append(
            {
                "match": match.group(0),
                "position": start,
                "before": scanned[max(0, start - 40) : start],
                "after": scanned[end : end + 40],
            },
        )
        if len(hits) >= 20:
            break

    result: dict[str, Any] = {
        "success": True,
        "hits": hits,
        "total_hits": len(hits),
        "scanned_chars": len(scanned),
        "total_chars": len(content),
        "truncated": truncated,
        "timed_out": timed_out,
    }
    if truncated:
        result["warning"] = (
            f"Search scanned first {len(scanned)} of {len(content)} characters; "
            "paginate via page/page_size or save full payload via repeat_request."
        )
    return result


def _format_text_page(content: str, *, page: int, page_size: int) -> dict[str, Any]:
    lines = content.splitlines()
    start = max(0, (page - 1) * page_size)
    end = start + page_size
    return {
        "success": True,
        "content": "\n".join(lines[start:end]),
        "page": page,
        "page_size": page_size,
        "total_lines": len(lines),
        "has_more": end < len(lines),
    }


async def replay_request_via_ctx(
    ctx: RunContextWrapper[Any],
    request_id: str,
    *,
    modifications: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Replay a captured Caido request through the mission's host ``caido_client``."""
    client = await _ctx_client(ctx)
    if client is None:
        raise RuntimeError("Caido client not available in run context")
    mods = modifications or {}

    inner_ctx = ctx.context if isinstance(ctx.context, dict) else {}
    settings_obj = inner_ctx.get("settings")
    excluded_paths = list(
        getattr(getattr(settings_obj, "runtime", None), "exclude_paths", ()) or ()
    ) or caido_api._env_excluded_paths()
    raw_max_rps = getattr(getattr(settings_obj, "runtime", None), "max_rps", None)
    max_rps = (
        float(raw_max_rps) if (raw_max_rps is not None and float(raw_max_rps) > 0) else None
    )

    async def _fetch_orig(c: Client) -> Any:
        return await caido_api.get_request_with_client(c, request_id, part="request")

    orig_res = await _call(client, _fetch_orig)
    if orig_res is None or orig_res.request.raw is None:
        raise ValueError(f"Request {request_id} not found")
    original = orig_res.request
    components = caido_api.parse_raw_request_bytes(orig_res.request.raw)
    full_url = caido_api.full_url_from_components(original, components, mods)
    modified = caido_api.apply_modifications(components, mods, full_url)
    if excluded_paths:
        allowed_path, path_reason = check_request_path(
            str(modified["method"]),
            urlsplit(str(modified["url"])).path or "/",
            EgressPolicy(excluded_paths=excluded_paths),
        )
        if not allowed_path:
            raise PermissionError(
                f"Blocked by mission excluded_paths guardrail: {path_reason}"
            )

    # Release _caido_call_lock during RPS sleep so concurrent BREACH agents aren't stalled.
    await caido_api.pace_request_async(str(modified["url"]), max_rps=max_rps)
    connection, raw = caido_api.build_raw_request(
        method=modified["method"],
        url=modified["url"],
        headers=modified["headers"],
        body_bytes=modified.get("body_bytes"),
        body=modified["body"],
        raw_framing=bool(modified.get("raw_framing", False)),
    )
    replay = await _call(
        client,
        lambda c: caido_api.replay_send_raw(c, raw=raw, connection=connection),
    )
    if isinstance(replay, dict):
        replay["effective_method"] = modified["method"]
        replay["effective_url"] = modified["url"]
    return replay


@function_tool(timeout=120, strict_mode=False)
async def repeat_request(
    ctx: RunContextWrapper[Any],
    request_id: str,
    modifications: dict[str, Any] | None = None,
) -> str:
    """Replay a captured Caido request with optional field modifications.

    Supported ``modifications`` keys:
      - ``method``: HTTP verb string
      - ``url``: full replacement URL
      - ``path``: replacement raw relative path and optional query (preserved verbatim)
      - ``params`` / ``query``: query param dict overlay (``None`` removes a key) or raw query str
      - ``raw_query``: verbatim pre-encoded query string without re-encoding
      - ``headers``: case-insensitive header dict updates (``None`` removes a header)
      - ``body``: replacement body string or JSON dict/list
      - ``cookies``: cookie dict overlay (``None`` removes a cookie)
    """
    try:
        replay = await replay_request_via_ctx(ctx, request_id, modifications=modifications)
        return await _format_and_spill_replay_tool_result(replay)
    except RuntimeError:
        return _no_client()
    except ValueError as exc:
        if f"Request {request_id} not found" in str(exc):
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )
        return _err("repeat_request", exc)
    except Exception as exc:  # noqa: BLE001
        return _err("repeat_request", exc)


async def _format_and_spill_replay_tool_result(replay: dict[str, Any]) -> str:
    full_response = caido_api.parse_raw_response(replay.get("response_raw"), max_body_chars=None)
    if full_response is not None:
        raw_body = str(full_response.get("body") or "")
        if len(raw_body) > 8192:
            bounded_body = await bound_and_store(raw_body, max_lines=200, max_bytes=8192)
            full_response["body"] = bounded_body
            full_response["body_truncated"] = True
    return _serialize_replay_payload(replay, full_response)


def _format_replay_tool_result(replay: dict[str, Any]) -> str:
    return _serialize_replay_payload(
        replay, caido_api.parse_raw_response(replay.get("response_raw"))
    )


def _serialize_replay_payload(
    replay: dict[str, Any],
    parsed_response: dict[str, Any] | None,
) -> str:
    payload: dict[str, Any] = {
        "success": replay["status"] == "DONE",
        "status": replay["status"],
        "session_id": replay["session_id"],
        "elapsed_ms": replay["elapsed_ms"],
        "response": parsed_response,
    }
    if replay.get("effective_method"):
        payload["effective_method"] = replay["effective_method"]
    if replay.get("effective_url"):
        payload["effective_url"] = replay["effective_url"]
    if replay.get("request_id"):
        payload["request_id"] = replay["request_id"]
    if replay.get("error"):
        payload["error"] = replay["error"]
    return json.dumps(payload, ensure_ascii=False, default=str)


@function_tool(timeout=60)
async def list_sitemap(
    ctx: RunContextWrapper[Any],
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
) -> str:
    """Browse Caido's discovered hierarchical sitemap."""
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    scope_id = clean_optional(scope_id)
    parent_id = clean_optional(parent_id)
    try:
        payload = await _call(
            client,
            lambda client: caido_api.list_sitemap_with_client(
                client,
                scope_id=scope_id,
                parent_id=parent_id,
                depth=depth,
                page=page,
            ),
        )
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("list_sitemap", exc)


@function_tool(timeout=60)
async def view_sitemap_entry(
    ctx: RunContextWrapper[Any],
    entry_id: str,
) -> str:
    """Inspect a single Caido sitemap entry and recent related requests."""
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    try:
        payload = await _call(
            client,
            lambda client: caido_api.view_sitemap_entry_with_client(client, entry_id),
        )
        entry_obj = payload.get("entry") if isinstance(payload, dict) else None
        if isinstance(entry_obj, dict):
            req_obj = entry_obj.get("request")
            if isinstance(req_obj, dict):
                gql_op = _extract_graphql_op_name(req_obj.get("path"), req_obj.get("query"))
                if gql_op:
                    req_obj["graphql_operation"] = gql_op
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("view_sitemap_entry", exc)


@function_tool(timeout=60)
async def scope_rules(
    ctx: RunContextWrapper[Any],
    action: ScopeAction,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> str:
    """CRUD on Caido proxy scope rules (allow/deny globs)."""
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    scope_id = clean_optional(scope_id)
    scope_name = clean_optional(scope_name)

    try:
        if action == "list":
            scopes = await _call(client, caido_api.scope_list)
            return json.dumps(
                {"success": True, "scopes": [_to_tool_json(s) for s in scopes]},
                ensure_ascii=False,
                default=str,
            )
        if action == "get":
            if not scope_id:
                return json.dumps(
                    {"success": False, "error": "scope_id is required for action='get'"},
                    ensure_ascii=False,
                    default=str,
                )
            scope = await _call(client, lambda client: caido_api.scope_get(client, scope_id))
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if action == "create":
            if not scope_name:
                return json.dumps(
                    {"success": False, "error": "scope_name is required for action='create'"},
                    ensure_ascii=False,
                    default=str,
                )
            scope = await _call(
                client,
                lambda client: caido_api.scope_create(
                    client, name=scope_name, allowlist=allowlist, denylist=denylist
                ),
            )
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if action == "update":
            if not scope_id or not scope_name:
                return json.dumps(
                    {
                        "success": False,
                        "error": "scope_id and scope_name are required for action='update'",
                    },
                    ensure_ascii=False,
                    default=str,
                )
            scope = await _call(
                client,
                lambda client: caido_api.scope_update(
                    client, scope_id, name=scope_name, allowlist=allowlist, denylist=denylist
                ),
            )
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if not scope_id:
            return json.dumps(
                {"success": False, "error": "scope_id is required for action='delete'"},
                ensure_ascii=False,
                default=str,
            )
        await _call(client, lambda client: caido_api.scope_delete(client, scope_id))
        return json.dumps(
            {
                "success": True,
                "deleted": scope_id,
                "message": f"Scope {scope_id} deleted",
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("scope_rules", exc)


_VALID_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_IDEMPOTENT_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _escape_httpql(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _validate_request_headers(headers: Mapping[str, Any] | None) -> str | None:
    if not headers:
        return None
    for raw_k, raw_v in headers.items():
        key = str(raw_k)
        val = str(raw_v)
        if not _VALID_HEADER_NAME_RE.fullmatch(key):
            return f"Invalid HTTP header name: {key!r}"
        if "\r" in val or "\n" in val or "\x00" in val:
            return f"Header {key!r} contains illegal CR/LF/NUL control characters."
        try:
            val.encode("latin-1")
        except UnicodeEncodeError:
            return f"Header {key!r} contains non-latin-1 characters."
    return None


async def _lookup_recent_caido_request_id(
    ctx: RunContextWrapper[Any],
    *,
    method: str,
    target_path: str,
    host: str = "",
    target_query: str = "",
    status_code: int | None = None,
    started_at: datetime | None = None,
) -> str | None:
    client = await _ctx_client(ctx)
    if client is None:
        return None
    filters = [
        f'req.method.eq:"{_escape_httpql(method.upper())}"',
        f'req.path.eq:"{_escape_httpql(target_path)}"',
    ]
    if host:
        filters.insert(1, f'req.host.eq:"{_escape_httpql(host)}"')
    httpql_filter = " AND ".join(filters)
    try:
        conn = await _call(
            client,
            lambda c: caido_api.list_requests_with_client(
                c,
                httpql_filter=httpql_filter,
                first=10,
                sort_by="timestamp",
                sort_order="desc",
            ),
        )
        edges = getattr(conn, "edges", ()) or ()
    except Exception:  # noqa: BLE001
        return None
    cutoff = (started_at - timedelta(seconds=3)) if started_at is not None else None
    norm_q = target_query.lstrip("?")
    fallback_match: str | None = None
    for edge in edges:
        node = getattr(edge, "node", None)
        node_req = getattr(node, "request", None)
        if node_req is None:
            continue
        if (
            str(getattr(node_req, "method", "")).upper() != method.upper()
            or str(getattr(node_req, "path", "")) != target_path
        ):
            continue
        node_host = str(getattr(node_req, "host", "") or "")
        if host and node_host and node_host.lower() != host.lower():
            continue
        created = getattr(node_req, "created_at", None)
        if cutoff is not None and isinstance(created, datetime):
            c_utc = created.astimezone(UTC) if created.tzinfo else created.replace(tzinfo=UTC)
            if c_utc < cutoff:
                continue
        req_id = str(getattr(node_req, "id", "") or "")
        if not req_id:
            continue
        node_q = str(getattr(node_req, "query", "") or "").lstrip("?")
        node_resp = getattr(node, "response", None)
        node_status = getattr(node_resp, "status_code", None) if node_resp else None
        q_match = node_q == norm_q
        s_match = status_code is None or node_status is None or int(node_status) == status_code
        if q_match and s_match:
            return req_id
        if fallback_match is None and q_match:
            fallback_match = req_id
    return fallback_match


def _acquire_send_client(
    inner: dict[str, Any],
    *,
    transport: Any,
    host_caido_url: str | None,
    follow_redirects: bool,
    timeout_seconds: float,
) -> tuple[httpx_mod.AsyncClient, bool]:
    """Return ``(async_client, is_pooled)`` for active HTTP probes."""
    if transport is not None:
        return (
            httpx_mod.AsyncClient(
                transport=transport,
                timeout=timeout_seconds,
                follow_redirects=follow_redirects,
            ),
            False,
        )
    use_caido = bool(host_caido_url) or inner.get("caido_client") is not None
    session_bundle = inner.get("session_bundle")
    if use_caido and isinstance(session_bundle, dict):
        pool_map = session_bundle.setdefault("_http_clients", {})
        pool_key = (host_caido_url or "", bool(follow_redirects))
        pooled_client = pool_map.get(pool_key)
        if pooled_client is not None and not getattr(pooled_client, "is_closed", False):
            return pooled_client, True
        created = caido_api.make_async_http_client(
            timeout=timeout_seconds,
            follow_redirects=follow_redirects,
            proxy_url=host_caido_url,
        )
        pool_map[pool_key] = created
        return created, True
    if use_caido:
        return (
            caido_api.make_async_http_client(
                timeout=timeout_seconds,
                follow_redirects=follow_redirects,
                proxy_url=host_caido_url,
            ),
            False,
        )
    return (
        httpx_mod.AsyncClient(
            trust_env=False,
            timeout=timeout_seconds,
            follow_redirects=follow_redirects,
        ),
        False,
    )


async def _dispatch_with_idempotent_retry(
    async_client: httpx_mod.AsyncClient,
    *,
    method: str,
    url: str,
    req_kwargs: dict[str, Any],
    timeout_seconds: float,
) -> httpx_mod.Response:
    max_attempts = 2 if method in _IDEMPOTENT_HTTP_METHODS else 1
    for attempt in range(1, max_attempts + 1):
        try:
            return await async_client.request(
                method, url, timeout=timeout_seconds, **req_kwargs
            )
        except (httpx_mod.TimeoutException, httpx_mod.ConnectError):
            if attempt >= max_attempts:
                raise
            await asyncio.sleep(1.0)
    raise RuntimeError("Unreachable HTTP retry exit")


_MASKED_AUTH_HEADER_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-csrf-token",
        "cookie",
    }
)


def _detect_masked_auth_header(headers: Mapping[str, Any] | None) -> str | None:
    if not headers:
        return None
    for raw_k, raw_v in headers.items():
        key_l = str(raw_k).strip().lower()
        if not (
            key_l in _MASKED_AUTH_HEADER_KEYS or "token" in key_l or "secret" in key_l
        ):
            continue
        val_s = str(raw_v or "").strip()
        if "..." in val_s or val_s == "***":
            return (
                f"Header {str(raw_k)!r} appears to contain a masked preview value from "
                "list_principals(). Pass send_request(..., principal='<name>') instead of "
                "copying masked token strings into headers."
            )
    return None


def _detect_corrupted_bearer_jwt_warning(
    headers: Mapping[str, Any] | None,
    *,
    principal: str | None,
    status_code: int,
) -> str | None:
    if clean_optional(principal) is not None or status_code not in (401, 403) or not headers:
        return None
    for raw_k, raw_v in headers.items():
        if str(raw_k).strip().lower() != "authorization":
            continue
        val_s = str(raw_v or "").strip()
        parts = val_s.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if (
            token.startswith("eyJ")
            and len(token) > 100
            and token.count(".") == 2
            and any(ch.isspace() for ch in token)
        ):
            return (
                "Authorization Bearer JWT appears to contain accidental interior whitespace "
                "(common when transcribing long tokens manually). Prefer "
                "send_request(..., principal='<name>') or authenticate programmatically inside a "
                "/tmp/*.py script instead of copying raw JWTs."
            )
        return None
    return None


def _merge_cookie_header(headers: dict[str, str], cookies: Mapping[str, Any]) -> None:
    if not cookies:
        return
    cookie_map: dict[str, str] = {}
    existing_key = next((k for k in headers if k.lower() == "cookie"), None)
    if existing_key is not None:
        for pair in headers.pop(existing_key).split(";"):
            if "=" in pair:
                ck, cv = pair.split("=", 1)
                if ck.strip():
                    cookie_map[ck.strip()] = cv.strip()
    for ck, cv in cookies.items():
        if str(ck).strip():
            cookie_map[str(ck).strip()] = str(cv)
    if cookie_map:
        headers["Cookie"] = "; ".join(f"{ck}={cv}" for ck, cv in cookie_map.items())


def _resolve_principal_headers(
    ctx: RunContextWrapper[Any],
    principal: str,
    explicit_headers: Mapping[str, str] | None,
) -> tuple[dict[str, str], str | None]:
    from synapse.tools.auth_vault import _vault_store  # noqa: PLC0415

    store = _vault_store(ctx)
    entry = store.get_raw(principal)
    if entry is None:
        available = [str(p.get("name")) for p in store.list_masked() if p.get("name")]
        return (
            {},
            f"Unknown principal {principal!r} in auth vault. Available principals: {available}.",
        )
    merged: dict[str, str] = {str(k): str(v) for k, v in (entry.get("headers") or {}).items()}
    _merge_cookie_header(merged, entry.get("cookies") or {})
    if explicit_headers:
        for k, v in explicit_headers.items():
            key_s = str(k)
            for existing_k in [ek for ek in merged if ek.lower() == key_s.lower()]:
                merged.pop(existing_k, None)
            merged[key_s] = str(v)
    return merged, None


def _prepare_send_headers(
    ctx: RunContextWrapper[Any],
    headers: dict[str, str] | None,
    principal: str | None,
) -> tuple[dict[str, str], str | None]:
    masked_err = _detect_masked_auth_header(headers)
    if masked_err is not None:
        return {}, masked_err
    effective_headers: dict[str, str] = dict(headers or {})
    clean_principal = clean_optional(principal)
    if clean_principal is not None:
        effective_headers, principal_err = _resolve_principal_headers(
            ctx, clean_principal, headers
        )
        if principal_err is not None:
            return {}, principal_err
    hdr_err = _validate_request_headers(effective_headers)
    if hdr_err is not None:
        return {}, hdr_err
    return effective_headers, None


def _check_send_guardrails(
    inner: dict[str, Any], norm_method: str, clean_url: str
) -> str | None:
    egress_policy: EgressPolicy | None = inner.get("egress_policy")
    if egress_policy is not None:
        allowed, reason = check_request_path(norm_method, clean_url, policy=egress_policy)
        if not allowed:
            return f"Blocked by mission policy: {reason}"
    allowed_ex, ex_reason = caido_api.check_excluded_path(norm_method, clean_url)
    if not allowed_ex:
        return f"Blocked by excluded_paths: {ex_reason}"
    return None


@function_tool(timeout=60, strict_mode=False)
async def send_request(
    ctx: RunContextWrapper[Any],
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    json_body: dict[str, Any] | list[Any] | None = None,
    follow_redirects: bool = False,
    timeout_seconds: float = 20.0,
    principal: str | None = None,
) -> str:
    """Send a single targeted HTTP probe through Caido (optionally injecting an auth ``principal``).

    Use for 1-3 spot probes or capturing a clean baseline/exploit ``request_id``. For multi-request
    sweeps, auth matrices, parameter fuzzing, or token forgery (>3 probes), write and execute a
    ``/tmp/*.py`` script (``caido_api.make_http_client()`` / ``httpx``) or run domain CLI tools
    via ``exec_command`` so all exchanges route through Caido in one turn without transcribing
    tokens.
    """
    norm_method = str(method or "GET").strip().upper() or "GET"
    clean_url = str(url or "").strip()
    parsed = urlsplit(clean_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return json.dumps(
            {"success": False, "error": f"Invalid HTTP(S) URL: {url!r}"},
            ensure_ascii=False,
        )

    effective_headers, hdr_err = _prepare_send_headers(ctx, headers, principal)
    if hdr_err is not None:
        return json.dumps({"success": False, "error": hdr_err}, ensure_ascii=False)

    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    guardrail_err = _check_send_guardrails(inner, norm_method, clean_url)
    if guardrail_err is not None:
        return json.dumps({"success": False, "error": guardrail_err}, ensure_ascii=False)

    req_kwargs: dict[str, Any] = {"headers": effective_headers}
    if json_body is not None:
        req_kwargs["json"] = json_body
    elif body is not None:
        req_kwargs["content"] = body

    transport = inner.get("http_transport")
    if transport is None and isinstance(inner.get("caido_client"), CaidoBootstrapHandle):
        # Ensure Caido project + upstream egress proxy are configured (and deferred
        # session_bundle["host_caido_url"] is populated) before routing traffic through it.
        await _ctx_client(ctx)
    session_bundle = inner.get("session_bundle")
    host_caido_url = clean_optional(inner.get("host_caido_url")) or (
        clean_optional(session_bundle.get("host_caido_url"))
        if isinstance(session_bundle, dict)
        else None
    )
    started_at = datetime.now(UTC)
    async_client, is_pooled = _acquire_send_client(
        inner,
        transport=transport,
        host_caido_url=host_caido_url,
        follow_redirects=follow_redirects,
        timeout_seconds=timeout_seconds,
    )
    try:
        resp = await _dispatch_with_idempotent_retry(
            async_client,
            method=norm_method,
            url=clean_url,
            req_kwargs=req_kwargs,
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("send_request", exc)
    finally:
        if not is_pooled:
            await async_client.aclose()

    req_path = parsed.path or "/"
    matched_id = await _lookup_recent_caido_request_id(
        ctx,
        method=norm_method,
        target_path=req_path,
        host=parsed.hostname or "",
        target_query=parsed.query,
        status_code=resp.status_code,
        started_at=started_at,
    )
    payload: dict[str, Any] = {
        "success": True,
        "status_code": resp.status_code,
        "url": str(resp.url),
        "headers": dict(resp.headers),
        "body": resp.text,
    }
    if matched_id is not None:
        payload["request_id"] = matched_id
    jwt_warning = _detect_corrupted_bearer_jwt_warning(
        headers,
        principal=principal,
        status_code=resp.status_code,
    )
    if jwt_warning is not None:
        payload["warning"] = jwt_warning
    serialized = json.dumps(payload, ensure_ascii=False, default=str)
    return await bound_and_store(serialized, max_lines=300, max_bytes=24_576)


READONLY_PROXY_TOOLS = [
    list_requests,
    view_request,
    list_sitemap,
    view_sitemap_entry,
]

PROXY_TOOLS = [
    list_requests,
    view_request,
    repeat_request,
    send_request,
    list_sitemap,
    view_sitemap_entry,
    scope_rules,
]
