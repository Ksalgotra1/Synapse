"""Unit tests for output_store spill bounding and Caido proxy tools."""

from __future__ import annotations

import asyncio
import json
from enum import Enum
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Self

from agents import RunContextWrapper
from agents.tool_context import ToolContext
from caido_sdk_client.types import ConnectionInfoInput

from synapse.tools.nullish import clean_optional, is_nullish
from synapse.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    bound_and_store,
    bound_text,
    configure_spill_writer,
    reset_spill_writer,
)
from synapse.tools.proxy import caido_api
from synapse.tools.proxy import tools as proxy_tools


if TYPE_CHECKING:
    import pytest


def test_nullish_helpers() -> None:
    assert is_nullish("null")
    assert is_nullish(" None ")
    assert not is_nullish("req.method.eq:'GET'")
    assert clean_optional("undefined") is None
    assert clean_optional("  ") is None
    assert clean_optional("  abc ") == "abc"


async def test_output_store_bounding_and_spill_writer() -> None:
    small = "line1\nline2"
    assert bound_text(small, max_lines=10, max_bytes=1024) == small

    big = "\n".join(f"line-{i:04d}-" + ("x" * 40) for i in range(100))
    truncated = bound_text(big, max_lines=10, max_bytes=400)
    assert "truncated" in truncated
    assert len(truncated.encode("utf-8")) <= 400

    spilled: dict[str, str] = {}

    async def fake_writer(spill_id: str, text: str) -> str:
        path = f"{WORKSPACE_SPILL_DIR}/{spill_id}.txt"
        spilled[path] = text
        return path

    configure_spill_writer(fake_writer)
    try:
        result = await bound_and_store(big, max_lines=10, max_bytes=400)
        assert WORKSPACE_SPILL_DIR in result
        assert len(spilled) == 1
        assert next(iter(spilled.values())) == big
    finally:
        configure_spill_writer(None)


def test_caido_raw_http_builders_and_parsers() -> None:
    raw_http = (
        "POST /api/orders HTTP/1.1\r\n"
        "Host: target.local\r\n"
        "Cookie: sid=orig\r\n"
        "Content-Length: 999\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        '{"id":1}'
    )
    parsed = caido_api.parse_raw_request(raw_http)
    assert parsed["method"] == "POST"
    assert parsed["url_path"] == "/api/orders"
    assert parsed["body"] == '{"id":1}'

    orig = SimpleNamespace(host="target.local", is_tls=False)
    full_url = caido_api.full_url_from_components(orig, parsed, {})
    mod = caido_api.apply_modifications(
        parsed,
        {"params": {"debug": "true"}, "cookies": {"sid": "attacker"}, "body": '{"id":2}'},
        full_url,
    )
    conn, raw = caido_api.build_raw_request(
        method=mod["method"],
        url=mod["url"],
        headers=mod["headers"],
        body=mod["body"],
    )
    assert conn.host == "target.local"
    assert conn.port == 80
    raw_text = raw.decode("utf-8")
    assert "Transfer-Encoding" not in raw_text
    assert "Content-Length: 8\r\n" in raw_text
    assert "Cookie: sid=attacker" in raw_text
    assert "debug=true" in raw_text

    resp = caido_api.parse_raw_response(
        b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}'
    )
    assert resp is not None
    assert resp["status_code"] == 200
    assert resp["body"] == '{"ok":true}'


class _FakeGraphQL:
    def __init__(self, existing: set[str]) -> None:
        self._existing = existing

    async def query(self, query: str, variables: dict) -> dict:
        if "RequestExists" in query:
            rid = variables["id"]
            return {"request": {"id": rid} if rid in self._existing else None}
        if "GetSitemapRoots" in query:
            return {
                "sitemapRootEntries": {
                    "edges": [
                        {
                            "node": {
                                "id": "sm-1",
                                "kind": "DOMAIN",
                                "label": "target.local",
                                "hasDescendants": True,
                                "metadata": {"isTls": False, "port": 8080},
                                "request": {
                                    "method": "GET",
                                    "path": "/",
                                    "response": {"statusCode": 200},
                                },
                            }
                        }
                    ],
                    "count": {"value": 1},
                }
            }
        return {}


class _FakeRequestManager:
    def __init__(self, raw_req: bytes, raw_resp: bytes) -> None:
        self._raw_req = raw_req
        self._raw_resp = raw_resp

    async def get(self, request_id: str, opts) -> object | None:
        if request_id != "req-1":
            return None
        return SimpleNamespace(
            request=SimpleNamespace(
                id="req-1", host="target.local", is_tls=False, raw=self._raw_req
            ),
            response=SimpleNamespace(id="resp-1", raw=self._raw_resp),
        )


async def test_proxy_tools_with_mock_caido_client() -> None:
    for tool in proxy_tools.PROXY_TOOLS:
        assert isinstance(tool.params_json_schema, dict)

    raw_req = b"GET /api/items HTTP/1.1\r\nHost: target.local\r\n\r\n"
    raw_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsecret_token=abc123"
    fake_client = SimpleNamespace(
        graphql=_FakeGraphQL(existing={"req-1"}),
        request=_FakeRequestManager(raw_req, raw_resp),
    )
    run_ctx = RunContextWrapper({"caido_client": fake_client})

    found_ids = await proxy_tools.existing_request_ids(run_ctx, ["req-1", "req-999"])
    assert found_ids == {"req-1"}

    view_args = json.dumps({"request_id": "req-1", "part": "response", "search_pattern": r"abc\d+"})
    view_ctx = ToolContext(
        context={"caido_client": fake_client},
        tool_name="view_request",
        tool_call_id="call-view-1",
        tool_arguments=view_args,
    )
    viewed_json = await proxy_tools.view_request.on_invoke_tool(view_ctx, view_args)
    viewed = json.loads(viewed_json)
    assert viewed["success"] is True
    assert viewed["hits"][0]["match"] == "abc123"

    sitemap_ctx = ToolContext(
        context={"caido_client": fake_client},
        tool_name="list_sitemap",
        tool_call_id="call-sm-1",
        tool_arguments="{}",
    )
    sitemap_json = await proxy_tools.list_sitemap.on_invoke_tool(sitemap_ctx, "{}")
    sitemap = json.loads(sitemap_json)
    assert sitemap["success"] is True
    assert sitemap["entries"][0]["label"] == "target.local"


async def test_spill_writer_contextvar_isolation_across_concurrent_tasks() -> None:
    big = "\n".join(f"row-{i:04d}-" + ("z" * 40) for i in range(80))
    spilled_a: dict[str, str] = {}
    spilled_b: dict[str, str] = {}
    a_reset = asyncio.Event()
    b_started = asyncio.Event()

    async def task_a() -> None:
        async def writer_a(spill_id: str, text: str) -> str:
            path = f"{WORKSPACE_SPILL_DIR}/a_{spill_id}.txt"
            spilled_a[path] = text
            return path

        tok = configure_spill_writer(writer_a)
        try:
            await b_started.wait()
            res = await bound_and_store(big, max_lines=10, max_bytes=400)
            assert f"{WORKSPACE_SPILL_DIR}/a_" in res
        finally:
            reset_spill_writer(tok)
            a_reset.set()

    async def task_b() -> None:
        async def writer_b(spill_id: str, text: str) -> str:
            path = f"{WORKSPACE_SPILL_DIR}/b_{spill_id}.txt"
            spilled_b[path] = text
            return path

        tok = configure_spill_writer(writer_b)
        try:
            b_started.set()
            await a_reset.wait()
            res = await bound_and_store(big, max_lines=10, max_bytes=400)
            assert f"{WORKSPACE_SPILL_DIR}/b_" in res
        finally:
            reset_spill_writer(tok)

    await asyncio.gather(task_a(), task_b())
    assert len(spilled_a) == 1
    assert len(spilled_b) == 1


def test_proxy_tools_lock_isolates_across_event_loops() -> None:
    async def _fake_list_requests_with_client(*args: object, **kwargs: object) -> object:
        return SimpleNamespace(
            edges=[],
            page_info=SimpleNamespace(
                has_next_page=False,
                has_previous_page=False,
                start_cursor=None,
                end_cursor=None,
            ),
        )

    orig_fn = caido_api.list_requests_with_client
    caido_api.list_requests_with_client = _fake_list_requests_with_client  # type: ignore[assignment]
    try:

        async def _invoke_once(call_id: str) -> tuple[bool, asyncio.Lock]:
            ctx = ToolContext(
                context={"caido_client": SimpleNamespace()},
                tool_name="list_requests",
                tool_call_id=call_id,
                tool_arguments="{}",
            )
            payload = json.loads(await proxy_tools.list_requests.on_invoke_tool(ctx, "{}"))
            return bool(payload["success"]), proxy_tools._caido_call_lock()

        ok1, lock1 = asyncio.run(_invoke_once("loop-1"))
        ok2, lock2 = asyncio.run(_invoke_once("loop-2"))
        assert ok1 is True and ok2 is True
        assert lock1 is not lock2
    finally:
        caido_api.list_requests_with_client = orig_fn  # type: ignore[assignment]


async def test_replay_send_raw_recovers_on_missed_websocket_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _StatusEnum(Enum):
        DONE = "DONE"

    class _EntriesQuery:
        def __init__(self, edges: list[Any]) -> None:
            self._edges = edges

        def last(self, _n: int) -> _EntriesQuery:
            return self

        async def execute(self) -> SimpleNamespace:
            return SimpleNamespace(edges=self._edges)

    class _FakeSession:
        id = "sess-race"

        def entries(self) -> _EntriesQuery:
            node = SimpleNamespace(
                request=SimpleNamespace(id="902"),
                response=SimpleNamespace(raw=b"HTTP/1.1 200 OK\r\n\r\nrecovered"),
                error=None,
            )
            return _EntriesQuery([SimpleNamespace(node=node)])

    class _FakeSessions:
        def __init__(self, session_obj: Any) -> None:
            self._session = session_obj

        async def create(self) -> Any:
            return self._session

    never_done = asyncio.Event()

    class _HangingWsReplay:
        def __init__(self) -> None:
            self.sessions = _FakeSessions(_FakeSession())

        async def send(self, _session_id: object, _opts: object) -> Any:
            await never_done.wait()
            raise AssertionError("unreachable")

    monkeypatch.setattr(caido_api, "_REPLAY_POLL_INITIAL_DELAY_SECONDS", 0.01)
    monkeypatch.setattr(caido_api, "_REPLAY_POLL_INTERVAL_SECONDS", 0.01)

    conn = ConnectionInfoInput(host="127.0.0.1", port=18088, is_tls=False)
    recovered = await caido_api.replay_send_raw(
        SimpleNamespace(replay=_HangingWsReplay()),  # type: ignore[arg-type]
        raw=b"GET / HTTP/1.1\r\n\r\n",
        connection=conn,
    )
    assert recovered["status"] == "DONE"
    assert type(recovered["status"]) is str
    assert recovered["request_id"] == "902"
    assert recovered["error"] is None
    assert recovered["response_raw"] == b"HTTP/1.1 200 OK\r\n\r\nrecovered"
    assert recovered["elapsed_ms"] < 2000

    class _FastWsReplay:
        def __init__(self) -> None:
            self.sessions = _FakeSessions(SimpleNamespace(id="sess-fast"))

        async def send(self, _session_id: object, _opts: object) -> Any:
            return SimpleNamespace(
                status=_StatusEnum.DONE,
                error=None,
                entry=SimpleNamespace(
                    request=SimpleNamespace(id="901"),
                    response=SimpleNamespace(raw=b"HTTP/1.1 200 OK\r\n\r\nfast"),
                ),
            )

    fast = await caido_api.replay_send_raw(
        SimpleNamespace(replay=_FastWsReplay()),  # type: ignore[arg-type]
        raw=b"GET / HTTP/1.1\r\n\r\n",
        connection=conn,
    )
    assert type(fast["status"]) is str
    assert fast["status"] == "DONE"
    assert fast["request_id"] == "901"
    assert fast["response_raw"] == b"HTTP/1.1 200 OK\r\n\r\nfast"
    formatted = json.loads(proxy_tools._format_replay_tool_result(fast))
    assert formatted["request_id"] == "901"


def test_caido_login_as_guest_uses_direct_proxy_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.request

    monkeypatch.setenv("SYNAPSE_CAIDO_URL", "http://127.0.0.1:48080")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")

    captured_handlers: list[Any] = []

    class _FakeResp:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"data":{"loginAsGuest":{"token":{"accessToken":"tok-direct"}}}}'

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 0) -> _FakeResp:
            assert req.full_url == "http://127.0.0.1:48080/graphql"
            assert timeout == 10
            return _FakeResp()

    def _fake_build_opener(*handlers: Any) -> _FakeOpener:
        captured_handlers.extend(handlers)
        return _FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", _fake_build_opener)
    token = caido_api._login_as_guest()
    assert token == "tok-direct"
    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {}


def test_caido_make_http_client_pins_proxy_and_disables_trust_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx

    monkeypatch.setenv("SYNAPSE_CAIDO_URL", "http://127.0.0.1:49123")
    real_client = caido_api.make_http_client(verify=False, timeout=7.5)
    try:
        assert isinstance(real_client, httpx.Client)
        assert real_client.trust_env is False
    finally:
        real_client.close()

    captured: dict[str, Any] = {}
    orig_client_cls = httpx.Client

    def _spy_client(**kwargs: Any) -> httpx.Client:
        captured.update(kwargs)
        return orig_client_cls(**kwargs)

    monkeypatch.setattr(httpx, "Client", _spy_client)
    spied = caido_api.make_http_client(verify=False, follow_redirects=True)
    try:
        assert captured["proxy"] == "http://127.0.0.1:49123"
        assert captured["trust_env"] is False
        assert captured["verify"] is False
        assert captured["follow_redirects"] is True
    finally:
        spied.close()


async def test_serialized_caido_call_prevents_concurrent_transport_overlap() -> None:
    from synapse.tools.proxy.tools import serialized_caido_call

    active = 0
    max_active = 0

    async def _slow_rpc(_client: Any) -> int:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.02)
        active -= 1
        return 1

    res = await asyncio.gather(
        *(serialized_caido_call(object(), _slow_rpc) for _ in range(4))  # type: ignore[arg-type]
    )
    assert res == [1, 1, 1, 1]
    assert max_active == 1


def test_caido_api_excluded_paths_rate_pacer_and_redos_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import pytest as pytest_mod

    monkeypatch.setenv("SYNAPSE_EXCLUDED_PATHS_JSON", '["/admin", "DELETE /items/*"]')
    monkeypatch.setenv("SYNAPSE_MAX_RPS", "5")
    client = caido_api.make_http_client(verify=False)
    try:
        with pytest_mod.raises(PermissionError, match="excluded_paths"):
            client.get("http://127.0.0.1:9999/admin/users")
        with pytest_mod.raises(PermissionError, match="excluded_paths"):
            client.delete("http://127.0.0.1:9999/items/42")
    finally:
        client.close()

    assert caido_api.check_excluded_path("GET", "http://127.0.0.1:9999/items/42")[0] is True
    pacer = caido_api._HostRatePacer()
    assert pacer._reserve_delay("http://app.local/a", 10.0) == 0.0
    assert pacer._reserve_delay("http://app.local/b", 10.0) > 0.0

    bad_nested = proxy_tools._format_search_hits("a" * 30 + "!", "(a+)+b")
    assert bad_nested["success"] is False
    assert "nested quantifiers" in bad_nested["error"]
    too_long = proxy_tools._format_search_hits("abc", "a" * 300)
    assert too_long["success"] is False
    ok_hits = proxy_tools._format_search_hits("hello world token=123", r"token=\d+")
    assert ok_hits["success"] is True
    assert ok_hits["hits"][0]["match"] == "token=123"


def test_caido_api_per_loop_client_and_excluded_path_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_clients: list[Any] = []
    closed_count = 0

    async def _fake_new_client() -> Any:
        loop = asyncio.get_running_loop()

        async def _aclose() -> None:
            nonlocal closed_count
            closed_count += 1

        client = SimpleNamespace(loop=loop, aclose=_aclose)
        created_clients.append(client)
        return client

    monkeypatch.setattr(caido_api, "_new_client", _fake_new_client)

    async def _exercise_loop() -> Any:
        c1 = await caido_api.get_client()
        c2 = await caido_api.call_with_client(lambda client: asyncio.sleep(0, result=client))
        assert c1 is c2
        await caido_api.close_client()
        return c1

    c_loop1 = asyncio.run(_exercise_loop())
    c_loop2 = asyncio.run(_exercise_loop())
    assert len(created_clients) == 2
    assert c_loop1 is not c_loop2
    assert c_loop1.loop is not c_loop2.loop
    assert closed_count == 2

    for bypass in (
        "/public/../admin",
        "//admin",
        "/%61dmin",
        "/%2e%2e/admin",
        "/%2561dmin",
        "/\\admin",
        "https://app.local/public/../admin/users",
    ):
        assert caido_api.check_excluded_path("GET", bypass, ["/admin"])[0] is False, bypass
    assert caido_api.check_excluded_path("GET", "/public/admin-docs", ["/admin"])[0] is True
