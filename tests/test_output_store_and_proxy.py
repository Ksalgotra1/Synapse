"""Unit tests for output_store spill bounding and Caido proxy tools."""

from __future__ import annotations

import asyncio
import json
from enum import Enum
from types import SimpleNamespace
from typing import Any, Self

import pytest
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


async def test_caido_modifications_query_path_headers_body_and_repeat_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parsed_spaces = caido_api.parse_raw_request(
        "GET /rest/search?q=apple%20juice&blank= HTTP/1.1\r\n"
        "Host: target.local\r\n"
        "Authorization: Bearer old-tok\r\n"
        "X-Drop: bye\r\n\r\n"
    )
    assert parsed_spaces["url_path"] == "/rest/search?q=apple%20juice&blank="

    orig = SimpleNamespace(host="target.local", is_tls=False)
    # 1. query dict alias preserves blank values and encodes spaces as %20 (not '+').
    full_url = caido_api.full_url_from_components(orig, parsed_spaces, {})
    mod_query = caido_api.apply_modifications(
        parsed_spaces,
        {
            "query": {"q": "a b"},
            "headers": {"authorization": "Bearer new-tok", "X-Drop": None},
        },
        full_url,
    )
    assert mod_query["url"] == "http://target.local/rest/search?q=a%20b&blank="
    assert mod_query["headers"]["authorization"] == "Bearer new-tok"
    assert "Authorization" not in mod_query["headers"]
    assert "X-Drop" not in mod_query["headers"]

    # 2. path modification and raw_query preserve percent-encoded sequences verbatim.
    path_mods = {"path": "/files/report%2500.md"}
    path_url = caido_api.full_url_from_components(orig, parsed_spaces, path_mods)
    mod_path = caido_api.apply_modifications(parsed_spaces, path_mods, path_url)
    assert mod_path["url"] == "http://target.local/files/report%2500.md"

    raw_q_mods = {"raw_query": "q=raw%20%27"}
    mod_raw_q = caido_api.apply_modifications(parsed_spaces, raw_q_mods, full_url)
    assert mod_raw_q["url"] == "http://target.local/rest/search?q=raw%20%27"

    # 3. dict JSON body auto-serializes and sets Content-Type when absent.
    mod_json = caido_api.apply_modifications(
        parsed_spaces,
        {"method": "POST", "body": {"role": "customer"}},
        full_url,
    )
    assert mod_json["body"] == '{"role": "customer"}'
    assert mod_json["headers"]["Content-Type"] == "application/json"

    # 4. Unknown keys raise ValueError instead of silently replaying unmodified requests.
    with pytest.raises(ValueError, match="Unsupported modifications key"):
        caido_api.apply_modifications(parsed_spaces, {"querystring": {"q": "x"}}, full_url)

    # 5. repeat_request returns effective_method & effective_url on replay success.
    captured_raw: list[bytes] = []

    async def _fake_replay_send_raw(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        del connection
        captured_raw.append(raw)
        return {
            "status": "DONE",
            "session_id": "s-1",
            "elapsed_ms": 5,
            "request_id": "req-2",
            "response_raw": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        }

    monkeypatch.setattr(caido_api, "replay_send_raw", _fake_replay_send_raw)
    raw_req = b"GET /rest/search?q=orig HTTP/1.1\r\nHost: target.local\r\n\r\n"
    fake_client = SimpleNamespace(request=_FakeRequestManager(raw_req, b""))
    rep_args = json.dumps({"request_id": "req-1", "modifications": {"query": {"q": "new val"}}})
    rep_ctx = ToolContext(
        context={"caido_client": fake_client},
        tool_name="repeat_request",
        tool_call_id="call-rep-1",
        tool_arguments=rep_args,
    )
    rep_payload = json.loads(await proxy_tools.repeat_request.on_invoke_tool(rep_ctx, rep_args))
    assert rep_payload["success"] is True
    assert rep_payload["effective_method"] == "GET"
    assert rep_payload["effective_url"] == "http://target.local/rest/search?q=new%20val"
    assert b"GET /rest/search?q=new%20val HTTP/1.1" in captured_raw[0]


async def test_replay_send_raw_retries_transport_already_connected() -> None:
    assert caido_api._REPLAY_POLL_INITIAL_DELAY_SECONDS >= 2.0

    class _StatusEnum(Enum):
        DONE = "DONE"

    send_calls = 0

    class _SessionObj:
        id = "sess-retry"

    class _FakeSessions:
        async def create(self) -> Any:
            return _SessionObj()

    class _FlakyTransportReplay:
        sessions = _FakeSessions()

        async def send(self, _session_id: object, _opts: object) -> Any:
            nonlocal send_calls
            send_calls += 1
            if send_calls == 1:
                raise RuntimeError("Transport is already connected")
            return SimpleNamespace(
                status=_StatusEnum.DONE,
                error=None,
                entry=SimpleNamespace(
                    request=SimpleNamespace(id="777"),
                    response=SimpleNamespace(raw=b"HTTP/1.1 200 OK\r\n\r\nretried"),
                ),
            )

    conn = ConnectionInfoInput(host="127.0.0.1", port=18088, is_tls=False)
    recovered = await caido_api.replay_send_raw(
        SimpleNamespace(replay=_FlakyTransportReplay()),  # type: ignore[arg-type]
        raw=b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        connection=conn,
    )
    assert send_calls == 2
    assert recovered["status"] == "DONE"
    assert recovered["request_id"] == "777"
    assert recovered["response_raw"] == b"HTTP/1.1 200 OK\r\n\r\nretried"


async def test_phase1_spill_hygiene_wire_decode_and_bytes_safe_replay() -> None:
    import base64
    import gzip

    from synapse.tools import output_store

    assert output_store.SPILL_DIR == "/tmp/synapse-tool-output"

    # ANSI/CR stripping + newline-snapped head/tail preview + /tmp spill path
    spilled_paths: list[str] = []

    async def _fake_spill(spill_id: str, content: str) -> str:
        del content
        path = f"{output_store.SPILL_DIR}/{spill_id}.txt"
        spilled_paths.append(path)
        return path

    tok = output_store.configure_spill_writer(_fake_spill)
    try:
        noisy = "\x1b[31merr-line-1\x1b[0m\rprogress 50%\rprogress 100%\n" + ("ok-row\n" * 60)
        bounded = await output_store.bound_and_store(noisy, max_lines=100, max_bytes=260)
    finally:
        output_store.reset_spill_writer(tok)
    assert "\x1b[" not in bounded
    assert "progress 50%" not in bounded
    assert len(spilled_paths) == 1
    assert "/tmp/synapse-tool-output/" in bounded

    # Chunked + gzip + repeated Set-Cookie response decoding
    inner = gzip.compress(b'{"status":"decoded-ok"}')
    chunk = f"{len(inner):x}\r\n".encode("ascii") + inner + b"\r\n0\r\n\r\n"
    raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Content-Encoding: gzip\r\n"
        b"Set-Cookie: a=1; Path=/\r\n"
        b"Set-Cookie: b=2; HttpOnly\r\n\r\n"
    ) + chunk
    parsed = caido_api.parse_raw_response(raw_resp)
    assert parsed is not None
    assert parsed["body"] == '{"status":"decoded-ok"}'
    assert parsed["set_cookies"] == ["a=1; Path=/", "b=2; HttpOnly"]
    assert parsed["decoded_from"] == ["chunked", "gzip"]

    # Bytes-safe multipart/binary body + Host sync + Content-Length: 0 + repeated query params
    raw_req = (
        b"POST /upload?tag=a&tag=b HTTP/1.1\r\n"
        b"Host: old.example\r\n"
        b"Content-Length: 3\r\n\r\n"
        b"\x00\xff\xfe"
    )
    comps = caido_api.parse_raw_request_bytes(raw_req)
    assert comps["body_bytes"] == b"\x00\xff\xfe"
    mods = {
        "url": "https://new.example:8443/upload?tag=a&tag=b",
        "params": {"extra": ["1", "2"]},
        "body_base64": base64.b64encode(b"\x89PNG\r\n\x1a\n").decode("ascii"),
    }
    full_url = caido_api.full_url_from_components(
        SimpleNamespace(host="old.example", port=443, is_tls=True), comps, mods
    )
    mod = caido_api.apply_modifications(comps, mods, full_url)
    assert mod["headers"]["Host"] == "new.example:8443"
    assert "tag=a&tag=b" in mod["url"]
    assert "extra=1&extra=2" in mod["url"]
    _, rebuilt = caido_api.build_raw_request(
        method="POST",
        url="https://new.example/empty",
        headers={"Host": "new.example"},
        body="",
    )
    assert b"Content-Length: 0\r\n" in rebuilt

    # search_pattern reports scanned_chars/total_chars warning when truncated
    big = "A" * (proxy_tools._MAX_SEARCH_CONTENT_CHARS + 50)
    hits = proxy_tools._format_search_hits(big, "B")
    assert hits["scanned_chars"] == proxy_tools._MAX_SEARCH_CONTENT_CHARS
    assert hits["total_chars"] == len(big)
    assert hits["truncated"] is True
    assert "warning" in hits


async def test_phase2_compact_list_requests_and_sitemap_request_ids() -> None:
    from datetime import UTC, datetime

    req_dt = datetime(2026, 1, 1, tzinfo=UTC)
    edge = SimpleNamespace(
        cursor="c" * 75,
        node=SimpleNamespace(
            request=SimpleNamespace(
                id="r-1",
                host="example.com",
                port=443,
                method="GET",
                path="/api",
                query="",
                is_tls=True,
                created_at=req_dt,
            ),
            response=SimpleNamespace(
                id="resp-1",
                status_code=200,
                length=12,
                created_at=req_dt,
                roundtrip_time=5,
            ),
        ),
    )

    async def _fake_list(*_a: Any, **_kw: Any) -> Any:
        return SimpleNamespace(
            edges=[edge],
            page_info=SimpleNamespace(
                has_next_page=False,
                has_previous_page=False,
                start_cursor="sc",
                end_cursor="ec",
            ),
        )

    orig_lr = caido_api.list_requests_with_client
    caido_api.list_requests_with_client = _fake_list  # type: ignore[assignment]
    try:
        ctx = ToolContext(
            context={"caido_client": SimpleNamespace()},
            tool_name="list_requests",
            tool_call_id="c-lr",
            tool_arguments="{}",
        )
        res = json.loads(await proxy_tools.list_requests.on_invoke_tool(ctx, "{}"))
    finally:
        caido_api.list_requests_with_client = orig_lr  # type: ignore[assignment]
    assert "cursor" not in res["entries"][0]
    assert res["page_info"]["end_cursor"] == "ec"

    class _FakeGql:
        async def query(self, doc: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
            assert "requests(" in doc and "id method path" in doc
            del variables
            return {
                "sitemapEntry": {
                    "id": "sm-1",
                    "kind": "REQUEST",
                    "label": "/api",
                    "hasDescendants": False,
                    "request": {"id": "req-primary", "method": "GET", "path": "/api"},
                    "requests": {
                        "edges": [
                            {"node": {"id": "req-rel", "method": "POST", "path": "/api"}}
                        ],
                        "count": {"value": 1},
                    },
                }
            }

    sm = await caido_api.view_sitemap_entry_with_client(
        SimpleNamespace(graphql=_FakeGql()),  # type: ignore[arg-type]
        "sm-1",
    )
    assert sm["entry"]["request"]["id"] == "req-primary"
    assert sm["entry"]["related_requests"]["requests"][0]["id"] == "req-rel"
