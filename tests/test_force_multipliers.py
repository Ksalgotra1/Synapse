"""Phase 4 regression tests: HTTP probes, code_tools, CORE Shell removal, auth vault, callbacks."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, ClassVar

import httpx
import pytest
from agents.sandbox.capabilities import Shell
from agents.tool_context import ToolContext

from synapse.agent.factory import build_synapse_agent
from synapse.llm.compaction import build_blackboard_anchor
from synapse.runtime.caido_bootstrap import bootstrap_caido
from synapse.runtime.session_manager import _extract_target_hosts
from synapse.tools.auth_vault import (
    AuthVaultStore,
    diff_replay,
    list_principals,
    register_principal,
)
from synapse.tools.callback_tools import CallbackStore, create_callback_url, poll_callbacks
from synapse.tools.code_tools import ast_search, list_files, read_file, search_code
from synapse.tools.proxy import PROXY_TOOLS, READONLY_PROXY_TOOLS, caido_api
from synapse.tools.proxy.tools import list_requests, send_request, view_sitemap_entry
from synapse.tools.registry import build_mission_tools


if TYPE_CHECKING:
    from pathlib import Path


def _tool_ctx(ctx_map: dict[str, Any], name: str = "tool") -> ToolContext[Any]:
    return ToolContext(
        context=ctx_map,
        tool_name=name,
        tool_call_id=f"call-{name}",
        tool_arguments="{}",
    )


@pytest.mark.asyncio
async def test_make_async_http_client_and_send_request_guardrails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SYNAPSE_CAIDO_URL", "http://127.0.0.1:48080")
    monkeypatch.setenv("SYNAPSE_EXCLUDED_PATHS_JSON", json.dumps(["DELETE /api/admin/nuke"]))
    async with caido_api.make_async_http_client(timeout=5.0) as client:
        assert isinstance(client, httpx.AsyncClient)

    seen_requests: list[tuple[str, str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url), request.content.decode("utf-8")))
        return httpx.Response(200, json={"status": "probed"}, headers={"X-Test": "1"})

    transport = httpx.MockTransport(_handler)

    class _MockCaido:
        class _Gql:
            async def query(self, _doc: str, _vars: dict[str, Any]) -> dict[str, Any]:
                now_ms = int(datetime.now(UTC).timestamp() * 1000)
                return {
                    "requests": {
                        "edges": [
                            {
                                "cursor": "c-42",
                                "node": {
                                    "id": "42",
                                    "host": "target.local",
                                    "port": 8080,
                                    "method": "POST",
                                    "path": "/api/items",
                                    "query": "tag=a",
                                    "isTls": False,
                                    "createdAt": now_ms,
                                    "response": {
                                        "id": "resp-42",
                                        "statusCode": 200,
                                        "length": 18,
                                        "createdAt": now_ms,
                                    },
                                },
                            }
                        ],
                        "pageInfo": {"hasNextPage": False, "hasPreviousPage": False},
                    }
                }

        graphql = _Gql()

    ctx_map: dict[str, Any] = {
        "http_transport": transport,
        "caido_client": _MockCaido(),
    }

    ok_res = json.loads(
        await send_request.on_invoke_tool(
            _tool_ctx(ctx_map, "send_request"),
            json.dumps(
                {
                    "method": "POST",
                    "url": "http://target.local:8080/api/items?tag=a",
                    "json_body": {"hello": "world"},
                }
            ),
        )
    )
    assert ok_res["success"] is True
    assert ok_res["status_code"] == 200
    assert ok_res["request_id"] == "42"
    assert json.loads(seen_requests[0][2]) == {"hello": "world"}

    blocked_res = json.loads(
        await send_request.on_invoke_tool(
            _tool_ctx(ctx_map, "send_request"),
            json.dumps({"method": "DELETE", "url": "http://target.local:8080/api/admin/nuke"}),
        )
    )
    assert blocked_res["success"] is False
    assert "excluded_paths" in blocked_res["error"]
    assert len(seen_requests) == 1


@pytest.mark.asyncio
async def test_graphql_operation_annotations_and_default_caido_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)

    class _GqlListConn:
        edges: ClassVar[list[Any]] = [
            SimpleNamespace(
                node=SimpleNamespace(
                    request=SimpleNamespace(
                        id="77",
                        host="target.local",
                        port=443,
                        method="POST",
                        path="/graphql",
                        query="operationName=GetInvoice",
                        is_tls=True,
                        created_at=now,
                    ),
                    response=SimpleNamespace(
                        id="r77",
                        status_code=200,
                        length=120,
                        created_at=now,
                        roundtrip_time=12,
                    ),
                )
            )
        ]
        page_info = SimpleNamespace(
            has_next_page=False,
            has_previous_page=False,
            start_cursor=None,
            end_cursor=None,
        )

    async def _fake_list(*_a: Any, **_kw: Any) -> Any:
        return _GqlListConn()

    async def _fake_sitemap_entry(_client: Any, _eid: str) -> dict[str, Any]:
        return {
            "success": True,
            "entry": {
                "id": "e1",
                "request": {
                    "id": "77",
                    "method": "POST",
                    "path": "/graphql",
                    "query": "operationName=GetInvoice",
                },
            },
        }

    monkeypatch.setattr(caido_api, "list_requests_with_client", _fake_list)
    monkeypatch.setattr(caido_api, "view_sitemap_entry_with_client", _fake_sitemap_entry)

    ctx = _tool_ctx({"caido_client": object()}, "list_requests")
    listed = json.loads(await list_requests.on_invoke_tool(ctx, "{}"))
    assert listed["entries"][0]["request"]["graphql_operation"] == "GetInvoice"

    sm = json.loads(await view_sitemap_entry.on_invoke_tool(ctx, json.dumps({"entry_id": "e1"})))
    assert sm["entry"]["request"]["graphql_operation"] == "GetInvoice"

    # Auto-scope creation in bootstrap_caido + host extractor.
    targets = [{"type": "web_application", "original": "https://app.internal:8443/login"}]
    assert _extract_target_hosts(targets) == ["app.internal"]

    created_scopes: list[tuple[str, list[str]]] = []

    class _FakeScopeClient:
        async def list(self) -> list[Any]:
            return []

        async def create(self, opts: Any) -> Any:
            created_scopes.append((opts.name, list(opts.allowlist)))
            return SimpleNamespace(id="sc-1", name=opts.name)

    class _FakeBootstrapClient:
        scope = _FakeScopeClient()

        class project:  # noqa: N801
            @staticmethod
            async def create(_opts: Any) -> Any:
                return SimpleNamespace(id="proj-1")

            @staticmethod
            async def select(_pid: str) -> None:
                return None

        @staticmethod
        async def connect() -> None:
            return None

        @staticmethod
        async def aclose() -> None:
            return None

    import caido_sdk_client

    async def _fake_login(*_a: Any, **_kw: Any) -> str:
        return "tok"

    monkeypatch.setattr("synapse.runtime.caido_bootstrap._login_as_guest", _fake_login)
    monkeypatch.setattr(caido_sdk_client, "Client", lambda *_a, **_kw: _FakeBootstrapClient())

    fake_session = SimpleNamespace()
    await bootstrap_caido(
        fake_session,
        host_url="http://127.0.0.1:48080",
        container_url="http://127.0.0.1:48080",
        default_scope_hosts=["app.internal"],
    )
    assert created_scopes == [("mission-scope", ["app.internal"])]


@pytest.mark.asyncio
async def test_code_tools_containment_and_core_shell_removal(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    (ws / "app").mkdir(parents=True)
    (ws / "app" / "routes.py").write_text(
        "def get_order(oid):\n    return db.fetch(oid)\n", encoding="utf-8"
    )
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    link = ws / "app" / "escape.txt"
    link.symlink_to(outside)

    ctx = _tool_ctx({"workspace_dir": str(ws)}, "code_tools")

    listed = json.loads(await list_files.on_invoke_tool(ctx, "{}"))
    assert listed["success"] is True
    assert "app/routes.py" in listed["files"]
    assert "app/escape.txt" not in listed["files"]

    read_ok = json.loads(
        await read_file.on_invoke_tool(
            ctx, json.dumps({"path": "app/routes.py", "start_line": 1, "end_line": 2})
        )
    )
    assert read_ok["success"] is True
    assert "1: def get_order" in read_ok["content"]

    read_traversal = json.loads(
        await read_file.on_invoke_tool(ctx, json.dumps({"path": "../secret.txt"}))
    )
    assert read_traversal["success"] is False
    assert "escapes" in read_traversal["error"]

    read_symlink = json.loads(
        await read_file.on_invoke_tool(ctx, json.dumps({"path": "app/escape.txt"}))
    )
    assert read_symlink["success"] is False
    assert "escapes" in read_symlink["error"]

    search_ok = json.loads(
        await search_code.on_invoke_tool(ctx, json.dumps({"pattern": r"db\.fetch"}))
    )
    assert search_ok["success"] is True
    assert search_ok["count"] == 1
    assert search_ok["matches"][0]["file"] == "app/routes.py"

    ast_res = json.loads(
        await ast_search.on_invoke_tool(ctx, json.dumps({"pattern": "db.fetch($X)"}))
    )
    assert "success" in ast_res

    # Multi-mount containment via workspace_mounts.
    mount_ctx = _tool_ctx(
        {"workspace_mounts": [{"source": str(ws), "workspace_subdir": "service"}]},
        "code_tools",
    )
    mount_read = json.loads(
        await read_file.on_invoke_tool(
            mount_ctx, json.dumps({"path": "/workspace/service/app/routes.py"})
        )
    )
    assert mount_read["success"] is True

    # CORE omits Shell and keeps CODE_TOOLS + list_principals + READONLY_PROXY_TOOLS.
    core_tools = build_mission_tools(role="CORE")
    core_agent = build_synapse_agent(
        name="CORE-noshell",
        role="CORE",
        extra_tools=core_tools,
        run_as=None,
    )
    assert not any(isinstance(cap, Shell) for cap in core_agent.capabilities)
    core_tool_names = {t.name for t in core_agent.tools}
    expected_core = {"read_file", "search_code", "list_files", "ast_search", "list_principals"}
    assert expected_core <= core_tool_names
    assert "send_request" in {t.name for t in PROXY_TOOLS}
    assert "send_request" not in {t.name for t in READONLY_PROXY_TOOLS}


@pytest.mark.asyncio
async def test_auth_vault_masking_diff_replay_and_compaction_pinning(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_vault"
    store = AuthVaultStore(run_dir)

    async def _fake_replay(_req_id: str, *, modifications: dict[str, Any]) -> dict[str, Any]:
        hdrs = modifications.get("headers") or {}
        auth = hdrs.get("Authorization", "")
        if auth == "Bearer secret-admin-token-999":
            body = '{"secret":"admin-ok"}'
        elif auth == "Bearer secret-bob-token-111":
            body = '{"secret":"alice-data-leaked"}'
        else:
            body = '{"error":"unauthorized"}'
            raw = f"HTTP/1.1 401 Unauthorized\r\nContent-Length: {len(body)}\r\n\r\n{body}"
            return {"request_id": "901", "status": 401, "response_raw": raw, "elapsed_ms": 5}
        raw = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n{body}"
        return {"request_id": "902", "status": 200, "response_raw": raw, "elapsed_ms": 7}

    ctx = _tool_ctx(
        {
            "run_dir": str(run_dir),
            "agent_id": "breach-auth",
            "auth_vault_store": store,
            "auth_diff_replay_fn": _fake_replay,
        },
        "auth_vault",
    )
    reg_a = json.loads(
        await register_principal.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "name": "admin",
                    "role_label": "admin",
                    "headers": {"Authorization": "Bearer secret-admin-token-999"},
                    "cookies": {"sid": "raw-cookie-secret-val"},
                    "metadata": {"user_id": "1"},
                }
            ),
        )
    )
    assert reg_a["success"] is True
    assert "secret-admin-token-999" not in json.dumps(reg_a)

    await register_principal.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "name": "bob",
                "role_label": "user",
                "headers": {"Authorization": "Bearer secret-bob-token-111"},
                "metadata": {"user_id": "2"},
            }
        ),
    )

    listed = json.loads(await list_principals.on_invoke_tool(ctx, "{}"))
    assert listed["count"] == 2
    dumped = json.dumps(listed)
    assert "secret-admin-token-999" not in dumped
    assert "secret-bob-token-111" not in dumped
    assert "raw-cookie-secret-val" not in dumped

    anchor = build_blackboard_anchor(role="BREACH", agent_id="breach-auth", auth_vault_store=store)
    assert "Registered Principals (secrets masked):" in anchor
    assert "admin [role=admin]" in anchor
    assert "secret-admin-token-999" not in anchor

    diff = json.loads(
        await diff_replay.on_invoke_tool(ctx, json.dumps({"request_id": "55"}))
    )
    assert diff["success"] is True
    statuses = {row["principal"]: row["status"] for row in diff["matrix"]}
    assert statuses == {"unauthenticated": 401, "admin": 200, "bob": 200}


@pytest.mark.asyncio
async def test_callback_collector_roundtrip(tmp_path: Path) -> None:
    store = CallbackStore(tmp_path)
    ctx = _tool_ctx({"callback_store": store, "agent_id": "breach-ssrf"}, "callback_tools")
    try:
        created = json.loads(
            await create_callback_url.on_invoke_tool(ctx, json.dumps({"label": "ssrf-probe"}))
        )
        assert created["success"] is True
        token = created["token"]
        assert created["port"] > 0
        store.ingest_raw_http(
            (
                f"POST /cb/{token}?src=ssrf HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\nContent-Length: 8\r\n\r\noob-ping"
            ).encode(),
            remote_addr="127.0.0.1",
        )

        polled = json.loads(
            await poll_callbacks.on_invoke_tool(ctx, json.dumps({"token": token}))
        )
        assert polled["success"] is True
        assert polled["count"] == 1
        assert polled["hits"][0]["method"] == "POST"
        assert polled["hits"][0]["query"] == "src=ssrf"
        assert polled["hits"][0]["body_preview"] == "oob-ping"
    finally:
        await store.aclose()


@pytest.mark.asyncio
async def test_send_request_uses_host_caido_url_and_diff_replay_uses_host_client(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    seen_proxy_urls: list[str | None] = []

    def fake_make_async_http_client(
        *, proxy_url: str | None = None, **_kwargs: Any
    ) -> httpx.AsyncClient:
        seen_proxy_urls.append(proxy_url)
        transport = httpx.MockTransport(
            lambda _request: httpx.Response(200, text="proxied-ok", headers={"x-proxied": "1"})
        )
        return httpx.AsyncClient(transport=transport)

    monkeypatch.setattr(caido_api, "make_async_http_client", fake_make_async_http_client)

    ctx = _tool_ctx(
        {"host_caido_url": "http://127.0.0.1:49999", "agent_id": "breach-1"},
        "send_request",
    )
    res = json.loads(
        await send_request.on_invoke_tool(
            ctx,
            json.dumps({"method": "GET", "url": "http://127.0.0.1:5000/api/me"}),
        )
    )
    assert res["status_code"] == 200
    assert seen_proxy_urls == ["http://127.0.0.1:49999"]

    # diff_replay without auth_diff_replay_fn delegates via replay_request_via_ctx
    store = AuthVaultStore(tmp_path)
    diff_ctx = _tool_ctx({"auth_vault_store": store, "caido_client": object()}, "diff_replay")
    await register_principal.on_invoke_tool(
        diff_ctx,
        json.dumps(
            {
                "name": "alice",
                "role_label": "user",
                "headers": {"Authorization": "Bearer alice-secret"},
            }
        ),
    )
    replay_calls: list[tuple[str, dict[str, Any] | None]] = []

    async def fake_replay_via_ctx(
        _replay_ctx: Any,
        request_id: str,
        *,
        modifications: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        replay_calls.append((request_id, modifications))
        hdrs = (modifications or {}).get("headers") or {}
        if hdrs.get("Authorization") == "Bearer alice-secret":
            return {
                "status": "DONE",
                "response_raw": b'HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{"user":"alice"}',
                "elapsed_ms": 5,
            }
        return {
            "status": "DONE",
            "response_raw": (
                b'HTTP/1.1 401 Unauthorized\r\nContent-Length: 18\r\n\r\n{"error":"unauth"}'
            ),
            "elapsed_ms": 4,
        }

    monkeypatch.setattr("synapse.tools.auth_vault.replay_request_via_ctx", fake_replay_via_ctx)
    diff = json.loads(await diff_replay.on_invoke_tool(diff_ctx, json.dumps({"request_id": "77"})))
    assert diff["success"] is True
    by_principal = {r["principal"]: r for r in diff["matrix"]}
    assert {k: v["status"] for k, v in by_principal.items()} == {
        "unauthenticated": 401,
        "alice": 200,
    }
    assert (
        by_principal["alice"]["body_sha256_prefix"]
        != by_principal["unauthenticated"]["body_sha256_prefix"]
    )
    assert replay_calls[0][0] == "77"
    assert replay_calls[1][1] is not None
    assert replay_calls[1][1]["headers"]["Authorization"] == "Bearer alice-secret"
