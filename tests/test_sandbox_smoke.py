"""Live Docker + Caido smoke test exercising proxy tools against real caido-cli."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from synapse.config.settings import RuntimeSettings, Settings
from synapse.runtime import session_manager
from synapse.tools.auth_vault import AuthVaultStore, diff_replay, register_principal
from synapse.tools.proxy.tools import list_requests, send_request, view_request


if TYPE_CHECKING:
    from pathlib import Path


def _docker_and_image_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    res = subprocess.run(
        ["docker", "image", "inspect", "synapse-sandbox:latest"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


@pytest.mark.docker
async def test_live_docker_caido_proxy_end_to_end_smoke(tmp_path: Path) -> None:
    if not _docker_and_image_ready() and os.environ.get("SYNAPSE_REQUIRE_DOCKER") != "1":
        pytest.skip("Docker or synapse-sandbox:latest image unavailable in current environment")

    class _SmokeHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "none")
            status = (
                200
                if (auth == "Bearer smoke-tok-123" or self.path.startswith("/smoke"))
                else 401
            )
            body = f"path={self.path} auth={auth}".encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return None

    server = ThreadingHTTPServer(("0.0.0.0", 0), _SmokeHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    scan_id = f"caido-smoke-{os.getpid()}"
    target_url = f"http://host.docker.internal:{port}/smoke?probe=1"
    cfg = Settings(
        runtime=RuntimeSettings(network_policy="scoped", allow_registries=False)
    )
    bundle: dict[str, Any] | None = None

    try:
        bundle = await session_manager.create_or_reuse(
            scan_id,
            image="synapse-sandbox:latest",
            local_sources=[],
            settings=cfg,
            targets=[{"type": "web_application", "original": f"http://host.docker.internal:{port}"}],
        )

        vault = AuthVaultStore(tmp_path)
        tool_ctx_map: dict[str, Any] = {
            "caido_client": bundle["caido_client"],
            "host_caido_url": bundle["host_caido_url"],
            "session_bundle": bundle,
            "settings": cfg,
            "auth_vault_store": vault,
            "agent_id": "smoke-breach",
        }

        def _ctx(name: str) -> ToolContext[Any]:
            return ToolContext(
                context=tool_ctx_map,
                tool_name=name,
                tool_call_id=f"call-{name}",
                tool_arguments="{}",
            )

        # 1. Host send_request -> Caido -> egress sidecar -> host target -> request_id correlation
        sr_out = json.loads(
            await send_request.on_invoke_tool(
                _ctx("send_request"),
                json.dumps({"url": target_url, "method": "GET"}),
            )
        )
        assert sr_out["success"] is True, sr_out
        assert sr_out["status_code"] == 200, sr_out
        assert "path=/smoke?probe=1 auth=none" in sr_out["body"]
        req_id = sr_out.get("request_id")
        assert isinstance(req_id, str) and req_id, f"Missing request_id in send_request: {sr_out}"

        # 2. list_requests direct GraphQL (include_raw=False, zero Pydantic ValidationError)
        lr_out = json.loads(
            await list_requests.on_invoke_tool(
                _ctx("list_requests"),
                json.dumps({"httpql_filter": 'req.path.eq:"/smoke"', "first": 10}),
            )
        )
        assert lr_out["success"] is True, lr_out
        assert any(str(e["request"]["id"]) == req_id for e in lr_out["entries"])

        # 3. view_request on all three parts: request, response, both
        for part in ("request", "response", "both"):
            vr_out = json.loads(
                await view_request.on_invoke_tool(
                    _ctx("view_request"),
                    json.dumps({"request_id": req_id, "part": part}),
                )
            )
            assert vr_out["success"] is True, f"view_request({part}) failed: {vr_out}"
            if part in ("request", "both"):
                assert "/smoke?probe=1" in vr_out["content"]
            if part in ("response", "both"):
                assert "path=/smoke?probe=1 auth=none" in vr_out["content"]

        # 4. diff_replay via host caido_client + AuthVault principal
        await register_principal.on_invoke_tool(
            _ctx("register_principal"),
            json.dumps(
                {
                    "name": "smoke-user",
                    "role_label": "user",
                    "headers": {"Authorization": "Bearer smoke-tok-123"},
                }
            ),
        )
        dr_out = json.loads(
            await diff_replay.on_invoke_tool(
                _ctx("diff_replay"),
                json.dumps({"request_id": req_id}),
            )
        )
        assert dr_out["success"] is True, dr_out
        by_principal = {r["principal"]: r for r in dr_out["matrix"]}
        assert {k: v["status"] for k, v in by_principal.items()} == {
            "unauthenticated": 200,
            "smoke-user": 200,
        }
        assert (
            by_principal["smoke-user"]["body_sha256_prefix"]
            != by_principal["unauthenticated"]["body_sha256_prefix"]
        )

        # 5. send_request(principal="smoke-user") injects vault creds cleanly through Caido
        sr_auth = json.loads(
            await send_request.on_invoke_tool(
                _ctx("send_request"),
                json.dumps({"url": target_url, "method": "GET", "principal": "smoke-user"}),
            )
        )
        assert sr_auth["success"] is True, sr_auth
        assert sr_auth["status_code"] == 200, sr_auth
        assert "auth=Bearer smoke-tok-123" in sr_auth["body"]
    finally:
        await session_manager.cleanup(scan_id)
        server.shutdown()
        server.server_close()
