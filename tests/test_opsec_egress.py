"""OpSec egress policy, dual-homed sidecar gateway, and live Docker hardening tests."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import subprocess
import uuid
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from synapse.config.settings import RuntimeSettings, Settings
from synapse.runtime import egress_gateway, session_manager
from synapse.runtime.egress_gateway import (
    EgressGatewayServer,
    _HostRateLimiter,
    _rebuild_http_request,
)
from synapse.runtime.egress_policy import (
    EgressPolicy,
    build_egress_policy_for_targets,
    check_destination,
    check_request_path,
    is_blocked_ip,
    offline_policy,
)
from synapse.runtime.egress_sidecar import EgressSidecarClient
from synapse.tools.proxy import caido_api


if TYPE_CHECKING:
    from pathlib import Path


def _docker_containers_for_image() -> set[str]:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return set()
    proc = subprocess.run(
        [docker_bin, "ps", "-aq", "--filter", "ancestor=synapse-sandbox:latest"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _synapse_internal_networks() -> set[str]:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return set()
    proc = subprocess.run(
        [docker_bin, "network", "ls", "-q", "--filter", "name=synapse-int-"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _docker_and_image_ready() -> bool:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return False
    proc = subprocess.run(
        [docker_bin, "image", "inspect", "synapse-sandbox:latest"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def test_egress_policy_ip_blocking_and_ssrf_defenses() -> None:
    blocked_cases = [
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "fe80::1",
        "fe80::1%eth0",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.5",
        "100.64.0.1",
        "64:ff9b::1",
        "127.0.0.1",
        "::1",
    ]
    for ip_str in blocked_cases:
        blocked, reason = is_blocked_ip(ip_str)
        assert blocked is True, f"Expected {ip_str} to be blocked"
        assert reason

    assert is_blocked_ip("93.184.216.34") == (False, None)
    # Explicit CIDR allowlist permits pinned private IP targets, but IMDS stays forbidden.
    assert is_blocked_ip("10.1.2.3", allowed_cidrs=["10.1.2.3/32"]) == (False, None)
    imds_blocked, _ = is_blocked_ip("169.254.169.254", allowed_cidrs=["169.254.0.0/16"])
    assert imds_blocked is True


def test_build_egress_policy_for_targets_surgical_localhost_and_modes() -> None:
    targets: list[dict[str, Any]] = [
        {
            "type": "url",
            "original": "http://localhost:8000",
            "details": {"target_url": "http://localhost:8000"},
        },
        {
            "type": "url",
            "original": "http://127.0.0.1:9000",
            "details": {"target_url": "http://127.0.0.1:9000"},
        },
        {
            "type": "url",
            "original": "https://api.example.com",
            "details": {"target_url": "https://api.example.com"},
        },
        {"type": "local_code", "original": "/tmp/my-repo", "details": {}},
    ]
    scoped = build_egress_policy_for_targets(
        targets,
        mode="scoped",
        allow_registries=True,
        allow_domains=["*.partner.test", "10.20.30.40:8443"],
        allow_oob=False,
    )
    assert scoped.mode == "scoped"
    assert "host.docker.internal:8000" in scoped.allowed_host_ports
    assert "host.docker.internal:9000" in scoped.allowed_host_ports
    assert "127.0.0.1/32" not in scoped.allowed_cidrs
    assert "::1/128" not in scoped.allowed_cidrs
    assert "api.example.com" in scoped.allowed_domains
    assert "pypi.org" in scoped.allowed_domains
    assert "*.partner.test" in scoped.allowed_domains
    assert "10.20.30.40:8443" in scoped.allowed_host_ports

    assert check_destination("host.docker.internal", 8000, scoped)[0] is True
    assert check_destination("host.docker.internal", 22, scoped)[0] is False
    assert check_destination("sub.partner.test", 443, scoped)[0] is True
    assert check_destination("evil.example", 443, scoped)[0] is False
    assert check_destination("dns.oast.fun", 443, scoped)[0] is False

    no_reg = build_egress_policy_for_targets(
        targets,
        mode="scoped",
        allow_registries=False,
        allow_oob=True,
    )
    assert check_destination("pypi.org", 443, no_reg)[0] is False
    assert check_destination("abc.oast.fun", 443, no_reg)[0] is True

    off = offline_policy()
    assert check_destination("pypi.org", 443, off) == (False, "offline_mode")
    assert check_destination("evil.example", 443, EgressPolicy(mode="open")) == (True, "open_mode")


async def test_egress_gateway_http_connect_host_mismatch_rebinding_and_control(
    monkeypatch: Any,
) -> None:
    async def _handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError, TimeoutError):
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            body = b"SYNAPSE-ORIGIN-OK"
            writer.write(
                (
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                + body
            )
            await writer.drain()
        with contextlib.suppress(OSError):
            writer.close()

    origin_port = 18080
    policy = EgressPolicy(
        mode="scoped",
        allowed_domains=["rebind.example"],
        allowed_host_ports=[f"target.local:{origin_port}"],
        allowed_cidrs=["127.0.0.1/32"],
    )
    gw = EgressGatewayServer(
        policy=policy,
        internal_host="127.0.0.1",
        bridge_host="127.0.0.1",
        proxy_port=0,
        control_port=0,
        caido_port=0,
        control_token="tok-secret-123",
    )

    loop = asyncio.get_running_loop()
    orig_getaddrinfo = loop.getaddrinfo
    echo_tasks: list[asyncio.Task[None]] = []

    async def _fake_getaddrinfo(
        host: Any,
        port: Any,
        *,
        family: int = 0,
        type: int = 0,  # noqa: A002
        proto: int = 0,
        flags: int = 0,
    ) -> list[Any]:
        if host == "target.local":
            return [(2, 1, 6, "", ("127.0.0.1", int(port)))]
        if host == "rebind.example":
            return [(2, 1, 6, "", ("169.254.169.254", int(port)))]
        return await orig_getaddrinfo(
            host, port, family=family, type=type, proto=proto, flags=flags
        )

    orig_open_connection = asyncio.open_connection

    async def _socketpair_streams() -> tuple[
        tuple[asyncio.StreamReader, asyncio.StreamWriter],
        tuple[asyncio.StreamReader, asyncio.StreamWriter],
    ]:
        s_client, s_srv = socket.socketpair()
        s_client.settimeout(0.0)
        s_srv.settimeout(0.0)
        return (
            await orig_open_connection(sock=s_client),
            await orig_open_connection(sock=s_srv),
        )

    async def _fake_open_connection(
        host: str,
        port: int,
        **_kwargs: Any,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        assert host == "127.0.0.1" and port == origin_port
        client, (sr, sw) = await _socketpair_streams()
        echo_tasks.append(asyncio.create_task(_handle_echo(sr, sw)))
        return client

    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(egress_gateway.asyncio, "open_connection", _fake_open_connection)

    async def _proxy_exchange(raw_req: bytes) -> bytes:
        (cr, cw), (sr, sw) = await _socketpair_streams()
        srv_task = asyncio.create_task(gw._handle_proxy_client(sr, sw))
        cw.write(raw_req)
        await cw.drain()
        if cw.can_write_eof():
            cw.write_eof()
        resp = await asyncio.wait_for(cr.read(), timeout=5.0)
        cw.close()
        await asyncio.wait_for(srv_task, timeout=5.0)
        return resp

    async def _control_exchange(
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, Any]]:
        hdr_lines = [f"{method} {path} HTTP/1.1", "Host: control.local"]
        for k, v in (headers or {}).items():
            if k.lower() in ("host", "content-length", "connection"):
                continue
            hdr_lines.append(f"{k}: {v}")
        if body:
            hdr_lines.append(f"Content-Length: {len(body)}")
        hdr_lines.append("Connection: close")
        raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body

        (cr, cw), (sr, sw) = await _socketpair_streams()
        srv_task = asyncio.create_task(gw._handle_control_client(sr, sw))
        cw.write(raw_req)
        await cw.drain()
        raw_resp = await asyncio.wait_for(cr.read(), timeout=5.0)
        cw.close()
        await asyncio.wait_for(srv_task, timeout=5.0)
        head_b, _, body_b = raw_resp.partition(b"\r\n\r\n")
        status_code = int(head_b.split(b"\r\n", 1)[0].split()[1])
        return status_code, json.loads(body_b.decode("utf-8"))

    # 1. Allowed HTTP forward -> 200
    ok_resp = await _proxy_exchange(
        f"GET http://target.local:{origin_port}/hello HTTP/1.1\r\n"
        "Host: target.local\r\nProxy-Connection: keep-alive\r\n\r\n".encode("ascii")
    )
    assert b"200 OK" in ok_resp
    assert b"SYNAPSE-ORIGIN-OK" in ok_resp

    # 2. CONNECT tunnel -> 200 Connection Established + tunneled body
    (cr, cw), (sr, sw) = await _socketpair_streams()
    tun_task = asyncio.create_task(gw._handle_proxy_client(sr, sw))
    cw.write(
        f"CONNECT target.local:{origin_port} HTTP/1.1\r\n"
        f"Host: target.local:{origin_port}\r\n\r\n".encode("ascii")
    )
    await cw.drain()
    connect_head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), timeout=5.0)
    assert b"200 Connection Established" in connect_head
    cw.write(b"GET /tun HTTP/1.1\r\nHost: target.local\r\nConnection: close\r\n\r\n")
    await cw.drain()
    tun_body = await asyncio.wait_for(cr.read(), timeout=5.0)
    assert b"SYNAPSE-ORIGIN-OK" in tun_body
    cw.close()
    await asyncio.wait_for(tun_task, timeout=5.0)

    # 3. Denied domain -> 403
    denied_domain = await _proxy_exchange(
        b"GET http://evil.example/secret HTTP/1.1\r\nHost: evil.example\r\n\r\n"
    )
    assert b"403 Forbidden" in denied_domain

    # 4. Anti-DNS-rebinding -> 403
    rebound = await _proxy_exchange(
        b"GET http://rebind.example/latest/meta-data/ HTTP/1.1\r\nHost: rebind.example\r\n\r\n"
    )
    assert b"403 Forbidden" in rebound
    assert b"dns_rebinding_blocked" in rebound

    # 5a. Custom Host header on authorized target -> allowed (enables Host injection/vhost probing)
    target_vhost = await _proxy_exchange(
        f"GET http://target.local:{origin_port}/ HTTP/1.1\r\n"
        "Host: evil.example\r\nConnection: close\r\n\r\n".encode("ascii")
    )
    assert b"200 OK" in target_vhost
    assert b"SYNAPSE-ORIGIN-OK" in target_vhost

    # 5b. Host header mismatch on non-target / registry destination -> 403
    mismatch = await _proxy_exchange(
        b"GET http://pypi.org/simple/ HTTP/1.1\r\n"
        b"Host: evil.example\r\nConnection: close\r\n\r\n"
    )
    assert b"403 Forbidden" in mismatch
    assert b"Host mismatch" in mismatch

    # 6. Control API Bearer auth + EgressSidecarClient phase_policy roundtrip
    unauth_code, _ = await _control_exchange("GET", "/policy")
    assert unauth_code == 401

    def _mock_control_transport() -> httpx.MockTransport:
        async def _dispatch(request: httpx.Request) -> httpx.Response:
            path_q = request.url.raw_path.decode("ascii")
            code, payload = await _control_exchange(
                request.method,
                path_q,
                headers=dict(request.headers),
                body=request.content,
            )
            return httpx.Response(code, json=payload)

        return httpx.MockTransport(_dispatch)

    orig_async_client = httpx.AsyncClient

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = _mock_control_transport()
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _patched_async_client)
    ctrl_client = EgressSidecarClient(control_url="http://control.local", token="tok-secret-123")
    await ctrl_client.wait_ready(timeout_s=2.0)
    blocked = await ctrl_client.drain_blocked()
    hosts_blocked = {b["host"] for b in blocked}
    assert {"evil.example", "rebind.example", "pypi.org"} <= hosts_blocked

    async with ctrl_client.phase_policy(offline_policy()):
        assert (await ctrl_client.get_policy()).mode == "offline"
        off_resp = await _proxy_exchange(
            f"GET http://target.local:{origin_port}/hello HTTP/1.1\r\n"
            "Host: target.local\r\n\r\n".encode("ascii")
        )
        assert b"403 Forbidden" in off_resp
    assert (await ctrl_client.get_policy()).mode == "scoped"
    if echo_tasks:
        await asyncio.gather(*echo_tasks, return_exceptions=True)


async def test_run_synapse_scan_drains_egress_blocked_events(tmp_path: Path) -> None:
    from agents.models.interface import Model, ModelProvider
    from openai.types.responses import (
        Response,
        ResponseCompletedEvent,
        ResponseFunctionToolCall,
        ResponseOutputItemDoneEvent,
    )

    from synapse.core.runner import run_synapse_scan
    from tests.test_remediation_pipeline import _LocalFsSandboxSession

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    class _FakeEgressClient:
        def __init__(self) -> None:
            self.calls = 0

        async def drain_blocked(self) -> list[dict[str, Any]]:
            self.calls += 1
            if self.calls == 1:
                return [
                    {
                        "seq": 1,
                        "host": "releases.astral.sh",
                        "port": 443,
                        "reason": "domain_not_allowlisted",
                    }
                ]
            return []

    class _FinishModel(Model):
        async def get_response(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

        async def stream_response(self, *args: Any, **kwargs: Any) -> Any:
            call = ResponseFunctionToolCall(
                id="fc_fin",
                call_id="call_fin_eg",
                name="agent_finish",
                arguments=json.dumps({"summary": "Done", "findings_count": 0}),
                type="function_call",
            )
            resp = Response.model_construct(
                id="r1",
                created_at=1.0,
                model="gpt-5",
                object="response",
                output=[call],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
                usage={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            )
            yield ResponseOutputItemDoneEvent(
                type="response.output_item.done", item=call, output_index=0, sequence_number=0
            )
            yield ResponseCompletedEvent(
                type="response.completed", response=resp, sequence_number=1
            )

    class _Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return _FinishModel()

    run_dir = tmp_path / "run_egress_drain"
    fake_egress = _FakeEgressClient()
    res = await run_synapse_scan(
        targets=[{"type": "local_code", "original": str(repo), "workspace_subdir": "repo"}],
        run_dir=run_dir,
        run_id="run-egress-drain",
        role="BREACH",
        single_agent=True,
        settings=Settings(),
        provider=_Provider(),
        session_bundle={
            "session": _LocalFsSandboxSession(tmp_path / "ws", tmp_path / "sc"),
            "egress_client": fake_egress,
            "caido_client": None,
        },
    )
    assert res.status == "completed"
    events = [
        json.loads(ln)
        for ln in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    blocked_events = [e for e in events if e.get("type") == "egress_blocked"]
    assert len(blocked_events) == 1
    assert blocked_events[0]["role"] == "EGRESS"
    assert blocked_events[0]["data"]["host"] == "releases.astral.sh"


@pytest.mark.docker
async def test_docker_scoped_egress_zero_caps_and_zero_leaks(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    if not _docker_and_image_ready() and os.environ.get("SYNAPSE_REQUIRE_DOCKER") != "1":
        pytest.skip("Docker or synapse-sandbox:latest image unavailable in current environment")

    before_containers = _docker_containers_for_image()
    before_nets = _synapse_internal_networks()
    scan_id = f"opsec-{uuid.uuid4().hex[:8]}"

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-secret-do-not-leak")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-test-secret-do-not-leak")

    local_repo = tmp_path / "app"
    local_repo.mkdir()
    (local_repo / "app.py").write_text("print('ok')\n", encoding="utf-8")

    cfg = Settings(runtime=RuntimeSettings(network_policy="scoped", allow_registries=False))
    bundle: dict[str, Any] | None = None
    try:
        bundle = await session_manager.create_or_reuse(
            scan_id,
            image="synapse-sandbox:latest",
            local_sources=[{"source_path": str(local_repo), "workspace_subdir": "app"}],
            settings=cfg,
            targets=[],
        )
        session = bundle["session"]
        egress_client = bundle["egress_client"]
        assert egress_client is not None
        await bundle["caido_client"].get()

        # 1. Zero Linux capabilities, no-new-privileges, no sudo, zero leaked host secrets.
        sec_res = await session.exec(
            "bash",
            "-lc",
            "grep -E 'CapEff|NoNewPrivs' /proc/self/status && env",
            timeout=15,
        )
        sec_out = (sec_res.stdout or b"").decode("utf-8", errors="replace")
        assert "CapEff:\t0000000000000000" in sec_out
        assert "NoNewPrivs:\t1" in sec_out
        assert "sk-test-secret-do-not-leak" not in sec_out
        assert "ghp-test-secret-do-not-leak" not in sec_out

        sudo_res = await session.exec("sudo", "id", timeout=10)
        assert sudo_res.exit_code != 0

        # 2. Direct --noproxy internet traffic fails because container uses --internal network.
        direct_res = await session.exec(
            "curl", "--noproxy", "*", "-sS", "-m", "3", "http://1.1.1.1/", timeout=10
        )
        assert direct_res.exit_code != 0

        # 3. Non-allowlisted domain through Caido -> blocked by egress sidecar & drained cleanly.
        blocked_res = await session.exec(
            "curl",
            "-sS",
            "-m",
            "6",
            "-x",
            "http://127.0.0.1:48080",
            "-w",
            "\n%{http_code}",
            "http://disallowed-opsec-check.invalid/",
            timeout=15,
        )
        blocked_out = (blocked_res.stdout or b"").decode("utf-8", errors="replace")
        assert blocked_res.exit_code != 0 or blocked_out.strip().endswith(("403", "502"))
        drained = await egress_client.drain_blocked()
        assert any("disallowed-opsec-check.invalid" in str(ev.get("host")) for ev in drained)

        # 4. Loopback whitebox service stays reachable via Caido with NO_PROXY cleared.
        local_http = await session.exec(
            "python3",
            "-c",
            (
                "import http.server, socketserver, threading, subprocess; "
                "h = http.server.SimpleHTTPRequestHandler; "
                "s = socketserver.TCPServer(('127.0.0.1', 0), h); "
                "p = s.server_address[1]; "
                "t = threading.Thread(target=s.serve_forever, daemon=True); t.start(); "
                "out = subprocess.check_output(['env', 'NO_PROXY=', 'no_proxy=', 'curl', '-sS', "
                "'-o', '/dev/null', '-w', '%{http_code}', '-x', 'http://127.0.0.1:48080', "
                "f'http://127.0.0.1:{p}/'], text=True); print('LOCAL_STATUS=' + out); s.shutdown()"
            ),
            timeout=20,
        )
        assert "LOCAL_STATUS=200" in (local_http.stdout or b"").decode("utf-8", errors="replace")

        # 5. Live GATE offline cutover works cleanly and restores scoped policy.
        async with egress_client.phase_policy(offline_policy()):
            assert (await egress_client.get_policy()).mode == "offline"
        assert (await egress_client.get_policy()).mode == "scoped"

        # 6. caido-curl blocks SYNAPSE_EXCLUDED_PATHS_JSON before calling curl.
        curl_blocked = await session.exec(
            "env",
            'SYNAPSE_EXCLUDED_PATHS_JSON=["/forbidden"]',
            "/usr/local/bin/caido-curl",
            "-sS",
            "http://127.0.0.1:48080/forbidden/secret",
            timeout=10,
        )
        assert curl_blocked.exit_code == 77
        assert "excluded_paths" in (curl_blocked.stderr or b"").decode("utf-8", errors="replace")
    finally:
        if bundle is not None:
            await session_manager.cleanup(scan_id)

    assert _docker_containers_for_image() == before_containers
    assert _synapse_internal_networks() == before_nets


@pytest.mark.docker
async def test_docker_agent_browser_target_local_captured_by_caido(
    tmp_path: Path,
) -> None:
    if not _docker_and_image_ready() and os.environ.get("SYNAPSE_REQUIRE_DOCKER") != "1":
        pytest.skip("Docker or synapse-sandbox:latest image unavailable in current environment")

    before_containers = _docker_containers_for_image()
    before_nets = _synapse_internal_networks()
    scan_id = f"browser-caido-{uuid.uuid4().hex[:8]}"

    local_repo = tmp_path / "web"
    local_repo.mkdir()
    (local_repo / "probe.html").write_text(
        (
            "<!doctype html>\n"
            "<html>\n"
            "  <head><title>SYNAPSE Browser Probe</title></head>\n"
            "  <body>\n"
            '    <div id="probe">DOM_OK_MARKER</div>\n'
            "    <script>document.getElementById('probe').dataset.js = 'executed';</script>\n"
            "  </body>\n"
            "</html>\n"
        ),
        encoding="utf-8",
    )

    cfg = Settings(runtime=RuntimeSettings(network_policy="scoped", allow_registries=False))
    bundle: dict[str, Any] | None = None
    try:
        bundle = await session_manager.create_or_reuse(
            scan_id,
            image="synapse-sandbox:latest",
            local_sources=[{"source_path": str(local_repo), "workspace_subdir": "web"}],
            settings=cfg,
            targets=[],
        )
        session = bundle["session"]
        egress_client = bundle["egress_client"]
        assert egress_client is not None
        caido_client = await bundle["caido_client"].get()

        browser_script = """
set -euo pipefail
rm -f /tmp/probe_port.txt
python3 - <<'PY' >/tmp/probe_srv.log 2>&1 &
import functools
import http.server
from pathlib import Path

Handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/workspace/web")
with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as srv:
    Path("/tmp/probe_port.txt").write_text(str(srv.server_address[1]), encoding="utf-8")
    srv.serve_forever()
PY
SRV_PID=$!
cleanup() {
    agent-browser --session probe-e2e close >/dev/null 2>&1 || true
    kill "$SRV_PID" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for _ in $(seq 1 50); do
    if [ -s /tmp/probe_port.txt ]; then
        break
    fi
    sleep 0.1
done
PORT="$(cat /tmp/probe_port.txt)"
test -n "$PORT"

agent-browser --session probe-e2e open "http://target.local:${PORT}/probe.html"
agent-browser --session probe-e2e wait --text "DOM_OK_MARKER"
JS_RES="$(agent-browser --session probe-e2e eval "document.getElementById('probe')?.dataset?.js")"
echo "BROWSER_JS_RES=${JS_RES}"
"""
        res = await session.exec("bash", "-lc", browser_script, timeout=90)
        stdout = (res.stdout or b"").decode("utf-8", errors="replace")
        stderr = (res.stderr or b"").decode("utf-8", errors="replace")
        assert res.exit_code == 0, (
            f"agent-browser probe failed (exit={res.exit_code}):\n"
            f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        )
        assert (
            "BROWSER_JS_RES=" in stdout and "executed" in stdout.split("BROWSER_JS_RES=", 1)[1]
        ), f"Unexpected browser JS eval output:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"

        conn = await caido_api.list_requests_with_client(caido_client, first=50)
        captured: list[tuple[str, str, int | None]] = [
            (
                edge.node.request.host,
                edge.node.request.path,
                edge.node.response.status_code if edge.node.response is not None else None,
            )
            for edge in conn.edges
        ]
        assert any(
            host == "target.local" and path == "/probe.html" and status == 200
            for host, path, status in captured
        ), f"Expected Caido to capture target.local /probe.html 200; got {captured}"

        drained = await egress_client.drain_blocked()
        assert not any("target.local" in str(ev.get("host")) for ev in drained), drained
        noise_hosts = (
            "googleapis.com",
            "accounts.google.com",
            "clients2.google.com",
            "start.duckduckgo.com",
        )
        chromium_noise = [
            ev
            for ev in drained
            if any(marker in str(ev.get("host") or "") for marker in noise_hosts)
        ]
        assert not chromium_noise, f"Unexpected Chromium phone-home egress blocks: {chromium_noise}"
    finally:
        if bundle is not None:
            await session_manager.cleanup(scan_id)

    assert _docker_containers_for_image() == before_containers
    assert _synapse_internal_networks() == before_nets


async def test_host_gateway_allows_ipv6_ula_prefers_ipv4_and_blocks_imds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = asyncio.get_running_loop()
    dns_records: dict[str, list[Any]] = {
        "host.docker.internal": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fdc4:f303:9324::254", 3000, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.65.254", 3000)),
        ],
        "evil.example": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fdc4:f303:9324::254", 443, 0, 0)),
        ],
    }

    async def _fake_getaddrinfo(host: Any, port: Any, **_kwargs: Any) -> list[Any]:
        return dns_records[str(host)]

    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo)
    policy = EgressPolicy(
        mode="scoped",
        allowed_domains=["evil.example"],
        allowed_host_ports=["host.docker.internal:3000"],
    )

    fam, ip = await egress_gateway.resolve_and_validate_ip("host.docker.internal", 3000, policy)
    assert (fam, ip) == (socket.AF_INET, "192.168.65.254")

    dns_records["host.docker.internal"] = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fdc4:f303:9324::254", 3000, 0, 0)),
    ]
    fam_v6, ip_v6 = await egress_gateway.resolve_and_validate_ip(
        "host.docker.internal", 3000, policy
    )
    assert (fam_v6, ip_v6) == (socket.AF_INET6, "fdc4:f303:9324::254")

    for bad_addr in (
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 3000, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 3000)),
    ):
        dns_records["host.docker.internal"] = [bad_addr]
        with pytest.raises(
            egress_gateway.EgressBlockedError,
            match="forbidden_metadata_or_link_local",
        ):
            await egress_gateway.resolve_and_validate_ip("host.docker.internal", 3000, policy)

    with pytest.raises(egress_gateway.EgressBlockedError, match="private_network_blocked"):
        await egress_gateway.resolve_and_validate_ip("evil.example", 443, policy)


async def test_excluded_paths_rate_limiter_and_websocket_upgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = EgressPolicy(
        mode="scoped",
        allowed_domains=["app.local"],
        excluded_paths=["/admin/reset", "POST /users/*/purge", "/tmp-blob/*"],
    )
    assert check_request_path("GET", "/admin/reset", policy)[0] is False
    assert check_request_path("GET", "/admin/reset/now", policy)[0] is False
    assert check_request_path("GET", "/users/1/purge", policy)[0] is True
    assert check_request_path("POST", "/users/1/purge", policy)[0] is False
    assert check_request_path("GET", "/tmp-blob/a", policy)[0] is False
    assert check_request_path("GET", "/api/items", policy)[0] is True
    for bypass in (
        "/public/../admin/reset",
        "//admin/reset",
        "/\\admin/reset",
        "/%61dmin/reset",
        "/%2561dmin/reset",
        "/%2e%2e/admin/reset",
    ):
        assert check_request_path("GET", bypass, policy)[0] is False, bypass

    # WebSocket upgrade headers remain intact in _rebuild_http_request
    ws_head = _rebuild_http_request(
        "GET",
        "/ws",
        "HTTP/1.1",
        ["Host: app.local", "Connection: Upgrade", "Upgrade: websocket"],
        websocket_upgrade=True,
    )
    assert b"Connection: Upgrade" in ws_head
    assert b"Upgrade: websocket" in ws_head
    assert b"Connection: close" not in ws_head

    # _HostRateLimiter paces burst calls at max_rps=20 (~50ms per step)
    limiter = _HostRateLimiter()
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    for _ in range(3):
        await limiter.acquire("app.local", 80, 20.0)
    assert (loop.time() - t0) >= 0.08

    # EgressGatewayServer rejects excluded HTTP path with 403 and records event.
    gw = EgressGatewayServer(
        policy=policy,
        internal_host="127.0.0.1",
        bridge_host="127.0.0.1",
        proxy_port=0,
        control_port=0,
        caido_port=0,
    )
    s_client, s_srv = socket.socketpair()
    s_client.settimeout(0.0)
    s_srv.settimeout(0.0)
    cr, cw = await asyncio.open_connection(sock=s_client)
    sr, sw = await asyncio.open_connection(sock=s_srv)
    srv_task = asyncio.create_task(gw._handle_proxy_client(sr, sw))
    cw.write(b"GET http://app.local/admin/reset HTTP/1.1\r\nHost: app.local\r\n\r\n")
    await cw.drain()
    if cw.can_write_eof():
        cw.write_eof()
    resp = await asyncio.wait_for(cr.read(), timeout=5.0)
    cw.close()
    await asyncio.wait_for(srv_task, timeout=5.0)
    assert resp.startswith(b"HTTP/1.1 403 Forbidden")
    assert b"excluded_path" in resp
    blocked, _ = gw.blocked_since(0)
    assert blocked and "excluded_path" in blocked[0]["reason"]

    # Normalized traversal bypasses via HTTP proxy also return 403 excluded_path.
    s_client2, s_srv2 = socket.socketpair()
    s_client2.settimeout(0.0)
    s_srv2.settimeout(0.0)
    cr2, cw2 = await asyncio.open_connection(sock=s_client2)
    sr2, sw2 = await asyncio.open_connection(sock=s_srv2)
    srv_task2 = asyncio.create_task(gw._handle_proxy_client(sr2, sw2))
    cw2.write(b"GET http://app.local/public/../admin/reset HTTP/1.1\r\nHost: app.local\r\n\r\n")
    await cw2.drain()
    if cw2.can_write_eof():
        cw2.write_eof()
    resp2 = await asyncio.wait_for(cr2.read(), timeout=5.0)
    cw2.close()
    await asyncio.wait_for(srv_task2, timeout=5.0)
    assert resp2.startswith(b"HTTP/1.1 403 Forbidden")
    assert b"excluded_path" in resp2


def test_default_registry_domains_excludes_broad_code_hosting() -> None:
    from synapse.runtime.egress_policy import DEFAULT_REGISTRY_DOMAINS

    for removed in (
        "github.com",
        "*.github.com",
        "*.githubusercontent.com",
        "storage.googleapis.com",
    ):
        assert removed not in DEFAULT_REGISTRY_DOMAINS


def test_default_registry_domains_includes_polyglot_registries() -> None:
    from synapse.runtime.egress_policy import DEFAULT_REGISTRY_DOMAINS

    for expected in (
        "registry.npmjs.org",
        "pypi.org",
        "proxy.golang.org",
        "repo.maven.apache.org",
        "repo1.maven.org",
        "plugins.gradle.org",
        "rubygems.org",
        "index.crates.io",
        "static.crates.io",
        "packagist.org",
        "repo.packagist.org",
    ):
        assert expected in DEFAULT_REGISTRY_DOMAINS
    assert "github.com" not in DEFAULT_REGISTRY_DOMAINS


async def test_egress_gateway_dial_retry_and_timeout_diagnostic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = EgressPolicy(
        mode="scoped",
        allowed_domains=[],
        allowed_host_ports=["target.local:18081"],
        allowed_cidrs=["127.0.0.1/32"],
    )
    gw = EgressGatewayServer(
        policy=policy,
        internal_host="127.0.0.1",
        bridge_host="127.0.0.1",
        proxy_port=0,
        control_port=0,
        caido_port=0,
        control_token="tok",
    )

    async def _fake_resolve(
        host: str, port: int, _policy: EgressPolicy
    ) -> tuple[socket.AddressFamily, str]:
        del host, port
        return socket.AF_INET, "127.0.0.1"

    monkeypatch.setattr(egress_gateway, "resolve_and_validate_ip", _fake_resolve)

    # 1. Transient first failure succeeds on second dial attempt.
    attempts = 0
    fake_reader = asyncio.StreamReader()
    fake_writer = object()
    c_in, c_out = socket.socketpair()
    _cr, cw = await asyncio.open_connection(sock=c_in)
    _, sw = await asyncio.open_connection(sock=c_out)

    c_in2, c_out2 = socket.socketpair()
    cr2, cw2 = await asyncio.open_connection(sock=c_in2)
    _, sw2 = await asyncio.open_connection(sock=c_out2)

    async def _flaky_open_connection(_ip: str, _port: int, *, family: int = 0) -> tuple[Any, Any]:
        nonlocal attempts
        del family
        attempts += 1
        if attempts == 1:
            raise TimeoutError
        return fake_reader, fake_writer

    monkeypatch.setattr(asyncio, "open_connection", _flaky_open_connection)
    got = await gw._open_validated_upstream(
        method="GET",
        host="target.local",
        port=18081,
        policy=policy,
        writer=sw,
    )
    assert got == (fake_reader, fake_writer)
    assert attempts == 2
    cw.close()
    sw.close()

    # 2. Persistent TimeoutError() produces 502 with non-empty exception class name.
    async def _always_timeout(_ip: str, _port: int, *, family: int = 0) -> tuple[Any, Any]:
        del family
        raise TimeoutError

    monkeypatch.setattr(asyncio, "open_connection", _always_timeout)
    res2 = await gw._open_validated_upstream(
        method="GET",
        host="target.local",
        port=18081,
        policy=policy,
        writer=sw2,
    )
    assert res2 is None
    resp = await asyncio.wait_for(cr2.read(), timeout=3.0)
    cw2.close()
    assert b"502 Bad Gateway" in resp
    assert b"X-Synapse-Egress: upstream-error" in resp
    assert b"upstream dial failed: TimeoutError" in resp


def test_build_egress_policy_allow_cidrs_and_allow_subdomains() -> None:
    policy = build_egress_policy_for_targets(
        [{"type": "web_url", "details": {"target_url": "https://app.example.com:8443/login"}}],
        allow_cidrs=["10.20.0.0/16"],
        allow_subdomains=True,
    )
    assert check_destination("api.app.example.com", 443, policy)[0] is True
    assert check_destination("10.20.1.5", 8080, policy)[0] is True
    assert check_destination("169.254.169.254", 80, policy)[0] is False

    with pytest.raises(ValueError, match="mandatory blocked metadata/link-local"):
        build_egress_policy_for_targets([], allow_cidrs=["169.254.0.0/16"])


async def test_egress_gateway_large_header_limit_exceeds_64kb() -> None:
    policy = EgressPolicy(mode="scoped", allowed_domains=["target.local"])
    gw = EgressGatewayServer(policy=policy, internal_host="127.0.0.1", bridge_host="127.0.0.1")
    s_client, s_srv = socket.socketpair()
    s_client.settimeout(0.0)
    s_srv.settimeout(0.0)
    cr, cw = await asyncio.open_connection(sock=s_client)
    sr, sw = await asyncio.open_connection(
        sock=s_srv, limit=egress_gateway._MAX_HEADER_BYTES
    )
    srv_task = asyncio.create_task(gw._handle_proxy_client(sr, sw))
    try:
        big_cookie = "c=" + ("a" * 80_000)
        cw.write(
            (
                f"GET http://evil.example/ HTTP/1.1\r\n"
                f"Host: evil.example\r\nCookie: {big_cookie}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
        )
        await cw.drain()
        resp = await asyncio.wait_for(cr.read(), timeout=5.0)
        assert egress_gateway._MAX_HEADER_BYTES >= 262_144
        assert b"403 Forbidden" in resp
    finally:
        cw.close()
        await asyncio.wait_for(srv_task, timeout=5.0)
