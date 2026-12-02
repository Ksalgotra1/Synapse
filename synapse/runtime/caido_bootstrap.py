"""Caido client bootstrap against the in-container caido-cli sidecar."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Sequence

    from agents.sandbox.session import BaseSandboxSession
    from caido_sdk_client import Client


logger = logging.getLogger(__name__)


_LOGIN_AS_GUEST_BODY = (
    '{"query":"mutation LoginAsGuest { loginAsGuest { token { accessToken } } }"}'
)
_CREATE_UPSTREAM_PROXY_HTTP = """
mutation CreateUpstreamProxyHttp($input: CreateUpstreamProxyHttpInput!) {
  createUpstreamProxyHttp(input: $input) {
    proxy {
      id
      enabled
    }
  }
}
"""


async def _login_as_guest(
    session: BaseSandboxSession,
    *,
    container_url: str,
    attempts: int = 10,
) -> str:
    """Exec ``curl`` inside the container to obtain a Caido guest access token."""
    last_err: str | None = None
    for i in range(1, attempts + 1):
        result = await session.exec(
            "curl",
            "-fsS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            _LOGIN_AS_GUEST_BODY,
            f"{container_url}/graphql",
            timeout=15,
        )
        if result.ok():
            try:
                stdout = (
                    result.stdout.decode("utf-8", errors="replace")
                    if isinstance(result.stdout, bytes)
                    else str(result.stdout)
                )
                payload = json.loads(stdout)
                token = (
                    payload.get("data", {})
                    .get("loginAsGuest", {})
                    .get("token", {})
                    .get("accessToken")
                )
                if token:
                    return str(token)
                last_err = f"loginAsGuest returned no token: {payload}"
            except json.JSONDecodeError as exc:
                last_err = f"unparseable response: {exc}: {result.stdout!r}"
        else:
            stderr_raw = result.stderr
            stderr = (
                stderr_raw.decode("utf-8", errors="replace")
                if isinstance(stderr_raw, bytes)
                else str(stderr_raw)
            )[:200]
            last_err = f"curl exit {result.exit_code}: {stderr}"
        logger.debug("loginAsGuest attempt %d/%d failed: %s", i, attempts, last_err)
        await asyncio.sleep(min(2.0 * i, 8.0))

    raise RuntimeError(f"loginAsGuest failed after {attempts} attempts: {last_err}")


async def configure_caido_upstream_proxy(
    client: Client,
    *,
    proxy_host: str,
    proxy_port: int,
    denylist: Sequence[str] = ("localhost", "127.0.0.1", "target.local"),
) -> str:
    """Configure Caido's upstream HTTP proxy toward the dual-homed egress gateway."""
    data = await client.graphql.mutation(
        _CREATE_UPSTREAM_PROXY_HTTP,
        {
            "input": {
                "enabled": True,
                "connection": {"host": proxy_host, "port": int(proxy_port), "isTLS": False},
                "allowlist": ["*"],
                "denylist": list(denylist),
            }
        },
    )
    proxy_obj = (data.get("createUpstreamProxyHttp") or {}).get("proxy") or {}
    proxy_id = str(proxy_obj.get("id") or "")
    logger.info(
        "Configured Caido HTTP upstream proxy %s -> %s:%s",
        proxy_id or "?",
        proxy_host,
        proxy_port,
    )
    return proxy_id


async def _ensure_default_scope(client: Client, default_scope_hosts: Sequence[str]) -> None:
    clean_hosts = [str(h).strip() for h in default_scope_hosts if str(h).strip()]
    if not clean_hosts:
        return
    try:
        from synapse.tools.proxy import caido_api

        existing = await caido_api.scope_list(client)
        if existing:
            return
        await caido_api.scope_create(
            client,
            name="mission-scope",
            allowlist=list(dict.fromkeys(clean_hosts)),
            denylist=[],
        )
        logger.info("Created default Caido mission scope for %s", clean_hosts)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Skipping default Caido scope creation: %s", exc)


async def bootstrap_caido(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
    upstream_proxy: tuple[str, int] | None = None,
    upstream_denylist: Sequence[str] = (),
    default_scope_hosts: Sequence[str] = (),
) -> Client:
    """Connect to Caido and create + select the ephemeral ``sandbox`` project."""
    from caido_sdk_client import Client, TokenAuthOptions
    from caido_sdk_client.types import CreateProjectOptions

    logger.info("Bootstrapping Caido client (host=%s, container=%s)", host_url, container_url)

    access_token = await _login_as_guest(session, container_url=container_url)

    client = Client(host_url, auth=TokenAuthOptions(token=access_token))
    try:
        await client.connect()
        project = await client.project.create(
            CreateProjectOptions(name="sandbox", temporary=True),
        )
        await client.project.select(project.id)
        if upstream_proxy is not None:
            merged_denylist = list(
                dict.fromkeys(["localhost", "127.0.0.1", "target.local", *upstream_denylist])
            )
            await configure_caido_upstream_proxy(
                client,
                proxy_host=upstream_proxy[0],
                proxy_port=upstream_proxy[1],
                denylist=merged_denylist,
            )
        if default_scope_hosts:
            await _ensure_default_scope(client, default_scope_hosts)
    except BaseException:
        with contextlib.suppress(Exception):
            await client.aclose()
        raise
    logger.info("Caido project selected: %s", project.id)
    return client
