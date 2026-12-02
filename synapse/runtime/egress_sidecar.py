"""Docker lifecycle management for the dual-homed egress gateway sidecar."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary

import httpx

from synapse.runtime.docker_connection import connect_docker
from synapse.runtime.egress_policy import EgressPolicy, build_egress_policy_for_targets


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Mapping, Sequence

    from synapse.config.settings import Settings


logger = logging.getLogger(__name__)

_CONTAINER_CAIDO_PORT = 48080
EGRESS_PROXY_PORT = 3128
_EGRESS_CONTROL_PORT = 3129


class SharedExclusiveGate:
    """Async gate allowing concurrent ``shared`` (MEND) or exclusive ``exclusive`` (GATE/checks)."""

    def __init__(self) -> None:
        self._cond = asyncio.Condition()
        self._readers = 0
        self._writer = False

    @asynccontextmanager
    async def shared(self) -> AsyncIterator[None]:
        """Acquire shared network phase access for ``MEND`` work."""
        async with self._cond:
            await self._cond.wait_for(lambda: not self._writer)
            self._readers += 1
        try:
            yield
        finally:
            async with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @asynccontextmanager
    async def exclusive(self) -> AsyncIterator[None]:
        """Acquire exclusive offline phase access for ``GATE`` / harness verification."""
        async with self._cond:
            await self._cond.wait_for(lambda: not self._writer and self._readers == 0)
            self._writer = True
        try:
            yield
        finally:
            async with self._cond:
                self._writer = False
                self._cond.notify_all()


class EgressSidecarClient:
    """Host-side authenticated HTTP client controlling the dual-homed egress sidecar."""

    def __init__(self, *, control_url: str, token: str) -> None:
        self.control_url = control_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._last_blocked_seq = 0
        self._policy_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            WeakKeyDictionary()
        )

    def _get_policy_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._policy_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._policy_locks[loop] = lock
        return lock

    async def wait_ready(self, *, timeout_s: float = 20.0) -> None:
        """Poll ``/healthz`` until the sidecar control API accepts authenticated calls."""
        deadline = time.monotonic() + timeout_s
        last_err: Exception | None = None
        async with httpx.AsyncClient(timeout=2.0) as client:
            while time.monotonic() < deadline:
                try:
                    resp = await client.get(f"{self.control_url}/healthz", headers=self._headers)
                    if resp.status_code == 200:
                        return
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
                await asyncio.sleep(0.2)
        raise RuntimeError(f"Egress sidecar control plane did not become ready: {last_err}")

    async def get_policy(self) -> EgressPolicy:
        """Fetch active ``EgressPolicy`` from the sidecar."""
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{self.control_url}/policy", headers=self._headers)
            resp.raise_for_status()
            return EgressPolicy.from_dict(resp.json())

    async def set_policy(self, policy: EgressPolicy) -> EgressPolicy:
        """Replace active ``EgressPolicy`` in the sidecar atomically."""
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.put(
                f"{self.control_url}/policy",
                headers=self._headers,
                json=policy.to_dict(),
            )
            resp.raise_for_status()
            return EgressPolicy.from_dict(resp.json())

    async def drain_blocked(self) -> list[dict[str, Any]]:
        """Fetch newly recorded denied egress attempts since the last poll."""
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"{self.control_url}/blocked",
                params={"since": str(self._last_blocked_seq)},
                headers=self._headers,
            )
            resp.raise_for_status()
            payload = resp.json()
        self._last_blocked_seq = int(payload.get("next_seq", self._last_blocked_seq))
        return list(payload.get("events") or ())

    @asynccontextmanager
    async def phase_policy(self, temporary_policy: EgressPolicy) -> AsyncIterator[None]:
        """Temporarily switch egress policy (e.g. ``offline`` during GATE) and restore."""
        async with self._get_policy_lock():
            previous = await self.get_policy()
            await self.set_policy(temporary_policy)
            try:
                yield
            finally:
                with contextlib.suppress(Exception):
                    await self.set_policy(previous)


def _published_localhost_port(container: Any, container_port: int) -> int:
    container.reload()
    ports = (container.attrs or {}).get("NetworkSettings", {}).get("Ports", {}) or {}
    bindings = ports.get(f"{container_port}/tcp") or ()
    for binding in bindings:
        host_p = str(binding.get("HostPort") or "").strip()
        if host_p.isdigit():
            return int(host_p)
    raise RuntimeError(f"Sidecar port {container_port}/tcp did not publish to 127.0.0.1.")


def teardown_gateway_state_sync(state: Mapping[str, Any] | None) -> None:
    """Forcibly remove sidecar container and internal Docker network cleanly."""
    if not state:
        return
    docker_cli = state.get("docker_client")
    sidecar_id = state.get("sidecar_id")
    net_id = state.get("network_id")
    if docker_cli is not None and sidecar_id:
        with contextlib.suppress(Exception):
            docker_cli.containers.get(sidecar_id).remove(force=True)
    if docker_cli is not None and net_id:
        with contextlib.suppress(Exception):
            docker_cli.networks.get(net_id).remove()
    if docker_cli is not None:
        with contextlib.suppress(Exception):
            docker_cli.close()


def attach_container_to_network_sync(
    *,
    container_id: str,
    network_name: str,
) -> None:
    """Attach an existing sandbox container to a companion external Docker network."""
    docker_cli = connect_docker()
    try:
        network = docker_cli.networks.get(network_name)
        container = docker_cli.containers.get(container_id)
        network.connect(container)
        logger.info(
            "Attached sandbox container %s to Docker network %s",
            container_id[:12],
            network_name,
        )
    finally:
        with contextlib.suppress(Exception):
            docker_cli.close()


def _create_and_start_sidecar_sync(
    *,
    scan_id: str,
    image: str,
    policy_json: str,
) -> dict[str, Any]:
    short = re.sub(r"[^a-zA-Z0-9_.-]+", "-", scan_id)[:24].strip("-") or "scan"
    nonce = uuid.uuid4().hex[:6]
    net_name = f"synapse-int-{short}-{nonce}"
    sidecar_name = f"synapse-egress-{short}-{nonce}"
    kali_name = f"synapse-kali-{short}-{nonce}"
    egress_token = secrets.token_hex(24)

    docker_cli = connect_docker()
    internal_net: Any = None
    sidecar: Any = None
    try:
        internal_net = docker_cli.networks.create(
            net_name,
            driver="bridge",
            internal=True,
            labels={"synapse-run-id": scan_id, "synapse-role": "internal-net"},
        )
        sidecar = docker_cli.containers.create(
            image=image,
            name=sidecar_name,
            detach=True,
            entrypoint=["/app/.venv/bin/python"],
            command=["/opt/synapse-python/egress_gateway.py"],
            environment={
                "PYTHONUNBUFFERED": "1",
                "SYNAPSE_EGRESS_POLICY_JSON": policy_json,
                "SYNAPSE_EGRESS_TOKEN": egress_token,
                "SYNAPSE_EGRESS_PROXY_PORT": str(EGRESS_PROXY_PORT),
                "SYNAPSE_EGRESS_CONTROL_PORT": str(_EGRESS_CONTROL_PORT),
                "SYNAPSE_CAIDO_TUNNEL_PORT": str(_CONTAINER_CAIDO_PORT),
                "SYNAPSE_CAIDO_UPSTREAM_HOST": "synapse-kali",
                "SYNAPSE_CAIDO_UPSTREAM_PORT": str(_CONTAINER_CAIDO_PORT),
            },
            ports={
                f"{_CONTAINER_CAIDO_PORT}/tcp": ("127.0.0.1", None),
                f"{_EGRESS_CONTROL_PORT}/tcp": ("127.0.0.1", None),
            },
            extra_hosts={"host.docker.internal": "host-gateway"},
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            read_only=True,
            tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},  # noqa: S108  # nosec B108
            pids_limit=256,
            labels={"synapse-run-id": scan_id, "synapse-role": "egress-sidecar"},
        )
        internal_net.connect(sidecar, aliases=["synapse-egress"])
        sidecar.start()
        caido_host_port = _published_localhost_port(sidecar, _CONTAINER_CAIDO_PORT)
        control_host_port = _published_localhost_port(sidecar, _EGRESS_CONTROL_PORT)
    except BaseException:
        teardown_gateway_state_sync(
            {
                "docker_client": docker_cli,
                "sidecar_id": getattr(sidecar, "id", None),
                "network_id": getattr(internal_net, "id", None),
            }
        )
        raise
    else:
        return {
            "docker_client": docker_cli,
            "network_id": internal_net.id,
            "net_name": net_name,
            "sidecar_id": sidecar.id,
            "sidecar_name": sidecar_name,
            "kali_name": kali_name,
            "token": egress_token,
            "host_caido_url": f"http://127.0.0.1:{caido_host_port}",
            "control_url": f"http://127.0.0.1:{control_host_port}",
        }


async def provision_egress_sidecar(
    *,
    scan_id: str,
    image: str,
    targets: Sequence[Mapping[str, Any]],
    cfg: Settings,
) -> dict[str, Any]:
    """Create isolated ``internal=True`` Docker network + hardened dual-homed egress sidecar."""
    policy = build_egress_policy_for_targets(
        targets,
        mode=cfg.runtime.network_policy,
        allow_registries=cfg.runtime.allow_registries,
        allow_domains=cfg.runtime.allow_domains,
        allow_cidrs=cfg.runtime.allow_cidrs,
        allow_subdomains=cfg.runtime.allow_subdomains,
        allow_oob=cfg.runtime.allow_oob,
        excluded_paths=cfg.runtime.exclude_paths,
        max_rps=cfg.runtime.max_rps,
    )
    state = await asyncio.to_thread(
        _create_and_start_sidecar_sync,
        scan_id=scan_id,
        image=image,
        policy_json=json.dumps(policy.to_dict()),
    )
    egress_client = EgressSidecarClient(
        control_url=str(state["control_url"]),
        token=str(state["token"]),
    )
    try:
        await egress_client.wait_ready(timeout_s=20.0)
    except BaseException:
        await asyncio.to_thread(teardown_gateway_state_sync, state)
        raise
    state["egress_client"] = egress_client
    state["policy"] = policy
    return state


__all__ = [
    "EGRESS_PROXY_PORT",
    "EgressSidecarClient",
    "SharedExclusiveGate",
    "attach_container_to_network_sync",
    "provision_egress_sidecar",
    "teardown_gateway_state_sync",
]
