"""Sandbox backend registry — selected via SYNAPSE_RUNTIME_BACKEND."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from agents.sandbox.manifest import Manifest


logger = logging.getLogger(__name__)


SandboxBackend = Callable[..., Awaitable[tuple[Any, Any]]]


async def _docker_backend(
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
    network_policy: str = "scoped",
    internal_network: str | None = None,
    container_name: str | None = None,
    network_aliases: list[str] | None = None,
    enable_raw_sockets: bool = False,
    pids_limit: int = 2048,
    shm_size: str = "512m",
) -> tuple[Any, Any]:
    """Bring up a session backed by the local Docker daemon."""
    from agents.sandbox.sandboxes.docker import DockerSandboxClientOptions

    from synapse.runtime.docker_client import SynapseDockerSandboxClient
    from synapse.runtime.docker_connection import connect_docker

    client = SynapseDockerSandboxClient(connect_docker())
    client.synapse_bind_mounts = bind_mounts or []
    client.synapse_network_policy = network_policy  # type: ignore[assignment]
    client.synapse_internal_network = internal_network
    client.synapse_container_name = container_name
    client.synapse_network_aliases = list(network_aliases) if network_aliases else None
    client.synapse_enable_raw_sockets = enable_raw_sockets
    client.synapse_pids_limit = pids_limit
    client.synapse_shm_size = shm_size
    options = DockerSandboxClientOptions(image=image, exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    await session.start()
    return client, session


_BACKENDS: dict[str, SandboxBackend] = {
    "docker": _docker_backend,
}

_BIND_MOUNT_BACKENDS: set[str] = {"docker"}


def get_backend(name: str) -> SandboxBackend:
    """Return the backend factory for *name* or raise ValueError."""
    backend = _BACKENDS.get(name)
    if backend is None:
        supported = ", ".join(sorted(_BACKENDS))
        raise ValueError(
            f"Unknown SYNAPSE_RUNTIME_BACKEND: {name!r} (supported: {supported})",
        )
    logger.debug("Selected sandbox backend: %s", name)
    return backend


def register_backend(
    name: str,
    backend: SandboxBackend,
    *,
    supports_bind_mounts: bool = False,
) -> None:
    """Register a custom sandbox backend under *name*."""
    _BACKENDS[name] = backend
    if supports_bind_mounts:
        _BIND_MOUNT_BACKENDS.add(name)
    else:
        _BIND_MOUNT_BACKENDS.discard(name)
    logger.info("Registered sandbox backend: %s (bind mounts: %s)", name, supports_bind_mounts)


def backend_supports_bind_mounts(name: str) -> bool:
    return name in _BIND_MOUNT_BACKENDS


def supported_backends() -> list[str]:
    return sorted(_BACKENDS)
