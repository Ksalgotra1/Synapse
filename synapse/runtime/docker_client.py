"""SynapseDockerSandboxClient — preserves entrypoint, caps, and host-gateway."""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import uuid
from typing import TYPE_CHECKING, Any, cast

from agents.sandbox.errors import ExposedPortUnavailableError
from agents.sandbox.manifest import Manifest
from agents.sandbox.sandboxes.docker import (
    DockerSandboxClient,
    DockerSandboxSession,
    _build_docker_volume_mounts,
    _docker_port_key,
    _manifest_requires_fuse,
    _manifest_requires_sys_admin,
    _validate_docker_path_grants,
)
from agents.sandbox.session.sandbox_session import SandboxSession
from agents.sandbox.types import ExposedPortEndpoint
from docker import errors as docker_errors
from docker.models.containers import Container
from docker.types import LogConfig
from docker.types import Mount as DockerSDKMount
from docker.utils import parse_repository_tag
from requests.exceptions import RequestException


if TYPE_CHECKING:
    from synapse.runtime.egress_policy import NetworkPolicyMode


logger = logging.getLogger(__name__)


_SANDBOX_NETWORK_ENV = "SYNAPSE_DOCKER_SANDBOX_NETWORK"
_SANDBOX_DEVICES_ENV = "SYNAPSE_DOCKER_SANDBOX_DEVICES"
_SENSITIVE_CONTAINER_ENV_KEYS = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "AZURE_API_KEY",
        "SYNAPSE_LLM_API_KEY",
        "SYNAPSE_LLM_API_KEYS",
        "LLM_API_KEY",
        "LLM_API_KEYS",
        "DEDUPE_LLM_API_KEY",
        "GITHUB_TOKEN",
        "GITHUB_APP_PRIVATE_KEY",
        "SYNAPSE_SERVER_API_KEY",
        "SYNAPSE_EGRESS_TOKEN",
        "EXA_API_KEY",
        "PERPLEXITY_API_KEY",
        "POSTMAN_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    }
)


def _sanitize_container_environment(env: dict[str, Any] | None) -> dict[str, str] | None:
    if env is None:
        return None
    return {
        str(k): str(v)
        for k, v in env.items()
        if str(k) not in _SENSITIVE_CONTAINER_ENV_KEYS
    }


def _sandbox_network() -> str | None:
    value = os.environ.get(_SANDBOX_NETWORK_ENV, "").strip()
    return value or None


def _apply_sandbox_network(create_kwargs: dict[str, Any]) -> None:
    network = _sandbox_network()
    if network:
        create_kwargs["network"] = network
        create_kwargs.pop("ports", None)


def _sandbox_devices() -> list[str]:
    raw = os.environ.get(_SANDBOX_DEVICES_ENV, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _apply_sandbox_devices(create_kwargs: dict[str, Any]) -> None:
    devices = _sandbox_devices()
    if not devices:
        return
    existing = [str(item) for item in (create_kwargs.get("devices") or [])]
    for path in devices:
        spec = f"{path}:{path}:rwm"
        if spec not in existing and path not in existing:
            existing.append(spec)
    create_kwargs["devices"] = existing


def _apply_resource_limits(create_kwargs: dict[str, Any]) -> None:
    mem_limit = os.environ.get("SYNAPSE_SANDBOX_MEM_LIMIT", "").strip()
    if mem_limit:
        create_kwargs["mem_limit"] = mem_limit

    shm_size = os.environ.get("SYNAPSE_SANDBOX_SHM_SIZE", "").strip()
    if shm_size:
        create_kwargs["shm_size"] = shm_size

    cpus = os.environ.get("SYNAPSE_SANDBOX_CPUS", "").strip()
    if cpus:
        with contextlib.suppress(ValueError, OverflowError):
            nano_cpus = int(float(cpus) * 1_000_000_000)
            if 0 < nano_cpus <= 2**63 - 1:
                create_kwargs["nano_cpus"] = nano_cpus

    pids_limit = os.environ.get("SYNAPSE_SANDBOX_PIDS_LIMIT", "").strip()
    if pids_limit:
        with contextlib.suppress(ValueError):
            create_kwargs["pids_limit"] = int(pids_limit)


def _apply_log_limits(create_kwargs: dict[str, Any]) -> None:
    max_size = os.environ.get("SYNAPSE_SANDBOX_LOG_MAX_SIZE", "50m").strip()
    if max_size.lower() in ("0", "off", "none", "unlimited"):
        return
    max_file = os.environ.get("SYNAPSE_SANDBOX_LOG_MAX_FILE", "3").strip() or "3"
    create_kwargs["log_config"] = LogConfig(
        type=LogConfig.types.JSON,
        config={"max-size": max_size, "max-file": max_file},
    )


def _apply_run_labels(create_kwargs: dict[str, Any]) -> None:
    run_id = os.getenv("SYNAPSE_RUN_ID")
    if not run_id:
        return
    labels = create_kwargs.setdefault("labels", {})
    if not isinstance(labels, dict):
        return
    labels["synapse-run-id"] = run_id
    run_type = os.getenv("SYNAPSE_RUN_TYPE")
    if run_type:
        labels["synapse-run-type"] = run_type


class SynapseDockerSandboxSession(DockerSandboxSession):
    """DockerSandboxSession resolving container IP directly when attached to a custom network."""

    sandbox_network: str = ""

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        try:
            self._container.reload()
        except docker_errors.APIError as exc:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_reload_failed",
                    "network": self.sandbox_network,
                },
                cause=exc,
            ) from exc

        attrs = getattr(self._container, "attrs", {}) or {}
        networks = attrs.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(self.sandbox_network) or {}
        ip = endpoint.get("IPAddress") or endpoint.get("GlobalIPv6Address")
        if not isinstance(ip, str) or not ip:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_not_on_network",
                    "network": self.sandbox_network,
                },
            )
        host = f"[{ip}]" if ":" in ip else ip
        return ExposedPortEndpoint(host=host, port=port, tls=False)


def _apply_manifest_options(
    create_kwargs: dict[str, Any],
    manifest: Manifest,
    *,
    session_id: uuid.UUID | None,
) -> None:
    docker_mounts = _build_docker_volume_mounts(manifest, session_id=session_id)
    if docker_mounts:
        create_kwargs["mounts"] = docker_mounts
    if _manifest_requires_fuse(manifest):
        create_kwargs.update(
            devices=["/dev/fuse"],
            cap_add=["SYS_ADMIN"],
            security_opt=["apparmor:unconfined"],
        )
    elif _manifest_requires_sys_admin(manifest):
        create_kwargs.update(
            cap_add=["SYS_ADMIN"],
            security_opt=["apparmor:unconfined"],
        )


def _append_network_caps(create_kwargs: dict[str, Any]) -> list[str]:
    cap_add = create_kwargs.setdefault("cap_add", [])
    if not isinstance(cap_add, list):
        cap_add = list(cap_add)
        create_kwargs["cap_add"] = cap_add
    for cap in ("NET_ADMIN", "NET_RAW"):
        if cap not in cap_add:
            cap_add.append(cap)
    return cap_add


class SynapseDockerSandboxClient(DockerSandboxClient):
    """Custom DockerSandboxClient preserving ``docker-entrypoint.sh`` and hardening caps/egress."""

    synapse_bind_mounts: list[dict[str, Any]] | None = None
    synapse_network_policy: NetworkPolicyMode = "scoped"
    synapse_internal_network: str | None = None
    synapse_container_name: str | None = None
    synapse_network_aliases: list[str] | None = None
    synapse_enable_raw_sockets: bool = False
    synapse_pids_limit: int = 2048
    synapse_shm_size: str = "512m"

    def _apply_security_and_network(self, create_kwargs: dict[str, Any]) -> None:
        raw_sockets = (
            self.synapse_enable_raw_sockets
            or os.environ.get("SYNAPSE_ENABLE_RAW_SOCKETS", "").strip() == "1"
        )
        if self.synapse_container_name:
            create_kwargs["name"] = self.synapse_container_name

        create_kwargs["cap_drop"] = ["ALL"]
        sec_opts = list(create_kwargs.get("security_opt") or [])
        if "no-new-privileges:true" not in sec_opts:
            sec_opts.append("no-new-privileges:true")
        create_kwargs["security_opt"] = sec_opts
        create_kwargs.setdefault("pids_limit", self.synapse_pids_limit)
        create_kwargs.setdefault("shm_size", self.synapse_shm_size)
        if sys.platform == "linux" and os.getuid() != 1000:
            create_kwargs["user"] = f"{os.getuid()}:{os.getgid()}"
            create_kwargs["group_add"] = ["0"]
        if raw_sockets:
            _append_network_caps(create_kwargs)

        create_kwargs.setdefault("extra_hosts", {})["target.local"] = "127.0.0.1"
        if self.synapse_internal_network:
            create_kwargs["network"] = self.synapse_internal_network
            create_kwargs.pop("ports", None)
            api_obj = getattr(self.docker_client, "api", None)
            if (
                self.synapse_network_aliases
                and api_obj is not None
                and hasattr(api_obj, "create_endpoint_config")
            ):
                ep = api_obj.create_endpoint_config(aliases=list(self.synapse_network_aliases))
                create_kwargs["networking_config"] = {self.synapse_internal_network: ep}
        else:
            create_kwargs["extra_hosts"]["host.docker.internal"] = "host-gateway"
            _apply_sandbox_network(create_kwargs)

    async def _create_container(
        self,
        image: str,
        *,
        manifest: Manifest | None = None,
        exposed_ports: tuple[int, ...] = (),
        session_id: uuid.UUID | None = None,
    ) -> Container:
        if manifest is not None:
            _validate_docker_path_grants(manifest)
        if not self.image_exists(image):
            repo, tag = parse_repository_tag(image)
            self.docker_client.images.pull(repo, tag=tag or None, all_tags=False)

        assert self.image_exists(image)
        resolved_env = await manifest.environment.resolve() if manifest else None
        environment = _sanitize_container_environment(resolved_env)

        create_kwargs: dict[str, Any] = {
            "image": image,
            "detach": True,
            "command": ["tail", "-f", "/dev/null"],
            "environment": environment,
        }
        if manifest is not None:
            _apply_manifest_options(create_kwargs, manifest, session_id=session_id)
        if exposed_ports:
            create_kwargs["ports"] = {
                _docker_port_key(port): ("127.0.0.1", None) for port in exposed_ports
            }

        self._apply_security_and_network(create_kwargs)
        _apply_sandbox_devices(create_kwargs)
        _apply_resource_limits(create_kwargs)
        _apply_log_limits(create_kwargs)
        _apply_run_labels(create_kwargs)

        bind_mounts = self.synapse_bind_mounts or ()
        if bind_mounts:
            mounts = create_kwargs.setdefault("mounts", [])
            for spec in sorted(bind_mounts, key=lambda s: str(s["target"]).count("/")):
                mounts.append(
                    DockerSDKMount(
                        target=spec["target"],
                        source=spec["source"],
                        type="bind",
                        read_only=spec.get("read_only", False),
                    )
                )

        logger.debug(
            "Creating sandbox container: image=%s policy=%s caps=%s drop=%s exposed_ports=%s",
            image,
            self.synapse_network_policy,
            create_kwargs.get("cap_add"),
            create_kwargs.get("cap_drop"),
            list(exposed_ports),
        )
        container = self.docker_client.containers.create(**create_kwargs)
        logger.info(
            "Sandbox container created: id=%s image=%s policy=%s",
            container.short_id if hasattr(container, "short_id") else "?",
            image,
            self.synapse_network_policy,
        )
        return container

    async def create(self, **kwargs: Any) -> SandboxSession:
        session = await super().create(**kwargs)
        network = _sandbox_network()
        inner = session._inner
        if network and isinstance(inner, DockerSandboxSession):
            inner.__class__ = SynapseDockerSandboxSession
            cast("SynapseDockerSandboxSession", inner).sandbox_network = network
        return session

    async def delete(self, session: SandboxSession) -> SandboxSession:
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
        if container_id:
            with contextlib.suppress(
                docker_errors.NotFound, docker_errors.APIError, RequestException
            ):
                self.docker_client.containers.get(container_id).kill()
        return await super().delete(session)
