"""Docker daemon endpoint resolution and connection handling."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import docker
from docker.context import ContextAPI
from docker.context.config import get_current_context_name
from docker.errors import DockerException


DEFAULT_CONTEXT = "default"


@dataclass(frozen=True)
class DockerEndpoint:
    """Where SYNAPSE talks to Docker and how that address was resolved."""

    host: str | None
    source: str
    tls: Any = None

    @property
    def label(self) -> str:
        return f"{self.host} ({self.source})" if self.host else self.source


class DockerConnectionError(RuntimeError):
    """Raised when the Docker daemon at *endpoint* cannot be reached."""

    def __init__(self, endpoint: DockerEndpoint, cause: BaseException) -> None:
        self.endpoint = endpoint
        self.cause = root_cause(cause)
        super().__init__(f"Cannot connect to Docker at {endpoint.label}: {self.detail}")

    @property
    def detail(self) -> str:
        text = str(self.cause).strip()
        name = type(self.cause).__name__
        return text if name in text else f"{name}: {text}" if text else name


def resolve_docker_endpoint(environ: dict[str, str] | None = None) -> DockerEndpoint:
    """Resolve ``DOCKER_HOST``, else active Docker context, else default socket."""
    env = os.environ if environ is None else environ
    host = env.get("DOCKER_HOST", "").strip()
    if host:
        return DockerEndpoint(host, "DOCKER_HOST")

    name = get_current_context_name()
    if name == DEFAULT_CONTEXT:
        return DockerEndpoint(None, "default socket")

    source = f"docker context '{name}'"
    try:
        context = ContextAPI.get_context(name)
    except DockerException as exc:
        raise DockerConnectionError(DockerEndpoint(None, source), exc) from exc
    if context is None:
        missing = DockerException(f"{source} is selected but does not exist")
        raise DockerConnectionError(DockerEndpoint(None, source), missing)
    return DockerEndpoint(context.Host, source, context.TLSConfig)


def connect_docker() -> Any:
    """Return a ``docker.DockerClient`` for the resolved endpoint or raise."""
    endpoint = resolve_docker_endpoint()
    try:
        if endpoint.source == "DOCKER_HOST" or endpoint.host is None:
            return docker.from_env()
        return docker.DockerClient(base_url=endpoint.host, tls=endpoint.tls or False)
    except DockerException as exc:
        raise DockerConnectionError(endpoint, exc) from exc


def root_cause(exc: BaseException) -> BaseException:
    """Unwrap nested urllib3/requests exceptions to the innermost OS cause."""
    current = exc
    seen: list[BaseException] = []
    while not any(current is s for s in seen):
        seen.append(current)
        nested = [arg for arg in current.args if isinstance(arg, BaseException)]
        following = current.__cause__ or current.__context__ or (nested[-1] if nested else None)
        if following is None:
            break
        current = following
    return current
