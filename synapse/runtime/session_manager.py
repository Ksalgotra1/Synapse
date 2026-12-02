"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import json
import logging
import os
import tarfile
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

import docker
from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import Environment, Manifest
from docker.errors import DockerException

from synapse.config import load_settings
from synapse.runtime.backends import backend_supports_bind_mounts, get_backend
from synapse.runtime.caido_bootstrap import bootstrap_caido
from synapse.runtime.caido_handle import CaidoBootstrapHandle
from synapse.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession
from synapse.runtime.egress_sidecar import (
    EGRESS_PROXY_PORT,
    attach_container_to_network_sync,
    provision_egress_sidecar,
    teardown_gateway_state_sync,
)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Sequence

    from agents.sandbox.session import BaseSandboxSession

    from synapse.config.settings import Settings
    from synapse.runtime.status import StatusSink


logger = logging.getLogger(__name__)


_CONTAINER_CAIDO_PORT = 48080

_SESSION_CACHE: dict[str, dict[str, Any]] = {}
_RUNTIME_FILES: dict[str, Path] = {}

_WORKSPACE_ROOT = "/workspace"

_PROTECTED_METADATA_NAMES = (".git", ".agents", ".codex")

_EXTRA_FILE_ARCHIVE_REL = ".synapse-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644


def build_package_cache_mounts(cache_root: Path) -> list[dict[str, Any]]:
    """Create per-run host package caches for ``uv``, ``pip``, ``npm``, and Go modules."""
    specs = (
        ("uv", "/home/pentester/.cache/uv"),
        ("pip", "/home/pentester/.cache/pip"),
        ("npm", "/home/pentester/.npm"),
        ("gomod", "/home/pentester/go/pkg/mod"),
    )
    mounts: list[dict[str, Any]] = []
    for sub, target in specs:
        host_dir = (cache_root / sub).expanduser().resolve()
        host_dir.mkdir(parents=True, exist_ok=True)
        mounts.append({"source": str(host_dir), "target": target, "read_only": False})
    return mounts


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build host->container bind mount specs with RO metadata protection."""
    bind_mounts: list[dict[str, Any]] = []
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        resolved = Path(host_path).expanduser().resolve()
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        read_only = bool(src.get("read_only"))
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": read_only})
        if src.get("protect_metadata") and not read_only:
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    """Build SDK Manifest LocalDir entries for non-bind-mount backends."""
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        entries[ws_subdir] = LocalDir(src=Path(host_path).expanduser().resolve())
    return entries


def _extra_file_rel_path(workspace_path: str) -> str | None:
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack validated extra files into a PAX tar archive rooted under ``/workspace``."""
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload *archive* and extract under ``/workspace`` as the sandbox user."""
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr_raw = result.stderr
        stderr = (
            stderr_raw.decode("utf-8", errors="replace")
            if isinstance(stderr_raw, bytes)
            else str(stderr_raw)
        ).strip()
        raise RuntimeError(
            f"Unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in _PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


def _build_deferred_bundle(
    scan_id: str,
    *,
    bring_up: asyncio.Task[tuple[Any, Any]],
    manifest: Manifest,
    caido_url_fn: Any,
    caido_fn: Any,
    gw_holder: dict[str, Any],
    on_ready: Any = None,
    expected_supports_pty: bool = False,
) -> dict[str, Any]:
    deferred = DeferredSandboxSession(
        bring_up,
        manifest=manifest,
        exposed_ports=(_CONTAINER_CAIDO_PORT,),
        expected_supports_pty=expected_supports_pty,
    )
    bundle: dict[str, Any] = {
        "client": DeferredSandboxClient(deferred),
        "session": deferred,
        "host_caido_url": None,
        "_gateway_holder": gw_holder,
    }

    async def _caido_when_up() -> Any:
        session = await deferred.resolve()
        gw_state = gw_holder.get("state")
        if gw_state is not None:
            bundle["_gateway_state"] = gw_state
            bundle["egress_client"] = gw_state.get("egress_client")
            bundle["egress_sidecar_id"] = gw_state.get("sidecar_id")
            bundle["internal_network_id"] = gw_state.get("network_id")
        if callable(on_ready):
            on_ready(bundle, session, gw_state)
        resolved_url = await caido_url_fn(session)
        bundle["host_caido_url"] = resolved_url
        return await caido_fn(session, resolved_url)

    bundle["caido_client"] = CaidoBootstrapHandle(
        asyncio.create_task(_caido_when_up(), name=f"caido-bootstrap-{scan_id}")
    )
    return bundle


def _build_container_env_map(
    *,
    container_caido_url: str,
    cfg: Settings,
) -> dict[str, str]:
    env_map: dict[str, str] = {
        "HOME": "/home/pentester",
        "PYTHONUNBUFFERED": "1",
        "HOST_GATEWAY": "host.docker.internal",
        "http_proxy": container_caido_url,
        "https_proxy": container_caido_url,
        "ALL_PROXY": container_caido_url,
        "NO_PROXY": "localhost,127.0.0.1",
    }
    excluded = [str(p).strip() for p in (cfg.runtime.exclude_paths or ()) if str(p).strip()]
    if excluded:
        env_map["SYNAPSE_EXCLUDED_PATHS_JSON"] = json.dumps(excluded)
    if cfg.runtime.max_rps is not None and float(cfg.runtime.max_rps) > 0:
        env_map["SYNAPSE_MAX_RPS"] = str(float(cfg.runtime.max_rps))
    return env_map


def _build_backend_kwargs(
    *,
    backend_name: str,
    image: str,
    manifest: Manifest,
    bind_mounts: list[dict[str, Any]],
    cfg: Settings,
    gw_state: dict[str, Any] | None,
) -> dict[str, Any]:
    backend_kwargs: dict[str, Any] = {
        "image": image,
        "manifest": manifest,
        "exposed_ports": (_CONTAINER_CAIDO_PORT,),
        "bind_mounts": bind_mounts,
    }
    if backend_name == "docker":
        backend_kwargs.update(
            {
                "network_policy": cfg.runtime.network_policy,
                "internal_network": str(gw_state["net_name"]) if gw_state else None,
                "container_name": str(gw_state["kali_name"]) if gw_state else None,
                "network_aliases": ["synapse-kali"] if gw_state else None,
                "enable_raw_sockets": cfg.runtime.enable_raw_sockets,
                "pids_limit": cfg.runtime.pids_limit,
                "shm_size": cfg.runtime.shm_size,
            }
        )
    return backend_kwargs


def _extract_container_id(session: Any) -> str | None:
    inner_state = getattr(getattr(session, "_inner", None), "state", None)
    state = inner_state or getattr(session, "state", None)
    cid = getattr(state, "container_id", None)
    return str(cid) if cid else None


def _write_runtime_metadata(path: Path, payload: Mapping[str, Any]) -> None:
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(dict(payload), indent=2), encoding="utf-8")


def reap_runtime_metadata(runtime_data: Mapping[str, Any]) -> bool:
    """Best-effort cleanup of orphaned container/sidecar/network recorded in runtime.json."""
    try:
        client = docker.from_env()
    except (DockerException, OSError):
        return False

    acted = False
    try:
        for key in ("container_id", "egress_sidecar_id"):
            cid = str(runtime_data.get(key) or "").strip()
            if not cid:
                continue
            acted = True
            with contextlib.suppress(DockerException, OSError):
                client.containers.get(cid).remove(force=True)
        net_id = str(runtime_data.get("internal_network_id") or "").strip()
        if net_id:
            acted = True
            with contextlib.suppress(DockerException, OSError):
                client.networks.get(net_id).remove()
    finally:
        with contextlib.suppress(DockerException, OSError):
            client.close()
    return acted


def _resolve_package_cache_mounts(
    cfg: Settings,
    package_cache_dir: Path | str | None,
    run_dir: Path | str | None,
) -> list[dict[str, Any]]:
    if not cfg.remediation.persist_package_cache:
        return []
    cache_root: Path | None = None
    if cfg.remediation.package_cache_dir:
        cache_root = Path(cfg.remediation.package_cache_dir).expanduser()
    elif package_cache_dir is not None:
        cache_root = Path(package_cache_dir).expanduser()
    elif run_dir is not None:
        cache_root = Path(run_dir).expanduser() / ".pkg-cache"
    return build_package_cache_mounts(cache_root) if cache_root is not None else []


def _prepare_mounts_and_manifest(
    *,
    backend_name: str,
    local_sources: list[dict[str, Any]],
    cfg: Settings,
    package_cache_dir: Path | str | None,
    run_dir: Path | str | None,
    container_caido_url: str,
) -> tuple[list[dict[str, Any]], Manifest]:
    supports_bind = backend_supports_bind_mounts(backend_name)
    bind_mounts = build_bind_mounts(local_sources) if supports_bind else []
    if supports_bind:
        bind_mounts.extend(_resolve_package_cache_mounts(cfg, package_cache_dir, run_dir))
    entries: dict[str | Path, BaseEntry] = (
        {} if supports_bind else build_manifest_entries(local_sources)
    )
    env_map = _build_container_env_map(
        container_caido_url=container_caido_url,
        cfg=cfg,
    )
    manifest = Manifest(entries=entries, environment=Environment(value=cast("Any", env_map)))
    return bind_mounts, manifest


def _record_runtime_state(
    scan_id: str,
    bundle: dict[str, Any],
    *,
    run_dir: Path | str | None,
    backend_name: str,
    image: str,
    status: str,
    session: Any = None,
    gw_state: Mapping[str, Any] | None = None,
) -> None:
    if run_dir is None:
        return
    runtime_path = Path(run_dir).expanduser() / "state" / "runtime.json"
    _RUNTIME_FILES[scan_id] = runtime_path
    bundle["_runtime_path"] = runtime_path
    _write_runtime_metadata(
        runtime_path,
        {
            "scan_id": scan_id,
            "backend": backend_name,
            "image": image,
            "status": status,
            "pid": os.getpid(),
            "updated_at": datetime.now(UTC).isoformat(),
            "container_id": _extract_container_id(session) if session is not None else None,
            "egress_sidecar_id": gw_state.get("sidecar_id") if gw_state else None,
            "internal_network_id": gw_state.get("network_id") if gw_state else None,
        },
    )


def _mark_runtime_cleaned_up(scan_id: str, runtime_path: Path | None) -> None:
    if not isinstance(runtime_path, Path):
        return
    existing_meta: dict[str, Any] = {}
    if runtime_path.is_file():
        with contextlib.suppress(OSError, json.JSONDecodeError):
            loaded = json.loads(runtime_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing_meta = loaded
    existing_meta.update(
        {
            "scan_id": scan_id,
            "status": "cleaned_up",
            "cleaned_at": datetime.now(UTC).isoformat(),
        }
    )
    _write_runtime_metadata(runtime_path, existing_meta)


async def _bring_up_sandbox_session(
    *,
    scan_id: str,
    cfg: Settings,
    backend_name: str,
    backend: Any,
    image: str,
    manifest: Manifest,
    bind_mounts: list[dict[str, Any]],
    use_egress_gateway: bool,
    targets: Sequence[Mapping[str, Any]] | None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
    report: StatusSink,
    gw_holder: dict[str, Any],
) -> tuple[Any, Any]:
    gw_state: dict[str, Any] | None = None
    if use_egress_gateway:
        report(f"Starting {cfg.runtime.network_policy} egress gateway")
        gw_state = await provision_egress_sidecar(
            scan_id=scan_id,
            image=image,
            targets=targets or (),
            cfg=cfg,
        )
        gw_holder["state"] = gw_state

    report("Starting sandbox container")
    b_kwargs = _build_backend_kwargs(
        backend_name=backend_name,
        image=image,
        manifest=manifest,
        bind_mounts=bind_mounts,
        cfg=cfg,
        gw_state=gw_state,
    )
    try:
        client, session = await _create_or_discard(backend(**b_kwargs))
    except BaseException:
        if gw_state is not None:
            await asyncio.to_thread(teardown_gateway_state_sync, gw_state)
            gw_holder.pop("state", None)
        raise

    try:
        if backend_name == "docker" and cfg.runtime.docker_network:
            container_id = _extract_container_id(session)
            if container_id:
                await asyncio.to_thread(
                    attach_container_to_network_sync,
                    container_id=container_id,
                    network_name=cfg.runtime.docker_network,
                )
        extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
        if extra_file_archive is not None:
            report("Placing workspace files")
            await stage_extra_files(session, extra_file_archive)
    except BaseException:
        await _discard_session(client, session)
        if gw_state is not None:
            await asyncio.to_thread(teardown_gateway_state_sync, gw_state)
            gw_holder.pop("state", None)
        raise
    return client, session


def _warn_open_and_tls_limits(
    scan_id: str,
    *,
    cfg: Settings,
    targets: Sequence[Mapping[str, Any]] | None,
    report: StatusSink,
) -> None:
    if cfg.runtime.network_policy == "open":
        logger.warning(
            "Sandbox network_policy='open': container %s has unrestricted egress.",
            scan_id,
        )
        report("Warning: network_policy=open (unrestricted egress)")
    has_https_target = any(
        str(t.get("original") or t.get("value") or "").strip().lower().startswith("https://")
        for t in (targets or ())
        if isinstance(t, Mapping)
    )
    has_http_limits = bool(cfg.runtime.exclude_paths) or (
        cfg.runtime.max_rps is not None and float(cfg.runtime.max_rps) > 0
    )
    if has_https_target and has_http_limits:
        logger.warning(
            "exclude_paths/max_rps with https:// targets enforces HTTP-level checks in "
            "caido-curl, caido_api.make_http_client(), repeat_request, and CONNECT host pacing, "
            "while raw TLS-tunneling CLI tools (sqlmap/ffuf/agent-browser) bypass upstream "
            "encrypted CONNECT path inspection."
        )
        report("Warning: TLS CLI tools bypass CONNECT path inspection")


def _extract_target_hosts(targets: Sequence[Mapping[str, Any]] | None) -> list[str]:
    hosts: list[str] = []
    for entry in targets or ():
        raw = str(
            (entry.get("details") or {}).get("target_url")
            or entry.get("original")
            or entry.get("value")
            or ""
        ).strip()
        if not raw:
            continue
        hn = (
            urlsplit(raw).hostname
            if "://" in raw
            else raw.split("/", 1)[0].split(":", 1)[0]
        )
        clean_hn = (hn or "").strip().lower()
        if clean_hn and clean_hn not in hosts and not clean_hn.startswith((".", "/")):
            hosts.append(clean_hn)
    return hosts


def _extract_dotless_target_hosts(
    cfg: Any,
    targets: Sequence[Mapping[str, Any]] | None,
) -> list[str]:
    if not cfg.runtime.docker_network:
        return []
    hosts: list[str] = []
    for entry in targets or ():
        raw = str(
            (entry.get("details") or {}).get("target_url")
            or entry.get("original")
            or entry.get("value")
            or ""
        ).strip()
        if "://" not in raw:
            continue
        hn = (urlsplit(raw).hostname or "").strip().lower()
        if hn and "." not in hn and hn not in ("localhost", "target.local") and hn not in hosts:
            hosts.append(hn)
    return hosts


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    settings: Settings | None = None,
    targets: Sequence[Mapping[str, Any]] | None = None,
    package_cache_dir: Path | str | None = None,
    run_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Return the cached session bundle for *scan_id* or provision a new sandbox."""

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    cfg = settings or load_settings()
    backend_name = cfg.runtime.backend
    backend = get_backend(backend_name)
    use_egress_gateway = (
        backend_name == "docker" and cfg.runtime.network_policy in ("scoped", "offline")
    )

    container_caido_url = f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"
    bind_mounts, manifest = _prepare_mounts_and_manifest(
        backend_name=backend_name,
        local_sources=local_sources,
        cfg=cfg,
        package_cache_dir=package_cache_dir,
        run_dir=run_dir,
        container_caido_url=container_caido_url,
    )
    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s, network_policy=%s)",
        scan_id,
        backend_name,
        image,
        cfg.runtime.network_policy,
    )
    _warn_open_and_tls_limits(scan_id, cfg=cfg, targets=targets, report=report)

    gw_holder: dict[str, Any] = {}

    async def _bring_up() -> tuple[Any, Any]:
        return await _bring_up_sandbox_session(
            scan_id=scan_id,
            cfg=cfg,
            backend_name=backend_name,
            backend=backend,
            image=image,
            manifest=manifest,
            bind_mounts=bind_mounts,
            use_egress_gateway=use_egress_gateway,
            targets=targets,
            extra_files=extra_files,
            local_sources=local_sources,
            report=report,
            gw_holder=gw_holder,
        )

    async def _caido_url(session: Any) -> str:
        report("Setting up the proxy")
        gw_state = gw_holder.get("state")
        if gw_state is not None:
            host_caido_url = str(gw_state["host_caido_url"])
        else:
            caido_endpoint = await session.resolve_exposed_port(_CONTAINER_CAIDO_PORT)
            scheme = "https" if caido_endpoint.tls else "http"
            host_caido_url = f"{scheme}://{caido_endpoint.host}:{caido_endpoint.port}"
        logger.debug("Caido host endpoint resolved: %s", host_caido_url)
        return host_caido_url

    def _dotless_target_hosts() -> list[str]:
        return _extract_dotless_target_hosts(cfg, targets)

    def _caido(session: Any, host_caido_url: str) -> Any:
        upstream = ("synapse-egress", EGRESS_PROXY_PORT) if gw_holder.get("state") else None
        return bootstrap_caido(
            session,
            host_url=host_caido_url,
            container_url=container_caido_url,
            upstream_proxy=upstream,
            upstream_denylist=_dotless_target_hosts(),
            default_scope_hosts=_extract_target_hosts(targets),
        )

    def _on_deferred_ready(
        deferred_bundle: dict[str, Any],
        ready_session: Any,
        ready_gw_state: Mapping[str, Any] | None,
    ) -> None:
        if scan_id not in _SESSION_CACHE or deferred_bundle.get("_cleaned_up"):
            return
        _record_runtime_state(
            scan_id,
            deferred_bundle,
            run_dir=run_dir,
            backend_name=backend_name,
            image=image,
            status="active",
            session=ready_session,
            gw_state=ready_gw_state,
        )

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        bundle = _build_deferred_bundle(
            scan_id,
            bring_up=bring_up,
            manifest=manifest,
            caido_url_fn=_caido_url,
            caido_fn=_caido,
            gw_holder=gw_holder,
            on_ready=_on_deferred_ready,
            expected_supports_pty=(backend_name == "docker"),
        )
        bundle["_http_clients"] = {}
        _record_runtime_state(
            scan_id,
            bundle,
            run_dir=run_dir,
            backend_name=backend_name,
            image=image,
            status="starting",
        )
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    client, session = await _bring_up()
    host_caido_url = await _caido_url(session)
    caido_client = CaidoBootstrapHandle(
        asyncio.create_task(_caido(session, host_caido_url), name=f"caido-bootstrap-{scan_id}")
    )

    gw_state = gw_holder.get("state")
    bundle = {
        "client": client,
        "session": session,
        "caido_client": caido_client,
        "host_caido_url": host_caido_url,
        "_gateway_holder": gw_holder,
        "_gateway_state": gw_state,
        "_http_clients": {},
        "egress_client": gw_state.get("egress_client") if gw_state else None,
        "egress_sidecar_id": gw_state.get("sidecar_id") if gw_state else None,
        "internal_network_id": gw_state.get("network_id") if gw_state else None,
    }
    _record_runtime_state(
        scan_id,
        bundle,
        run_dir=run_dir,
        backend_name=backend_name,
        image=image,
        status="active",
        session=session,
        gw_state=gw_state,
    )
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


_DISCARD_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        discard = asyncio.create_task(_discard_when_created(pending))
        _DISCARD_TASKS.add(discard)
        discard.add_done_callback(_DISCARD_TASKS.discard)
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never entered cache."""
    try:
        await client.delete(session)
    except Exception:
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


async def cleanup(scan_id: str) -> None:
    """Tear down *scan_id*'s containers, internal network, and cache entry."""
    tracked_runtime_path = _RUNTIME_FILES.pop(scan_id, None)
    bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        _mark_runtime_cleaned_up(scan_id, tracked_runtime_path)
        return
    bundle["_cleaned_up"] = True

    runtime_path = bundle.get("_runtime_path") or tracked_runtime_path
    client = bundle["client"]
    gw_holder = bundle.get("_gateway_holder") or {}
    try:
        caido_client = bundle.get("caido_client")
        if caido_client is not None:
            try:
                await caido_client.aclose()
            except Exception:
                logger.debug("cleanup(%s): caido_client.aclose() raised", scan_id, exc_info=True)
        try:
            await client.delete(bundle["session"])
            logger.info("Cleaned up sandbox session for scan %s", scan_id)
        except Exception:
            logger.exception(
                "cleanup(%s): client.delete raised; container may need manual reaping",
                scan_id,
            )
    finally:
        http_clients = bundle.pop("_http_clients", None)
        if isinstance(http_clients, dict):
            for http_client in list(http_clients.values()):
                try:
                    await http_client.aclose()
                except Exception:
                    logger.debug(
                        "cleanup(%s): http_client.aclose() raised", scan_id, exc_info=True
                    )
        gw_state = bundle.get("_gateway_state") or gw_holder.get("state")
        if gw_state is not None:
            try:
                await asyncio.shield(asyncio.to_thread(teardown_gateway_state_sync, gw_state))
            except Exception:
                logger.exception("cleanup(%s): egress sidecar teardown raised", scan_id)

        docker_client = getattr(client, "docker_client", None)
        if docker_client is not None:
            try:
                docker_client.close()
            except Exception:
                logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)

        _mark_runtime_cleaned_up(scan_id, runtime_path)
