"""Unit tests for session_manager bind mounts, extra-file PAX tar, Docker client & Caido handle."""

from __future__ import annotations

import asyncio
import io
import tarfile
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from synapse.runtime.caido_handle import CaidoBootstrapHandle
from synapse.runtime.docker_client import SynapseDockerSandboxClient
from synapse.runtime.session_manager import (
    build_bind_mounts,
    build_extra_file_archive,
)


if TYPE_CHECKING:
    from pathlib import Path


def test_build_bind_mounts_protects_metadata_and_worktree_gitdir(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / ".agents").mkdir()
    (repo / ".codex").mkdir()

    mounts = build_bind_mounts(
        [
            {
                "source_path": str(repo),
                "workspace_subdir": "repo",
                "protect_metadata": True,
                "read_only": False,
            }
        ]
    )
    by_target = {m["target"]: m for m in mounts}
    assert by_target["/workspace/repo"]["read_only"] is False
    assert by_target["/workspace/repo/.git"]["read_only"] is True
    assert by_target["/workspace/repo/.agents"]["read_only"] is True
    assert by_target["/workspace/repo/.codex"]["read_only"] is True

    worktree = tmp_path / "wt"
    worktree.mkdir()
    actual_git = worktree / ".real-git"
    actual_git.mkdir()
    (worktree / ".git").write_text("gitdir: ./.real-git\n", encoding="utf-8")

    wt_mounts = build_bind_mounts(
        [
            {
                "source_path": str(worktree),
                "workspace_subdir": "wt",
                "protect_metadata": True,
                "read_only": False,
            }
        ]
    )
    wt_targets = {m["target"]: m for m in wt_mounts}
    assert wt_targets["/workspace/wt/.git"]["read_only"] is True
    assert wt_targets["/workspace/wt/.real-git"]["read_only"] is True


def test_build_extra_file_archive_validates_paths_and_collisions(tmp_path: Path) -> None:
    local = tmp_path / "app"
    local.mkdir()
    archive_bytes = build_extra_file_archive(
        [
            {"workspace_path": "/etc/passwd", "content": "bad"},
            {"workspace_path": "/workspace/../escape", "content": "bad"},
            {"workspace_path": "/workspace/app/override.txt", "content": "collide"},
            {"workspace_path": "/workspace/notes\nbad.txt", "content": "bad-ctrl"},
            {"workspace_path": "/workspace/extra/spec.json", "content": '{"ok":1}'},
        ],
        local_sources=[{"workspace_subdir": "app", "source_path": str(local)}],
    )
    assert archive_bytes is not None
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as tf:
        names = tf.getnames()
        assert names == ["extra/spec.json"]
        member = tf.extractfile("extra/spec.json")
        assert member is not None
        assert member.read() == b'{"ok":1}'


class _FakeContainers:
    def __init__(self) -> None:
        self.created_kwargs: dict | None = None

    def create(self, **kwargs):
        self.created_kwargs = kwargs
        return SimpleNamespace(id="cid-123", short_id="cid-123")


class _FakeImages:
    def get(self, image: str):
        return SimpleNamespace(id="img-1", tags=[image])


class _FakeDocker:
    def __init__(self) -> None:
        self.containers = _FakeContainers()
        self.images = _FakeImages()
        self.api = SimpleNamespace(
            create_endpoint_config=lambda aliases: {"Aliases": list(aliases)},
        )


async def test_synapse_docker_sandbox_client_preserves_entrypoint_and_caps(
    monkeypatch,
) -> None:
    fake_docker = _FakeDocker()
    client = SynapseDockerSandboxClient(fake_docker)
    client.synapse_bind_mounts = [
        {"source": "/tmp/a/.git", "target": "/workspace/a/.git", "read_only": True},
        {"source": "/tmp/a", "target": "/workspace/a", "read_only": False},
    ]

    monkeypatch.setenv("SYNAPSE_RUN_ID", "run-42")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-never-in-container")
    container = await client._create_container(
        "synapse-sandbox:latest",
        exposed_ports=(48080,),
    )
    assert container.id == "cid-123"
    kwargs = fake_docker.containers.created_kwargs
    assert kwargs is not None
    assert "entrypoint" not in kwargs
    assert kwargs["command"] == ["tail", "-f", "/dev/null"]
    assert kwargs["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in kwargs["security_opt"]
    assert kwargs["pids_limit"] == 2048
    assert kwargs["shm_size"] == "512m"
    assert kwargs["extra_hosts"]["host.docker.internal"] == "host-gateway"
    assert kwargs["labels"]["synapse-run-id"] == "run-42"
    assert kwargs["log_config"].config["max-size"] == "50m"
    targets = [m["Target"] for m in kwargs["mounts"]]
    assert targets == ["/workspace/a", "/workspace/a/.git"]

    # Explicit open mode + raw sockets opt-in enables NET_ADMIN / NET_RAW.
    open_client = SynapseDockerSandboxClient(fake_docker)
    open_client.synapse_network_policy = "open"
    open_client.synapse_enable_raw_sockets = True
    await open_client._create_container("synapse-sandbox:latest", exposed_ports=(48080,))
    open_kwargs = fake_docker.containers.created_kwargs
    assert open_kwargs is not None
    assert "NET_ADMIN" in open_kwargs["cap_add"]
    assert "NET_RAW" in open_kwargs["cap_add"]

    # Internal network mode omits host ports and passes top-level endpoint aliases.
    int_client = SynapseDockerSandboxClient(fake_docker)
    int_client.synapse_internal_network = "synapse-int-1"
    int_client.synapse_network_aliases = ["synapse-kali"]
    await int_client._create_container("synapse-sandbox:latest", exposed_ports=(48080,))
    int_kwargs = fake_docker.containers.created_kwargs
    assert int_kwargs is not None
    assert "ports" not in int_kwargs
    assert int_kwargs["network"] == "synapse-int-1"
    assert int_kwargs["networking_config"] == {"synapse-int-1": {"Aliases": ["synapse-kali"]}}


async def test_caido_bootstrap_handle_shield_and_close() -> None:
    closed = False

    class _FakeClient:
        async def aclose(self) -> None:
            nonlocal closed
            closed = True

    fake = _FakeClient()

    async def _boot():
        await asyncio.sleep(0.01)
        return fake

    handle = CaidoBootstrapHandle(asyncio.create_task(_boot()))
    assert handle.peek() is None
    got = await handle.get()
    assert got is fake
    assert handle.peek() is fake
    await handle.aclose()
    assert closed is True


async def test_open_mode_still_drops_caps_and_deferred_runtime_updates(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    import json

    from synapse.config.settings import RuntimeSettings, Settings
    from synapse.runtime import session_manager
    from synapse.runtime.session_manager import _build_container_env_map

    class _FakeImages:
        def get(self, _image: str) -> object:
            return object()

    class _FakeContainers:
        def __init__(self) -> None:
            self.created_kwargs: dict[str, Any] | None = None

        def create(self, **kwargs: Any) -> Any:
            self.created_kwargs = kwargs
            return SimpleNamespace(id="cid-open", start=lambda: None, attrs={})

    fake_docker = SimpleNamespace(
        images=_FakeImages(),
        containers=_FakeContainers(),
        api=SimpleNamespace(create_endpoint_config=lambda **_kw: {}),
        close=lambda: None,
    )
    open_client = SynapseDockerSandboxClient(fake_docker)
    open_client.synapse_network_policy = "open"
    open_client.synapse_enable_raw_sockets = False
    await open_client._create_container("synapse-sandbox:latest", exposed_ports=(48080,))
    open_kwargs = fake_docker.containers.created_kwargs
    assert open_kwargs is not None
    assert open_kwargs["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in open_kwargs["security_opt"]
    assert open_kwargs["pids_limit"] == 2048
    assert open_kwargs["shm_size"] == "512m"

    raw_client = SynapseDockerSandboxClient(fake_docker)
    raw_client.synapse_network_policy = "scoped"
    raw_client.synapse_enable_raw_sockets = True
    await raw_client._create_container("synapse-sandbox:latest", exposed_ports=(48080,))
    raw_kwargs = fake_docker.containers.created_kwargs
    assert raw_kwargs is not None
    assert raw_kwargs["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in raw_kwargs["security_opt"]
    assert raw_kwargs["pids_limit"] == 2048
    assert raw_kwargs["shm_size"] == "512m"
    assert raw_kwargs["cap_add"] == ["NET_ADMIN", "NET_RAW"]

    cfg = Settings(runtime=RuntimeSettings(exclude_paths=["/admin"], max_rps=3.5))
    env_map = _build_container_env_map(container_caido_url="http://127.0.0.1:48080", cfg=cfg)
    assert env_map["HOME"] == "/home/pentester"
    assert "SYNAPSE_HOST_UID" not in env_map
    assert env_map["SYNAPSE_EXCLUDED_PATHS_JSON"] == '["/admin"]'
    assert env_map["SYNAPSE_MAX_RPS"] == "3.5"

    # Deferred bring_up updates state/runtime.json from starting -> active with container_id.
    scan_id = "defer-rt-test"
    run_dir = tmp_path / "run_def"
    def _copy_state(*, update: dict[str, Any]) -> Any:
        merged = {"container_id": "cid-def", "manifest": None}
        merged.update(update)
        return SimpleNamespace(**merged)

    fake_session = SimpleNamespace(
        state=SimpleNamespace(container_id="cid-def", manifest=None, model_copy=_copy_state),
        resolve_exposed_port=lambda _p: asyncio.sleep(
            0, result=SimpleNamespace(tls=False, host="127.0.0.1", port=48080)
        ),
    )

    async def _fake_bring_up(**_kw: Any) -> tuple[Any, Any]:
        return SimpleNamespace(delete=lambda _s: asyncio.sleep(0)), fake_session

    monkeypatch.setattr(session_manager, "_bring_up_sandbox_session", _fake_bring_up)
    monkeypatch.setattr(
        session_manager,
        "bootstrap_caido",
        lambda *_a, **_kw: asyncio.sleep(
            0, result=SimpleNamespace(aclose=lambda: asyncio.sleep(0))
        ),
    )
    bundle = await session_manager.create_or_reuse(
        scan_id,
        image="synapse-sandbox:latest",
        local_sources=[],
        defer=True,
        run_dir=run_dir,
        settings=cfg,
    )
    try:
        await bundle["caido_client"].get()
        rt_doc = json.loads((run_dir / "state" / "runtime.json").read_text(encoding="utf-8"))
        assert rt_doc["status"] == "active"
        assert rt_doc["container_id"] == "cid-def"
    finally:
        await session_manager.cleanup(scan_id)


async def test_target_local_extra_host_and_caido_upstream_denylist() -> None:
    from synapse.runtime.caido_bootstrap import configure_caido_upstream_proxy
    from synapse.runtime.docker_client import SynapseDockerSandboxClient

    dummy_docker = SimpleNamespace(api=None)
    bridge_client = SynapseDockerSandboxClient(docker_client=dummy_docker)  # type: ignore[arg-type]
    bridge_kwargs: dict[str, Any] = {}
    bridge_client._apply_security_and_network(bridge_kwargs)
    assert bridge_kwargs["extra_hosts"]["target.local"] == "127.0.0.1"
    assert bridge_kwargs["extra_hosts"]["host.docker.internal"] == "host-gateway"

    internal_client = SynapseDockerSandboxClient(docker_client=dummy_docker)  # type: ignore[arg-type]
    internal_client.synapse_internal_network = "synapse-net-1"
    internal_kwargs: dict[str, Any] = {}
    internal_client._apply_security_and_network(internal_kwargs)
    assert internal_kwargs["extra_hosts"]["target.local"] == "127.0.0.1"

    captured_vars: dict[str, Any] = {}

    class _FakeGraphQL:
        async def mutation(self, _doc: str, variables: dict[str, Any]) -> dict[str, Any]:
            captured_vars.update(variables)
            return {"createUpstreamProxyHttp": {"proxy": {"id": "p-1"}}}

    proxy_id = await configure_caido_upstream_proxy(
        SimpleNamespace(graphql=_FakeGraphQL()),  # type: ignore[arg-type]
        proxy_host="synapse-egress",
        proxy_port=3128,
    )
    assert proxy_id == "p-1"
    assert "target.local" in captured_vars["input"]["denylist"]


def test_deferred_session_supports_pty_and_dotless_docker_denylist() -> None:
    from agents.sandbox.manifest import Manifest

    from synapse.config import load_settings
    from synapse.runtime.deferred_session import DeferredSandboxSession
    from synapse.runtime.session_manager import _extract_dotless_target_hosts

    deferred = DeferredSandboxSession(
        bring_up=None,  # type: ignore[arg-type]
        manifest=Manifest(),
        expected_supports_pty=True,
    )
    assert deferred.supports_pty() is True

    cfg = load_settings().model_copy(
        update={
            "runtime": load_settings().runtime.model_copy(update={"docker_network": "corp-net"})
        }
    )
    hosts = _extract_dotless_target_hosts(
        cfg,
        [{"details": {"target_url": "http://api:8080/v1"}}, {"original": "https://example.com"}],
    )
    assert hosts == ["api"]
