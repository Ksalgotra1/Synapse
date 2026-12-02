"""Unit tests for stack-agnostic target intake, mount safety, and git diff scope."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from synapse.runtime.intake import (
    assign_workspace_subdirs,
    check_mountable_dir,
    collect_local_sources,
    generate_run_name,
    infer_target_type,
    resolve_diff_scope_context,
    resolve_workspace_files,
    rewrite_localhost_targets,
    stage_api_specs,
)


def test_infer_target_type_prefers_existing_local_dir_over_github_shorthand(tmp_path: Path) -> None:
    nested = tmp_path / "apps" / "backend"
    nested.mkdir(parents=True)

    kind, details = infer_target_type(str(nested))
    assert kind == "local_code"
    assert details["target_path"] == str(nested.resolve())


def test_infer_target_type_resolves_github_shorthand_when_not_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    kind, details = infer_target_type("tiangolo/fastapi")
    assert kind == "repository"
    assert details["target_repo"] == "https://github.com/tiangolo/fastapi.git"

    kind_ghe, details_ghe = infer_target_type(
        "acme/service", github_server_url="https://git.internal.local"
    )
    assert kind_ghe == "repository"
    assert details_ghe["target_repo"] == "https://git.internal.local/acme/service.git"


def test_infer_target_type_urls_ips_and_specs(tmp_path: Path) -> None:
    assert infer_target_type("git@github.com:org/repo.git") == (
        "repository",
        {"target_repo": "git@github.com:org/repo.git"},
    )
    assert infer_target_type("https://app.example.com:8443/login?next=/") == (
        "web_application",
        {"target_url": "https://app.example.com:8443/login?next=/"},
    )
    assert infer_target_type("127.0.0.1") == ("ip_address", {"target_ip": "127.0.0.1"})

    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Orders", "version": "1.0"},
                "servers": [{"url": "https://api.example.com"}],
                "paths": {},
            }
        ),
        encoding="utf-8",
    )
    kind, details = infer_target_type(str(spec_file))
    assert kind == "api_spec"
    assert details["spec_format"] == "openapi"


def test_check_mountable_dir_blocks_system_home_and_credentials(tmp_path: Path) -> None:
    for bad in (Path("/"), Path("/etc"), Path.home()):
        with pytest.raises(ValueError, match="Refusing to mount"):
            check_mountable_dir(bad)

    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    with pytest.raises(ValueError, match="credentials"):
        check_mountable_dir(ssh_dir)

    project_dir = tmp_path / "my-app"
    project_dir.mkdir()
    check_mountable_dir(project_dir)


def test_assign_workspace_subdirs_collect_and_rewrite_localhost(tmp_path: Path) -> None:
    app1 = tmp_path / "service"
    app2_parent = tmp_path / "other"
    app2_parent.mkdir()
    app2 = app2_parent / "service"
    app1.mkdir()
    app2.mkdir()

    spec = tmp_path / "swagger.yaml"
    spec.write_text("swagger: '2.0'\ninfo:\n  title: Test\n  version: '1'\n", encoding="utf-8")

    targets = [
        {"type": "local_code", "original": str(app1), "details": {"target_path": str(app1)}},
        {"type": "local_code", "original": str(app2), "details": {"target_path": str(app2)}},
        {
            "type": "web_application",
            "original": "http://localhost:8080/api",
            "details": {"target_url": "http://localhost:8080/api"},
        },
        {"type": "api_spec", "original": str(spec), "details": {"target_spec": str(spec)}},
    ]

    assign_workspace_subdirs(targets)
    assert targets[0]["details"]["workspace_subdir"] == "service"
    assert targets[1]["details"]["workspace_subdir"] == "service-2"

    sources = collect_local_sources(targets)
    assert len(sources) == 2
    assert sources[0]["read_only"] is True
    assert sources[0]["protect_metadata"] is False

    pure_code_targets = [
        {
            "type": "local_code",
            "original": str(app1),
            "details": {"target_path": str(app1), "workspace_subdir": "service"},
        },
    ]
    pure_sources = collect_local_sources(pure_code_targets)
    assert pure_sources[0]["read_only"] is False
    assert pure_sources[0]["protect_metadata"] is True

    rewrite_localhost_targets(targets, "host.docker.internal")
    assert targets[2]["details"]["target_url"] == "http://host.docker.internal:8080/api"

    run_name = generate_run_name(targets)
    assert run_name.startswith("service_")

    staged = stage_api_specs(targets, run_name)
    assert staged[0]["workspace_subdir"] == "api-specs"
    assert targets[3]["details"]["workspace_path"] == "/workspace/api-specs/swagger.yaml"


def test_resolve_workspace_files_and_diff_scope_on_git_repo(tmp_path: Path) -> None:
    extra = tmp_path / "notes.txt"
    extra.write_text("hello", encoding="utf-8")
    resolved = resolve_workspace_files([f"{extra}:custom/notes.txt"])
    assert resolved[0]["workspace_path"] == "/workspace/custom/notes.txt"

    with pytest.raises(ValueError, match="must land inside /workspace"):
        resolve_workspace_files([f"{extra}:/etc/passwd"])

    repo = tmp_path / "git-app"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "feat/auth"], check=True, capture_output=True
    )
    (repo / "app.py").write_text("print('v2')\n", encoding="utf-8")
    (repo / "auth.py").write_text("def check(): return True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "feat"], check=True, capture_output=True
    )

    diff_res = resolve_diff_scope_context(
        [{"source_path": str(repo), "workspace_subdir": "git-app"}],
        scope_mode="diff",
        diff_base="main",
        non_interactive=True,
    )
    assert diff_res.active is True
    assert diff_res.metadata["total_analyzable_files"] == 2
    assert "auth.py" in diff_res.instruction_block
    assert "app.py" in diff_res.instruction_block


def test_infer_target_type_preserves_basic_auth_http_url() -> None:
    kind, details = infer_target_type("https://alice:s3cr3t@app.example.com/api")
    assert kind == "web_application"
    assert details["target_url"] == "https://alice:s3cr3t@app.example.com/api"
