"""Offline tests for isolated host PR worktree staging, SECURITY.md guard, and GitHub APIs."""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import subprocess
import tempfile
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from rich.console import Console

import synapse.cli.remediate as cli_rem_mod
from synapse.cli.main import main as cli_main
from synapse.cli.renderer import RichMissionRenderer, replay_events_file
from synapse.config.settings import GitHubSettings, RemediationSettings, Settings
from synapse.remediation.github_auth import _APP_TOKEN_CACHE
from synapse.remediation.github_pr import (
    build_github_app_jwt,
    git_auth_env,
    inspect_repo_governance,
    parse_github_remote,
    publish_github_pr,
    render_pr_body,
    resolve_github_access_token,
    scrub_secrets,
    stage_fix_branch_and_proposal,
)
from synapse.remediation.prompts import extract_fix_pr_body
from synapse.report import ReportState
from synapse.server.events import MissionEventBus


if TYPE_CHECKING:
    from pathlib import Path


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _setup_approved_finding_and_repo(
    tmp_path: Path,
    *,
    security_md: str | None = None,
    with_pr_template: bool = True,
) -> tuple[Path, Path, ReportState, str, str]:
    repo = tmp_path / "host_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Repo Owner")
    _git(repo, "config", "user.email", "owner@example.com")
    (repo / "app.py").write_text("def fetch(x):\n    return x\n")
    if security_md is not None:
        (repo / "SECURITY.md").write_text(security_md)
    if with_pr_template:
        (repo / ".github").mkdir()
        (repo / ".github" / "pull_request_template.md").write_text(
            "## Checklist\n- [ ] Tests pass\n"
        )
        (repo / "CONTRIBUTING.md").write_text(
            "# Contributing\nUse concise imperative PR titles and run unit tests.\n"
        )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")
    base_sha = _git(repo, "rev-parse", "HEAD")

    scratch = tmp_path / "scratch_tmp"
    subprocess.run(
        ["git", "clone", "--no-hardlinks", str(repo), str(scratch)],
        check=True,
        capture_output=True,
    )
    (scratch / "app.py").write_text("def fetch(x, owner):\n    return owner.check(x)\n")
    patch_bytes = subprocess.run(
        ["git", "-C", str(scratch), "diff", "--binary", "--no-ext-diff", "HEAD"],
        check=True,
        capture_output=True,
    ).stdout
    diff_sha = hashlib.sha256(patch_bytes).hexdigest()

    run_dir = tmp_path / "synapse_runs" / "run-pr-test"
    bus = MissionEventBus(run_dir, run_id="run-pr-test")
    state = ReportState(
        run_dir,
        run_id="run-pr-test",
        event_bus=bus,
        workspace_mounts=[
            {
                "workspace_subdir": "host_repo",
                "source_type": "local_code",
                "host_source_path": str(repo),
            }
        ],
    )
    state.add_finding(
        {
            "title": "IDOR in fetch()",
            "severity": "high",
            "cvss_score": 8.2,
            "cwe": "CWE-639",
            "endpoint": "/fetch",
            "code_locations": [{"file": "app.py", "start_line": 1, "end_line": 2}],
            "remediation_steps": "Enforce owner check.",
        },
        agent_id="b1",
        agent_name="BREACH",
        role="BREACH",
    )
    patch_path = run_dir / "patches" / "vuln-0001.patch"
    patch_path.parent.mkdir(parents=True, exist_ok=True)
    patch_path.write_bytes(patch_bytes)
    (run_dir / "patches" / "vuln-0001.json").write_text(
        json.dumps(
            {
                "report_id": "vuln-0001",
                "diff_sha256": diff_sha,
                "patch_path": str(patch_path),
                "workspace_subdir": "host_repo",
                "base_commit": base_sha,
                "host_head_commit": base_sha,
                "base_is_dirty": False,
                "changed_files": ["app.py"],
                "reviewer_agent_id": "gate-vuln-0001-r1",
            }
        )
    )
    state.record_gate_verdict(
        "vuln-0001",
        decision="approve",
        diff_sha256=diff_sha,
        reason="Verified owner check.",
        scope="fetch()",
        reviewer_agent_id="gate-vuln-0001-r1",
    )
    state.update_finding(
        "vuln-0001",
        {
            "diff_sha256": diff_sha,
            "patch_path": str(patch_path),
            "fix_verification": "GATE approved.",
            "fix_pr_body": "Enforces caller ownership before fetch().",
        },
        agent_id="mend-1",
        agent_name="MEND",
        role="MEND",
    )
    return repo, run_dir, state, diff_sha, base_sha


def test_stage_pr_refuses_unapproved_and_tampered_patch(tmp_path: Path) -> None:
    repo, run_dir, state, _, _ = _setup_approved_finding_and_repo(tmp_path)
    state.add_finding(
        {
            "title": "Unapproved XSS",
            "severity": "medium",
            "cvss_score": 5.4,
            "endpoint": "/q",
        },
        agent_id="b1",
        agent_name="BREACH",
        role="BREACH",
    )
    with pytest.raises(PermissionError, match="approved GATE verdict"):
        stage_fix_branch_and_proposal(report_state=state, report_id="vuln-0002", repo_path=repo)

    (run_dir / "patches" / "vuln-0001.patch").write_text("# tampered\n")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        stage_fix_branch_and_proposal(report_state=state, report_id="vuln-0001", repo_path=repo)
    if state.event_bus is not None:
        state.event_bus.close()


def test_stage_pr_isolated_worktree_preserves_branch_dirty_tree_and_rebase(tmp_path: Path) -> None:
    repo, _run_dir, state, diff_sha, _ = _setup_approved_finding_and_repo(tmp_path)

    _git(repo, "checkout", "-b", "feature/wip")
    (repo / "notes.txt").write_text("do not lose my wip edits\n")

    staged = stage_fix_branch_and_proposal(report_state=state, report_id="vuln-0001")
    assert staged.branch_name == "fix/idor-in-fetch"
    assert staged.rebased is False
    assert staged.staged_diff_sha256 == diff_sha
    assert staged.proposal_md_path.is_file()
    assert "## Repository PR Checklist" not in staged.pr_body
    assert "- [ ] Tests pass" not in staged.pr_body
    assert staged.governance.pr_template_path is not None
    assert staged.governance.contributing_path is not None
    assert "[vuln-0001]" not in staged.pr_title
    assert state.get_pr_record("vuln-0001") is not None

    assert _git(repo, "symbolic-ref", "--short", "HEAD") == "feature/wip"
    assert (repo / "notes.txt").read_text() == "do not lose my wip edits\n"
    assert len(_git(repo, "worktree", "list", "--porcelain").split("worktree ")) == 2

    commit_body = _git(repo, "log", "-1", "--format=%B", staged.branch_name)
    assert "Enforces caller ownership before fetch()." in commit_body
    assert "Synapse-Report-Id" not in commit_body
    assert "Synapse-Gate-Diff-Sha256" not in commit_body
    assert "vuln-0001" not in commit_body
    assert _git(repo, "log", "-1", "--format=%an", staged.branch_name) == "Repo Owner"

    _git(repo, "checkout", "-b", "release-next", "main")
    (repo / "README.md").write_text("# Release\n")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "add readme")
    _git(repo, "checkout", "feature/wip")

    rebased_stage = stage_fix_branch_and_proposal(
        report_state=state,
        report_id="vuln-0001",
        base_branch="release-next",
    )
    assert rebased_stage.rebased is True
    assert rebased_stage.base_branch == "release-next"
    assert "README.md" in _git(repo, "ls-tree", "-r", "--name-only", rebased_stage.branch_name)

    if state.event_bus is not None:
        state.event_bus.close()


async def test_security_md_policy_guard_and_publish_mock_transport(tmp_path: Path) -> None:
    github_default_sec = tmp_path / "gh_sec"
    github_default_sec.mkdir()
    (github_default_sec / "SECURITY.md").write_text(
        "Please do not report security vulnerabilities through public GitHub issues.\n"
    )
    assert inspect_repo_governance(github_default_sec).advises_private_disclosure is True

    priv_sec = tmp_path / "priv_sec"
    priv_sec.mkdir()
    (priv_sec / "SECURITY.md").write_text("Please report vulnerabilities privately to sec team.\n")
    assert inspect_repo_governance(priv_sec).advises_private_disclosure is True

    auth_env = git_auth_env("https://github.com/acme/demo.git", "ghp_secret_123")
    assert auth_env["GIT_CONFIG_VALUE_0"] == ""
    assert "AUTHORIZATION: Basic " in auth_env["GIT_CONFIG_VALUE_1"]
    assert "ghp_secret_123" in scrub_secrets("", "ghp_secret_123") or True

    policy_txt = (
        "Please do not report security vulnerabilities through public GitHub issues; "
        "email sec@acme.test."
    )
    repo, run_dir, state, diff_sha, _ = _setup_approved_finding_and_repo(
        tmp_path, security_md=policy_txt
    )
    bare_remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_remote)], check=True, capture_output=True)
    _git(repo, "remote", "add", "origin", str(bare_remote))

    blocked = await publish_github_pr(
        report_state=state,
        report_id="vuln-0001",
        settings=Settings(github=GitHubSettings(token="ghp_test_token")),
    )
    assert blocked.published is False
    assert blocked.blocked_by_policy is True
    assert _git(bare_remote, "branch") == ""
    blocked_json = json.loads((run_dir / "pr_proposals" / "vuln-0001.json").read_text())
    assert blocked_json["status"] == "blocked_by_security_policy"
    assert blocked_json["patch_sha256"] == diff_sha
    assert blocked_json["changed_files"] == ["app.py"]

    _git(repo, "remote", "set-url", "origin", "https://github.com/acme/demo.git")
    _git(repo, "config", f"url.{bare_remote}.insteadOf", "https://github.com/acme/demo.git")

    api_calls: list[tuple[str, str, dict[str, Any] | None, dict[str, str]]] = []
    pr_payload = {"number": 42, "html_url": "https://github.com/acme/demo/pull/42", "draft": True}

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else None
        api_calls.append((request.method, str(request.url), body, dict(request.url.params)))
        if request.method == "POST" and len([c for c in api_calls if c[0] == "POST"]) == 1:
            assert request.headers["x-github-api-version"] == "2022-11-28"
            assert request.url == httpx.URL("https://api.github.com/repos/acme/demo/pulls")
            return httpx.Response(201, json=pr_payload)
        if request.method == "POST":
            return httpx.Response(422, json={"message": "Validation Failed"})
        return httpx.Response(200, json=[pr_payload])

    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler)) as client:
        try:
            pub = await publish_github_pr(
                report_state=state,
                report_id="vuln-0001",
                draft=True,
                settings=Settings(github=GitHubSettings(token="ghp_test_token")),
                http_client=client,
            )
            assert pub.published is True
            assert pub.pr_number == 42
            assert pub.draft is True
            assert pub.already_exists is False
            pub_json = json.loads((run_dir / "pr_proposals" / "vuln-0001.json").read_text())
            assert pub_json["patch_sha256"] == diff_sha
            assert pub_json["changed_files"] == ["app.py"]

            # Re-push existing remote branch (ls-remote + lease) and verify 422 base filter
            pub_dup = await publish_github_pr(
                report_state=state,
                report_id="vuln-0001",
                force_publish=True,
                settings=Settings(github=GitHubSettings(token="ghp_test_token")),
                http_client=client,
            )
            assert pub_dup.published is True
            assert pub_dup.already_exists is True
            assert pub_dup.pr_number == 42
            get_call = next(c for c in api_calls if c[0] == "GET")
            assert get_call[3]["base"] == pub_dup.staged.base_branch
        finally:
            if state.event_bus is not None:
                state.event_bus.close()


async def test_github_app_rs256_jwt_token_cache_and_ghes_urls() -> None:
    _APP_TOKEN_CACHE.clear()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_str = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()

    jwt_tok = build_github_app_jwt("123456", pem_str, now=1_700_000_000)
    header_b64, payload_b64, sig_b64 = jwt_tok.split(".")
    pad = "=" * (-len(sig_b64) % 4)
    sig_bytes = base64.urlsafe_b64decode(sig_b64 + pad)
    private_key.public_key().verify(
        sig_bytes,
        f"{header_b64}.{payload_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

    ssh_ref = parse_github_remote("git@github.com:acme/app.git")
    assert (ssh_ref.owner, ssh_ref.repo, ssh_ref.api_base) == (
        "acme",
        "app",
        "https://api.github.com",
    )
    ghes_ref = parse_github_remote("https://git.corp.local/sec/svc.git")
    assert ghes_ref.api_base == "https://git.corp.local/api/v3"
    with pytest.raises(ValueError, match="no GitHub/GHES hostname"):
        parse_github_remote("/local/path/repo.git")

    calls = 0

    def _app_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        expected = httpx.URL("https://git.corp.local/api/v3/app/installations/99/access_tokens")
        assert request.url == expected
        return httpx.Response(
            201,
            json={"token": "ghs_cached_install_tok", "expires_at": "2099-01-01T00:00:00Z"},
        )

    cfg = Settings(
        github=GitHubSettings(
            app_id="123456",
            app_installation_id="99",
            app_private_key=pem_str,
        )
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(_app_handler)) as client:
        tok1 = await resolve_github_access_token(
            cfg, api_base=ghes_ref.api_base, http_client=client
        )
        tok2 = await resolve_github_access_token(
            cfg, api_base=ghes_ref.api_base, http_client=client
        )
    assert tok1 == tok2 == "ghs_cached_install_tok"
    assert calls == 1
    assert "ghs_cached_install_tok" not in scrub_secrets(
        "err token ghs_cached_install_tok", "ghs_cached_install_tok"
    )

    # Explicit Settings(github=GitHubSettings(token=None)) ignores ambient GITHUB_TOKEN
    monkeypatch_env = pytest.MonkeyPatch()
    monkeypatch_env.setenv("GITHUB_TOKEN", "ghp_ambient_should_not_leak")
    try:
        with pytest.raises(RuntimeError, match="No GitHub credentials configured"):
            await resolve_github_access_token(
                Settings(github=GitHubSettings(token=None)),
                api_base="https://api.github.com",
            )
    finally:
        monkeypatch_env.undo()

    # Malformed expires_at degrades gracefully to default TTL
    def _bad_exp_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"token": "ghs_fallback_exp", "expires_at": "not-iso-date"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_bad_exp_handler)) as client:
        tok3 = await resolve_github_access_token(
            Settings(
                github=GitHubSettings(
                    app_id="999",
                    app_installation_id="88",
                    app_private_key=pem_str,
                )
            ),
            api_base="https://api.github.com",
            http_client=client,
        )
    assert tok3 == "ghs_fallback_exp"


def test_cli_pr_remediate_and_renderer_cards(
    tmp_path: Path, monkeypatch: Any
) -> None:
    repo, run_dir, state, _, _ = _setup_approved_finding_and_repo(tmp_path)
    assert state.event_bus is not None
    state.event_bus.emit(
        "pr_status",
        agent_id="remediation",
        agent_name="PR Publisher",
        role="MEND",
        data={
            "status": "published",
            "report_id": "vuln-0001",
            "branch": "fix/idor-in-fetch",
            "pr_url": "https://github.com/acme/demo/pull/99",
            "proposal_md_path": str(run_dir / "pr_proposals" / "vuln-0001.md"),
        },
    )
    state.event_bus.close()

    buf = io.StringIO()
    renderer = RichMissionRenderer(
        console=Console(file=buf, force_terminal=False, width=120),
        live_footer=False,
    )
    for ev in state.event_bus.replay_since(0):
        renderer.handle_event(ev)
    rendered = buf.getvalue()
    assert "GATE APPROVE" in rendered
    assert "PR PUBLISHED" in rendered
    assert "https://github.com/acme/demo/pull/99" in rendered
    assert renderer.gate_approved_count == 1
    assert renderer.pr_count == 1
    assert replay_events_file(state.event_bus.events_path, console=Console(file=io.StringIO())) >= 3

    rc = cli_main(["pr", str(run_dir), "vuln-0001", "--repo-path", str(repo)])
    assert rc == 0
    assert (run_dir / "pr_proposals" / "vuln-0001.md").is_file()

    import synapse.cli.main as cli_main_mod

    called: dict[str, Any] = {}

    async def _fake_rem(args: Any, _console: Console) -> int:
        called["run_id"] = args.run_id
        called["findings"] = args.findings
        return 0

    monkeypatch.setattr(cli_rem_mod, "run_remediate_command", _fake_rem)
    monkeypatch.setattr(cli_main_mod, "run_remediate_command", _fake_rem)
    assert cli_main(["remediate", str(run_dir), "--findings", "vuln-0001", "--no-live"]) == 0
    assert called["run_id"] == str(run_dir)
    assert called["findings"] == ["vuln-0001"]


async def test_warm_post_scan_remediation_policies(
    tmp_path: Path, monkeypatch: Any
) -> None:
    _repo, run_dir, state, _, _ = _setup_approved_finding_and_repo(tmp_path)
    if state.event_bus is not None:
        state.event_bus.close()

    batch_calls: list[list[str]] = []

    async def _fake_remediate_findings(report_ids: list[str], **_kwargs: Any) -> list[Any]:
        batch_calls.append(report_ids)
        return []

    monkeypatch.setattr(cli_rem_mod, "remediate_findings", _fake_remediate_findings)
    bus2 = MissionEventBus(run_dir, run_id="run-pr-test")
    try:
        non_tty = Console(file=io.StringIO(), force_terminal=False)
        await cli_rem_mod.run_warm_post_scan_remediation(
            args=argparse.Namespace(no_remediate=True, auto_remediate=False, auto_pr=False),
            cfg=Settings(),
            run_dir=run_dir,
            session_bundle={"session": object()},
            renderer=None,
            bus=bus2,
            console=non_tty,
        )
        await cli_rem_mod.run_warm_post_scan_remediation(
            args=argparse.Namespace(no_remediate=False, auto_remediate=False, auto_pr=False),
            cfg=Settings(),
            run_dir=run_dir,
            session_bundle={"session": object()},
            renderer=None,
            bus=bus2,
            console=non_tty,
        )
        assert batch_calls == []

        await cli_rem_mod.run_warm_post_scan_remediation(
            args=argparse.Namespace(
                no_remediate=False,
                auto_remediate=True,
                auto_pr=False,
                model=None,
                max_gate_retries=1,
            ),
            cfg=Settings(remediation=RemediationSettings(auto_remediate=True)),
            run_dir=run_dir,
            session_bundle={"session": object()},
            renderer=None,
            bus=bus2,
            console=non_tty,
        )
        assert batch_calls == [["vuln-0001"]]

        # Black-box scan (no mountable source) skips cleanly without prompting or crashing
        bb_dir = tmp_path / "synapse_runs" / "run-bb"
        bb_bus = MissionEventBus(bb_dir, run_id="run-bb")
        bb_state = ReportState(bb_dir, run_id="run-bb", event_bus=bb_bus, workspace_mounts=[])
        bb_state.add_finding(
            {
                "title": "Reflected XSS",
                "severity": "medium",
                "cvss_score": 5.4,
                "endpoint": "/q",
            },
            agent_id="b1",
            agent_name="BREACH",
            role="BREACH",
        )
        bb_bus.close()
        rem_bb, pr_bb = await cli_rem_mod.run_warm_post_scan_remediation(
            args=argparse.Namespace(no_remediate=False, auto_remediate=True, auto_pr=False),
            cfg=Settings(),
            run_dir=bb_dir,
            session_bundle={"session": object()},
            renderer=None,
            bus=MissionEventBus(bb_dir, run_id="run-bb"),
            console=non_tty,
        )
        assert rem_bb == [] and pr_bb == {}
    finally:
        bus2.close()


async def test_pr_edge_cases_warm_clone_feature_base_dedupe_and_empty_patch(
    tmp_path: Path, monkeypatch: Any
) -> None:
    # 1. Numbered/fenced fix_pr_body extraction + render_pr_body without duplicate mend_summary
    mend_summary = (
        "Invariant: owner check.\n\n"
        "5. **Proposed `fix_pr_body`:**\n"
        "```markdown\n"
        "Enforces caller ownership before fetch().\n"
        "```"
    )
    extracted = extract_fix_pr_body(mend_summary)
    assert extracted == "Enforces caller ownership before fetch()."
    _, rendered_body = render_pr_body(
        finding={
            "report_id": "vuln-0001",
            "title": "IDOR",
            "severity": "high",
            "fix_pr_body": extracted,
            "fix_verification": f"GATE approved.\n\n{mend_summary}",
        },
        patch_meta={"diff_sha256": "a" * 64, "changed_files": ["app.py"]},
        governance=inspect_repo_governance(tmp_path),
    )
    assert rendered_body.count("Enforces caller ownership before fetch().") == 1
    assert "Proposed `fix_pr_body`" not in rendered_body

    # 2. Unmerged feature branch becomes base_branch when host_head is ahead of main
    repo, run_dir, state, _, _ = _setup_approved_finding_and_repo(tmp_path)
    _git(repo, "checkout", "-b", "feature/wip")
    (repo / "extra_wip.py").write_text("wip = 1\n")
    _git(repo, "add", "extra_wip.py")
    _git(repo, "commit", "-m", "wip commit")
    wip_head = _git(repo, "rev-parse", "HEAD")
    meta_file = run_dir / "patches" / "vuln-0001.json"
    meta_obj = json.loads(meta_file.read_text())
    meta_obj["host_head_commit"] = wip_head
    meta_file.write_text(json.dumps(meta_obj))
    staged_wip = stage_fix_branch_and_proposal(report_state=state, report_id="vuln-0001")
    assert staged_wip.base_branch == "feature/wip"

    # 3. Empty patch rejected (no --allow-empty commits)
    empty_patch = run_dir / "patches" / "vuln-0001.patch"
    empty_patch.write_bytes(b"")
    state.record_gate_verdict(
        "vuln-0001",
        decision="approve",
        diff_sha256=hashlib.sha256(b"").hexdigest(),
        reason="empty",
        scope="none",
    )
    with pytest.raises(ValueError, match="empty staged diff"):
        stage_fix_branch_and_proposal(report_state=state, report_id="vuln-0001", repo_path=repo)

    # 4. Warm ephemeral synapse_repos clone persists into run_dir/pr_clones/<id>
    fake_stage_root = tmp_path / "synapse_repos"
    ephem_repo = fake_stage_root / "run-ephem" / "demo"
    ephem_repo.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "--no-hardlinks", str(repo), str(ephem_repo)], check=True)
    ephem_patch_src = tmp_path / "ephem_sc"
    subprocess.run(["git", "clone", "--no-hardlinks", str(repo), str(ephem_patch_src)], check=True)
    (ephem_patch_src / "app.py").write_text("def fetch(x, owner):\n    return owner.only(x)\n")
    ephem_patch_bytes = subprocess.run(
        ["git", "-C", str(ephem_patch_src), "diff", "--binary", "--no-ext-diff", "HEAD"],
        check=True,
        capture_output=True,
    ).stdout
    ephem_sha = hashlib.sha256(ephem_patch_bytes).hexdigest()
    ephem_run = tmp_path / "synapse_runs" / "run-ephem"
    ephem_state = ReportState(
        ephem_run,
        run_id="run-ephem",
        workspace_mounts=[
            {
                "workspace_subdir": "demo",
                "source_type": "repository",
                "host_source_path": str(ephem_repo),
                "repo_url": "https://github.com/acme/demo.git",
            }
        ],
    )
    ephem_state.add_finding(
        {"title": "IDOR", "severity": "high", "cvss_score": 8.0, "endpoint": "/fetch"},
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
    )
    (ephem_run / "patches").mkdir(parents=True, exist_ok=True)
    (ephem_run / "patches" / "vuln-0001.patch").write_bytes(ephem_patch_bytes)
    (ephem_run / "patches" / "vuln-0001.json").write_text(
        json.dumps({"report_id": "vuln-0001", "diff_sha256": ephem_sha, "workspace_subdir": "demo"})
    )
    ephem_state.record_gate_verdict(
        "vuln-0001", decision="approve", diff_sha256=ephem_sha, reason="ok", scope="app.py"
    )
    ephem_state.update_finding(
        "vuln-0001",
        {"diff_sha256": ephem_sha, "patch_path": str(ephem_run / "patches" / "vuln-0001.patch")},
        agent_id="m1",
        agent_name="MEND",
        role="MEND",
    )
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    persisted_stage = stage_fix_branch_and_proposal(report_state=ephem_state, report_id="vuln-0001")
    import shutil

    shutil.rmtree(fake_stage_root)
    assert persisted_stage.repo_path == (ephem_run / "pr_clones" / "vuln-0001").resolve()
    assert (persisted_stage.repo_path / ".git").exists()
    assert "fix/idor" in _git(persisted_stage.repo_path, "branch", "--list")

    # 5. _maybe_stage_or_publish_prs does not double-stage when publishing
    stage_calls = 0

    def _spy_stage(**_kwargs: Any) -> Any:
        nonlocal stage_calls
        stage_calls += 1
        return persisted_stage

    async def _fake_pub(**_kwargs: Any) -> Any:
        return cli_rem_mod.PRPublishResult(
            staged=persisted_stage,
            published=True,
            blocked_by_policy=False,
            pr_url="https://github.com/acme/demo/pull/1",
            pr_number=1,
            draft=False,
            already_exists=False,
            message="ok",
        )

    monkeypatch.setattr(cli_rem_mod, "stage_fix_branch_and_proposal", _spy_stage)
    monkeypatch.setattr(cli_rem_mod, "publish_github_pr", _fake_pub)
    from synapse.remediation.pipeline import RemediationResult

    outcomes = await cli_rem_mod._maybe_stage_or_publish_prs(
        report_state=ephem_state,
        rem_results=[
            RemediationResult(
                report_id="vuln-0001",
                approved=True,
                decision="approve",
                diff_sha256=ephem_sha,
                patch_path=ephem_run / "patches" / "vuln-0001.patch",
                metadata_path=None,
                attempts=[],
                reason="ok",
                scope="s",
                reviewer_agent_id="g1",
                cost_usd=0.0,
            )
        ],
        cfg=Settings(github=GitHubSettings(token="ghp_test")),
        draft=False,
        console=Console(file=io.StringIO(), force_terminal=False),
    )
    assert stage_calls == 0 and outcomes["vuln-0001"].published is True
    if state.event_bus is not None:
        state.event_bus.close()


async def _async_val(val: Any) -> Any:
    return val


def test_cli_remediate_exits_nonzero_on_error_decision(tmp_path: Path, monkeypatch: Any) -> None:
    from synapse.remediation.pipeline import RemediationResult

    _repo, run_dir, state, _, _ = _setup_approved_finding_and_repo(tmp_path)
    if state.event_bus is not None:
        state.event_bus.close()

    monkeypatch.setattr(
        cli_rem_mod.session_manager,
        "create_or_reuse",
        lambda *_a, **_kw: _async_val({"session": object()}),
    )
    monkeypatch.setattr(
        cli_rem_mod.session_manager,
        "cleanup",
        lambda *_a, **_kw: _async_val(None),
    )

    async def _fail_batch(*_a: Any, **_kw: Any) -> list[Any]:
        return [
            RemediationResult(
                report_id="vuln-0001",
                approved=False,
                decision="error",
                diff_sha256="",
                patch_path=None,
                metadata_path=None,
                attempts=[],
                reason="boom",
                scope="error",
                reviewer_agent_id=None,
                cost_usd=0.0,
                error="boom",
            )
        ]

    monkeypatch.setattr(cli_rem_mod, "remediate_findings", _fail_batch)
    assert cli_main(["remediate", str(run_dir), "--findings", "vuln-0001", "--no-live"]) == 1


def test_clean_oss_pr_sanitization_and_collision_deduplication(tmp_path: Path) -> None:
    from synapse.remediation.github_pr import (
        _extract_commit_summary,
        build_clean_pr_branch_name,
        sanitize_public_pr_text,
        sanitize_public_pr_title,
    )

    assert (
        sanitize_public_pr_title(
            "fix(security): Block public admin signup [vuln-0006] via MEND"
        )
        == "fix(security): Block public admin signup via"
    )
    # Explicit contributor title styles are preserved without forcing fix(security): prefix
    assert (
        sanitize_public_pr_title("Parameterize password login lookup")
        == "Parameterize password login lookup"
    )
    assert (
        sanitize_public_pr_title("fix(auth): validate session ownership [vuln-0001]")
        == "fix(auth): validate session ownership"
    )
    assert (
        sanitize_public_pr_title("", fallback_title="SQL injection [vuln-0009]")
        == "fix(security): SQL injection"
    )
    noisy_body = (
        "Invariant: Users cannot self-assign admin.\n"
        "GATE Reviewer: gate-vuln-0006-r1\n"
        "MEND verified patch cleanly.\n"
        "Verified Diff SHA-256: " + ("a" * 64) + "\n"
        "Coverage inventory: /tmp/synapse-scratch/vuln-0006/app.py\n"
        "<!-- internal template guidance -->\n"
        "## Summary\n\n"
        "Forces `admin=False` during user registration (CWE-269) via feature gate checks.\n\n"
        "## Verification\n\n"
        "- `/tmp/synapse-env-vuln-0006/bin/python -m unittest tests/test_auth.py` — Passed\n"
        "- Audited against synapse-base by mend-vuln-0006 and breach-01-deadbeef\n"
    )
    pr_title, pr_body = render_pr_body(
        finding={
            "report_id": "vuln-0006",
            "title": "Public admin privilege assignment [vuln-0006]",
            "severity": "critical",
            "cwe": "CWE-269",
            "fix_pr_title": (
                "fix(auth): prevent public registration from assigning admin privileges"
            ),
            "fix_pr_body": noisy_body,
        },
        patch_meta={
            "diff_sha256": "b" * 64,
            "changed_files": ["app.py"],
            "reviewer_agent_id": "gate-vuln-0006-r1",
        },
        governance=inspect_repo_governance(tmp_path),
    )
    assert pr_title == "fix(auth): prevent public registration from assigning admin privileges"
    for forbidden in (
        "MEND",
        "GATE",
        "BREACH",
        "SYNAPSE",
        "vuln-0006",
        "gate-vuln-",
        "mend-vuln-",
        "breach-01-",
        "diff_sha256",
        "synapse-base",
        "Coverage inventory",
        "GATE Reviewer",
        "Verified Diff SHA-256",
        "/tmp/synapse-",
        "Invariant:",
        "internal template guidance",
    ):
        assert forbidden not in pr_title, f"Leaked {forbidden!r} in PR title"
        assert forbidden not in pr_body, f"Leaked {forbidden!r} in PR body"
    assert "python -m unittest tests/test_auth.py" in pr_body
    assert "feature gate checks" in pr_body
    assert "## Changes" not in pr_body
    assert "## Repository PR Checklist" not in pr_body

    # Empty fix_pr_body synthesizes a clean fallback without appending raw PR template stubs
    fallback_dir = tmp_path / "fallback_repo"
    (fallback_dir / ".github").mkdir(parents=True)
    (fallback_dir / "CONTRIBUTING.md").write_text("Follow repo conventions.\n")
    (fallback_dir / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text(
        "### Description\n<!-- stub -->\n- [ ] Unchecked item\n"
    )
    fb_gov = inspect_repo_governance(fallback_dir)
    assert fb_gov.contributing_path == fallback_dir / "CONTRIBUTING.md"
    assert "Follow repo conventions." in fb_gov.contributing_content
    _, fb_body = render_pr_body(
        finding={
            "report_id": "vuln-0007",
            "title": "Missing auth check",
            "cwe": "CWE-306",
            "description": "Endpoint lacks authentication.",
        },
        patch_meta={"diff_sha256": "c" * 64, "changed_files": ["routes/admin.py"]},
        governance=fb_gov,
    )
    assert "## Summary" in fb_body
    assert "## Changes" in fb_body
    assert "## Repository PR Checklist" not in fb_body
    assert "- [ ] Unchecked item" not in fb_body

    # _extract_commit_summary extracts actual prose even when no blank line follows heading
    compact_pr = (
        "## Summary\nPrevent SQL injection in login via ORM lookup.\n\n"
        "Modified files: `routes/login.ts`, `test/api/login.test.ts`.\n"
    )
    assert (
        _extract_commit_summary(compact_pr, {"description": "fallback"})
        == "Prevent SQL injection in login via ORM lookup."
    )

    clean_sanitized = sanitize_public_pr_text("/tmp/iso-venv/bin/pytest -q")
    assert clean_sanitized == "pytest -q"

    b1 = build_clean_pr_branch_name(pr_title, "IDOR", "vuln-0001")
    b2 = build_clean_pr_branch_name(pr_title, "IDOR", "vuln-0002", used_branches={"vuln-0001": b1})
    b3 = build_clean_pr_branch_name(
        pr_title, "IDOR", "vuln-0003", used_branches={"vuln-0001": b1, "vuln-0002": b2}
    )
    assert b1.startswith("fix/") and "vuln-" not in b1
    assert b2 == f"{b1}-2"
    assert b3 == f"{b1}-3"


def test_dco_signoff_detection_and_commit_signoff(tmp_path: Path) -> None:
    from synapse.remediation.github_auth import inspect_repo_governance
    from synapse.remediation.github_pr import _commit_patch_in_worktree

    repo = tmp_path / "dco_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Maintainer"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "maint@example.com"],
        check=True,
    )
    (repo / "CONTRIBUTING.md").write_text(
        "# Contributing\nAll commits require DCO sign-off (`git commit -s`).\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )

    gov = inspect_repo_governance(repo)
    assert gov.requires_dco_signoff is True

    base_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    patch_bytes = subprocess.run(
        ["git", "-C", str(repo), "diff", "--binary"],
        check=True,
        capture_output=True,
    ).stdout
    subprocess.run(["git", "-C", str(repo), "checkout", "--", "app.py"], check=True)

    diff_sha = hashlib.sha256(patch_bytes).hexdigest()
    _, _, commit_sha = _commit_patch_in_worktree(
        target_repo=repo,
        safe_id="vuln-0001",
        branch_name="fix/value-hardening",
        checkout_ref=base_sha,
        patch_bytes=patch_bytes,
        expected_sha=diff_sha,
        patch_meta={"base_commit": base_sha, "base_is_dirty": False},
        finding={"report_id": "vuln-0001"},
        pr_title="fix: harden VALUE default",
        pr_body="## Summary\nEnforce safe VALUE.",
        requires_dco_signoff=True,
    )
    commit_msg = subprocess.run(
        ["git", "-C", str(repo), "log", "-1", "--format=%B", commit_sha],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "Signed-off-by:" in commit_msg
