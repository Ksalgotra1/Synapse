"""Production quality gates for 3-tier skill engine, triggers, caido_api AST, and prompts."""

from __future__ import annotations

import ast
import inspect
import json
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from agents import function_tool
from agents.tool_context import ToolContext

from synapse.agent.factory import (
    build_synapse_agent,
    get_agent_preloaded_skills,
    get_agent_tool_flags,
)
from synapse.agent.prompt import PROMPTS_DIR, render_scope_prompt, render_system_prompt
from synapse.config.models import CACHE_POINT_MARKER
from synapse.config.settings import Settings
from synapse.core.agents import AgentCoordinator
from synapse.core.sessions import create_agent_session
from synapse.server.events import MissionEventBus
from synapse.skills import (
    ALLOWED_SKILL_CATEGORIES_BY_ROLE,
    DEFAULT_SKILL_TOOL_FLAGS,
    INTERNAL_SKILL_CATEGORIES,
    SKILLS_DIR_ENV,
    SKILLS_ROOT,
    clear_registered_skill_dirs,
    clear_skill_caches,
    discover_skills,
    get_available_skills,
    list_skill_resources,
    load_skill_content,
    load_skill_resource,
    register_skill_dir,
    render_skills_catalog_xml,
    resolve_skill_name,
    validate_requested_skills,
)
from synapse.tools.load_skill import load_skill
from synapse.tools.proxy import caido_api
from synapse.tools.registry import build_mission_tools


if TYPE_CHECKING:
    from synapse.skills import RoleType


def test_skill_catalog_triggers_length_and_internal_hiding() -> None:
    clear_skill_caches()
    catalog = discover_skills()
    assert len(catalog) == 98
    assert "root/README" not in catalog

    selectable_count = 0
    for canonical, meta in catalog.items():
        text = meta.path.read_text(encoding="utf-8")
        lines = text.splitlines()
        assert len(lines) >= 25, f"Skill {canonical} unexpectedly short ({len(lines)} lines)"
        assert text.lstrip().startswith("---"), f"Missing frontmatter in {canonical}"
        assert meta.description, f"Missing description in {canonical}"

        if meta.category not in INTERNAL_SKILL_CATEGORIES:
            selectable_count += 1
            assert len(meta.description) <= 128, (
                f"Description too long ({len(meta.description)}): {canonical}"
            )
            assert re.search(r"\buse (when|for)\b", meta.description, re.I), (
                f"Skill {canonical} missing explicit 'Use when/for' trigger: {meta.description}"
            )

    assert selectable_count == 94

    breach_xml = render_skills_catalog_xml("BREACH")
    assert len(breach_xml) < 16500, f"BREACH Level-1 XML unexpectedly large: {len(breach_xml)}"
    assert 'count="91"' in breach_xml
    assert "scan_modes/" not in breach_xml
    assert "coordination/" not in breach_xml

    breach_excluded = render_skills_catalog_xml(
        "BREACH",
        exclude_skills=("vulnerabilities/sql_injection",),
    )
    assert "vulnerabilities/sql_injection" not in breach_excluded

    p_idor = render_system_prompt(
        agent_name="B-IDOR",
        role="BREACH",
        skills=["vulnerabilities/idor"],
        is_whitebox=True,
    )
    p_ssrf = render_system_prompt(
        agent_name="B-SSRF",
        role="BREACH",
        skills=["vulnerabilities/ssrf"],
        is_whitebox=True,
    )
    assert p_idor.split(CACHE_POINT_MARKER, 1)[0] == p_ssrf.split(CACHE_POINT_MARKER, 1)[0]

    for alias in (
        "bfla",
        "deserialization",
        "path_traversal",
        "spring",
        "oauth_oidc",
        "aws_iam_s3",
        "dependency_audit",
        "endpoint_enumeration",
    ):
        assert resolve_skill_name(alias) in catalog


def test_three_tier_skill_discovery_and_path_traversal_guards(tmp_path: Path) -> None:
    catalog = discover_skills()
    owasp_meta = catalog["vulnerabilities/owasp_top_10"]
    assert owasp_meta.path.name == "SKILL.md"
    assert owasp_meta.resources == (
        "references/owasp_api_matrix.md",
        "references/owasp_llm_crosswalk.md",
        "scripts/caido_diff_replay.py",
    )
    assert "references/owasp_api_matrix" not in catalog
    assert "vulnerabilities/owasp_api_matrix" not in catalog

    resources = list_skill_resources("owasp_top_10", "BREACH")
    assert len(resources) == 3

    canonical, rel, api_ref = load_skill_resource(
        "owasp_top_10",
        "references/owasp_api_matrix.md",
        "BREACH",
    )
    assert canonical == "vulnerabilities/owasp_top_10"
    assert rel == "references/owasp_api_matrix.md"
    assert "API1 Broken Object Level Authorization" in api_ref

    _, script_rel, replay_src = load_skill_resource(
        "owasp_top_10",
        "scripts/caido_diff_replay.py",
        "BREACH",
    )
    assert script_rel == "scripts/caido_diff_replay.py"
    assert "run_differential_replay" in replay_src

    for bad_rel in (
        "",
        "../SKILL.md",
        "references/../../etc/passwd",
        "/etc/passwd",
        "SKILL.md",
        "references/does_not_exist.md",
    ):
        with pytest.raises(ValueError):
            load_skill_resource("owasp_top_10", bad_rel, "BREACH")

    for bad_role in ("CORE", "MEND", "GATE"):
        role_val: RoleType = bad_role  # type: ignore[assignment]
        with pytest.raises(ValueError, match="not permitted"):
            load_skill_resource("owasp_top_10", "references/owasp_api_matrix.md", role_val)

    clear_registered_skill_dirs()
    try:
        outside_file = tmp_path / "secret.txt"
        outside_file.write_text("SECRET_OUTSIDE", encoding="utf-8")

        custom_root = tmp_path / "skills"
        skill_dir = custom_root / "vulnerabilities" / "sym_probe"
        (skill_dir / "references").mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: sym-probe\n"
            "description: Symlink test. Use when verifying resource containment.\n---\n\n"
            + "\n".join([f"Line {i}" for i in range(30)]),
            encoding="utf-8",
        )
        (skill_dir / "references" / "valid.md").write_text("# Valid Reference", encoding="utf-8")
        (skill_dir / "references" / "escape.md").symlink_to(outside_file)

        register_skill_dir(custom_root, priority=True)
        assert list_skill_resources("sym_probe", "BREACH") == ["references/valid.md"]
        with pytest.raises(ValueError):
            load_skill_resource("sym_probe", "references/escape.md", "BREACH")
    finally:
        clear_registered_skill_dirs()


def test_catalog_mtime_cache_speed_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    render_system_prompt(agent_name="warm", role="BREACH", is_whitebox=True)
    t0 = time.perf_counter()
    prompt = render_system_prompt(agent_name="warm-2", role="BREACH", is_whitebox=True)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"Warm render_system_prompt took {elapsed_ms:.2f} ms (expected <50ms)"
    assert "<available_skills" in prompt

    clear_registered_skill_dirs()
    try:
        custom_dir = tmp_path / "live_skills"
        probe_path = custom_dir / "vulnerabilities" / "live_probe.md"
        probe_path.parent.mkdir(parents=True)
        probe_path.write_text(
            "---\nname: live-probe\n"
            "description: Alpha probe. Use when probing live cache alpha.\n---\n\n"
            + "\n".join([f"Body alpha {i}" for i in range(30)]),
            encoding="utf-8",
        )
        monkeypatch.setenv(SKILLS_DIR_ENV, str(custom_dir))

        cat1 = discover_skills()
        assert "alpha" in cat1["vulnerabilities/live_probe"].description.lower()

        probe_path.write_text(
            "---\nname: live-probe\n"
            "description: Beta probe v2. Use when probing updated cache beta.\n---\n\n"
            + "\n".join([f"Body beta {i}" for i in range(30)]),
            encoding="utf-8",
        )
        second_path = custom_dir / "vulnerabilities" / "second_probe.md"
        second_path.write_text(
            "---\nname: second-probe\n"
            "description: Second probe. Use when validating additions.\n---\n\n"
            + "\n".join([f"Body second {i}" for i in range(30)]),
            encoding="utf-8",
        )

        cat2 = discover_skills()
        assert "Beta probe v2" in cat2["vulnerabilities/live_probe"].description
        assert "vulnerabilities/second_probe" in cat2
        _, body2 = load_skill_content("vulnerabilities/live_probe", "BREACH")
        assert "Body beta 1" in body2
    finally:
        clear_registered_skill_dirs()


def _collect_caido_ast_refs(
    tree: ast.AST,
    path: Path,
    valid_exports: set[str],
    async_exports: set[str],
) -> tuple[set[str], set[str], set[int]]:
    imported_async: set[str] = set()
    aliases_caido: set[str] = set()
    awaited_calls: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases_caido.update(
                a.asname or "caido_api" for a in node.names if a.name == "caido_api"
            )
        elif isinstance(node, ast.ImportFrom) and node.module == "caido_api":
            for alias in node.names:
                assert alias.name in valid_exports, f"Unknown import {alias.name!r} in {path}"
                if alias.name in async_exports:
                    imported_async.add(alias.asname or alias.name)
        elif isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
            awaited_calls.add(id(node.value))
    return imported_async, aliases_caido, awaited_calls


def _audit_caido_ast_block(
    src: str,
    path: Path,
    valid_exports: set[str],
    async_exports: set[str],
) -> None:
    tree = ast.parse(src, filename=str(path))
    imported_async, aliases_caido, awaited_calls = _collect_caido_ast_refs(
        tree, path, valid_exports, async_exports
    )
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        target_name: str | None = None
        if isinstance(func, ast.Name) and func.id in imported_async:
            target_name = func.id
        elif (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in aliases_caido
            and func.attr in async_exports
        ):
            target_name = f"caido_api.{func.attr}"
        if target_name is not None:
            assert id(node) in awaited_calls, f"Sync call to async {target_name!r} in {path}"


def test_caido_api_ground_truth_ast_across_all_skills_and_prompts() -> None:
    valid_exports = set(caido_api.__all__)
    async_exports = {
        name
        for name in valid_exports
        if inspect.iscoroutinefunction(getattr(caido_api, name, None))
    }
    fence_re = re.compile(r"```python\s*\n(.*?)```", re.DOTALL)
    inline_import_re = re.compile(
        r"from\s+caido_api\s+import\s+(?:\(([^)]+)\)|([^\n`]+))",
        re.DOTALL,
    )
    attr_re = re.compile(r"\bcaido_api\.([a-zA-Z_][a-zA-Z0-9_]*)")

    checked_blocks = 0
    files_to_check = list(SKILLS_ROOT.rglob("*.md")) + list(SKILLS_ROOT.rglob("*.py"))
    files_to_check.extend(PROMPTS_DIR.rglob("*.jinja"))

    for path in sorted(files_to_check):
        if path.name.startswith("_"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "caido_api" not in text:
            continue

        for imp_match in inline_import_re.finditer(text):
            raw_list = imp_match.group(1) or imp_match.group(2) or ""
            cleaned_list = re.sub(r"#[^\n]*", "", raw_list)
            for sym in cleaned_list.split(","):
                name = sym.strip().split()[0] if sym.strip() else ""
                if name:
                    assert name in valid_exports, f"Invalid export {name!r} in {path}"
        for attr_match in attr_re.finditer(text):
            attr = attr_match.group(1)
            if attr != "py":
                assert attr in valid_exports, f"Invalid attribute caido_api.{attr} in {path}"

        blocks = [text] if path.suffix == ".py" else fence_re.findall(text)
        for src in blocks:
            if "caido_api" not in src:
                continue
            checked_blocks += 1
            _audit_caido_ast_block(src, path, valid_exports, async_exports)

    assert checked_blocks >= 5


def test_owasp_and_synapse_exclusive_skills_present() -> None:
    catalog = discover_skills()
    for required in (
        "vulnerabilities/owasp_top_10",
        "vulnerabilities/agentic_system_security",
        "vulnerabilities/llm_prompt_injection",
        "technologies/llm_applications",
        "remediation/fix_verification",
        "remediation/mend_remediation",
        "remediation/gate_review",
        "analysis/zero_day_hunting",
        "tooling/caido_proxy",
        "tooling/interactive_pty",
        "tooling/ast_grep",
        "tooling/tree_sitter",
    ):
        assert required in catalog

    _, llm_body = load_skill_content("llm_applications", "BREACH")
    assert "LLM01:2026" in llm_body
    assert "LLM10:2026" in llm_body

    _, owasp_body = load_skill_content("owasp_top_10", "BREACH")
    assert "A01 Broken Access Control" in owasp_body
    _, _, api_matrix = load_skill_resource(
        "owasp_top_10", "references/owasp_api_matrix.md", "BREACH"
    )
    assert "API1 Broken Object Level Authorization" in api_matrix


def test_jinja_templated_and_literal_skills_render_correctly() -> None:
    _, counter_body = load_skill_content("analysis/counterevidence", "BREACH", coverage_tools=True)
    assert "{% if" not in counter_body
    assert "record_coverage" in counter_body

    _, no_cov_body = load_skill_content("analysis/counterevidence", "CORE", coverage_tools=False)
    assert "{% if" not in no_cov_body
    assert "record_coverage" not in no_cov_body

    _, diff_body = load_skill_content("scan_modes/diff", "BREACH", coverage_tools=True)
    assert "{% if" not in diff_body

    _, browser_body = load_skill_content("tooling/agent_browser", "BREACH", supports_images=True)
    assert "{% if" not in browser_body

    # Literal {{ }} payload examples in non-Jinja vulnerability skills must remain intact
    _, ssti_body = load_skill_content("vulnerabilities/ssti", "BREACH")
    assert "{{7*7}}" in ssti_body or "{{ 7*7 }}" in ssti_body


def test_external_skill_override_and_env_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_registered_skill_dirs()
    try:
        custom_root = tmp_path / "custom_skills"
        target_file = custom_root / "vulnerabilities" / "custom_check.md"
        target_file.parent.mkdir(parents=True)
        target_file.write_text(
            "---\nname: custom-check\n"
            "description: Operator custom rule. Use when checking custom pattern.\n---\n\n"
            + ("\n".join(["# Custom Check Details"] + [f"Line {i}" for i in range(40)])),
            encoding="utf-8",
        )
        monkeypatch.setenv(SKILLS_DIR_ENV, str(custom_root))
        catalog = discover_skills()
        assert "vulnerabilities/custom_check" in catalog
        assert catalog["vulnerabilities/custom_check"].priority is True

        override_root = tmp_path / "override_skills"
        override_file = override_root / "tooling" / "python.md"
        override_file.parent.mkdir(parents=True)
        override_file.write_text(
            "---\nname: python\n"
            "description: Custom Python override. Use when scripting overrides.\n---\n\n"
            "# Custom Python Guidance\n\n"
            + "\n".join([f"Rule {i}" for i in range(40)]),
            encoding="utf-8",
        )
        register_skill_dir(override_root, priority=True)
        canonical, body = load_skill_content("tooling/python", "BREACH")
        assert canonical == "tooling/python"
        assert "Custom Python Guidance" in body
    finally:
        clear_registered_skill_dirs()
        assert SKILLS_ROOT.is_dir()


def test_role_skill_category_restrictions() -> None:
    core_skills = get_available_skills("CORE")
    assert "coordination/root_agent" in core_skills
    assert "scan_modes/default" in core_skills
    assert "scan_modes/quick" not in core_skills
    assert "scan_modes/standard" not in core_skills
    assert "scan_modes/deep" not in core_skills
    assert "analysis/severity_calibration" in core_skills
    assert "vulnerabilities/sql_injection" not in core_skills
    assert "tooling/python" not in core_skills

    with pytest.raises(ValueError, match="not permitted for role CORE"):
        validate_requested_skills(["vulnerabilities/sql_injection"], "CORE")

    breach_skills = get_available_skills("BREACH")
    assert "vulnerabilities/sql_injection" in breach_skills
    assert "vulnerabilities/owasp_top_10" in breach_skills
    assert "frameworks/fastapi" in breach_skills
    assert "tooling/caido_proxy" in breach_skills

    validated_breach = validate_requested_skills(
        ["sql_injection", "idor", "fastapi", "bfla", "path_traversal"],
        "BREACH",
    )
    assert validated_breach == [
        "vulnerabilities/sql_injection",
        "vulnerabilities/idor",
        "frameworks/fastapi",
        "vulnerabilities/broken_function_level_authorization",
        "vulnerabilities/path_traversal_lfi_rfi",
    ]
    with pytest.raises(ValueError, match="maximum allowed is 5"):
        validate_requested_skills(
            ["sql_injection", "idor", "ssrf", "xss", "rce", "ssti"],
            "BREACH",
            max_skills=5,
        )

    mend_skills = get_available_skills("MEND")
    assert {m.category for m in mend_skills.values()} <= ALLOWED_SKILL_CATEGORIES_BY_ROLE["MEND"]
    assert "remediation/fix_verification" in mend_skills
    with pytest.raises(ValueError, match="not permitted for role MEND"):
        load_skill_content("vulnerabilities/rce", "MEND")

    gate_skills = get_available_skills("GATE")
    assert {m.category for m in gate_skills.values()} == {"analysis", "remediation"}
    assert "remediation/gate_review" in gate_skills
    with pytest.raises(ValueError, match="not permitted for role GATE"):
        load_skill_content("tooling/python", "GATE")


async def test_load_skill_batch_deduplication_resources_and_role_enforcement() -> None:
    assert "anyOf" not in json.dumps(load_skill.params_json_schema["properties"]["skills"])

    agent = build_synapse_agent(
        name="BREACH-Preload",
        role="BREACH",
        skills=["vulnerabilities/csrf"],
        model_name="gpt-5",
        run_as=None,
    )
    preloaded = set(get_agent_preloaded_skills(agent))
    assert "vulnerabilities/csrf" in preloaded
    assert "scan_modes/default" in preloaded
    assert "tooling/python" not in preloaded
    assert "analysis/counterevidence" not in preloaded
    assert "analysis/severity_calibration" not in preloaded
    assert "coordination/source_aware_whitebox" not in preloaded
    _, on_demand_sev = load_skill_content("analysis/severity_calibration", "BREACH")
    assert "CVSS" in on_demand_sev

    shared_ctx: dict[str, object] = {"role": "BREACH", "preloaded_skills": preloaded}

    # 1. Batch load two skills cleanly
    batch_args = json.dumps({"skills": ["sql_injection", "idor"]})
    batch_res = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-batch",
                tool_arguments=batch_args,
            ),
            batch_args,
        )
    )
    assert batch_res["success"] is True
    assert [r["skill"] for r in batch_res["results"]] == [
        "vulnerabilities/sql_injection",
        "vulnerabilities/idor",
    ]
    assert all(r["status"] == "loaded" for r in batch_res["results"])

    # 2. Repeat call returns compact already_loaded dedup without re-injecting body
    dup_args = json.dumps({"skills": ["sql_injection", "csrf"]})
    dup_res = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-dup",
                tool_arguments=dup_args,
            ),
            dup_args,
        )
    )
    assert dup_res["success"] is True
    assert all(r["status"] == "already_loaded" and "content" not in r for r in dup_res["results"])

    # 3. Single string, comma-separated coercion, and legacy skill_name compatibility
    for tool_id, raw_args, expected_names in (
        ("c-str", json.dumps({"skills": "xss"}), ["vulnerabilities/xss"]),
        (
            "c-csv",
            json.dumps({"skills": "ssti, rce"}),
            ["vulnerabilities/ssti", "vulnerabilities/rce"],
        ),
        ("c-leg", json.dumps({"skill_name": "xxe"}), ["vulnerabilities/xxe"]),
    ):
        case_ctx: dict[str, object] = {"role": "BREACH", "preloaded_skills": set(preloaded)}
        res = json.loads(
            await load_skill.on_invoke_tool(
                ToolContext(
                    context=case_ctx,
                    tool_name="load_skill",
                    tool_call_id=tool_id,
                    tool_arguments=raw_args,
                ),
                raw_args,
            )
        )
        assert res["success"] is True
        assert [r["skill"] for r in res["results"]] == expected_names

    # 3b. Cumulative dynamic cap (5) excludes preloaded skills & Level-3 resources.
    fill_args = json.dumps({"skills": ["xss", "ssti", "rce"]})
    fill_res = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-fill-5",
                tool_arguments=fill_args,
            ),
            fill_args,
        )
    )
    assert fill_res["success"] is True

    sixth_args = json.dumps({"skills": ["xxe"]})
    sixth_res = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-cap-6",
                tool_arguments=sixth_args,
            ),
            sixth_args,
        )
    )
    assert sixth_res["success"] is False
    assert "Cumulative dynamic skill limit (5)" in sixth_res["error"]

    from pathlib import Path

    from synapse.core.execution import AgentRunContext, _seed_run_context_from_agent

    seeded_ctx = AgentRunContext(
        run_id="seed", run_dir=Path(), agent_id="b1", agent_name="B1", role="BREACH"
    )
    _seed_run_context_from_agent(agent, seeded_ctx)
    assert set(seeded_ctx.extra["preloaded_skills"]) == preloaded

    # 4. Level-3 resource load + repeat dedup + traversal denial
    res_args = json.dumps(
        {"skills": ["owasp_top_10"], "resource": "references/owasp_api_matrix.md"}
    )
    res_out = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-l3-1",
                tool_arguments=res_args,
            ),
            res_args,
        )
    )
    assert res_out["success"] is True
    assert res_out["status"] == "loaded"
    assert "API1 Broken Object Level Authorization" in res_out["content"]

    res_dup = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-l3-2",
                tool_arguments=res_args,
            ),
            res_args,
        )
    )
    assert res_dup["status"] == "already_loaded"

    bad_res = json.dumps({"skills": ["owasp_top_10"], "resource": "../SKILL.md"})
    bad_out = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="load_skill",
                tool_call_id="c-l3-bad",
                tool_arguments=bad_res,
            ),
            bad_res,
        )
    )
    assert bad_out["success"] is False

    # 5. Exceeding max 5 & role enforcement
    too_many = json.dumps({"skills": ["sql_injection", "idor", "ssrf", "xss", "rce", "ssti"]})
    too_many_out = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context={"role": "BREACH"},
                tool_name="load_skill",
                tool_call_id="c-max",
                tool_arguments=too_many,
            ),
            too_many,
        )
    )
    assert too_many_out["success"] is False

    for bad_role, req_skill in (("CORE", "sql_injection"), ("MEND", "rce"), ("GATE", "python")):
        role_args = json.dumps({"skills": [req_skill]})
        out = json.loads(
            await load_skill.on_invoke_tool(
                ToolContext(
                    context={"role": bad_role},
                    tool_name="load_skill",
                    tool_call_id=f"c-{bad_role}",
                    tool_arguments=role_args,
                ),
                role_args,
            )
        )
        assert out["success"] is False
        assert f"not permitted for role {bad_role}" in out["error"]


def test_render_system_and_scope_prompts_for_all_roles() -> None:
    role_ceilings = {
        "CORE": 65_000,
        "BREACH": 65_000,
        "MEND": 48_000,
        "GATE": 40_000,
    }
    moved_level2_skills = (
        "tooling/agent_browser",
        "tooling/caido_proxy",
        "tooling/interactive_pty",
        "tooling/opengrep",
        "tooling/ast_grep",
        "tooling/tree_sitter",
        "custom/source_aware_sast",
        "analysis/source_aware_discovery",
    )
    for role, max_chars in role_ceilings.items():
        role_typed: RoleType = role  # type: ignore[assignment]
        sys_prompt = render_system_prompt(
            agent_name=f"{role}-1",
            role=role_typed,
            scan_mode="default",
            is_whitebox=True,
            is_diff_scoped=False,
        )
        assert f'<role_directive role="{role}">' in sys_prompt
        assert CACHE_POINT_MARKER in sys_prompt
        assert len(sys_prompt.splitlines()) > 160
        assert len(sys_prompt) < max_chars, (
            f"{role} white-box prompt exceeded ceiling: {len(sys_prompt)} >= {max_chars}"
        )
        assert "{% if" not in sys_prompt
        if role in ("CORE", "GATE"):
            assert 'name="vulnerabilities/' not in sys_prompt
        if role == "BREACH":
            assert 'name="vulnerabilities/sql_injection"' in sys_prompt
            assert "ast-grep" in sys_prompt
            assert "NO_PROXY" in sys_prompt
            for moved in moved_level2_skills:
                assert f'name="{moved}"' in sys_prompt

    breach_deep_diff = render_system_prompt(
        agent_name="BREACH-DefaultDiff",
        role="BREACH",
        scan_mode="deep",
        is_whitebox=True,
        is_diff_scoped=True,
    )
    assert len(breach_deep_diff) < 55_000
    assert 'name="scan_modes/default"' in breach_deep_diff
    assert 'name="scan_modes/diff"' in breach_deep_diff

    breach_with_requested = render_system_prompt(
        agent_name="BREACH-Req",
        role="BREACH",
        skills=["vulnerabilities/owasp_top_10", "technologies/llm_applications"],
        scan_mode="deep",
        is_whitebox=True,
    )
    prefix, suffix = breach_with_requested.split(CACHE_POINT_MARKER, 1)
    assert "<requested_skills>" not in prefix
    assert "<requested_skills>" in suffix
    assert "LLM01:2026" in suffix
    assert "A01 Broken Access Control" in suffix

    scope = render_scope_prompt(
        targets=[{"type": "local_code", "original": "/tmp/app", "workspace_subdir": "app"}],
        workspace_mounts=[{"target": "/workspace/app", "read_only": False}],
        instruction="Check auth",
        scan_mode="quick",
        role="BREACH",
    )
    assert "/workspace/app" in scope
    assert "Check auth" in scope
    assert CACHE_POINT_MARKER in scope


OPTIONAL_MISSION_TOOL_NAMES: tuple[str, ...] = (
    "amend_threat_model",
    "create_agent",
    "create_dependency_report",
    "create_note",
    "create_todo",
    "create_vulnerability_report",
    "delete_note",
    "delete_vulnerability_report",
    "get_note",
    "get_report",
    "get_threat_model",
    "list_coverage",
    "list_notes",
    "list_reports",
    "list_todos",
    "mark_todo_done",
    "record_coverage",
    "save_threat_model",
    "send_message_to_agent",
    "stop_agent",
    "update_coverage",
    "update_note",
    "update_todo",
    "update_vulnerability_report",
    "view_agent_graph",
    "wait_for_agents",
    "wait_for_user",
    "web_search",
)


def test_unregistered_mission_tools_excluded_from_all_role_prompts() -> None:
    phantom_re = re.compile(r"\b(" + "|".join(OPTIONAL_MISSION_TOOL_NAMES) + r")\b")
    for role in ("CORE", "BREACH", "MEND", "GATE"):
        role_typed: RoleType = role  # type: ignore[assignment]
        agent = build_synapse_agent(
            name=f"{role}-minimal",
            role=role_typed,
            scan_mode="deep" if role == "BREACH" else "standard",
            is_whitebox=True,
            is_diff_scoped=(role in ("CORE", "BREACH")),
            run_as=None,
        )
        hits = sorted(set(phantom_re.findall(agent.instructions)))
        assert not hits, f"Unregistered tools leaked into {role} prompt: {hits}"
        if role == "GATE":
            assert "apply_patch" not in agent.instructions


def _make_stub_tool(tool_name: str):
    @function_tool(name_override=tool_name)
    def _stub() -> str:
        """Stub tool for prompt-gating verification."""
        return "{}"

    return _stub


def test_registered_optional_tools_dynamically_unlock_prompt_directives() -> None:
    core_extra = [
        _make_stub_tool(name)
        for name in (
            "create_agent",
            "view_agent_graph",
            "get_threat_model",
            "save_threat_model",
            "record_coverage",
            "list_coverage",
            "update_coverage",
            "list_reports",
            "get_report",
            "create_note",
            "create_todo",
            "web_search",
        )
    ]
    core_agent = build_synapse_agent(
        name="CORE-full",
        role="CORE",
        extra_tools=core_extra,
        run_as=None,
    )
    for expected in (
        "create_agent",
        "view_agent_graph",
        "get_threat_model",
        "save_threat_model",
        "list_coverage",
        "update_coverage",
        "list_reports",
        "get_report",
        "create_note",
        "create_todo",
        "web_search",
    ):
        assert expected in core_agent.instructions

    breach_extra = [
        _make_stub_tool(name)
        for name in (
            "create_vulnerability_report",
            "create_dependency_report",
            "update_vulnerability_report",
            "record_coverage",
            "get_threat_model",
            "create_note",
            "create_todo",
            "web_search",
        )
    ]
    breach_agent = build_synapse_agent(
        name="BREACH-full",
        role="BREACH",
        extra_tools=breach_extra,
        run_as=None,
    )
    for expected in (
        "create_vulnerability_report",
        "create_dependency_report",
        "update_vulnerability_report",
        "record_coverage",
        "get_threat_model",
        "create_note",
        "create_todo",
        "web_search",
    ):
        assert expected in breach_agent.instructions

    mend_extra = [
        _make_stub_tool(name)
        for name in ("get_report", "update_vulnerability_report", "create_agent")
    ]
    mend_agent = build_synapse_agent(
        name="MEND-full",
        role="MEND",
        extra_tools=mend_extra,
        run_as=None,
    )
    for expected in ("get_report", "update_vulnerability_report", "create_agent"):
        assert expected in mend_agent.instructions

    interactive_prompt = render_system_prompt(
        agent_name="Interactive-BREACH",
        role="BREACH",
        interactive=True,
        available_tools=("exec_command", "wait_for_user"),
    )
    assert "wait_for_user" in interactive_prompt


async def test_runtime_load_skill_respects_agent_tool_flags() -> None:
    breach_agent = build_synapse_agent(
        name="BREACH-RuntimeGate",
        role="BREACH",
        model_name="gpt-5",
        run_as=None,
    )
    flags = get_agent_tool_flags(breach_agent)
    assert flags is not None
    assert flags.has_coverage is False
    assert flags.has_reporting is False

    target_skills = [
        "analysis/source_aware_discovery",
        "tooling/interactive_pty",
        "tooling/caido_proxy",
        "custom/source_aware_sast",
        "tooling/opengrep",
    ]
    minimal_ctx: dict[str, object] = {
        "role": "BREACH",
        "preloaded_skills": set(get_agent_preloaded_skills(breach_agent)),
        **flags.to_skill_context(),
    }
    raw_args = json.dumps({"skills": target_skills})
    minimal_out = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=minimal_ctx,
                tool_name="load_skill",
                tool_call_id="c-flags-minimal",
                tool_arguments=raw_args,
            ),
            raw_args,
        )
    )
    assert minimal_out["success"] is True
    minimal_content = "\n".join(entry["content"] for entry in minimal_out["results"])
    for phantom in (
        "record_coverage",
        "create_vulnerability_report",
        "create_dependency_report",
        "web_search",
    ):
        assert phantom not in minimal_content

    enabled_ctx: dict[str, object] = {
        "role": "BREACH",
        "coverage_tools": True,
        "reporting_tools": True,
        "dependency_reporting_tools": True,
        "web_search_tools": True,
    }
    enabled_out = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context=enabled_ctx,
                tool_name="load_skill",
                tool_call_id="c-flags-enabled",
                tool_arguments=raw_args,
            ),
            raw_args,
        )
    )
    assert enabled_out["success"] is True
    enabled_content = "\n".join(entry["content"] for entry in enabled_out["results"])
    for unlocked in (
        "record_coverage",
        "create_vulnerability_report",
        "create_dependency_report",
        "web_search",
    ):
        assert unlocked in enabled_content


def test_no_stale_agent_finish_parameters() -> None:
    stale_re = re.compile(r"\b(result_summary|open_items)\b")
    prompt_text = (PROMPTS_DIR / "system_prompt.jinja").read_text(encoding="utf-8")
    assert not stale_re.search(prompt_text)

    for md_path in sorted(SKILLS_ROOT.rglob("*.md")):
        if "references" in md_path.parts or "scripts" in md_path.parts:
            continue
        text = md_path.read_text(encoding="utf-8")
        assert not stale_re.search(text), f"Stale agent_finish field found in {md_path}"


def test_prompt_listed_tools_match_real_registered_tools() -> None:
    for role in ("CORE", "BREACH", "MEND", "GATE"):
        role_typed: RoleType = role  # type: ignore[assignment]
        agent = build_synapse_agent(
            name=f"{role}-parity",
            role=role_typed,
            run_as=None,
        )
        for ghost in (
            "list_proxy_requests",
            "view_proxy_request",
            "repeat_proxy_request",
            "proxy_scope",
        ):
            assert ghost not in agent.instructions

        real_tools = (
            {t.name for t in agent.tools}
            | ({"exec_command", "write_stdin"} if role != "CORE" else set())
            | ({"view_image"} if role in ("CORE", "BREACH") else set())
        )
        section = re.search(r"\nTOOLS:\n(.*?)\n</execution_guidelines>", agent.instructions, re.S)
        if role in ("CORE", "BREACH"):
            assert section is not None
            listed = set(re.findall(r"`([a-z][a-z0-9_]+)`", section.group(1)))
            assert listed, f"No tools parsed from TOOLS section for {role}"
            assert listed <= real_tools, f"{role} lists unregistered tools: {listed - real_tools}"
            assert "apply_patch" not in listed
            assert "view_image" in listed
            if role == "CORE":
                assert "exec_command" not in listed
                assert "write_stdin" not in listed
            if role == "BREACH":
                expected_proxy = {
                    "list_requests",
                    "view_request",
                    "repeat_request",
                    "send_request",
                    "list_sitemap",
                    "view_sitemap_entry",
                    "scope_rules",
                }
                assert expected_proxy <= listed


def test_all_jinja_skills_render_cleanly_across_capability_flag_modes() -> None:
    jinja_ctrl_re = re.compile(r"\{%-?\s*(?:if|for|elif|else|endif|endfor|set)\b")
    minimal_flags: dict[str, bool] = dict.fromkeys(DEFAULT_SKILL_TOOL_FLAGS, False)
    full_flags: dict[str, bool] = dict.fromkeys(DEFAULT_SKILL_TOOL_FLAGS, True)
    preferred_roles: tuple[RoleType, ...] = ("BREACH", "CORE", "MEND", "GATE")

    checked = 0
    for canonical, meta in sorted(discover_skills().items()):
        raw_text = meta.path.read_text(encoding="utf-8")
        if not jinja_ctrl_re.search(raw_text):
            continue
        role = next(
            r for r in preferred_roles if meta.category in ALLOWED_SKILL_CATEGORIES_BY_ROLE[r]
        )
        _, body_minimal = load_skill_content(
            canonical,
            role,
            supports_images=False,
            coverage_tools=False,
            tool_flags=minimal_flags,
        )
        _, body_full = load_skill_content(
            canonical,
            role,
            supports_images=True,
            coverage_tools=True,
            tool_flags=full_flags,
        )
        assert "{%" not in body_minimal and "%}" not in body_minimal, (
            f"Unrendered Jinja in {canonical}"
        )
        assert "{%" not in body_full and "%}" not in body_full, (
            f"Unrendered Jinja in {canonical}"
        )
        checked += 1

    assert checked >= 8


def test_namespace_and_sandbox_path_hygiene() -> None:
    repo_root = SKILLS_ROOT.parents[1]
    banned = ("STRIX_", "usestrix", "strix-python", "185.199.", "/usr/share/seclists")
    suffixes = {".py", ".md", ".jinja", ".sh"}
    scanned = 0
    for folder in (repo_root / "synapse", repo_root / "containers"):
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts or path.suffix not in suffixes:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            scanned += 1
            for needle in banned:
                assert needle not in text, f"Forbidden token {needle!r} found in {path}"
    assert scanned >= 100


def test_full_mission_tools_match_prompt_listed_tools_across_all_roles() -> None:
    max_chars_by_role = {
        "CORE": 65_000,
        "BREACH": 65_000,
        "MEND": 48_000,
        "GATE": 40_000,
    }
    for role in ("CORE", "BREACH", "MEND", "GATE"):
        role_typed: RoleType = role  # type: ignore[assignment]
        agent = build_synapse_agent(
            name=f"{role}-full-mission",
            role=role_typed,
            extra_tools=build_mission_tools(role=role_typed, has_web_search=True),
            include_proxy_tools=(role in ("BREACH", "MEND")),
            run_as=None,
        )
        real_tools = (
            {t.name for t in agent.tools}
            | ({"exec_command", "write_stdin"} if role != "CORE" else set())
            | ({"view_image"} if role in ("CORE", "BREACH") else set())
        )
        section = re.search(
            r"\nTOOLS:\n(.*?)\n</execution_guidelines>",
            agent.instructions,
            re.S,
        )
        if role in ("CORE", "BREACH"):
            assert section is not None
            listed = set(re.findall(r"`([a-z][a-z0-9_]+)`", section.group(1)))
            assert listed, f"No tools parsed for {role}"
            assert listed <= real_tools, f"{role} phantom tools: {listed - real_tools}"
            assert "apply_patch" not in listed
            assert "view_image" in listed

        assert len(agent.instructions) < max_chars_by_role[role], (
            f"{role} full-mission prompt too large: {len(agent.instructions)}"
        )


async def test_load_skill_syncs_coordinator_and_registers_root_skills(
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run_skill_sync"
    bus = MissionEventBus(run_dir, run_id="run-skill-sync")
    coord = AgentCoordinator(
        run_id="run-skill-sync",
        run_dir=run_dir,
        settings=Settings(),
        event_bus=bus,
    )
    core_agent = build_synapse_agent(name="SYNAPSE Core", role="CORE", run_as=None)
    preloaded_core = get_agent_preloaded_skills(core_agent)
    assert "analysis/severity_calibration" in preloaded_core
    assert "coordination/root_agent" in preloaded_core

    root_sess = create_agent_session(run_dir, "core-root")
    coord.register_root(
        agent_id="core-root",
        name="SYNAPSE Core",
        role="CORE",
        task="Orchestrate",
        session=root_sess,
        skills=preloaded_core,
    )
    child = await coord.spawn_child(
        parent_id="core-root",
        name="breach-sql",
        task="Check SQLi",
        skills=["analysis/source_aware_discovery"],
    )

    res = json.loads(
        await load_skill.on_invoke_tool(
            ToolContext(
                context={
                    "role": "BREACH",
                    "agent_id": child.agent_id,
                    "coordinator": coord,
                    "loaded_skills": set(),
                },
                tool_name="load_skill",
                tool_call_id="call_sync_1",
                tool_arguments='{"skills": ["vulnerabilities/sql_injection"]}',
            ),
            '{"skills": ["vulnerabilities/sql_injection"]}',
        )
    )
    assert res["success"] is True
    updated_node = coord.get_node(child.agent_id)
    assert updated_node is not None
    assert "vulnerabilities/sql_injection" in updated_node.skills

    agents_payload = json.loads((run_dir / "state" / "agents.json").read_text(encoding="utf-8"))
    by_id = {item["agent_id"]: item for item in agents_payload["agents"]}
    assert "analysis/severity_calibration" in by_id["core-root"]["skills"]
    assert "vulnerabilities/sql_injection" in by_id[child.agent_id]["skills"]

    bus.close()
    await coord.shutdown_all()
    root_sess.close()
    events = [
        json.loads(ln) for ln in bus.events_path.read_text(encoding="utf-8").splitlines() if ln
    ]
    assert any(
        e["type"] == "agent_lifecycle"
        and e["agent_id"] == child.agent_id
        and e["data"].get("skills_updated") is True
        and "vulnerabilities/sql_injection" in e["data"].get("skills", [])
        for e in events
    )


def test_render_system_prompt_includes_shared_notes_directive_only_with_notes_tools() -> None:
    with_notes = render_system_prompt(
        agent_name="BREACH-Notes",
        role="BREACH",
        available_tools=("exec_command", "create_note", "list_notes"),
    )
    assert "SHARED NOTES:" in with_notes
    assert "create_note" in with_notes

    without_notes = render_system_prompt(
        agent_name="BREACH-NoNotes",
        role="BREACH",
        available_tools=("exec_command",),
    )
    assert "SHARED NOTES:" not in without_notes


def test_notes_tools_skill_flag_gates_note_tool_names() -> None:
    checks: tuple[tuple[str, RoleType], ...] = (
        ("coordination/root_agent", "CORE"),
        ("tooling/interactive_pty", "BREACH"),
    )
    for skill_name, role in checks:
        _, without_notes = load_skill_content(
            skill_name,
            role,
            tool_flags={
                "threat_model_tools": True,
                "agent_graph_tools": True,
                "notes_tools": False,
            },
        )
        assert "create_note" not in without_notes
        assert "list_notes" not in without_notes

        _, with_notes = load_skill_content(
            skill_name,
            role,
            tool_flags={
                "threat_model_tools": True,
                "agent_graph_tools": True,
                "notes_tools": True,
            },
        )
        assert "create_note" in with_notes
        assert "list_notes" in with_notes


def test_custom_opengrep_rules_valid_yaml_and_required_coverage() -> None:
    import yaml

    rules_dir = SKILLS_ROOT.parents[1] / "containers" / "opengrep-rules"
    yaml_files = sorted(rules_dir.glob("*.yaml")) + sorted(rules_dir.glob("*.yml"))
    assert len(yaml_files) >= 4

    rule_ids: set[str] = set()
    for yaml_path in yaml_files:
        doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        assert isinstance(doc, dict), f"Invalid YAML root in {yaml_path}"
        rules = doc.get("rules")
        assert isinstance(rules, list) and rules, f"Empty rules list in {yaml_path}"
        for rule in rules:
            assert isinstance(rule, dict)
            for req in ("id", "languages", "severity", "message", "metadata"):
                assert rule.get(req), f"Missing {req!r} in {yaml_path}"
            rule_ids.add(str(rule["id"]))

    assert {
        "github-owned-action-not-pinned-to-commit-sha",
        "python-sqlalchemy-raw-text-sqli",
        "python-nested-quantifier-redos",
        "python-handrolled-json-concat",
    } <= rule_ids


def test_stage1_mece_and_loopback_caido_directives_are_target_agnostic() -> None:
    core_agent = build_synapse_agent(
        name="CORE-RCA",
        role="CORE",
        extra_tools=build_mission_tools(role="CORE", has_web_search=True),
        run_as=None,
    )
    assert "Stage 1" in core_agent.instructions
    assert "per-vulnerability-class" in core_agent.instructions
    assert "<delegatable_skills>" in core_agent.instructions
    assert "Sink-Indexed" in core_agent.instructions

    breach_agent = build_synapse_agent(
        name="BREACH-RCA",
        role="BREACH",
        extra_tools=build_mission_tools(role="BREACH", has_web_search=True),
        include_proxy_tools=True,
        run_as=None,
    )
    assert "caido-curl" in breach_agent.instructions
    assert "make_http_client" in breach_agent.instructions
    assert "negative controls" in breach_agent.instructions
    assert "list_notes()" in breach_agent.instructions
    assert "re-delegate your own task" in breach_agent.instructions
    assert "/home/pentester/.tree-sitter/parsers" in breach_agent.instructions
    assert "/home/pentester/.cache/tree-sitter/lib" not in breach_agent.instructions
    assert "`jwt_tool`" in breach_agent.instructions
    assert "jwt_tool.py" not in breach_agent.instructions

    from synapse.agent.prompt import render_scope_prompt

    scope_with_mcp = render_scope_prompt(
        targets=[{"type": "local_code", "original": "/tmp/app", "workspace_subdir": "app"}],
        mcp_connections=[{"name": "github", "purpose": "Issue tracking"}],
    )
    assert "github" in scope_with_mcp
    assert "list_mcps" not in scope_with_mcp
    assert "search_mcp_tools" not in scope_with_mcp

    _, discovery_body = load_skill_content("analysis/source_aware_discovery", "BREACH")
    assert "UNION SELECT" in discovery_body
    _, counter_body = load_skill_content("analysis/counterevidence", "BREACH")
    assert "Benign-query output scope" in counter_body
    _, pty_body = load_skill_content("tooling/interactive_pty", "BREACH")
    assert "UV_PYTHON_INSTALL_DIR" in pty_body
    assert "3.11" in pty_body and "3.12" in pty_body

    repo_root = SKILLS_ROOT.parents[1]
    forbidden_demo_tokens = ("vampi", "/createdb", "book_title", "error_message_helper")
    for folder in (repo_root / "synapse", repo_root / "containers"):
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.suffix not in {".py", ".md", ".jinja", ".yaml", ".yml", ".sh"}:
                continue
            lowered = path.read_text(encoding="utf-8", errors="replace").lower()
            for token in forbidden_demo_tokens:
                assert token not in lowered, f"Target-specific token {token!r} leaked in {path}"


def test_mend_gate_isolation_and_secret_redaction_rules() -> None:
    mend_agent = build_synapse_agent(
        name="MEND-RCA",
        role="MEND",
        include_proxy_tools=True,
        run_as=None,
    )
    assert "apply_patch" not in mend_agent.instructions
    assert len(mend_agent.capabilities) == 1

    _, fix_ver_body = load_skill_content("analysis/fix_verification", "MEND")
    assert "plaintext passwords" in fix_ver_body
    assert "Do not discover or" not in fix_ver_body
    assert "Do not inspect other files" not in fix_ver_body

    _, mend_body = load_skill_content("analysis/mend_remediation", "MEND")
    assert "already in context" in mend_body
    assert "skipped_checks" in mend_body
    assert "CONTRIBUTING.md" in mend_body
    assert "Before/After table" not in mend_body

    _, gate_body = load_skill_content("analysis/gate_review", "GATE")
    assert "plaintext credentials" in gate_body
    assert "README.md" in gate_body
    assert "submit_gate_verdict" in gate_body
    assert "explicitly asserted the vulnerable behavior" in gate_body
    assert "CONTRIBUTING.md" in gate_body
    assert "Caido" in gate_body

    assert "pr_title" in mend_agent.instructions
    assert "pr_body" in mend_agent.instructions
    assert "asserted the\n  vulnerable behavior" in fix_ver_body
    _, fix_ver_isolated = load_skill_content(
        "analysis/fix_verification",
        "MEND",
        tool_flags={"agent_graph_tools": False, "report_update_tools": False},
    )
    assert "Harness-Managed `GATE` Handoff" in fix_ver_isolated
    assert "Harness-Managed `GATE` Handoff" in mend_agent.instructions
    assert "automatically" in fix_ver_isolated
    assert "never** revert your scratch edits" in fix_ver_isolated

    _, sev_body = load_skill_content("analysis/severity_calibration", "BREACH")
    assert "## Low (CVSS 0.1-3.9)" in sev_body
    assert "## Informational (CVSS 0.0)" in sev_body

    _, ab_body = load_skill_content("tooling/agent_browser", "BREACH")
    assert "Evidence Capture & Reporting Closure" in ab_body

    repo_root = Path(__file__).resolve().parents[1]
    dockerfile_text = (repo_root / "containers" / "Dockerfile").read_text(encoding="utf-8")
    assert "--disable-background-networking" in dockerfile_text
    assert (
        "COPY containers/chromium-offline-policy.json "
        "/etc/chromium/policies/managed/synapse-offline.json"
    ) in dockerfile_text
    assert "/etc/chromium.d/synapse-offline" in dockerfile_text
    policy_doc = json.loads(
        (repo_root / "containers" / "chromium-offline-policy.json").read_text(encoding="utf-8")
    )
    assert policy_doc["BrowserSignin"] == 0
    assert policy_doc["BrowserNetworkTimeQueriesEnabled"] is False
    assert policy_doc["GenAILocalFoundationalModelSettings"] == 1
    assert policy_doc["SyncDisabled"] is True
    assert policy_doc["HomepageLocation"] == "about:blank"
    args_match = re.search(r'ENV AGENT_BROWSER_ARGS="([^"]+)"', dockerfile_text)
    assert args_match is not None
    browser_tokens = [tok.strip() for tok in args_match.group(1).split(",") if tok.strip()]
    assert browser_tokens
    assert all(tok.startswith("--") for tok in browser_tokens), (
        f"Comma-split token missing '--' prefix in AGENT_BROWSER_ARGS: {browser_tokens}"
    )

    _, py_body = load_skill_content("tooling/python", "BREACH")
    assert "/tmp/poc_<task-id>.py" in py_body
    assert "exec_command" in py_body
    assert "request_id" in py_body

    _, sast_body = load_skill_content("custom/source_aware_sast", "BREACH")
    assert "--skip-version-check --disable-telemetry" in sast_body
    assert "'$F($$$ARGS)'" not in sast_body
    assert "Stage-1 Triage Summary Before Handoff" in sast_body

    _, sca_body = load_skill_content("custom/dependency_cve_scanning", "BREACH")
    assert "--skip-version-check --disable-telemetry" in sca_body
    assert "Number of language-specific files num=0" in sca_body

    core_deep = build_synapse_agent(
        name="CORE-deep-mission",
        role="CORE",
        scan_mode="deep",
        extra_tools=build_mission_tools(role="CORE", has_web_search=True),
        run_as=None,
    )
    assert len(core_deep.instructions) < 65_000, (
        f"CORE deep full-mission prompt too large: {len(core_deep.instructions)}"
    )
    _, root_body = load_skill_content("coordination/root_agent", "CORE")
    assert "Four-Stage Dynamic Vulnerability-Class Swarm" in root_body
    assert "Sink-Indexed Attack-Surface Map" in root_body

    breach_prompt = render_system_prompt(
        agent_name="BREACH-skill-routing",
        role="BREACH",
        available_tools=("exec_command", "list_requests", "create_vulnerability_report"),
    )
    assert "save `load_skill`" in breach_prompt


def test_core_delegatable_catalog_aliases_and_browser_hybrid_preloads() -> None:
    core_agent = build_synapse_agent(
        name="CORE-orch",
        role="CORE",
        extra_tools=build_mission_tools(role="CORE", single_agent=False),
        has_web_target=True,
        is_hybrid_mode=True,
        run_as=None,
    )
    assert '<delegatable_skills target_role="BREACH"' in core_agent.instructions
    assert "`tooling/agent_browser`:" in core_agent.instructions
    assert "`vulnerabilities/xss`:" in core_agent.instructions

    for alias, canonical in (
        ("vulnerabilities/authentication", "vulnerabilities/authentication_jwt"),
        ("agent-browser", "tooling/agent_browser"),
        ("vulnerabilities/api_security", "vulnerabilities/broken_function_level_authorization"),
    ):
        assert resolve_skill_name(alias) == canonical

    with pytest.raises(ValueError, match="Closest matches:"):
        validate_requested_skills(["vulnerabilities/sql_injecton"], "BREACH")

    breach_web = build_synapse_agent(
        name="BREACH-web",
        role="BREACH",
        is_whitebox=True,
        has_web_target=True,
        is_hybrid_mode=True,
        run_as=None,
    )
    breach_preloaded = get_agent_preloaded_skills(breach_web)
    assert "scan_modes/default" in breach_preloaded
    assert "tooling/agent_browser" not in breach_preloaded
    assert "analysis/counterevidence" not in breach_preloaded
    assert "analysis/severity_calibration" not in breach_preloaded
    assert "coordination/source_aware_whitebox" not in breach_preloaded
    assert "Combined Mode" in breach_web.instructions
    assert "target.local" in breach_web.instructions

    breach_browser_explicit = build_synapse_agent(
        name="BREACH-xss-browser",
        role="BREACH",
        skills=["vulnerabilities/xss", "tooling/agent_browser"],
        is_whitebox=True,
        has_web_target=True,
        is_hybrid_mode=True,
        run_as=None,
    )
    assert "tooling/agent_browser" in get_agent_preloaded_skills(breach_browser_explicit)

    scope_hybrid = render_scope_prompt(
        targets=[
            {"type": "local_code", "original": "/tmp/app", "workspace_subdir": "app"},
            {"type": "web_application", "original": "http://host.docker.internal:3000"},
        ],
        workspace_mounts=[{"target": "/workspace/app", "read_only": True}],
        role="CORE",
    )
    assert "Combined (Hybrid) Mode" in scope_hybrid


def test_skill_aliases_and_chromium_offline_hardening() -> None:
    for alias, canonical in (
        ("path_traversal_lfi", "vulnerabilities/path_traversal_lfi_rfi"),
        ("lfi", "vulnerabilities/path_traversal_lfi_rfi"),
        ("rfi", "vulnerabilities/path_traversal_lfi_rfi"),
        ("vulnerabilities/lfi", "vulnerabilities/path_traversal_lfi_rfi"),
        ("sqli", "vulnerabilities/sql_injection"),
        ("nosqli", "vulnerabilities/nosql_injection"),
        ("nosql", "vulnerabilities/nosql_injection"),
        ("vulnerabilities/nosql", "vulnerabilities/nosql_injection"),
        ("file_upload", "vulnerabilities/insecure_file_uploads"),
        ("jwt", "vulnerabilities/authentication_jwt"),
        ("bola", "vulnerabilities/idor"),
        ("vulnerabilities/bola", "vulnerabilities/idor"),
    ):
        assert resolve_skill_name(alias) == canonical

    repo_root = Path(__file__).resolve().parents[1]
    policy_doc = json.loads(
        (repo_root / "containers" / "chromium-offline-policy.json").read_text(encoding="utf-8")
    )
    assert policy_doc["BackgroundModeEnabled"] is False
    assert policy_doc["SpellCheckServiceEnabled"] is False
    assert policy_doc["PasswordLeakDetectionEnabled"] is False
    assert policy_doc["PasswordManagerEnabled"] is False

    dockerfile_text = (repo_root / "containers" / "Dockerfile").read_text(encoding="utf-8")
    assert "--disable-component-update" in dockerfile_text
    assert "--disable-dev-shm-usage" in dockerfile_text
    assert "PasswordLeakDetection" in dockerfile_text
    assert "OptimizationHints" in dockerfile_text
    # Offline C++ Node native addon build toolchain & smoke test
    for token in (
        "g++",
        "make",
        "pkg-config",
        "libnode-dev",
        "node-gyp@latest",
        "/usr/local/bin/python3-gyp",
        "npm_config_nodedir=/usr",
        "node-gyp rebuild --nodedir=/usr --python=/usr/local/bin/python3-gyp",
    ):
        assert token in dockerfile_text, (
            f"Missing native addon toolchain token in Dockerfile: {token}"
        )


def test_web_surface_discovery_skill_aliases_and_no_speed_priming() -> None:
    breach_skills = get_available_skills("BREACH")
    core_skills = get_available_skills("CORE")
    assert "reconnaissance/web_surface_discovery" in breach_skills
    assert "reconnaissance/web_surface_discovery" not in core_skills

    for alias in (
        "web_surface_discovery",
        "web_recon",
        "surface_discovery",
        "endpoint_enumeration",
    ):
        assert resolve_skill_name(alias) == "reconnaissance/web_surface_discovery"

    _, with_notes = load_skill_content(
        "reconnaissance/web_surface_discovery",
        "BREACH",
        tool_flags={"notes_tools": True},
    )
    assert "create_note" in with_notes
    _, without_notes = load_skill_content(
        "reconnaissance/web_surface_discovery",
        "BREACH",
        tool_flags={"notes_tools": False},
    )
    assert "create_note" not in without_notes

    core_agent = build_synapse_agent(
        name="CORE-contract",
        role="CORE",
        extra_tools=build_mission_tools(role="CORE", single_agent=False, has_web_search=True),
        has_web_target=True,
        run_as=None,
    )
    assert "`reconnaissance/web_surface_discovery`:" in core_agent.instructions
    assert "Stage 1 Acceptance Gate" in core_agent.instructions
    assert "4-Part Delegation Contract" in core_agent.instructions
    assert "Pivot-to-Escalation" in core_agent.instructions

    breach_agent = build_synapse_agent(
        name="BREACH-contract",
        role="BREACH",
        extra_tools=build_mission_tools(role="BREACH", has_web_search=True),
        has_web_target=True,
        run_as=None,
    )
    for marker in (
        "<persistence_and_escalation>",
        "<error_and_blocker_recovery>",
        "<pre_finish_self_audit>",
    ):
        assert marker in breach_agent.instructions

    forbidden_speed_phrases = (
        "fast recon",
        "fast surface",
        "rapid surface",
        "rapid black-box",
        "quick scan",
        "terse debrief",
    )
    files_to_check = (
        PROMPTS_DIR / "system_prompt.jinja",
        PROMPTS_DIR / "scope.jinja",
        SKILLS_ROOT / "coordination" / "root_agent.md",
        SKILLS_ROOT / "coordination" / "source_aware_whitebox.md",
        SKILLS_ROOT / "scan_modes" / "default.md",
        SKILLS_ROOT / "reconnaissance" / "web_surface_discovery.md",
    )
    for file_path in files_to_check:
        lowered = file_path.read_text(encoding="utf-8").lower()
        for phrase in forbidden_speed_phrases:
            assert phrase not in lowered, f"Speed-priming phrase {phrase!r} in {file_path}"

    js_text = (SKILLS_ROOT / "reconnaissance" / "js_analysis.md").read_text(encoding="utf-8")
    assert "chunk_ref_re" in js_text
    assert 're.compile(r\'["\\\']((?:/api|/admin|/internal|/v[0-9]+|/graphql)' not in js_text

    wsd_text = (SKILLS_ROOT / "reconnaissance" / "web_surface_discovery.md").read_text(
        encoding="utf-8"
    )
    assert "-duc" in wsd_text
    assert "-rate 25" in wsd_text
    assert "-O simple" in wsd_text
    assert "/tmp/js_triage.py" in wsd_text

    katana_text = (SKILLS_ROOT / "tooling" / "katana.md").read_text(encoding="utf-8")
    assert "-duc" in katana_text

    ffuf_text = (SKILLS_ROOT / "tooling" / "ffuf.md").read_text(encoding="utf-8")
    assert "-O simple|json" in ffuf_text


@pytest.mark.asyncio
async def test_phase2_load_skill_compact_partial_batch_and_preloaded_header() -> None:
    prompt_txt = render_system_prompt(agent_name="B-Pre", role="BREACH", skills=["xss"])
    assert "Preloaded Skills (already injected above; do not re-load):" in prompt_txt

    ctx = ToolContext(
        context={"role": "BREACH", "preloaded_skills": set()},
        tool_name="load_skill",
        tool_call_id="c-p2",
        tool_arguments='{"skills":["idor"]}',
    )
    single_res = json.loads(
        await load_skill.on_invoke_tool(ctx, json.dumps({"skills": ["idor"]}))
    )
    assert single_res["success"] is True
    assert "content" not in single_res
    assert "content" in single_res["results"][0]

    partial_res = json.loads(
        await load_skill.on_invoke_tool(ctx, json.dumps({"skills": ["xxe", "nonexistent_x"]}))
    )
    assert partial_res["success"] is True
    assert [r["skill"] for r in partial_res["results"]] == ["vulnerabilities/xxe"]
    assert len(partial_res["errors"]) == 1


def test_phase3_core_readonly_proxy_catalog_triggers_and_js_snippet() -> None:
    from synapse.skills import render_delegatable_skills_catalog_xml

    core_mission_tools = build_mission_tools(role="CORE", has_web_search=True)
    core_tool_names = {t.name for t in core_mission_tools}
    expected_readonly = {"list_requests", "view_request", "list_sitemap", "view_sitemap_entry"}
    assert expected_readonly <= core_tool_names
    assert "repeat_request" not in core_tool_names
    assert "scope_rules" not in core_tool_names

    core_agent = build_synapse_agent(
        name="CORE-proxy",
        role="CORE",
        extra_tools=core_mission_tools,
        run_as=None,
    )
    core_agent_tools = {t.name for t in core_agent.tools}
    assert expected_readonly <= core_agent_tools
    assert "repeat_request" not in core_agent_tools
    assert "scope_rules" not in core_agent_tools
    assert resolve_skill_name("analysis/fix_verification") == "remediation/fix_verification"
    assert resolve_skill_name("analysis/gate_review") == "remediation/gate_review"
    assert resolve_skill_name("analysis/mend_remediation") == "remediation/mend_remediation"

    # Full routing triggers ("Use when/for ...") preserved in delegatable catalog XML.
    delegatable = render_delegatable_skills_catalog_xml("BREACH")
    assert "Use when" in delegatable or "Use for" in delegatable

    # Verify the js_analysis.md origin_root snippet executes without unhashable list TypeError.
    seen = {"https://app.example.com:8443/static/main.js", "http://127.0.0.1:3000/app.js"}
    origin_roots = {tuple(u.split("/", 3)[:3]) for u in seen if "://" in u}
    origins = {"/".join(origin_root) for origin_root in origin_roots}
    assert origins == {"https://app.example.com:8443", "http://127.0.0.1:3000"}

    # Zero speed-priming words across Phase-3 edited prompt & skill files.
    speed_re = re.compile(r"\b(fast|rapid|quick|terse|brief)\b", re.IGNORECASE)
    for rel_path in (
        PROMPTS_DIR / "system_prompt.jinja",
        SKILLS_ROOT / "coordination" / "root_agent.md",
        SKILLS_ROOT / "coordination" / "source_aware_whitebox.md",
        SKILLS_ROOT / "scan_modes" / "default.md",
        SKILLS_ROOT / "reconnaissance" / "web_surface_discovery.md",
    ):
        text = rel_path.read_text(encoding="utf-8")
        assert not speed_re.findall(text), f"Speed word in {rel_path}: {speed_re.findall(text)}"


def test_anti_suppression_sqlite_spa_and_safe_mutation_contracts() -> None:
    sqli_text = (SKILLS_ROOT / "vulnerabilities" / "sql_injection.md").read_text(encoding="utf-8")
    assert "### SQLite" in sqli_text
    assert "sqlite_master" in sqli_text
    assert "sqlite_version()" in sqli_text
    assert "Never silently drop a confirmed server-side SQL injection" in sqli_text

    browser_text = (SKILLS_ROOT / "tooling" / "agent_browser.md").read_text(encoding="utf-8")
    assert "#fragment" in browser_text
    assert 'method="DOM"' in browser_text

    xss_text = (SKILLS_ROOT / "vulnerabilities" / "xss.md").read_text(encoding="utf-8")
    assert "#fragment" in xss_text
    assert 'method="DOM"' in xss_text

    core_agent = build_synapse_agent(
        name="CORE-RCA",
        role="CORE",
        extra_tools=build_mission_tools(role="CORE", single_agent=False, has_web_search=True),
        has_web_target=True,
        run_as=None,
    )
    assert "Safe Synthetic-Account Mutations" in core_agent.instructions

    breach_agent = build_synapse_agent(
        name="BREACH-RCA",
        role="BREACH",
        extra_tools=build_mission_tools(role="BREACH", has_web_search=True),
        has_web_target=True,
        run_as=None,
    )
    assert "Safe Synthetic-Account Mutations" in breach_agent.instructions
    assert "File Confirmed Primitives, Never Drop" in breach_agent.instructions
    assert 'principal="<name>"' in breach_agent.instructions

    _, root_body = load_skill_content("coordination/root_agent", "CORE")
    assert "Extraction & Reporting Follow-Up Hunter" in root_body
    assert "non-destructive" in root_body

    _, default_body = load_skill_content("scan_modes/default", "BREACH")
    assert 'send_request(..., principal="<name>")' in default_body
    assert "never silently discard a confirmed server-side injection" in default_body

    # General-purpose system intelligence restoration contracts (target-agnostic).
    assert "Script-First Batching & Token Hygiene" in breach_agent.instructions
    assert "caido_api.make_http_client()" in breach_agent.instructions
    assert "Structural Surface Matching" in root_body
    assert "CLI, Library, Daemon, Native Binary, or Custom Parser" in root_body
    assert "Cloud, IaC, Kubernetes, or CI/CD Pipelines" in root_body
    assert "LLM, RAG & Agentic Systems" in root_body
    assert "Escalation Priority Tiers" in root_body

    sqlmap_text = (SKILLS_ROOT / "tooling" / "sqlmap.md").read_text(encoding="utf-8")
    assert "--technique=BEU" in sqlmap_text

    jwt_text = (SKILLS_ROOT / "vulnerabilities" / "authentication_jwt.md").read_text(
        encoding="utf-8"
    )
    assert "jwt_tool" in jwt_text
    assert 'create_note(category="pivot")' in jwt_text

    mass_assign_text = (SKILLS_ROOT / "vulnerabilities" / "mass_assignment.md").read_text(
        encoding="utf-8"
    )
    assert "Dual-Path" in mass_assign_text
    assert "JWT claim decode" in mass_assign_text

    # FIRST.org CVSS v3.1 Safe PoC vs. Blast Radius & Stage-4 Objective-Mismatch QA contracts.
    _, sev_cal_core = load_skill_content("analysis/severity_calibration", "CORE")
    assert "Safe PoC Scope vs. Architectural Blast Radius" in sev_cal_core
    assert "reasonable worst-case" in sev_cal_core
    assert "Independent Trust-Boundary" in sev_cal_core
    assert "Objective-Mismatch QA Gate" in root_body
    assert "update_coverage" in root_body
    assert "objective metric/evidence" in core_agent.instructions
