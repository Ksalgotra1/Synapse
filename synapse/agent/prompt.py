"""Role-aware Jinja system and scope prompt rendering."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jinja2


if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, Sequence

    from synapse.skills import SkillMetadata

from synapse.skills import (
    RoleType,
    _render_skill_entry,
    _resolve_in_catalog,
    _validate_in_catalog,
    discover_skills,
    render_delegatable_skills_catalog_xml,
    render_skills_catalog_xml,
)


PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"

_JINJA_ENV = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(PROMPTS_DIR)),
    autoescape=False,  # nosec B701  # noqa: S701 - LLM text, not HTML
    trim_blocks=True,
    lstrip_blocks=True,
)

_PROXY_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "list_requests",
        "view_request",
        "repeat_request",
        "send_request",
        "list_sitemap",
        "view_sitemap_entry",
        "scope_rules",
    }
)
_CODE_TOOL_NAMES: frozenset[str] = frozenset(
    {"read_file", "search_code", "list_files", "ast_search"}
)
_AUTH_VAULT_TOOL_NAMES: frozenset[str] = frozenset(
    {"register_principal", "list_principals", "diff_replay"}
)
_CALLBACK_TOOL_NAMES: frozenset[str] = frozenset({"create_callback_url", "poll_callbacks"})
_AGENT_GRAPH_TOOL_NAMES: frozenset[str] = frozenset(
    {"create_agent", "view_agent_graph", "send_message_to_agent", "wait_for_agents", "stop_agent"}
)
_THREAT_MODEL_TOOL_NAMES: frozenset[str] = frozenset(
    {"get_threat_model", "save_threat_model", "amend_threat_model"}
)
_COVERAGE_TOOL_NAMES: frozenset[str] = frozenset(
    {"record_coverage", "update_coverage", "list_coverage"}
)
_REPORT_READ_TOOL_NAMES: frozenset[str] = frozenset({"get_report", "list_reports"})
_NOTE_TOOL_NAMES: frozenset[str] = frozenset(
    {"create_note", "list_notes", "get_note", "update_note", "delete_note"}
)
_TODO_TOOL_NAMES: frozenset[str] = frozenset(
    {"create_todo", "list_todos", "update_todo", "mark_todo_done"}
)


@dataclass(frozen=True)
class ToolCapabilityFlags:
    """Boolean prompt/skill capability flags derived from actually registered tools."""

    has_shell: bool = True
    has_filesystem: bool = False
    has_view_image: bool = True
    has_proxy: bool = True
    has_agent_graph: bool = False
    has_threat_model: bool = False
    has_threat_model_write: bool = False
    has_coverage: bool = False
    has_reporting: bool = False
    has_report_read: bool = False
    has_report_update: bool = False
    has_report_delete: bool = False
    has_dependency_reporting: bool = False
    has_notes: bool = False
    has_todos: bool = False
    has_web_search: bool = False
    has_wait_for_user: bool = False
    has_code_tools: bool = False
    has_auth_vault: bool = False
    has_auth_vault_write: bool = False
    has_callbacks: bool = False
    has_proxy_active: bool = False

    def to_skill_context(self) -> dict[str, bool]:
        """Return template context flags consumed by ``template: jinja`` skills."""
        return {
            "coverage_tools": self.has_coverage,
            "threat_model_tools": self.has_threat_model,
            "threat_model_write_tools": self.has_threat_model_write,
            "agent_graph_tools": self.has_agent_graph,
            "reporting_tools": self.has_reporting,
            "report_read_tools": self.has_report_read,
            "report_update_tools": self.has_report_update,
            "report_delete_tools": self.has_report_delete,
            "dependency_reporting_tools": self.has_dependency_reporting,
            "notes_tools": self.has_notes,
            "web_search_tools": self.has_web_search,
            "filesystem_tools": self.has_filesystem,
        }

    def to_prompt_context(self) -> dict[str, bool]:
        """Return template context flags consumed by ``system_prompt.jinja``."""
        return {**asdict(self), "coverage_tools": self.has_coverage}


def resolve_tool_flags(
    available_tools: Collection[str] | None,
    *,
    role: RoleType,
    report_tool: str = "create_vulnerability_report",
    coverage_tools: bool | None = None,
) -> ToolCapabilityFlags:
    """Derive ``ToolCapabilityFlags`` from registered tool names or default core capabilities."""
    if available_tools is None:
        return ToolCapabilityFlags(
            has_shell=(role != "CORE"),
            has_filesystem=False,
            has_view_image=role in ("CORE", "BREACH"),
            has_proxy=True,
            has_proxy_active=(role != "CORE"),
            has_threat_model_write=(role == "CORE"),
            has_coverage=bool(coverage_tools) if coverage_tools is not None else False,
        )

    tool_set = frozenset(available_tools)
    return ToolCapabilityFlags(
        has_shell="exec_command" in tool_set,
        has_filesystem="apply_patch" in tool_set,
        has_view_image="view_image" in tool_set,
        has_proxy=bool(tool_set & _PROXY_TOOL_NAMES),
        has_proxy_active=bool(tool_set & {"repeat_request", "send_request", "scope_rules"}),
        has_agent_graph=bool(tool_set & _AGENT_GRAPH_TOOL_NAMES),
        has_threat_model=bool(tool_set & _THREAT_MODEL_TOOL_NAMES),
        has_threat_model_write=bool(tool_set & {"save_threat_model", "amend_threat_model"}),
        has_coverage=(
            bool(coverage_tools)
            if coverage_tools is not None
            else bool(tool_set & _COVERAGE_TOOL_NAMES)
        ),
        has_reporting=(report_tool in tool_set) or ("create_vulnerability_report" in tool_set),
        has_report_read=bool(tool_set & _REPORT_READ_TOOL_NAMES),
        has_report_update="update_vulnerability_report" in tool_set,
        has_report_delete="delete_vulnerability_report" in tool_set,
        has_dependency_reporting="create_dependency_report" in tool_set,
        has_notes=bool(tool_set & _NOTE_TOOL_NAMES),
        has_todos=bool(tool_set & _TODO_TOOL_NAMES),
        has_web_search="web_search" in tool_set,
        has_wait_for_user="wait_for_user" in tool_set,
        has_code_tools=bool(tool_set & _CODE_TOOL_NAMES),
        has_auth_vault=bool(tool_set & _AUTH_VAULT_TOOL_NAMES),
        has_auth_vault_write=bool(tool_set & {"register_principal", "diff_replay"}),
        has_callbacks=bool(tool_set & _CALLBACK_TOOL_NAMES),
    )


def _safe_load_from_catalog(
    name: str,
    role: RoleType,
    catalog: dict[str, SkillMetadata],
    *,
    supports_images: bool = True,
    coverage_tools: bool = False,
    tool_flags: Mapping[str, bool] | None = None,
) -> tuple[str, str] | None:
    resolved = _resolve_in_catalog(name, catalog)
    if resolved is None:
        return None
    try:
        canonical = _validate_in_catalog([resolved], role, max_skills=1, catalog=catalog)[0]
    except ValueError:
        return None
    return _render_skill_entry(
        canonical,
        catalog[canonical],
        role,
        supports_images=supports_images,
        coverage_tools=coverage_tools,
        tool_flags=tool_flags,
    )


_LIVE_TARGET_TYPES = frozenset({"web_application", "ip_address", "domain", "url"})
_CODE_TARGET_TYPES = frozenset({"local_code", "repository", "git_repo"})
_CLOUD_TARGET_TYPES = frozenset({"cloud", "aws", "gcp", "azure", "kubernetes", "infrastructure"})


def classify_target_archetypes(
    targets: Sequence[Mapping[str, Any]] | None,
    *,
    is_whitebox: bool | None = None,
) -> dict[str, bool]:
    """Classify target descriptors into structural archetypes without stack heuristics."""
    items = list(targets or ())
    has_live = any(
        str(t.get("type") or "").strip().lower() in _LIVE_TARGET_TYPES
        or str(t.get("original") or "").strip().lower().startswith(("http://", "https://"))
        for t in items
    )
    has_code = (
        any(str(t.get("type") or "").strip().lower() in _CODE_TARGET_TYPES for t in items)
        if is_whitebox is None
        else bool(is_whitebox)
    )
    has_cloud = any(
        str(t.get("type") or "").strip().lower() in _CLOUD_TARGET_TYPES
        for t in items
    )
    return {
        "web_api": has_live,
        "cli_library": has_code and not has_live and not has_cloud,
        "cloud_iac": has_cloud,
        "whitebox": has_code,
        "hybrid": has_live and has_code,
    }


def classify_target_modes(
    targets: Sequence[Mapping[str, Any]] | None,
    *,
    is_whitebox: bool | None = None,
) -> tuple[bool, bool]:
    """Return ``(has_web_target, is_hybrid_mode)`` inferred from target descriptors."""
    modes = classify_target_archetypes(targets, is_whitebox=is_whitebox)
    return (modes["web_api"] or not modes["whitebox"]), modes["hybrid"]


def _default_shared_skill_names(
    role: RoleType,
    *,
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    has_web_target: bool = False,
) -> list[str]:
    """Return ordered lean baseline shared skills preloaded before ``<cache_point>``."""
    _ = scan_mode, has_web_target
    names: list[str] = []
    if role == "CORE":
        names.extend(
            [
                "coordination/root_agent",
                "analysis/severity_calibration",
            ]
        )
        if is_diff_scoped:
            names.append("scan_modes/diff")
        if is_whitebox:
            names.append("coordination/source_aware_whitebox")
    elif role == "BREACH":
        names.extend(["scan_modes/default", "analysis/severity_calibration"])
        if is_diff_scoped:
            names.append("scan_modes/diff")
    elif role == "MEND":
        names.extend(
            [
                "remediation/fix_verification",
                "remediation/mend_remediation",
                "tooling/python",
            ]
        )
    elif role == "GATE":
        names.extend(
            [
                "remediation/fix_verification",
                "remediation/gate_review",
            ]
        )
    return names


def resolve_preloaded_skill_names(
    role: RoleType,
    *,
    requested_skills: Sequence[str] | None = None,
    scan_mode: str = "default",
    is_whitebox: bool = True,
    is_diff_scoped: bool = False,
    has_web_target: bool = False,
    skills_dir: Path | None = None,
) -> tuple[str, ...]:
    """Return deduplicated canonical names for shared + requested skills of *role*."""
    catalog = discover_skills(skills_dir)
    ordered: list[str] = []
    seen: set[str] = set()
    for name in _default_shared_skill_names(
        role,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        has_web_target=has_web_target,
    ):
        resolved = _resolve_in_catalog(name, catalog)
        if resolved is not None and resolved not in seen:
            seen.add(resolved)
            ordered.append(resolved)
    if requested_skills:
        for canonical in _validate_in_catalog(
            requested_skills, role, max_skills=5, catalog=catalog
        ):
            if canonical not in seen:
                seen.add(canonical)
                ordered.append(canonical)
    return tuple(ordered)


def resolve_preloaded_skills(
    role: RoleType,
    *,
    requested_skills: Sequence[str] | None = None,
    scan_mode: str = "default",
    is_whitebox: bool = True,
    is_diff_scoped: bool = False,
    has_web_target: bool = False,
    skills_dir: Path | None = None,
    supports_images: bool = True,
    coverage_tools: bool | None = None,
    available_tools: Collection[str] | None = None,
) -> list[tuple[str, str]]:
    """Resolve role-permitted ``(canonical_name, markdown_body)`` preloads (requested first)."""
    catalog = discover_skills(skills_dir)
    flags = resolve_tool_flags(available_tools, role=role, coverage_tools=coverage_tools)
    skill_ctx = flags.to_skill_context()
    candidate_names: list[str] = []
    if requested_skills:
        candidate_names.extend(
            _validate_in_catalog(requested_skills, role, max_skills=5, catalog=catalog)
        )
    candidate_names.extend(
        _default_shared_skill_names(
            role,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            has_web_target=has_web_target,
        )
    )

    loaded: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name in candidate_names:
        pair = _safe_load_from_catalog(
            name,
            role,
            catalog,
            supports_images=supports_images,
            coverage_tools=flags.has_coverage,
            tool_flags=skill_ctx,
        )
        if pair is not None and pair[0] not in seen:
            seen.add(pair[0])
            loaded.append(pair)
    return loaded


def render_system_prompt(
    *,
    agent_name: str,
    role: RoleType = "BREACH",
    skills: Sequence[str] | None = None,
    scan_mode: str = "default",
    is_whitebox: bool = True,
    is_diff_scoped: bool = False,
    has_web_target: bool = False,
    is_hybrid_mode: bool = False,
    parallel_tool_calls: bool = False,
    interactive: bool = False,
    report_tool: str = "create_vulnerability_report",
    coverage_tools: bool | None = None,
    available_tools: Collection[str] | None = None,
    supports_images: bool = True,
    extra_context: str | None = None,
    runtime_policy_lines: Sequence[str] | None = None,
    skills_dir: Path | None = None,
) -> str:
    """Render ``system_prompt.jinja`` for *role* with shared prefix + ``<cache_point>``."""
    catalog = discover_skills(skills_dir)
    flags = resolve_tool_flags(
        available_tools,
        role=role,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
    )
    skill_ctx = flags.to_skill_context()

    shared_pairs: list[tuple[str, str]] = []
    shared_seen: set[str] = set()
    for name in _default_shared_skill_names(
        role,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        has_web_target=has_web_target,
    ):
        pair = _safe_load_from_catalog(
            name,
            role,
            catalog,
            supports_images=supports_images,
            coverage_tools=flags.has_coverage,
            tool_flags=skill_ctx,
        )
        if pair is not None and pair[0] not in shared_seen:
            shared_seen.add(pair[0])
            shared_pairs.append(pair)

    shared_only_seen = set(shared_seen)
    requested_pairs: list[tuple[str, str]] = []
    if skills:
        validated = _validate_in_catalog(skills, role, max_skills=5, catalog=catalog)
        for canonical in validated:
            if canonical in shared_seen:
                continue
            pair = _safe_load_from_catalog(
                canonical,
                role,
                catalog,
                supports_images=supports_images,
                coverage_tools=flags.has_coverage,
                tool_flags=skill_ctx,
            )
            if pair is not None and pair[0] not in shared_seen:
                shared_seen.add(pair[0])
                requested_pairs.append(pair)

    catalog_xml = render_skills_catalog_xml(
        role,
        skills_dir=skills_dir,
        exclude_skills=shared_only_seen,
        catalog=catalog,
    )
    delegatable_skills_xml = (
        render_delegatable_skills_catalog_xml("BREACH", skills_dir=skills_dir, catalog=catalog)
        if role == "CORE"
        else ""
    )
    template = _JINJA_ENV.get_template("system_prompt.jinja")
    return template.render(
        agent_name=agent_name,
        role=role,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        has_web_target=has_web_target,
        is_hybrid_mode=is_hybrid_mode,
        parallel_tool_calls=parallel_tool_calls,
        interactive=interactive,
        report_tool=report_tool,
        extra_context=extra_context,
        runtime_policy_lines=list(runtime_policy_lines or ()),
        shared_skills=shared_pairs,
        requested_skills=requested_pairs,
        skills_catalog_xml=catalog_xml,
        delegatable_skills_xml=delegatable_skills_xml,
        **flags.to_prompt_context(),
    )


def render_scope_prompt(
    *,
    targets: Sequence[Mapping[str, Any]],
    workspace_mounts: Sequence[Mapping[str, Any]] = (),
    instruction: str | None = None,
    scan_mode: str = "default",
    role: RoleType = "BREACH",
    diff_scope: str | None = None,
    mcp_connections: Sequence[Mapping[str, Any]] = (),
    excluded_paths: Sequence[str] = (),
) -> str:
    """Render ``scope.jinja`` as the initial user mission task prompt."""
    has_web_target, is_hybrid_mode = classify_target_modes(targets)
    template = _JINJA_ENV.get_template("scope.jinja")
    return template.render(
        targets=targets,
        workspace_mounts=workspace_mounts,
        instruction=instruction,
        scan_mode=scan_mode,
        role=role,
        diff_scope=diff_scope,
        mcp_connections=mcp_connections,
        excluded_paths=list(excluded_paths),
        has_web_target=has_web_target,
        is_hybrid_mode=is_hybrid_mode,
    )


__all__ = [
    "PROMPTS_DIR",
    "ToolCapabilityFlags",
    "classify_target_archetypes",
    "classify_target_modes",
    "render_scope_prompt",
    "render_system_prompt",
    "resolve_preloaded_skill_names",
    "resolve_preloaded_skills",
    "resolve_tool_flags",
]
