"""Role-scoped 3-tier Markdown/Jinja skill catalog, mtime caching, and overrides."""

from __future__ import annotations

import difflib
import os
from pathlib import Path
from typing import TYPE_CHECKING

from synapse.skills._cache import (
    ALLOWED_RESOURCE_DIRS,
    DEFAULT_SKILL_TOOL_FLAGS,
    RoleType,
    SkillMetadata,
    clear_all_caches,
    discover_from_roots,
    render_skill_entry,
)


if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, Sequence


SKILLS_ROOT = Path(__file__).resolve().parent
SKILLS_DIR_ENV = "SYNAPSE_SKILLS_DIR"

INTERNAL_SKILL_CATEGORIES: frozenset[str] = frozenset({"scan_modes", "coordination"})

ALLOWED_SKILL_CATEGORIES_BY_ROLE: dict[RoleType, frozenset[str]] = {
    "CORE": frozenset({"coordination", "scan_modes", "analysis"}),
    "BREACH": frozenset(
        {
            "analysis",
            "cloud",
            "coordination",
            "custom",
            "frameworks",
            "protocols",
            "reconnaissance",
            "scan_modes",
            "technologies",
            "tooling",
            "vulnerabilities",
            "root",
        }
    ),
    "MEND": frozenset({"analysis", "frameworks", "remediation", "tooling"}),
    "GATE": frozenset({"analysis", "remediation"}),
}

_SKILL_NAME_ALIASES: dict[str, str] = {
    "bfla": "vulnerabilities/broken_function_level_authorization",
    "vulnerabilities/bfla": "vulnerabilities/broken_function_level_authorization",
    "api_security": "vulnerabilities/broken_function_level_authorization",
    "vulnerabilities/api_security": "vulnerabilities/broken_function_level_authorization",
    "authentication": "vulnerabilities/authentication_jwt",
    "vulnerabilities/authentication": "vulnerabilities/authentication_jwt",
    "jwt": "vulnerabilities/authentication_jwt",
    "vulnerabilities/jwt": "vulnerabilities/authentication_jwt",
    "agent-browser": "tooling/agent_browser",
    "agent_browser": "tooling/agent_browser",
    "browser": "tooling/agent_browser",
    "deserialization": "vulnerabilities/insecure_deserialization",
    "vulnerabilities/deserialization": "vulnerabilities/insecure_deserialization",
    "path_traversal": "vulnerabilities/path_traversal_lfi_rfi",
    "vulnerabilities/path_traversal": "vulnerabilities/path_traversal_lfi_rfi",
    "path_traversal_lfi": "vulnerabilities/path_traversal_lfi_rfi",
    "vulnerabilities/path_traversal_lfi": "vulnerabilities/path_traversal_lfi_rfi",
    "lfi": "vulnerabilities/path_traversal_lfi_rfi",
    "vulnerabilities/lfi": "vulnerabilities/path_traversal_lfi_rfi",
    "rfi": "vulnerabilities/path_traversal_lfi_rfi",
    "vulnerabilities/rfi": "vulnerabilities/path_traversal_lfi_rfi",
    "sqli": "vulnerabilities/sql_injection",
    "vulnerabilities/sqli": "vulnerabilities/sql_injection",
    "nosqli": "vulnerabilities/nosql_injection",
    "nosql": "vulnerabilities/nosql_injection",
    "vulnerabilities/nosqli": "vulnerabilities/nosql_injection",
    "vulnerabilities/nosql": "vulnerabilities/nosql_injection",
    "file_upload": "vulnerabilities/insecure_file_uploads",
    "file_uploads": "vulnerabilities/insecure_file_uploads",
    "vulnerabilities/file_upload": "vulnerabilities/insecure_file_uploads",
    "bola": "vulnerabilities/idor",
    "vulnerabilities/bola": "vulnerabilities/idor",
    "spring": "frameworks/springboot",
    "frameworks/spring": "frameworks/springboot",
    "oauth_oidc": "protocols/oauth",
    "protocols/oauth_oidc": "protocols/oauth",
    "aws_iam_s3": "cloud/aws",
    "cloud/aws_iam_s3": "cloud/aws",
    "dependency_audit": "custom/dependency_cve_scanning",
    "reconnaissance/dependency_audit": "custom/dependency_cve_scanning",
    "web_surface_discovery": "reconnaissance/web_surface_discovery",
    "web_recon": "reconnaissance/web_surface_discovery",
    "reconnaissance/web_recon": "reconnaissance/web_surface_discovery",
    "surface_discovery": "reconnaissance/web_surface_discovery",
    "reconnaissance/surface_discovery": "reconnaissance/web_surface_discovery",
    "endpoint_enumeration": "reconnaissance/web_surface_discovery",
    "reconnaissance/endpoint_enumeration": "reconnaissance/web_surface_discovery",
    "analysis/fix_verification": "remediation/fix_verification",
    "analysis/gate_review": "remediation/gate_review",
    "analysis/mend_remediation": "remediation/mend_remediation",
}

_EXTRA_SKILL_DIRS: list[Path] = []
_PRIORITY_SKILL_DIRS: set[Path] = set()

# Re-export internal helper names used cleanly by synapse.agent.prompt.
_render_skill_entry = render_skill_entry


def clear_skill_caches() -> None:
    """Clear parsed frontmatter, compiled Jinja templates, and directory catalog caches."""
    clear_all_caches()


def register_skill_dir(path: str | Path, *, priority: bool = False) -> None:
    """Register an additional skill root searched ahead of packaged skills."""
    resolved = Path(path).expanduser().resolve()
    if priority:
        _PRIORITY_SKILL_DIRS.add(resolved)
    if resolved not in _EXTRA_SKILL_DIRS:
        _EXTRA_SKILL_DIRS.append(resolved)
    clear_skill_caches()


def clear_registered_skill_dirs() -> None:
    """Reset registered custom skill directories and caches (mainly for tests)."""
    _EXTRA_SKILL_DIRS.clear()
    _PRIORITY_SKILL_DIRS.clear()
    clear_skill_caches()


def _env_skill_dirs() -> tuple[Path, ...]:
    raw = os.environ.get(SKILLS_DIR_ENV, "")
    dirs: list[Path] = []
    for entry in raw.split(os.pathsep):
        cleaned = entry.strip()
        if cleaned:
            candidate = Path(cleaned).expanduser()
            if candidate not in dirs:
                dirs.append(candidate)
    return tuple(dirs)


def skill_search_dirs(skills_dir: Path | None = None) -> tuple[Path, ...]:
    """Return existing skill directories in resolution order (highest precedence first)."""
    if skills_dir is not None:
        return (skills_dir,) if skills_dir.is_dir() else ()
    roots: list[Path] = [d for d in reversed(_EXTRA_SKILL_DIRS) if d.is_dir()]
    for env_dir in _env_skill_dirs():
        if env_dir.is_dir() and env_dir not in roots:
            roots.append(env_dir)
    if SKILLS_ROOT.is_dir() and SKILLS_ROOT not in roots:
        roots.append(SKILLS_ROOT)
    return tuple(roots)


def _is_priority_root(root: Path, skills_dir: Path | None) -> bool:
    return skills_dir is None and (root in _PRIORITY_SKILL_DIRS or root in _env_skill_dirs())


def discover_skills(skills_dir: Path | None = None) -> dict[str, SkillMetadata]:
    """Scan *skills_dir* (or configured roots) for selectable Markdown skills."""
    roots = skill_search_dirs(skills_dir)
    root_pairs = tuple((root, _is_priority_root(root, skills_dir)) for root in roots)
    return discover_from_roots(root_pairs)


def _resolve_in_catalog(skill_name: str, catalog: dict[str, SkillMetadata]) -> str | None:
    cleaned = skill_name.strip().removesuffix("/SKILL.md").removesuffix(".md").strip("/")
    if cleaned in catalog:
        return cleaned
    aliased = _SKILL_NAME_ALIASES.get(cleaned)
    if aliased is not None and aliased in catalog:
        return aliased
    matches = [name for name, meta in catalog.items() if meta.slug == cleaned]
    return matches[0] if len(matches) == 1 else None


def resolve_skill_name(skill_name: str, skills_dir: Path | None = None) -> str | None:
    """Resolve an exact ``category/slug``, alias, or unique ``slug`` to canonical form."""
    return _resolve_in_catalog(skill_name, discover_skills(skills_dir))


def get_available_skills(
    role: RoleType,
    *,
    skills_dir: Path | None = None,
    catalog: dict[str, SkillMetadata] | None = None,
) -> dict[str, SkillMetadata]:
    """Return mapping of canonical skill names permitted for *role*."""
    allowed = ALLOWED_SKILL_CATEGORIES_BY_ROLE.get(role)
    if allowed is None:
        raise ValueError(f"Unknown SYNAPSE agent role: {role!r}")
    cat = catalog if catalog is not None else discover_skills(skills_dir)
    return {name: meta for name, meta in cat.items() if meta.category in allowed}


def list_available_skills(
    role: RoleType, *, skills_dir: Path | None = None
) -> list[SkillMetadata]:
    """Return sorted list of ``SkillMetadata`` entries permitted for *role*."""
    return list(get_available_skills(role, skills_dir=skills_dir).values())


def _validate_in_catalog(
    skills: Sequence[str] | None,
    role: RoleType,
    *,
    max_skills: int,
    catalog: dict[str, SkillMetadata],
) -> list[str]:
    if not skills:
        return []
    allowed = ALLOWED_SKILL_CATEGORIES_BY_ROLE.get(role)
    if allowed is None:
        raise ValueError(f"Unknown SYNAPSE agent role: {role!r}")
    resolved: list[str] = []
    for raw in skills:
        canonical = _resolve_in_catalog(raw, catalog)
        if canonical is None or canonical not in catalog:
            allowed_names = sorted(name for name, m in catalog.items() if m.category in allowed)
            close = difflib.get_close_matches(raw.strip(), allowed_names, n=3, cutoff=0.45)
            hint = f" Closest matches: {', '.join(close)}." if close else ""
            raise ValueError(f"Unknown skill: {raw!r}.{hint}")
        meta = catalog[canonical]
        if meta.category not in allowed:
            raise ValueError(
                f"Skill {canonical!r} (category={meta.category!r}) is not permitted for role "
                f"{role}; allowed categories: {sorted(allowed)}"
            )
        if canonical not in resolved:
            resolved.append(canonical)
        if max_skills > 0 and len(resolved) > max_skills:
            raise ValueError(
                f"Too many skills requested ({len(resolved)}); maximum allowed is {max_skills}"
            )
    return resolved


def validate_requested_skills(
    skills: Sequence[str] | None,
    role: RoleType,
    *,
    max_skills: int = 5,
    skills_dir: Path | None = None,
) -> list[str]:
    """Validate requested skill names against existence, *role* policy, and *max_skills*."""
    if role not in ALLOWED_SKILL_CATEGORIES_BY_ROLE:
        raise ValueError(f"Unknown SYNAPSE agent role: {role!r}")
    if not skills:
        return []
    return _validate_in_catalog(
        skills, role, max_skills=max_skills, catalog=discover_skills(skills_dir)
    )


def load_skill_content(
    skill_name: str,
    role: RoleType,
    *,
    skills_dir: Path | None = None,
    supports_images: bool = True,
    coverage_tools: bool = True,
    tool_flags: Mapping[str, bool] | None = None,
) -> tuple[str, str]:
    """Return ``(canonical_name, rendered_markdown_body)`` when permitted for *role*."""
    catalog = discover_skills(skills_dir)
    canonical = _validate_in_catalog([skill_name], role, max_skills=1, catalog=catalog)[0]
    return render_skill_entry(
        canonical,
        catalog[canonical],
        role,
        supports_images=supports_images,
        coverage_tools=coverage_tools,
        tool_flags=tool_flags,
    )


def list_skill_resources(
    skill_name: str, role: RoleType, *, skills_dir: Path | None = None
) -> list[str]:
    """List sorted relative Level-3 resources for *skill_name* when permitted by *role*."""
    catalog = discover_skills(skills_dir)
    canonical = _validate_in_catalog([skill_name], role, max_skills=1, catalog=catalog)[0]
    return list(catalog[canonical].resources)


def load_skill_resource(
    skill_name: str, rel_path: str, role: RoleType, *, skills_dir: Path | None = None
) -> tuple[str, str, str]:
    """Safely load a Level-3 resource under ``references/`` or ``scripts/``."""
    catalog = discover_skills(skills_dir)
    canonical = _validate_in_catalog([skill_name], role, max_skills=1, catalog=catalog)[0]
    meta = catalog[canonical]
    if meta.path.name != "SKILL.md" or not meta.resources:
        raise ValueError(f"Skill {canonical!r} has no Level-3 resources.")

    cleaned = rel_path.strip().replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p != ""]
    if (
        not cleaned
        or cleaned.startswith("/")
        or ":" in parts[0]
        or any(part in (".", "..") for part in cleaned.split("/"))
        or parts[0] not in ALLOWED_RESOURCE_DIRS
    ):
        raise ValueError(
            f"Invalid resource path {rel_path!r}: must stay inside references/ or scripts/."
        )
    normalized = "/".join(parts)
    skill_dir = meta.path.parent.resolve()
    target = (skill_dir / normalized).resolve()
    found = target.is_relative_to(skill_dir) and target.is_file() and normalized in meta.resources
    if not found:
        raise ValueError(f"Resource {normalized!r} not found in skill {canonical!r}.")
    return canonical, normalized, target.read_text(encoding="utf-8", errors="replace").strip()


def render_skills_catalog_xml(
    role: RoleType,
    *,
    skills_dir: Path | None = None,
    include_internal: bool = False,
    exclude_skills: Collection[str] = (),
    catalog: dict[str, SkillMetadata] | None = None,
) -> str:
    """Render compact XML catalog summarizing selectable skills accessible to *role*."""
    excluded = set(exclude_skills)
    entries = [
        entry
        for entry in get_available_skills(role, skills_dir=skills_dir, catalog=catalog).values()
        if (include_internal or entry.category not in INTERNAL_SKILL_CATEGORIES)
        and entry.name not in excluded
    ]
    lines = [f'<available_skills role="{role}" count="{len(entries)}">']
    for entry in entries:
        prefix = "[operator] " if entry.priority else ""
        lines.append(f'  <skill name="{entry.name}">{prefix}{entry.description}</skill>')
    lines.append("</available_skills>")
    return "\n".join(lines)


def render_delegatable_skills_catalog_xml(
    target_role: RoleType = "BREACH",
    *,
    skills_dir: Path | None = None,
    include_internal: bool = False,
    exclude_skills: Collection[str] = (),
    catalog: dict[str, SkillMetadata] | None = None,
) -> str:
    """Render compact grouped skill directory for orchestrator ``create_agent(skills=[...])``."""
    excluded = set(exclude_skills)
    available = get_available_skills(
        target_role, skills_dir=skills_dir, catalog=catalog
    ).values()
    entries = [
        entry
        for entry in available
        if (include_internal or entry.category not in INTERNAL_SKILL_CATEGORIES)
        and entry.name not in excluded
    ]
    by_cat: dict[str, list[SkillMetadata]] = {}
    for entry in entries:
        by_cat.setdefault(entry.category, []).append(entry)

    lines = [
        f'<delegatable_skills target_role="{target_role}" count="{len(entries)}">',
        (
            f"Valid `{target_role}` skills you can assign via `create_agent(skills=[...])` "
            "(pick 2-5 matching concrete sink classes, max 5; use exact `category/slug` names):"
        ),
    ]
    for category in sorted(by_cat):
        lines.append(f"## {category}")
        lines.extend(f"- `{entry.name}`: {entry.description.strip()}" for entry in by_cat[category])
    lines.append("</delegatable_skills>")
    return "\n".join(lines)


__all__ = [
    "ALLOWED_SKILL_CATEGORIES_BY_ROLE",
    "DEFAULT_SKILL_TOOL_FLAGS",
    "INTERNAL_SKILL_CATEGORIES",
    "SKILLS_DIR_ENV",
    "SKILLS_ROOT",
    "RoleType",
    "SkillMetadata",
    "clear_registered_skill_dirs",
    "clear_skill_caches",
    "discover_skills",
    "get_available_skills",
    "list_available_skills",
    "list_skill_resources",
    "load_skill_content",
    "load_skill_resource",
    "register_skill_dir",
    "render_delegatable_skills_catalog_xml",
    "render_skills_catalog_xml",
    "resolve_skill_name",
    "skill_search_dirs",
    "validate_requested_skills",
]
