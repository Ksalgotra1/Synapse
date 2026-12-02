"""Filesystem 3-tier skill discovery and stat+mtime caching helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import jinja2
import yaml


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


RoleType = Literal["CORE", "BREACH", "MEND", "GATE"]

ALLOWED_RESOURCE_DIRS: frozenset[str] = frozenset({"references", "scripts"})

DEFAULT_SKILL_TOOL_FLAGS: dict[str, bool] = {
    "threat_model_tools": True,
    "threat_model_write_tools": True,
    "agent_graph_tools": True,
    "reporting_tools": True,
    "report_read_tools": True,
    "report_update_tools": True,
    "report_delete_tools": True,
    "dependency_reporting_tools": True,
    "notes_tools": True,
    "web_search_tools": True,
    "filesystem_tools": True,
}

# Cached entries store (mtime_ns, size, inode, frontmatter_dict, body_str).
FrontmatterEntry = tuple[int, int, int, dict[str, str], str]
StatSig = tuple[str, int, int, int]
ScannedSkill = tuple[str, str, str, Path, bool, tuple[str, ...]]

FRONTMATTER_CACHE: dict[Path, FrontmatterEntry] = {}
TEMPLATE_CACHE: dict[tuple[Path, int, int, int], jinja2.Template] = {}


@dataclass(frozen=True)
class SkillMetadata:
    """Metadata and disk location of a loaded 2-tier or 3-tier Markdown skill."""

    name: str
    slug: str
    category: str
    description: str
    path: Path
    priority: bool = False
    resources: tuple[str, ...] = ()


CATALOG_CACHE: dict[
    tuple[tuple[Path, bool], ...],
    tuple[tuple[StatSig, ...], dict[str, SkillMetadata]],
] = {}

SKILL_JINJA_ENV = jinja2.Environment(
    autoescape=False,  # nosec B701  # noqa: S701 - LLM text, not HTML
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def clear_all_caches() -> None:
    """Clear parsed frontmatter, compiled Jinja templates, and directory catalog caches."""
    FRONTMATTER_CACHE.clear()
    TEMPLATE_CACHE.clear()
    CATALOG_CACHE.clear()


def _stat_sig(path_str: str, st: os.stat_result) -> StatSig:
    return (path_str, st.st_mtime_ns, st.st_size, st.st_ino)


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    stripped = text.lstrip("\ufeff")
    if not stripped.startswith("---"):
        return {}, text
    lines = stripped.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, text
    end_idx = next((idx for idx in range(1, len(lines)) if lines[idx].strip() == "---"), None)
    if end_idx is None:
        return {}, text
    body = "".join(lines[end_idx + 1 :]).lstrip("\r\n")
    try:
        loaded = yaml.safe_load("".join(lines[1:end_idx]))
    except yaml.YAMLError:
        return {}, body
    if not isinstance(loaded, dict):
        return {}, body
    return {str(k): str(v) for k, v in loaded.items() if v is not None}, body


def read_frontmatter_cached(path: Path) -> FrontmatterEntry:
    """Return cached ``(mtime_ns, size, ino, frontmatter, body)`` for *path*."""
    stat_res = path.stat()
    cached = FRONTMATTER_CACHE.get(path)
    if (
        cached is not None
        and cached[0] == stat_res.st_mtime_ns
        and cached[1] == stat_res.st_size
        and cached[2] == stat_res.st_ino
    ):
        return cached
    meta, body = _parse_frontmatter(path.read_text(encoding="utf-8", errors="replace"))
    entry = (stat_res.st_mtime_ns, stat_res.st_size, stat_res.st_ino, meta, body)
    FRONTMATTER_CACHE[path] = entry
    return entry


def render_skill_entry(
    canonical: str,
    meta: SkillMetadata,
    role: RoleType,
    *,
    supports_images: bool,
    coverage_tools: bool,
    tool_flags: Mapping[str, bool] | None = None,
) -> tuple[str, str]:
    """Render *meta* body using cached frontmatter and cached Jinja template."""
    mtime_ns, size, ino, frontmatter, body = read_frontmatter_cached(meta.path)
    if frontmatter.get("template") == "jinja":
        tmpl_key = (meta.path, mtime_ns, size, ino)
        tmpl = TEMPLATE_CACHE.get(tmpl_key)
        if tmpl is None:
            tmpl = SKILL_JINJA_ENV.from_string(body)
            TEMPLATE_CACHE[tmpl_key] = tmpl
        render_ctx: dict[str, Any] = {
            **DEFAULT_SKILL_TOOL_FLAGS,
            **(dict(tool_flags) if tool_flags else {}),
            "supports_images": supports_images,
            "coverage_tools": coverage_tools,
            "role": role,
        }
        rendered = tmpl.render(**render_ctx)
        return canonical, rendered.strip()
    return canonical, body.strip()


def _scan_dir_sorted(directory: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(directory) as it:
            return sorted(it, key=lambda e: e.name)
    except OSError:
        return []


def _walk_resource_tree(
    subdir: Path,
    rel_prefix: str,
    resolved_root: Path,
    fingerprint: list[StatSig],
    resources: list[str],
) -> None:
    try:
        fingerprint.append(_stat_sig(str(subdir), subdir.stat()))
    except OSError:
        return
    for entry in _scan_dir_sorted(subdir):
        name = entry.name
        if name.startswith(".") or name == "__pycache__" or name.endswith(".pyc"):
            continue
        rel = f"{rel_prefix}/{name}"
        try:
            entry_path = Path(entry.path)
            resolved_target = entry_path.resolve()
            if not resolved_target.is_relative_to(resolved_root):
                continue
            if entry.is_dir():
                _walk_resource_tree(entry_path, rel, resolved_root, fingerprint, resources)
            elif entry.is_file():
                fingerprint.append(_stat_sig(entry.path, resolved_target.stat()))
                resources.append(rel)
        except OSError:
            continue


def _scan_skill_resources(skill_dir: Path, fingerprint: list[StatSig]) -> tuple[str, ...]:
    resolved_root = skill_dir.resolve()
    resources: list[str] = []
    for res_dir in sorted(ALLOWED_RESOURCE_DIRS):
        candidate = skill_dir / res_dir
        if candidate.is_dir():
            _walk_resource_tree(candidate, res_dir, resolved_root, fingerprint, resources)
    return tuple(sorted(resources))


def _is_valid_skill_md(name: str) -> bool:
    return not name.startswith((".", "_")) and name != "README.md" and name.endswith(".md")


def _scan_category_dir(
    cat_dir: Path, *, category: str, is_priority: bool, fingerprint: list[StatSig]
) -> list[ScannedSkill]:
    entries: list[ScannedSkill] = []
    dir_backed_slugs: set[str] = set()
    cat_items = _scan_dir_sorted(cat_dir)

    for item in cat_items:
        if item.name.startswith((".", "_")) or not item.is_dir():
            continue
        skill_md = Path(item.path) / "SKILL.md"
        try:
            if not skill_md.is_file():
                continue
            fingerprint.append(_stat_sig(str(skill_md), skill_md.stat()))
        except OSError:
            continue
        dir_backed_slugs.add(item.name)
        resources = _scan_skill_resources(Path(item.path), fingerprint)
        entries.append(
            (f"{category}/{item.name}", item.name, category, skill_md, is_priority, resources)
        )

    for item in cat_items:
        if not _is_valid_skill_md(item.name) or not item.is_file():
            continue
        path = Path(item.path)
        if path.stem in dir_backed_slugs:
            continue
        try:
            fingerprint.append(_stat_sig(item.path, item.stat()))
        except OSError:
            continue
        entries.append((f"{category}/{path.stem}", path.stem, category, path, is_priority, ()))
    return entries


def _scan_single_root(
    root: Path, *, is_priority: bool, fingerprint: list[StatSig]
) -> list[ScannedSkill]:
    entries: list[ScannedSkill] = []
    try:
        fingerprint.append(_stat_sig(str(root), root.stat()))
    except OSError:
        return entries

    for item in _scan_dir_sorted(root):
        if item.name.startswith((".", "_")):
            continue
        if item.is_file() and _is_valid_skill_md(item.name):
            path = Path(item.path)
            try:
                fingerprint.append(_stat_sig(item.path, item.stat()))
            except OSError:
                continue
            entries.append((f"root/{path.stem}", path.stem, "root", path, is_priority, ()))
        elif item.is_dir():
            try:
                fingerprint.append(_stat_sig(item.path, item.stat()))
            except OSError:
                continue
            entries.extend(
                _scan_category_dir(
                    Path(item.path),
                    category=item.name,
                    is_priority=is_priority,
                    fingerprint=fingerprint,
                )
            )
    return entries


def discover_from_roots(root_pairs: Sequence[tuple[Path, bool]]) -> dict[str, SkillMetadata]:
    """Scan ordered ``(root, is_priority)`` pairs with stat-fingerprint caching."""
    pairs_key = tuple(root_pairs)
    fingerprint: list[StatSig] = []
    collected: list[ScannedSkill] = []
    for root, is_priority in pairs_key:
        collected.extend(_scan_single_root(root, is_priority=is_priority, fingerprint=fingerprint))

    fp_tuple = tuple(fingerprint)
    cached = CATALOG_CACHE.get(pairs_key)
    if cached is not None and cached[0] == fp_tuple:
        return dict(cached[1])

    discovered: dict[str, SkillMetadata] = {}
    for canonical, slug, category, path, is_priority, resources in collected:
        if canonical in discovered:
            continue
        _, _, _, meta, _ = read_frontmatter_cached(path)
        description = " ".join((meta.get("description") or "").split()) or (
            f"{slug.replace('_', ' ')} skill"
        )
        discovered[canonical] = SkillMetadata(
            name=canonical,
            slug=slug,
            category=category,
            description=description,
            path=path,
            priority=is_priority,
            resources=resources,
        )

    sorted_catalog = dict(sorted(discovered.items()))
    CATALOG_CACHE[pairs_key] = (fp_tuple, sorted_catalog)
    return dict(sorted_catalog)
