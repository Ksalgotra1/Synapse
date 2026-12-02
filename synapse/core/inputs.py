"""ModelSettings construction, prompt-cache routing, and scope task-input builders."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from agents import ModelSettings
from litellm.utils import supports_prompt_caching
from openai.types.shared import Reasoning

from synapse.agent.prompt import render_scope_prompt
from synapse.config.loader import load_settings
from synapse.config.models import (
    DEFAULT_MODEL,
    DEFAULT_MODEL_RETRY,
    is_responses_api_model,
    normalize_litellm_model_name,
    uses_litellm,
)


if TYPE_CHECKING:
    from collections.abc import Sequence

    from synapse.config.settings import Settings
    from synapse.skills import RoleType


_CLAUDE_CACHE_INJECTION_POINTS: tuple[dict[str, Any], ...] = (
    {"location": "message", "role": "system"},
    {"location": "message", "index": -1},
)
_CLAUDE_CACHE_UNSUPPORTED_SUBSTRINGS: tuple[str, ...] = (
    "claude-2",
    "claude-instant",
    "claude-3-sonnet-20240229",
    "claude-3-opus-20240229",
)
_CLAUDE_CACHE_PROVIDERS: tuple[str, ...] = (
    "anthropic/",
    "openrouter/",
    "vertex_ai/",
    "bedrock/",
)


def _bedrock_supports_prompt_caching(normalized_model: str) -> bool:
    try:
        return bool(supports_prompt_caching(normalized_model))
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def _supports_claude_cache_injection(raw: str, api_base: str | None) -> bool:
    if not uses_litellm(raw, api_base):
        return False
    normalized = normalize_litellm_model_name(raw)
    lowered = normalized.lower()
    if "claude" not in lowered:
        return False
    if any(bad in lowered for bad in _CLAUDE_CACHE_UNSUPPORTED_SUBSTRINGS):
        return False
    if not lowered.startswith(_CLAUDE_CACHE_PROVIDERS):
        return False
    return not (
        lowered.startswith("bedrock/") and not _bedrock_supports_prompt_caching(normalized)
    )


def prompt_cache_extra_args(
    model_name: str,
    settings: Settings,
    *,
    role: RoleType = "BREACH",
    session_key: str | None = None,
) -> dict[str, Any] | None:
    """Return provider-native prompt-cache request kwargs for *model_name* or ``None``."""
    if not settings.llm.prompt_cache:
        return None

    raw = model_name.strip()
    if _supports_claude_cache_injection(raw, settings.llm.api_base):
        return {
            "cache_control_injection_points": [
                dict(point) for point in _CLAUDE_CACHE_INJECTION_POINTS
            ]
        }

    if is_responses_api_model(raw, settings):
        api_base = (settings.llm.api_base or "").strip().lower()
        if not api_base or "api.openai.com" in api_base:
            cache_key = (
                f"synapse:{role.lower()}:{session_key}"
                if session_key
                else f"synapse:{role.lower()}"
            )
            return {"prompt_cache_key": cache_key}

    return None


def _build_extra_headers(cfg: Settings, target_model: str) -> dict[str, str] | None:
    headers: dict[str, str] | None = dict(cfg.llm.extra_headers) if cfg.llm.extra_headers else None
    is_openrouter = "openrouter" in target_model.lower() or bool(
        cfg.llm.api_base and "openrouter" in cfg.llm.api_base.lower()
    )
    if cfg.llm.openrouter_sticky_sessions and is_openrouter:
        headers = dict(headers or {})
        headers.setdefault("x-session-affinity", "true")
    return headers


def make_model_settings(
    settings: Settings | None = None,
    *,
    role: RoleType = "BREACH",
    model_name: str | None = None,
    session_key: str | None = None,
) -> ModelSettings:
    """Build SDK ``ModelSettings`` for *role* from application settings."""
    cfg = settings or load_settings()
    target_model = (model_name or cfg.llm.model_for_role(role) or DEFAULT_MODEL).strip()
    effort = cfg.llm.reasoning_effort

    reasoning_cfg: Reasoning | None = None
    extra_body: dict[str, Any] | None = dict(cfg.llm.extra_body) if cfg.llm.extra_body else None

    if effort != "none":
        reasoning_cfg = (
            Reasoning(effort=effort, summary=cfg.llm.reasoning_summary)
            if is_responses_api_model(target_model, cfg)
            else Reasoning(effort=effort)
        )

    tool_choice: Literal["required"] | None = (
        "required" if cfg.llm.force_required_tool_choice else None
    )

    return ModelSettings(
        parallel_tool_calls=cfg.llm.parallel_tool_calls,
        include_usage=True,
        reasoning=reasoning_cfg,
        tool_choice=tool_choice,
        extra_headers=_build_extra_headers(cfg, target_model),
        extra_body=extra_body,
        extra_args=prompt_cache_extra_args(
            target_model, cfg, role=role, session_key=session_key
        ),
        retry=DEFAULT_MODEL_RETRY,
    )


def build_initial_task_input(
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
    """Render initial authorized scope prompt text for an agent run."""
    return render_scope_prompt(
        targets=targets,
        workspace_mounts=workspace_mounts,
        instruction=instruction,
        scan_mode=scan_mode,
        role=role,
        diff_scope=diff_scope,
        mcp_connections=mcp_connections,
        excluded_paths=excluded_paths,
    )


def _assessment_mode_label(is_whitebox: bool | None, is_hybrid_mode: bool) -> str | None:
    if is_hybrid_mode:
        return "hybrid (mounted source + live target)"
    if is_whitebox is True:
        return "white-box (source mounted)"
    if is_whitebox is False:
        return "black-box (live target only)"
    return None


def _format_target_lines(targets: Sequence[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for item in targets:
        summary = (
            item.get("original")
            or item.get("target")
            or item.get("value")
            or item.get("url")
            or item.get("path")
        )
        if not summary:
            continue
        t_type = str(item.get("type") or "").strip()
        subdir = str(item.get("workspace_subdir") or "").strip()
        prefix = f"[{t_type}] " if t_type else ""
        suffix = f" (workspace: /workspace/{subdir})" if subdir else ""
        lines.append(f"  - {prefix}{summary}{suffix}")
    return lines


def _format_mount_lines(workspace_mounts: Sequence[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for mount in workspace_mounts:
        subdir = str(mount.get("workspace_subdir") or "").strip()
        container_path = (
            mount.get("container_path")
            or mount.get("target")
            or (f"/workspace/{subdir}" if subdir else None)
        )
        if container_path:
            ro = " (read-only)" if mount.get("read_only") else ""
            lines.append(f"  - {container_path}{ro}")
    return lines


def build_child_task_input(
    *,
    task: str,
    parent_name: str,
    role: RoleType,
    targets: Sequence[Mapping[str, Any]] = (),
    workspace_mounts: Sequence[Mapping[str, Any]] = (),
    report_id: str | None = None,
    inherited_context: bool = False,
    excluded_paths: Sequence[str] = (),
    max_rps: float | None = None,
    skills: Sequence[str] = (),
    max_turns: int | None = None,
    is_whitebox: bool | None = None,
    is_hybrid_mode: bool = False,
    instruction: str | None = None,
    diff_scope: str | None = None,
    available_notes: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Render a structured delegated task packet with runtime and blackboard context."""
    target_lines = _format_target_lines(targets)
    mount_lines = _format_mount_lines(workspace_mounts)
    clean_excludes = [str(p).strip() for p in excluded_paths if str(p).strip()]
    clean_skills = [str(s).strip() for s in skills if str(s).strip()]

    parts = [
        "<delegated_task>",
        f"Delegated By: {parent_name}",
        f"Assigned Role: {role}",
        f"Context Inherited: {'yes' if inherited_context else 'no (isolated fresh session)'}",
    ]
    mode_label = _assessment_mode_label(is_whitebox, is_hybrid_mode)
    if mode_label:
        parts.append(f"Assessment Mode: {mode_label}")
    if isinstance(max_turns, int) and max_turns > 0:
        parts.append(
            f"Turn Budget: {max_turns} turns (test deeply and exhaustively; do not conclude "
            "after a single probe or first finding while uncovered vectors or escalations remain)"
        )
    if clean_skills:
        parts.append("Assigned Specialist Skills: " + ", ".join(clean_skills))
    if report_id:
        parts.append(f"Target Report ID: {report_id}")
    if target_lines:
        parts.append("In-Scope Targets:\n" + "\n".join(target_lines))
    if mount_lines:
        parts.append("Mounted Workspaces:\n" + "\n".join(mount_lines))
    if clean_excludes:
        parts.append(
            "Excluded Paths (DO NOT CALL):\n"
            + "\n".join(f"  - {pat}" for pat in clean_excludes)
        )
    if max_rps is not None and max_rps > 0:
        parts.append(f"Max Request Rate: {max_rps:g} req/s per host")
    if instruction and str(instruction).strip():
        parts.append(f"Mission Operator Instruction:\n  {str(instruction).strip()}")
    if diff_scope and str(diff_scope).strip():
        parts.append(f"Diff Scope Constraint:\n{str(diff_scope).strip()}")

    valid_notes = [n for n in available_notes if isinstance(n, Mapping) and n.get("note_id")]
    pinned_cats = {"environment", "credential"}
    pinned_notes = [n for n in valid_notes if str(n.get("category") or "").lower() in pinned_cats]
    pinned_ids = {str(n.get("note_id")) for n in pinned_notes}
    other_notes = [n for n in valid_notes if str(n.get("note_id")) not in pinned_ids][-15:]
    selected_notes = [*pinned_notes, *other_notes]
    note_lines = [
        f"  - {n.get('note_id')} [{n.get('category') or 'general'}] {n.get('title')}"
        for n in selected_notes
    ]
    if note_lines:
        parts.append(
            "Existing Shared Notes (inspect full content via list_notes()/get_note()):\n"
            + "\n".join(note_lines)
        )
    parts.append("</delegated_task>")
    parts.append("")
    parts.append(task.strip())
    return "\n".join(parts)


__all__ = [
    "build_child_task_input",
    "build_initial_task_input",
    "make_model_settings",
    "prompt_cache_extra_args",
]
