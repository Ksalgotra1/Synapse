"""Role-scoped batch & Level-3 resource ``load_skill`` agent tool."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

from agents import RunContextWrapper, function_tool

from synapse.skills import (
    DEFAULT_SKILL_TOOL_FLAGS,
    RoleType,
    discover_skills,
    load_skill_content,
    load_skill_resource,
    validate_requested_skills,
)
from synapse.tools.nullish import clean_optional


if TYPE_CHECKING:
    from agents.tool_context import ToolContext


_MAX_DYNAMIC_SKILLS = 5


def _check_dynamic_skill_cap(
    inner: dict[str, Any],
    loaded: set[str],
    validated: list[str],
) -> str | None:
    raw_preloaded = inner.get("preloaded_skills")
    preloaded_set = (
        {s for s in raw_preloaded if isinstance(s, str)}
        if isinstance(raw_preloaded, list | tuple | set)
        else set()
    )
    dynamic_loaded = {s for s in loaded if "::" not in s and s not in preloaded_set}
    new_skills = [c for c in validated if c not in loaded]
    if len(dynamic_loaded) + len(new_skills) > _MAX_DYNAMIC_SKILLS:
        remaining = max(0, _MAX_DYNAMIC_SKILLS - len(dynamic_loaded))
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"Cumulative dynamic skill limit ({_MAX_DYNAMIC_SKILLS}) exceeded: "
                    f"{len(dynamic_loaded)} already loaded, requested {len(new_skills)} new "
                    f"({remaining} slots remaining)."
                ),
            },
            ensure_ascii=False,
        )
    return None


def _record_loaded_skills_to_coordinator(inner: dict[str, Any], loaded: set[str]) -> None:
    coordinator = inner.get("coordinator")
    agent_id = inner.get("agent_id")
    loaded_skill_names = sorted(s for s in loaded if "::" not in s)
    if (
        loaded_skill_names
        and coordinator is not None
        and agent_id
        and hasattr(coordinator, "record_loaded_skills")
    ):
        coordinator.record_loaded_skills(str(agent_id), loaded_skill_names)


def _extract_role(inner: dict[str, Any]) -> RoleType:
    raw_role = str(inner.get("role") or "BREACH").upper()
    return cast(
        "RoleType",
        raw_role if raw_role in ("CORE", "BREACH", "MEND", "GATE") else "BREACH",
    )


def _seed_loaded_set(inner: dict[str, Any]) -> set[str]:
    loaded = inner.get("loaded_skills")
    if not isinstance(loaded, set):
        loaded = set(loaded) if isinstance(loaded, list | tuple) else set()
        inner["loaded_skills"] = loaded
    preloaded = inner.get("preloaded_skills")
    if isinstance(preloaded, list | tuple | set):
        for name in preloaded:
            if isinstance(name, str) and name:
                loaded.add(name)
    return loaded


def _load_resource_payload(
    canonical: str,
    resource: str,
    role: RoleType,
    loaded: set[str],
) -> dict[str, Any]:
    try:
        resolved_skill, clean_rel, content = load_skill_resource(canonical, resource, role)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}

    res_key = f"{resolved_skill}::{clean_rel}"
    if res_key in loaded:
        return {
            "success": True,
            "skill": resolved_skill,
            "resource": clean_rel,
            "role": role,
            "status": "already_loaded",
            "message": (
                "Resource already loaded in this session context; "
                "refer to the earlier tool output."
            ),
        }

    loaded.add(res_key)
    return {
        "success": True,
        "skill": resolved_skill,
        "resource": clean_rel,
        "role": role,
        "status": "loaded",
        "content": content,
    }


def _validate_skill_batch(
    cleaned_inputs: list[str],
    role: RoleType,
) -> tuple[list[str], list[dict[str, str]], str | None]:
    if not cleaned_inputs:
        return [], [], "Specify 1 to 5 skill names to load."
    if len(cleaned_inputs) > _MAX_DYNAMIC_SKILLS:
        return [], [], f"Specify at most {_MAX_DYNAMIC_SKILLS} skills per load_skill call."
    validated: list[str] = []
    skill_errors: list[dict[str, str]] = []
    for raw_name in cleaned_inputs:
        try:
            one = validate_requested_skills([raw_name], role, max_skills=1)
        except ValueError as exc:
            skill_errors.append({"skill": raw_name, "error": str(exc)})
            continue
        for item in one:
            if item not in validated:
                validated.append(item)
    if not validated:
        msg = "; ".join(e["error"] for e in skill_errors) or "No valid skills specified."
        return [], skill_errors, msg
    return validated, skill_errors, None


def _load_batch_entries(
    validated: list[str],
    loaded: set[str],
    role: RoleType,
    *,
    supports_images: bool,
    coverage_tools: bool,
    skill_tool_flags: dict[str, bool],
) -> list[dict[str, Any]]:
    catalog = discover_skills()
    results: list[dict[str, Any]] = []
    for canonical in validated:
        if canonical in loaded:
            results.append(
                {
                    "skill": canonical,
                    "status": "already_loaded",
                    "message": "Already loaded in context; reuse existing guidance above.",
                }
            )
            continue
        _, body = load_skill_content(
            canonical,
            role,
            supports_images=supports_images,
            coverage_tools=coverage_tools,
            tool_flags=skill_tool_flags,
        )
        loaded.add(canonical)
        entry: dict[str, Any] = {"skill": canonical, "status": "loaded", "content": body}
        meta = catalog.get(canonical)
        if meta is not None and meta.resources:
            entry["resources"] = list(meta.resources)
        results.append(entry)
    return results


@function_tool(strict_mode=False)
def load_skill(
    ctx: RunContextWrapper[Any],
    skills: list[str],
    resource: str | None = None,
) -> str:
    """Load 1-5 specialized skills or a Level-3 skill resource permitted for the active role."""
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    role = _extract_role(inner)
    supports_images = bool(inner.get("supports_images", True))
    coverage_tools = bool(inner.get("coverage_tools", True))
    skill_tool_flags = {
        key: bool(inner.get(key, default)) for key, default in DEFAULT_SKILL_TOOL_FLAGS.items()
    }
    clean_resource = clean_optional(resource)
    cleaned_inputs = [s.strip() for s in skills if isinstance(s, str) and s.strip()]
    validated, skill_errors, val_err = _validate_skill_batch(cleaned_inputs, role)
    if val_err is not None:
        err_payload: dict[str, Any] = {"success": False, "error": val_err}
        if skill_errors:
            err_payload["errors"] = skill_errors
        return json.dumps(err_payload, ensure_ascii=False)

    loaded = _seed_loaded_set(inner)
    if clean_resource is not None:
        if len(cleaned_inputs) != 1 or len(validated) != 1:
            msg = "Specify exactly one skill when loading a Level-3 resource."
            return json.dumps({"success": False, "error": msg}, ensure_ascii=False)
        res_payload = _load_resource_payload(validated[0], clean_resource, role, loaded)
        return json.dumps(res_payload, ensure_ascii=False)

    cap_err = _check_dynamic_skill_cap(inner, loaded, validated)
    if cap_err is not None:
        return cap_err

    results = _load_batch_entries(
        validated,
        loaded,
        role,
        supports_images=supports_images,
        coverage_tools=coverage_tools,
        skill_tool_flags=skill_tool_flags,
    )
    payload: dict[str, Any] = {"success": True, "role": role, "results": results}
    if skill_errors:
        payload["errors"] = skill_errors
    _record_loaded_skills_to_coordinator(inner, loaded)
    if len(results) == 1 and not skill_errors:
        single = results[0]
        payload["skill"] = single["skill"]
        payload["status"] = single["status"]
        for opt_key in ("message", "resources"):
            if opt_key in single:
                payload[opt_key] = single[opt_key]
    return json.dumps(payload, ensure_ascii=False)


_ORIG_LOAD_SKILL_INVOKE = load_skill.on_invoke_tool


def _coerce_load_skill_args(raw_input: str) -> str:
    try:
        payload = json.loads(raw_input)
    except ValueError:
        return raw_input
    if not isinstance(payload, dict):
        return raw_input

    raw_skills = payload.get("skills")
    if raw_skills is None and "skill_name" in payload:
        raw_skills = payload.pop("skill_name")
    else:
        payload.pop("skill_name", None)

    if raw_skills is None:
        payload["skills"] = []
    elif isinstance(raw_skills, str):
        payload["skills"] = [s.strip() for s in raw_skills.split(",") if s.strip()]
    elif isinstance(raw_skills, list):
        expanded: list[str] = []
        for item in raw_skills:
            if isinstance(item, str):
                expanded.extend(s.strip() for s in item.split(",") if s.strip())
        payload["skills"] = expanded

    if "resource" in payload:
        payload["resource"] = clean_optional(
            str(payload["resource"]) if payload["resource"] is not None else None
        )
    return json.dumps(payload, ensure_ascii=False)


async def _coerced_load_skill_invoke(ctx: ToolContext[Any], raw_input: str) -> Any:
    return await _ORIG_LOAD_SKILL_INVOKE(ctx, _coerce_load_skill_args(raw_input))


load_skill.on_invoke_tool = _coerced_load_skill_invoke

__all__ = ["load_skill"]
