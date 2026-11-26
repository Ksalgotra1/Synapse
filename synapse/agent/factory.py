"""Single ``SandboxAgent`` engine factory for CORE, BREACH, MEND, and GATE."""

from __future__ import annotations

import json
import logging
import shlex
import weakref
from typing import TYPE_CHECKING, Any, Literal, cast

from agents import FunctionTool, ToolsToFinalOutputResult, function_tool
from agents.sandbox import SandboxAgent
from agents.sandbox.capabilities import Capability, Shell
from agents.sandbox.capabilities.tools import ViewImageTool
from pydantic import Field

from synapse.agent.prompt import (
    ToolCapabilityFlags,
    render_system_prompt,
    resolve_preloaded_skill_names,
    resolve_tool_flags,
)
from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL
from synapse.config.tool_call_arguments import (
    describe_malformed_arguments,
    repair_json_arguments,
)
from synapse.skills import RoleType, validate_requested_skills
from synapse.tools.agents_graph import agent_finish, finish_scan
from synapse.tools.load_skill import load_skill
from synapse.tools.output_store import bound_and_store
from synapse.tools.proxy import PROXY_TOOLS


if TYPE_CHECKING:
    from collections.abc import Collection, Sequence

    from agents.agent import ToolsToFinalOutputFunction
    from agents.run_context import RunContextWrapper
    from agents.sandbox.capabilities.filesystem import FilesystemToolSet
    from agents.sandbox.capabilities.shell import ShellToolSet
    from agents.tool import FunctionToolResult, Tool
    from agents.tool_context import ToolContext

    from synapse.config.settings import ContextSettings, Settings


logger = logging.getLogger(__name__)

_ESCAPE_MAP: tuple[tuple[str, str], ...] = (
    ("\\u0003", "\x03"),
    ("\\x03", "\x03"),
    ("\\r", "\r"),
    ("\\n", "\n"),
    ("\\t", "\t"),
)


@function_tool
def think(thought: str) -> str:
    """Record explicit structured reasoning or hypothesis evaluation cleanly."""
    return json.dumps({"recorded": True, "characters": len(thought or "")})


def _parse_tool_json(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _build_tool_use_behavior(
    finish_tool_names: str | Collection[str],
) -> ToolsToFinalOutputFunction[Any]:
    """Stop loop cleanly on confirmed finish tools or an active ``wait_for_agents`` block."""
    accepted_finish = (
        {finish_tool_names} if isinstance(finish_tool_names, str) else set(finish_tool_names)
    )

    async def _check_final_output(
        _ctx: RunContextWrapper[Any],
        tool_results: list[FunctionToolResult],
    ) -> ToolsToFinalOutputResult:
        for result in tool_results:
            if result.tool.name in accepted_finish:
                parsed = _parse_tool_json(result.output)
                if parsed is None or parsed.get("success") is not False:
                    return ToolsToFinalOutputResult(
                        is_final_output=True,
                        final_output=result.output,
                    )
            elif result.tool.name == "wait_for_agents":
                parsed = _parse_tool_json(result.output)
                if parsed is not None and parsed.get("status") == "waiting":
                    return ToolsToFinalOutputResult(
                        is_final_output=True,
                        final_output=result.output,
                    )
        return ToolsToFinalOutputResult(is_final_output=False, final_output=None)

    return _check_final_output


def _decode_stdin_escapes(chars: str) -> str:
    decoded = chars
    for escaped, literal in _ESCAPE_MAP:
        if escaped in decoded:
            decoded = decoded.replace(escaped, literal)
    return decoded


def _rewrite_absolute_workdir(payload: dict[str, Any]) -> None:
    """Convert absolute scratch ``workdir`` paths into ``cd <dir> &&`` inside ``cmd``."""
    raw_wd = payload.get("workdir")
    if not isinstance(raw_wd, str):
        return
    stripped = raw_wd.strip()
    if not stripped.startswith("/"):
        return
    payload.pop("workdir", None)
    raw_cmd = payload.get("cmd")
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        payload["cmd"] = f"cd {shlex.quote(stripped)} && {raw_cmd}"


def _configure_shell_tools(
    toolset: ShellToolSet,
    *,
    context_settings: ContextSettings,
) -> None:
    max_lines = context_settings.tool_output_max_lines
    max_bytes = context_settings.tool_output_max_bytes
    max_tokens = context_settings.tool_output_max_tokens

    orig_exec = toolset.exec_command.on_invoke_tool

    async def wrapped_exec(ctx: ToolContext[Any], raw_input: str) -> str:
        repaired, warning = repair_json_arguments(raw_input)
        try:
            payload = json.loads(repaired)
        except ValueError as exc:
            return describe_malformed_arguments("exec_command", raw_input, exc)
        if not isinstance(payload, dict):
            return "Invalid arguments for `exec_command`: expected a JSON object."

        if warning:
            logger.debug("Repaired exec_command arguments (%s)", warning)
        _rewrite_absolute_workdir(payload)
        payload.setdefault("shell", "bash")
        raw_max = payload.get("max_output_tokens")
        payload["max_output_tokens"] = (
            min(int(raw_max), max_tokens)
            if isinstance(raw_max, int) and raw_max > 0
            else max_tokens
        )
        try:
            result = await orig_exec(ctx, json.dumps(payload, ensure_ascii=False))
        except Exception as exc:  # noqa: BLE001
            return _format_safe_tool_error("exec_command", exc)
        result_str = str(result)
        if not payload.get("tty") and "Command timed out" in result_str:
            result_str += (
                "\n[SYNAPSE hint] If starting a background daemon or interactive prompt, "
                "re-run with `tty=true` and interact via `write_stdin`."
            )
        return await bound_and_store(result_str, max_lines=max_lines, max_bytes=max_bytes)

    toolset.exec_command.on_invoke_tool = wrapped_exec

    if toolset.write_stdin is not None:
        orig_stdin = toolset.write_stdin.on_invoke_tool

        async def wrapped_stdin(ctx: ToolContext[Any], raw_input: str) -> str:
            repaired, _ = repair_json_arguments(raw_input)
            try:
                payload = json.loads(repaired)
            except ValueError as exc:
                return describe_malformed_arguments("write_stdin", raw_input, exc)
            if not isinstance(payload, dict):
                return "Invalid arguments for `write_stdin`: expected a JSON object."

            chars = payload.get("chars")
            if isinstance(chars, str) and chars:
                payload["chars"] = _decode_stdin_escapes(chars)
            raw_max = payload.get("max_output_tokens")
            payload["max_output_tokens"] = (
                min(int(raw_max), max_tokens)
                if isinstance(raw_max, int) and raw_max > 0
                else max_tokens
            )
            try:
                result = await orig_stdin(ctx, json.dumps(payload, ensure_ascii=False))
            except Exception as exc:  # noqa: BLE001
                return _format_safe_tool_error("write_stdin", exc)
            return await bound_and_store(
                str(result),
                max_lines=max_lines,
                max_bytes=max_bytes,
            )

        toolset.write_stdin.on_invoke_tool = wrapped_stdin


def _format_safe_tool_error(tool_name: str, exc: Exception) -> str:
    msg = str(exc).strip() or type(exc).__name__
    if tool_name == "apply_patch" and (
        "escape root" in msg.lower() or "outside" in msg.lower()
    ):
        return (
            f"{tool_name} error: {msg} "
            "(apply_patch only edits workspace files; use exec_command for /tmp scripts.)"
        )
    return f"{tool_name} error: {msg}"


def _wrap_view_image_tool(
    tool: ViewImageTool,
    *,
    context_settings: ContextSettings,
) -> None:
    orig_invoke = tool.on_invoke_tool
    max_lines = context_settings.tool_output_max_lines
    max_bytes = context_settings.tool_output_max_bytes

    async def safe_view_invoke(ctx: ToolContext[Any], raw_input: str) -> Any:
        try:
            result = await orig_invoke(ctx, raw_input)
        except Exception as exc:  # noqa: BLE001
            return _format_safe_tool_error("view_image", exc)
        if isinstance(result, str):
            return await bound_and_store(result, max_lines=max_lines, max_bytes=max_bytes)
        return result

    tool.on_invoke_tool = safe_view_invoke


class ViewImageCapability(Capability):
    """Expose ``view_image`` without registering workspace-scoped ``apply_patch``."""

    type: Literal["view_image"] = "view_image"
    configure_tool: Any = Field(default=None, exclude=True)

    def tools(self) -> list[Tool]:
        """Return bounded ``view_image`` tool bound to the active sandbox session."""
        if self.session is None:
            raise ValueError("ViewImage capability is not bound to a SandboxSession")
        tool = ViewImageTool(session=self.session, user=self.run_as)
        if self.configure_tool is not None:
            self.configure_tool(tool)
        return [tool]


def _configure_filesystem_tools(
    toolset: FilesystemToolSet,
    *,
    context_settings: ContextSettings,
    use_responses_api: bool,
) -> None:
    max_lines = context_settings.tool_output_max_lines
    max_bytes = context_settings.tool_output_max_bytes
    _wrap_view_image_tool(toolset.view_image, context_settings=context_settings)
    orig_patch = toolset.apply_patch
    orig_patch_invoke = orig_patch.on_invoke_tool

    async def bounded_patch_invoke(ctx: ToolContext[Any], raw_input: str) -> str:
        try:
            result = await orig_patch_invoke(ctx, raw_input)
        except Exception as exc:  # noqa: BLE001
            return _format_safe_tool_error("apply_patch", exc)
        return await bound_and_store(str(result), max_lines=max_lines, max_bytes=max_bytes)

    if use_responses_api:
        orig_patch.on_invoke_tool = bounded_patch_invoke
        return

    patch_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "patch": {
                "type": "string",
                "description": (
                    "Patch text framed with '*** Begin Patch' and '*** End Patch' using "
                    "'*** Add File:', '*** Update File:', or '*** Delete File:', or a JSON "
                    "operation object."
                ),
            }
        },
        "required": ["patch"],
        "additionalProperties": False,
    }

    async def function_patch_invoke(ctx: ToolContext[Any], raw_input: str) -> str:
        repaired, _ = repair_json_arguments(raw_input)
        try:
            payload = json.loads(repaired)
        except ValueError:
            patch_str = raw_input
        else:
            if isinstance(payload, dict) and isinstance(payload.get("patch"), str):
                patch_str = payload["patch"]
            elif isinstance(payload, dict) and "type" in payload and "path" in payload:
                patch_str = json.dumps(payload, ensure_ascii=False)
            else:
                patch_str = repaired
        return await bounded_patch_invoke(ctx, patch_str)

    toolset.apply_patch = cast(
        "Any",
        FunctionTool(
            name="apply_patch",
            description=orig_patch.description,
            params_json_schema=patch_schema,
            on_invoke_tool=function_patch_invoke,
            strict_json_schema=False,
            needs_approval=False,
        ),
    )


_COERCED_TOOL_IDS: set[int] = set()


_AGENT_RUNTIME_META: dict[
    int, tuple[weakref.ref[SandboxAgent[Any]], tuple[str, ...], ToolCapabilityFlags]
] = {}


def _remember_agent_meta(
    agent: SandboxAgent[Any],
    names: tuple[str, ...],
    tool_flags: ToolCapabilityFlags,
) -> None:
    aid = id(agent)

    def _cleanup(_ref: weakref.ref[SandboxAgent[Any]]) -> None:
        _AGENT_RUNTIME_META.pop(aid, None)

    _AGENT_RUNTIME_META[aid] = (weakref.ref(agent, _cleanup), names, tool_flags)


def get_agent_preloaded_skills(agent: SandboxAgent[Any]) -> tuple[str, ...]:
    """Return canonical skill names preloaded into *agent*'s initial system prompt."""
    entry = _AGENT_RUNTIME_META.get(id(agent))
    if entry is None or entry[0]() is not agent:
        return ()
    return entry[1]


def get_agent_tool_flags(agent: SandboxAgent[Any]) -> ToolCapabilityFlags | None:
    """Return resolved ``ToolCapabilityFlags`` recorded when *agent* was built."""
    entry = _AGENT_RUNTIME_META.get(id(agent))
    if entry is None or entry[0]() is not agent:
        return None
    return entry[2]


def _with_coerced_arguments(tool: Tool) -> Tool:
    if not isinstance(tool, FunctionTool):
        return tool
    if id(tool) in _COERCED_TOOL_IDS:
        return tool

    orig_invoke = tool.on_invoke_tool
    tool_name = tool.name

    async def coerced_invoke(ctx: ToolContext[Any], raw_input: str) -> Any:
        repaired, _ = repair_json_arguments(raw_input)
        try:
            json.loads(repaired)
        except ValueError as exc:
            return describe_malformed_arguments(tool_name, raw_input, exc)
        return await orig_invoke(ctx, repaired)

    tool.on_invoke_tool = coerced_invoke
    _COERCED_TOOL_IDS.add(id(tool))
    return tool


def build_synapse_agent(
    *,
    name: str,
    role: RoleType = "BREACH",
    skills: Sequence[str] | None = None,
    scan_mode: str = "standard",
    is_whitebox: bool = True,
    is_diff_scoped: bool = False,
    has_web_target: bool = False,
    is_hybrid_mode: bool = False,
    model_name: str | None = None,
    extra_tools: Sequence[Tool] | None = None,
    mcp_servers: Sequence[Any] | None = None,
    extra_context: str | None = None,
    settings: Settings | None = None,
    # The Kali sandbox image already runs non-root as USER pentester; running injected sessions
    # reject capability changes to manifest.users when run_as is set.
    run_as: str | None = None,
    interactive: bool = False,
    include_proxy_tools: bool = True,
) -> SandboxAgent[Any]:
    """Construct a configured ``SandboxAgent`` for *role* on the unified engine."""
    cfg = settings or load_settings()
    validated_skills = validate_requested_skills(skills, role, max_skills=5)
    target_model = (model_name or cfg.llm.model_for_role(role) or DEFAULT_MODEL).strip()

    shell_cap = Shell(
        configure_tools=lambda toolset: _configure_shell_tools(
            toolset,
            context_settings=cfg.context,
        )
    )
    capabilities: list[Capability] = [shell_cap]
    has_view_image = role in ("CORE", "BREACH")
    if has_view_image:
        capabilities.append(
            ViewImageCapability(
                configure_tool=lambda tool: _wrap_view_image_tool(
                    tool,
                    context_settings=cfg.context,
                )
            )
        )

    finish_tool: FunctionTool = finish_scan if role == "CORE" else agent_finish
    raw_tools: list[Tool] = [think, finish_tool, load_skill]
    if include_proxy_tools:
        raw_tools.extend(PROXY_TOOLS)
    if extra_tools:
        existing_names = {t.name for t in raw_tools}
        for extra in extra_tools:
            if extra.name not in existing_names:
                raw_tools.append(extra)
                existing_names.add(extra.name)

    registered_tool_names: frozenset[str] = frozenset(
        {t.name for t in raw_tools}
        | {"exec_command", "write_stdin"}
        | ({"view_image"} if has_view_image else set())
    )
    tool_flags = resolve_tool_flags(registered_tool_names, role=role)
    system_prompt = render_system_prompt(
        agent_name=name,
        role=role,
        skills=validated_skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        has_web_target=has_web_target,
        is_hybrid_mode=is_hybrid_mode,
        parallel_tool_calls=cfg.llm.parallel_tool_calls,
        interactive=interactive,
        available_tools=registered_tool_names,
        extra_context=extra_context,
    )

    tools = [_with_coerced_arguments(t) for t in raw_tools]
    scoped_mcp = list(mcp_servers) if (mcp_servers and role in ("CORE", "BREACH")) else []
    finish_names = (
        frozenset({"submit_gate_verdict", "agent_finish"})
        if role == "GATE"
        else frozenset({finish_tool.name})
    )

    agent = SandboxAgent(
        name=name,
        model=target_model,
        instructions=system_prompt,
        tools=tools,
        mcp_servers=scoped_mcp,
        capabilities=capabilities,
        tool_use_behavior=_build_tool_use_behavior(finish_names),
        run_as=run_as,
    )
    preloaded_names = resolve_preloaded_skill_names(
        role,
        requested_skills=validated_skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_diff_scoped=is_diff_scoped,
        has_web_target=has_web_target,
    )
    _remember_agent_meta(agent, preloaded_names, tool_flags)
    return agent


__all__ = [
    "agent_finish",
    "build_synapse_agent",
    "finish_scan",
    "get_agent_preloaded_skills",
    "get_agent_tool_flags",
    "think",
]
