"""Role-scoped mission toolset assembly matching ``system_prompt.jinja`` gates."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from synapse.tools.agents_graph import AGENT_GRAPH_TOOLS, submit_gate_verdict
from synapse.tools.nullish import clean_optional
from synapse.tools.reporting import (
    REPORTING_TOOLS,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)
from synapse.tools.state_tools import (
    COVERAGE_TOOLS,
    NOTE_TOOLS,
    TODO_TOOLS,
    WAIT_FOR_USER_TOOLS,
    WEB_SEARCH_TOOLS,
)
from synapse.tools.threat_model import THREAT_MODEL_TOOLS, get_threat_model


if TYPE_CHECKING:
    from agents import Tool

    from synapse.config.settings import Settings
    from synapse.skills import RoleType


def has_web_search_credentials(settings: Settings | None = None) -> bool:
    """Return True when either Exa or Perplexity search API credentials are configured."""
    if settings is not None:
        integrations = getattr(settings, "integrations", None)
        if integrations is not None and (
            clean_optional(getattr(integrations, "exa_api_key", None))
            or clean_optional(getattr(integrations, "perplexity_api_key", None))
        ):
            return True
    return bool(
        clean_optional(os.environ.get("EXA_API_KEY"))
        or clean_optional(os.environ.get("PERPLEXITY_API_KEY"))
    )


def _dedupe_tools(tools: list[Tool]) -> list[Tool]:
    seen: set[str] = set()
    unique: list[Tool] = []
    for tool in tools:
        if tool.name not in seen:
            unique.append(tool)
            seen.add(tool.name)
    return unique


def _finalize_role_tools(
    tools: list[Tool],
    *,
    single_agent: bool,
    interactive: bool,
    enable_search: bool,
    include_graph: bool = True,
) -> list[Tool]:
    if include_graph and not single_agent:
        tools.extend(AGENT_GRAPH_TOOLS)
    if interactive:
        tools.extend(WAIT_FOR_USER_TOOLS)
    if enable_search:
        tools.extend(WEB_SEARCH_TOOLS)
    return _dedupe_tools(tools)


def build_mission_tools(
    *,
    role: RoleType,
    single_agent: bool = False,
    interactive: bool = False,
    has_web_search: bool | None = None,
    settings: Settings | None = None,
) -> list[Tool]:
    """Assemble role-scoped extra tools passed to ``build_synapse_agent(extra_tools=...)``.

    Note: ``think``, ``finish_tool`` (``finish_scan`` / ``agent_finish``), ``load_skill``, and
    ``PROXY_TOOLS`` remain attached cleanly by ``build_synapse_agent``.
    """
    if role == "GATE":
        # GATE is strictly read-only: no mutation, reporting write, or child delegation tools.
        return _dedupe_tools([get_report, list_reports, submit_gate_verdict])

    enable_search = (
        has_web_search_credentials(settings) if has_web_search is None else bool(has_web_search)
    )
    tools: list[Tool] = []
    if role == "CORE":
        tools.extend(THREAT_MODEL_TOOLS)
        tools.extend(COVERAGE_TOOLS)
        tools.extend(NOTE_TOOLS)
        tools.extend(TODO_TOOLS)
        tools.extend(
            [
                list_reports,
                get_report,
                update_vulnerability_report,
                delete_vulnerability_report,
            ]
        )
        return _finalize_role_tools(
            tools,
            single_agent=single_agent,
            interactive=interactive,
            enable_search=enable_search,
        )

    if role == "BREACH":
        tools.extend(REPORTING_TOOLS)
        tools.extend(NOTE_TOOLS)
        tools.extend(
            [*THREAT_MODEL_TOOLS, *COVERAGE_TOOLS] if single_agent else [get_threat_model]
        )
        return _finalize_role_tools(
            tools,
            single_agent=single_agent,
            interactive=interactive,
            enable_search=enable_search,
        )

    # MEND role: isolate synapse.tools.registry <-> synapse.remediation.verifier cycle.
    from synapse.remediation.verifier import record_mend_checks  # noqa: PLC0415

    tools.extend([get_report, list_reports, update_vulnerability_report, record_mend_checks])
    tools.extend(NOTE_TOOLS)
    tools.extend(TODO_TOOLS)
    return _finalize_role_tools(
        tools,
        single_agent=single_agent,
        interactive=interactive,
        enable_search=enable_search,
    )


__all__ = ["build_mission_tools", "has_web_search_credentials"]
