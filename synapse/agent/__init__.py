"""SYNAPSE single ``SandboxAgent`` engine and role-aware prompt rendering."""

from synapse.agent.factory import (
    agent_finish,
    build_synapse_agent,
    finish_scan,
    think,
)
from synapse.agent.prompt import (
    PROMPTS_DIR,
    render_scope_prompt,
    render_system_prompt,
    resolve_preloaded_skills,
)


__all__ = [
    "PROMPTS_DIR",
    "agent_finish",
    "build_synapse_agent",
    "finish_scan",
    "render_scope_prompt",
    "render_system_prompt",
    "resolve_preloaded_skills",
    "think",
]
