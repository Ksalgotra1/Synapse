"""Unit tests for provider-agnostic SYNAPSE settings and config persistence."""

from __future__ import annotations

import json
import stat
from typing import TYPE_CHECKING

from synapse.config import (
    LlmSettings,
    apply_config_override,
    load_settings,
    persist_current,
    reset_settings_cache,
)


if TYPE_CHECKING:
    from pathlib import Path


def test_llm_settings_multi_provider_key_resolution(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-1")
    monkeypatch.setenv("GEMINI_API_KEY", "sk-gem-1")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-1")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-ds-1")

    llm = LlmSettings(model="anthropic/claude-sonnet-4-5")
    assert llm.resolve_api_key() == "sk-ant-1"
    assert llm.resolve_api_key("gemini/gemini-2.5-pro") == "sk-gem-1"
    assert llm.resolve_api_key("openrouter/openai/gpt-5") == "sk-or-1"
    assert llm.resolve_api_key("deepseek/deepseek-reasoner") == "sk-ds-1"
    assert llm.resolve_api_key("openai/gpt-5") == "sk-openai-1"


def test_llm_settings_explicit_override_and_key_pool(monkeypatch) -> None:
    monkeypatch.setenv("SYNAPSE_LLM_API_KEYS", "key-a, key-b, key-c")
    monkeypatch.setenv("SYNAPSE_CORE_MODEL", "openai/gpt-5")
    monkeypatch.setenv("SYNAPSE_BREACH_MODEL", "anthropic/claude-sonnet-4-5")

    llm = LlmSettings(model="deepseek/deepseek-reasoner")
    assert llm.resolved_api_keys() == ["key-a", "key-b", "key-c"]
    assert llm.resolve_api_key() == "key-a"
    assert llm.model_for_role("CORE") == "openai/gpt-5"
    assert llm.model_for_role("BREACH") == "anthropic/claude-sonnet-4-5"
    assert llm.model_for_role("MEND") == "deepseek/deepseek-reasoner"
    assert llm.model_for_role("GATE") == "deepseek/deepseek-reasoner"


def test_context_and_runtime_defaults(monkeypatch) -> None:
    monkeypatch.delenv("SYNAPSE_IMAGE", raising=False)
    apply_config_override(None)
    reset_settings_cache()

    settings = load_settings()
    assert settings.llm.parallel_tool_calls is True
    assert settings.runtime.image == "synapse-sandbox:latest"
    assert settings.runtime.backend == "docker"
    assert settings.context.auto_compact is True
    assert settings.context.compact_buffer_tokens == 10_000
    assert settings.context.effective_context_window == 0
    assert settings.context.microcompact_trigger_ratio == 0.90
    assert settings.context.hard_usable_ratio == 0.95
    assert settings.context.keep_tokens == 20_000
    assert settings.context.fallback_context_tokens == 200_000
    assert settings.context.summary_max_tokens == 8_192
    assert settings.context.min_turns_between_compactions == 6
    assert settings.context.tool_output_max_tokens == 8_000
    assert settings.context.tool_output_max_lines == 2_000
    assert settings.context.tool_output_max_bytes == 50 * 1024


def test_persist_current_and_config_override(tmp_path: Path, monkeypatch) -> None:
    cfg_path = tmp_path / "cli-config.json"
    apply_config_override(cfg_path)
    try:
        monkeypatch.setenv("SYNAPSE_LLM", "openrouter/qwen/qwen3-coder")
        monkeypatch.setenv("SYNAPSE_LLM_API_KEY", "sk-secret-test")
        reset_settings_cache()

        persist_current()
        assert cfg_path.exists()
        assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600

        stored = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert stored["env"]["SYNAPSE_LLM"] == "openrouter/qwen/qwen3-coder"
        assert stored["env"]["SYNAPSE_LLM_API_KEY"] == "sk-secret-test"

        monkeypatch.delenv("SYNAPSE_LLM")
        monkeypatch.delenv("SYNAPSE_LLM_API_KEY")
        reset_settings_cache()
        reloaded = load_settings()
        assert reloaded.llm.model == "openrouter/qwen/qwen3-coder"
        assert reloaded.llm.api_key == "sk-secret-test"
    finally:
        apply_config_override(None)
        reset_settings_cache()


def test_remediation_settings_defaults_gate_and_pr_copy_retries() -> None:
    from synapse.config.settings import RemediationSettings

    rem = RemediationSettings()
    assert rem.max_gate_retries == 2
    assert rem.max_pr_copy_retries == 2


def test_resolved_api_keys_and_pool_registry_isolate_provider_families(monkeypatch) -> None:
    from synapse.llm.reasoning_stream import ProviderKeyPoolRegistry

    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-only")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-anthropic-only")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-openrouter-only")
    monkeypatch.delenv("OPENAI_API_KEYS", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEYS", raising=False)

    llm = LlmSettings(model="anthropic/claude-sonnet-4-5")
    assert llm.resolved_api_keys() == ["sk-anthropic-only"]
    assert llm.resolved_api_keys(model="openai/gpt-5") == ["sk-openai-only"]

    cfg = load_settings()
    reg = ProviderKeyPoolRegistry(cfg)
    assert reg.pool_for("anthropic/claude-sonnet-4-5") is not reg.pool_for("openai/gpt-5")


def test_fallback_models_and_quota_exhausted_policy_settings(monkeypatch) -> None:
    default_llm = LlmSettings()
    assert default_llm.fallback_models == []
    assert default_llm.quota_exhausted_policy == "fail"

    monkeypatch.setenv("SYNAPSE_FALLBACK_MODELS", "gpt-5.4, claude-sonnet-4-6 , gemini-3-pro")
    monkeypatch.setenv("SYNAPSE_QUOTA_EXHAUSTED_POLICY", "PAUSE")
    reset_settings_cache()
    try:
        cfg = load_settings()
        assert cfg.llm.fallback_models == ["gpt-5.4", "claude-sonnet-4-6", "gemini-3-pro"]
        assert cfg.llm.quota_exhausted_policy == "pause"
    finally:
        monkeypatch.delenv("SYNAPSE_FALLBACK_MODELS", raising=False)
        monkeypatch.delenv("SYNAPSE_QUOTA_EXHAUSTED_POLICY", raising=False)
        reset_settings_cache()
