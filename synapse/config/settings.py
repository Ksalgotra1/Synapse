"""SYNAPSE application settings — pydantic-settings powered."""

from __future__ import annotations

import json
import os
from typing import Annotated, Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
ReasoningSummary = Literal["auto", "concise", "detailed"]
ApiType = Literal["responses", "chat_completions"]
NetworkPolicyMode = Literal["scoped", "offline", "open"]
BudgetPolicy = Literal["stop", "pause"]
QuotaExhaustedPolicy = Literal["fail", "pause"]

DEFAULT_MAX_TURNS = 500

_PROVIDER_KEY_ENV_MAP: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("anthropic/", "claude-"), ("ANTHROPIC_API_KEY",)),
    (("gemini/", "gemini-"), ("GEMINI_API_KEY", "GOOGLE_API_KEY")),
    (("openrouter/",), ("OPENROUTER_API_KEY",)),
    (("deepseek/", "deepseek-"), ("DEEPSEEK_API_KEY",)),
    (("azure/",), ("AZURE_API_KEY",)),
    (("openai/", "gpt-", "o1", "o3", "o4"), ("OPENAI_API_KEY",)),
)

_PROVIDER_FAMILY_BY_PREFIX: tuple[tuple[tuple[str, ...], str], ...] = (
    (("openrouter/",), "openrouter"),
    (("anthropic/", "claude-"), "anthropic"),
    (("gemini/", "gemini-"), "gemini"),
    (("deepseek/", "deepseek-"), "deepseek"),
    (("azure/",), "azure"),
    (("openai/", "gpt-", "o1", "o3", "o4"), "openai"),
)


def provider_family_for_model(model: str | None) -> str:
    """Return canonical provider family identifier for *model* (used for key-pool isolation)."""
    lowered = str(model or "").strip().lower()
    if not lowered:
        return "default"
    for prefixes, family in _PROVIDER_FAMILY_BY_PREFIX:
        if any(lowered.startswith(prefix) for prefix in prefixes):
            return family
    if "/" in lowered:
        return lowered.split("/", 1)[0] or "default"
    return "default"

_FALLBACK_PROVIDER_KEY_ENVS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY",
    "AZURE_API_KEY",
)


def _lowercase(value: object) -> object:
    """Normalize enum-like string env vars case-insensitively."""
    return value.strip().lower() if isinstance(value, str) else value


def _parse_key_list(value: object) -> list[str]:
    """Accept either a JSON list or a comma-separated pool of API keys."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            try:
                decoded = json.loads(raw)
            except ValueError:
                pass
            else:
                if isinstance(decoded, list):
                    return [str(item).strip() for item in decoded if str(item).strip()]
        return [part.strip() for part in raw.split(",") if part.strip()]
    return []


_DEFAULT_CORS_ORIGINS: list[str] = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def _parse_cors_origins(value: object) -> list[str]:
    if value is None:
        return list(_DEFAULT_CORS_ORIGINS)
    parsed = _parse_key_list(value)
    return parsed or list(_DEFAULT_CORS_ORIGINS)


_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(
        default=None,
        validation_alias=AliasChoices("SYNAPSE_LLM", "LLM_MODEL"),
    )
    core_model: str | None = Field(default=None, alias="SYNAPSE_CORE_MODEL")
    breach_model: str | None = Field(default=None, alias="SYNAPSE_BREACH_MODEL")
    mend_model: str | None = Field(default=None, alias="SYNAPSE_MEND_MODEL")
    gate_model: str | None = Field(default=None, alias="SYNAPSE_GATE_MODEL")
    fallback_models: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        validation_alias=AliasChoices("SYNAPSE_FALLBACK_MODELS", "LLM_FALLBACK_MODELS"),
    )

    api_type: ApiType | None = Field(
        default=None,
        validation_alias=AliasChoices("SYNAPSE_API_TYPE", "LLM_API_TYPE"),
        description="Force 'responses' or 'chat_completions' API path",
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("SYNAPSE_LLM_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY"),
        repr=False,
    )
    api_keys: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        validation_alias=AliasChoices("SYNAPSE_LLM_API_KEYS", "LLM_API_KEYS"),
        repr=False,
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "SYNAPSE_LLM_API_BASE",
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="LLM_EXTRA_BODY",
        repr=False,
    )
    reasoning_effort: ReasoningEffort = Field(
        default="high",
        validation_alias=AliasChoices("SYNAPSE_REASONING_EFFORT", "LLM_REASONING_EFFORT"),
    )
    reasoning_summary: ReasoningSummary = Field(
        default="detailed",
        validation_alias=AliasChoices("SYNAPSE_REASONING_SUMMARY", "LLM_REASONING_SUMMARY"),
    )
    input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="SYNAPSE_LLM_INPUT_COST_PER_MTOK"
    )
    output_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="SYNAPSE_LLM_OUTPUT_COST_PER_MTOK"
    )
    cached_input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="SYNAPSE_LLM_CACHED_INPUT_COST_PER_MTOK"
    )
    force_required_tool_choice: bool = Field(
        default=False,
        alias="SYNAPSE_FORCE_REQUIRED_TOOL_CHOICE",
    )
    parallel_tool_calls: bool = Field(
        default=True,
        alias="SYNAPSE_PARALLEL_TOOL_CALLS",
    )
    prompt_cache: bool = Field(
        default=True,
        alias="SYNAPSE_PROMPT_CACHE",
    )
    cache_block_tokens: int = Field(default=128, ge=1, alias="SYNAPSE_CACHE_BLOCK_TOKENS")
    openrouter_sticky_sessions: bool = Field(
        default=False,
        alias="SYNAPSE_OPENROUTER_STICKY_SESSIONS",
    )
    disable_streaming: bool = Field(
        default=False,
        alias="LLM_DISABLE_STREAMING",
    )
    timeout: int = Field(default=300, ge=1, alias="LLM_TIMEOUT")
    preflight_timeout: int = Field(default=30, ge=1, alias="LLM_PREFLIGHT_TIMEOUT")
    stream_idle_timeout: int = Field(default=120, ge=0, alias="LLM_STREAM_IDLE_TIMEOUT")
    stream_first_event_timeout: int = Field(
        default=90, ge=0, alias="LLM_STREAM_FIRST_EVENT_TIMEOUT"
    )
    stream_total_timeout: int = Field(default=480, ge=0, alias="LLM_STREAM_TOTAL_TIMEOUT")
    max_tool_calls_per_turn: int = Field(
        default=32,
        ge=0,
        alias="LLM_MAX_TOOL_CALLS_PER_TURN",
    )
    max_budget_usd: float | None = Field(
        default=None,
        gt=0,
        allow_inf_nan=False,
        alias="SYNAPSE_MAX_BUDGET_USD",
    )
    budget_policy: BudgetPolicy = Field(default="stop", alias="SYNAPSE_BUDGET_POLICY")
    quota_exhausted_policy: QuotaExhaustedPolicy = Field(
        default="fail",
        alias="SYNAPSE_QUOTA_EXHAUSTED_POLICY",
    )

    @field_validator(
        "api_type",
        "reasoning_effort",
        "reasoning_summary",
        "budget_policy",
        "quota_exhausted_policy",
        mode="before",
    )
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)

    @field_validator("api_keys", "fallback_models", mode="before")
    @classmethod
    def _normalize_api_keys(cls, value: object) -> list[str]:
        return _parse_key_list(value)

    def model_for_role(self, role: str | None = None) -> str | None:
        """Return the model override for *role*, else the shared default model."""
        if role:
            override = {
                "CORE": self.core_model,
                "BREACH": self.breach_model,
                "MEND": self.mend_model,
                "GATE": self.gate_model,
            }.get(role.upper())
            if override:
                return override
        return self.model

    def resolve_api_key(self, model: str | None = None) -> str | None:
        """Resolve an API key using explicit overrides first, then provider prefix match."""
        keys = self.resolved_api_keys(model=model)
        return keys[0] if keys else None

    def resolved_api_keys(self, model: str | None = None) -> list[str]:
        """Return candidate API keys in priority order scoped strictly to *model*'s provider."""
        ordered: list[str] = []

        def _push(candidate: str | None) -> None:
            if candidate and candidate.strip() and candidate.strip() not in ordered:
                ordered.append(candidate.strip())

        for key in self.api_keys:
            _push(key)

        for explicit_env in ("SYNAPSE_LLM_API_KEY", "LLM_API_KEY"):
            _push(os.environ.get(explicit_env))

        target_model = (model or self.model or "").strip().lower()
        matched_family = provider_family_for_model(target_model) if target_model else "default"
        matched_provider = False
        if target_model:
            for prefixes, env_names in _PROVIDER_KEY_ENV_MAP:
                if any(target_model.startswith(prefix) for prefix in prefixes):
                    matched_provider = True
                    for env_name in env_names:
                        _push(os.environ.get(env_name))

        # Avoid leaking ambient OPENAI_API_KEY (inherited via Field AliasChoices) into
        # non-OpenAI provider key pools when another provider matched *target_model*.
        openai_env_key = (os.environ.get("OPENAI_API_KEY") or "").strip()
        api_key_clean = (self.api_key or "").strip()
        explicit_generic = bool(
            (os.environ.get("SYNAPSE_LLM_API_KEY") or "").strip()
            or (os.environ.get("LLM_API_KEY") or "").strip()
        )
        is_ambient_openai_only = (
            bool(api_key_clean)
            and bool(openai_env_key)
            and api_key_clean == openai_env_key
            and not explicit_generic
        )
        if (
            not matched_provider
            or matched_family == "openai"
            or not is_ambient_openai_only
        ):
            _push(self.api_key)

        if not matched_provider and not ordered:
            for fallback_env in _FALLBACK_PROVIDER_KEY_ENVS:
                _push(os.environ.get(fallback_env))

        return ordered


class DedupeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=True, alias="SYNAPSE_DEDUPE_ENABLED")
    model: str | None = Field(default=None, alias="SYNAPSE_DEDUPE_MODEL")
    max_compare_findings: int = Field(
        default=100,
        ge=10,
        le=500,
        alias="SYNAPSE_DEDUPE_MAX_COMPARE",
    )
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        alias="SYNAPSE_DEDUPE_REASONING_EFFORT",
    )
    api_key: str | None = Field(default=None, alias="DEDUPE_LLM_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="DEDUPE_LLM_API_BASE")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_BODY",
        repr=False,
    )

    @field_validator("reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class ContextSettings(BaseSettings):
    """Context-window management: per-tool-output caps and 3-tier history compaction."""

    model_config = _BASE_CONFIG

    auto_compact: bool = Field(default=True, alias="SYNAPSE_CONTEXT_AUTO_COMPACT")
    compact_buffer_tokens: int = Field(
        default=10_000, gt=0, alias="SYNAPSE_CONTEXT_BUFFER_TOKENS"
    )
    effective_context_window: int = Field(
        default=0, ge=0, alias="SYNAPSE_CONTEXT_EFFECTIVE_MAX_TOKENS"
    )
    keep_tokens: int = Field(default=20_000, gt=0, alias="SYNAPSE_CONTEXT_KEEP_TOKENS")
    fallback_context_tokens: int = Field(
        default=200_000, gt=0, alias="SYNAPSE_CONTEXT_FALLBACK_TOKENS"
    )
    summary_max_tokens: int = Field(default=8_192, gt=0, alias="SYNAPSE_CONTEXT_SUMMARY_TOKENS")
    min_turns_between_compactions: int = Field(
        default=6, ge=0, alias="SYNAPSE_CONTEXT_MIN_TURNS_BETWEEN_COMPACTIONS"
    )
    microcompact_enabled: bool = Field(default=True, alias="SYNAPSE_CONTEXT_MICROCOMPACT")
    microcompact_trigger_ratio: float = Field(
        default=0.90,
        gt=0.1,
        lt=0.98,
        alias="SYNAPSE_CONTEXT_MICROCOMPACT_RATIO",
    )
    hard_usable_ratio: float = Field(
        default=0.95,
        gt=0.5,
        le=0.99,
        alias="SYNAPSE_CONTEXT_HARD_USABLE_RATIO",
    )
    microcompact_min_chars: int = Field(
        default=1_200,
        ge=256,
        alias="SYNAPSE_CONTEXT_MICROCOMPACT_MIN_CHARS",
    )
    compaction_model: str | None = Field(default=None, alias="SYNAPSE_COMPACTION_MODEL")
    tool_output_max_tokens: int = Field(
        default=8_000, gt=0, alias="SYNAPSE_TOOL_OUTPUT_MAX_TOKENS"
    )
    tool_output_max_lines: int = Field(default=2_000, gt=0, alias="SYNAPSE_TOOL_OUTPUT_MAX_LINES")
    tool_output_max_bytes: int = Field(
        default=50 * 1024, ge=1024, alias="SYNAPSE_TOOL_OUTPUT_MAX_BYTES"
    )


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        default="synapse-sandbox:latest",
        alias="SYNAPSE_IMAGE",
    )
    backend: str = Field(default="docker", alias="SYNAPSE_RUNTIME_BACKEND")
    network_policy: NetworkPolicyMode = Field(
        default="scoped",
        alias="SYNAPSE_NETWORK_POLICY",
    )
    allow_registries: bool = Field(default=True, alias="SYNAPSE_ALLOW_REGISTRIES")
    allow_domains: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        alias="SYNAPSE_ALLOW_DOMAINS",
    )
    allow_cidrs: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        alias="SYNAPSE_ALLOW_CIDRS",
    )
    allow_subdomains: bool = Field(default=False, alias="SYNAPSE_ALLOW_SUBDOMAINS")
    exclude_paths: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        alias="SYNAPSE_EXCLUDE_PATHS",
    )
    max_rps: float | None = Field(
        default=None,
        gt=0,
        alias="SYNAPSE_MAX_RPS",
    )
    allow_oob: bool = Field(default=False, alias="SYNAPSE_ALLOW_OOB")
    enable_raw_sockets: bool = Field(default=False, alias="SYNAPSE_ENABLE_RAW_SOCKETS")
    docker_network: str | None = Field(
        default=None,
        alias="SYNAPSE_DOCKER_SANDBOX_NETWORK",
    )
    mcp_config: str | None = Field(default=None, alias="SYNAPSE_MCP_CONFIG")
    pids_limit: int = Field(default=2048, ge=64, alias="SYNAPSE_SANDBOX_PIDS_LIMIT")
    shm_size: str = Field(default="512m", alias="SYNAPSE_SANDBOX_SHM_SIZE")
    max_context_images: int = Field(default=3, ge=0, alias="SYNAPSE_MAX_CONTEXT_IMAGES")
    max_agents: int = Field(default=35, ge=1, le=200, alias="SYNAPSE_MAX_AGENTS")
    max_concurrency: int = Field(default=6, ge=1, le=32, alias="SYNAPSE_MAX_CONCURRENCY")
    max_agent_depth: int = Field(default=2, ge=1, le=10, alias="SYNAPSE_MAX_AGENT_DEPTH")
    child_max_turns: int = Field(default=100, ge=5, le=500, alias="SYNAPSE_CHILD_MAX_TURNS")

    @field_validator("network_policy", mode="before")
    @classmethod
    def _normalize_network_policy(cls, value: object) -> object:
        return _lowercase(value)

    @field_validator("allow_domains", "allow_cidrs", "exclude_paths", mode="before")
    @classmethod
    def _normalize_allow_domains(cls, value: object) -> list[str]:
        return _parse_key_list(value)


class RemediationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    auto_remediate: bool = Field(default=False, alias="SYNAPSE_AUTO_REMEDIATE")
    auto_pr: bool = Field(default=False, alias="SYNAPSE_AUTO_PR")
    max_gate_retries: int = Field(default=2, ge=0, le=5, alias="SYNAPSE_MAX_GATE_RETRIES")
    max_pr_copy_retries: int = Field(
        default=2, ge=0, le=5, alias="SYNAPSE_MAX_PR_COPY_RETRIES"
    )
    max_precheck_retries: int = Field(
        default=2, ge=0, le=5, alias="SYNAPSE_MAX_PRECHECK_RETRIES"
    )
    persist_package_cache: bool = Field(default=True, alias="SYNAPSE_PERSIST_PACKAGE_CACHE")
    package_cache_dir: str | None = Field(default=None, alias="SYNAPSE_PACKAGE_CACHE_DIR")
    require_harness_checks: bool = Field(
        default=True,
        alias="SYNAPSE_REQUIRE_HARNESS_CHECKS",
    )
    require_mend_pr_fields: bool = Field(
        default=True,
        alias="SYNAPSE_REQUIRE_MEND_PR_FIELDS",
    )


class GitHubSettings(BaseSettings):
    model_config = _BASE_CONFIG

    token: str | None = Field(default=None, alias="GITHUB_TOKEN", repr=False)
    app_id: str | None = Field(default=None, alias="GITHUB_APP_ID")
    app_installation_id: str | None = Field(default=None, alias="GITHUB_APP_INSTALLATION_ID")
    app_private_key: str | None = Field(default=None, alias="GITHUB_APP_PRIVATE_KEY", repr=False)
    server_url: str = Field(default="https://github.com", alias="GITHUB_SERVER_URL")


class ServerSettings(BaseSettings):
    model_config = _BASE_CONFIG

    host: str = Field(default="127.0.0.1", alias="SYNAPSE_SERVER_HOST")
    port: int = Field(default=8000, ge=1, le=65535, alias="SYNAPSE_SERVER_PORT")
    api_key: str | None = Field(default=None, alias="SYNAPSE_SERVER_API_KEY", repr=False)
    allow_unauthenticated: bool = Field(
        default=False,
        alias="SYNAPSE_SERVER_ALLOW_UNAUTHENTICATED",
    )
    runs_dir: str | None = Field(default=None, alias="SYNAPSE_RUNS_DIR")
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(_DEFAULT_CORS_ORIGINS),
        alias="SYNAPSE_CORS_ORIGINS",
    )
    allowed_workspace_roots: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        alias="SYNAPSE_SERVER_ALLOWED_WORKSPACE_ROOTS",
    )
    enforce_workspace_roots: bool = Field(
        default=False,
        alias="SYNAPSE_SERVER_ENFORCE_WORKSPACE_ROOTS",
    )

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _normalize_cors_origins(cls, value: object) -> list[str]:
        return _parse_cors_origins(value)

    @field_validator("allowed_workspace_roots", mode="before")
    @classmethod
    def _normalize_workspace_roots(cls, value: object) -> list[str]:
        return _parse_key_list(value)


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=True, alias="SYNAPSE_TELEMETRY")
    run_record_timings: bool = Field(default=False, alias="SYNAPSE_RUN_RECORD_TIMINGS")


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(
        default=None,
        alias="PERPLEXITY_API_KEY",
        repr=False,
    )
    exa_api_key: str | None = Field(
        default=None,
        alias="EXA_API_KEY",
        repr=False,
    )
    postman_api_key: str | None = Field(
        default=None,
        alias="POSTMAN_API_KEY",
        repr=False,
    )


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    dedupe: DedupeSettings = Field(default_factory=DedupeSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    context: ContextSettings = Field(default_factory=ContextSettings)
    remediation: RemediationSettings = Field(default_factory=RemediationSettings)
    github: GitHubSettings = Field(default_factory=GitHubSettings)
    server: ServerSettings = Field(default_factory=ServerSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
