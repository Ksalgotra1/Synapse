"""Multi-provider ModelProvider (`SynapseProvider`) with turn guards and prompt caching."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
import uuid
from collections.abc import Mapping
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, cast

import httpx
import litellm
from agents import OpenAIChatCompletionsModel, OpenAIResponsesModel
from agents.extensions.models.litellm_model import LitellmModel
from agents.models.interface import Model, ModelTracing
from agents.models.multi_provider import MultiProvider
from agents.retry import (
    ModelRetryAdvice,
    ModelRetryBackoffSettings,
    ModelRetrySettings,
    RetryDecision,
    RetryPolicyContext,
    retry_policies,
)
from openai import AsyncOpenAI
from openai.types.responses import Response, ResponseCompletedEvent, ResponseUsage
from openai.types.responses.response_usage import InputTokensDetails, OutputTokensDetails

from synapse.config.loader import load_settings
from synapse.config.tool_call_arguments import repair_input
from synapse.config.tool_call_ids import TurnCallIdRewriter, dedupe_input
from synapse.config.tool_call_limits import TurnToolCallLimiter
from synapse.llm.pricing import install_openrouter_stream_cost_capture, streamed_provider_costs
from synapse.llm.reasoning_stream import (
    FAIL_FAST_RETRY_AFTER_SECONDS,
    MAX_RETRY_AFTER_SECONDS,
    is_quota_or_auth_exhausted,
    raw_retry_after_seconds,
)


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Sequence

    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
    from agents.model_settings import ModelSettings
    from agents.retry import ModelRetryAdviceRequest
    from agents.tool import Tool
    from openai.types.responses.response_prompt_param import ResponsePromptParam

    from synapse.config.settings import LlmSettings, Settings


logger = logging.getLogger(__name__)
_LEASED_KEY_VAR: ContextVar[str | None] = ContextVar("_synapse_leased_api_key", default=None)

litellm.drop_params = True

DEFAULT_MODEL = "gpt-5"
CACHE_POINT_MARKER = "<cache_point>"
_RESPONSES_ENDPOINT = "/v1/responses"

_BASE_RETRY_POLICY = retry_policies.any(
    retry_policies.provider_suggested(),
    retry_policies.network_error(),
    retry_policies.http_status((429, 500, 502, 503, 504)),
)


async def _synapse_retry_policy(context: RetryPolicyContext) -> RetryDecision:
    """Enforce fast-fail on quota exhaustion / multi-minute Retry-After and cap sleep delays."""
    if is_quota_or_auth_exhausted(context.error):
        return RetryDecision(retry=False, reason="upstream quota/auth exhausted")
    advice_ra = context.provider_advice.retry_after if context.provider_advice else None
    raw_ra = (
        advice_ra
        if advice_ra is not None
        else (
            context.normalized.retry_after
            if context.normalized.retry_after is not None
            else raw_retry_after_seconds(context.error)
        )
    )
    if raw_ra is not None and raw_ra > FAIL_FAST_RETRY_AFTER_SECONDS:
        return RetryDecision(retry=False, reason=f"Retry-After {raw_ra:.0f}s exceeds cap")
    raw_decision = _BASE_RETRY_POLICY(context)
    if asyncio.iscoroutine(raw_decision):
        raw_decision = await raw_decision
    decision = (
        raw_decision
        if isinstance(raw_decision, RetryDecision)
        else RetryDecision(retry=bool(raw_decision))
    )
    if not decision.retry:
        return decision
    effective_delay = decision.delay if decision.delay is not None else raw_ra
    if effective_delay is not None:
        decision.delay = min(max(0.0, float(effective_delay)), MAX_RETRY_AFTER_SECONDS)
    return decision


DEFAULT_MODEL_RETRY = ModelRetrySettings(
    max_retries=0,
    backoff=ModelRetryBackoffSettings(
        initial_delay=2.0,
        max_delay=MAX_RETRY_AFTER_SECONDS,
        multiplier=2.0,
        jitter=False,
    ),
    policy=_synapse_retry_policy,
)

_LITELLM_PREFIXES = (
    "litellm/", "anthropic/", "gemini/", "deepseek/", "openrouter/", "bedrock/",
    "vertex_ai/", "azure/", "ollama/", "groq/", "mistral/", "together_ai/",
    "xai/", "fireworks_ai/", "cohere/", "any-llm/",
)
_LITELLM_BARE_PREFIX_MAP: tuple[tuple[str, str], ...] = (
    ("claude-", "anthropic/"),
    ("gemini-", "gemini/"),
    ("deepseek-", "deepseek/"),
)
_NON_OPENAI_BARE_PREFIXES = ("claude-", "gemini-", "deepseek-", "mistral-", "llama-", "qwen-")


def split_cached_prefix(system_instructions: str | None) -> tuple[str, str]:
    """Split *system_instructions* at ``<cache_point>`` into ``(static_prefix, dynamic_suffix)``."""
    if not system_instructions:
        return "", ""
    if CACHE_POINT_MARKER not in system_instructions:
        return system_instructions, ""
    prefix, suffix = system_instructions.split(CACHE_POINT_MARKER, 1)
    return prefix.rstrip(), suffix.lstrip()


def _clean_system_instructions(system_instructions: str | None) -> str | None:
    if system_instructions is None:
        return None
    if CACHE_POINT_MARKER not in system_instructions:
        return system_instructions
    prefix, suffix = split_cached_prefix(system_instructions)
    if prefix and suffix:
        return f"{prefix}\n\n{suffix}"
    return prefix or suffix


def uses_litellm(model_name: str, api_base: str | None) -> bool:
    """Return True if *model_name* / *api_base* routes through LiteLLM rather than native OpenAI."""
    lowered = model_name.strip().lower()
    if lowered.startswith(_LITELLM_PREFIXES):
        return True
    if lowered.startswith(_NON_OPENAI_BARE_PREFIXES):
        return True
    if "/" in lowered and not lowered.startswith("openai/"):
        return True
    return bool(api_base and "openrouter.ai" in api_base.lower() and not lowered.startswith("gpt-"))


def normalize_litellm_model_name(model_name: str) -> str:
    """Strip ``litellm/`` prefix and qualify bare non-OpenAI model names for LiteLLM."""
    stripped = model_name.strip()
    if stripped.startswith("litellm/"):
        stripped = stripped.removeprefix("litellm/")
    lowered = stripped.lower()
    if "/" not in lowered:
        for bare_prefix, litellm_prefix in _LITELLM_BARE_PREFIX_MAP:
            if lowered.startswith(bare_prefix):
                return f"{litellm_prefix}{stripped}"
    return stripped


def _catalog_supported_endpoints(model_name: str) -> list[str] | None:
    cost_map = getattr(litellm, "model_cost", None)
    if not isinstance(cost_map, Mapping):
        return None
    bare = model_name.strip().removeprefix("openai/")
    for key in (model_name.strip(), bare, f"openai/{bare}"):
        entry = cost_map.get(key)
        if isinstance(entry, Mapping):
            endpoints = entry.get("supported_endpoints")
            if isinstance(endpoints, list) and endpoints:
                return [str(ep) for ep in endpoints]
    return None


def is_responses_api_model(
    model_name: str | None = None,
    settings: Settings | None = None,
) -> bool:
    """Return True if *model_name* should use OpenAI's ``/v1/responses`` transport."""
    cfg = settings or load_settings()
    if cfg.llm.api_type == "responses":
        return True
    if cfg.llm.api_type == "chat_completions":
        return False

    name = (model_name or cfg.llm.model or DEFAULT_MODEL).strip()
    if uses_litellm(name, cfg.llm.api_base):
        return False
    if cfg.llm.api_base and "api.openai.com" not in cfg.llm.api_base.lower():
        return False
    catalog_endpoints = _catalog_supported_endpoints(name)
    if catalog_endpoints is not None:
        return _RESPONSES_ENDPOINT in catalog_endpoints
    return True


def _has_cache_control_injection_points(model_settings: ModelSettings) -> bool:
    return bool(
        isinstance(model_settings.extra_args, Mapping)
        and model_settings.extra_args.get("cache_control_injection_points")
    )


def _clean_part(part: Any) -> tuple[Any, bool]:
    if (
        isinstance(part, Mapping)
        and isinstance(part.get("text"), str)
        and CACHE_POINT_MARKER in part["text"]
    ):
        return {**part, "text": _clean_system_instructions(part["text"]) or ""}, True
    return part, False


def _strip_cache_markers_from_item(item: TResponseInputItem) -> TResponseInputItem:
    if not isinstance(item, Mapping) or item.get("role") not in ("user", "system", "developer"):
        return item
    content = item.get("content")
    if isinstance(content, str) and CACHE_POINT_MARKER in content:
        cleaned_txt = _clean_system_instructions(content) or ""
        return cast("TResponseInputItem", {**item, "content": cleaned_txt})
    if isinstance(content, list):
        cleaned_pairs = [_clean_part(part) for part in content]
        if any(changed for _, changed in cleaned_pairs):
            return cast("TResponseInputItem", {**item, "content": [p for p, _ in cleaned_pairs]})
    return item


def _prepare_system_and_input(
    system_instructions: str | None,
    clean_input: str | list[TResponseInputItem],
    model_settings: ModelSettings,
) -> tuple[str | None, str | list[TResponseInputItem]]:
    if (
        _has_cache_control_injection_points(model_settings)
        and system_instructions
        and CACHE_POINT_MARKER in system_instructions
    ):
        prefix, suffix = split_cached_prefix(system_instructions)
        if prefix and suffix:
            sys_msgs: list[TResponseInputItem] = [
                cast("TResponseInputItem", {"role": "system", "content": prefix}),
                cast("TResponseInputItem", {"role": "system", "content": suffix}),
            ]
            tail: list[TResponseInputItem] = (
                [cast("TResponseInputItem", {"role": "user", "content": clean_input})]
                if isinstance(clean_input, str)
                else list(clean_input)
            )
            return None, [*sys_msgs, *tail]
    return _clean_system_instructions(system_instructions), clean_input


async def _timed_stream(
    stream: AsyncIterator[TResponseStreamEvent],
    *,
    first_event_timeout: int,
    idle_timeout: int,
    total_timeout: int,
) -> AsyncIterator[TResponseStreamEvent]:
    started = time.monotonic()
    first = True
    try:
        while True:
            step_timeout: float | None = None
            per_event = first_event_timeout if first else idle_timeout
            if per_event > 0:
                step_timeout = float(per_event)
            if total_timeout > 0:
                remaining = float(total_timeout) - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError(f"LLM stream exceeded total timeout of {total_timeout}s")
                step_timeout = remaining if step_timeout is None else min(step_timeout, remaining)

            try:
                if step_timeout is not None:
                    event = await asyncio.wait_for(anext(stream), timeout=step_timeout)
                else:
                    event = await anext(stream)
            except StopAsyncIteration:
                break
            first = False
            yield event
    finally:
        aclose = getattr(stream, "aclose", None)
        if callable(aclose):
            await aclose()


def _attach_streamed_cost(target: Any, captured_cost: float | None) -> None:
    if target is None or captured_cost is None or captured_cost <= 0:
        return
    with contextlib.suppress(Exception):
        object.__setattr__(target, "_synapse_provider_cost_usd", float(captured_cost))
    usage = getattr(target, "usage", None)
    if usage is not None:
        with contextlib.suppress(Exception):
            object.__setattr__(usage, "_synapse_provider_cost_usd", float(captured_cost))


class _TurnGuardModel(Model):
    """Wraps any ``Model`` with call-ID rewriting, JSON repair, tool caps, and timeouts."""

    def __init__(
        self,
        inner: Model,
        *,
        llm_settings: LlmSettings,
        owns_client: bool = True,
    ) -> None:
        self.inner = inner
        self.llm_settings = llm_settings
        self._owns_client = owns_client
        self._rewriter = TurnCallIdRewriter()
        self._limiter = TurnToolCallLimiter(max_calls=llm_settings.max_tool_calls_per_turn)

    def _sanitize_input(
        self,
        input_data: str | list[TResponseInputItem],
    ) -> str | list[TResponseInputItem]:
        if isinstance(input_data, str):
            return _clean_system_instructions(input_data) or ""
        stripped = [_strip_cache_markers_from_item(item) for item in input_data]
        deduped = dedupe_input(stripped)
        rewritten = self._rewriter.rewrite(deduped)
        return repair_input(rewritten)

    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse:
        sanitized_input = self._sanitize_input(input)
        clean_sys, clean_input = _prepare_system_and_input(
            system_instructions, sanitized_input, model_settings
        )
        slot_tok, slot = streamed_provider_costs.bind_call_slot()
        try:
            coro = self.inner.get_response(
                clean_sys,
                clean_input,
                model_settings,
                tools,
                output_schema,
                handoffs,
                tracing,
                previous_response_id=previous_response_id,
                conversation_id=conversation_id,
                prompt=prompt,
            )
            timeout_s = float(self.llm_settings.timeout) if self.llm_settings.timeout > 0 else None
            resp = await (asyncio.wait_for(coro, timeout=timeout_s) if timeout_s else coro)
            _attach_streamed_cost(resp, slot[0])
            return self._limiter.limit_response(resp)
        finally:
            streamed_provider_costs.reset_call_slot(slot_tok)

    async def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]:
        sanitized_input = self._sanitize_input(input)
        clean_sys, clean_input = _prepare_system_and_input(
            system_instructions, sanitized_input, model_settings
        )
        slot_tok, slot = streamed_provider_costs.bind_call_slot()
        try:
            raw_stream = self.inner.stream_response(
                clean_sys,
                clean_input,
                model_settings,
                tools,
                output_schema,
                handoffs,
                tracing,
                previous_response_id=previous_response_id,
                conversation_id=conversation_id,
                prompt=prompt,
            )
            timed = _timed_stream(
                raw_stream,
                first_event_timeout=self.llm_settings.stream_first_event_timeout,
                idle_timeout=self.llm_settings.stream_idle_timeout,
                total_timeout=self.llm_settings.stream_total_timeout,
            )
            async for event in self._limiter.filter_stream(timed):
                if getattr(event, "type", None) == "response.completed":
                    resp_obj = getattr(event, "response", None)
                    captured = slot[0]
                    if captured is None and resp_obj is not None:
                        captured = streamed_provider_costs.take(getattr(resp_obj, "id", None))
                    _attach_streamed_cost(resp_obj, captured)
                yield event
        finally:
            streamed_provider_costs.reset_call_slot(slot_tok)

    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None:
        return _clamp_retry_advice(self.inner, request)

    async def close(self) -> None:
        if self._owns_client:
            await self.inner.close()

    async def _cleanup_on_run_end(self, owner: object) -> None:
        if self._owns_client:
            await self.inner._cleanup_on_run_end(owner)


def _clamp_retry_advice(
    inner: Model,
    request: ModelRetryAdviceRequest,
) -> ModelRetryAdvice | None:
    if is_quota_or_auth_exhausted(request.error):
        return ModelRetryAdvice(suggested=False, reason="upstream quota/auth exhausted")
    advice = inner.get_retry_advice(request)
    raw_ra = (
        advice.retry_after
        if advice is not None and advice.retry_after is not None
        else raw_retry_after_seconds(request.error)
    )
    if raw_ra is not None and raw_ra > FAIL_FAST_RETRY_AFTER_SECONDS:
        return ModelRetryAdvice(suggested=False, reason=f"Retry-After {raw_ra:.0f}s exceeds cap")
    if (
        advice is not None
        and advice.retry_after is not None
        and advice.retry_after > MAX_RETRY_AFTER_SECONDS
    ):
        return ModelRetryAdvice(
            suggested=advice.suggested,
            retry_after=MAX_RETRY_AFTER_SECONDS,
            replay_safety=advice.replay_safety,
            reason=advice.reason,
            normalized=advice.normalized,
        )
    return advice


class _NonStreamingModel(Model):
    """Wraps a ``Model`` to serve ``stream_response()`` from a single ``get_response()``."""

    def __init__(self, inner: Model, *, model_name: str = DEFAULT_MODEL) -> None:
        self.inner = inner
        self.model_name = model_name

    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse:
        return await self.inner.get_response(
            system_instructions,
            input,
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )

    async def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]:
        resp = await self.get_response(
            system_instructions,
            input,
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        in_cached = (
            resp.usage.input_tokens_details.cached_tokens if resp.usage.input_tokens_details else 0
        )
        in_cache_write = (
            int(getattr(resp.usage.input_tokens_details, "cache_write_tokens", 0) or 0)
            if resp.usage.input_tokens_details
            else 0
        )
        out_reasoning = (
            resp.usage.output_tokens_details.reasoning_tokens
            if resp.usage.output_tokens_details
            else 0
        )
        synthetic_response = Response.model_construct(
            id=resp.response_id or f"resp_{uuid.uuid4().hex[:12]}",
            created_at=time.time(),
            model=self.model_name,
            object="response",
            output=resp.output,
            parallel_tool_calls=bool(model_settings.parallel_tool_calls),
            tool_choice="auto",
            tools=[],
            status="completed",
            usage=ResponseUsage(
                input_tokens=resp.usage.input_tokens,
                output_tokens=resp.usage.output_tokens,
                total_tokens=resp.usage.total_tokens,
                input_tokens_details=InputTokensDetails.model_validate(
                    {"cached_tokens": in_cached, "cache_write_tokens": in_cache_write}
                ),
                output_tokens_details=OutputTokensDetails(reasoning_tokens=out_reasoning),
            ),
        )
        yield ResponseCompletedEvent(
            response=synthetic_response,
            sequence_number=0,
            type="response.completed",
        )

    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None:
        return self.inner.get_retry_advice(request)

    async def close(self) -> None:
        await self.inner.close()


def _current_loop_id() -> int:
    try:
        return id(asyncio.get_running_loop())
    except RuntimeError:
        return 0


class SynapseProvider(MultiProvider):
    """Multi-provider model router applying ``_TurnGuardModel`` with shared HTTP pooling."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        key_provider: Callable[[str | None], str | None] | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self._key_provider = key_provider
        self._last_leased_key: str | None = None
        self._openai_clients: dict[
            tuple[int, str, str, tuple[tuple[str, str], ...]], AsyncOpenAI
        ] = {}
        default_key = self.settings.llm.resolve_api_key() or "synapse-deferred-key"
        super().__init__(
            openai_api_key=default_key,
            openai_base_url=self.settings.llm.api_base,
            openai_use_responses=self.settings.llm.api_type != "chat_completions",
        )

    @property
    def last_leased_key(self) -> str | None:
        """Return the leased API key for the active async task (or most recent request)."""
        scoped = _LEASED_KEY_VAR.get()
        return scoped if scoped is not None else self._last_leased_key

    def _resolve_key(self, model_name: str | None) -> str | None:
        if self._key_provider is not None:
            leased = self._key_provider(model_name)
            if leased:
                _LEASED_KEY_VAR.set(leased)
                self._last_leased_key = leased
                return leased
        resolved = self.settings.llm.resolve_api_key(model_name)
        if resolved:
            _LEASED_KEY_VAR.set(resolved)
            self._last_leased_key = resolved
        return resolved

    def _get_or_create_openai_client(
        self,
        *,
        api_key: str,
        api_base: str | None,
        headers: Mapping[str, str],
    ) -> AsyncOpenAI:
        loop_id = _current_loop_id()
        sorted_headers = tuple(sorted((str(k), str(v)) for k, v in headers.items()))
        cache_key = (loop_id, (api_base or "").strip(), api_key, sorted_headers)
        cached = self._openai_clients.get(cache_key)
        if cached is not None:
            return cached

        max_conc = max(1, int(self.settings.runtime.max_concurrency))
        idle_s = float(self.settings.llm.stream_idle_timeout or 120)
        http_client = httpx.AsyncClient(
            limits=httpx.Limits(
                max_connections=max(16, max_conc * 3),
                max_keepalive_connections=max(8, max_conc * 2),
            ),
            timeout=httpx.Timeout(connect=15.0, read=idle_s, write=30.0, pool=30.0),
        )
        client = AsyncOpenAI(
            api_key=api_key,
            base_url=api_base,
            default_headers=dict(headers) or None,
            http_client=http_client,
            max_retries=0,
        )
        self._openai_clients[cache_key] = client
        return client

    def _build_inner_model(self, target: str) -> Model:
        resolved_key = self._resolve_key(target)
        api_base = self.settings.llm.api_base

        if uses_litellm(target, api_base):
            if "openrouter" in target.lower() or (api_base and "openrouter" in api_base.lower()):
                install_openrouter_stream_cost_capture()
            return LitellmModel(
                model=normalize_litellm_model_name(target), base_url=api_base, api_key=resolved_key
            )

        native_name = target.removeprefix("openai/") if target.startswith("openai/") else target
        headers: dict[str, str] = dict(self.settings.llm.extra_headers or {})
        if (
            self.settings.llm.openrouter_sticky_sessions
            and api_base
            and "openrouter" in api_base.lower()
        ):
            headers.setdefault("x-session-affinity", "true")

        effective_key = resolved_key or os.environ.get("OPENAI_API_KEY") or "synapse-unset-key"
        client = self._get_or_create_openai_client(
            api_key=effective_key,
            api_base=api_base,
            headers=headers,
        )
        if is_responses_api_model(target, self.settings):
            return cast("Model", OpenAIResponsesModel(model=native_name, openai_client=client))
        return cast("Model", OpenAIChatCompletionsModel(model=native_name, openai_client=client))

    def get_model(self, model_name: str | None) -> Model:
        """Resolve *model_name* across OpenAI Responses, ChatCompletions, or LiteLLM."""
        target = (model_name or self.settings.llm.model or DEFAULT_MODEL).strip()
        owns_client = uses_litellm(target, self.settings.llm.api_base)
        inner = self._build_inner_model(target)
        guarded: Model = _TurnGuardModel(
            inner,
            llm_settings=self.settings.llm,
            owns_client=owns_client,
        )
        if self.settings.llm.disable_streaming:
            return _NonStreamingModel(guarded, model_name=target)
        return guarded

    async def aclose(self) -> None:
        """Close all cached pooled OpenAI clients cleanly on mission shutdown."""
        clients = list(self._openai_clients.values())
        self._openai_clients.clear()
        for client in clients:
            with contextlib.suppress(Exception):
                await client.close()


def iter_configured_models(settings: Settings | None = None) -> Sequence[str]:
    """Return distinct configured model names across default + role overrides."""
    llm = (settings or load_settings()).llm
    candidates = (llm.model, llm.core_model, llm.breach_model, llm.mend_model, llm.gate_model)
    return list(dict.fromkeys(item for item in candidates if item))
