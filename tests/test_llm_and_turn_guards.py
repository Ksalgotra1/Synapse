"""Unit tests for LLM provider routing, turn guards, prompt caching, and compaction."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

import httpx
from agents.extensions.models.litellm_model import LitellmModel
from agents.items import ModelResponse
from agents.usage import Usage
from openai.types.responses import Response, ResponseCompletedEvent, ResponseFunctionToolCall

from synapse.config import (
    CACHE_POINT_MARKER,
    LlmSettings,
    Settings,
    SynapseProvider,
    TurnCallIdRewriter,
    TurnToolCallLimiter,
    dedupe_input,
    describe_malformed_arguments,
    is_responses_api_model,
    repair_input,
    repair_json_arguments,
    sanitize_call_id,
    split_cached_prefix,
)
from synapse.config.models import _NonStreamingModel, _TurnGuardModel
from synapse.config.settings import ContextSettings
from synapse.core.inputs import make_model_settings, prompt_cache_extra_args
from synapse.core.sessions import create_agent_session
from synapse.llm import (
    KeyPoolManager,
    RequestLogger,
    TokenCostLedger,
    compact_input_items,
    estimate_items_tokens,
    extract_retry_after,
    extract_stream_deltas,
    failure_text,
    is_content_policy_error,
    is_context_overflow,
    is_transient_model_error,
    maybe_compact_session,
    rewrite_history_neutral_framing,
)


def test_sanitize_and_rewrite_colliding_call_ids_and_dedupe() -> None:
    assert sanitize_call_id("bad id/with spaces!") == "bad_id_with_spaces_"
    long_id = "call_" + ("x" * 100)
    assert len(sanitize_call_id(long_id, max_len=64)) <= 64

    history = [
        {"type": "function_call_output", "call_id": "orphan_1", "output": "drop me"},
        {"type": "function_call", "call_id": "call_0", "name": "ls", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "call_0", "output": "ok-1"},
        {"type": "function_call_output", "call_id": "call_0", "output": "dup"},
        {"type": "function_call", "call_id": "call_0", "name": "pwd", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "call_0", "output": "ok-2"},
    ]
    deduped = dedupe_input(history)
    # Orphan dropped; duplicate output for call_0 dropped before second call, or paired cleanly:
    assert not any(it.get("call_id") == "orphan_1" for it in deduped)

    colliding = [
        {"type": "function_call", "call_id": "call_0", "name": "first", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "call_0", "output": "out-1"},
        {"type": "function_call", "call_id": "call_0", "name": "second", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "call_0", "output": "out-2"},
    ]
    rewritten = TurnCallIdRewriter().rewrite(colliding)
    assert rewritten[0]["call_id"] == "call_0"
    assert rewritten[1]["call_id"] == "call_0"
    assert rewritten[2]["call_id"] != "call_0"
    assert rewritten[3]["call_id"] == rewritten[2]["call_id"]


def test_repair_json_arguments_and_input() -> None:
    clean, warn = repair_json_arguments('{"cmd": "ls"}')
    assert clean == '{"cmd": "ls"}' and warn is None

    fenced, warn2 = repair_json_arguments('```json\n{"cmd": "id",}\n```')
    assert json.loads(fenced) == {"cmd": "id"}
    assert warn2 is not None

    truncated, warn3 = repair_json_arguments('{"cmd": "echo hi"')
    assert json.loads(truncated) == {"cmd": "echo hi"}
    assert warn3 is not None

    py_lit, _ = repair_json_arguments("{'tty': True, 'x': None}")
    assert json.loads(py_lit) == {"tty": True, "x": None}

    items = repair_input(
        [
            {
                "type": "function_call",
                "call_id": "c1",
                "name": "exec_command",
                "arguments": "{'tty': True",
            }
        ]
    )
    assert isinstance(items[0]["arguments"], str)
    msg = describe_malformed_arguments("exec_command", "{bad", ValueError("oops"))
    assert "exec_command" in msg


async def test_turn_tool_call_limiter_response_and_stream() -> None:
    limiter = TurnToolCallLimiter(max_calls=2)
    calls = [
        ResponseFunctionToolCall(
            id=f"id_{i}",
            call_id=f"call_{i}",
            name="exec_command",
            arguments="{}",
            type="function_call",
        )
        for i in range(4)
    ]
    resp = ModelResponse(output=calls, usage=Usage(), response_id="r1")
    limited = limiter.limit_response(resp)
    assert len(limited.output) == 2

    completed_resp = Response.model_construct(
        id="r1",
        created_at=0.0,
        model="gpt-5",
        object="response",
        output=list(calls),
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
    )

    async def fake_stream() -> AsyncIterator[Any]:
        for idx, c in enumerate(calls):
            yield SimpleNamespace(type="response.output_item.done", item=c, output_index=idx)
        yield ResponseCompletedEvent(
            response=completed_resp,
            sequence_number=99,
            type="response.completed",
        )

    collected = [ev async for ev in limiter.filter_stream(fake_stream())]
    item_done = [ev for ev in collected if ev.type == "response.output_item.done"]
    assert len(item_done) == 2
    assert len(collected[-1].response.output) == 2


def test_synapse_provider_and_cache_point_routing() -> None:
    settings = Settings()
    assert is_responses_api_model("gpt-5", settings) is True
    assert is_responses_api_model("anthropic/claude-sonnet-4-5", settings) is False
    assert is_responses_api_model("gemini/gemini-2.5-pro", settings) is False
    assert is_responses_api_model("deepseek/deepseek-reasoner", settings) is False

    provider = SynapseProvider(settings)
    claude = provider.get_model("anthropic/claude-sonnet-4-5")
    assert isinstance(claude, _TurnGuardModel)
    assert isinstance(claude.inner, LitellmModel)
    assert claude._owns_client is True

    openai_m = provider.get_model("gpt-5")
    assert isinstance(openai_m, _TurnGuardModel)
    assert openai_m._owns_client is False

    prefix, suffix = split_cached_prefix(f"STATIC\n{CACHE_POINT_MARKER}\nDYNAMIC")
    assert prefix == "STATIC" and suffix == "DYNAMIC"


async def test_synapse_provider_pools_openai_clients_and_preserves_key_rotation() -> None:
    pool = KeyPoolManager(["sk-rot-a", "sk-rot-b"])
    settings = Settings(
        llm=LlmSettings(
            model="gpt-5",
            api_keys=["sk-rot-a", "sk-rot-b"],
            api_base="https://llm-gateway.invalid/v1",
        )
    )
    provider = SynapseProvider(settings, key_provider=lambda _m: pool.lease_key())

    m1 = provider.get_model("gpt-5")
    assert provider.last_leased_key == "sk-rot-a"
    m2 = provider.get_model("gpt-5")
    assert provider.last_leased_key == "sk-rot-b"

    # Rate-limit sk-rot-b so all subsequent leases pin to sk-rot-a -> pooled client reused.
    pool.mark_rate_limited("sk-rot-b", retry_after=60.0)
    m3 = provider.get_model("gpt-5")
    m4 = provider.get_model("gpt-5")
    assert provider.last_leased_key == "sk-rot-a"
    assert isinstance(m1, _TurnGuardModel)
    assert isinstance(m2, _TurnGuardModel)
    assert isinstance(m3, _TurnGuardModel)
    assert isinstance(m4, _TurnGuardModel)
    assert m1.inner._client is m3.inner._client
    assert m3.inner._client is m4.inner._client
    assert m1.inner._client is not m2.inner._client

    pooled_client = m3.inner._client
    # Subagent model close() must NOT close the shared pooled AsyncOpenAI client.
    await m3.close()
    assert not pooled_client.is_closed()

    await provider.aclose()
    assert pooled_client.is_closed()


def test_extract_stream_deltas_across_providers() -> None:
    # OpenAI Responses summary + text
    assert extract_stream_deltas(
        SimpleNamespace(
            type="raw_response_event",
            data=SimpleNamespace(type="response.reasoning_summary_text.delta", delta="plan..."),
        )
    ) == ("plan...", None)
    assert extract_stream_deltas(
        SimpleNamespace(type="response.reasoning_text.delta", delta="step")
    ) == ("step", None)
    assert extract_stream_deltas(
        SimpleNamespace(type="response.output_text.delta", delta="hello")
    ) == (None, "hello")

    # ChatCompletions / DeepSeek / OpenRouter / Anthropic thinking_blocks
    chunk_ds = {
        "choices": [{"delta": {"reasoning_content": "deep-thought", "content": "ans"}}]
    }
    assert extract_stream_deltas(chunk_ds) == ("deep-thought", "ans")

    chunk_or = {"choices": [{"delta": {"reasoning": "or-thought"}}]}
    assert extract_stream_deltas(chunk_or) == ("or-thought", None)

    chunk_ant = {
        "choices": [
            {
                "delta": {
                    "thinking_blocks": [{"type": "thinking", "thinking": "claude-thought"}],
                    "content": "hi",
                }
            }
        ]
    }
    assert extract_stream_deltas(chunk_ant) == ("claude-thought", "hi")


def test_key_pool_retries_and_policy_framing(tmp_path) -> None:
    pool = KeyPoolManager(["sk-a", "sk-b"])
    assert pool.lease_key(now=1.0) == "sk-a"
    assert pool.lease_key(now=1.0) == "sk-b"
    pool.mark_rate_limited("sk-a", retry_after=30.0, now=1.0)
    assert pool.available_count(now=2.0) == 1
    assert pool.lease_key(now=2.0) == "sk-b"
    assert pool.lease_key(now=2.0) == "sk-b"

    blank_err = httpx.ReadError("", request=httpx.Request("GET", "https://api.example.com"))
    assert failure_text(blank_err) == "ReadError"
    assert is_transient_model_error(blank_err) is True

    rate_err = RuntimeError("HTTP 429 retry-after: 12")
    assert is_transient_model_error(rate_err) is True
    assert extract_retry_after(rate_err) == 12.0

    for stream_msg in (
        (
            "stream error: stream disconnected before completion: "
            "stream closed before response.completed"
        ),
        "incomplete chunked read",
        "peer closed connection without sending complete message body",
        "connection closed unexpectedly",
    ):
        assert is_transient_model_error(RuntimeError(stream_msg)) is True, stream_msg

    assert is_transient_model_error(RuntimeError("insufficient_quota: stream closed")) is False

    pol_err = RuntimeError("Blocked by content_policy_violation")
    assert is_content_policy_error(pol_err) is True
    rewritten = rewrite_history_neutral_framing(
        [{"role": "user", "content": "attack the endpoint with payload"}]
    )
    assert "Authorized Defensive" in rewritten[0]["content"]
    assert "payload" not in rewritten[1]["content"]

    ledger = TokenCostLedger()
    cost = ledger.record(
        model="gpt-5",
        input_tokens=2000,
        cached_input_tokens=1000,
        output_tokens=500,
        reasoning_tokens=200,
    )
    assert cost > 0
    rlog = RequestLogger(tmp_path)
    rlog.log(
        agent_id="a1",
        role="BREACH",
        model="gpt-5",
        latency_ms=10.5,
        status="ok",
        cost_usd=cost,
    )
    assert (tmp_path / "llm_requests.jsonl").is_file()


async def test_compaction_and_session(tmp_path) -> None:
    items = [{"role": "user", "content": "initial mission scope"}]
    items.extend({"role": "assistant", "content": f"turn {i} " + ("x" * 600)} for i in range(12))

    assert estimate_items_tokens(items) > 1000
    assert is_context_overflow(RuntimeError("context_length_exceeded")) is True

    compacted = compact_input_items(items, keep_tokens=400)
    assert len(compacted) < len(items)
    assert compacted[0]["content"] == "initial mission scope"
    assert "Compacted Mission History" in compacted[1]["content"]

    session = create_agent_session(tmp_path, "agent-1")
    try:
        await session.add_items(items)  # type: ignore[arg-type]
        ctx_cfg = ContextSettings(
            keep_tokens=400,
            fallback_context_tokens=1500,
            compact_buffer_tokens=500,
        )
        did_compact = await maybe_compact_session(
            session,
            context_settings=ctx_cfg,
            force=False,
        )
        assert did_compact is True
        after = await session.get_items()
        assert len(after) < len(items)
    finally:
        session.close()


def test_prompt_cache_settings_matrix_across_providers() -> None:
    expected_injection = [
        {"location": "message", "role": "system"},
        {"location": "message", "index": -1},
    ]
    base_cfg = Settings()

    for claude_model in (
        "anthropic/claude-sonnet-4-5",
        "claude-sonnet-4-5",
        "openrouter/anthropic/claude-sonnet-4-5",
        "vertex_ai/claude-sonnet-4-5",
        "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0",
    ):
        ms = make_model_settings(base_cfg, role="BREACH", model_name=claude_model)
        assert ms.extra_args == {"cache_control_injection_points": expected_injection}, claude_model

    for no_injection_model in (
        "bedrock/anthropic.claude-3-sonnet-20240229-v1:0",
        "bedrock/unmapped-claude-model",
        "gemini/gemini-2.5-pro",
        "deepseek/deepseek-reasoner",
        "ollama/qwen2.5",
    ):
        ms = make_model_settings(base_cfg, role="BREACH", model_name=no_injection_model)
        assert ms.extra_args is None, no_injection_model

    disabled_cfg = Settings(llm=LlmSettings(prompt_cache=False))
    assert (
        prompt_cache_extra_args("anthropic/claude-sonnet-4-5", disabled_cfg, role="CORE")
        is None
    )
    assert prompt_cache_extra_args("gpt-5", disabled_cfg, role="CORE") is None

    openai_ms = make_model_settings(base_cfg, role="CORE", model_name="gpt-5")
    assert openai_ms.extra_args == {"prompt_cache_key": "synapse:core"}

    custom_openai_cfg = Settings(llm=LlmSettings(api_base="https://proxy.example.com/v1"))
    assert prompt_cache_extra_args("gpt-5", custom_openai_cfg, role="BREACH") is None

    or_cfg = Settings(llm=LlmSettings(openrouter_sticky_sessions=True))
    or_ms = make_model_settings(
        or_cfg,
        role="BREACH",
        model_name="openrouter/anthropic/claude-sonnet-4-5",
    )
    assert or_ms.extra_headers is not None
    assert or_ms.extra_headers.get("x-session-affinity") == "true"


async def test_turn_guard_splits_system_cache_point_for_claude_and_strips_for_openai() -> None:
    from agents.models.chatcmpl_converter import Converter
    from agents.models.interface import Model, ModelTracing
    from litellm.integrations.anthropic_cache_control_hook import AnthropicCacheControlHook
    from litellm.llms.anthropic.chat.transformation import AnthropicConfig

    recorded: list[tuple[str | None, Any]] = []

    class _FakeModel(Model):
        async def get_response(  # type: ignore[override]
            self,
            system_instructions,
            input,  # noqa: A002
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            **kwargs,
        ) -> ModelResponse:
            recorded.append((system_instructions, input))
            return ModelResponse(output=[], usage=Usage(), response_id="resp-fake")

        async def stream_response(  # type: ignore[override]
            self,
            system_instructions,
            input,  # noqa: A002
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            **kwargs,
        ) -> AsyncIterator[Any]:
            recorded.append((system_instructions, input))
            completed = Response.model_construct(
                id="resp-stream",
                created_at=0.0,
                model="claude-sonnet-4-5",
                object="response",
                output=[],
                parallel_tool_calls=False,
                tool_choice="auto",
                tools=[],
            )
            yield ResponseCompletedEvent(
                response=completed,
                sequence_number=0,
                type="response.completed",
            )

        async def close(self) -> None:
            return None

    guarded = _TurnGuardModel(_FakeModel(), llm_settings=LlmSettings())
    claude_ms = make_model_settings(
        Settings(),
        role="BREACH",
        model_name="anthropic/claude-sonnet-4-5",
    )
    sys_prompt = f"{'STATIC ' * 300}\n{CACHE_POINT_MARKER}\nDYNAMIC_CONTEXT"
    scope_str = f"SCOPE_HDR\n{CACHE_POINT_MARKER}\nTARGET_DETAILS"

    # 1. Claude str input -> system_instructions=None, 2 system msgs + clean user msg
    await guarded.get_response(
        sys_prompt,
        scope_str,
        claude_ms,
        [],
        None,
        [],
        ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )
    rec_sys, rec_in = recorded[-1]
    assert rec_sys is None
    assert rec_in[0] == {"role": "system", "content": "STATIC " * 299 + "STATIC"}
    assert rec_in[1] == {"role": "system", "content": "DYNAMIC_CONTEXT"}
    assert rec_in[2] == {"role": "user", "content": "SCOPE_HDR\n\nTARGET_DETAILS"}
    assert CACHE_POINT_MARKER not in rec_in[2]["content"]

    # 2. Claude list input via stream_response + real LiteLLM -> Anthropic wire verification
    caller_history = [
        {"role": "user", "content": f"Scope\n{CACHE_POINT_MARKER}\nGoal"},
        {"type": "function_call", "call_id": "call_1", "name": "exec_command", "arguments": "{}"},
        {
            "type": "function_call_output",
            "call_id": "call_1",
            "output": f"Literal file contents containing {CACHE_POINT_MARKER} marker",
        },
        {"role": "user", "content": "Continue"},
    ]
    caller_snapshot = json.dumps(caller_history)
    _ = [
        ev
        async for ev in guarded.stream_response(
            sys_prompt,
            caller_history,  # type: ignore[arg-type]
            claude_ms,
            [],
            None,
            [],
            ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
    ]
    assert json.dumps(caller_history) == caller_snapshot  # caller history untouched
    rec_sys2, rec_in2 = recorded[-1]
    assert rec_sys2 is None
    assert rec_in2[0]["role"] == "system"
    assert rec_in2[1]["role"] == "system"
    assert CACHE_POINT_MARKER not in rec_in2[2]["content"]
    assert CACHE_POINT_MARKER in rec_in2[4]["output"]  # tool outputs untouched

    litellm_msgs = Converter.items_to_messages(rec_in2, model="anthropic/claude-sonnet-4-5")
    _, hooked_msgs, _ = AnthropicCacheControlHook().get_chat_completion_prompt(
        model="anthropic/claude-sonnet-4-5",
        messages=litellm_msgs,
        non_default_params=dict(claude_ms.extra_args or {}),
        prompt_id=None,
        prompt_variables=None,
        dynamic_callback_params={},
        prompt_spec=None,
        prompt_label=None,
        prompt_version=None,
    )
    wire_req = AnthropicConfig().transform_request(
        model="claude-sonnet-4-5",
        messages=hooked_msgs,
        optional_params={},
        litellm_params={},
        headers={},
    )
    assert len(wire_req["system"]) == 2
    assert wire_req["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert wire_req["system"][1]["cache_control"] == {"type": "ephemeral"}
    assert wire_req["messages"][-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}

    # 3. OpenAI Responses -> single clean system_instructions, no prepended system msgs
    openai_ms = make_model_settings(Settings(), role="BREACH", model_name="gpt-5")
    await guarded.get_response(
        sys_prompt,
        caller_history,  # type: ignore[arg-type]
        openai_ms,
        [],
        None,
        [],
        ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )
    rec_sys3, rec_in3 = recorded[-1]
    assert rec_sys3 is not None
    assert CACHE_POINT_MARKER not in rec_sys3
    assert "DYNAMIC_CONTEXT" in rec_sys3
    assert rec_in3[0]["role"] == "user"
    assert CACHE_POINT_MARKER not in rec_in3[0]["content"]


def test_compaction_preserves_reasoning_pairs_parallel_calls_and_anthropic_thinking() -> None:
    from litellm.llms.anthropic.chat.transformation import AnthropicConfig

    cipher_1 = "ENCRYPTED_CIPHER_BLOB_Turn1"
    cipher_2 = "ENCRYPTED_CIPHER_BLOB_Turn2"
    history: list[dict[str, Any]] = [
        {"role": "user", "content": "Initial scope target=/workspace/app"},
        {
            "type": "reasoning",
            "id": "rs_1",
            "encrypted_content": cipher_1,
            "summary": [{"type": "summary_text", "text": "Mapped auth endpoints"}],
        },
        {"role": "assistant", "content": "Scanning auth module first. " + ("a" * 320)},
        {"type": "function_call", "call_id": "c1", "name": "exec_command", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c1", "output": "ok-1 " + ("b" * 320)},
        {
            "type": "reasoning",
            "id": "rs_2",
            "encrypted_content": cipher_2,
            "summary": [],
        },
        {"type": "function_call", "call_id": "c2", "name": "exec_command", "arguments": "{}"},
        {"type": "custom_tool_call", "call_id": "c3", "name": "apply_patch", "input": "{}"},
        {"type": "function_call_output", "call_id": "c2", "output": "ok-2 " + ("c" * 260)},
        {"type": "custom_tool_call_output", "call_id": "c3", "output": "ok-3 " + ("d" * 260)},
        {"role": "user", "content": "Verify patch and check siblings"},
    ]

    for budget in (100, 300, 600, 1000):
        compacted = compact_input_items(history, keep_tokens=budget)
        assert compacted[0]["content"] == "Initial scope target=/workspace/app"
        assert compacted[1]["role"] == "user"
        assert "Compacted Mission History" in compacted[1]["content"]
        assert cipher_1 not in compacted[1]["content"]
        assert cipher_2 not in compacted[1]["content"]

        call_ids = {
            it["call_id"]
            for it in compacted
            if it.get("type") in ("function_call", "custom_tool_call")
        }
        output_ids = {
            it["call_id"]
            for it in compacted
            if it.get("type") in ("function_call_output", "custom_tool_call_output")
        }
        assert call_ids == output_ids

        # Any kept call originating after a reasoning item must retain its paired reasoning item.
        for idx, item in enumerate(compacted):
            if item.get("type") in ("function_call", "custom_tool_call"):
                call_id = item["call_id"]
                assert idx >= 2
                if call_id in ("c1", "c2", "c3"):
                    window = compacted[max(0, idx - 3) : idx]
                    assert any(w.get("type") == "reasoning" for w in window)

    # Anthropic extended thinking requires thinking block first in kept assistant turn.
    anthropic_history: list[dict[str, Any]] = [
        {"role": "user", "content": "Initial scope"},
        {"role": "assistant", "content": "Turn 1 " + ("x" * 500)},
        {"role": "user", "content": "Turn 2 " + ("y" * 500)},
        {
            "role": "assistant",
            "content": None,
            "thinking_blocks": [{"type": "thinking", "thinking": "check auth", "signature": "sig"}],
            "tool_calls": [
                {"id": "tc_1", "type": "function", "function": {"name": "ls", "arguments": "{}"}}
            ],
        },
        {"role": "tool", "tool_call_id": "tc_1", "content": "app.py"},
    ]
    compacted_ant = compact_input_items(anthropic_history, keep_tokens=200)
    assert compacted_ant[1]["role"] == "user"
    req_ant = AnthropicConfig().transform_request(
        model="claude-sonnet-4-5",
        messages=compacted_ant,
        optional_params={"thinking": {"type": "enabled", "budget_tokens": 2048}},
        litellm_params={},
        headers={},
    )
    first_asst = next(m for m in req_ant["messages"] if m["role"] == "assistant")
    assert first_asst["content"][0]["type"] == "thinking"

    # Single massive atomic turn: force=False preserves intact; force=True compacts safely.
    single_turn = [
        {"role": "user", "content": "Initial scope"},
        {"type": "reasoning", "id": "rs_big", "encrypted_content": "BLOB"},
        {"type": "function_call", "call_id": "c_big", "name": "exec_command", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c_big", "output": "z" * 4000},
    ]
    assert len(compact_input_items(single_turn, keep_tokens=100, force=False)) == 4
    forced = compact_input_items(single_turn, keep_tokens=100, force=True)
    assert len(forced) == 2
    assert forced[1]["role"] == "user"
    assert "BLOB" not in forced[1]["content"]


async def test_bedrock_converse_cache_points_and_sqlite_overflow(
    tmp_path,
) -> None:
    from agents.models.chatcmpl_converter import Converter
    from agents.models.interface import Model, ModelTracing
    from litellm.integrations.anthropic_cache_control_hook import AnthropicCacheControlHook
    from litellm.llms.bedrock.chat.converse_transformation import AmazonConverseConfig
    from openai.types.responses.response_usage import InputTokensDetails

    recorded: list[tuple[str | None, Any]] = []

    class _CaptureModel(Model):
        async def get_response(  # type: ignore[override]
            self,
            system_instructions,
            input,  # noqa: A002
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            **kwargs,
        ) -> ModelResponse:
            recorded.append((system_instructions, input))
            return ModelResponse(
                output=[],
                usage=Usage(
                    requests=1,
                    input_tokens=500,
                    input_tokens_details=InputTokensDetails.model_validate(
                        {"cached_tokens": 120, "cache_write_tokens": 340}
                    ),
                    output_tokens=50,
                    total_tokens=550,
                ),
                response_id="resp-bedrock",
            )

        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:  # type: ignore[override]
            if False:
                yield None

        async def close(self) -> None:
            return None

    guarded = _TurnGuardModel(_CaptureModel(), llm_settings=LlmSettings())
    bedrock_model = "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0"
    bedrock_ms = make_model_settings(Settings(), role="BREACH", model_name=bedrock_model)
    sys_prompt = f"STATIC_PREFIX\n{CACHE_POINT_MARKER}\nDYNAMIC_SUFFIX"

    await guarded.get_response(
        sys_prompt,
        "User scope",
        bedrock_ms,
        [],
        None,
        [],
        ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )
    rec_sys, rec_in = recorded[-1]
    assert rec_sys is None
    assert rec_in[0]["role"] == "system"
    assert rec_in[1]["role"] == "system"
    assert rec_in[2]["role"] == "user"

    litellm_msgs = Converter.items_to_messages(rec_in, model=bedrock_model)
    _, hooked_msgs, _ = AnthropicCacheControlHook().get_chat_completion_prompt(
        model=bedrock_model,
        messages=litellm_msgs,
        non_default_params=dict(bedrock_ms.extra_args or {}),
        prompt_id=None,
        prompt_variables=None,
        dynamic_callback_params={},
        prompt_spec=None,
        prompt_label=None,
        prompt_version=None,
    )
    wire_req = AmazonConverseConfig().transform_request(
        model="us.anthropic.claude-sonnet-4-5-20250929-v1:0",
        messages=hooked_msgs,
        optional_params={},
        litellm_params={},
        headers={},
    )
    assert len(wire_req["system"]) == 4
    assert wire_req["system"][1] == {"cachePoint": {"type": "default"}}
    assert wire_req["system"][3] == {"cachePoint": {"type": "default"}}
    assert wire_req["messages"][-1]["content"][-1] == {"cachePoint": {"type": "default"}}

    non_streaming = _NonStreamingModel(_CaptureModel(), model_name="claude-sonnet-4-5")
    events = [
        ev
        async for ev in non_streaming.stream_response(
            None,
            "ping",
            bedrock_ms,
            [],
            None,
            [],
            ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
    ]
    completed = next(ev for ev in events if isinstance(ev, ResponseCompletedEvent))
    assert completed.response.usage is not None
    assert completed.response.usage.input_tokens_details.cached_tokens == 120
    assert (
        getattr(completed.response.usage.input_tokens_details, "cache_write_tokens", None) == 340
    )

    session = create_agent_session(tmp_path, "overflow-agent")
    try:
        await session.add_items(
            [  # type: ignore[arg-type]
                {"role": "user", "content": "Initial scope"},
                {"type": "reasoning", "id": "rs_ov", "encrypted_content": "SECRET_CIPHER_OV"},
                {
                    "type": "function_call",
                    "call_id": "c_ov",
                    "name": "exec_command",
                    "arguments": "{}",
                },
                {"type": "function_call_output", "call_id": "c_ov", "output": "z" * 4000},
            ]
        )
        did_compact = await maybe_compact_session(
            session,
            context_settings=ContextSettings(
                keep_tokens=100,
                fallback_context_tokens=500,
                compact_buffer_tokens=100,
            ),
            force=True,
        )
        assert did_compact is True
        after = await session.get_items()
        assert len(after) == 2
        assert after[0]["role"] == "user"
        assert after[1]["role"] == "user"
        assert "Compacted Mission History" in after[1]["content"]
        assert "SECRET_CIPHER_OV" not in after[1]["content"]
    finally:
        session.close()


async def test_retry_policy_fast_fails_quota_exhaustion_and_clamps_retry_after(
    tmp_path: Any,
) -> None:
    from agents.retry import ModelRetryAdvice, ModelRetryNormalizedError, RetryPolicyContext
    from openai import APIStatusError

    from synapse.config.models import DEFAULT_MODEL_RETRY
    from synapse.core.execution import AgentRunContext, _attempt_recovery
    from synapse.llm.reasoning_stream import is_quota_or_auth_exhausted, is_transient_model_error

    req = httpx.Request("POST", "http://127.0.0.1:8317/v1/responses")
    resp_quota = httpx.Response(503, headers={"Retry-After": "1014749"}, request=req)
    quota_err = APIStatusError(
        "auth_unavailable: usage_limit_reached",
        response=resp_quota,
        body={"error": {"message": "usage_limit_reached"}},
    )
    assert is_quota_or_auth_exhausted(quota_err) is True
    assert is_transient_model_error(quota_err) is False

    # Transient upstream overload wrapped in CLIProxy auth_unavailable should retry.
    resp_overload = httpx.Response(503, request=req)
    overload_msg = (
        "auth_unavailable: no auth available (providers=codex, model=gpt-6-luna; "
        "last upstream error: server_is_overloaded: Our servers are currently overloaded.)"
    )
    overload_err = APIStatusError(
        overload_msg,
        response=resp_overload,
        body={"error": {"message": overload_msg}},
    )
    assert is_quota_or_auth_exhausted(overload_err) is False
    assert is_transient_model_error(overload_err) is True
    assert is_quota_or_auth_exhausted("503 auth_unavailable: no auth available") is True

    resp_huge = httpx.Response(429, headers={"Retry-After": "1014749"}, request=req)
    huge_ra_err = APIStatusError("rate limited", response=resp_huge, body=None)
    assert is_transient_model_error(huge_ra_err) is False

    resp_mid = httpx.Response(429, headers={"Retry-After": "200"}, request=req)
    mid_ra_err = APIStatusError("rate limited", response=resp_mid, body=None)
    assert is_transient_model_error(mid_ra_err) is True
    assert extract_retry_after(mid_ra_err) == 60.0

    policy_fn = DEFAULT_MODEL_RETRY.policy
    assert callable(policy_fn)
    quota_dec = await policy_fn(  # type: ignore[misc]
        RetryPolicyContext(
            error=quota_err,
            attempt=1,
            max_retries=4,
            stream=True,
            normalized=ModelRetryNormalizedError(status_code=503, retry_after=1014749.0),
            provider_advice=ModelRetryAdvice(suggested=True, retry_after=1014749.0),
        )
    )
    assert quota_dec.retry is False

    # Even bare http_status fallback (provider_advice=None) must clamp Retry-After <= 60.0.
    mid_dec = await policy_fn(  # type: ignore[misc]
        RetryPolicyContext(
            error=mid_ra_err,
            attempt=1,
            max_retries=4,
            stream=True,
            normalized=ModelRetryNormalizedError(status_code=429, retry_after=200.0),
            provider_advice=None,
        )
    )
    assert mid_dec.retry is True
    assert mid_dec.delay == 60.0

    class _AdviceModel:
        def get_retry_advice(self, req_arg: Any) -> ModelRetryAdvice:
            if req_arg.error is mid_ra_err:
                return ModelRetryAdvice(suggested=True, retry_after=200.0)
            return ModelRetryAdvice(suggested=True, retry_after=1014749.0)

    guarded = _TurnGuardModel(_AdviceModel(), llm_settings=LlmSettings())  # type: ignore[arg-type]
    adv_quota = guarded.get_retry_advice(SimpleNamespace(error=quota_err, attempt=1))  # type: ignore[arg-type]
    assert adv_quota is not None and adv_quota.suggested is False
    adv_mid = guarded.get_retry_advice(SimpleNamespace(error=mid_ra_err, attempt=1))  # type: ignore[arg-type]
    assert adv_mid is not None and adv_mid.retry_after == 60.0
    adv_huge = guarded.get_retry_advice(SimpleNamespace(error=huge_ra_err, attempt=1))  # type: ignore[arg-type]
    assert adv_huge is not None and adv_huge.suggested is False

    prov = SynapseProvider(Settings(llm=LlmSettings(api_base="http://127.0.0.1:8317/v1")))
    try:
        client = prov._get_or_create_openai_client(
            api_key="k1",
            api_base=prov.settings.llm.api_base,
            headers={},
        )
        assert client.max_retries == 0
    finally:
        await prov.aclose()

    run_ctx = AgentRunContext(
        run_id="r",
        run_dir=tmp_path,
        agent_id="a1",
        agent_name="A1",
        role="BREACH",
    )
    single_retry, _, _ = await _attempt_recovery(
        quota_err,
        attempt=1,
        cfg=Settings(),
        run_ctx=run_ctx,
        sqlite_session=None,
        policy_retried=False,
        pool=KeyPoolManager(["k1"]),
        last_leased_key="k1",
    )
    assert single_retry is False

    multi_pool = KeyPoolManager(["k1", "k2"])
    multi_retry, _, _ = await _attempt_recovery(
        quota_err,
        attempt=1,
        cfg=Settings(),
        run_ctx=run_ctx,
        sqlite_session=None,
        policy_retried=False,
        pool=multi_pool,
        last_leased_key="k1",
    )
    assert multi_retry is True
    assert multi_pool.available_count() == 1
    assert multi_pool.lease_key() == "k2"


def test_request_logger_uses_0600_and_redacts_errors(tmp_path: Path, monkeypatch: Any) -> None:
    import stat

    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-req-log-token-99999")
    run_dir = tmp_path / "run_req_log"
    req_logger = RequestLogger(run_dir)
    entry = req_logger.log(
        agent_id="a1",
        role="BREACH",
        model="gpt-5",
        latency_ms=42.5,
        status="error",
        error="Upstream failure with bearer sk-secret-req-log-token-99999",
    )
    assert "sk-secret-req-log-token-99999" not in str(entry.get("error"))
    log_path = run_dir / "llm_requests.jsonl"
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    assert "sk-secret-req-log-token-99999" not in log_path.read_text(encoding="utf-8")


async def test_per_agent_metrics_isolation_and_local_error_skip(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    from agents import Model, ModelProvider
    from agents.exceptions import ModelBehaviorError
    from openai.types.responses import ResponseOutputMessage, ResponseOutputText

    from synapse.agent.factory import build_synapse_agent
    from synapse.core.execution import AgentRunContext, _drain_stream_events, run_agent_loop
    from synapse.server.events import MissionEventBus
    from tests.test_event_bus_and_cli import _InMemorySandboxSession

    run_dir = tmp_path / "run_metrics"
    shared_ledger = TokenCostLedger()
    shared_logger = RequestLogger(run_dir)
    bus = MissionEventBus(run_dir, run_id="m-iso")

    class _TwoAgentModel(Model):
        def __init__(self, in_tok: int, out_tok: int) -> None:
            self.in_tok = in_tok
            self.out_tok = out_tok

        async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # type: ignore[override]
            return ModelResponse(output=[], usage=Usage(), response_id="r-sync")

        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            msg = ResponseOutputMessage(
                id="m_1",
                content=[ResponseOutputText(annotations=[], text="done", type="output_text")],
                role="assistant",
                status="completed",
                type="message",
            )
            resp = Response.model_construct(
                id="resp_ok",
                created_at=1.0,
                model="gpt-5",
                object="response",
                output=[msg],
                parallel_tool_calls=False,
                tool_choice="none",
                tools=[],
                usage={
                    "input_tokens": self.in_tok,
                    "output_tokens": self.out_tok,
                    "total_tokens": self.in_tok + self.out_tok,
                    "input_tokens_details": {"cached_tokens": 0},
                    "output_tokens_details": {"reasoning_tokens": 0},
                },
            )
            yield ResponseCompletedEvent(
                type="response.completed",
                response=resp,
                sequence_number=1,
            )

    class _PerAgentProvider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return (
                _TwoAgentModel(1_000_000, 0)
                if model_name == "model-a"
                else _TwoAgentModel(500_000, 0)
            )

    agent_a = build_synapse_agent(
        name="AgentA", role="GATE", model_name="model-a", include_proxy_tools=False
    )
    agent_b = build_synapse_agent(
        name="AgentB", role="GATE", model_name="model-b", include_proxy_tools=False
    )
    ctx_a = AgentRunContext(
        run_id="m-iso",
        run_dir=run_dir,
        agent_id="a-1",
        agent_name="AgentA",
        role="GATE",
        event_bus=bus,
        ledger=shared_ledger,
        request_logger=shared_logger,
    )
    ctx_b = AgentRunContext(
        run_id="m-iso",
        run_dir=run_dir,
        agent_id="b-1",
        agent_name="AgentB",
        role="GATE",
        event_bus=bus,
        ledger=shared_ledger,
        request_logger=shared_logger,
    )
    sandbox_bundle = {"session": _InMemorySandboxSession(tmp_path)}
    res_a = await run_agent_loop(
        agent=agent_a,
        run_ctx=ctx_a,
        initial_input="check",
        session_bundle=sandbox_bundle,
        provider=_PerAgentProvider(),
    )
    res_b = await run_agent_loop(
        agent=agent_b,
        run_ctx=ctx_b,
        initial_input="check",
        session_bundle=sandbox_bundle,
        provider=_PerAgentProvider(),
    )
    assert res_a.requests == 1 and res_b.requests == 1
    assert abs(res_a.cost_usd - 2.0) < 1e-6
    assert abs(res_b.cost_usd - 1.0) < 1e-6
    assert shared_ledger.snapshot().requests == 2

    from agents.stream_events import RawResponsesStreamEvent

    def _completed_evt_wrap(resp_obj: Any) -> RawResponsesStreamEvent:
        return RawResponsesStreamEvent(
            data=ResponseCompletedEvent(
                type="response.completed",
                response=resp_obj,
                sequence_number=1,
            )
        )

    # Turn clock resets across multiple response.completed events in one stream.
    now = [100.0]
    monkeypatch.setattr("synapse.core.execution.time.monotonic", lambda: now[0])

    class _FakeStreamRes:
        async def stream_events(self) -> AsyncIterator[Any]:
            resp = Response.model_construct(
                id="resp_clk",
                created_at=1.0,
                model="gpt-5",
                object="response",
                output=[],
                parallel_tool_calls=False,
                tool_choice="none",
                tools=[],
                usage={
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "total_tokens": 15,
                    "input_tokens_details": {"cached_tokens": 0},
                    "output_tokens_details": {"reasoning_tokens": 0},
                },
            )
            now[0] = 105.0
            yield _completed_evt_wrap(resp)
            now[0] = 107.0
            yield _completed_evt_wrap(resp)

    clk_dir = tmp_path / "run_clk"
    clk_logger = RequestLogger(clk_dir)
    clk_ctx = AgentRunContext(
        run_id="clk",
        run_dir=clk_dir,
        agent_id="c1",
        agent_name="Clk",
        role="BREACH",
        request_logger=clk_logger,
    )
    clock = [100.0]
    await _drain_stream_events(
        _FakeStreamRes(),
        run_ctx=clk_ctx,
        model_name="gpt-5",
        call_id_to_name={},
        turn_clock=clock,
    )
    logged_lines = [
        json.loads(ln)
        for ln in (clk_dir / "llm_requests.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert [ln["latency_ms"] for ln in logged_lines] == [5000.0, 2000.0]

    # Local ModelBehaviorError must not be recorded as a failed LLM API call.
    class _BrokenToolModel(Model):
        async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # type: ignore[override]
            return ModelResponse(output=[], usage=Usage(), response_id="r-err")

        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            raise ModelBehaviorError("bad local tool args")
            yield  # pragma: no cover

    class _ErrProvider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            return _BrokenToolModel()

    err_dir = tmp_path / "run_local_err"
    err_logger = RequestLogger(err_dir)
    err_ctx = AgentRunContext(
        run_id="le",
        run_dir=err_dir,
        agent_id="e1",
        agent_name="ErrAgent",
        role="GATE",
        request_logger=err_logger,
    )
    err_res = await run_agent_loop(
        agent=agent_b,
        run_ctx=err_ctx,
        initial_input="check",
        session_bundle=sandbox_bundle,
        provider=_ErrProvider(),
    )
    bus.close()
    assert err_res.status == "failed"
    assert not (err_dir / "llm_requests.jsonl").exists()


def test_dynamic_pricing_openrouter_stream_and_ledger_hydration(
    monkeypatch: Any,
    tmp_path: Path,
) -> None:
    import litellm
    from litellm.llms.openrouter.chat import transformation as or_trans

    from synapse.config.settings import LlmSettings
    from synapse.llm.pricing import (
        StreamedProviderCosts,
        estimate_model_cost_usd,
        extract_provider_reported_cost,
        install_openrouter_stream_cost_capture,
        litellm_per_token_rates,
        openrouter_stream_cost,
        resolve_litellm_model,
        streamed_provider_costs,
    )
    from synapse.llm.request_log import RequestLogger, TokenCostLedger, summarize_request_log

    resolve_litellm_model.cache_clear()
    monkeypatch.setitem(
        litellm.model_cost,
        "test-tiered-model",
        {
            "input_cost_per_token": 3e-6,
            "input_cost_per_token_above_200k_tokens": 6e-6,
            "output_cost_per_token": 15e-6,
            "output_cost_per_token_above_200k_tokens": 22.5e-6,
            "cache_read_input_token_cost": 3e-7,
            "cache_read_input_token_cost_above_200k_tokens": 6e-7,
            "cache_creation_input_token_cost": 3.75e-6,
        },
    )

    assert resolve_litellm_model("gpt-5") == "gpt-5"
    assert resolve_litellm_model("chatgpt/gpt-5") == "gpt-5"
    assert resolve_litellm_model("openrouter/openai/gpt-5") == "gpt-5"
    assert resolve_litellm_model("litellm/test-tiered-model") == "test-tiered-model"
    assert resolve_litellm_model("nonexistent-model-xyz") is None

    std_rates = litellm_per_token_rates("test-tiered-model", input_tokens=10_000)
    hi_rates = litellm_per_token_rates("openrouter/test-tiered-model", input_tokens=250_000)
    assert std_rates == (3e-6, 3e-7, 3.75e-6, 15e-6)
    assert hi_rates == (6e-6, 6e-7, 3.75e-6, 22.5e-6)

    cost_std, src_std = estimate_model_cost_usd(
        model="test-tiered-model",
        input_tokens=1_000,
        cached_input_tokens=400,
        cache_write_tokens=200,
        output_tokens=100,
    )
    expected_std = (400 * 3e-6) + (400 * 3e-7) + (200 * 3.75e-6) + (100 * 15e-6)
    assert src_std == "litellm"
    assert abs(cost_std - expected_std) < 1e-12

    cost_ov, src_ov = estimate_model_cost_usd(
        model="test-tiered-model",
        input_tokens=1_000,
        output_tokens=100,
        llm_settings=LlmSettings(input_cost_per_mtok=10.0, output_cost_per_mtok=40.0),
    )
    assert src_ov == "override"
    assert abs(cost_ov - (1_000 * 10e-6 + 100 * 40e-6)) < 1e-12

    cost_prov, src_prov = estimate_model_cost_usd(
        model="test-tiered-model",
        input_tokens=1_000,
        output_tokens=100,
        llm_settings=LlmSettings(input_cost_per_mtok=10.0),
        observed_cost_usd=0.42,
    )
    assert src_prov == "provider"
    assert abs(cost_prov - 0.42) < 1e-12

    assert abs((openrouter_stream_cost({"cost": 0.012}) or 0.0) - 0.012) < 1e-12
    assert (
        abs(
            (
                openrouter_stream_cost(
                    {
                        "cost": 0.002,
                        "is_byok": True,
                        "cost_details": {"upstream_inference_cost": 0.05},
                    }
                )
                or 0.0
            )
            - 0.052
        )
        < 1e-12
    )
    assert (
        abs(
            (
                extract_provider_reported_cost({"_hidden_params": {"response_cost": 0.123}})
                or 0.0
            )
            - 0.123
        )
        < 1e-12
    )

    local_cache = StreamedProviderCosts(max_entries=64)
    local_cache.remember("resp_or_1", {"cost": 0.031})
    assert abs((local_cache.take("resp_or_1") or 0.0) - 0.031) < 1e-12
    assert local_cache.take("resp_or_1") is None

    streamed_provider_costs.clear()
    assert install_openrouter_stream_cost_capture() is True
    cfg_instance = or_trans.OpenrouterConfig()
    iterator = cfg_instance.get_model_response_iterator(streaming_response=None, sync_stream=True)
    iterator.chunk_parser(
        {
            "id": "gen-stream-99",
            "model": "openai/gpt-5",
            "created": 1,
            "choices": [],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.0275},
        }
    )
    assert abs((streamed_provider_costs.take("gen-stream-99") or 0.0) - 0.0275) < 1e-12

    run_dir = tmp_path / "run_ledger"
    req_log = RequestLogger(run_dir)
    ledger = TokenCostLedger(LlmSettings())
    c1 = ledger.record(
        model="test-tiered-model",
        input_tokens=1_000,
        cached_input_tokens=400,
        cache_write_tokens=200,
        output_tokens=100,
    )
    c2 = ledger.record(
        model="test-tiered-model",
        input_tokens=500,
        output_tokens=50,
        observed_cost_usd=0.25,
    )
    req_log.log(
        agent_id="a1",
        role="BREACH",
        model="test-tiered-model",
        latency_ms=12.0,
        status="ok",
        input_tokens=1_000,
        cached_input_tokens=400,
        cache_write_tokens=200,
        output_tokens=100,
        cost_usd=c1,
    )
    req_log.log(
        agent_id="a1",
        role="BREACH",
        model="test-tiered-model",
        latency_ms=8.0,
        status="ok",
        input_tokens=500,
        output_tokens=50,
        cost_usd=c2,
    )
    summary = summarize_request_log(run_dir)
    hydrated = TokenCostLedger(LlmSettings())
    hydrated.hydrate(summary)
    snap = hydrated.snapshot()
    assert snap.requests == 2
    assert snap.input_tokens == 1_500
    assert snap.cached_input_tokens == 400
    assert snap.cache_write_tokens == 200
    assert snap.output_tokens == 150
    assert abs(snap.total_cost_usd - (c1 + 0.25)) < 1e-9


def test_context_budget_and_rate_limit_overflow_exclusion() -> None:
    from litellm.exceptions import BadRequestError, ContextWindowExceededError, RateLimitError

    from synapse.llm.compaction import is_context_overflow
    from synapse.llm.context_budget import context_window, count_tokens, output_limit

    assert context_window("gpt-5") >= 100_000
    assert output_limit("gpt-5") > 0
    assert context_window("unknown-xyz-model", fallback=64_000) == 64_000
    assert output_limit("unknown-xyz-model", default=4_096) == 4_096
    assert count_tokens("gpt-5", "hello security world") > 0

    rate_err = RateLimitError("Too many requests", llm_provider="openai", model="gpt-5")
    quota_bad = BadRequestError(
        "insufficient_quota: billing hard limit reached",
        llm_provider="openai",
        model="gpt-5",
    )
    rate_bad = BadRequestError(
        "Rate limit exceeded for requests per min",
        llm_provider="openai",
        model="gpt-5",
    )
    ctx_exc = ContextWindowExceededError(
        "This model's maximum context length is 128000 tokens",
        llm_provider="openai",
        model="gpt-5",
    )
    ctx_bad = BadRequestError(
        "prompt is too long: 210000 tokens > 200000 maximum",
        llm_provider="openai",
        model="gpt-5",
    )

    assert is_context_overflow(rate_err) is False
    assert is_context_overflow(quota_bad) is False
    assert is_context_overflow(rate_bad) is False
    assert is_context_overflow(ctx_exc) is True
    assert is_context_overflow(ctx_bad) is True


async def test_three_tier_compaction_microcompact_cot_cas_and_breaker(tmp_path: Path) -> None:
    from agents import Model, ModelProvider
    from openai.types.responses import ResponseOutputMessage, ResponseOutputText

    from synapse.config.settings import ContextSettings, LlmSettings, Settings
    from synapse.core.execution import AgentRunContext, _compact_with_context
    from synapse.core.sessions import create_agent_session, replace_session_items
    from synapse.llm.compaction import (
        MAX_CONSECUTIVE_COMPACTION_FAILURES,
        build_blackboard_anchor,
        maybe_compact_session,
        microcompact_items,
    )
    from synapse.llm.request_log import RequestLogger, TokenCostLedger
    from synapse.report.state import ReportState
    from synapse.tools.blackboard import CoverageStore, NotesStore, TodosStore

    # Tier 1 Microcompaction: spills bulky stale outputs while protecting key tools + tail.
    spill_writes: list[tuple[str, str]] = []

    async def _spill(prefix: str, text: str) -> str:
        path = f"/workspace/.synapse-tool-output/{prefix}.txt"
        spill_writes.append((path, text))
        return path

    t1_items: list[dict[str, Any]] = [
        {"role": "user", "content": "Initial target instruction"},
        {
            "type": "function_call",
            "call_id": "c_old_exec",
            "name": "exec_command",
            "arguments": "{}",
        },
        {
            "type": "function_call_output",
            "call_id": "c_old_exec",
            "output": "A" * 2_000 + "\nTAIL_LINE",
        },
        {
            "type": "function_call",
            "call_id": "c_old_rep",
            "name": "create_vulnerability_report",
            "arguments": "{}",
        },
        {
            "type": "function_call_output",
            "call_id": "c_old_rep",
            "output": "R" * 2_000,
        },
        {"type": "function_call", "call_id": "c_recent", "name": "exec_command", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c_recent", "output": "Z" * 1_600},
    ]
    masked_items, masked_count = await microcompact_items(
        t1_items,
        keep_tokens=600,
        min_chars=1_200,
        model="gpt-5",
        spill_writer=_spill,
    )
    assert masked_count == 1
    assert len(spill_writes) == 1
    assert "[Microcompacted `exec_command` output:" in masked_items[2]["output"]
    assert spill_writes[0][0] in masked_items[2]["output"]
    assert masked_items[4]["output"] == "R" * 2_000  # Protected reporting output intact.
    assert masked_items[6]["output"] == "Z" * 1_600  # Recent tail kept untouched.

    # Tier 2 LLM Structured CoT Summary + Incremental Merge + Blackboard Anchor + Telemetry.
    run_dir = tmp_path / "run_t2"
    rstate = ReportState(run_dir, run_id="t2")
    rstate.add_finding(
        {"title": "IDOR in /api/orders", "severity": "high", "cwe": "CWE-639"},
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
    )
    cov = CoverageStore(run_dir)
    cov.record(
        surface="/api/orders",
        outcome="reported",
        evidence="confirmed via req-42",
        category="idor",
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
    )
    todos = TodosStore(run_dir)
    todos.create(agent_id="b1", title="Verify /api/admin/users")
    notes = NotesStore(run_dir)
    notes.create(
        title="Demo Creds",
        content="bob:pass",
        category="credential",
        tags=None,
        agent_id="b1",
        agent_name="B1",
        role="BREACH",
    )
    anchor = build_blackboard_anchor(
        role="BREACH",
        agent_id="b1",
        report_state=rstate,
        coverage_store=cov,
        todos_store=todos,
        notes_store=notes,
    )
    assert "<live-mission-state>" in anchor
    assert "IDOR in /api/orders" in anchor
    assert "Verify /api/admin/users" in anchor

    seen_summary_prompts: list[str] = []

    class _SummaryModel(Model):
        def __init__(self, should_fail: bool = False) -> None:
            self.should_fail = should_fail

        async def get_response(
            self,
            system_instructions: str | None,
            input: Any,  # noqa: A002
            *args: Any,
            **kwargs: Any,
        ) -> ModelResponse:
            if self.should_fail:
                raise RuntimeError("summary endpoint down")
            seen_summary_prompts.append(str(input))
            idx = len(seen_summary_prompts)
            txt = (
                "<analysis>SECRET_COT_DO_NOT_LEAK</analysis>\n"
                "<summary>\n"
                "## Objective & Scope\nTest /api\n"
                "## Vulnerabilities & Findings (with Caido Request IDs)\nreq-42 /api/orders\n"
                "## Credentials, Sessions & Tokens\nbob:pass\n"
                "## System, Routes & Recon Map\n/api/orders, /api/admin/users\n"
                "## Work State\n- Active: testing admin\n"
                "## Failed Attempts & Dead Ends\nnone\n"
                "## Modified Files, Patches & Verification Checks\nnone\n"
                "## Spill Files & Artifacts\n/workspace/.synapse-tool-output/mc.txt\n"
                f"## Next Concrete Step\nStep {idx}\n"
                "</summary>"
            )
            msg = ResponseOutputMessage(
                id=f"sum_{idx}",
                type="message",
                role="assistant",
                status="completed",
                content=[ResponseOutputText(type="output_text", text=txt, annotations=[])],
            )
            return ModelResponse(
                output=[msg],
                usage=Usage(requests=1, input_tokens=200, output_tokens=80, total_tokens=280),
                response_id=f"resp_sum_{idx}",
            )

        async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
            raise NotImplementedError
            yield  # pragma: no cover

    class _ProviderWrap(ModelProvider):
        def __init__(self, mdl: Model) -> None:
            self._mdl = mdl

        def get_model(self, _model_name: str | None) -> Model:
            return self._mdl

    session = create_agent_session(run_dir, "t2-agent")
    try:
        await session.add_items(t1_items)  # type: ignore[arg-type]
        events_out: list[dict[str, Any]] = []
        ledger = TokenCostLedger(LlmSettings())
        req_logger = RequestLogger(run_dir)
        cfg = Settings(
            context=ContextSettings(
                keep_tokens=400,
                fallback_context_tokens=1_200,
                compact_buffer_tokens=200,
                microcompact_enabled=False,
            )
        )
        ok = await maybe_compact_session(
            session,
            context_settings=cfg.context,
            model="custom-small-model",
            provider=_ProviderWrap(_SummaryModel()),
            last_input_tokens=1_500,
            blackboard_anchor=anchor,
            ledger=ledger,
            request_logger=req_logger,
            agent_id="b1",
            on_compacted=events_out.append,
        )
        assert ok is True
        assert events_out and events_out[0]["tier"] == 2
        assert ledger.snapshot().requests == 1
        assert '"status": "compaction"' in (run_dir / "llm_requests.jsonl").read_text(
            encoding="utf-8"
        )
        compacted_items = await session.get_items()
        ckpt_text = str(compacted_items[1]["content"])  # type: ignore[index]
        assert "SECRET_COT_DO_NOT_LEAK" not in ckpt_text
        assert "req-42 /api/orders" in ckpt_text
        assert "<live-mission-state>" in ckpt_text

        # Second compaction merges previous checkpoint cleanly without live-mission-state loop.
        await session.add_items(
            [
                {"role": "assistant", "content": "Checking admin"},
                {"role": "user", "content": "Next payload " * 60},
            ]  # type: ignore[arg-type]
        )
        ok_merge = await maybe_compact_session(
            session,
            context_settings=cfg.context,
            model="custom-small-model",
            provider=_ProviderWrap(_SummaryModel()),
            last_input_tokens=1_600,
            blackboard_anchor=anchor,
        )
        assert ok_merge is True
        assert len(seen_summary_prompts) == 2
        assert "req-42 /api/orders" in seen_summary_prompts[1]

        # CAS guard aborts rewrite when session length changed concurrently.
        cur_items = list(await session.get_items())
        assert (
            await replace_session_items(
                session,
                [{"role": "user", "content": "x"}],
                expected_len=999,
            )
            is False
        )
        assert list(await session.get_items()) == cur_items

        # _compact_with_context resets _last_input_tokens after success.
        rctx = AgentRunContext(
            run_id="t2",
            run_dir=run_dir,
            agent_id="b1",
            agent_name="B1",
            role="BREACH",
            model_name="custom-small-model",
            report_state=rstate,
        )
        rctx._last_input_tokens = 9_999
        did_ctx_compact = await _compact_with_context(
            sqlite_session=session,
            cfg=cfg,
            run_ctx=rctx,
            force=True,
            model_name="custom-small-model",
            model_provider=_ProviderWrap(_SummaryModel()),
        )
        assert did_ctx_compact is True
        assert rctx._last_input_tokens == 0

        # 3-failure circuit breaker skips failing summary provider; force=True still rescues.
        call_counter = [0]

        class _CountingFailModel(_SummaryModel):
            def __init__(self) -> None:
                super().__init__(should_fail=True)

            async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:
                call_counter[0] += 1
                return await super().get_response(*args, **kwargs)

        fail_prov = _ProviderWrap(_CountingFailModel())
        failures = [0]
        await session.add_items(
            [{"role": "user", "content": f"pad {i} " * 40} for i in range(6)]  # type: ignore[arg-type]
        )
        for _ in range(MAX_CONSECUTIVE_COMPACTION_FAILURES):
            res_fail = await maybe_compact_session(
                session,
                context_settings=cfg.context,
                model="custom-small-model",
                provider=fail_prov,
                last_input_tokens=1_500,
                failure_counter=failures,
            )
            assert res_fail is False
        assert failures[0] == MAX_CONSECUTIVE_COMPACTION_FAILURES
        assert call_counter[0] == MAX_CONSECUTIVE_COMPACTION_FAILURES

        # 4th routine attempt skips provider immediately due to tripped circuit breaker.
        assert (
            await maybe_compact_session(
                session,
                context_settings=cfg.context,
                model="custom-small-model",
                provider=fail_prov,
                last_input_tokens=1_500,
                failure_counter=failures,
            )
            is False
        )
        assert call_counter[0] == MAX_CONSECUTIVE_COMPACTION_FAILURES

        # Emergency overflow fallback (force=True) still rescues session deterministically.
        before_rescue = len(await session.get_items())
        assert (
            await maybe_compact_session(
                session,
                context_settings=ContextSettings(keep_tokens=200, microcompact_enabled=False),
                model="custom-small-model",
                provider=fail_prov,
                force=True,
                failure_counter=failures,
            )
            is True
        )
        assert len(await session.get_items()) < before_rescue
    finally:
        session.close()


def test_phase1_pricing_source_stream_slot_and_canonical_cache_match(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import litellm

    from synapse.llm.pricing import (
        StreamedProviderCosts,
        estimate_model_cost_usd,
        resolve_litellm_model,
    )
    from synapse.llm.request_log import (
        RequestLogger,
        TokenCostLedger,
        format_cost_usd,
        summarize_request_log,
    )

    fake_catalog = {
        "gmi/anthropic/claude-opus-4-6": {
            "input_cost_per_token": 15e-6,
            "output_cost_per_token": 75e-6,
        },
        "anthropic/claude-opus-4-6": {
            "input_cost_per_token": 5e-6,
            "output_cost_per_token": 25e-6,
            "cache_read_input_token_cost": 0.5e-6,
        },
    }
    monkeypatch.setattr(litellm, "model_cost", fake_catalog)
    resolve_litellm_model.cache_clear()
    try:
        resolved_model = resolve_litellm_model("openrouter/anthropic/claude-opus-4-6")
        assert resolved_model == "anthropic/claude-opus-4-6"
    finally:
        resolve_litellm_model.cache_clear()

    costs = StreamedProviderCosts()
    tok, _slot = costs.bind_call_slot()
    try:
        costs.remember("__fake_id__", {"cost": 0.042})
        taken = costs.take("__fake_id__")
        assert taken is not None and abs(taken - 0.042) < 1e-9
    finally:
        costs.reset_call_slot(tok)

    ledger = TokenCostLedger()
    _, src_est = ledger.record_with_source(model="anthropic/claude-opus-4-6", input_tokens=1_000)
    assert src_est == "litellm"
    fmt = format_cost_usd(1.23, has_estimated_cost=ledger.snapshot().has_estimated_cost)
    assert fmt == "~$1.2300 est"
    _, _ = estimate_model_cost_usd(model="anthropic/claude-opus-4-6", observed_cost_usd=0.01)

    req_log = RequestLogger(tmp_path)
    req_log.log(agent_id="a1", role="CORE", model="m1", latency_ms=10.0, status="ok", cost_usd=0.05)
    req_log.log(
        agent_id="a1", role="CORE", model="m1", latency_ms=5.0, status="error", error="boom"
    )
    summary = summarize_request_log(tmp_path)
    assert summary.requests == 1
    assert abs(summary.total_cost_usd - 0.05) < 1e-9


async def test_phase2_cache_aware_compaction_and_limiter_invariants(tmp_path: Path) -> None:
    from synapse.config.tool_call_limits import TurnToolCallLimiter
    from synapse.llm.compaction import (
        _compute_budget,
        _run_compaction_tiers,
        build_blackboard_anchor,
        maybe_compact_session,
    )
    from synapse.llm.context_budget import compute_compaction_thresholds
    from synapse.tools.blackboard import CoverageStore, NotesStore

    # 1. Model-native 90%/95% compaction thresholds + CLIProxy alias resolution + explicit cap.

    cs = ContextSettings()
    w_gpt5, trig_gpt5, ceil_gpt5 = compute_compaction_thresholds("gpt-5", cs)
    assert w_gpt5 == 272_000
    assert trig_gpt5 == 244_800
    assert ceil_gpt5 == 258_400

    w_opus, trig_opus, ceil_opus = compute_compaction_thresholds("claude-opus-4-6", cs)
    assert w_opus == 1_000_000
    assert trig_opus == 900_000
    assert ceil_opus == 950_000

    w_54, trig_54, _ = compute_compaction_thresholds("gpt-5.4", cs)
    assert w_54 == 1_050_000
    assert trig_54 == 945_000

    w_o3, trig_o3, _ = compute_compaction_thresholds("o3", cs)
    assert w_o3 == 200_000
    assert trig_o3 == 180_000

    # CLIProxy / custom router prefixed aliases resolve to native windows
    w_cp_codex, trig_cp_codex, _ = compute_compaction_thresholds("cliproxy/gpt-5.2-codex", cs)
    assert w_cp_codex >= 272_000
    assert trig_cp_codex == int(w_cp_codex * 0.90)

    w_cp_1m, trig_cp_1m, _ = compute_compaction_thresholds(
        "custom-router/claude-sonnet-4-5[1m]", cs
    )
    assert w_cp_1m == 1_000_000
    assert trig_cp_1m == 900_000

    w_cp_gem, trig_cp_gem, _ = compute_compaction_thresholds("cliproxy/gemini-3-pro", cs)
    assert w_cp_gem >= 1_000_000
    assert trig_cp_gem == int(w_cp_gem * 0.90)

    # Explicit effective_context_window cap still works when configured
    capped = ContextSettings(effective_context_window=200_000)
    usable_1m, _ = _compute_budget(
        context_settings=capped,
        model="gemini/gemini-2.5-pro",
        instructions="sys",
        tools_text="",
    )
    assert usable_1m <= 200_000

    # 2. Tier-2 receives UN-STUBBED original items when Tier-1 cannot bring tokens <= 85%.
    seen_t2_inputs: list[str] = []

    class _MockSummaryProv:
        def get_model(self, _name: str) -> Any:
            class _M:
                async def get_response(self, **kwargs: Any) -> Any:
                    seen_t2_inputs.append(str(kwargs.get("input", "")))
                    return SimpleNamespace(
                        output=[
                            SimpleNamespace(
                                content=[SimpleNamespace(text="<summary>ok</summary>")]
                            )
                        ],
                        usage=None,
                    )

            return _M()

    class _MemSess:
        def __init__(self, init: list[dict[str, Any]]) -> None:
            self._items = list(init)

        async def get_items(self) -> list[dict[str, Any]]:
            return list(self._items)

        async def clear_session(self) -> None:
            self._items.clear()

        async def add_items(self, items: list[dict[str, Any]]) -> None:
            self._items.extend(items)

    marker = "EXACT_RAW_TOKEN_987654"
    big_items = [
        {"role": "user", "content": "Mission scope"},
        {"type": "function_call", "call_id": "c1", "name": "exec_command", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c1", "output": marker + ("A" * 2_000)},
        {
            "type": "function_call",
            "call_id": "cp",
            "name": "create_vulnerability_report",
            "arguments": "{}",
        },
        {"type": "function_call_output", "call_id": "cp", "output": "R" * 4_000},
        {"type": "function_call", "call_id": "c2", "name": "think", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c2", "output": "B" * 100},
    ]
    sess = _MemSess(big_items)
    compacted_ok = await _run_compaction_tiers(
        sess,  # type: ignore[arg-type]
        list(big_items),
        used_tokens=5_000,
        usable_budget=250,
        static_tokens=0,
        force=False,
        context_settings=ContextSettings(
            effective_context_window=200_000,
            keep_tokens=50,
            compact_buffer_tokens=100,
            microcompact_enabled=True,
            microcompact_min_chars=500,
        ),
        model="gpt-4o",
        provider=_MockSummaryProv(),  # type: ignore[arg-type]
        role="BREACH",
        blackboard_anchor="<live-mission-state>keep</live-mission-state>",
        ledger=None,
        request_logger=None,
        agent_id="b1",
        failure_counter=[0],
        on_compacted=None,
        spill_writer=None,
    )
    assert compacted_ok is True
    assert seen_t2_inputs and marker in seen_t2_inputs[0]

    # 3. Hysteresis skips non-forced compaction inside cooldown window.
    cooldown_sess = _MemSess(big_items)
    skipped = await maybe_compact_session(
        cooldown_sess,
        context_settings=ContextSettings(min_turns_between_compactions=6),
        force=False,
        model="gpt-4o",
        current_turn=10,
        last_compacted_turn=7,
    )
    assert skipped is False

    # 4. Anchor pins environment/credential notes & needs_follow_up coverage beyond caps.
    notes = NotesStore(tmp_path)
    notes.create(
        title="Env Anchor", content="PORT=9000", category="environment",
        tags=None, agent_id="b1", agent_name="B1", role="BREACH",
    )
    for idx in range(20):
        notes.create(
            title=f"Noise {idx}", content="x", category="recon",
            tags=None, agent_id="b1", agent_name="B1", role="BREACH",
        )
    cov = CoverageStore(tmp_path)
    for idx in range(22):
        cov.record(
            surface=f"/s/{idx}", outcome="ruled_out", evidence="safe",
            category=f"cat-{idx}", agent_id="b1", agent_name="B1", role="BREACH",
        )
    cov.record(
        surface="/s/followup", outcome="needs_follow_up", evidence="check",
        category="ssrf", agent_id="b1", agent_name="B1", role="BREACH",
    )
    anchor = build_blackboard_anchor(
        notes_store=notes,
        coverage_store=cov,
        instruction="Strict tenant scope",
        diff_scope="api/routes.py",
    )
    assert "Env Anchor" in anchor
    assert "/s/followup" in anchor
    assert "Strict tenant scope" in anchor
    assert "api/routes.py" in anchor

    # 5. TurnToolCallLimiter suppresses argument delta events using raw item.id too.
    limiter = TurnToolCallLimiter(max_calls=1)

    async def _stream() -> Any:
        yield SimpleNamespace(
            type="response.output_item.added",
            output_index=0,
            item=SimpleNamespace(type="function_call", id="it_1", call_id="c_1"),
        )
        yield SimpleNamespace(
            type="response.output_item.added",
            output_index=1,
            item=SimpleNamespace(type="function_call", id="it_2", call_id="c_2"),
        )
        yield SimpleNamespace(
            type="response.function_call_arguments.delta", item_id="it_2", delta="{}"
        )

    out_events = [ev async for ev in limiter.filter_stream(_stream())]
    assert len(out_events) == 1
    assert out_events[0].item.id == "it_1"

    # 6. Tier-3 deterministic fallback attaches <live-mission-state>.
    from synapse.llm.compaction import _deterministic_fallback_items

    t3_items, _ = _deterministic_fallback_items(
        big_items,
        keep_tokens=50,
        force=True,
        masked=0,
        blackboard_anchor="<live-mission-state>pinned-t3</live-mission-state>",
    )
    assert t3_items is not None
    assert any("<live-mission-state>pinned-t3</live-mission-state>" in str(it) for it in t3_items)


def test_model_window_fallback_map_multi_provider_coverage() -> None:
    from synapse.llm.context_budget import (
        _MODEL_WINDOW_FALLBACKS_MAP,
        compute_compaction_thresholds,
        context_window,
    )

    assert len(_MODEL_WINDOW_FALLBACKS_MAP) >= 120
    cs = ContextSettings()

    # GPT-6 series (922K input / 128K output = 1.05M total)
    w_61, trig_61, ceil_61 = compute_compaction_thresholds("cliproxy/gpt-6.1-sol", cs)
    assert w_61 == 922_000
    assert trig_61 == 829_800
    assert ceil_61 == int(922_000 * 0.95)
    assert context_window("cliproxy/gpt-6-astra") == 922_000
    assert context_window("cliproxy/gpt-6.2") == 922_000

    # Longest-prefix precedence checks
    assert context_window("cliproxy/gpt-5.4-mini") == 272_000
    assert context_window("cliproxy/gpt-5.4") == 1_050_000
    assert context_window("cliproxy/qwen3-coder-plus") == 1_000_000
    assert context_window("cliproxy/qwen3-coder") == 262_144
    assert context_window("cliproxy/mistral-large-4") == 1_048_576
    assert context_window("cliproxy/mistral-large-3") == 256_000

    # 2026 & multi-provider proxy / Bedrock / p-notation checks
    expected = {
        "cliproxy/deepseek-v4p1-flash": 1_048_576,
        "cliproxy/gemini-4-argon": 1_048_576,
        "cliproxy/claude-opus-4-8": 1_000_000,
        "bedrock/us.anthropic.claude-opus-4-6-v1:0": 1_000_000,
        "bedrock/us.amazon.nova-premier-v1:0": 1_000_000,
        "cliproxy/grok-5": 1_500_000,
        "cliproxy/grok-4.20": 1_000_000,
        "cliproxy/kimi-k3": 1_048_576,
        "cliproxy/kimi-k2p5": 262_144,
        "cliproxy/glm-5p3": 1_048_576,
        "cliproxy/glm-4p7": 200_000,
        "cliproxy/minimax-m3.1-flash": 1_048_576,
        "cliproxy/llama-4-maverick": 1_000_000,
        "cliproxy/command-a": 256_000,
        "cliproxy/nemotron-3_5-lightning": 1_048_576,
        "cliproxy/devstral-medium": 256_000,
        "cliproxy/sonar-pro": 200_000,
    }
    for model_id, expected_window in expected.items():
        assert context_window(model_id) == expected_window, f"Mismatch for {model_id}"


async def test_model_failover_and_quota_pause_on_cooldown(tmp_path: Path) -> None:
    import asyncio

    from openai.types.responses import ResponseOutputMessage, ResponseOutputText

    from synapse.agent.factory import build_synapse_agent
    from synapse.core.execution import AgentRunContext, run_agent_loop
    from synapse.llm.reasoning_stream import is_quota_or_auth_exhausted
    from tests.test_event_bus_and_cli import _InMemorySandboxSession

    cooldown_exc = RuntimeError(
        "Error code: 429 - {'error': {'code': 'model_cooldown', "
        "'message': 'All credentials for model gpt-6-luna are cooling down'}}"
    )
    assert is_quota_or_auth_exhausted(cooldown_exc) is True
    assert is_transient_model_error(cooldown_exc) is False

    # 1. Failover from exhausted primary model to configured fallback model
    from agents import Model, ModelProvider

    seen_models: list[str] = []

    class _FailoverProvider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            seen_models.append(str(model_name))

            class _M(Model):
                async def get_response(self, *_a: Any, **_kw: Any) -> ModelResponse:
                    raise NotImplementedError

                async def stream_response(self, *_a: Any, **_kw: Any) -> AsyncIterator[Any]:
                    if model_name == "gpt-6-luna":
                        raise cooldown_exc
                    resp = Response.model_construct(
                        id="resp-fb",
                        created_at=0.0,
                        model="gpt-5.4",
                        object="response",
                        output=[
                            ResponseOutputMessage(
                                id="msg-1",
                                type="message",
                                role="assistant",
                                status="completed",
                                content=[
                                    ResponseOutputText(
                                        type="output_text", text="done", annotations=[]
                                    )
                                ],
                            )
                        ],
                        parallel_tool_calls=True,
                        tool_choice="auto",
                        tools=[],
                        usage=Usage(input_tokens=10, output_tokens=5, total_tokens=15),
                    )
                    yield ResponseCompletedEvent(
                        type="response.completed", response=resp, sequence_number=1
                    )

            return _M()

    emitted: list[tuple[str, dict[str, Any]]] = []

    class _Bus:
        is_closed = False

        def emit(self, ev_type: str, **kwargs: Any) -> None:
            emitted.append((ev_type, kwargs))

    cfg_fb = Settings(
        llm=LlmSettings(model="gpt-6-luna", fallback_models=["gpt-5.4"])
    )
    agent_fb = build_synapse_agent(
        name="GateFailover", role="GATE", model_name="gpt-6-luna", include_proxy_tools=False
    )
    ctx_fb = AgentRunContext(
        run_id="r-fb",
        run_dir=tmp_path,
        agent_id="g-fb",
        agent_name="GateFailover",
        role="GATE",
        settings=cfg_fb,
        event_bus=_Bus(),  # type: ignore[arg-type]
    )
    res_fb = await run_agent_loop(
        agent=agent_fb,
        run_ctx=ctx_fb,
        initial_input="review",
        session_bundle={"session": _InMemorySandboxSession(tmp_path)},
        provider=_FailoverProvider(),
    )
    assert res_fb.status == "completed"
    assert seen_models == ["gpt-6-luna", "gpt-5.4"]
    failover_events = [d for t, d in emitted if t == "model_failover"]
    assert len(failover_events) == 1
    assert failover_events[0]["data"]["from_model"] == "gpt-6-luna"
    assert failover_events[0]["data"]["to_model"] == "gpt-5.4"

    # 2. quota_exhausted_policy="pause" parks gracefully and resumes on unpause
    fail_first = [True]

    class _PauseProvider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:
            class _M(Model):
                async def get_response(self, *_a: Any, **_kw: Any) -> ModelResponse:
                    raise NotImplementedError

                async def stream_response(self, *_a: Any, **_kw: Any) -> AsyncIterator[Any]:
                    if fail_first[0]:
                        fail_first[0] = False
                        raise cooldown_exc
                    resp = Response.model_construct(
                        id="resp-ok",
                        created_at=0.0,
                        model=str(model_name),
                        object="response",
                        output=[
                            ResponseOutputMessage(
                                id="msg-2",
                                type="message",
                                role="assistant",
                                status="completed",
                                content=[
                                    ResponseOutputText(
                                        type="output_text", text="resumed", annotations=[]
                                    )
                                ],
                            )
                        ],
                        parallel_tool_calls=True,
                        tool_choice="auto",
                        tools=[],
                        usage=Usage(input_tokens=10, output_tokens=5, total_tokens=15),
                    )
                    yield ResponseCompletedEvent(
                        type="response.completed", response=resp, sequence_number=1
                    )

            return _M()

    cfg_pause = Settings(llm=LlmSettings(model="gpt-6-luna", quota_exhausted_policy="pause"))
    agent_p = build_synapse_agent(
        name="GatePause", role="GATE", model_name="gpt-6-luna", include_proxy_tools=False
    )
    emitted_p: list[tuple[str, dict[str, Any]]] = []

    class _BusP:
        is_closed = False

        def emit(self, ev_type: str, **kwargs: Any) -> None:
            emitted_p.append((ev_type, kwargs))

    ctx_p = AgentRunContext(
        run_id="r-pause",
        run_dir=tmp_path,
        agent_id="g-pause",
        agent_name="GatePause",
        role="GATE",
        settings=cfg_pause,
        event_bus=_BusP(),  # type: ignore[arg-type]
    )

    async def _unpause_soon() -> None:
        while ctx_p.budget_controller is None or not ctx_p.budget_controller.paused:
            await asyncio.sleep(0.01)
        ctx_p.budget_controller.resume()

    task_res, _ = await asyncio.gather(
        run_agent_loop(
            agent=agent_p,
            run_ctx=ctx_p,
            initial_input="review",
            session_bundle={"session": _InMemorySandboxSession(tmp_path)},
            provider=_PauseProvider(),  # type: ignore[arg-type]
        ),
        _unpause_soon(),
    )
    assert task_res.status == "completed"
    assert any(t == "mission_status" and d["data"]["status"] == "paused" for t, d in emitted_p)
