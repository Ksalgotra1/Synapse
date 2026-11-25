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
