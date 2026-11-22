"""SYNAPSE LLM resilience, reasoning stream parsing, compaction, and telemetry."""

from synapse.llm.compaction import (
    compact_input_items,
    estimate_items_tokens,
    is_context_overflow,
    maybe_compact_session,
)
from synapse.llm.reasoning_stream import (
    KeyPoolManager,
    extract_retry_after,
    extract_stream_deltas,
    failure_text,
    is_content_policy_error,
    is_transient_model_error,
    rewrite_history_neutral_framing,
)
from synapse.llm.request_log import RequestLogger, TokenCostLedger


__all__ = [
    "KeyPoolManager",
    "RequestLogger",
    "TokenCostLedger",
    "compact_input_items",
    "estimate_items_tokens",
    "extract_retry_after",
    "extract_stream_deltas",
    "failure_text",
    "is_content_policy_error",
    "is_context_overflow",
    "is_transient_model_error",
    "maybe_compact_session",
    "rewrite_history_neutral_framing",
]
