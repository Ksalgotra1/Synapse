"""Per-turn tool-call volume limiter across sync and streaming responses."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents.items import ModelResponse, TResponseOutputItem, TResponseStreamEvent
    from openai.types.responses import Response


_TOOL_OUTPUT_ITEM_TYPES = frozenset(
    {
        "function_call",
        "custom_tool_call",
        "shell_call",
        "apply_patch_call",
        "local_shell_call",
    }
)
_ARGUMENT_EVENT_TYPES = frozenset(
    {
        "response.function_call_arguments.delta",
        "response.function_call_arguments.done",
        "response.custom_tool_call_input.delta",
        "response.custom_tool_call_input.done",
    }
)


def _attr_or_key(obj: Any, key: str) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key)
    return getattr(obj, key, None)


def is_tool_call_output_item(item: Any) -> bool:
    """Return True if *item* represents a model-issued tool invocation."""
    return _attr_or_key(item, "type") in _TOOL_OUTPUT_ITEM_TYPES


def _item_key(item: Any) -> str | None:
    call_id = _attr_or_key(item, "call_id")
    item_id = _attr_or_key(item, "id")
    if call_id:
        return f"call:{call_id}"
    if item_id:
        return f"id:{item_id}"
    return None


class TurnToolCallLimiter:
    """Bounds the number of tool calls emitted in a single model turn."""

    def __init__(self, max_calls: int = 32) -> None:
        self.max_calls = max(0, max_calls)

    def _trim_output_list(self, outputs: list[TResponseOutputItem]) -> list[TResponseOutputItem]:
        if self.max_calls <= 0:
            return outputs
        kept: list[TResponseOutputItem] = []
        tool_count = 0
        for item in outputs:
            if is_tool_call_output_item(item):
                tool_count += 1
                if tool_count > self.max_calls:
                    continue
            kept.append(item)
        return kept

    def limit_response(self, response: ModelResponse) -> ModelResponse:
        """Trim excess tool calls from a non-streaming ``ModelResponse``."""
        trimmed = self._trim_output_list(list(response.output))
        if len(trimmed) == len(response.output):
            return response
        return replace(response, output=trimmed)

    def _rewrite_completed_event(
        self,
        event: TResponseStreamEvent,
    ) -> TResponseStreamEvent:
        resp: Response | None = _attr_or_key(event, "response")
        if resp is not None and hasattr(resp, "output") and hasattr(resp, "model_copy"):
            trimmed_out = self._trim_output_list(list(resp.output))
            if len(trimmed_out) != len(resp.output):
                new_resp = resp.model_copy(update={"output": trimmed_out})
                return event.model_copy(update={"response": new_resp})
        return event

    def _is_suppressed_arg_event(
        self,
        etype: Any,
        event: TResponseStreamEvent,
        suppressed_keys: set[str],
        suppressed_item_ids: set[str],
    ) -> bool:
        if etype not in _ARGUMENT_EVENT_TYPES:
            return False
        item_id = _attr_or_key(event, "item_id")
        return bool(
            item_id and (str(item_id) in suppressed_item_ids or f"id:{item_id}" in suppressed_keys)
        )

    async def filter_stream(
        self,
        stream: AsyncIterator[TResponseStreamEvent],
    ) -> AsyncIterator[TResponseStreamEvent]:
        """Suppress excess tool-call events during streaming without breaking completion."""
        if self.max_calls <= 0:
            async for event in stream:
                yield event
            return

        accepted_keys: set[str] = set()
        suppressed_keys: set[str] = set()
        suppressed_item_ids: set[str] = set()
        tool_calls_seen = 0

        async for event in stream:
            etype = _attr_or_key(event, "type")
            if etype in ("response.output_item.added", "response.output_item.done"):
                item = _attr_or_key(event, "item")
                if item is not None and is_tool_call_output_item(item):
                    key = _item_key(item) or f"idx:{_attr_or_key(event, 'output_index')}"
                    raw_item_id = _attr_or_key(item, "id")
                    if key in suppressed_keys or (
                        raw_item_id and str(raw_item_id) in suppressed_item_ids
                    ):
                        continue
                    if key not in accepted_keys:
                        tool_calls_seen += 1
                        if tool_calls_seen > self.max_calls:
                            suppressed_keys.add(key)
                            if raw_item_id:
                                suppressed_item_ids.add(str(raw_item_id))
                            continue
                        accepted_keys.add(key)
                yield event
            elif self._is_suppressed_arg_event(etype, event, suppressed_keys, suppressed_item_ids):
                continue
            elif etype == "response.completed":
                yield self._rewrite_completed_event(event)
            else:
                yield event
