"""Dynamic LiteLLM pricing resolution and provider-reported stream cost capture."""

from __future__ import annotations

import contextlib
import logging
import threading
from contextvars import ContextVar, Token
from functools import lru_cache
from typing import TYPE_CHECKING, Any, cast

import litellm
from litellm.llms.openrouter.chat import transformation as _or_trans
from litellm.types.utils import LlmProviders
from litellm.utils import ProviderConfigManager


if TYPE_CHECKING:
    from synapse.config.settings import LlmSettings


logger = logging.getLogger(__name__)

# Conservative per-1M token USD fallback rates (input, cached_input, cache_write, output)
# used only when neither provider-reported cost nor LiteLLM catalog pricing exists.
# Ordered longest/most-specific prefix first to prevent coarse substring collisions.
_FALLBACK_PRICING_PER_MTOK: tuple[tuple[str, tuple[float, float, float, float]], ...] = (
    ("gpt-5-nano", (0.05, 0.005, 0.05, 0.40)),
    ("gpt-5-mini", (0.25, 0.025, 0.25, 2.00)),
    ("gpt-5", (1.25, 0.125, 1.25, 10.00)),
    ("gpt-4.1-mini", (0.40, 0.10, 0.40, 1.60)),
    ("gpt-4.1-nano", (0.10, 0.025, 0.10, 0.40)),
    ("gpt-4.1", (2.00, 0.50, 2.00, 8.00)),
    ("gpt-4o-mini", (0.15, 0.075, 0.15, 0.60)),
    ("gpt-4o", (2.50, 1.25, 2.50, 10.00)),
    ("o4-mini", (1.10, 0.275, 1.10, 4.40)),
    ("o3-mini", (1.10, 0.55, 1.10, 4.40)),
    ("o3", (2.00, 0.50, 2.00, 8.00)),
    ("claude-opus-4-6", (5.00, 0.50, 6.25, 25.00)),
    ("claude-opus-4-5", (5.00, 0.50, 6.25, 25.00)),
    ("claude-opus-4", (15.00, 1.50, 18.75, 75.00)),
    ("claude-sonnet-4-6", (3.00, 0.30, 3.75, 15.00)),
    ("claude-sonnet-4-5", (3.00, 0.30, 3.75, 15.00)),
    ("claude-sonnet-4", (3.00, 0.30, 3.75, 15.00)),
    ("claude-haiku-4-5", (1.00, 0.10, 1.25, 5.00)),
    ("claude-haiku", (0.80, 0.08, 1.00, 4.00)),
    ("gemini-2.5-pro", (1.25, 0.31, 1.25, 10.00)),
    ("gemini-2.5-flash", (0.15, 0.0375, 0.15, 0.60)),
    ("deepseek-reasoner", (0.55, 0.14, 0.55, 2.19)),
    ("deepseek-chat", (0.27, 0.07, 0.27, 1.10)),
)
_DEFAULT_FALLBACK_RATES: tuple[float, float, float, float] = (2.0, 0.5, 2.0, 8.0)

_FAKE_RESPONSES_ID = "__fake_id__"
_RESELLER_CATALOG_PREFIXES: tuple[str, ...] = (
    "gmi/",
    "together/",
    "together_ai/",
    "fireworks_ai/",
    "deepinfra/",
    "replicate/",
    "featherless_ai/",
    "novita/",
    "nscale/",
    "crusoe/",
)
_ACTIVE_STREAM_COST_SLOT: ContextVar[list[float | None] | None] = ContextVar(
    "_synapse_active_stream_cost_slot",
    default=None,
)

_ROUTING_PREFIXES: tuple[str, ...] = (
    "litellm/",
    "any-llm/",
    "openai/",
    "chatgpt/",
    "openrouter/",
)

_WARNED_UNMAPPED_MODELS: set[str] = set()
_WARN_LOCK = threading.Lock()
_OPENROUTER_HOOK_LOCK = threading.Lock()
_OPENROUTER_HOOK_STATE = [False]


def _strip_routing_prefix(model: str) -> str:
    cleaned = model.strip()
    for prefix in _ROUTING_PREFIXES:
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned


def _strip_routing_prefixes_recursive(model: str) -> list[str]:
    candidates: list[str] = []
    cur = model.strip()
    if cur:
        candidates.append(cur)
    for _ in range(3):
        nxt = _strip_routing_prefix(cur)
        if not nxt or nxt == cur:
            break
        candidates.append(nxt)
        cur = nxt
    if "/" in cur:
        candidates.append(cur.rsplit("/", 1)[-1])
    return list(dict.fromkeys(candidates))


def _load_model_cost_map() -> dict[str, dict[str, Any]]:
    raw_map = getattr(litellm, "model_cost", None)
    return cast("dict[str, dict[str, Any]]", raw_map) if isinstance(raw_map, dict) else {}


def _catalog_entry_rank(
    model_cost: dict[str, dict[str, Any]], key: str
) -> tuple[int, int, int, str]:
    entry = model_cost.get(key) or {}
    is_reseller = 1 if key.lower().startswith(_RESELLER_CATALOG_PREFIXES) else 0
    has_cache_read = 0 if entry.get("cache_read_input_token_cost") is not None else 1
    slash_depth = key.count("/")
    return (is_reseller, has_cache_read, slash_depth, key)


def _select_preferred_catalog_key(
    model_cost: dict[str, dict[str, Any]], matches: list[str]
) -> str | None:
    non_reseller = [k for k in matches if not k.lower().startswith(_RESELLER_CATALOG_PREFIXES)]
    if len(non_reseller) == 1:
        return non_reseller[0]
    pool = non_reseller or matches
    # When multiple canonical variants exist, prefer entries that have cache-read pricing.
    with_cache = [
        k
        for k in pool
        if isinstance(model_cost.get(k), dict)
        and model_cost[k].get("cache_read_input_token_cost") is not None
    ]
    preferred = with_cache or pool
    if len(preferred) == 1:
        return preferred[0]
    prices = {
        (
            model_cost[k].get("input_cost_per_token"),
            model_cost[k].get("output_cost_per_token"),
            model_cost[k].get("cache_read_input_token_cost"),
        )
        for k in preferred
        if isinstance(model_cost.get(k), dict)
    }
    if len(prices) == 1 or (non_reseller and with_cache):
        return preferred[0]
    return None


def _match_catalog_entry(model_cost: dict[str, dict[str, Any]], candidate: str) -> str | None:
    if isinstance(model_cost.get(candidate), dict) and not candidate.lower().startswith(
        _RESELLER_CATALOG_PREFIXES
    ):
        return candidate
    matches = sorted(
        (key for key in model_cost if key == candidate or key.endswith(f"/{candidate}")),
        key=lambda k: _catalog_entry_rank(model_cost, k),
    )
    if not matches:
        return None
    return _select_preferred_catalog_key(model_cost, matches)


@lru_cache(maxsize=512)
def resolve_litellm_model(model: str) -> str | None:
    """Resolve bare or provider-prefixed *model* to a canonical key in ``litellm.model_cost``."""
    raw = str(model or "").strip()
    model_cost = _load_model_cost_map() if raw else {}
    candidates = _strip_routing_prefixes_recursive(raw) if model_cost else []
    for candidate in candidates:
        if isinstance(model_cost.get(candidate), dict) and not candidate.lower().startswith(
            _RESELLER_CATALOG_PREFIXES
        ):
            return candidate
    for candidate in candidates:
        matched = _match_catalog_entry(model_cost, candidate)
        if matched is not None:
            return matched
    return None


def _read_attr_or_key(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _positive_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        val = float(value)
        return val if val > 0 else None
    if isinstance(value, str):
        try:
            val = float(value.strip())
        except ValueError:
            return None
        return val if val > 0 else None
    return None


def openrouter_stream_cost(usage: Any) -> float | None:
    """Extract total OpenRouter USD cost from a stream ``usage`` dict (including BYOK)."""
    if usage is None:
        return None
    total = 0.0
    base_cost = _positive_float(_read_attr_or_key(usage, "cost"))
    if base_cost is not None:
        total += base_cost
    if bool(_read_attr_or_key(usage, "is_byok")):
        details = _read_attr_or_key(usage, "cost_details")
        upstream = _positive_float(_read_attr_or_key(details, "upstream_inference_cost"))
        if upstream is not None:
            total += upstream
    return total if total > 0 else None


def _extract_hidden_params_cost(hidden: Any) -> float | None:
    if not isinstance(hidden, dict):
        return None
    hidden_cost = _positive_float(hidden.get("response_cost"))
    if hidden_cost is not None:
        return hidden_cost
    headers = hidden.get("additional_headers")
    if isinstance(headers, dict):
        return _positive_float(headers.get("llm_provider-x-litellm-response-cost"))
    return None


def extract_provider_reported_cost(response_or_usage: Any) -> float | None:
    """Extract exact provider-billed USD from a response object, headers, or usage block."""
    if response_or_usage is None:
        return None
    tagged = _positive_float(_read_attr_or_key(response_or_usage, "_synapse_provider_cost_usd"))
    if tagged is not None:
        return tagged
    hidden_cost = _extract_hidden_params_cost(
        _read_attr_or_key(response_or_usage, "_hidden_params")
    )
    if hidden_cost is not None:
        return hidden_cost
    usage = _read_attr_or_key(response_or_usage, "usage")
    if usage is not None:
        usage_tagged = _positive_float(_read_attr_or_key(usage, "_synapse_provider_cost_usd"))
        usage_cost = usage_tagged if usage_tagged is not None else openrouter_stream_cost(usage)
        if usage_cost is not None:
            return usage_cost
    return openrouter_stream_cost(response_or_usage)


class StreamedProviderCosts:
    """Thread-safe response-ID and async-call-slot cache for OpenRouter streamed ``usage.cost``."""

    def __init__(self, max_entries: int = 4_096) -> None:
        self._max_entries = max(64, max_entries)
        self._costs: dict[str, float] = {}
        self._lock = threading.Lock()

    def bind_call_slot(self) -> tuple[Token[list[float | None] | None], list[float | None]]:
        """Bind a per-async-call slot so SDK fake response IDs still capture stream cost."""
        slot: list[float | None] = [None]
        token = _ACTIVE_STREAM_COST_SLOT.set(slot)
        return token, slot

    def reset_call_slot(self, token: Token[list[float | None] | None]) -> None:
        """Restore previous stream-cost slot after an LLM call completes."""
        with contextlib.suppress(Exception):
            _ACTIVE_STREAM_COST_SLOT.reset(token)

    def remember(self, response_id: Any, usage: Any) -> float | None:
        """Store OpenRouter stream cost by *response_id* and active async call slot."""
        cost = openrouter_stream_cost(usage)
        if cost is None:
            return None
        slot = _ACTIVE_STREAM_COST_SLOT.get()
        if slot is not None:
            slot[0] = cost
        if not isinstance(response_id, str) or not response_id or response_id == _FAKE_RESPONSES_ID:
            return cost
        with self._lock:
            if len(self._costs) >= self._max_entries:
                oldest = next(iter(self._costs))
                self._costs.pop(oldest, None)
            self._costs[response_id] = cost
        return cost

    def take(self, response_id: Any = None) -> float | None:
        """Pop streamed cost by *response_id*, falling back to the active async call slot."""
        if isinstance(response_id, str) and response_id and response_id != _FAKE_RESPONSES_ID:
            with self._lock:
                by_id = self._costs.pop(response_id, None)
            if by_id is not None:
                return by_id
        slot = _ACTIVE_STREAM_COST_SLOT.get()
        if slot is not None and slot[0] is not None:
            val = slot[0]
            slot[0] = None
            return val
        return None

    def clear(self) -> None:
        """Discard all stored response costs cleanly."""
        with self._lock:
            self._costs.clear()


streamed_provider_costs = StreamedProviderCosts()


def install_openrouter_stream_cost_capture() -> bool:
    """Lazily hook LiteLLM's OpenRouter streaming parser to retain ``usage.cost``."""
    with _OPENROUTER_HOOK_LOCK:
        if _OPENROUTER_HOOK_STATE[0]:
            return True
        base_handler: Any = getattr(_or_trans, "OpenRouterChatCompletionStreamingHandler", None)
        base_config: Any = getattr(_or_trans, "OpenrouterConfig", None)
        if base_handler is None or base_config is None:
            return False

        class _SynapseOpenRouterStreamingHandler(base_handler):  # type: ignore[misc]
            def chunk_parser(self, chunk: dict[str, Any]) -> Any:
                parsed = super().chunk_parser(chunk)
                usage = chunk.get("usage")
                if usage is not None:
                    response_id = chunk.get("id") or getattr(parsed, "id", None)
                    streamed_provider_costs.remember(response_id, usage)
                return parsed

        class _SynapseOpenrouterConfig(base_config):  # type: ignore[misc]
            def get_model_response_iterator(
                self,
                streaming_response: Any,
                sync_stream: bool,
                json_mode: bool | None = False,
            ) -> Any:
                return _SynapseOpenRouterStreamingHandler(
                    streaming_response=streaming_response,
                    sync_stream=sync_stream,
                    json_mode=json_mode,
                )

        _or_trans.OpenrouterConfig = _SynapseOpenrouterConfig  # type: ignore[misc]
        if hasattr(litellm, "OpenrouterConfig"):
            litellm.OpenrouterConfig = _SynapseOpenrouterConfig  # type: ignore[misc]
        cfg_map = getattr(ProviderConfigManager, "_PROVIDER_CONFIG_MAP", None)
        if isinstance(cfg_map, dict) and LlmProviders.OPENROUTER in cfg_map:
            cfg_map[LlmProviders.OPENROUTER] = (_SynapseOpenrouterConfig, False)
        _OPENROUTER_HOOK_STATE[0] = True
        return True


def litellm_per_token_rates(
    model: str | None,
    *,
    input_tokens: int,
) -> tuple[float, float, float, float] | None:
    """Resolve ``(input, cache_read, cache_write, output)`` per-token rates from LiteLLM."""
    resolved = resolve_litellm_model(model) if model else None
    entry = _load_model_cost_map().get(resolved) if resolved else None
    if not isinstance(entry, dict):
        return None

    above_200k = input_tokens > 200_000
    raw_in = (
        entry.get("input_cost_per_token_above_200k_tokens") if above_200k else None
    ) or entry.get("input_cost_per_token")
    raw_out = (
        entry.get("output_cost_per_token_above_200k_tokens") if above_200k else None
    ) or entry.get("output_cost_per_token")
    if raw_in is None and raw_out is None:
        return None

    in_rate = float(raw_in or 0.0)
    out_rate = float(raw_out or 0.0)
    cached_read_raw = (
        entry.get("cache_read_input_token_cost_above_200k_tokens") if above_200k else None
    ) or entry.get("cache_read_input_token_cost")
    cached_rate = float(cached_read_raw) if cached_read_raw is not None else in_rate
    cache_write_raw = (
        entry.get("cache_creation_input_token_cost_above_200k_tokens") if above_200k else None
    ) or entry.get("cache_creation_input_token_cost")
    write_rate = float(cache_write_raw) if cache_write_raw is not None else in_rate
    return in_rate, cached_rate, write_rate, out_rate


def fallback_per_token_rates(model: str | None) -> tuple[float, float, float, float]:
    """Return conservative fallback per-token rates and warn once per unmapped model."""
    rates = _DEFAULT_FALLBACK_RATES
    matched = False
    if model:
        lowered = model.lower()
        for prefix, candidate in _FALLBACK_PRICING_PER_MTOK:
            if prefix in lowered:
                rates = candidate
                matched = True
                break
        if not matched:
            with _WARN_LOCK:
                if model not in _WARNED_UNMAPPED_MODELS:
                    _WARNED_UNMAPPED_MODELS.add(model)
                    logger.warning(
                        "Model %r not in LiteLLM cost map; using fallback $2/$8 MTok rates",
                        model,
                    )
    r_in, r_cached, r_write, r_out = rates
    return (
        r_in / 1_000_000.0,
        r_cached / 1_000_000.0,
        r_write / 1_000_000.0,
        r_out / 1_000_000.0,
    )


def estimate_model_cost_usd(
    *,
    model: str | None,
    input_tokens: int = 0,
    cached_input_tokens: int = 0,
    cache_write_tokens: int = 0,
    output_tokens: int = 0,
    reasoning_tokens: int = 0,
    llm_settings: LlmSettings | None = None,
    observed_cost_usd: float | None = None,
) -> tuple[float, str]:
    """Compute response USD cost and pricing source (``provider|override|litellm|fallback``)."""
    _ = reasoning_tokens
    if observed_cost_usd is not None and observed_cost_usd > 0:
        return float(observed_cost_usd), "provider"

    has_in_ov = llm_settings is not None and llm_settings.input_cost_per_mtok is not None
    has_cached_ov = (
        llm_settings is not None and llm_settings.cached_input_cost_per_mtok is not None
    )
    has_out_ov = llm_settings is not None and llm_settings.output_cost_per_mtok is not None

    litellm_rates = litellm_per_token_rates(model, input_tokens=max(0, input_tokens))
    if litellm_rates is not None:
        base_in, base_cached, base_write, base_out = litellm_rates
        base_source = "litellm"
    else:
        base_in, base_cached, base_write, base_out = fallback_per_token_rates(model)
        base_source = "fallback"

    if llm_settings is not None:
        if has_in_ov:
            assert llm_settings.input_cost_per_mtok is not None
            base_in = float(llm_settings.input_cost_per_mtok) / 1_000_000.0
            if not has_cached_ov and litellm_rates is None:
                base_write = base_in
        if has_cached_ov:
            assert llm_settings.cached_input_cost_per_mtok is not None
            base_cached = float(llm_settings.cached_input_cost_per_mtok) / 1_000_000.0
        if has_out_ov:
            assert llm_settings.output_cost_per_mtok is not None
            base_out = float(llm_settings.output_cost_per_mtok) / 1_000_000.0

    source = "override" if (has_in_ov or has_cached_ov or has_out_ov) else base_source

    safe_cached = max(0, cached_input_tokens)
    safe_write = max(0, cache_write_tokens)
    uncached_in = max(0, max(0, input_tokens) - safe_cached - safe_write)
    cost = (
        (uncached_in * base_in)
        + (safe_cached * base_cached)
        + (safe_write * base_write)
        + (max(0, output_tokens) * base_out)
    )
    return cost, source


__all__ = [
    "StreamedProviderCosts",
    "estimate_model_cost_usd",
    "extract_provider_reported_cost",
    "fallback_per_token_rates",
    "install_openrouter_stream_cost_capture",
    "litellm_per_token_rates",
    "openrouter_stream_cost",
    "resolve_litellm_model",
    "streamed_provider_costs",
]
