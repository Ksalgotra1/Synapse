"""Per-request LLM telemetry logging and thread-safe token/USD cost accounting."""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from synapse.llm.pricing import (
    estimate_model_cost_usd,
    fallback_per_token_rates,
    litellm_per_token_rates,
)
from synapse.utils.redaction import redact_text
from synapse.utils.secret_files import append_secret_line


if TYPE_CHECKING:
    from synapse.config.settings import LlmSettings


def _pricing_for_model(
    model: str | None,
    llm_settings: LlmSettings | None,
) -> tuple[float, float, float]:
    """Return effective MTok rates ``(input, cached_input, output)`` for *model*."""
    rates = litellm_per_token_rates(model, input_tokens=0) or fallback_per_token_rates(model)
    in_r, cached_r, _write_r, out_r = (r * 1_000_000.0 for r in rates)
    if llm_settings is None:
        return in_r, cached_r, out_r
    return (
        llm_settings.input_cost_per_mtok if llm_settings.input_cost_per_mtok is not None else in_r,
        (
            llm_settings.cached_input_cost_per_mtok
            if llm_settings.cached_input_cost_per_mtok is not None
            else cached_r
        ),
        (
            llm_settings.output_cost_per_mtok
            if llm_settings.output_cost_per_mtok is not None
            else out_r
        ),
    )


def format_cost_usd(cost_usd: float, *, has_estimated_cost: bool = False) -> str:
    """Format spend transparently, marking estimated/non-provider costs with ``~$... est``."""
    if has_estimated_cost and cost_usd > 0:
        return f"~${cost_usd:.4f} est"
    return f"${cost_usd:.4f}"


@dataclass
class TokenCostSnapshot:
    requests: int
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    reasoning_tokens: int
    total_cost_usd: float
    cache_write_tokens: int = 0
    pricing_sources: dict[str, int] = field(default_factory=dict)
    has_estimated_cost: bool = False


class TokenCostLedger:
    """Thread-safe accumulator for multi-agent LLM usage and estimated USD cost."""

    def __init__(self, llm_settings: LlmSettings | None = None) -> None:
        self._llm_settings = llm_settings
        self._lock = threading.Lock()
        self.requests = 0
        self.input_tokens = 0
        self.cached_input_tokens = 0
        self.cache_write_tokens = 0
        self.output_tokens = 0
        self.reasoning_tokens = 0
        self.total_cost_usd = 0.0
        self.pricing_sources: dict[str, int] = {}

    def hydrate(self, snapshot: TokenCostSnapshot) -> None:
        """Seed cumulative counters from a previously persisted run snapshot."""
        with self._lock:
            self.requests = max(0, int(snapshot.requests))
            self.input_tokens = max(0, int(snapshot.input_tokens))
            self.cached_input_tokens = max(0, int(snapshot.cached_input_tokens))
            self.cache_write_tokens = max(0, int(snapshot.cache_write_tokens))
            self.output_tokens = max(0, int(snapshot.output_tokens))
            self.reasoning_tokens = max(0, int(snapshot.reasoning_tokens))
            self.total_cost_usd = max(0.0, float(snapshot.total_cost_usd))
            self.pricing_sources = {
                str(k): max(0, int(v)) for k, v in (snapshot.pricing_sources or {}).items()
            }

    def record_with_source(
        self,
        *,
        model: str | None,
        input_tokens: int = 0,
        cached_input_tokens: int = 0,
        cache_write_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        observed_cost_usd: float | None = None,
    ) -> tuple[float, str]:
        """Record one completed response's tokens and return ``(usd_cost, pricing_source)``."""
        cost, source = estimate_model_cost_usd(
            model=model,
            input_tokens=input_tokens,
            cached_input_tokens=cached_input_tokens,
            cache_write_tokens=cache_write_tokens,
            output_tokens=output_tokens,
            reasoning_tokens=reasoning_tokens,
            llm_settings=self._llm_settings,
            observed_cost_usd=observed_cost_usd,
        )
        with self._lock:
            self.requests += 1
            self.input_tokens += max(0, input_tokens)
            self.cached_input_tokens += max(0, cached_input_tokens)
            self.cache_write_tokens += max(0, cache_write_tokens)
            self.output_tokens += max(0, output_tokens)
            self.reasoning_tokens += max(0, reasoning_tokens)
            self.total_cost_usd += cost
            self.pricing_sources[source] = self.pricing_sources.get(source, 0) + 1
        return cost, source

    def record(
        self,
        *,
        model: str | None,
        input_tokens: int = 0,
        cached_input_tokens: int = 0,
        cache_write_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        observed_cost_usd: float | None = None,
    ) -> float:
        """Record one completed response's token counts and return its USD cost."""
        cost, _source = self.record_with_source(
            model=model,
            input_tokens=input_tokens,
            cached_input_tokens=cached_input_tokens,
            cache_write_tokens=cache_write_tokens,
            output_tokens=output_tokens,
            reasoning_tokens=reasoning_tokens,
            observed_cost_usd=observed_cost_usd,
        )
        return cost

    def snapshot(self) -> TokenCostSnapshot:
        """Return a consistent point-in-time usage/cost snapshot."""
        with self._lock:
            sources_copy = dict(self.pricing_sources)
            has_est = any(src != "provider" and cnt > 0 for src, cnt in sources_copy.items())
            return TokenCostSnapshot(
                requests=self.requests,
                input_tokens=self.input_tokens,
                cached_input_tokens=self.cached_input_tokens,
                output_tokens=self.output_tokens,
                reasoning_tokens=self.reasoning_tokens,
                total_cost_usd=round(self.total_cost_usd, 6),
                cache_write_tokens=self.cache_write_tokens,
                pricing_sources=sources_copy,
                has_estimated_cost=has_est,
            )


class RequestLogger:
    """Appends structured per-turn LLM request/error records to ``llm_requests.jsonl``."""

    def __init__(self, run_dir: Path | str) -> None:
        self._path = Path(run_dir) / "llm_requests.jsonl"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(
        self,
        *,
        agent_id: str,
        role: str,
        model: str | None,
        latency_ms: float,
        status: str,
        input_tokens: int = 0,
        cached_input_tokens: int = 0,
        cache_write_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        cost_usd: float = 0.0,
        pricing_source: str | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Write one JSONL request record synchronously under a thread lock."""
        entry: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "agent_id": agent_id,
            "role": role,
            "model": model,
            "latency_ms": round(latency_ms, 2),
            "status": status,
            "input_tokens": input_tokens,
            "cached_input_tokens": cached_input_tokens,
            "cache_write_tokens": cache_write_tokens,
            "output_tokens": output_tokens,
            "reasoning_tokens": reasoning_tokens,
            "cost_usd": round(cost_usd, 6),
        }
        if pricing_source:
            entry["pricing_source"] = pricing_source
        if error:
            entry["error"] = redact_text(error)
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            append_secret_line(self._path, f"{line}\n")
        return entry

    def snapshot_summary(self, ledger: TokenCostLedger) -> dict[str, Any]:
        """Return *ledger* metrics as a plain JSON-serializable dict."""
        return asdict(ledger.snapshot())


def summarize_request_log(run_dir: Path | str) -> TokenCostSnapshot:
    """Aggregate completed request/token/cost metrics from ``llm_requests.jsonl``."""
    log_path = Path(run_dir) / "llm_requests.jsonl"
    if not log_path.is_file():
        return TokenCostSnapshot(0, 0, 0, 0, 0, 0.0, 0)

    requests = 0
    in_tok = 0
    cached_tok = 0
    cache_write_tok = 0
    out_tok = 0
    reason_tok = 0
    total_cost = 0.0
    pricing_sources: dict[str, int] = {}
    for raw_line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if not isinstance(parsed, dict):
            continue
        if str(parsed.get("status") or "").lower() == "error":
            continue
        requests += 1
        in_tok += max(0, int(parsed.get("input_tokens") or 0))
        cached_tok += max(0, int(parsed.get("cached_input_tokens") or 0))
        cache_write_tok += max(0, int(parsed.get("cache_write_tokens") or 0))
        out_tok += max(0, int(parsed.get("output_tokens") or 0))
        reason_tok += max(0, int(parsed.get("reasoning_tokens") or 0))
        total_cost += max(0.0, float(parsed.get("cost_usd") or 0.0))
        src = str(parsed.get("pricing_source") or "").strip()
        if src:
            pricing_sources[src] = pricing_sources.get(src, 0) + 1
    has_est = any(src != "provider" and cnt > 0 for src, cnt in pricing_sources.items())
    return TokenCostSnapshot(
        requests=requests,
        input_tokens=in_tok,
        cached_input_tokens=cached_tok,
        output_tokens=out_tok,
        reasoning_tokens=reason_tok,
        total_cost_usd=round(total_cost, 6),
        cache_write_tokens=cache_write_tok,
        pricing_sources=pricing_sources,
        has_estimated_cost=has_est,
    )
