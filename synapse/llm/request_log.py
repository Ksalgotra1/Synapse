"""Per-request LLM telemetry logging and thread-safe token/USD cost accounting."""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from synapse.utils.redaction import redact_text
from synapse.utils.secret_files import append_secret_line


if TYPE_CHECKING:
    from synapse.config.settings import LlmSettings


# Default per-1M token USD pricing (input, cached_input, output) when overrides are unset.
_MODEL_PRICING_PER_MTOK: tuple[tuple[str, tuple[float, float, float]], ...] = (
    ("gpt-5", (2.00, 0.50, 8.00)),
    ("gpt-4.1", (2.00, 0.50, 8.00)),
    ("gpt-4o", (2.50, 1.25, 10.00)),
    ("o3", (2.00, 0.50, 8.00)),
    ("o4-mini", (1.10, 0.275, 4.40)),
    ("claude-sonnet-4", (3.00, 0.30, 15.00)),
    ("claude-opus-4", (15.00, 1.50, 75.00)),
    ("claude-haiku", (0.80, 0.08, 4.00)),
    ("gemini-2.5-pro", (1.25, 0.31, 10.00)),
    ("gemini-2.5-flash", (0.15, 0.0375, 0.60)),
    ("deepseek-reasoner", (0.55, 0.14, 2.19)),
    ("deepseek-chat", (0.27, 0.07, 1.10)),
)


def _pricing_for_model(
    model: str | None,
    llm_settings: LlmSettings | None,
) -> tuple[float, float, float]:
    default_in = 2.0
    default_cached = 0.5
    default_out = 8.0
    if model:
        lowered = model.lower()
        for prefix, rates in _MODEL_PRICING_PER_MTOK:
            if prefix in lowered:
                default_in, default_cached, default_out = rates
                break
    if llm_settings is None:
        return default_in, default_cached, default_out
    return (
        llm_settings.input_cost_per_mtok
        if llm_settings.input_cost_per_mtok is not None
        else default_in,
        llm_settings.cached_input_cost_per_mtok
        if llm_settings.cached_input_cost_per_mtok is not None
        else default_cached,
        llm_settings.output_cost_per_mtok
        if llm_settings.output_cost_per_mtok is not None
        else default_out,
    )


@dataclass
class TokenCostSnapshot:
    requests: int
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    reasoning_tokens: int
    total_cost_usd: float


class TokenCostLedger:
    """Thread-safe accumulator for multi-agent LLM usage and estimated USD cost."""

    def __init__(self, llm_settings: LlmSettings | None = None) -> None:
        self._llm_settings = llm_settings
        self._lock = threading.Lock()
        self.requests = 0
        self.input_tokens = 0
        self.cached_input_tokens = 0
        self.output_tokens = 0
        self.reasoning_tokens = 0
        self.total_cost_usd = 0.0

    def record(
        self,
        *,
        model: str | None,
        input_tokens: int = 0,
        cached_input_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
    ) -> float:
        """Record one completed response's token counts and return its USD cost."""
        uncached_input = max(0, input_tokens - max(0, cached_input_tokens))
        rate_in, rate_cached, rate_out = _pricing_for_model(model, self._llm_settings)
        cost = (
            (uncached_input / 1_000_000.0) * rate_in
            + (max(0, cached_input_tokens) / 1_000_000.0) * rate_cached
            + (max(0, output_tokens) / 1_000_000.0) * rate_out
        )
        with self._lock:
            self.requests += 1
            self.input_tokens += max(0, input_tokens)
            self.cached_input_tokens += max(0, cached_input_tokens)
            self.output_tokens += max(0, output_tokens)
            self.reasoning_tokens += max(0, reasoning_tokens)
            self.total_cost_usd += cost
        return cost

    def snapshot(self) -> TokenCostSnapshot:
        """Return a consistent point-in-time usage/cost snapshot."""
        with self._lock:
            return TokenCostSnapshot(
                requests=self.requests,
                input_tokens=self.input_tokens,
                cached_input_tokens=self.cached_input_tokens,
                output_tokens=self.output_tokens,
                reasoning_tokens=self.reasoning_tokens,
                total_cost_usd=round(self.total_cost_usd, 6),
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
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        cost_usd: float = 0.0,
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
            "output_tokens": output_tokens,
            "reasoning_tokens": reasoning_tokens,
            "cost_usd": round(cost_usd, 6),
        }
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
    """Aggregate accumulated request/token/cost metrics from ``llm_requests.jsonl``."""
    log_path = Path(run_dir) / "llm_requests.jsonl"
    if not log_path.is_file():
        return TokenCostSnapshot(0, 0, 0, 0, 0, 0.0)

    requests = 0
    in_tok = 0
    cached_tok = 0
    out_tok = 0
    reason_tok = 0
    total_cost = 0.0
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
        requests += 1
        in_tok += max(0, int(parsed.get("input_tokens") or 0))
        cached_tok += max(0, int(parsed.get("cached_input_tokens") or 0))
        out_tok += max(0, int(parsed.get("output_tokens") or 0))
        reason_tok += max(0, int(parsed.get("reasoning_tokens") or 0))
        total_cost += max(0.0, float(parsed.get("cost_usd") or 0.0))
    return TokenCostSnapshot(
        requests=requests,
        input_tokens=in_tok,
        cached_input_tokens=cached_tok,
        output_tokens=out_tok,
        reasoning_tokens=reason_tok,
        total_cost_usd=round(total_cost, 6),
    )
