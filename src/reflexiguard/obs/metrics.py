"""Per-run timings, counters, and resource metric collector."""

from __future__ import annotations

import threading
from typing import Any


class MetricsCollector:
    """Thread-safe accumulator for timings, cache stats, LLM tokens, and counters."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self._lock = threading.Lock()
        self._timings: dict[str, float] = {}
        self._counters: dict[str, int] = {
            "cache_hits": 0,
            "cache_misses": 0,
            "generated_tokens": 0,
            "prompt_tokens": 0,
            "timeout_count": 0,
            "retry_count": 0,
            "dropped_findings": 0,
        }
        self._gauges: dict[str, float] = {}

    def record_timing(self, name: str, seconds: float) -> None:
        """Accumulate duration in seconds for a named stage or scanner."""
        with self._lock:
            self._timings[name] = self._timings.get(name, 0.0) + max(0.0, seconds)

    def increment(self, name: str, amount: int = 1) -> None:
        """Increment an integer metric counter."""
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + amount

    def set_gauge(self, name: str, value: float) -> None:
        """Set the latest numeric gauge value."""
        with self._lock:
            self._gauges[name] = value

    def cache_hit_rate(self) -> float:
        """Return cache hit ratio in [0.0, 1.0]."""
        with self._lock:
            hits = self._counters.get("cache_hits", 0)
            misses = self._counters.get("cache_misses", 0)
            total = hits + misses
            return round(hits / total, 4) if total > 0 else 0.0

    def tokens_per_sec(self) -> float:
        """Return effective generation rate from recorded LLM generation time."""
        with self._lock:
            gen_tok = self._counters.get("generated_tokens", 0)
            gen_sec = self._timings.get("llm_gen_sec", 0.0)
            return round(gen_tok / gen_sec, 3) if gen_sec > 0.0 else 0.0

    def snapshot(self) -> dict[str, Any]:
        """Return an immutable snapshot dictionary of all collected metrics."""
        with self._lock:
            model_sec = (
                self._timings.get("llm_load_sec", 0.0)
                + self._timings.get("llm_prompt_eval_sec", 0.0)
                + self._timings.get("llm_gen_sec", 0.0)
            )
            total_sec = self._timings.get("total_review_sec", 0.0)
            app_sec = max(0.0, total_sec - model_sec) if total_sec > 0.0 else 0.0
            hits = self._counters.get("cache_hits", 0)
            misses = self._counters.get("cache_misses", 0)
            total_cache = hits + misses
            gen_tok = self._counters.get("generated_tokens", 0)
            gen_sec = self._timings.get("llm_gen_sec", 0.0)
            return {
                "run_id": self.run_id,
                "timings_sec": {k: round(v, 4) for k, v in sorted(self._timings.items())},
                "model_time_sec": round(model_sec, 4),
                "app_time_sec": round(app_sec, 4),
                "counters": dict(sorted(self._counters.items())),
                "gauges": {k: round(v, 4) for k, v in sorted(self._gauges.items())},
                "cache_hit_rate": round(hits / total_cache, 4) if total_cache > 0 else 0.0,
                "gen_tokens_per_sec": round(gen_tok / gen_sec, 3) if gen_sec > 0.0 else 0.0,
            }
