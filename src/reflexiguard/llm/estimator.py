"""Calibrated LLM token and latency estimator backed by SQLite model_perf."""

from __future__ import annotations

from dataclasses import dataclass
from statistics import median

from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import LLMSettings


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (~4 UTF-8 chars per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def truncate_to_token_budget(text: str, max_tokens: int) -> str:
    """Deterministically clip text to stay strictly within `max_tokens`."""
    if max_tokens <= 0 or not text:
        return ""
    max_chars = max_tokens * 4
    if len(text) <= max_chars:
        return text
    marker = "\n... [truncated to token budget]"
    keep = max(0, max_chars - len(marker))
    return text[:keep].rstrip() + marker


@dataclass(frozen=True, slots=True)
class LatencyEstimate:
    """Predicted wall-clock cost components for scheduling and telemetry."""

    load_sec: float
    prompt_eval_sec: float
    gen_sec: float
    total_sec: float
    calibrated_samples: int


class LLMTimeEstimator:
    """Estimates local Ollama wall-clock duration using SQLite history + ADR-001 fallbacks."""

    def __init__(
        self,
        *,
        settings: LLMSettings | None = None,
        store: SQLiteStore | None = None,
    ) -> None:
        self._settings = settings or LLMSettings()
        self._store = store

    def estimate_latency(
        self,
        *,
        model: str,
        prompt_tokens: int,
        expected_output_tokens: int,
        is_cold_load: bool = False,
        quant: str = "Q4_K_M",
        backend: str = "cpu",
    ) -> LatencyEstimate:
        """Estimate latency using median SQLite perf samples or conservative fallback rates."""
        prompt_tps = self._settings.prompt_rate_tps_fallback
        gen_tps = self._settings.gen_rate_tps_fallback
        load_sec_est = self._settings.load_p95_sec_fallback if is_cold_load else 0.0
        sample_count = 0

        if self._store is not None:
            rows = self._store.query_model_perf(
                model=model,
                quant=quant,
                num_ctx=self._settings.num_ctx,
                num_thread=self._settings.num_thread,
                backend=backend,
                limit=20,
            )
            sample_count = len(rows)
            if rows:
                ptps = [float(r["prompt_tok_per_sec"]) for r in rows if r["prompt_tok_per_sec"] > 0]
                gtps = [float(r["gen_tok_per_sec"]) for r in rows if r["gen_tok_per_sec"] > 0]
                loads = [float(r["load_sec"]) for r in rows if r["load_sec"] > 0.5]
                if ptps:
                    prompt_tps = median(ptps)
                if gtps:
                    gen_tps = median(gtps)
                if is_cold_load and loads:
                    load_sec_est = median(loads)

        p_sec = max(0.0, prompt_tokens / max(0.1, prompt_tps))
        g_sec = max(0.0, expected_output_tokens / max(0.1, gen_tps))
        total = load_sec_est + p_sec + g_sec
        return LatencyEstimate(
            load_sec=round(load_sec_est, 3),
            prompt_eval_sec=round(p_sec, 3),
            gen_sec=round(g_sec, 3),
            total_sec=round(total, 3),
            calibrated_samples=sample_count,
        )
