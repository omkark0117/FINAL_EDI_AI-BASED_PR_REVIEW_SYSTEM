# ReflexiGuard V2 — Next Steps (Phase 4 Entry)

Phase 3 (deterministic A0/A1 static PR review pipeline and CLI) is implemented.

## Phase 4 — Local Ollama Inference Engine (Arms A2 / A3)

1. Implement streaming `OllamaClient` under `src/reflexiguard/llm/` using `httpx.AsyncClient` with:
   - `connect` (`5 s`), `load_budget` (`15 s`), `ttft_max` (`135 s`), inter-token `stall` (`20 s`), and per-call hard cap (`210 s`).
   - Immediate stream abort (`aclose`) and cancellation cleanup on deadline expiry or stall.
2. Implement strict JSON-schema structured prompting and response parsing (`qwen2.5-coder:3b` Q4_K_M default, `num_ctx=4096`, `num_thread=8`, `temperature=0.0`, `seed=42`, `keep_alive=10m`, single LLM slot).
3. Wire Arms `A2_LIGHT` and `A3_DEEP` into `ReviewOrchestrator` with `ResourceManager` (`ram_low_gib=1.50`, `ram_critical_gib=0.95`, `llm_admission_headroom_gib=0.50`) and `PriorityTaskScheduler`.
4. Add unit/mocked integration tests (`respx` NDJSON stream simulation for slow load, mid-stream stall, malformed JSON, OOM pressure) plus an opt-in `@pytest.mark.real_model` smoke test against local Ollama.
