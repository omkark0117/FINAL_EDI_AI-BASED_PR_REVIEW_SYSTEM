# ADR-001: Hardware Envelope, Ollama Baseline, Default TimeoutProfile, and Resource Watermarks

- **Status:** Accepted
- **Date:** 2026-12-03
- **Phase:** Phase 0 (Baseline and Audit)
- **Evidence Files:**
  - `docs/baselines/p0_gpu_probe_3b.json`
  - `docs/baselines/p0_ollama_bench.json`
  - `docs/baselines/v1_audit.md`

---

## 1. Context

ReflexiGuard V2 must run reliably on an ordinary CPU-only Windows laptop with local Ollama models without triggering OOM paging spikes, silent thermal-throttling timeouts, or system freezes. Before writing application code, Phase 0 measured the actual hardware envelope, GPU/CPU behavior, thread/context scaling, and cold-vs-warm latency across `>=20` repetitions per prompt size (`~200 / ~1,000 / ~2,000` prompt tokens, uncached code diffs via per-run nonces to avoid false KV-cache hits, `num_predict=32`, first run discarded).

### Observed Host Baseline
- **OS:** Windows 11 (`Windows-11-10.0.26200-SP0`), Power Plan: `Balanced`, AC power (`power_plugged=True`)
- **CPU:** 13th Gen Intel Core i5-1334U (`10` physical cores: 2 P + 8 E; `12` logical processors; `1300 MHz` base)
- **RAM:** `15.69 GiB` total; normal idle available RAM observed during session: **`3.60–4.27 GiB`**
- **iGPU:** Intel Iris Xe Graphics (`2.0 GiB` AdapterRAM)
- **Ollama:** `0.40.19` (`llamacpp` runner via `llama-server.exe`)
- **Installed Models:** `qwen2.5-coder:3b` (`3.1B`, `Q4_K_M`, `1.93 GB` on disk), `qwen2.5-coder:7b` (`7.6B`, `Q4_K_M`, `4.68 GB` on disk)

---

## 2. Empirical Measurements

### 2.1 GPU Probe (`qwen2.5-coder:3b`, `num_ctx=4096`)
- `GET /api/ps` reported `size_vram = 0` (`gpu_active = False`); `ollama ps` reported `100% CPU`, `SIZE = 2.2 GB`, `RUNNER = llamacpp`.
- Cold load dropped available RAM from `3.724 GiB` to `1.705 GiB` (`ram_drop_gib = 2.019 GiB`); peak Ollama + `llama-server.exe` RSS on initial load was `2,110.7 MiB` (`2.06 GiB`), with `load_duration = 3.118 s`.

### 2.2 Thread & Context Sweeps (`n=5` measured per cell, `~1,102` / `~951` prompt tokens)

| Sweep | Setting | Wall P50 (s) | Wall P95 (s) | Prompt P50 (tok/s) | Gen P50 (tok/s) | Peak RSS Max (MiB) | CPU Mean (%) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Threads (`num_ctx=4096`) | `4` | 29.52 | 33.89 | 42.64 | 9.00 | 2,388 | 47.3 |
| Threads (`num_ctx=4096`) | `6` | 34.20 | 34.53 | 36.33 | 8.89 | 2,391 | 70.4 |
| Threads (`num_ctx=4096`) | **`8` (winner)** | **20.42** | **21.03** | **65.57** | **10.54** | 2,392 | 78.2 |
| Threads (`num_ctx=4096`) | `10` | 24.59 | 25.34 | 52.87 | 9.46 | 2,393 | 88.6 |
| `num_ctx` (`num_thread=8`) | `2048` | 24.08 | 24.48 | 45.73 | 10.07 | 2,294 | 75.6 |
| `num_ctx` (`num_thread=8`) | **`4096` (default)** | **24.22** | **24.78** | **45.69** | **9.95** | 2,366 | 76.1 |
| `num_ctx` (`num_thread=8`) | `8192` | 24.20 | 24.59 | 45.54 | 10.02 | 2,581 | 76.0 |

### 2.3 Cold vs. Warm Matrix (`qwen2.5-coder:3b`, `num_thread=8`, `num_ctx=4096`, `n=20` measured per cell)

| Mode | Prompt Tokens (P50) | Wall P50 (s) | Wall P95 (s) | Wall Mean 95% CI (s) | Load P50 / P95 (s) | Prompt P50 (tok/s) | Gen P50 (tok/s) | Min Free RAM (GiB) | Max Runner RSS (MiB) |
| :--- | ---: | ---: | ---: | :---: | :---: | ---: | ---: | ---: | ---: |
| **Warm** | 231 | 6.60 | 7.24 | [6.51, 6.92] | 0.03 / 0.06 | 67.70 | 10.86 | 1.41 | 2,311 |
| **Warm** | 957 | 25.50 | 30.65 | [25.56, 27.66] | 0.03 / 0.06 | 44.91 | 9.82 | 1.31 | 2,946 |
| **Warm** | 2,170 | 68.93 | 94.35 | [65.20, 79.51] | 0.04 / 0.06 | 34.22 | 6.82 | **1.10** | **3,737** |
| **Cold** | 231 | 15.98 | 21.40 | [15.95, 17.97] | 4.94 / 7.63 | 32.65 | 8.34 | 1.18 | 2,147 |
| **Cold** | 957 | 38.74 | 44.55 | [36.87, 46.08] | 3.72 / 4.86 | 35.14 | 8.66 | 1.40 | 2,196 |
| **Cold** | 2,170 | 86.58 | 97.32 | [83.84, 89.21] | 4.00 / 4.98 | 28.22 | 6.06 | 1.57 | 2,197 |

### 2.4 Critical Phenomena Observed
1. **Sustained Thermal & Memory Pressure:** On the `~2,000`-token warm run, burst speed in runs 1–10 was `55.6–58.2 s` (`~40.7` p_tps, `~8.5` g_tps), then throttled in runs 11–21 to `73.5–101.7 s` (`23.0–36.6` p_tps, `4.3–7.3` g_tps) while `llama-server.exe` RSS grew across consecutive warm requests from `2,269 MiB` to **`3,737 MiB` (`3.65 GiB`)**, dropping free RAM to **`1.10 GiB`**.
2. **KV-Cache Prefix Sensitivity:** A pre-benchmark check (`task-72`) confirmed identical consecutive prompts hit Ollama's KV cache (`prompt_eval_duration` dropped from `21.20 s` to `0.10–0.13 s`, `>8,300` tok/s), validating §5.5's stable-prefix prompt layout.

---

## 3. Decisions

1. **Default Runtime Profile:**
   - Default model: `qwen2.5-coder:3b` (`Q4_K_M`) with `num_thread = 8`, `num_ctx = 4096`.
   - `qwen2.5-coder:7b` (`4.68 GB` weights) exceeds normal idle free RAM (`3.60–4.27 GiB`) and **must never run without passing live `ResourceManager` RAM admission** (`>= 5.3 GiB` free RAM).
   - CPU-only execution assumed by default; GPU use detected exclusively via `GET /api/ps` (`size_vram > 0`).
2. **Conservative Fallback Rates (until SQLite `model_perf` calibrates live rates):**
   - `prompt_rate_tps = 35.0` (warm sustained) / `28.0` (cold/throttled floor)
   - `gen_rate_tps = 7.5` (warm sustained) / `6.0` (cold/throttled floor)
   - `load_p95_sec = 7.6`
3. **Default `TimeoutProfile` (`src/reflexiguard/config/timeouts.py`):**
   - `github_http_sec = 15.0`
   - `scanner_default_sec = 30.0`
   - `llm_connect_sec = 5.0`
   - `llm_load_sec = 15.0` (~2x cold load P95 `7.63 s`)
   - `llm_prompt_eval_sec = 120.0` (covers `3,000` tokens at `28` tok/s = `107 s`)
   - `llm_ttft_max_sec = 135.0` (`llm_load + llm_prompt_eval`)
   - `llm_stall_sec = 20.0`
   - `llm_total_cap_sec = 210.0` (single call cap covering A3 `3,000` prompt + `300` gen under throttling)
   - `review_deadline_sec = {"A1": 60.0, "A2": 180.0, "A3": 480.0}`
   - `cancel_grace_sec = 3.0`
4. **Default `ResourceManager` Watermarks (`src/reflexiguard/config/settings.py`):**
   - Placed below observed normal idle free RAM (`3.60–4.27 GiB`) and calibrated around resident `3b` steady-state (`1.41–1.83 GiB` available):
     - `ram_low_gib = 1.50` (triggers AIMD scanner concurrency reduction, `keep_alive = 0` after run if RSS > 3.0 GiB, no extra models)
     - `ram_critical_gib = 0.95` (denies new LLM invocations and optional tasks; forces explicit `PARTIAL` / `A4` degradation)
     - `llm_admission_headroom_gib = 0.50` (unloaded `3b` requires `2.15 + 0.50 = 2.65 GiB` free RAM; already-resident `3b` requires `ram_available > ram_critical_gib + 0.25 = 1.20 GiB`)
     - `cpu_high_percent = 85.0` sustained for `5.0 s` (avoids throttling during `num_thread=8` inference at `~76–82%` mean CPU)
   - Scanner pool: `max_workers = 2`, reduced to `1` while local LLM is active. Local LLM pool: `1` slot, bounded queue `4`.

---

## 4. Consequences & Risks
- Because `llama-server.exe` RSS can grow from `2.1 GiB` to `3.65 GiB` across many warm requests, Phase 2/4 should expose a configurable periodic unload / RSS cap when runner RSS exceeds `3.2 GiB` or free RAM dips below `ram_low_gib`.
- `qwen2.5-coder:0.5b` and `1.5b` are not yet pulled locally; Phase 4 model selection should pull and benchmark `0.5b` / `1.5b` against `3b` on the benchmark dataset to evaluate speed-vs-recall Pareto trade-offs.
