# ReflexiGuard V2 — Phase 4: Local Ollama Integration, A2/A3 Arms & Context Retrieval

## 1. Architecture Summary

Phase 4 integrates bounded, zero-cloud local Reviewer-LLM capability (Arms `A2` and `A3`) into the single `ReviewOrchestrator` alongside deterministic `A0`/`A1` static analysis:

1. **Deterministic First (`StaticAnalysisPipeline`):** Runs incremental file classification, Tree-sitter AST unit extraction, Ruff, Bandit, detect-secrets, Radon, and non-executing `pip-audit` dependency parsing.
2. **Bounded LLM Review Stage (`core/llm_stage.py`):** On `A2` or `A3`, prioritizes non-binary, non-generated `ChangedUnit` items inside `PriorityTaskScheduler` (1 concurrent slot, max 4 queued units by default). Any overflow is explicitly recorded in `SkippedTask` with `ReviewStatus.PARTIAL`.
3. **Grounding & Deduplication (`llm/structured.py`, `validation/findings.py`, `validation/dedupe.py`):** Every LLM finding must cite a real PR file, valid 1-based line numbers, and verbatim evidence present in head lines. Deterministic scanner findings strictly win precedence within `+/- 3` lines.
4. **Graceful Degradation:** If local Ollama is unreachable, missing the configured model, timed out, denied by RAM admission, or returns malformed/truncated JSON after at most 1 repair pass, all deterministic A1 findings are preserved cleanly with `PARTIAL` status.

## 2. Local Ollama Setup & Constraints

- **Loopback Enforcement:** `validate_local_ollama_url` allows only `localhost`, `127.0.0.1`, and `::1`. Non-local or cloud LLM URLs raise `ConfigError` (`CLOUD_LLM_FORBIDDEN`).
- **No Auto-Pull:** Missing local models fail explicitly with manual `ollama pull <model>` instructions.
- **Recommended Laptop Profile (ADR-001):**
  - `model = "qwen2.5-coder:3b"` (Q4_K_M, ~1.9 GB)
  - `num_ctx = 4096`, `num_predict = 300` (A2) / `a3_num_predict = 500` (A3)
  - `num_thread = 8`, `temperature = 0.0`, `seed = 42`, `keep_alive = "10m"`
  - `one_resident_model_only = true`, `allow_model_swap = false`
- **Residency & Resource Gating:** Before streaming `/api/chat`, `OllamaProvider` inspects `/api/ps` and `ResourceManager.admission("llm", ...)`, aborting HTTP streams immediately on TTFT (`135s`), inter-token stall (`20s`), total cap (`210s`), or shared `Deadline` expiry.

## 3. A2 vs. A3 Review Arms

- **Arm A2 (`A2_LIGHT`):** Single-pass structured review per prioritized unit with numbered head snippet, diff hunk, and deterministic finding summary (`a2_prompt_token_cap = 1200`, `max_findings_per_unit = 3`).
- **Arm A3 (`A3_DEEP`):**
  1. **Deep Logic & Contract Pass** (`a3-deep-v1`) using retrieved callers/callees/related changes and repo standards docs (`a3_prompt_token_cap = 3000`).
  2. **Focused Security Audit Pass** (`a3-security-v1`) targeting injection, authz, deserialization, SSRF, and unsafe execution.
  3. **Comment-Only Test Suggestions** (`a3-test-suggest-v1`) emitted as grounded `INFO` findings (`rule_id = "llm/test-suggestion"`, `category = "test_suggestion"`). Generated tests are NEVER executed on the host.
  - Optional `deep_model` swap on A3 occurs only when explicitly configured, installed locally, `allow_model_swap = true`, and RAM admission allows loading.

## 4. Lightweight Retrieval (`retrieval/`)

- **Code Context (`CodeContextRetriever`):** Uses Tree-sitter `ChangedUnit` definitions, `SymbolIndex`, and word-boundary caller search plus related test files. No embedding model or vector DB is loaded.
- **Repo Documentation (`RepoDocsRetriever`):** Indexes `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `AGENTS.md`, and `docs/**/*.md` (rejecting symlinks and path escapes) into SQLite FTS5/BM25 (`repo_docs_fts`), enforcing `retrieval_max_passages = 3` and `retrieval_max_tokens = 400`.
- Retrieved context hashes feed `CacheKeyComponents.dep_context_hash` so changing retrieved code or docs invalidates stale A3 LLM cache entries automatically.

## 5. Prompt Security & Secret Stripping

- Both PR code and retrieved repository docs are sanitized (`sanitize_untrusted_text`) to redact credential tokens (`redact_secret_text` / Bearer patterns), neutralize control characters, and escape boundary delimiters before wrapping in `<<<BEGIN_UNTRUSTED_CODE>>>` / `<<<BEGIN_UNTRUSTED_DOC>>>`.
- Prompts/source snippets are never written to `StructuredLogger` logs or telemetry reports.

## 6. CLI Commands & Local Benchmarking

```powershell
reflexiguard ollama health
reflexiguard ollama models
reflexiguard ollama config
reflexiguard review --repo OWNER/REPO --pr 123 --depth A2 --dry-run
reflexiguard review --repo OWNER/REPO --pr 123 --depth A3 --dry-run
reflexiguard benchmark models --split dev --arm both --max-cases 3
```

- `benchmarks/model_bench.py` supports `--split dev` and `--split val` only; `sealed_test` remains strictly isolated until Phase 6 final evaluation.
- Phase 5 (`A4` VOI/learned escalation policy) is **not** implemented in Phase 4.

## 7. Bounded Live Benchmark & Observed Hardware Behavior (`qwen2.5-coder:3b`)

Observed against local Ollama `0.40.19` (`qwen2.5-coder:3b`, `num_ctx=4096`, `num_thread=8`) on `split="dev"`, `max_cases=2`, `arms=("A2", "A3")`:

- **Successful cold A2 invocation (`case_001`):**
  - `cold_load_sec = 5.3722 s`, `wall_clock_sec = 29.662 s`
  - `prompt_eval_count = 379`, `eval_count = 138` (`gen_tok_per_sec = 8.847`)
  - `json_valid = True`, grounded findings = `1/0` (`0` dropped hallucinations)
- **Memory-Pressure Admission Guard (`RAM_CRITICAL_FOR_LLM`):**
  - Under concurrent desktop/IDE workload (`15.69 GiB` total RAM; `0.29–0.35 GiB` available while resident, peak process+Ollama RSS `4.07 GiB`), subsequent runs (`case_002 A2`, `case_001 A3`, `case_002 A3`) were cleanly rejected by `ResourceManager` (`ram_critical_gib = 0.95 GiB`) rather than risking host swap thrashing, preserving `ReviewStatus.PARTIAL` fallback safety.
- **Known Limitations:**
  - Deep pass latency on CPU is sensitive to resident background RAM headroom; when available RAM sits below `0.95 GiB`, Phase 4 intentionally falls back to deterministic `A1` findings.

