# V1 Repository Audit & Parity Matrix (Read-Only)

**Audit Date:** 2026-12-03
**Audited Sources (read-only):**
- Primary V1 codebase: `C:\Users\DELL\ReflexiCode-Guard` (`origin`: `https://github.com/vivekkhiratkar001-hub/ReflexiCode-Guard.git`, branch `feat/semantic-validation-and-dashboard`, commit `70e9db4`)
- Duplicate archive checked: `C:\Users\DELL\Downloads\ReflexiCode_Guard\ReflexiCode_Guard` (contains a nested duplicate repo under `reflexicode-guard/` alongside top-level `src/`, `tests/`, `scripts/`, `docs/`)
- V2 target repository: `C:\Users\DELL\Desktop\FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM` (`origin`: `https://github.com/omkark0117/FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM.git`, branch `main`, commit `68c62e8` — currently contains only `README.md`; V1 code has not yet been imported into this remote)

> **Important Repository Finding (for Phase 1 D1 execution):**
> `C:\Users\DELL\Desktop\FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM` only contains `README.md`. Before executing D1 (`v1-baseline` tag + move V1 into `legacy/` + branch `v2/dev`), either mirror/import `C:\Users\DELL\ReflexiCode-Guard` as `v1-baseline` or confirm whether `FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM` intentionally starts clean while referencing `ReflexiCode-Guard` for V1 parity.

---

## 1. V1 Structure, Duplicate Trees, and Architectural Debt

| Area | V1 Observation | V2 Target Resolution |
| :--- | :--- | :--- |
| **Package / Trees** | Top-level `src/` (`analysis/`, `context/`, `github/`, `llm/`, `shared/`) plus `tests/dashboard.py` (Streamlit UI living inside `tests/`). Nested `reflexicode-guard/` duplicate repo observed in Downloads copy; dozens of scratch files (`_test_*.py`, `*.patch`, `*.txt`) in V1 root. | Single package `src/reflexiguard/` with strict layout (`adapters/`, `core/`, `policy/`, `llm/`, `analysis/`, `github/`, `cache/`, `retrieval/`, `validation/`, `resources/`, `obs/`, `config/`). |
| **Orchestration Duplication** | Three overlapping orchestration layers: `src/github/orchestrator.py` (`ReviewOrchestrator`), `src/github/pipeline.py` (`review_pr`), and `src/llm/pipeline.py` (`ReviewPipeline`), connected via `src/github/adapters.py` (`SharedContractReviewer`) translating between `src/github/models.py`, `src/shared/models.py`, and `src/llm/schemas.py`. | One `ReviewOrchestrator`, one `pipeline`, one Pydantic v2 data-contract set in `src/reflexiguard/core/models.py`. |
| **LLM Providers** | `LLMProvider` (`src/llm/provider.py`) with 3 implementations: `OllamaProvider` (sync `requests` + `threading.Timer`), `GeminiProvider` (sync `requests` + retry loop), `MockProvider`. | Async `LLMProvider` (`httpx` streaming) in `src/reflexiguard/llm/provider.py` + `ollama.py`, plus `FakeOllama` test server. |
| **Static Analysis** | Hand-rolled Python AST/lexical rules only (`src/analysis/rules/{static,security,complexity,lexical}_rules.py`); skips non-Python files; no Ruff, Bandit, detect-secrets, Radon, or pip-audit. | Parallel external scanners (`ruff`, `bandit`, `detect-secrets`, `radon`, `pip-audit`) + tree-sitter unit mapping (`analysis/`). |
| **Config & Timeouts** | Scattered constants across `src/github/config.py`, `src/github/client.py`, `src/llm/ollama_provider.py`, `src/llm/gemini_provider.py`, `src/llm/pipeline.py`, `src/llm/prompts.py`. Conflicting defaults (e.g. `config.py` `DEFAULT_REVIEW_MAX_FILES = 1`, `DEFAULT_REVIEW_CODE_CHARS = 2000` vs. `prompts.py` `DEFAULT_REVIEW_MAX_FILES = 5`, `DEFAULT_REVIEW_CODE_CHARS = 4000`). | Single `reflexiguard.toml` + `REFLEXIGUARD_*` (`pydantic-settings`) and single `TimeoutProfile` in `config/timeouts.py`. |
| **Caching & Persistence** | `src/github/persistence.py` stores per-PR JSON progress under `.reflexicode/review_cache/{owner}_{repo}_{pr}.json` keyed by `head_sha` only; no content/AST hashing, no LLM finding reuse cache, no SQLite store. | SQLite WAL store (`%LOCALAPPDATA%\reflexiguard\`) with content/AST hashes, cache keys, symbol index, FTS5 docs, decisions, outcomes, metrics. |
| **Escalation / Policy** | Fixed budget/batch chunking (`ReviewPipeline.review`, `max_requests=3..5`, `review_budget_seconds=240`, `MIN_REQUEST_WINDOW_SECONDS=60`); no hard-rule floor vs. learned VOI escalation. | Hard-rule guardrails + learned cost-aware VOI policy (`A0..A4`) in `policy/`. |
| **Test Suite** | `pytest -q --tb=short` in `C:\Users\DELL\ReflexiCode-Guard\.venv` on 2026-12-03: **463 passed, 8 subtests passed in 1.80s** (across 15 test modules; mock-based). | Port desired behavior tests into `tests/` (`unit`, `integration`, `slow`, `real_model`, `benchmark` markers). |

---

## 2. V1 Scattered Timeout & Budget Constants Inventory

| File | Symbol | Value |
| :--- | :--- | :--- |
| `src/github/client.py:44` | `GitHubClient.__init__(timeout=...)` | `30` s |
| `src/github/config.py:18` | `DEFAULT_OLLAMA_MODEL` | `"qwen2.5-coder:7b"` |
| `src/github/config.py:22` | `DEFAULT_OLLAMA_TIMEOUT` | `180` s |
| `src/github/config.py:23` | `MAX_OLLAMA_TIMEOUT` | `300` s |
| `src/github/config.py:29` | `DEFAULT_OLLAMA_NUM_PREDICT` | `256` tokens |
| `src/github/config.py:34` | `DEFAULT_OLLAMA_NUM_CTX` | `4096` tokens |
| `src/github/config.py:37` | `DEFAULT_REVIEW_CODE_CHARS` | `2000` chars |
| `src/github/config.py:41` | `DEFAULT_REVIEW_MAX_FILES` | `1` file |
| `src/github/config.py:42` | `DEFAULT_REVIEW_MAX_FINDINGS` | `3` findings |
| `src/github/config.py:43` | `DEFAULT_REVIEW_MAX_REQUESTS` | `5` requests |
| `src/github/config.py:44` | `DEFAULT_REVIEW_BUDGET_SECONDS` | `240` s |
| `src/llm/ollama_provider.py:71-77` | `OllamaProvider.__init__` | `model="qwen2.5-coder:7b"`, `timeout=180`, `num_predict=256`, `num_ctx=4096`, `keep_alive="30m"` |
| `src/llm/ollama_provider.py:111,118` | `min_request_window_seconds`, `max_files_per_batch` | `60` s, `2` files |
| `src/llm/gemini_provider.py:247-251` | `GeminiProvider.__init__` | `model="gemini-2.0-flash"`, `timeout=120`, `max_retries=3` |
| `src/llm/pipeline.py:22-31` | Pipeline budget constants | `MIN_REQUEST_WINDOW_SECONDS=60`, `SAFETY_MARGIN_SECONDS=5`, `AGGREGATE_CLEANUP_RESERVE_SECONDS=3.0`, `AGGREGATE_REQUEST_OVERRUN_MARGIN_SECONDS=5.0`, `DEFAULT_MAX_CHUNK_LINES=40` |
| `src/llm/pipeline.py:53-54` | `ReviewPipeline.__init__` | `max_requests=3`, `review_budget_seconds=240` |
| `src/llm/prompts.py:10-15` | Prompt builder defaults | `MAX_REVIEW_PROMPT_CHARS=10000`, `DEFAULT_REVIEW_CODE_CHARS=4000`, `DEFAULT_REVIEW_ANALYSIS_CHARS=2500`, `DEFAULT_REVIEW_RULES_CHARS=600`, `DEFAULT_REVIEW_MAX_FILES=5`, `DEFAULT_MAX_SEMANTIC_FINDINGS=3` |

---

## 3. V1 -> V2 Parity Matrix

| V1 Capability | V1 Location | V2 Target Module | V2 Status / Action |
| :--- | :--- | :--- | :--- |
| Unified diff parsing (adds/deletes/renames/binary) | `src/analysis/diff_parser.py`, `src/github/diff.py` | `analysis/incremental.py`, `github/diff.py` | Consolidate two diff parsers into one; normalize CRLF; classify generated/binary/renamed. |
| Python AST/complexity/security/lexical rules | `src/analysis/ast_parser.py`, `src/analysis/rules/*` | `analysis/parsing.py`, `analysis/scanners/*` | Replace hand-rolled rules with tree-sitter + Ruff, Bandit, detect-secrets, Radon, pip-audit; port unique rule semantics if still needed. |
| Repository rule loading (`.reviewrules`, `requirements.md`) | `src/context/rules.py`, `src/github/adapters.py` | `retrieval/docs.py` | Replace flat concatenation with FTS5/BM25 chunked retrieval (<=3 passages, <=400 tokens) + untrusted-text sanitization. |
| GitHub PR fetch & inline comment publishing | `src/github/{client,collector,mapper,comments}.py` | `github/{auth,client,diff,publisher}.py` | Port ETag/rate-limit/pagination/fingerprint idempotency; move from `requests` to async `httpx` + `GitHubAuth`. |
| Bounded prompt construction & schema validation | `src/llm/{prompts,parser,schemas}.py` | `llm/{prompts/,structured.py}`, `validation/` | Preserve strict changed-line + evidence validation; enforce stable prefix for KV-cache reuse; add 1 bounded JSON repair. |
| Deadline-bounded Ollama execution | `src/llm/{ollama_provider,pipeline}.py` | `core/deadline.py`, `llm/{ollama,estimator}.py` | Replace `threading.Timer` + `requests` with `asyncio.TaskGroup`, `httpx` stream cancellation, measured token-rate estimator, and `Deadline`. |
| Review progress persistence | `src/github/persistence.py` | `cache/store.py`, `cache/keys.py` | Upgrade from per-PR JSON to SQLite WAL (`%LOCALAPPDATA%\reflexiguard\`) with unit-level content/AST cache keys. |
| CLI entry point | `src/github/cli.py` | `adapters/cli.py` | Thin Typer CLI (`reflexiguard`) calling `ReviewOrchestrator`. |
| Evaluation harness (`tests/fixtures/evaluation_cases.json`) | `src/analysis/evaluation.py`, `src/llm/evaluation.py`, `scripts/run_evaluation.py` | `benchmarks/dataset/`, `benchmarks/replay.py` | Expand from 7 toy PRs (`benchmark_results.json`: 9 expected items) to >=120-case seeded benchmark + replay mode. |
| Streamlit dashboard | `tests/dashboard.py` | `adapters/dashboard.py` [V1.1] | Replace Streamlit in Phase 6 with minimal read-only FastAPI pages served by the core app. |
