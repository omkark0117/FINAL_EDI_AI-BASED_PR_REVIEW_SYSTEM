# ReflexiGuard V2 — Architecture & Design Specification

## 1. Component Overview & Dependency Direction

ReflexiGuard V2 is a single-package (`src/reflexiguard/`) modular monolith enforcing strict acyclic, one-way dependencies:

```text
adapters/ ──▶ core/ ──▶ {policy, llm, analysis, github, cache, retrieval, validation, resources, obs, config}
```

- **`config/`**: Single source of truth for typed settings (`settings.py`, `reflexiguard.toml` + `REFLEXIGUARD_*` env overrides via `pydantic-settings`) and `TimeoutProfile` (`timeouts.py`). No other module defines timeouts, thresholds, paths, or model names.
- **`core/`**: Frozen Pydantic v2 data contracts (`models.py`), typed exception taxonomy (`errors.py`), monotonic `Deadline` (`deadline.py`), sequential/async unit pipeline (`pipeline.py`), and `ReviewOrchestrator` (`orchestrator.py`).
- **`resources/`**: `ResourceManager` (`manager.py`) sampling `psutil` into a ring buffer for `ALLOW | DEFER | DENY` memory/CPU admission and AIMD scanner concurrency; priority task `scheduler.py` (`1` local LLM slot, bounded queue `4`, model-affinity batching, singleflight).
- **`github/`**: `GitHubAuth` (`auth.py` — PAT / GitHub App), async `GitHubClient` (`client.py` — ETag conditional requests, rate-limit tracking, `Link` pagination), unified diff parser (`diff.py`), idempotent batched `ReviewPublisher` (`publisher.py`).
- **`analysis/`**: Incremental file classifier & safe temp materializer (`incremental.py` — no PR code execution), tree-sitter AST/unit mapper (`parsing.py`), SQLite symbol index (`symbols.py`), and one-module-per-scanner wrappers (`scanners/`).
- **`cache/`**: Single-writer SQLite WAL store (`store.py`, `%LOCALAPPDATA%\reflexiguard\`), deterministic SHA-256 cache-key builder (`keys.py`), and `PRAGMA user_version` migrations (`migrations/`).
- **`llm/`**: `LLMProvider` ABC (`provider.py`), `OllamaProvider` (`ollama.py`, async `httpx` streaming + `/api/ps` GPU probe), calibrated `TimeEstimator` (`estimator.py`), Pydantic stream validator + 1-shot bounded JSON repair (`structured.py`), and versioned prefix-stable prompts (`prompts/`).
- **`policy/`**: Deterministic hard-rule floors (`hardrules.py`), unit/PR feature extractor (`features.py`), calibrated defect/gain estimators (`estimators.py`), VOI decision engine (`voi.py`), dev-only offline trainer (`learn.py`), and pure-Python JSON weights (`params.json`).
- **`retrieval/`**: SQLite FTS5/BM25 standards retriever (`docs.py`, `<=3` passages, `<=400` tokens, untrusted-input sanitized) and code context index (`code_index.py`).
- **`validation/`**: Evidence/line/file finding validator (`findings.py`), deterministic-first deduper (`dedupe.py`), and stable SHA-256 fingerprint generator (`fingerprint.py`).
- **`obs/`**: Structured JSONL logger (`logging.py` — secret-redacting), SQLite metrics recorder (`metrics.py`), and `perf_<run>.json` reporter (`report.py`).
- **`adapters/`**: Thin entry points (`cli.py` via Typer, `webhook.py` FastAPI HTTP 202 [V1.1], `dashboard.py` read-only UI [V1.1]). Zero review logic lives in `adapters/`.

---

## 2. System Architecture Diagram

```mermaid
flowchart TD
    CLI["adapters/cli.py (Typer CLI)"] --> ORCH["core/orchestrator.py (ReviewOrchestrator)"]
    WH["adapters/webhook.py [V1.1]"] --> ORCH
    DASH["adapters/dashboard.py [V1.1]"] --> CACHE["cache/store.py (SQLite WAL + FTS5)"]

    ORCH --> CFG["config/ (Settings + TimeoutProfile)"]
    ORCH --> DL["core/deadline.py (Monotonic Deadline)"]
    ORCH --> RES["resources/ (ResourceManager + Scheduler)"]
    ORCH --> GH["github/ (Auth, Client, Diff, Publisher)"]
    ORCH --> PIPE["core/pipeline.py (Unit Pipeline)"]

    PIPE --> INC["analysis/incremental.py + parsing.py"]
    PIPE --> CACHE
    PIPE --> SCAN["analysis/scanners/ (Arm A1)"]
    PIPE --> POL["policy/ (HardRules + Features + VOI)"]
    PIPE --> RET["retrieval/ (FTS5 Docs + Code Index)"]
    PIPE --> LLM["llm/ (OllamaProvider + TimeEstimator)"]
    PIPE --> VAL["validation/ (Findings, Dedupe, Fingerprint)"]
    PIPE --> OBS["obs/ (JSONL Logs, Metrics, Report)"]
```

---

## 3. Per-PR Execution Flow

```mermaid
flowchart LR
    START(["Trigger: CLI / Webhook"]) --> INIT["Create Deadline + Fetch PR (ETag)"]
    INIT --> CLASS["Classify Files & Map Units (Tree-sitter)"]
    CLASS --> A0{"Cache Hit (A0)?"}
    A0 -- Yes --> VAL["Validate & Re-map Lines"]
    A0 -- No --> A1["Run Parallel Static Scanners (A1)"]
    A1 --> RULES["Evaluate Hard Rules + Features + VOI"]
    RULES --> GATE{"RAM & Deadline Admission?"}
    GATE -- "A1 Only" --> VAL
    GATE -- "A2 / A3 Allowed" --> LLM["Stream Local Ollama (1 Slot)"]
    GATE -- "Denied / Low Budget" --> A4["Degrade Explicitly: Mark PARTIAL + Escalate (A4)"]
    LLM --> UNCERT["Check Uncertainty / Truncation / Repair"]
    UNCERT --> REVAL{"Escalate A2 -> A3 / A4?"}
    REVAL -- "Yes (A3)" --> LLM
    REVAL -- "No / Budget Stop" --> VAL
    A4 --> VAL
    VAL --> PUB["Idempotent Publish (Fingerprints + Summary)"]
    PUB --> DONE(["Persist DecisionRecord, Metrics & Status"])
```

---

## 4. Error-Handling Strategy

1. **Typed Error Taxonomy (`core/errors.py`):** All failures derive from `ReflexiGuardError` with explicit `code`, `retryable`, and `degrade_reason` metadata (`ConfigError`, `DeadlineExceededError`, `ResourceAdmissionError`, `GitHubAPIError`, `GitHubRateLimitError`, `ScannerError`, `LLMTransientError`, `LLMTimeoutError`, `LLMResponseFormatError`, `ValidationError`, `CacheIntegrityError`).
2. **Fail Fast on Startup:** Invalid `reflexiguard.toml` / `REFLEXIGUARD_*` settings or failed SQLite integrity check raise immediately before starting work.
3. **Never Swallow or Hide Failures:**
   - LLM timeouts are **never** blindly retried; if budget allows, degrade context/arm, otherwise skip with explicit reason (`DEADLINE_INSUFFICIENT`, `LLM_TIMEOUT`) and mark `ReviewResult.status = PARTIAL`.
   - Transient transport errors (HTTP 5xx, 429 with `Retry-After`, connection reset) retry with bounded exponential backoff + jitter *only* while `Deadline.remaining() > min_useful_budget`.
   - Invalid LLM JSON gets at most one bounded repair (`<=150` tokens), then falls back to deterministic findings.
   - `done_reason == "length"` or prompt near `num_ctx` marks `LLMResult.truncated = True`.
4. **Deterministic Survival & Cancellation:** Scanner findings always survive LLM/network failures. On deadline expiration or `synchronize` supersession, `asyncio.TaskGroup` cancels children, closes `httpx` streams, and kills scanner process trees via `psutil`.

---

## 5. Resource-Management Design (Calibrated via ADR-001)

1. **Telemetry Ring Buffer:** `ResourceManager` polls `psutil` every 1–2 s (available RAM, pagefile/swap, CPU %, app RSS, Ollama + `llama-server.exe` RSS, active workers, queue depth).
2. **Watermarks (ADR-001):** On the 15.69 GiB Windows baseline (idle free RAM `3.60–4.27 GiB`), `ram_low_gib = 1.50` triggers AIMD scanner throttling (`2 -> 1`) and post-run unload if runner RSS exceeds `3.2 GiB`; `ram_critical_gib = 0.95` denies new LLM calls and optional tasks, forcing explicit `PARTIAL` / `A4` degradation.
3. **Admission & Pools:**
   - Unloaded `qwen2.5-coder:3b` requires `>= 2.65 GiB` available RAM (`2.15 + 0.50` headroom); `qwen2.5-coder:7b` (`>4.8 GiB`) is gated behind `>= 5.30 GiB` free RAM and denied on the baseline laptop.
   - Scanner pool starts at `2` workers and drops to `1` while local Ollama is generating (`num_thread=8`) to prevent CPU thrashing.
   - Local Ollama pool has `1` execution slot and bounded queue (`4`) ordered by priority (`hard-rule/security > high-VOI > normal > background`), shortest estimated cost first, with aging.


## 6. Phase 4 Local LLM & Retrieval Integration

- **Local Provider (`llm/provider.py`, `llm/ollama.py`):** Abstract `LLMProvider` implemented by local-only `OllamaProvider` enforcing loopback URLs, no auto-pull, single resident model + `PriorityTaskScheduler` slot (`llm_slots=1`, `llm_queue_maxsize=4`), `ResourceManager` RAM admission checks, and streaming NDJSON timeout/cancellation aborts.
- **Structured Output & Prompts (`llm/prompts/`, `llm/structured.py`):** Versioned prompts wrap PR code and repo docs in `<<<BEGIN_UNTRUSTED_*>>>` delimiters after secret redaction and delimiter escaping. Pydantic validation + bounded 1-shot JSON repair + `validate_and_ground_llm_findings` reject ungrounded paths/lines/evidence before deduplication (`SCANNER > MERGED > LLM`) and `SQLiteStore.put_llm_findings(..., validated=True)`.
- **Lightweight Retrieval (`retrieval/code_index.py`, `retrieval/docs.py`):** Combines Tree-sitter `ChangedUnit`/`SymbolIndex` caller/callee lookup with SQLite FTS5/BM25 `repo_docs_fts` indexing under strict passage and token budgets.
- **Arms `A2` & `A3` (`core/llm_stage.py`, `core/orchestrator.py`):** Integrated into the single `ReviewOrchestrator`; preserves deterministic `A1` findings cleanly with `ReviewStatus.PARTIAL` whenever local Ollama is unreachable, denied by memory limits, timed out, or malformed.


## 7. Phase 5 Cost-Aware VOI Escalation Policy (`policy/`, `core/policy_stage.py`)

- **Deterministic Hard-Rule Guardrails (`policy/hardrules.py`):** Authoritative minimum/maximum arm bounds (`HR_BINARY_OR_GENERATED`, `HR_CACHE_REUSE_ELIGIBLE`, `HR_SECURITY_SENSITIVE_FLOOR`, `HR_HIGH_COMPLEXITY_FLOOR`, `HR_LLM_UNAVAILABLE`, `HR_RESOURCE_DENIAL_LLM`, `HR_DEADLINE_EXHAUSTED_A2/A3`) and mandatory `A4_ESCALATE` triggers (`HR_CRITICAL_FINDING_A4`, `HR_UNSAFE_DEPENDENCY_A4`, `HR_SECURITY_BLOCKED_A4`, `HR_UNCERTAIN_HIGH_IMPACT_A4`). Learned scores never bypass these guardrails.
- **Zero-Execution Features & Estimators (`policy/features.py`, `policy/estimators.py`):** Versioned 19-feature schema (`v1`, secret-stripped, explicit missing-value tracking) paired with pure-Python inference from `policy/params.json` (Beta detection-rate priors, calibrated logistic defect probability, and wall-clock + memory-pressure cost estimator; zero `numpy`/`scikit-learn` runtime imports).
- **VOI Router & Persistence (`policy/voi.py`, `core/policy_stage.py`, `core/orchestrator.py`):** Computes incremental escalation utility `VOI = P(defect) * E[severity] * delta_detection(c -> c') - lambda * delta_Cost(c -> c')` under `--depth auto`, routes selected units to `A2_LIGHT`/`A3_DEEP`, records `DecisionRecord`s into SQLite and JSON telemetry reports, and triggers `A4_ESCALATE` human escalation (summary section + `needs-human-review` label + fallback reviewers via `ReviewPublisher` when not dry-run).
- **Offline Training & Replay (`policy/learn.py`, `benchmarks/policy_eval.py`):** Enforces conservative `COLD_START` mode whenever `< 200` (`cold_start_min_samples`) labeled examples exist, calibrates Platt scaling + Beta posteriors above threshold, and compares `always_a1`, `always_a2`, `always_a3`, `fixed_threshold`, `learned_voi`, and `oracle` strictly on `dev`/`val` splits (`sealed_test` blocked).


## 8. Phase 6 Webhook Intake, Escalation Lifecycle & Read-Only Dashboard (`adapters/`)

- **FastAPI Application Factory (`adapters/app.py`):** Composes the single runtime `ReviewOrchestrator`, `SQLiteStore` (`SCHEMA_VERSION = 2`), `ResourceManager`, and `PriorityTaskScheduler` inside managed `lifespan` startup/shutdown.
- **GitHub Webhook Receiver (`adapters/webhook.py`):** Enforces `max_webhook_bytes`, constant-time HMAC-SHA256 verification (`X-Hub-Signature-256`), `X-GitHub-Delivery` atomic deduplication + crash recovery (`webhook_deliveries`), bounded async worker queue (`HTTP 202` response / `503` on saturation or critical RAM denial), draft/closed filtering, and stale head SHA cancellation (`stale_sha_checker`).
- **Human Escalation Accounting (`github/publisher.py`, `core/orchestrator.py`):** Preserves underlying findings on GitHub API failures while tracking `escalation_attempted`, `escalation_succeeded`, and secret-redacted `escalation_errors`.
- **Read-Only Monitor (`adapters/dashboard.py`):** Serves `GET`-only semantic HTML views (`/dashboard`, `/dashboard/reviews/{run_id}`, `/dashboard/policy`, `/dashboard/health`) with `html.escape` XSS protection and graceful DB outage handling (`docs/phase6_webhook_and_dashboard.md`).


## 9. Phase 7 Final Hardening, Evaluation & Release Readiness

- **Policy Evaluation Extensions (`benchmarks/policy_eval.py`):** Added compute/PR (`compute_sec_per_pr`), per-severity detection breakdown (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`), estimated model RAM-seconds (`resource_consumption`), and deterministic case-cluster bootstrap 95% confidence intervals (`bootstrap_ci_95`) strictly on permitted `dev`/`val` splits (`sealed_test` untouched and blocked).
- **Security & Failure Regression Suite (`tests/test_phase7_reliability_security.py`):** Exercises prompt-injection delimiter neutralization, Windows/UNC/path-traversal rejection, deleted/binary/oversized PR file skipping, corrupted/truncated LLM JSON recovery with A1 preservation, `deep_model` RAM-denial fallback, recursive scanner process-tree cleanup, and Objective D CLI isolation (`docs/phase7_final_evaluation.md`, `README.md`, `VIVA.md`).
