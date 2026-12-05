# ReflexiGuard V2 — Project State

## Current Phase & Status
- **Phase:** Post-Phase 7 Hardening Fix (`v2/dev` working tree, uncommitted — fixed `dedupe.py` best-match attribution & UTF-8 BOM `radon_file_parse_error` discovered during real GitHub PR #1 test on `maham04n-cyb/codealpha_Secure-Coding-Review`)
- **Active Branch:** `v2/dev` (HEAD `0ae41899756f12c2d484e4dce2c86c2acfd45fb3`; `main` untouched at `68c62e84`)
- **V1 Reference:** `C:\Users\DELL\ReflexiCode-Guard` untouched at `70e9db44` (read-only external reference per ADR-002)

## Completed
- **Phase 0:** V1 audit & parity matrix (`docs/baselines/v1_audit.md`), Ollama GPU probe (`p0_gpu_probe_3b.json`), cold/warm benchmarks (`p0_ollama_bench.json`, `n=20`/cell), `ADR-001`.
- **Phase 1:** `ADR-002..005`, `STANDING_ORDERS.md`, `architecture.md`, `pyproject.toml`, 12-module `src/reflexiguard/` skeleton, frozen contracts (`core/models.py`, `core/errors.py`), `TimeoutProfile`, `Settings`, Benchmark v0 (`35` cases, `14/7/14` split), `make_handoff.py`, `ship.py` + `scripts/hooks/pre-push`. Shipped to `origin/v2/dev` @ `aa46fd1`.
- **Phase 2:**
  - Monotonic `Deadline` + `run_with_deadline` (`src/reflexiguard/core/deadline.py`)
  - Secret-redacting JSONL logger (`obs/logging.py`), `MetricsCollector` (`obs/metrics.py`), `write_perf_report` (`obs/report.py`)
  - `ResourceManager` (`resources/manager.py` — `psutil` ring buffer, AIMD scanner concurrency, ADR-001 admission) & `PriorityTaskScheduler` (`resources/scheduler.py` — aging, model affinity, 1 LLM slot, bounded queue, singleflight)
  - Single-writer SQLite WAL `SQLiteStore` (`cache/store.py`), `PRAGMA user_version` migrations (`cache/migrations/`), SHA-256 cache-key builder (`cache/keys.py`)
  - Fake-clock, synthetic memory/CPU-pressure, aging/singleflight, and 8-thread SQLite race tests (`tests/test_{deadline,obs,resources,cache}.py`). Shipped to `origin/v2/dev` @ `f80db64`.
- **Phase 2.1 (Hardening):**
  - Guarded all shared-connection SQLite reads & idempotent `close()` with `self._write_lock` (`cache/store.py`)
  - Closed unawaited pre-expired coroutines in `run_with_deadline` (`core/deadline.py`)
  - Primed `psutil.cpu_percent(interval=None)` baseline at `ResourceManager.__init__` only when `sampler is None`
  - Bounded `StructuredLogger.records` with `deque(maxlen=max_records)` (`max_records=1000` default) (`obs/logging.py`)
- **Phase 3 (Deterministic A0/A1 Static Review Pipeline & CLI):**
  - Masked `TokenAuth` & safe `GitHubAppAuth` stub (`github/auth.py`), async `GitHubClient` with ETag cache, `Link` pagination, `Retry-After`/rate-limit handling, bounded retries & shared `Deadline` (`github/client.py`), unified diff parser (`github/diff.py`), idempotent dry-run-by-default `ReviewPublisher` (`github/publisher.py`)
  - Incremental PR classifier & traversal/symlink-hardened `SafeWorkdir` (`analysis/incremental.py`), extensible `tree-sitter-python` AST unit parser (`analysis/parsing.py`), SQLite-backed `SymbolIndex` (`analysis/symbols.py`)
  - Bounded `shell=False` scanners with recursive `psutil` process-tree kills (`analysis/scanners/{__init__,ruff_scanner,bandit_scanner,secrets_scanner,radon_scanner,deps_scanner}.py`)
  - Stable SHA-256 fingerprints, head-grounded finding validation with secret redaction, deterministic-first deduplication (`validation/{fingerprint,findings,dedupe}.py`)
  - A0 cache-reuse / A1 parallel pipeline & `ReviewOrchestrator` (`core/{pipeline,orchestrator}.py`), thin `reflexiguard` Typer CLI (`adapters/cli.py`), and active `scripts/ship.py` Gate #9 A1 self-review (`docs/phase3_static_pipeline.md`)
- **Phase 4 (Local Ollama LLM, Context Retrieval & Model Benchmarking — `60006f7`):**
  - Loopback-only `OllamaProvider` (`llm/ollama.py`, `llm/provider.py`), dynamic `LLMTimeEstimator` (`llm/estimator.py`), sandboxed secret-redacted prompts (`llm/prompts/`), JSON repair + grounding (`llm/structured.py`)
  - Tree-sitter caller/callee retrieval (`retrieval/code_index.py`) & SQLite FTS5/BM25 docs retriever (`retrieval/docs.py`)
  - `A2_LIGHT`/`A3_DEEP` stage (`core/llm_stage.py`) integrated into `ReviewOrchestrator`, reproducible `benchmarks/model_bench.py`, and CLI (`ollama`, `benchmark models`) (`ADR-006`, `docs/phase4_llm_and_retrieval.md`)
- **Phase 5 (Learned Cost-Aware VOI Escalation Policy & Offline Replay — `39e34ba`):**
  - `PolicySettings` in `config/settings.py` & `reflexiguard.toml.example`
  - Pure-Python VOI runtime (`policy/{features,hardrules,estimators,voi,learn,params.json}`) with zero `numpy`/`scikit-learn` runtime imports, 19-feature schema `v1`, authoritative guardrails, `<200` cold-start enforcement, Platt calibration & Beta posteriors (`ADR-007`)
  - `core/policy_stage.py`, `ReviewOrchestrator` `--depth auto` (`route_with_policy=True`) integration, `ReviewPublisher` + `GitHubClient` human escalation (`A4_ESCALATE` label/reviewers/summary), and SQLite `DecisionRecord` persistence (`cache/store.py`)
  - Offline benchmark replay & ablations (`benchmarks/policy_eval.py` on `dev`/`val` ONLY; `sealed_test` guarded), CLI `policy {status,validate,train,replay,decisions}` (`docs/phase5_policy_and_eval.md`)
- **Phase 6 (GitHub Webhooks, Escalation Accounting & Read-Only Dashboard — `f8f52bf`):**
  - `ServerSettings` & `GitHubSettings.webhook_secret` (`config/settings.py`, `reflexiguard.toml.example`)
  - SQLite `SCHEMA_VERSION = 2` adding `webhook_deliveries`, atomic delivery claim/dedupe, crash recovery, and dashboard read queries (`cache/{migrations,store}.py`)
  - FastAPI service (`adapters/{app,webhook,dashboard}.py`) & `reflexiguard serve` CLI (`adapters/cli.py`): constant-time HMAC-SHA256 verification, payload size limits, bounded async queue (`HTTP 202`/`503`), stale-SHA supersession, read-only XSS-escaped monitor (`ADR-008`, `docs/phase6_webhook_and_dashboard.md`)
  - `PublishSummary` & `ReviewOrchestrator` escalation attempt/success/error tracking + non-crashing publish guard (`github/publisher.py`, `core/orchestrator.py`)
- **Phase 7 (Final Hardening, Evaluation & Release Readiness — `0ae4189`):**
  - Extended `benchmarks/policy_eval.py` (`StrategyEvaluation`) with `compute_sec_per_pr`, `per_severity_detection`, `resource_consumption`, and case-cluster `bootstrap_ci_95` strictly on `dev`/`val` (`21` cases / `35` units; `sealed_test` untouched & blocked)
  - Added failure-injection & security regression suite (`tests/test_phase7_reliability_security.py`) covering prompt-injection escaping, path traversal/UNC boundaries, deleted/binary/oversized PR skips, malformed/truncated JSON recovery with A1 preservation, `deep_model` RAM fallback, and recursive process-tree kill
  - Verified live CPU-only local Ollama (`qwen2.5-coder:3b`) via `real_model` pytest, `benchmark models`, `/api/ps`, and live `/dashboard/health`
  - Authored release & defense documentation: [README.md](../../README.md), [VIVA.md](../../VIVA.md), and [phase7_final_evaluation.md](../phase7_final_evaluation.md)
- **Post-Phase 7 Real-PR Investigation Fixes (Local Working Tree):**
  - Fixed `deduplicate_findings` (`src/reflexiguard/validation/dedupe.py`) to reject cross-code conflicts (`b301` vs `b602`), guard non-overlapping generic category merges without evidence/code overlap, and pick the best-scoring anchor rather than greedy severity-first `break`
  - Fixed UTF-8 BOM handling in `SafeWorkdir.write_file` (`analysis/incremental.py`), `StaticAnalysisPipeline` (`core/pipeline.py`), and `normalize_evidence` (`validation/fingerprint.py`) via `utf-8-sig` / leading-`\ufeff` normalization so BOM-prefixed Python files neither trigger `radon_file_parse_error` nor drop previously cached `\ufeff...` scanner findings as ungrounded (`dropped_ungrounded_findings:1`)
  - Fixed A2/A3 bounded producer-consumer queueing (`resources/scheduler.py`, `core/llm_stage.py`) so `PriorityTaskScheduler(max_queue_size=4)` streams >4 eligible units to completion without dropping queued overflow while preserving cap `<=4`, priority order, RAM admission, deadline draining, owner isolation, and cancellation cleanup (verified via 12-unit tests and PR #3 reproduction)
  - Verified and documented Bandit conservative `LOW` subprocess hygiene warnings (`B404`, `B603`, `B607` with list args and `shell=False`) vs `HIGH`/`CRITICAL` detections (`B602`, `B605`) in `docs/phase3_static_pipeline.md` and `tests/test_scanners.py`

## Environment Facts
- OS: Windows 11 (`i5-1334U`, 10 cores / 12 threads, 15.69 GiB RAM)
- Project `.venv`: Python `3.13.13` (`.\.venv\Scripts\python.exe`) with `reflexiguard[dev,scanners]`
- Ollama: `0.40.19` (`qwen2.5-coder:3b`, `qwen2.5-coder:7b`)

## Known Issues & Open Decisions
- Post-Phase 7 bug fixes (`dedupe.py` attribution & UTF-8 BOM Radon parsing) are local in the `v2/dev` working tree (uncommitted/unpushed pending user review).
- Bundled `src/reflexiguard/policy/params.json` remains in conservative `COLD_START` status because Benchmark v0 `dev`+`val` holds fewer than `200` (`cold_start_min_samples`) labeled units (`14 dev + 7 val` PR cases / `35` units); `sealed_test` remains untouched and blocked.
- Static dependency scanning supports pinned `requirements*.txt` (`--no-deps --disable-pip`); lockfiles/non-requirements manifests and unpinned specs report `PARTIAL`/`UNSUPPORTED`.
- Live GitHub API/webhook end-to-end tests rely on `respx` mocks unless `GITHUB_TOKEN`/`GITHUB_WEBHOOK_SECRET` are provided manually.

## Deterministic Repo Snapshot
<!-- AUTO-GENERATED:START -->
- **Branch / HEAD:** `v2/dev` @ `0ae4189`
- **ADRs Recorded:** 8
- **Python Modules in `src/`:** 62
- **Recent Commits:**
```text
0ae4189 feat(phase7): finalize hardening, evaluation metrics, and release docs
f8f52bf feat(phase6): add webhook intake, escalation tracking, and read-only dashboard
39e34ba feat(phase5): implement learned cost-aware VOI escalation policy
60006f7 feat(phase4): implement local Ollama A2/A3 review, retrieval, and benchmarking
1ec7f75 feat(phase3): implement deterministic static PR review pipeline
```
- **Working Tree (`git status -sb`):**
```text
## v2/dev...origin/v2/dev
 M docs/handoff/NEXT.md
 M docs/handoff/STATE.md
 M docs/phase3_static_pipeline.md
 M src/reflexiguard/analysis/incremental.py
 M src/reflexiguard/core/llm_stage.py
 M src/reflexiguard/core/pipeline.py
 M src/reflexiguard/resources/scheduler.py
 M src/reflexiguard/validation/dedupe.py
 M src/reflexiguard/validation/fingerprint.py
 M tests/test_analysis.py
 M tests/test_orchestrator_a2_a3.py
 M tests/test_phase7_reliability_security.py
 M tests/test_resources.py
 M tests/test_scanners.py
 M tests/test_validation.py
```
<!-- AUTO-GENERATED:END -->
