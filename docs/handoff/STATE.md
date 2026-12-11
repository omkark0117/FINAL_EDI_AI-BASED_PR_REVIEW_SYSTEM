# ReflexiGuard V2 — Project State

## Current Phase & Status
- **Phase:** Roadmap Phases 1–6 Complete (`v2/dev` working tree, uncommitted — Phase 4 time-aware category selection, Phase 5 structured findings presentation, and Phase 6 dashboard cleanup & `ReflexiGuard` branding implemented and integrated alongside Phases 1–3)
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
- **V2 Enhancement Roadmap — Phase 1 (Direct GitHub PR Review Comments & Final Status):**
  - Added shared finding presentation module (`src/reflexiguard/validation/presentation.py`) unifying Security vs General Code Quality domain classification, plain-English category labels, and redacted remediation text across both GitHub PR comments and `dashboard_api.py`
  - Added policy settings in `GitHubSettings` (`config/settings.py`): `review_posting_mode="comment_only"`, `allow_auto_approve=False`, `block_on_severities=("CRITICAL", "HIGH")`, `block_on_escalation=False`
  - Extended `ReviewPublisher` (`github/publisher.py`) with `ReviewEvent` (`COMMENT`, `APPROVE`, `REQUEST_CHANGES`), `ReviewPostingPolicy`, diff-line/multiline mapping (`map_findings_to_comments`) with deleted/binary/out-of-hunk summary fallback, secret-redacted inline & summary templates, SQLite idempotency (`review:<EVENT>`), and `GITHUB_HTTP_422` inline-to-summary retry fallback
  - Wired `diff_files`, `ReviewPostingPolicy`, and publish telemetry into `ReviewOrchestrator` (`core/orchestrator.py`)
  - Implemented CSRF/session-protected `POST /api/dashboard/reviews/{run_id}/publish` (live PR head-SHA verification with `409 STALE_PR_COMMIT`, `401`/`403`/`404`/`422`/`429`/timeout error classification, and dry-run preview) and updated `frontend/src/pages/ReviewDetailsPage.tsx` + `src/reflexiguard/adapters/web/` bundle + regression tests (`tests/test_phase1_pr_publishing.py`)
- **V2 Enhancement Roadmap — Phase 2 (Multi-Language C, C++, and Java Support & Honest Analyzer Inventory):**
  - Expanded extension recognition (`.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.c++`, `.hpp`, `.hh`, `.hxx`, `.h++`, `.java`) and non-executing build manifest tracking (`pom.xml`, `build.gradle`, `build.gradle.kts`, `CMakeLists.txt`) in `github/diff.py` & `analysis/incremental.py`
  - Added `analysis/clike_parsing.py` (lexical/brace-scope structural unit extractor for C, C++, and Java — NOT full Tree-sitter AST parsing, because `tree-sitter-c`, `tree-sitter-cpp`, and `tree-sitter-java` are not installed; only `tree-sitter-python` is active in `.venv` while `parsing.py` prepares optional grammar registration) and C/C++/Java stopwords in `retrieval/code_index.py`
  - External static analyzers integrated: `CppcheckScanner` (`analysis/scanners/cppcheck_scanner.py` using installed `Cppcheck 2.22.0` XML v2 + `defusedxml` for C/C++) and `detect-secrets 1.5.0` across all active source files
  - Custom built-in pattern/lexical scanners (distinct from established external tools): `CCppStaticScanner` (`analysis/scanners/c_cpp_scanner.py`) and `JavaStaticScanner` (`analysis/scanners/java_scanner.py`), wired with `presentation.py` and `core/pipeline.py` (`tests/test_phase2_multilang.py`)
  - External tools currently missing / unintegrated: no external Java static analyzer (`spotbugs`, `pmd`, `checkstyle`, `semgrep` missing), no `clang-tidy`/`semgrep` for C/C++, and no installed `tree-sitter-{c,cpp,java}` grammars
- **V2 Enhancement Roadmap — Phase 3 (Rebuttal-to-Invariant Distillation / RID):**
  - Implemented RID domain package (`src/reflexiguard/rid/{models,distiller,verifier,enforcer,service}.py`) implementing developer rebuttal safety & prompt-injection filtering, structured machine-checkable `ProjectInvariant` / `InvariantScope` distillation, strict faithfulness/evidence/scope verification (`verify_invariant_faithfulness`), mandatory human approval gates before activation (`PENDING_APPROVAL` -> `ACTIVE`), and live guard enforcement (`apply_project_invariants` verifying repo, path, rule, code anchor, and guard predicate)
  - Migrated SQLite schema to `SCHEMA_VERSION = 3` (`cache/migrations/__init__.py`, `cache/store.py`) adding `rebuttals`, `project_invariants`, and `invariant_suppressions` audit logging
  - Integrated RID into `ReviewOrchestrator` (`core/orchestrator.py`), GitHub comment reply webhooks (`adapters/webhook.py` for `pull_request_review_comment` & `issue_comment`), CSRF-protected dashboard APIs (`/api/dashboard/invariants`, `/rebuttals`, `/invariants/{id}/{approve,reject}`), CLI (`reflexiguard invariants {list,approve,reject}`), frontend approval panel (`InvariantPanel.tsx`, `FindingCard.tsx` rebuttal drawer, `SettingsPage.tsx`), and regression tests (`tests/test_phase3_rid.py`)
- **V2 Enhancement Roadmap — Phase 4 (Time- & Resource-Aware Review Category Selection):**
  - Added `CategoryPrioritySettings` (`config/settings.py`, security floor `>= 50`) and `src/reflexiguard/policy/categories.py` (`ReviewCategory`, `CategoryStatus`, `CategoryDecision`, `CategorySelectionPlan`, `plan_review_categories`, `finalize_category_statuses`) supporting `security`, `bug`, `performance`, `maintainability`, `code_quality`, and `testing`
  - Computes explainable category selection from deadline remaining, PR changed file/line counts, language/path signals, RAM availability (`SystemSample`), `LLMTimeEstimator` costs, VOI `DecisionRecord`s, and user priorities; gates optional `A3` test-suggestion execution via `core/llm_stage.py` (`include_test_suggestions`), unconditionally preserves deterministic security, never marks deferred/partial/unavailable categories clean, and surfaces coverage tables across `ReviewResult.category_selection`, `ReviewPublisher.format_summary_comment`, `dashboard_api.py`, and `ReviewDetailsPage.tsx`
- **V2 Enhancement Roadmap — Phase 5 (Structured & Professional Review Findings):**
  - Extended `validation/presentation.py` (`describe_finding`, `extract_code_context`, `build_github_file_url`) with `Security` vs `General Code Quality` domain labels, problem descriptions, technical impact, bounded secret-redacted `context_lines`, and GitHub blob line-range links
  - Wired `context_lines`, `stage`, `validation_status`, `github_url`, and truthful RID `related_invariant` linkage across `ReviewOrchestrator`, `dashboard_api.py` (`enrich_finding`, `/api/dashboard/findings?domain=...`, `/api/dashboard/runs/{run_id}`), and `ReviewPublisher` inline/summary Markdown
  - Upgraded `FindingCard.tsx` & `FindingsPage.tsx` (`types/dashboard.ts`, `api/client.ts`) into Quick Overview, Problem & Technical Impact + Highlighted Code Context viewer, and Recommended Solution + Developer Metadata & RID sections without inventing missing CWE or confidence values
- **V2 Enhancement Roadmap — Phase 6 (Dashboard Cleanup & `ReflexiGuard` Branding):**
  - Removed the `"Welcome to ReflexiGuard"` welcome hero banner from `frontend/src/pages/OverviewPage.tsx` so Overview opens directly onto KPI cards, review action controls, charts, and recent review runs
  - Set strict `ReflexiGuard` browser tab title and PWA metadata across `frontend/index.html`, `frontend/src/App.tsx`, `frontend/public/manifest.webmanifest`, `frontend/public/favicon.svg`, and `src/reflexiguard/adapters/dashboard.py` (all routes + static manifest/favicon endpoints), rebuilt `src/reflexiguard/adapters/web/`, and verified via `tests/test_phase4_5_6.py`
- **C++ Static Analysis Accuracy, Optional Clang-Tidy & 3-Domain Finding Classification Fix (Local Working Tree):**
  - Added reproducible fixtures (`tests/fixtures/cpp_known_issues.cpp`, `tests/fixtures/cpp_clean_comparison.cpp`) and `src/reflexiguard/analysis/scanners/cpp_checks.py` (`detect_cpp_division_by_zero`, `detect_cpp_missing_virtual_destructors`, wired into `CCppStaticScanner` `ruleset_version="ccpp-static-v2"`)
  - Enhanced `CppcheckScanner` (`ruleset_version="cppcheck-static-v2"`) to preserve `<location>` trace lines, separate `_SECURITY_RULE_IDS` / `_BUG_RULE_IDS` / `_PERFORMANCE_RULE_IDS`, and classify Cppcheck findings accurately (without marking `passedByValue`/`constVariable` as `Confirmed Security Risk`)
  - Added optional non-executing `ClangTidyScanner` (`analysis/scanners/clang_tidy_scanner.py`, `Settings.enable_clang_tidy`, wired in `core/pipeline.py` when enabled or binary present) degrading cleanly to `PARTIAL`/`TIMEOUT` when `clang-tidy` is absent or expired
  - Unified 3-domain finding classification (`Security`, `Correctness & Bugs`, `General Code Quality`) across `validation/presentation.py` (rule-specific `_RULE_EXPLANATIONS` and honest `_CLASSIFICATION_BY_DOMAIN`), `dashboard_api.py`, `github/publisher.py`, `frontend/src/{types/dashboard.ts,components/FindingCard.tsx,pages/{FindingsPage,ReviewDetailsPage}.tsx}` + rebuilt `adapters/web/`, verified in `tests/test_cpp_accuracy_and_classification.py`
- **Evidence-Verified Project Invariant Engine (EVPI) Extension (Local Working Tree):**
  - Extended `src/reflexiguard/rid/` into a multi-language EVPI engine (`rid/{models,distiller,verifier,enforcer,service,evidence}.py` + `rid/verifiers/{__init__,python_verifier,ccpp_verifier,java_verifier}.py`) with constrained `PredicateType` DSL, structured `EvidenceVerificationResult` (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `UNSUPPORTED`), and strict separation of LLM proposal extraction (`extract_candidate_proposal_with_llm`) from deterministic verification
  - Implemented Python AST verifiers (subprocess `shell=False` + constant args, parameterized SQL, scoped path validation preceding file I/O), C/C++ structural token verifiers (array bounds guards, C++ RAII ownership, C++ polymorphic destruction, non-shell command allowlisting), and Java structural verifiers (`PreparedStatement` SQL, XXE parser hardening before parse, constant/allowlisted command execution without running builds)
  - Upgraded SQLite schema to `SCHEMA_VERSION = 4` (`cache/migrations/__init__.py`, `cache/store.py`) adding EVPI metadata columns (`language`, `category`, `source_finding_id`, `evidence_locations_json`, `evidence_fingerprint`, `source_commit_sha`, `verifier_version`, `last_validated_at`, `revalidation_required`, `invalidation_reason`), `invariant_audit_log`, activation guard blocking unverified approval, and fail-open revalidation auditing across `enforcer.py`, `service.py`, `core/orchestrator.py`, `adapters/webhook.py`, `adapters/dashboard_api.py`, and `frontend/src/components/InvariantPanel.tsx` + rebuilt `adapters/web/` (`tests/test_evpi_engine.py`)

## Environment Facts
- OS: Windows 11 (`i5-1334U`, 10 cores / 12 threads, 15.69 GiB RAM)
- Project `.venv`: Python `3.13.13` (`.\.venv\Scripts\python.exe`) with `reflexiguard[dev,scanners]`
- Ollama: `0.40.19` (`qwen2.5-coder:3b`, `qwen2.5-coder:7b`)

## Known Issues & Open Decisions
- Post-Phase 7 bug fixes (`dedupe.py` attribution & UTF-8 BOM Radon parsing) are local in the `v2/dev` working tree (uncommitted/unpushed pending user review).
- Bundled `src/reflexiguard/policy/params.json` remains in conservative `COLD_START` status because Benchmark v0 `dev`+`val` holds fewer than `200` (`cold_start_min_samples`) labeled units (`14 dev + 7 val` PR cases / `35` units); `sealed_test` remains untouched and blocked.
- Static dependency scanning supports pinned `requirements*.txt` (`--no-deps --disable-pip`); lockfiles/non-requirements manifests (`pom.xml`, `build.gradle`, `CMakeLists.txt`) report `PARTIAL`/`UNSUPPORTED`.
- Phase 2 multi-language inventory gap: C/C++ uses external `Cppcheck 2.22.0` + custom lexical `CCppStaticScanner` (`clang-tidy`, `semgrep`, `tree-sitter-c`/`cpp` not installed); Java currently relies solely on custom pattern/lexical `JavaStaticScanner` + `detect-secrets` (`pmd`, `spotbugs`, `checkstyle`, `semgrep`, `tree-sitter-java` not installed), and `clike_parsing.py` performs lexical/brace-scope unit extraction rather than full Tree-sitter AST parsing.
- Live GitHub API/webhook end-to-end tests rely on `respx` mocks unless `GITHUB_TOKEN`/`GITHUB_WEBHOOK_SECRET` are provided manually.

## Deterministic Repo Snapshot
<!-- AUTO-GENERATED:START -->
- **Branch / HEAD:** `v2/dev` @ `911cbe2`
- **ADRs Recorded:** 8
- **Python Modules in `src/`:** 82
- **Recent Commits:**
```text
911cbe2 fix: finalize scheduler reliability and regression coverage
0ae4189 feat(phase7): finalize hardening, evaluation metrics, and release docs
f8f52bf feat(phase6): add webhook intake, escalation tracking, and read-only dashboard
39e34ba feat(phase5): implement learned cost-aware VOI escalation policy
60006f7 feat(phase4): implement local Ollama A2/A3 review, retrieval, and benchmarking
```
- **Working Tree (`git status -sb`):**
```text
## v2/dev...origin/v2/dev
 M .gitignore
 M docs/handoff/NEXT.md
 M docs/handoff/STATE.md
 M pyproject.toml
 M scripts/ship.py
 M src/reflexiguard/adapters/app.py
 M src/reflexiguard/adapters/cli.py
 M src/reflexiguard/adapters/dashboard.py
 M src/reflexiguard/adapters/webhook.py
 M src/reflexiguard/analysis/incremental.py
 M src/reflexiguard/analysis/parsing.py
 M src/reflexiguard/analysis/scanners/__init__.py
 M src/reflexiguard/cache/migrations/__init__.py
 M src/reflexiguard/cache/store.py
 M src/reflexiguard/config/settings.py
 M src/reflexiguard/core/llm_stage.py
 M src/reflexiguard/core/models.py
 M src/reflexiguard/core/orchestrator.py
 M src/reflexiguard/core/pipeline.py
 M src/reflexiguard/github/diff.py
 M src/reflexiguard/github/publisher.py
 M src/reflexiguard/llm/ollama.py
 M src/reflexiguard/llm/prompts/__init__.py
 M src/reflexiguard/obs/logging.py
 M src/reflexiguard/retrieval/code_index.py
 M src/reflexiguard/validation/findings.py
 M tests/test_dashboard.py
?? frontend/
?? src/reflexiguard/adapters/dashboard_api.py
?? src/reflexiguard/adapters/web/
?? src/reflexiguard/analysis/clike_parsing.py
?? src/reflexiguard/analysis/scanners/c_cpp_scanner.py
?? src/reflexiguard/analysis/scanners/clang_tidy_scanner.py
?? src/reflexiguard/analysis/scanners/cpp_checks.py
?? src/reflexiguard/analysis/scanners/cppcheck_scanner.py
?? src/reflexiguard/analysis/scanners/java_scanner.py
?? src/reflexiguard/policy/categories.py
?? src/reflexiguard/rid/
?? src/reflexiguard/validation/presentation.py
?? tests/fixtures/
?? tests/test_cpp_accuracy_and_classification.py
?? tests/test_evpi_engine.py
?? tests/test_github_session_security.py
?? tests/test_phase1_pr_publishing.py
?? tests/test_phase2_multilang.py
?? tests/test_phase3_rid.py
?? tests/test_phase4_5_6.py
?? tests/test_truncation_recovery.py
```
<!-- AUTO-GENERATED:END -->
