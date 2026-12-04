# ReflexiGuard V2 — Project State

## Current Phase & Status
- **Phase:** Phase 3 — Static PR Review Pipeline & CLI Complete (awaiting user review & explicit approval before committing/pushing)
- **Active Branch:** `v2/dev` (base commit `1602287`; `main` untouched at `68c62e8`)
- **V1 Reference:** `C:\Users\DELL\ReflexiCode-Guard` untouched at `70e9db4` (read-only external reference per ADR-002)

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

## Environment Facts
- OS: Windows 11 (`i5-1334U`, 10 cores / 12 threads, 15.69 GiB RAM)
- Project `.venv`: Python `3.13.13` (`.\.venv\Scripts\python.exe`) with `reflexiguard[dev,scanners]`
- Ollama: `0.40.19` (`qwen2.5-coder:3b`, `qwen2.5-coder:7b`)

## Known Issues & Open Decisions
- Phase 3 implementation is local on `v2/dev` (uncommitted/unpushed pending user review and explicit commit/push approval).
- Static dependency scanning supports pinned `requirements*.txt` (`--no-deps --disable-pip`); lockfiles/non-requirements manifests and unpinned specs report `PARTIAL`/`UNSUPPORTED`.

## Deterministic Repo Snapshot
<!-- AUTO-GENERATED:START -->
- **Branch / HEAD:** `v2/dev` @ `1602287`
- **ADRs Recorded:** 5
- **Python Modules in `src/`:** 59
- **Recent Commits:**
```text
1602287 fix(phase2.1): harden sqlite concurrency and resource cleanup
f80db64 feat(phase2): implement deadline, resource manager, scheduler, obs, and sqlite cache
aa46fd1 feat(phase1): establish architecture, contracts, benchmark v0, and push gate
68c62e8 Update README.md
1b6c4c9 Initial commit
```
- **Working Tree (`git status -sb`):**
```text
## v2/dev...origin/v2/dev
 M docs/handoff/NEXT.md
 M docs/handoff/STATE.md
 M scripts/ship.py
 M src/reflexiguard/adapters/cli.py
 M src/reflexiguard/analysis/incremental.py
 M src/reflexiguard/analysis/parsing.py
 M src/reflexiguard/analysis/scanners/__init__.py
 M src/reflexiguard/analysis/scanners/bandit_scanner.py
 M src/reflexiguard/analysis/scanners/deps_scanner.py
 M src/reflexiguard/analysis/scanners/radon_scanner.py
 M src/reflexiguard/analysis/scanners/ruff_scanner.py
 M src/reflexiguard/analysis/scanners/secrets_scanner.py
 M src/reflexiguard/analysis/symbols.py
 M src/reflexiguard/core/orchestrator.py
 M src/reflexiguard/core/pipeline.py
 M src/reflexiguard/github/auth.py
 M src/reflexiguard/github/client.py
 M src/reflexiguard/github/diff.py
 M src/reflexiguard/github/publisher.py
 M src/reflexiguard/validation/dedupe.py
 M src/reflexiguard/validation/findings.py
 M src/reflexiguard/validation/fingerprint.py
 M tests/test_scripts_phase1.py
?? docs/phase3_static_pipeline.md
?? tests/test_analysis.py
?? tests/test_cli.py
?? tests/test_github.py
?? tests/test_orchestrator_a1.py
?? tests/test_scanners.py
?? tests/test_validation.py
```
<!-- AUTO-GENERATED:END -->
