# ReflexiGuard V2 — Project State

## Current Phase & Status
- **Phase:** Phase 2.1 — Hardening Complete (awaiting Phase 2.1 push verification / `PROCEED PHASE 3`)
- **Active Branch:** `v2/dev` (previous shipped SHA `f80db64`; `main` untouched at `68c62e8`)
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

## Environment Facts
- OS: Windows 11 (`i5-1334U`, 10 cores / 12 threads, 15.69 GiB RAM)
- Project `.venv`: Python `3.13.13` (`.\.venv\Scripts\python.exe`) with `reflexiguard[dev]`
- Ollama: `0.40.19` (`qwen2.5-coder:3b`, `qwen2.5-coder:7b`)

## Known Issues & Open Decisions
- Phase 2 commit & push to `origin/v2/dev` awaits explicit user approval after dry-run gate review.

## Deterministic Repo Snapshot
<!-- AUTO-GENERATED:START -->
- **Branch / HEAD:** `v2/dev` @ `f80db64`
- **ADRs Recorded:** 5
- **Python Modules in `src/`:** 59
- **Recent Commits:**
```text
f80db64 feat(phase2): implement deadline, resource manager, scheduler, obs, and sqlite cache
aa46fd1 feat(phase1): establish architecture, contracts, benchmark v0, and push gate
68c62e8 Update README.md
1b6c4c9 Initial commit
```
- **Working Tree (`git status -sb`):**
```text
## v2/dev...origin/v2/dev
 M docs/handoff/STATE.md
 M src/reflexiguard/cache/store.py
 M src/reflexiguard/core/deadline.py
 M src/reflexiguard/obs/logging.py
 M src/reflexiguard/resources/manager.py
 M tests/test_cache.py
 M tests/test_deadline.py
 M tests/test_obs.py
 M tests/test_resources.py
```
<!-- AUTO-GENERATED:END -->
