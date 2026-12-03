# ReflexiGuard V2 — Next Actions

## Immediate Pre-Commit Gate (Before Phase 2)
1. **Approve Phase 1 Commit & Push (`v2/dev`):**
   - Run `.\.venv\Scripts\python.exe scripts/ship.py --confirm-commit --confirm-push -m "feat(phase1): establish architecture, contracts, benchmark v0, and push gate"` only after explicit user authorization.

## Phase 2 — Core Foundations (Do NOT start until `PROCEED PHASE 2`)
1. **Config, Logging, Metrics & Deadline (`config/`, `obs/`, `core/deadline.py`):**
   - Implement monotonic `Deadline` (`child(budget)`, `remaining()`, `check()`), secret-redacting JSONL logger, and metrics collector.
   - **Acceptance:** Fake-clock unit tests verify `child(budget)` clamping, `DEADLINE_INSUFFICIENT`, and >=90% coverage on `deadline.py`.
2. **ResourceManager & Priority Scheduler (`resources/`):**
   - Implement `psutil` ring buffer sampler, `ALLOW | DEFER | DENY` admission using ADR-001 watermarks, AIMD scanner concurrency, and priority/affinity scheduler (`1` local LLM slot).
   - **Acceptance:** Synthetic `psutil` memory-pressure tests verify explicit degradation (`DEFER`/`DENY`) and zero crashes under concurrency.
3. **SQLite WAL Store & Migrations (`cache/`):**
   - Implement single-writer SQLite WAL store in `%LOCALAPPDATA%\reflexiguard\` with `PRAGMA user_version` migrations, integrity check, FTS5 probe, and deterministic cache keys.
   - **Acceptance:** Race tests + cache-key invalidation tests pass with >=90% coverage on `cache/`.
