# ReflexiGuard V2 — Next Actions

## Immediate Pre-Commit Gate (Before Phase 3)
1. **Approve Phase 2 Commit & Push (`v2/dev`):**
   - Run `.\.venv\Scripts\python.exe scripts/ship.py --confirm-commit --confirm-push -m "feat(phase2): implement deadline, resource manager, scheduler, obs, and sqlite cache"` upon user approval.

## Phase 3 — Walking Skeleton: Static-Only End to End (Arm A1)
1. **GitHub Auth, Client, Diff & Publisher (`github/`):**
   - Implement `GitHubAuth` (PAT dev / GitHub App interface), async `GitHubClient` (ETag, rate limits, `Link` pagination), unified diff parser, and fingerprint-idempotent `ReviewPublisher`.
   - **Acceptance:** Mocked `respx`/recorded-fixture integration tests verify pagination, ETag 304 handling, and zero duplicate comments on retry.
2. **Incremental Classifier, Tree-sitter Units & Parallel Scanners (`analysis/`):**
   - Implement file classification (added/modified/deleted/renamed/generated/binary), safe temp materialization (no PR code execution), tree-sitter hunk-to-function mapping, and parallel scanners (Ruff, Bandit, detect-secrets, Radon, pip-audit/OSV) with `psutil` tree kill on timeout.
   - **Acceptance:** Unit/integration tests cover CRLF/Unicode paths, renames, binary/generated skips, and orphan-free scanner timeout cleanup.
3. **Validation, Fingerprints & CLI End-to-End (`validation/`, `core/`, `adapters/cli.py`):**
   - Implement finding validation, deterministic-first deduplication, stable SHA-256 fingerprints (`>=90%` coverage on `fingerprint`, `validation`), `ReviewOrchestrator` / pipeline for arm A1, and `reflexiguard review owner/repo#N`.
   - **Acceptance:** End-to-end test reviews a real PR (or recorded fixture + real smoke), second run hits cache, deadlines enforced, and `ship.py` self-review A1 passes.
