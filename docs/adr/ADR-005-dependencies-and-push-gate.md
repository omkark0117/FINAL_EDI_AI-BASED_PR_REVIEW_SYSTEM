# ADR-005: Dependency Inventory and Manual-Approval Push Gate (`scripts/ship.py`)

- **Status:** Accepted
- **Date:** 2026-12-03
- **Phase:** Phase 1

## Context
Binding Decision D11 requires keeping runtime dependencies minimal and documenting a cost/benefit note for every dependency, while `scripts/ship.py` must enforce the quality/security push gate without pushing automatically without user authorization.

## Decision
1. **Runtime vs. Dev-Only Dependency Split (with Cost/Benefit Notes):**
   - **Runtime (Core):**
     - `httpx`: Async HTTP client with stream cancellation and HTTP/2 support for Ollama & GitHub APIs (replaces blocking `requests`).
     - `pydantic` + `pydantic-settings`: Immutable v2 data contracts, JSON schema validation, and fail-fast TOML/env config loading.
     - `psutil`: Cross-platform Windows process-tree termination and live RAM/CPU/RSS admission telemetry.
     - `typer`: Ergonomic type-annotated CLI adapter (`reflexiguard`) with minimal boilerplate.
     - `tree-sitter` + `tree-sitter-python`: Fast, zero-execution incremental AST unit mapping (hunk-to-function).
     - `fastapi` + `uvicorn` ([V1.1] adapters, declared in optional `[web]` or core per D11): Thin local webhook and read-only dashboard server.
   - **Dev / Gate / Training Only (never required for runtime policy inference):**
     - `numpy`, `scikit-learn`: Offline counterfactual logistic regression & calibration (`policy/learn.py`); exported to pure-Python JSON (`policy/params.json`).
     - `pytest`, `pytest-cov`, `respx`: Unit/integration testing, coverage thresholds, and `httpx` mocking.
     - `ruff`, `mypy`, `detect-secrets`, `pip-audit`: Static formatting/linting, strict type checking on core/cache/validation/policy, secret scanning, and dependency CVE auditing.
   - **Scanners (Phase 3):** `bandit` (installed), `ruff` (dev+scanner), `detect-secrets` (gate+scanner), `radon` (Phase 3), `pip-audit` (gate+scanner).
2. **Manual-Approval Push Gate (`scripts/ship.py`):**
   - Default mode (`python scripts/ship.py`) runs all gate checks and prints a commit/push readiness summary **without** committing or pushing (`--dry-run` behavior by default).
   - Committing/pushing requires explicit `--execute --confirm-commit --confirm-push` (or interactive approval) and refuses `main`, dirty bypasses, `--no-verify`, or force-pushes.
   - `.git/hooks/pre-push` enforces the same gate for manual `git push` (skipped only when `REFLEXIGUARD_SHIP_VERIFIED=1` is set by `ship.py` in the same verified run).

## Consequences
- No silent dependency bloat; no accidental commits or pushes to GitHub without explicit human approval.
- Gates requiring missing dev tools (`ruff`, `mypy`, `pytest-cov`, `detect-secrets`, `pip-audit`) fail explicitly (never silently skipped) until installed in the project environment.
