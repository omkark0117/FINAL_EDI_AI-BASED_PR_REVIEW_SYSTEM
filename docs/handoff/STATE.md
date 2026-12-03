# ReflexiGuard V2 — Project State

## Current Phase & Status
- **Phase:** Phase 1 — Architecture, Contracts, Benchmark v0, Push Gate (Implementation Complete, awaiting Phase 1 sign-off)
- **Active Branch:** `v2/dev` (branched from `main` @ `68c62e8`; `main` untouched; nothing pushed)
- **V1 Reference:** `C:\Users\DELL\ReflexiCode-Guard` untouched at `70e9db4` (read-only external reference per ADR-002)

## Completed
- **Phase 0:**
  - Read-only V1 audit & parity matrix (`docs/baselines/v1_audit.md`)
  - Ollama GPU probe (`docs/baselines/p0_gpu_probe_3b.json`): `size_vram=0` (`100% CPU`), load RAM drop `2.02 GiB`, runner RSS `2.06 GiB`
  - Ollama cold/warm benchmark (`docs/baselines/p0_ollama_bench.json`, `n=20` measured/cell): `num_thread=8` winner, `num_ctx=4096` default, warm RSS peak `3,737 MiB` (`1.10 GiB` min free RAM), sustained thermal throttling documented
  - `ADR-001` hardware envelope & calibrated defaults
- **Phase 1:**
  - `ADR-002`, `ADR-003`, `ADR-004`, `ADR-005` + `docs/STANDING_ORDERS.md` + `docs/architecture.md`
  - `pyproject.toml`, `.gitignore`, `reflexiguard.toml.example`, and 12-module `src/reflexiguard/` skeleton
  - Frozen Pydantic v2 contracts (`core/models.py`), errors (`core/errors.py`), `TimeoutProfile` (`config/timeouts.py`), `Settings` (`config/settings.py`)
  - Benchmark v0 (`benchmarks/dataset/case_001..case_035`, `35` cases, stratified 40/20/40 split `14 dev / 7 val / 14 sealed_test`, `benchmarks/manifest.json` + `benchmarks/replay.py`)
  - `scripts/make_handoff.py`, `scripts/ship.py` (dry-run by default), `.git/hooks/pre-push`, Phase 1 unit tests

## Environment Facts
- OS: Windows 11 (`i5-1334U`, 10 cores / 12 threads, 15.69 GiB RAM, idle free RAM `3.60–4.27 GiB`)
- Base Python: `3.13.13` (`C:\Users\DELL\miniconda3\python.exe`, untouched)
- Project `.venv`: `Python 3.13.13` (`.\.venv\Scripts\python.exe`) with `reflexiguard[dev]` (`ruff`, `mypy`, `pytest-cov`, `detect-secrets`, `pip-audit`)
- Ollama: `0.40.19` (`qwen2.5-coder:3b`, `qwen2.5-coder:7b`)

## Known Issues & Open Decisions
- Commit & push to `origin/v2/dev` requires explicit user approval after reviewing the verified Phase 1 dry-run gate output.

## Deterministic Repo Snapshot
<!-- AUTO-GENERATED:START -->
- **Branch / HEAD:** `v2/dev` @ `68c62e8`
- **ADRs Recorded:** 5
- **Python Modules in `src/`:** 59
- **Recent Commits:**
```text
68c62e8 Update README.md
1b6c4c9 Initial commit
```
- **Working Tree (`git status -sb`):**
```text
## v2/dev
?? .gitignore
?? .secrets.baseline
?? benchmarks/
?? docs/
?? pyproject.toml
?? reflexiguard.toml.example
?? scripts/
?? src/
?? tests/
```
<!-- AUTO-GENERATED:END -->
