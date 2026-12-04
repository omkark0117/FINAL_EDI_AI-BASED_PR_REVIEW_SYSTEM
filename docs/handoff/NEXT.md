# ReflexiGuard V2 — Next Steps & Phase Handoff

## Completed Milestones
- **Phase 0:** Hardware & Ollama CPU baseline (`qwen2.5-coder:3b`, `num_ctx=4096`, `num_thread=8`) and external read-only V1 audit (`ADR-001`, `ADR-002`).
- **Phase 1:** Core architecture, strict Pydantic contracts, TOML/env config, benchmark v0 dataset + manifest verification (`ADR-003`, `ADR-004`, `ADR-005`).
- **Phase 2 & 2.1:** Shared monotonic `Deadline`, `ResourceManager`, `PriorityTaskScheduler` (single LLM slot, bounded queue), structured telemetry (`obs/`), and hardened SQLite WAL/FTS5 store.
- **Phase 3:** GitHub API client/diff/idempotent publisher (dry-run default), incremental file security & `SafeWorkdir`, Tree-sitter AST unit parsing & `SymbolIndex`, Ruff/Bandit/detect-secrets/Radon/non-executing `pip-audit` scanners, validation/fingerprinting/deduplication, deterministic `A0`/`A1` orchestration, and Typer CLI.
- **Phase 4:** Local-only `OllamaProvider` (`localhost`/`127.0.0.1`/`::1` only), `LLMTimeEstimator`, versioned sandboxed prompts with secret stripping, strict JSON parser + 1-shot repair + grounding validation, `CodeContextRetriever` & SQLite FTS5 `RepoDocsRetriever`, `A2`/`A3` execution stage (including comment-only test suggestions) integrated into the single `ReviewOrchestrator`, `benchmarks/model_bench.py`, and CLI (`ollama`, `benchmark models`, `--depth A0|A1|A2|A3`) (`ADR-006`, `docs/phase4_llm_and_retrieval.md`).

## Current Status & Boundaries
- Active branch: `v2/dev` (Phase 4 changes verified locally; commit/push awaits explicit user approval).
- Do **not** merge into `main`. Do **not** modify `C:\Users\DELL\ReflexiCode-Guard` (external V1 reference).
- `benchmarks/dataset` `sealed_test` split remains untouched and isolated from tuning/model benchmarking.

## Next Authorized Work
- **Phase 5 (Not Yet Started — Await Explicit User Approval):**
  - Implement `policy/` (`hardrules.py`, `features.py`, `estimators.py`, `voi.py`, `learn.py`) for deterministic hard-rule overrides + cost-aware VOI (`A0..A4`) escalation policy using `dev`/`val` data only.
  - Integrate policy routing (`Arm.A4_ESCALATE` + VOI decisions) cleanly into `ReviewOrchestrator` while preserving `DecisionRecord` observability.

## Standing Verification Checklist
- Run `.\.venv\Scripts\python.exe scripts\ship.py --phase 4` (or latest phase) before requesting commit approval.
- Keep `mypy --strict` green on `core`, `cache`, `validation`, `policy`, zero `ResourceWarning`s, and zero unbaselined `detect-secrets` hits.
