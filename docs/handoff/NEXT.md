# ReflexiGuard V2 — Next Steps & Phase Handoff

## Completed Milestones
- **Phase 0:** Hardware & Ollama CPU baseline (`qwen2.5-coder:3b`, `num_ctx=4096`, `num_thread=8`) and external read-only V1 audit (`ADR-001`, `ADR-002`).
- **Phase 1:** Core architecture, strict Pydantic contracts, TOML/env config, benchmark v0 dataset + manifest verification (`ADR-003`, `ADR-004`, `ADR-005`).
- **Phase 2 & 2.1:** Shared monotonic `Deadline`, `ResourceManager`, `PriorityTaskScheduler` (single LLM slot, bounded queue), structured telemetry (`obs/`), and hardened SQLite WAL/FTS5 store.
- **Phase 3:** GitHub API client/diff/idempotent publisher (dry-run default), incremental file security & `SafeWorkdir`, Tree-sitter AST unit parsing & `SymbolIndex`, Ruff/Bandit/detect-secrets/Radon/non-executing `pip-audit` scanners, validation/fingerprinting/deduplication, deterministic `A0`/`A1` orchestration, and Typer CLI (`1ec7f75`).
- **Phase 4:** Local-only `OllamaProvider` (`localhost`/`127.0.0.1`/`::1` only), `LLMTimeEstimator`, versioned sandboxed prompts with secret stripping, strict JSON parser + 1-shot repair + grounding validation, `CodeContextRetriever` & SQLite FTS5 `RepoDocsRetriever`, `A2`/`A3` execution stage (including comment-only test suggestions) integrated into the single `ReviewOrchestrator`, `benchmarks/model_bench.py`, and CLI (`ollama`, `benchmark models`, `--depth A0|A1|A2|A3`) (`ADR-006`, `docs/phase4_llm_and_retrieval.md`, `60006f7`).
- **Phase 5:** Cost-aware VOI escalation policy (`policy/{features,hardrules,estimators,voi,learn,params.json}`), zero `numpy`/`scikit-learn` runtime inference, `<200` cold-start guardrails, `core/policy_stage.py`, `ReviewOrchestrator` & `ReviewPublisher` `A4_ESCALATE` human escalation integration, `benchmarks/policy_eval.py` offline replay/ablations on `dev`/`val`, and CLI `policy` subcommands + `--depth auto` (`ADR-007`, `docs/phase5_policy_and_eval.md`, `39e34ba`).
- **Phase 6:** FastAPI GitHub webhook integration (`POST /webhooks/github`, HMAC-SHA256, `SCHEMA_VERSION = 2` `webhook_deliveries` deduplication & crash recovery, bounded async scheduling, stale-SHA cancellation), human escalation attempt/success accounting, read-only XSS-escaped HTML dashboard (`/dashboard`, `/dashboard/reviews/{run_id}`, `/dashboard/policy`, `/dashboard/health`), and `reflexiguard serve` CLI (`ADR-008`, `docs/phase6_webhook_and_dashboard.md`, `f8f52bf`).
- **Phase 7:** Final security/reliability/integration hardening (`tests/test_phase7_reliability_security.py`), Objective D policy evaluation extensions (`benchmarks/policy_eval.py` on `dev`/`val` only with bootstrap 95% CIs & per-severity/RAM metrics), live local Ollama hardware validation (`qwen2.5-coder:3b`), and release/viva documentation (`README.md`, `VIVA.md`, `docs/phase7_final_evaluation.md`, `0ae4189`).
- **Post-Phase 7 Hardening Fix (Working Tree):**
  - Fixed `validation/dedupe.py` best-match attribution & cross-defect merge guard, plus UTF-8 BOM handling across `SafeWorkdir.write_file`, `StaticAnalysisPipeline`, and `validation/fingerprint.py:normalize_evidence` (preventing both `radon_file_parse_error` and stale BOM-cached `BANDIT:B403` evidence drops) following real GitHub PR #1 testing (`maham04n-cyb/codealpha_Secure-Coding-Review`).
  - Fixed A2/A3 LLM scheduler bounded producer-consumer backpressure (`resources/scheduler.py`, `core/llm_stage.py`) so PRs exceeding `llm_queue_maxsize=4` stream all eligible units sequentially/boundedly without dropping units #5+, while preserving queue cap, priority order, RAM admission, deadline, duplicate prevention, and cancellation cleanup; documented conservative Bandit `LOW` subprocess hygiene policy (`B404`/`B603`/`B607`) vs confirmed `HIGH`/`CRITICAL` detections following PR #3 clean-code evaluation.

## Current Status & Boundaries
- Active branch: `v2/dev` @ `0ae4189` with uncommitted dedupe + BOM fixes pending user review (do not commit or push without explicit approval).
- Do **not** merge into `main`. Do **not** modify `C:\Users\DELL\ReflexiCode-Guard` (external V1 reference).
- `benchmarks/dataset` `sealed_test` split remains untouched and isolated.

## Next Authorized Work
- **Commit / Push Bug Fixes (Only After User Approval):**
  - Run `.\.venv\Scripts\python.exe scripts\ship.py --phase 7 --message "fix(validation): prevent greedy security dedupe misattribution and strip UTF-8 BOM for radon" --confirm-commit --confirm-push` once explicitly approved.
- **Post-Release / V1.1 Operational Milestones:**
  - Collect `>= 200` sanitized historical review outcomes to graduate `params.json` from `COLD_START` to `TRAINED`.
  - When separately authorized, perform live GitHub PR webhook verification using `$env:GITHUB_TOKEN` + `$env:GITHUB_WEBHOOK_SECRET` via `smee.io` or `ngrok`.

## Standing Verification Checklist
- Run `.\.venv\Scripts\python.exe scripts\ship.py --phase 7 --message "feat(phase7): ..."` before requesting commit approval.
- Keep `mypy --strict` green on `core`, `cache`, `validation`, `policy`, zero `ResourceWarning`s, and zero unbaselined `detect-secrets` hits.
