# ReflexiGuard V2 — Standing Orders (Handoff Copy)

> Canonical source: [docs/STANDING_ORDERS.md](../STANDING_ORDERS.md). Keep both synchronized before finishing a phase.

## Mission, Principle & USP
- **Mission:** Resource-aware, incremental, hybrid AI GitHub PR reviewer running on an ordinary CPU-only Windows laptop with local Ollama models.
- **Principle:** Use the least computationally expensive method capable of producing a reliable result. Priorities: correctness, reliability, security, maintainability, speed.
- **USP (exact):** *"A learned, cost-aware escalation policy that decides, per pull request and per hunk-group, how much review compute it deserves, and escalates to deeper review only when the expected benefit exceeds its cost."*
- **Empirical discipline:** Never claim "novel"/"first" without a literature check. Every architectural change requires an ADR (`docs/adr/`); every performance claim requires a reproducible benchmark. Report negative results honestly.

## Binding Decisions (D1–D11 + ADRs)
- **D1 (amended by ADR-002):** Build V2 on branch `v2/dev` in `omkark0117/FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM`. Keep `C:\Users\DELL\ReflexiCode-Guard` untouched as read-only V1 reference (no `v1-baseline` tag, no `legacy/` copy). Port wanted V1 tests into `tests/` as phases progress. Never delete a test just to go green without an ADR.
- **D2:** Canonical package `src/reflexiguard/`, CLI command `reflexiguard`.
- **D3:** Router = deterministic hard-rule guardrails (never overridden) + learned VOI policy (`A0..A4`) above them.
- **D4:** Cost = wall-clock seconds + configurable memory-pressure and (hosted only) dollar penalties.
- **D5:** "Test generation" = test SUGGESTIONS in comments only. Never import, build, install, or execute PR code or generated tests on host.
- **D6:** Python full; JS/TS [V1.1]; others hunk-level. Pip-friendly scanners: Ruff, Bandit, detect-secrets, Radon, pip-audit (`--no-deps --disable-pip`) / OSV. No mypy/pylint in the review path.
- **D7:** Local service, CLI first; webhook + dev forwarder in [V1.1] (HTTP 202 within 2 s).
- **D8:** Pre-quantized Ollama tags only; never modify system-wide env vars (`OLLAMA_*` docs only).
- **D9:** Human escalation = `needs-human-review` label + CODEOWNERS/configured review request + summary comment with reasons.
- **D10:** Read-only FastAPI dashboard [V1.1].
- **D11:** Python 3.11+ (3.12+ preferred). Runtime deps stay small (`httpx`, `pydantic`, `pydantic-settings`, `typer`, `fastapi`, `uvicorn`, `psutil`, `tree-sitter`). `numpy` / `scikit-learn` are DEV-ONLY; runtime policy inference is pure Python from `policy/params.json`. Every new dependency needs a cost/benefit note.

## Non-Negotiable Architecture & Runtime Rules
- **Single sources of truth:** One package (`src/reflexiguard/`), one config (`reflexiguard.toml` + `REFLEXIGUARD_*`), one `TimeoutProfile` (`config/timeouts.py`), one `LLMProvider`, one `ReviewOrchestrator`, one pipeline.
- **Dependency direction:** `adapters -> core -> {policy, llm, analysis, github, cache, retrieval, validation, resources, obs, config}`. No cycles.
- **Deadlines & Hardware (ADR-001):** Single monotonic `Deadline` per review; never raise timeouts to hide slowness; cancel HTTP streams and kill scanner process trees via `psutil`. Local Ollama slot = `1`; detect GPU only via `/api/ps` (`size_vram > 0`); use free RAM (not total RAM) for admission.
- **Status & Validation:** Status is explicit (`COMPLETE | PARTIAL | FAILED`). Never mark partial reviews complete. Delimit untrusted PR/doc text; validate every finding (file/line/verbatim evidence) before publishing idempotently via SHA-256 fingerprint. Never log secrets.
- **Windows:** PowerShell, CRLF-normalized hashing, `pathlib`, spawn multiprocessing only.

## Workflow & Push Gate
- **No un-gated pushes:** Only `scripts/ship.py` pushes (and requires explicit user approval before committing/pushing). Never `--no-verify`, never force-push, never push to `main`. Target = `v2/dev`.
- **Gate:** Clean branch, `ruff format --check`, `ruff check`, `mypy` (`core/`, `cache/`, `validation/`, `policy/`), unit+integration tests (`pytest -q --tb=short`), coverage >=80% (>=90% on deadline/cache/fingerprint/validation), secret scan, `pip-audit`, replay smoke, binary/size check, Conventional Commit, ADR check, handoff refresh.
- **Continuity:** Refresh `docs/handoff/{STATE,NEXT,DECISIONS}.md` after every task and before every push. Never claim unrun tests or skipped checks as passing.
