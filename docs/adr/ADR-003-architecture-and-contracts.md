# ADR-003: Single-Package Layout, Frozen Data Contracts, and Central Configuration

- **Status:** Accepted
- **Date:** 2026-12-03
- **Phase:** Phase 1
- **Consistent With:** ADR-001, ADR-002

## Context
V1 suffered from three overlapping orchestration layers, three model hierarchies (`src/github/models.py`, `src/shared/models.py`, `src/llm/schemas.py`), and scattered timeout/budget constants with conflicting defaults.

## Decision
1. **Single Package Layout (`src/reflexiguard/`):** Enforce the 12-module layout (`config`, `core`, `resources`, `github`, `analysis`, `cache`, `llm`, `policy`, `retrieval`, `validation`, `obs`, `adapters`) with strict one-way dependencies (`adapters -> core -> domain/infra`).
2. **Frozen Pydantic v2 Contracts (`core/models.py`):** Define `Settings`, `PRContext`, `ChangedUnit`, `ScanResult`, `Finding`, `DecisionRecord`, `LLMRequest`, `LLMResult`, `StageResult`, and `ReviewResult` as immutable (`frozen=True`, `extra="forbid"`) Pydantic v2 models before implementing Phase 2+ logic.
3. **Single Config & Timeout Profile (`config/settings.py`, `config/timeouts.py`):** Use `pydantic-settings` loading `reflexiguard.toml` overridden by `REFLEXIGUARD_*` environment variables, failing fast on invalid values. All timeouts live exclusively in `TimeoutProfile`, initialized with ADR-001's measured defaults.

## Consequences
- All cross-module payloads are validated and immutable, eliminating V1-style adapter drift and race-condition mutations.
- No module outside `config/` may define hardcoded timeouts, model tags, thresholds, or storage paths.
