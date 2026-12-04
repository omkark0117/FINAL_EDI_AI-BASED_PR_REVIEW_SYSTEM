# ReflexiGuard V2 — Decisions & ADR Index

## Binding Decisions Summary (D1–D11)
- **D1 (amended by ADR-002):** Build V2 on `v2/dev` in `FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM`; keep `C:\Users\DELL\ReflexiCode-Guard` untouched as external read-only V1 reference (no `v1-baseline` tag, no `legacy/`).
- **D2:** Package `src/reflexiguard/`, CLI `reflexiguard`.
- **D3:** Hard-rule guardrails + learned cost-aware VOI policy (`A0..A4`).
- **D4:** Cost = wall-clock seconds + memory-pressure / (hosted) dollar penalties.
- **D5:** Never execute PR code or generated tests on host.
- **D6:** Python full; JS/TS [V1.1]; scanners Ruff, Bandit, detect-secrets, Radon, pip-audit/OSV.
- **D7:** CLI first; local webhook [V1.1] replying HTTP 202 within 2 s.
- **D8:** Pre-quantized Ollama tags only; never mutate system-wide env vars.
- **D9:** Human escalation = `needs-human-review` label + review request + summary comment.
- **D10:** Read-only FastAPI dashboard [V1.1].
- **D11:** Minimal runtime deps; `numpy`/`scikit-learn` dev-only; runtime policy is pure-Python JSON.

## Architecture Decision Records (`docs/adr/`)

| ADR | Status | Date | Summary |
| :--- | :--- | :--- | :--- |
| [ADR-001-hardware-envelope.md](../adr/ADR-001-hardware-envelope.md) | Accepted | 2026-12-03 | ADR-001: Hardware Envelope, Ollama Baseline, Default TimeoutProfile, and Resource Watermarks |
| [ADR-002-external-v1-reference.md](../adr/ADR-002-external-v1-reference.md) | Accepted | 2026-12-03 | ADR-002: External Read-Only V1 Reference Strategy (Amending D1) |
| [ADR-003-architecture-and-contracts.md](../adr/ADR-003-architecture-and-contracts.md) | Accepted | 2026-12-03 | ADR-003: Single-Package Layout, Frozen Data Contracts, and Central Configuration |
| [ADR-004-benchmark-v0-and-replay.md](../adr/ADR-004-benchmark-v0-and-replay.md) | Accepted | 2026-12-03 | ADR-004: Benchmark Dataset v0, Deterministic Split Isolation, and Replay Harness |
| [ADR-005-dependencies-and-push-gate.md](../adr/ADR-005-dependencies-and-push-gate.md) | Accepted | 2026-12-03 | ADR-005: Dependency Inventory and Manual-Approval Push Gate (`scripts/ship.py`) |
| [ADR-006-local-llm-and-a2-a3-pipeline.md](../adr/ADR-006-local-llm-and-a2-a3-pipeline.md) | Accepted | 2026-12-04 | ADR-006: Local Ollama LLM Provider, Context Retrieval, and A2/A3 Arms |
| [ADR-007-cost-aware-voi-policy.md](../adr/ADR-007-cost-aware-voi-policy.md) | Accepted | 2026-12-04 | ADR-007: Learned Cost-Aware VOI Escalation Policy (`policy/`) |
| [ADR-008-webhook-escalation-and-dashboard.md](../adr/ADR-008-webhook-escalation-and-dashboard.md) | Accepted | 2026-12-04 | ADR-008: Local GitHub Webhook Intake, Persistent Deduplication, and Read-Only Dashboard |
