# ADR-004: Benchmark Dataset v0, Deterministic Split Isolation, and Replay Harness

- **Status:** Accepted
- **Date:** 2026-12-03
- **Phase:** Phase 1

## Context
Model selection (Phase 4) and cost-aware VOI policy learning (Phase 5) require deterministic counterfactual evaluation across review arms without leaking the sealed test split into tuning or training.

## Decision
1. **Dataset v0 (`>=30` seeded synthetic/permissive cases):** Stored under `benchmarks/dataset/<case_id>/` with `meta.json`, `pr.diff`, and `expected.json`, covering vulnerable CWE classes (SQLi, command injection, path traversal, hardcoded secrets, insecure deserialization, weak crypto, SSRF, auth bypass), logic bugs, clean/"looks-risky-but-safe" PRs, adversarial prompt-injection cases, and large multi-file PRs.
2. **Deterministic 40/20/40 Split & Sealed Test Isolation:** `benchmarks/manifest.json` assigns every case deterministically (`seed=42`, stratified by category) to `dev` (40%), `val` (20%), or `sealed_test` (40%) and records SHA-256 content hashes (newline-normalized) per case and overall dataset hash.
3. **Isolation Guardrail:** `benchmarks/replay.py` blocks access to `sealed_test` unless explicitly invoked with `--allow-sealed-test` (reserved strictly for the final Phase 5/7 evaluation report) and validates dataset content hashes before any replay or smoke run.

## Consequences
- Prevents accidental overfitting or data leakage onto the sealed test set during Phases 2–5.
- Guarantees cross-platform hash stability on Windows via LF-normalized hashing.
