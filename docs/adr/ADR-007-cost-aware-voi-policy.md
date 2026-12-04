# ADR-007: Learned Cost-Aware VOI Escalation Policy (`policy/`)

- **Status:** Accepted
- **Date:** 2026-12-04
- **Phase:** Phase 5

## Context
Phases 3 and 4 provide deterministic static analysis (`A0`/`A1`) and local CPU-only Ollama review (`A2`/`A3`) under strict `ResourceManager` and `Deadline` constraints. Always running `A2` or `A3` on low-risk code wastes compute on a 15.69 GiB Windows laptop, whereas skipping deep review on complex/security-sensitive changes risks missing defects. Phase 5 introduces the central cost-aware routing policy (`A0..A4`) inside `src/reflexiguard/policy/`.

## Decision
1. **Pure-Python Runtime Policy Inference (D11):**
   - `policy/features.py`, `policy/hardrules.py`, `policy/estimators.py`, and `policy/voi.py` execute strictly in pure Python using frozen Pydantic contracts and versioned JSON parameters (`params.json`). Runtime execution requires zero `numpy` or `scikit-learn` imports.
   - `policy/learn.py` implements deterministic offline L2-regularized logistic regression, Platt scaling calibration, Beta-smoothed per-arm detection rates, and calibration evaluation (`ECE`, `Brier score`, `log loss`).
2. **Explicit Value-of-Information (VOI) Formulation:**
   - Per changed unit $u$, expected incremental benefit of escalating from arm $A_{\text{curr}}$ to $A_{\text{next}}$ is:
     $$\text{Benefit}(u, A_{\text{curr}} \to A_{\text{next}}) = P(\text{defect} \mid x_u) \times E[\text{severity}(u)] \times \max(0, D(A_{\text{next}}) - D(A_{\text{curr}}))$$
     where $E[\text{severity}]$ uses documented risk weights (`CRITICAL=10.0, HIGH=5.0, MEDIUM=2.0, LOW=0.7, INFO=0.2`) and $D(A)$ is the Beta posterior mean $\alpha / (\alpha + \beta)$.
   - Expected compute cost is effective seconds: predicted wall-clock runtime (`LLMTimeEstimator`) plus `memory_pressure_penalty_per_gib` multiplied by any RAM margin shortfall below `ram_low_gib`.
   - Escalation occurs only when $\text{VOI} = \text{Benefit} - \lambda \cdot \Delta \text{Cost} > 0$ (default $\lambda = 0.04$ risk-value/sec) AND all deterministic hard rules, `ResourceManager`, and `Deadline` checks permit the target arm.
3. **Hard-Rule Precedence & Cold-Start Safety:**
   - Deterministic hard rules (`policy/hardrules.py`) override learned predictions for binary/generated files, security-sensitive paths/indicators, critical findings, deadline exhaustion, RAM denial, and `A4` human escalation (`needs-human-review`).
   - Until at least `cold_start_min_samples = 200` trustworthy labeled examples exist, trained artifacts remain explicitly marked `COLD_START` and use conservative documented Beta/feature priors.
   - Corrupt, missing, or schema-mismatched artifacts fall back safely to the cold-start prior without crashing `ReviewOrchestrator`.
4. **Sealed Benchmark Isolation:**
   - Offline training, calibration, and replay evaluation (`benchmarks/policy_eval.py`) operate strictly on `dev` and `val` splits (`allow_sealed_test=False`), preserving `sealed_test` untouched until Phase 7.

## Consequences
- `ReviewOrchestrator` supports explicit manual depths (`A0..A4`) as well as policy-driven per-unit routing (`route_with_policy=True` / `--depth auto`), persisting full `DecisionRecord` telemetry in SQLite and `perf_<run>.json`.
- Phase 6 (production webhook/dashboard hardening) and Phase 7 (final sealed evaluation) remain deferred.
