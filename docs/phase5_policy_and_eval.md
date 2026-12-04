# ReflexiGuard V2 — Phase 5: Learned Cost-Aware VOI Escalation Policy & Offline Replay

> Implements ADR-007 and Binding Decisions D3, D4, D9, D11 on branch `v2/dev`. Runtime inference uses pure-Python math and JSON parameters (`src/reflexiguard/policy/params.json`) with zero `numpy` or `scikit-learn` runtime imports.

---

## 1. Architecture & Components

| Component | Path | Responsibility |
| --- | --- | --- |
| Policy Configuration | [settings.py](../src/reflexiguard/config/settings.py) | `PolicySettings` (`mode="auto"`, `lambda_shadow_price=0.04`, `cold_start_min_samples=200`, `max_review_depth="A3"`, uncertainty band `[0.35, 0.65]`) |
| Feature Extractor | [features.py](../src/reflexiguard/policy/features.py) | Versioned 19-feature schema (`FEATURE_SCHEMA_VERSION = "v1"`), deterministic zero-execution unit/PR extraction with secret redaction & explicit `missing_fields` tracking |
| Hard-Rule Guardrails | [hardrules.py](../src/reflexiguard/policy/hardrules.py) | Authoritative min/max arm bounds & mandatory `A4_ESCALATE` triggers that learned models cannot override |
| Estimators & Artifact Loader | [estimators.py](../src/reflexiguard/policy/estimators.py) | `PolicyArtifact` validation, safe `COLD_START` / `INVALID_FALLBACK` recovery, Beta detection priors, calibrated defect probability, severity, and wall+RAM cost estimation |
| VOI Router | [voi.py](../src/reflexiguard/policy/voi.py) | Incremental VOI escalation chain (`A0 -> A1 -> A2 -> A3` & `A4_ESCALATE`), building full `DecisionRecord`s and human-readable rationales |
| Offline Learner | [learn.py](../src/reflexiguard/policy/learn.py) | Pure-Python L2 logistic regression, Platt scaling (`a, b`), conjugate Beta posteriors, ECE / Brier / log-loss calibration, enforcing `< cold_start_min_samples` cold-start guard |
| Orchestrator Stage | [policy_stage.py](../src/reflexiguard/core/policy_stage.py), [orchestrator.py](../src/reflexiguard/core/orchestrator.py) | Single-probe Ollama readiness + `ResourceManager` admission check, unit routing for `--depth auto`, sequential A2/A3 execution, SQLite `decisions` persistence |
| Human Escalation | [publisher.py](../src/reflexiguard/github/publisher.py), [client.py](../src/reflexiguard/github/client.py) | PR summary `### Human Escalation Required` & `### Policy Decisions` sections, plus `needs-human-review` label and fallback reviewer requests when `not dry_run` |
| Offline Replay | [policy_eval.py](../benchmarks/policy_eval.py) | Deterministic offline comparison of `always_a1`, `always_a2`, `always_a3`, `fixed_threshold`, `learned_voi`, and `oracle` strictly on `dev`/`val` (`sealed_test` blocked) |
| CLI Adapter | [cli.py](../src/reflexiguard/adapters/cli.py) | `reflexiguard policy {status,validate,train,replay,decisions}` and `review` / `self-review --depth auto` |

---

## 2. Value-of-Information (VOI) Formulation & Units

For a transition from current arm $c$ to deeper candidate arm $c'$ within hard-rule bounds $[a_{\min}, a_{\max}]$:

$$\mathrm{VOI}(c \to c' \mid x) = P(\text{defect} \mid x) \cdot \mathbb{E}[\text{severity} \mid x] \cdot \Delta_{\text{det}}(c \to c') - \lambda \cdot \Delta\text{Cost}(c \to c' \mid x)$$

- **$P(\text{defect} \mid x) \in (0, 1)$:** Calibrated defect probability from pure-Python logistic regression + Platt scaling (`COLD_START` uses conservative linear priors + Platt weights until $\ge 200$ labeled units are observed).
- **$\mathbb{E}[\text{severity} \mid x] > 0$:** Severity-weighted unit impact mapped to `SEVERITY_WEIGHTS` (`CRITICAL=10.0`, `HIGH=5.0`, `MEDIUM=2.0`, `LOW=0.7`, `INFO=0.2`).
- **$\Delta_{\text{det}}(c \to c') \in [0, 1]$:** Expected incremental detection gain derived from smoothed Beta-Binomial posterior means $\alpha / (\alpha + \beta)$ per arm (`A0 < A1 < A2 < A3 < A4`).
- **$\Delta\text{Cost}(c \to c' \mid x)$ (effective seconds):** Marginal wall-clock estimate (from `LLMTimeEstimator` / SQLite `model_perf` telemetry plus cold-load term) + configured memory-pressure penalty (`budget.memory_pressure_penalty_per_gib` when free RAM drops below `ram_low_gib`).
- **$\lambda$ (`policy.lambda_shadow_price`, default `0.04` utility units / effective sec):** Configurable compute shadow price balancing defect coverage against laptop latency and RAM contention. Escalation proceeds sequentially along allowed steps while $\mathrm{VOI} > 0$.

---

## 3. Authoritative Hard-Rule Guardrails (`hardrules.py`)

Hard rules establish `[min_arm, max_arm]` and mandatory `A4_ESCALATE` flags before VOI selection:

1. **Skip / Bound:** `HR_BINARY_OR_GENERATED` locks binary or generated files to `A0_REUSE`/`A1_STATIC`. `HR_CACHE_REUSE_ELIGIBLE` permits `A0_REUSE` when cached and unflagged.
2. **Minimum Audit Floors:** `HR_SECURITY_SENSITIVE_FLOOR` (`is_security_sensitive_path`, auth/crypto or SQL/exec/deser indicators, or dependency manifest) and `HR_HIGH_COMPLEXITY_FLOOR` (`max_cyclomatic_complexity >= 10` or `changed_lines >= 120`) enforce at least `A2_LIGHT` when feasible.
3. **Resource & Deadline Precedence:** `HR_LLM_UNAVAILABLE`, `HR_RESOURCE_DENIAL_LLM` (`ResourceManager.admission`), and `HR_DEADLINE_EXHAUSTED_A2` / `A3` tighten `max_arm` downward regardless of VOI.
4. **Mandatory `A4_ESCALATE` Conditions:**
   - `HR_CRITICAL_FINDING_A4`: Deterministic `CRITICAL` static finding.
   - `HR_UNSAFE_DEPENDENCY_A4`: Dependency manifest change with unpinned/partial audit.
   - `HR_SECURITY_BLOCKED_A4`: Security-sensitive change when LLM admission/availability/deadline blocks `>= A2_LIGHT`.
   - `HR_UNCERTAIN_HIGH_IMPACT_A4`: Probability inside uncertain band (`[0.35, 0.65]`) with high/critical static findings when `A3_DEEP` is capped out.

---

## 4. Cold-Start Rule (`< 200` Samples) & Parameter Artifact

Per ADR-007 and `PolicySettings.cold_start_min_samples = 200`:
- Training checks `total_n < cold_start_min_samples`. When fewer than `200` sanitized labeled examples are available, `train_policy_from_examples` keeps `policy_status="COLD_START"` (`trained=False`), preserves conservative heuristic weights + prior Beta distributions (`v0-cold-start`), and records honest validation calibration metrics without claiming a fully learned fit.
- On Benchmark v0 permitted splits (`14 dev + 7 val = 21` cases, producing `35` code units), `35 < 200`, so the bundled `src/reflexiguard/policy/params.json` remains explicitly in `COLD_START`.
- Above `>= 200` examples, `train_policy_from_examples` fits standardized L2-regularized logistic regression, 1D Platt calibration, and conjugate Beta posteriors, emitting `policy_status="TRAINED"`.
- Missing, malformed, non-finite, or schema-mismatched artifacts trigger safe `INVALID_FALLBACK` recovery (`ReviewOrchestrator` logs partial reason `policy_artifact_fallback:*` and degrades safely to deterministic `A1` / `A4`).

---

## 5. Offline Replay & Ablations (`dev,val` Only; `sealed_test` Untouched)

Command executed:
```powershell
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy replay --splits dev,val --ablations
```

Permitted dataset scope: `21` PR cases / `35` units (`dev` + `val` ONLY; `sealed_test` blocked by `SealedTestAccessError`). Note: counterfactual per-arm detections on replay units are synthesized from recorded benchmark expectations rather than live re-execution across all arms.

### 5.1 Strategy Comparison (`lambda = 0.04`, simulated available RAM `6.0 GiB`, policy `v0-cold-start`)

| Strategy | Oracle | Sev Recall | Precision | FPR | Compute (s) | P50 (s) | P95 (s) | Cost / Defect | Arms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `always_a1` | False | 0.317 | 1.000 | 0.000 | 43.8 | 1.24 | 1.30 | 14.60 | `A1:35` |
| `always_a2` | False | 0.937 | 1.000 | 0.000 | 525.0 | 15.00 | 15.00 | 40.38 | `A2:35` |
| `always_a3` | False | 1.000 | 0.609 | 0.429 | 1575.0 | 45.00 | 45.00 | 112.50 | `A3:35` |
| `fixed_threshold` | False | 0.696 | 1.000 | 0.000 | 310.0 | 1.28 | 45.00 | 38.74 | `A1:20, A2:13, A3:2` |
| `learned_voi` | False | 0.696 | 1.000 | 0.000 | 250.0 | 1.28 | 15.00 | 31.25 | `A1:20, A2:15` |
| `oracle` | True | 1.000 | 1.000 | 0.000 | 225.0 | 1.26 | 15.00 | 16.07 | `A1:24, A2:10, A3:1` |

Calibration metrics over the 35 `dev+val` cold-start probability predictions: `ECE = 0.1151`, `Brier = 0.2021`, `Log-Loss = 0.5946`, `Accuracy = 0.6857`.

### 5.2 Shadow Price & Constrained RAM Ablations

| Ablation | `lambda` | Avail RAM | Arm Distribution | Sev Recall | Compute (s) | Resource Denial Rate | Escalation Rate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `low_shadow_0.01_ram_6G` | `0.01` | `6.0 GiB` | `A1:20, A2:2, A3:13` | `0.7595` | `639.96` | `0.0` | `0.0` |
| `default_shadow_0.04_ram_6G` | `0.04` | `6.0 GiB` | `A1:20, A2:15` | `0.6962` | `249.96` | `0.0` | `0.0` |
| `high_shadow_0.25_ram_6G` | `0.25` | `6.0 GiB` | `A1:20, A2:15` | `0.6962` | `249.96` | `0.0` | `0.0` |
| `constrained_ram_1.2G` | `0.04` | `1.2 GiB` | `A1:20, A4:15` | `0.7595` | `28.71` | `1.0` | `0.4286` |

### 5.3 Honest Observations & Limitations
- **Cold-start status:** Because `35 < 200`, `learned_voi` currently evaluates `COLD_START` priors + deterministic security/complexity floors. That lowers total replay compute by `52.4%` vs `always_a2` (`250.0s` vs `525.0s`) and improves cost/defect over `fixed_threshold` (`31.25` vs `38.74`), while still reaching `0.696` severity-weighted recall vs `always_a2` (`0.937`) because clean-looking non-security defective units remain at `A1` under conservative cold-start priors.
- **Shadow-price sensitivity under security floors:** Under `0.04` and `0.25`, the 15 security-flagged units remain pinned to `A2` by `HR_SECURITY_SENSITIVE_FLOOR` while clean units already have negative VOI at `0.04`, yielding identical distributions at `0.04` vs `0.25`; lowering `lambda` to `0.01` unlocks `A3` on 13 units (`Sev Recall = 0.7595`, compute `639.96s`).
- **Low-RAM safety:** At `1.2 GiB` available RAM, `ResourceManager` admission denies all LLM calls (`resource_denial_rate = 1.0`) and hard rules route the 15 security-flagged units to `A4_ESCALATE` (`escalation_rate = 0.4286`) while keeping total compute under `29s`.
- **Sample-size boundary:** Real empirical validation of `TRAINED` weights vs `COLD_START` requires accumulating `>= 200` historical review outcomes and running the final Phase 7 evaluation on `sealed_test` (untouched here).

---

## 6. CLI Commands Added

```powershell
# Inspect active policy config, artifact status, and cold-start gate
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy status --json

# Validate a policy JSON artifact schema and finite numbers
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy validate --json

# Fit L2 logistic + Platt + Beta posteriors on non-sealed splits (stays COLD_START if < 200)
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy train --splits dev --out reports\policy_dev.json

# Run offline strategy comparison + ablations (sealed_test blocked)
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy replay --splits dev,val --ablations

# List persisted DecisionRecords from SQLite store
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy decisions --limit 20

# Run local self-review or PR review using Phase 5 VOI routing (--depth auto)
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli self-review --depth auto --no-fail-on-high --json
```
