# ReflexiGuard V2 — Phase 7 Final Hardening, Evaluation & Release Readiness

> Phase 7 audit, Objective B–G verification records, policy comparison metrics (strictly on permitted `dev`/`val` splits; `sealed_test` untouched), live local CPU-only Ollama telemetry, and release-readiness status on branch `v2/dev`.

---

## 1. Security, Reliability & Integration Audit Summary

All 12 modules under `src/reflexiguard/`, `benchmarks/`, `scripts/`, and `adapters/` were reviewed and exercised under targeted Phase 7 failure-injection tests (`tests/test_phase7_reliability_security.py`):

| Audit Area | Verified Invariant & Outcome |
| --- | --- |
| **Input & Prompt Security** | `sanitize_untrusted_text` neutralizes boundary breakouts (`<<<`/`>>>` -> `< < <` / `> > >`), control characters, and `Authorization: Bearer` / API secret patterns in both `build_a2_request` and `build_a3_deep_request`. |
| **Filesystem / Path Safety** | `validate_relative_repo_path` rejects `..`, `.`, NUL bytes, Windows drive prefixes (`C:\`), UNC paths (`\\server\share`), and absolute paths; `SafeWorkdir` enforces symlink checks before and after writes. |
| **Zero Host Execution (`D5`)** | Orchestrator skips deleted, binary, and oversized PR files before scanner execution; scanners use `shell=False` subprocesses with sanitized env (`_sanitized_env`) and recursive `psutil` child/grandchild process-tree kill on timeout/cancellation (`run_subprocess_bounded`). |
| **LLM Malformed/Truncated Recovery** | Under `done_reason="length"` with broken JSON on both initial and repair passes, `ReviewOrchestrator` sets `ReviewStatus.PARTIAL`, records skipped tasks, and preserves all deterministic A1 `BanditScanner` / `RuffScanner` findings. |
| **Resource & Model Swap Safety** | When `deep_model="qwen2.5-coder:7b"` (`>= 5.30 GiB`) fails host admission (`avail_ram_gib=3.5`), `_select_active_model` safely falls back to `qwen2.5-coder:3b` (`2.65 GiB`) and marks `ReviewStatus.PARTIAL` rather than OOMing. |
| **Loopback & Dashboard Isolation** | `validate_local_ollama_url` rejects non-loopback hosts (`CLOUD_LLM_FORBIDDEN`); GitHub client disables HTTP redirects (`follow_redirects=False`); webhook verifies constant-time HMAC-SHA256 + payload size caps + atomic `webhook_deliveries` dedupe; dashboard restricts all routes to `GET` with `html.escape`. |

---

## 2. Offline Policy Replay Evaluation (`dev + val` Only; `sealed_test` Strictly Untouched)

Extended `benchmarks/policy_eval.py` (`StrategyEvaluation`) to capture compute/PR, per-severity detection breakdown, estimated model RAM consumption (`est_model_ram_gib_sec`), and deterministic case-cluster bootstrap 95% confidence intervals (`n_boot = 1000`, `seed = 42` over the `21` PR clusters).

Executed command:
```powershell
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy replay --splits dev,val --ablations
```

### 2.1 Strategy Comparison (`splits=dev,val`, `21` cases / `35` units, `lambda = 0.04`, `avail_ram = 6.0 GiB`, `v0-cold-start`)

| Strategy | Oracle | Sev Recall (95% Case CI) | Precision | FPR | Total Compute (s) | Compute/PR (s) | P50 / P95 (s) | Cost / Defect | Arms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `always_a1` | False | 0.317 `[0.000, 0.600]` | 1.000 | 0.000 | 43.8 | 2.09 | 1.24 / 1.30 | 14.60 | `A1:35` |
| `always_a2` | False | 0.937 `[0.773, 1.000]` | 1.000 | 0.000 | 525.0 | 25.00 | 15.00 / 15.00 | 40.38 | `A2:35` |
| `always_a3` | False | 1.000 `[1.000, 1.000]` | 0.609 | 0.429 | 1575.0 | 75.00 | 45.00 / 45.00 | 112.50 | `A3:35` |
| `fixed_threshold` | False | 0.696 `[0.417, 0.915]` | 1.000 | 0.000 | 310.0 | 14.76 | 1.28 / 45.00 | 38.74 | `A1:20, A2:13, A3:2` |
| `learned_voi` | False | 0.696 `[0.417, 0.915]` | 1.000 | 0.000 | 250.0 | 11.90 | 1.28 / 15.00 | 31.25 | `A1:20, A2:15` |
| `oracle` | True | 1.000 `[1.000, 1.000]` | 1.000 | 0.000 | 225.0 | 10.71 | 1.26 / 15.00 | 16.07 | `A1:24, A2:10, A3:1` |

### 2.2 Per-Severity Detection & Resource Consumption (`dev + val`)

*(Note: Benchmark v0 `dev+val` contains 0 `low` and 0 `info` defects; their `per_severity_detection` recall is reported as `null` rather than `1.0`.)*

| Strategy | Critical (`n=3`) | High (`n=9`) | Medium (`n=2`) | Low (`n=0`) | Info (`n=0`) | LLM Invocations / Share | LLM Compute (s) | Est. RAM-Seconds (`GiB*s`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `always_a1` | `2/3` (`0.667`) | `1/9` (`0.111`) | `0/2` (`0.000`) | `0/0` (`n/a`) | `0/0` (`n/a`) | `0` (`0.0%`) | `0.0` | `0.00` |
| `always_a2` | `3/3` (`1.000`) | `8/9` (`0.889`) | `2/2` (`1.000`) | `0/0` (`n/a`) | `0/0` (`n/a`) | `35` (`100.0%`) | `525.0` | `1128.75` |
| `always_a3` | `3/3` (`1.000`) | `9/9` (`1.000`) | `2/2` (`1.000`) | `0/0` (`n/a`) | `0/0` (`n/a`) | `35` (`100.0%`) | `1575.0` | `3386.25` |
| `fixed_threshold` | `3/3` (`1.000`) | `5/9` (`0.556`) | `0/2` (`0.000`) | `0/0` (`n/a`) | `0/0` (`n/a`) | `15` (`42.9%`) | `285.0` | `612.75` |
| `learned_voi` | `3/3` (`1.000`) | `5/9` (`0.556`) | `0/2` (`0.000`) | `0/0` (`n/a`) | `0/0` (`n/a`) | `15` (`42.9%`) | `225.0` | `483.75` |
| `oracle` | `3/3` (`1.000`) | `9/9` (`1.000`) | `2/2` (`1.000`) | `0/0` (`n/a`) | `0/0` (`n/a`) | `11` (`31.4%`) | `195.0` | `419.25` |

- **Dev vs. Validation Split Integrity:** Bundled `src/reflexiguard/policy/params.json` (`v0-cold-start`, `trained=False`) uses prior domain weights never fit on `val` or `sealed_test`. `policy train --splits dev` trains strictly on `dev` (`COLD_START` below 200 samples), keeping `val` unseen during training and `sealed_test` isolated.

- **Shadow-Price & Low-RAM Ablations:** Lowering `lambda` to `0.01` increases `learned_voi` severity-weighted recall to `0.7595` (`639.96 s`, `A1:20, A2:2, A3:13`), while `1.2 GiB` constrained RAM forces `resource_denial_rate = 1.0`, routes `15` security-flagged units to `A4_ESCALATE` (`escalation_rate = 0.4286`), and bounds compute at `28.71 s`.
- **Statistical Caveat:** Cold-start sample count (`35 < 200`) leaves bundled policy parameters in `COLD_START` (`ECE = 0.1151`, `Brier = 0.2021`, `Log-Loss = 0.5946`). Overlapping bootstrap confidence intervals reflect limited benchmark v0 statistical power.

---

## 3. Live Local Ollama Hardware Validation (`i5-1334U`, CPU-Only / Unified RAM)

Verified directly against local Ollama (`http://localhost:11434`, installed models `qwen2.5-coder:3b`, `qwen2.5-coder:7b`, `qwen2.5-coder:latest`):

1. **`pytest -v -W error::ResourceWarning -m real_model`:** `1 passed` in `10.41 s` (0 `ResourceWarning`s).
2. **`reflexiguard benchmark models --split dev --arm both --max-cases 2`:**
   - `case_001` `A2` (`cold_load=True`): cold load `4.4727 s`, total wall time `25.02 s`, `379` prompt tok (`210.3 tok/s`), `138` gen tok (`11.39 tok/s`), `JSON Valid = True`, `Grounded/Dropped = 1/0` (`100%` finding grounding rate).
   - Under active host desktop load (`min_available_ram_gib = 0.2402 GiB`, `peak_rss_gib = 4.0076 GiB`), the remaining `3` runs (`case_002` `A2`, `case_001`/`case_002` `A3`) were cleanly denied by `ResourceManager` (`RAM_CRITICAL_FOR_LLM`) rather than inducing OS swap thrashing.
3. **Live Residency & Dashboard Health Probe (`/api/ps` + `GET /dashboard/health`):**
   - `/api/ps` confirmed single resident model `qwen2.5-coder:3b` (`size = size_vram = 2,163,558,317 bytes`, `context_length = 4096`, `runner = llamacpp`).
   - FastAPI `TestClient` `GET /dashboard/health` returned HTTP `200` showing `qwen2.5-coder:3b` live health status and host telemetry.

---

## 4. Live vs. Mocked Verification Boundary

| Subsystem | Phase 7 Mode | Notes |
| --- | --- | --- |
| **Local Ollama (`qwen2.5-coder:3b`)** | **Live** | Health, `/api/ps` residency, `real_model` pytest, `benchmark models`, `/dashboard/health` probe verified on host |
| **Offline Policy Replay & Ablations** | **Live (Permitted `dev,val`)** | Executed on `21` dev/val PRs / `35` units; `sealed_test` untouched & blocked |
| **Static Scanners & Process Tree Kill** | **Live Local Subprocesses** | `ruff`, `bandit`, `detect-secrets`, `radon`, `pip-audit`, and child/grandchild kill tested live |
| **FastAPI Webhook & Dashboard HTTP** | **Local `TestClient` / ASGI** | HMAC, delivery dedupe, crash recovery, `503` saturation, stale-SHA cancellation, HTML XSS escaping verified locally |
| **GitHub PR API & External Webhook Tunnel** | **Mocked (`respx`)** | `GITHUB_TOKEN` and `GITHUB_WEBHOOK_SECRET` are unset in this environment; manual live webhook verification steps documented in [README.md](../README.md) & [docs/phase6_webhook_and_dashboard.md](phase6_webhook_and_dashboard.md) |

---

## 5. Remaining Technical Debt & Next Steps

1. Accumulate `>= 200` sanitized unit review outcomes to unlock `policy_status = "TRAINED"` weight calibration and evaluate `TRAINED` vs `COLD_START` out-of-sample lift.
2. When explicitly authorized in a clean evaluation session, run final held-out scoring on `benchmarks/dataset` `sealed_test`.
3. Add language-specific JS/TS AST analyzers beyond hunk-level + `detect-secrets` coverage (`D6` future milestone) and support additional package lockfile parsers beyond pinned `requirements*.txt`.
