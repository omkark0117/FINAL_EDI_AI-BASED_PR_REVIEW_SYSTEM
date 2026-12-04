# ReflexiGuard V2

**Resource-aware, incremental, hybrid AI GitHub Pull Request reviewer engineered for CPU-constrained Windows laptops with local Ollama models.**

> **Core Design Principle:** Use the least computationally expensive method capable of producing a reliable result. Never execute untrusted PR code on the host, never hide partial results as complete, and never let learned routing bypass deterministic security guardrails.

---

## Key Capabilities & Value Proposition

- **Escalation Tiers (`A0`–`A4`):**
  - **`A0_REUSE`:** Exact SQLite SHA-256 cache hit when file content, parser schema, scanner versions, and prompt/doc context hashes match.
  - **`A1_STATIC`:** Deterministic zero-execution analysis combining `tree-sitter-python` AST unit extraction with bounded subprocess scanners (`ruff`, `bandit`, `detect-secrets`, `radon`, and `pip-audit --no-deps --disable-pip` on strictly pinned `requirements*.txt`).
  - **`A2_LIGHT`:** Single-pass local Ollama review (`qwen2.5-coder:3b`) for prioritized non-trivial hunks with structured JSON output, 1-shot bounded JSON repair, and source-grounded finding validation.
  - **`A3_DEEP`:** Multi-pass deep logic review + focused security pass + comment-only regression test suggestions enriched via Tree-sitter caller/callee lookup and SQLite FTS5/BM25 repository documentation retrieval (`<= 3` passages, `<= 400` tokens). Optional `deep_model` (`qwen2.5-coder:7b`) activates only when locally installed, allowed by swap config, and permitted by free-RAM admission.
  - **`A4_ESCALATE`:** Human review escalation (summary section + `needs-human-review` label + CODEOWNERS/configured reviewer request when publishing live) triggered deterministically by `CRITICAL` static findings, unpinned/partial dependency audits, security changes blocked by RAM/deadline limits, or high-impact uncertainty.
- **Cost-Aware VOI Policy Engine (`policy/`):** Combines non-overridable deterministic hard-rule floors (`policy/hardrules.py`) with a pure-Python Value-of-Information (`VOI = P(defect) * E[severity] * delta_detection - lambda * delta_Cost`) router (`policy/voi.py`) enforcing `< 200`-sample conservative `COLD_START` guardrails (`src/reflexiguard/policy/params.json`) and zero `numpy`/`scikit-learn` runtime imports.
- **Hardware & Deadline Safety (`core/deadline.py`, `resources/`):** Single monotonic `Deadline` per review, live `psutil` ring buffer + AIMD scanner throttling (`2 -> 1` workers during LLM runs), `1` concurrent local Ollama slot with bounded queue (`4`), `/api/ps` single-resident checks, free-RAM admission (`ram_critical_gib = 0.95`, `ram_low_gib = 1.50`), recursive `psutil` process-tree kills, and immediate HTTP `httpx` stream cancellation.
- **GitHub Webhook Intake & Read-Only Dashboard (`adapters/`):** FastAPI receiver (`POST /webhooks/github`) with `X-Hub-Signature-256` HMAC verification, SQLite WAL atomic delivery deduplication (`X-GitHub-Delivery`), crash recovery, HTTP `202`/`503` backpressure, stale-SHA supersession, and read-only `html.escape`-protected HTML views (`/dashboard`).

---

## Architecture Overview

Strict acyclic dependency direction enforced across the `src/reflexiguard/` modular monolith:

```text
adapters/ (CLI, FastAPI webhook & read-only HTML dashboard)
   │
   ▼
core/ (ReviewOrchestrator, StaticAnalysisPipeline, llm_stage, policy_stage, Deadline, Contracts)
   │
   ├──▶ github/      (TokenAuth, async GitHubClient w/ ETag & rate-limit backoff, diff parser, ReviewPublisher)
   ├──▶ analysis/    (incremental classifier, SafeWorkdir, tree-sitter AST units, SymbolIndex, scanners/)
   ├──▶ validation/  (SHA-256 line-shift fingerprints, head-line grounding, deterministic-first deduplication)
   ├──▶ retrieval/   (Tree-sitter caller/callee lookup + SQLite FTS5/BM25 sanitized repo docs)
   ├──▶ llm/         (loopback-only OllamaProvider, TimeEstimator, sandboxed prompts, JSON repair)
   ├──▶ policy/      (19-feature extractor, hardrules, pure-Python VOI runtime, dev-only L2/Platt learner)
   ├──▶ resources/   (psutil ResourceManager + PriorityTaskScheduler w/ 1 LLM slot & singleflight)
   ├──▶ cache/       (single-writer SQLite WAL store, SCHEMA_VERSION = 2, CRLF-normalized SHA-256 keys)
   ├──▶ obs/         (secret-redacting JSONL logger, MetricsCollector, perf_*.json reporter)
   └──▶ config/      (Settings via TOML + REFLEXIGUARD_* env vars, single TimeoutProfile)
```

Detailed Design Records live in [docs/architecture.md](docs/architecture.md) and [docs/adr/](docs/adr/).

---

## Installation (Windows 11 / PowerShell)

### 1. Prerequisites
- Python **3.11+** (tested on **3.13.13**)
- Git
- [Ollama](https://ollama.com/) installed locally with the baseline quantized model pulled manually (ReflexiGuard never auto-pulls weights):

```powershell
ollama pull qwen2.5-coder:3b
```

### 2. Virtual Environment & Dependencies

```powershell
git clone https://github.com/omkark0117/FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM.git
cd FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM
git checkout v2/dev

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev,scanners]"
```

### 3. Configuration (`reflexiguard.toml` & Environment Variables)

Copy the example configuration if you wish to customize defaults (note `reflexiguard.toml` is gitignored):

```powershell
Copy-Item reflexiguard.toml.example reflexiguard.toml
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli config validate
```

Credentials are **never** stored in `reflexiguard.toml` — export them only in your session environment when connecting live GitHub:

```powershell
# Optional: fine-grained GitHub PAT with minimal permissions:
#   Contents (Read), Pull requests (Read & write), Issues (Read & write)
$env:GITHUB_TOKEN = "<your-fine-grained-token>"

# Required only if verifying live GitHub webhooks via `reflexiguard serve`:
$env:GITHUB_WEBHOOK_SECRET = "<your-webhook-secret>"
```

All settings can also be overridden via nested `REFLEXIGUARD_*` environment variables (for example, `REFLEXIGUARD_POLICY__LAMBDA_SHADOW_PRICE=0.04`).

---

## Usage & Quickstart

### CLI Commands

```powershell
# 1. Verify local Ollama loopback connectivity and resident models
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli ollama health --json

# 2. Safe dry-run static self-review (A1) or VOI policy review (auto) on local git changes
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli self-review --arm A1 --no-fail-on-high
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli self-review --depth auto --no-fail-on-high

# 3. Review a GitHub PR (dry-run by default; pass --publish explicitly to post PR comments/labels)
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli review --repo OWNER/REPO --pr 123 --depth auto --dry-run

# 4. Inspect VOI policy status, decision audit log, and offline dev/val replay benchmark
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy status --json
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy replay --splits dev,val --ablations
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy decisions --limit 20

# 5. Inspect SQLite cache & telemetry database
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli cache inspect
```

### Safe Sample PR Demo Workflow (Zero Credentials Required)

You can verify the complete pipeline locally without a `GITHUB_TOKEN`:

1. **Offline benchmark replay & ablations (`dev` + `val` only; `sealed_test` blocked):**
   ```powershell
   .\.venv\Scripts\python.exe -m reflexiguard.adapters.cli policy replay --splits dev,val --ablations
   ```
2. **Temporary local-repo dry-run demo:** Create a throwaway directory with `git init`, commit a clean `src/app.py`, add an unstaged (or untracked under `src/`) change such as `subprocess.run(cmd, shell=True)`, and run:
   ```powershell
   .\.venv\Scripts\python.exe -m reflexiguard.adapters.cli self-review --repo-root <path-to-temp-repo> --arm A1 --no-fail-on-high --json
   ```
   Or pass `--depth auto` with Ollama running to observe live `A0`/`A1`/`A2` VOI routing, `DecisionRecord` telemetry, and `ResourceManager` admission checks.
3. **Live local Ollama hardware micro-benchmark (non-sealed `dev` split):**
   ```powershell
   .\.venv\Scripts\python.exe -m reflexiguard.adapters.cli benchmark models --split dev --arm both --max-cases 2
   ```

### Webhook Server & Read-Only Dashboard (`smee.io` / `ngrok`)

```powershell
# Start loopback FastAPI server (defaults to 127.0.0.1:8080)
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli serve --dry-run
```

Dashboard endpoints (strictly `GET`-only, `html.escape`-escaped, secret-scrubbed):
- `http://127.0.0.1:8080/dashboard` — Overview (run counts, status breakdown, `A0..A4` distribution, queue state)
- `http://127.0.0.1:8080/dashboard/reviews/{run_id}` — Per-review findings preview, `DecisionRecord` rationales, escalation tracking
- `http://127.0.0.1:8080/dashboard/policy` — Policy artifact status (`COLD_START` / `TRAINED`) & recent routing log
- `http://127.0.0.1:8080/dashboard/health` — Live host RAM/CPU telemetry, local Ollama probe, SQLite WAL health, recent errors

For live GitHub delivery testing on localhost, forward `https://smee.io/<channel>` via `npx smee-client --url https://smee.io/<channel> --path /webhooks/github --port 8080` or `ngrok http 8080` with `GITHUB_WEBHOOK_SECRET` matching the repository webhook secret. See [docs/phase6_webhook_and_dashboard.md](docs/phase6_webhook_and_dashboard.md) for details.

---

## Empirical Summary & Known Limitations

- **Offline Strategy Comparison (`dev` + `val`: 21 PR cases / 35 code units, `COLD_START` priors, `lambda = 0.04`):**
  - `learned_voi` (`COLD_START`) achieves **0.696** `[0.417, 0.915]` severity-weighted recall with **1.000** precision and `250.0 s` total compute (`11.90 s/PR`), cutting compute **52.4%** vs `always_a2` (`525.0 s`, recall `0.937` `[0.773, 1.000]`), **84.1%** vs `always_a3` (`1575.0 s`, recall `1.000`, precision `0.609` due to unnecessary deep runs on clean units), and **19.4%** vs `fixed_threshold` (`310.0 s`, recall `0.696`).
  - **Honest Statistical Caveat:** Permitted Benchmark v0 covers only `21` cases / `35` units (`< 200` `cold_start_min_samples`), so `src/reflexiguard/policy/params.json` stays safely in `COLD_START` mode, case-cluster bootstrap 95% confidence intervals overlap (`[0.417, 0.915]` vs `[0.773, 1.000]`), and counterfactual replay simulates per-arm detections from expected annotations rather than running live LLMs per strategy.
- **Hardware Reality (Intel Core i5-1334U, 15.69 GiB RAM):**
  - With `qwen2.5-coder:3b` (`Q4_K_M`), cold load takes ~`3.89–5.37 s` and live A2 generation runs ~`8.85–11.39 tok/s` (`~25–30 s` wall time). When concurrent desktop apps squeeze free RAM below `0.95 GiB`, `ResourceManager` explicitly denies further LLM slots (`RAM_CRITICAL_FOR_LLM`) and preserves deterministic `A1` findings (`ReviewStatus.PARTIAL`). Larger `7b` models require `>= 5.30 GiB` free RAM and are gated off on constrained runs.
- **Scanner & Platform Scope:**
  - Full AST & static scanning targets **Python**. Other languages receive hunk-level tracking + `detect-secrets` + LLM passes where admitted.
  - Dependency auditing runs non-executing `pip-audit --no-deps --disable-pip` over pinned `requirements*.txt` files only (`package.json`, `poetry.lock`, `pyproject.toml`, `go.mod`, `Cargo.toml`, and unpinned specs report `PARTIAL`/`UNSUPPORTED`).
- **`sealed_test` Isolation:** Held-out `sealed_test` cases remain isolated under `benchmarks/dataset/` and blocked in both CLI and `benchmarks.policy_eval`.
- **Verification Scope:** All tests and Phase 7 live Ollama checks passed locally; live GitHub API/webhook end-to-end flows run against `respx` mocks when `GITHUB_TOKEN`/`GITHUB_WEBHOOK_SECRET` are unset.

---

## Development & Verification Suite

```powershell
# Fast unit & integration suite (0 ResourceWarnings enforced)
.\.venv\Scripts\python.exe -m pytest -W error::ResourceWarning -m "not real_model" --cov=src/reflexiguard --cov-report=term-missing

# Live local Ollama verification test (requires Ollama running locally with qwen2.5-coder:3b)
.\.venv\Scripts\python.exe -m pytest -W error::ResourceWarning -m real_model

# Full 14-gate verification (dry-run; add --confirm-commit/--confirm-push only when explicitly authorized)
.\.venv\Scripts\python.exe scripts\ship.py --phase 7 --message "chore(verify): local check"
```

Further documentation: [VIVA.md](VIVA.md) | [Phase 7 Evaluation](docs/phase7_final_evaluation.md) | [Phase 6 Webhooks & Dashboard](docs/phase6_webhook_and_dashboard.md) | [Phase 5 Policy & Replay](docs/phase5_policy_and_eval.md) | [Standing Orders](docs/STANDING_ORDERS.md).
