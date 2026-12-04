# ReflexiGuard V2 — Phase 6: GitHub Webhooks, Human Escalation & Read-Only Dashboard

> Implements ADR-008 and Binding Decisions D7, D9, D10 on branch `v2/dev`. Runs cleanly on `127.0.0.1` alongside the existing CLI without a second review pipeline.

---

## 1. Architecture Summary

| Component | Path | Responsibility |
| --- | --- | --- |
| FastAPI App Factory | [app.py](../src/reflexiguard/adapters/app.py) | Single `FastAPI` instance (`create_app`) wiring `lifespan`, `Settings`, `SQLiteStore`, `ResourceManager`, `PriorityTaskScheduler`, `WebhookReviewService`, and routers |
| Webhook Receiver | [webhook.py](../src/reflexiguard/adapters/webhook.py) | `POST /webhooks/github`: payload size cap, constant-time `X-Hub-Signature-256`, delivery claim/dedupe, draft/closed filtering, bounded queue, stale-SHA supersession |
| Read-Only Dashboard | [dashboard.py](../src/reflexiguard/adapters/dashboard.py) | `GET`-only HTML monitor (`/dashboard`, `/dashboard/reviews/{run_id}`, `/dashboard/policy`, `/dashboard/health`) with `html.escape` + secret redaction |
| Publisher & Escalation | [publisher.py](../src/reflexiguard/github/publisher.py), [orchestrator.py](../src/reflexiguard/core/orchestrator.py) | Stale-SHA publish guard, non-crashing publish error handling, `escalation_attempted` / `escalation_succeeded` / `escalation_errors` tracking, sanitized `findings_preview` persistence |
| Persistence (Schema v2) | [migrations/\_\_init\_\_.py](../src/reflexiguard/cache/migrations/__init__.py), [store.py](../src/reflexiguard/cache/store.py) | `webhook_deliveries` table (`SCHEMA_VERSION = 2`), atomic `claim_webhook_delivery`, startup crash recovery, run/metric/error/health queries |
| Settings & CLI | [settings.py](../src/reflexiguard/config/settings.py), [cli.py](../src/reflexiguard/adapters/cli.py), [reflexiguard.toml.example](../reflexiguard.toml.example) | `GitHubSettings.webhook_secret`, `ServerSettings`, and `reflexiguard serve` command |

---

## 2. Configuration & Least-Privilege Credentials

Configure credentials via environment variables (never commit secrets into `reflexiguard.toml`):

```powershell
# Set GITHUB_WEBHOOK_SECRET in your environment before launching the server
# Set GITHUB_TOKEN with least-privilege permissions when publishing comments/labels
$env:GITHUB_WEBHOOK_SECRET  # verify variable is populated before starting
$env:GITHUB_TOKEN
```

Alternative `pydantic-settings` nested env overrides also work (`REFLEXIGUARD_GITHUB__WEBHOOK_SECRET`, `REFLEXIGUARD_SERVER__HOST`, `REFLEXIGUARD_SERVER__PORT`, etc.).

### Least-Privilege GitHub Token Permissions
Use a fine-grained Personal Access Token (or scoped repository token) restricted only to target repositories with:
- **Contents:** Read-only (fetch file contents at `head_sha`)
- **Pull requests:** Read & write (read PR metadata/files, create PR review comments, request fallback reviewers)
- **Issues:** Read & write (post/update PR summary issue comment, apply `needs-human-review` label)
- **Metadata:** Read-only (implicit)

Do **not** grant repository administration, workflows, packages, or delete permissions.

---

## 3. Starting the Service & Dashboard Views

Start locally on loopback:

```powershell
.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli serve --host 127.0.0.1 --port 8080
```

Add `--dry-run` to preview GitHub comments locally without posting to GitHub even when `GITHUB_TOKEN` is set.

### Dashboard URLs (Strictly Read-Only `GET`)
- `http://127.0.0.1:8080/dashboard` (also `/`) — **Overview:** total recent runs, `COMPLETE`/`PARTIAL`/`FAILED` counts, `A0..A4` arm distribution, queue/worker status, recent PR reviews.
- `http://127.0.0.1:8080/dashboard/reviews/{run_id}` — **Review Details:** repo/PR/head SHA, status, selected arm(s), human escalation attempt/outcome & reasons, sanitized validated findings summary (no full source files), per-unit policy `DecisionRecord`s & VOI/costs, metrics.
- `http://127.0.0.1:8080/dashboard/policy` — **Policy Decisions:** `COLD_START` / `TRAINED` / `INVALID_FALLBACK` status, artifact version, `sample_count / cold_start_min_samples`, `lambda_shadow_price`, recent decisions table.
- `http://127.0.0.1:8080/dashboard/health` — **System Health:** `ResourceManager` free/total RAM & CPU/swap telemetry, webhook queue depth & worker state, local Ollama probe, SQLite `check_health()`, recent secret-scrubbed operational errors.

All non-`GET` requests to dashboard routes return `405 Method Not Allowed`. Untrusted GitHub text is escaped with `html.escape(..., quote=True)` and scrubbed with `redact_secret_text`.

---

## 4. GitHub Webhook Setup & Local Forwarding (`smee.io` / `ngrok`)

### Supported Events & Delivery Rules
- **Endpoint:** `POST /webhooks/github` (`Content-Type: application/json`)
- **Event & Actions:** `X-GitHub-Event: pull_request` with `action` in `{opened, synchronize, reopened, ready_for_review}`.
  - Draft PRs (`pull_request.draft == true`) are ignored safely when `server.skip_draft_prs = true` unless `action == "ready_for_review"`.
  - Closed PRs and unsupported events/actions return `200 {"status": "ignored", ...}`.
  - Valid deliveries enqueue cleanly and respond **`202 Accepted`** immediately (`< 100 ms`), executing review + publishing asynchronously on bounded background workers.
- **Deduplication & Retry Semantics:**
  - `SQLiteStore.claim_webhook_delivery` atomically deduplicates `X-GitHub-Delivery`: concurrent or repeated queued/running/completed deliveries return `200 {"status": "duplicate"}` without starting a duplicate review.
  - Deliveries that ended in `failed`, `rejected_saturated`, or `rejected_resource` (plus stale `queued`/`running` rows marked `failed` on server restart) remain retriable by GitHub/manual redelivery.
  - Newer `synchronize` deliveries cancel in-flight reviews for older head SHAs on the same PR and block publishing against stale commits (`superseded`).
- **Backpressure:** If `review_queue_maxsize` is saturated or available RAM drops below `0.5 * ram_critical_gib`, the endpoint returns `503 Service Unavailable` with `Retry-After: 15`.

### Local Development Forwarding

**Option A — smee.io (recommended for GitHub webhook replay during dev):**
1. Create a channel at `https://smee.io/new`.
2. In your GitHub test repository **Settings -> Webhooks -> Add webhook**:
   - Payload URL: your `https://smee.io/<channel>` URL
   - Content type: `application/json`
   - Secret: exact value matching `$env:GITHUB_WEBHOOK_SECRET`
   - Events: select **Let me select individual events -> Pull requests**.
3. Start ReflexiGuard (`reflexiguard serve --port 8080`) and forward events locally:
   ```powershell
   npx smee-client --url https://smee.io/<channel> --path /webhooks/github --port 8080
   ```

**Option B — ngrok:**
```powershell
ngrok http 8080
```
Set the GitHub Payload URL to `https://<your-ngrok-domain>/webhooks/github` with the matching HMAC secret.

---

## 5. Security Limitations & Local Assumptions

1. **Loopback assumption:** By default `server.host = "127.0.0.1"` without dashboard authentication. Do **not** bind directly to `0.0.0.0` on an untrusted LAN without placing TLS + authentication in front of the dashboard.
2. **Webhook TLS:** Terminate TLS at `ngrok`, `smee-client`, or a reverse proxy; ReflexiGuard validates `X-Hub-Signature-256` directly over HTTP payload bytes.
3. **Zero PR code execution:** Webhook reviews continue using zero-execution parsing, `SafeWorkdir`, non-executing scanners, and policy inference (`D5`).

---

## 6. Automated Tests & Manual Live Verification

Run webhook, integration, and dashboard suites:
```powershell
.\.venv\Scripts\python.exe -m pytest -W error::ResourceWarning tests/test_webhook.py tests/test_webhook_e2e_and_escalation.py tests/test_dashboard.py tests/test_cache.py
```

### Manual Live Verification Procedure (External Credentials Required)
Because automated CI/push-gate tests use mocked GitHub (`respx` / `MockTransport`) and mocked Ollama, verify against a real test repo manually when desired:
1. Export `$env:GITHUB_TOKEN` (least-privilege fine-grained PAT) and `$env:GITHUB_WEBHOOK_SECRET`.
2. Ensure local Ollama has `qwen2.5-coder:3b` installed (`.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli ollama health`).
3. Start `.\.venv\Scripts\python.exe -m reflexiguard.adapters.cli serve` and `smee-client` / `ngrok`.
4. Open/synchronize a test PR on GitHub, verify HTTP `202` delivery receipt in GitHub Webhook Recent Deliveries, inspect `http://127.0.0.1:8080/dashboard`, and confirm PR comments and escalation label appear cleanly.
