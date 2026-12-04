# ADR-008: Local GitHub Webhook Intake, Persistent Deduplication, and Read-Only Dashboard

- **Status:** Accepted
- **Date:** 2026-12-04
- **Context:** Phase 6 transitions ReflexiGuard V2 from CLI-only execution into a persistent local FastAPI service receiving GitHub `pull_request` webhook deliveries, executing the single `ReviewOrchestrator` workflow asynchronously without holding HTTP connections open during CPU-bound Ollama reviews, and exposing a read-only operational monitor (`D7`, `D9`, `D10`).

## Decision

1. **Single Orchestration Path (`adapters/webhook.py`, `adapters/app.py`, `core/orchestrator.py`):**
   - `WebhookReviewService` accepts validated `pull_request` events (`opened`, `synchronize`, `reopened`, `ready_for_review`), enqueues bounded background jobs (`server.review_queue_maxsize`), and executes `ReviewOrchestrator.review_pull_request(..., arm=None, route_with_policy=True)` sharing the single `SQLiteStore`, `ResourceManager`, `PriorityTaskScheduler`, and `ReviewPublisher`.
   - Zero second pipeline or separate worker framework (`Celery`/`Redis`) is introduced; all scheduling stays in-process via `asyncio.Queue` and `PriorityTaskScheduler`.

2. **Webhook Security & Fail-Closed Validation:**
   - `POST /webhooks/github` verifies `X-Hub-Signature-256` in constant time (`hmac.compare_digest`) over raw bytes against `github.webhook_secret` (`GITHUB_WEBHOOK_SECRET` / `REFLEXIGUARD_GITHUB__WEBHOOK_SECRET`), failing closed (`503`) if unconfigured and rejecting missing/invalid signatures (`401`) or oversized bodies (`413`, `server.max_webhook_bytes`).
   - Draft PRs are ignored cleanly when `server.skip_draft_prs = true` except on explicit `ready_for_review`. Closed PRs and unsupported actions/events return `200 ignored`.

3. **Persistent Delivery Deduplication & Stale Head SHA Suppression (`cache/migrations/`, `SCHEMA_VERSION = 2`):**
   - SQLite schema upgrades cleanly from v1 to v2 adding `webhook_deliveries` keyed by `X-GitHub-Delivery`.
   - `claim_webhook_delivery` atomically deduplicates concurrent/repeated deliveries inside `self._write_lock` while permitting safe retries after `failed`, `rejected_saturated`, or `rejected_resource` states (and recovers interrupted `queued`/`running` rows on startup).
   - Newer `synchronize` commits cancel superseded active review tasks for the same PR and guard `ReviewPublisher.publish` via `stale_sha_checker` so stale SHAs are never published.

4. **Escalation Attempt/Outcome Accounting (`github/publisher.py`):**
   - `PublishSummary` and `runs.summary_json` separately record `escalation_attempted`, `escalation_succeeded` (`escalation_applied`), and sanitized `escalation_errors`, ensuring partial label/reviewer failures never report false escalation success and never discard validated findings or SQLite persistence.

5. **Minimal Read-Only HTML Dashboard (`adapters/dashboard.py`):**
   - Exposes `GET`-only routes (`/`, `/dashboard`, `/dashboard/reviews/{run_id}`, `/dashboard/policy`, `/dashboard/health`) rendered with standard-library `html.escape` + `redact_secret_text`, zero JS frameworks, zero review/policy mutation controls, and graceful empty/DB-failure states.

## Consequences

- `SCHEMA_VERSION` advances cleanly from `1` to `2`.
- Default server bind remains loopback `127.0.0.1:8080`; public exposure relies on opt-in local tunnel tools (`smee.io` / `ngrok`).
