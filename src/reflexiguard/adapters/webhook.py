"""GitHub webhook validation, delivery deduplication, and bounded async review queueing."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse

from reflexiguard.analysis.scanners import DeterministicScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.errors import ConfigError, GitHubAPIError, ReflexiGuardError
from reflexiguard.core.models import ReviewStatus
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import resolve_github_auth
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.resources.scheduler import PriorityTaskScheduler
from reflexiguard.validation.findings import redact_secret_text

SUPPORTED_PR_ACTIONS: frozenset[str] = frozenset(
    {"opened", "synchronize", "reopened", "ready_for_review"}
)
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_DELIVERY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SHA_RE = re.compile(r"^[A-Za-z0-9._/-]{4,128}$")


@dataclass(frozen=True, slots=True)
class WebhookJob:
    """Queued pull-request review trigger validated from a GitHub webhook delivery."""

    delivery_id: str
    event_type: str
    action: str
    owner: str
    repo: str
    pr_number: int
    head_sha: str

    @property
    def repo_slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def pr_key(self) -> str:
        return f"{self.owner}/{self.repo}#{self.pr_number}"


def verify_github_signature(secret: str, raw_body: bytes, signature_header: str | None) -> bool:
    """Verify GitHub `X-Hub-Signature-256` header in constant time."""
    if not secret or not signature_header:
        return False
    cleaned = signature_header.strip().lower()
    if not cleaned.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, cleaned)


def _parse_pr_job(
    *,
    delivery_id: str,
    event_type: str,
    payload: dict[str, Any],
    skip_draft_prs: bool,
) -> tuple[WebhookJob | None, str | None]:
    action = str(payload.get("action") or "").strip()
    if action not in SUPPORTED_PR_ACTIONS:
        return None, f"unsupported_action:{action or 'missing'}"

    repo_obj = payload.get("repository")
    pr_obj = payload.get("pull_request")
    if not isinstance(repo_obj, dict) or not isinstance(pr_obj, dict):
        raise ValueError("Missing repository or pull_request object.")

    full_name = str(repo_obj.get("full_name") or "").strip()
    if not _REPO_SLUG_RE.match(full_name):
        raise ValueError("Invalid repository full_name.")
    owner, repo = full_name.split("/", 1)

    pr_num_raw = pr_obj.get("number")
    if isinstance(pr_num_raw, bool) or not isinstance(pr_num_raw, int) or pr_num_raw < 1:
        raise ValueError("Invalid pull_request number.")

    head_obj = pr_obj.get("head")
    head_sha = str(head_obj.get("sha") or "").strip() if isinstance(head_obj, dict) else ""
    if not _SHA_RE.match(head_sha):
        raise ValueError("Missing or invalid pull_request head SHA.")

    pr_state = str(pr_obj.get("state") or "open").strip().lower()
    if pr_state != "open":
        return None, f"pr_not_open:{pr_state}"

    is_draft = bool(pr_obj.get("draft", False))
    if is_draft and skip_draft_prs and action != "ready_for_review":
        return None, "draft_pr"

    return (
        WebhookJob(
            delivery_id=delivery_id,
            event_type=event_type,
            action=action,
            owner=owner,
            repo=repo,
            pr_number=pr_num_raw,
            head_sha=head_sha,
        ),
        None,
    )


class WebhookReviewService:
    """Coordinates bounded background webhook execution with deduplication and supersession."""

    def __init__(
        self,
        *,
        settings: Settings,
        store: SQLiteStore,
        resources: ResourceManager,
        scheduler: PriorityTaskScheduler,
        client_factory: Callable[[], GitHubClient] | None = None,
        llm_provider: LLMProvider | None = None,
        scanners: list[DeterministicScanner] | None = None,
        logger: StructuredLogger | None = None,
        report_dir: Path | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._resources = resources
        self._scheduler = scheduler
        self._client_factory = client_factory
        self._llm_provider = llm_provider
        self._scanners = scanners
        self._report_dir = report_dir
        log_path = settings.storage.db_path.parent / "logs" / "webhook.jsonl"
        self._logger = logger or StructuredLogger(
            log_path,
            run_id="webhook_service",
            pr="service",
            head_sha="service",
        )
        self._queue: asyncio.Queue[WebhookJob] = asyncio.Queue(
            maxsize=settings.server.review_queue_maxsize
        )
        self._workers: list[asyncio.Task[None]] = []
        self._latest_sha_by_pr: dict[str, str] = {}
        self._active_tasks: dict[str, tuple[str, asyncio.Task[None]]] = {}
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    def is_stale_sha(self, pr_key: str, head_sha: str) -> bool:
        latest = self._latest_sha_by_pr.get(pr_key)
        return latest is not None and latest != head_sha

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "queue_depth": self._queue.qsize(),
            "queue_maxsize": self._settings.server.review_queue_maxsize,
            "active_reviews": len(self._active_tasks),
            "worker_count": len(self._workers),
            "scheduler_queue_depth": self._scheduler.queue_depth(),
        }

    async def start(self) -> None:
        """Recover interrupted deliveries and start bounded review workers."""
        if self._running:
            return
        self._store.mark_stale_deliveries_failed()
        self._running = True
        worker_cnt = self._settings.server.review_concurrency
        self._workers = [
            asyncio.create_task(self._worker_loop(idx), name=f"webhook-worker-{idx}")
            for idx in range(worker_cnt)
        ]

    async def stop(self) -> None:
        """Cancel active reviews and drain worker tasks cleanly on shutdown."""
        self._running = False
        for _sha, active_task in list(self._active_tasks.values()):
            if not active_task.done():
                active_task.cancel()
        for worker in self._workers:
            if not worker.done():
                worker.cancel()
        if self._workers:
            await asyncio.gather(*self._workers, return_exceptions=True)
        for _sha, active_task in list(self._active_tasks.values()):
            if not active_task.done():
                await asyncio.gather(active_task, return_exceptions=True)
        while not self._queue.empty():
            try:
                queued_job = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            self._store.update_webhook_delivery(
                delivery_id=queued_job.delivery_id,
                status="failed",
                error_summary="server_shutdown",
            )
            self._queue.task_done()
        self._workers.clear()
        self._active_tasks.clear()

    async def _worker_loop(self, _worker_id: int) -> None:
        while self._running:
            try:
                job = await self._queue.get()
            except asyncio.CancelledError:
                break
            try:
                if self.is_stale_sha(job.pr_key, job.head_sha):
                    self._store.update_webhook_delivery(
                        delivery_id=job.delivery_id,
                        status="superseded",
                        error_summary="superseded_before_start",
                    )
                    continue

                review_task: asyncio.Task[None] = asyncio.create_task(
                    self._execute_job(job),
                    name=f"review-{job.delivery_id[:12]}",
                )
                self._active_tasks[job.pr_key] = (job.head_sha, review_task)
                try:
                    await review_task
                except asyncio.CancelledError:
                    if self._running:
                        self._store.update_webhook_delivery(
                            delivery_id=job.delivery_id,
                            status=(
                                "superseded"
                                if self.is_stale_sha(job.pr_key, job.head_sha)
                                else "failed"
                            ),
                            error_summary="review_cancelled",
                        )
                    else:
                        self._store.update_webhook_delivery(
                            delivery_id=job.delivery_id,
                            status="failed",
                            error_summary="server_shutdown",
                        )
                        raise
                finally:
                    current = self._active_tasks.get(job.pr_key)
                    if current is not None and current[1] is review_task:
                        self._active_tasks.pop(job.pr_key, None)
            finally:
                self._queue.task_done()

    def _build_github_client(self) -> GitHubClient:
        if self._client_factory is not None:
            return self._client_factory()
        auth = resolve_github_auth(self._settings.github)
        return GitHubClient(
            auth,
            settings=self._settings.github,
            timeouts=self._settings.timeouts,
            max_concurrency=self._settings.resources.github_max_concurrency,
        )

    async def _execute_job(self, job: WebhookJob) -> None:
        self._store.update_webhook_delivery(delivery_id=job.delivery_id, status="running")
        orch = ReviewOrchestrator(
            settings=self._settings,
            store=self._store,
            resources=self._resources,
            scheduler=self._scheduler,
            llm_provider=self._llm_provider,
            scanners=self._scanners,
            report_dir=self._report_dir,
        )
        try:
            async with self._build_github_client() as client:
                result = await orch.review_pull_request(
                    client=client,
                    owner=job.owner,
                    repo=job.repo,
                    pr_number=job.pr_number,
                    arm=None,
                    route_with_policy=True,
                    dry_run=self._settings.server.webhook_dry_run,
                    expected_head_sha=job.head_sha,
                    stale_sha_checker=lambda sha: self.is_stale_sha(job.pr_key, sha),
                )
        except (ConfigError, GitHubAPIError, ReflexiGuardError) as exc:
            err_msg = redact_secret_text(f"{type(exc).__name__}:{exc}")[:200]
            self._logger.log(
                "ERROR",
                "webhook_review_error",
                delivery_id=job.delivery_id,
                repo=job.repo_slug,
                pr_number=job.pr_number,
                error=err_msg,
            )
            self._store.update_webhook_delivery(
                delivery_id=job.delivery_id,
                status="failed",
                error_summary=err_msg,
            )
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            err_msg = redact_secret_text(f"UnexpectedError:{type(exc).__name__}")[:200]
            self._logger.log(
                "ERROR",
                "webhook_review_unexpected_error",
                delivery_id=job.delivery_id,
                repo=job.repo_slug,
                pr_number=job.pr_number,
                error=err_msg,
            )
            self._store.update_webhook_delivery(
                delivery_id=job.delivery_id,
                status="failed",
                error_summary=err_msg,
            )
            return

        if "stale_head_sha_superseded" in result.partial_reasons:
            final_state = "superseded"
        elif result.status == ReviewStatus.FAILED:
            final_state = "failed"
        elif result.status == ReviewStatus.PARTIAL:
            final_state = "partial"
        else:
            final_state = "completed"

        self._store.update_webhook_delivery(
            delivery_id=job.delivery_id,
            status=final_state,
            run_id=result.run_id,
            error_summary="; ".join(result.partial_reasons[:3])[:200]
            if result.partial_reasons
            else None,
        )

    async def wait_until_idle(self) -> None:
        """Await currently queued and in-flight jobs (primarily for integration tests)."""
        await self._queue.join()

    def submit_job(self, job: WebhookJob) -> tuple[int, dict[str, Any]]:
        """Deduplicate, enforce resource/queue caps, supersede stale SHAs, and enqueue."""
        claimed, existing = self._store.claim_webhook_delivery(
            delivery_id=job.delivery_id,
            event_type=job.event_type,
            action=job.action,
            repo=job.repo_slug,
            pr_number=job.pr_number,
            head_sha=job.head_sha,
            initial_status="queued",
        )
        if not claimed:
            return status.HTTP_200_OK, {
                "status": "duplicate",
                "delivery_id": job.delivery_id,
                "existing_status": existing.get("status") if existing else "known",
                "run_id": existing.get("run_id") if existing else None,
            }

        sample = self._resources.sample_once()
        min_intake_ram = self._settings.resources.ram_critical_gib * 0.5
        if sample.available_ram_gib < min_intake_ram:
            self._store.update_webhook_delivery(
                delivery_id=job.delivery_id,
                status="rejected_resource",
                error_summary=f"available_ram_low:{sample.available_ram_gib:.2f}GiB",
            )
            return status.HTTP_503_SERVICE_UNAVAILABLE, {
                "status": "rejected",
                "reason": "resource_denied",
                "delivery_id": job.delivery_id,
            }

        self._latest_sha_by_pr[job.pr_key] = job.head_sha
        active = self._active_tasks.get(job.pr_key)
        if active is not None and active[0] != job.head_sha and not active[1].done():
            active[1].cancel()

        try:
            self._queue.put_nowait(job)
        except asyncio.QueueFull:
            self._store.update_webhook_delivery(
                delivery_id=job.delivery_id,
                status="rejected_saturated",
                error_summary="review_queue_saturated",
            )
            return status.HTTP_503_SERVICE_UNAVAILABLE, {
                "status": "rejected",
                "reason": "queue_saturated",
                "delivery_id": job.delivery_id,
            }

        self._logger.log(
            "INFO",
            "webhook_delivery_accepted",
            delivery_id=job.delivery_id,
            repo=job.repo_slug,
            pr_number=job.pr_number,
            action=job.action,
            head_sha=job.head_sha[:12],
        )
        return status.HTTP_202_ACCEPTED, {
            "status": "accepted",
            "delivery_id": job.delivery_id,
            "repo": job.repo_slug,
            "pr_number": job.pr_number,
            "head_sha": job.head_sha,
        }


def _reject_if_oversized(raw_len: int, max_bytes: int) -> JSONResponse | None:
    if raw_len > max_bytes:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": "Webhook payload exceeds configured size limit."},
        )
    return None


def create_webhook_router() -> APIRouter:
    """Build the FastAPI router handling GitHub pull_request webhooks."""
    router = APIRouter(tags=["webhooks"])

    @router.post("/webhooks/github")
    async def github_webhook(request: Request) -> JSONResponse:
        settings: Settings = request.app.state.settings
        service: WebhookReviewService = request.app.state.webhook_service
        max_bytes = settings.server.max_webhook_bytes

        content_len_hdr = request.headers.get("content-length")
        if content_len_hdr is not None:
            try:
                content_len = int(content_len_hdr)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
            oversized = _reject_if_oversized(content_len, max_bytes)
            if oversized is not None:
                return oversized

        chunks: list[bytes] = []
        total_len = 0
        async for chunk in request.stream():
            total_len += len(chunk)
            oversized = _reject_if_oversized(total_len, max_bytes)
            if oversized is not None:
                return oversized
            chunks.append(chunk)
        raw_body = b"".join(chunks)

        secret = settings.github.resolve_webhook_secret()
        if not secret:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "GitHub webhook secret is not configured."},
            )

        sig_header = request.headers.get("x-hub-signature-256")
        if not verify_github_signature(secret, raw_body, sig_header):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Invalid or missing GitHub webhook signature."},
            )

        event_type = (request.headers.get("x-github-event") or "").strip().lower()
        delivery_id = (request.headers.get("x-github-delivery") or "").strip()
        if not event_type or not _DELIVERY_ID_RE.match(delivery_id):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Missing or invalid X-GitHub-Event or X-GitHub-Delivery."},
            )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Malformed JSON webhook payload."},
            )
        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Webhook JSON payload must be an object."},
            )

        if event_type != "pull_request":
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "ignored", "event": event_type, "delivery_id": delivery_id},
            )

        try:
            job, ignore_reason = _parse_pr_job(
                delivery_id=delivery_id,
                event_type=event_type,
                payload=payload,
                skip_draft_prs=settings.server.skip_draft_prs,
            )
        except ValueError as exc:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": str(exc)},
            )

        if job is None:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ignored",
                    "reason": ignore_reason,
                    "delivery_id": delivery_id,
                },
            )

        code, body = service.submit_job(job)
        headers = {"Retry-After": "15"} if code == status.HTTP_503_SERVICE_UNAVAILABLE else {}
        return JSONResponse(status_code=code, content=body, headers=headers)

    return router


__all__ = [
    "SUPPORTED_PR_ACTIONS",
    "WebhookJob",
    "WebhookReviewService",
    "create_webhook_router",
    "verify_github_signature",
]
