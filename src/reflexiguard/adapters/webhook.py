"""GitHub webhook validation, delivery deduplication, and bounded async review queueing."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse
from pydantic import SecretStr

from reflexiguard.analysis.scanners import DeterministicScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.errors import ConfigError, GitHubAPIError, ReflexiGuardError
from reflexiguard.core.models import Arm, ReviewStatus
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import TokenAuth, resolve_github_auth
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.resources.scheduler import PriorityTaskScheduler
from reflexiguard.rid import (
    find_finding_in_run_history,
    load_file_lines_from_run,
    process_and_store_rebuttal,
)
from reflexiguard.validation.findings import redact_secret_text
from reflexiguard.validation.fingerprint import extract_fingerprints_from_body

SUPPORTED_PR_ACTIONS: frozenset[str] = frozenset(
    {"opened", "synchronize", "reopened", "ready_for_review"}
)
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_DELIVERY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SHA_RE = re.compile(r"^[A-Za-z0-9._/-]{4,128}$")

SESSION_COOKIE_NAME = "reflexiguard_gh_session"
SESSION_COOKIE_PATH = "/api/dashboard"
DEFAULT_SESSION_TTL_SECONDS = 3600.0
MAX_BROWSER_SESSIONS = 128


@dataclass(frozen=True, slots=True)
class JobAuthContext:
    """Immutable, non-logged authentication snapshot bound to a single queued review job."""

    source: str  # "session" | "server_env" | "factory"
    token: SecretStr | None = field(default=None, repr=False)
    session_id: str | None = field(default=None, repr=False)
    account_login: str | None = None

    def __repr__(self) -> str:
        return (
            f"JobAuthContext(source={self.source!r}, "
            f"has_token={self.token is not None}, "
            f"has_session={self.session_id is not None})"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(slots=True)
class _BrowserGitHubSession:
    """In-memory browser session holding an isolated GitHub credential."""

    session_id: str
    token: SecretStr
    account_login: str | None
    created_at: float
    last_seen_at: float

    def __repr__(self) -> str:
        return f"_BrowserGitHubSession(account_login={self.account_login!r}, has_token=True)"

    def __str__(self) -> str:
        return self.__repr__()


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
    depth: str = "auto"
    manual_job_id: str | None = None
    auth_context: JobAuthContext | None = field(default=None, repr=False)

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
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        max_sessions: int = MAX_BROWSER_SESSIONS,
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
        self._manual_jobs: dict[str, dict[str, Any]] = {}
        self._manual_order: deque[str] = deque(maxlen=50)
        self._sessions: dict[str, _BrowserGitHubSession] = {}
        self._session_ttl_seconds = max(0.05, float(session_ttl_seconds))
        self._max_sessions = max(1, int(max_sessions))
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def session_ttl_seconds(self) -> float:
        return self._session_ttl_seconds

    def _prune_expired_sessions(self) -> None:
        now = time.monotonic()
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if (now - sess.last_seen_at) > self._session_ttl_seconds
        ]
        for sid in expired:
            self._sessions.pop(sid, None)

    def _get_active_session(self, session_id: str | None) -> _BrowserGitHubSession | None:
        self._prune_expired_sessions()
        if not session_id:
            return None
        sess = self._sessions.get(session_id)
        if sess is None:
            return None
        sess.last_seen_at = time.monotonic()
        return sess

    def active_session_count(self) -> int:
        """Return active, non-expired browser session count (metadata only)."""
        self._prune_expired_sessions()
        return len(self._sessions)

    def set_session_github_auth(
        self,
        value: str,
        *,
        account_login: str | None = None,
        previous_session_id: str | None = None,
    ) -> str:
        """Bind a verified GitHub PAT to a fresh cryptographically random browser session."""
        cleaned = value.strip()
        if not cleaned:
            raise ConfigError("GitHub credential cannot be empty.", code="GITHUB_TOKEN_MISSING")
        self._prune_expired_sessions()
        if previous_session_id:
            self._sessions.pop(previous_session_id, None)
        while len(self._sessions) >= self._max_sessions:
            oldest_sid = min(self._sessions.items(), key=lambda kv: kv[1].last_seen_at)[0]
            self._sessions.pop(oldest_sid, None)
        new_sid = secrets.token_urlsafe(32)
        now = time.monotonic()
        self._sessions[new_sid] = _BrowserGitHubSession(
            session_id=new_sid,
            token=SecretStr(cleaned),
            account_login=account_login.strip() if account_login else None,
            created_at=now,
            last_seen_at=now,
        )
        return new_sid

    def _cancel_pending_jobs_for_session(self, session_id: str) -> int:
        """Remove pending queued manual jobs bound to `session_id`, releasing their credentials."""
        drained: list[WebhookJob] = []
        while not self._queue.empty():
            try:
                drained.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break

        cancelled = 0
        for queued_job in drained:
            is_target = (
                queued_job.manual_job_id is not None
                and queued_job.auth_context is not None
                and queued_job.auth_context.session_id == session_id
            )
            self._queue.task_done()
            if is_target:
                cancelled += 1
                self._update_manual_job(
                    queued_job.manual_job_id,
                    status_val="failed",
                    step="Cancelled after GitHub disconnect",
                    error_summary="session_disconnected",
                )
            else:
                self._queue.put_nowait(queued_job)
        return cancelled

    def clear_session_github_auth(self, session_id: str | None) -> int:
        """Clear one browser session's credentials and drop its pending queued jobs."""
        self._prune_expired_sessions()
        if not session_id:
            return 0
        self._sessions.pop(session_id, None)
        return self._cancel_pending_jobs_for_session(session_id)

    def clear_all_sessions(self) -> None:
        """Clear all in-memory browser sessions."""
        self._sessions.clear()

    def has_server_github_auth(self) -> bool:
        """Return True if server-level env credentials or a test factory are available."""
        if self._client_factory is not None:
            return True
        try:
            resolve_github_auth(self._settings.github)
            return True
        except ConfigError:
            return False

    def has_session_github_auth(self, session_id: str | None) -> bool:
        """Return True when the given browser session holds an active runtime PAT."""
        return self._get_active_session(session_id) is not None

    def github_auth_summary(self, session_id: str | None = None) -> dict[str, Any]:
        """Return strictly non-secret GitHub auth metadata scoped to `session_id`."""
        server_configured = self.has_server_github_auth()
        server_source = (
            "factory"
            if self._client_factory is not None
            else ("environment" if server_configured else "none")
        )
        sess = self._get_active_session(session_id)
        if sess is not None:
            return {
                "configured": True,
                "source": "custom",
                "account_login": sess.account_login,
                "session_connected": True,
                "server_auth_configured": server_configured,
                "server_auth_source": server_source,
            }
        return {
            "configured": server_configured,
            "source": server_source,
            "account_login": None,
            "session_connected": False,
            "server_auth_configured": server_configured,
            "server_auth_source": server_source,
        }

    def has_github_auth(self, session_id: str | None = None) -> bool:
        """Return True if session or server-level GitHub credentials are available."""
        return self.has_session_github_auth(session_id) or self.has_server_github_auth()

    def is_stale_sha(self, pr_key: str, head_sha: str) -> bool:
        if head_sha == "manual-latest":
            return False
        latest = self._latest_sha_by_pr.get(pr_key)
        return latest is not None and latest != head_sha

    @staticmethod
    def _friendly_manual_error(raw: str | None) -> str | None:
        if not raw:
            return None
        low = raw.lower()
        if "404" in low or "not found" in low:
            return (
                "Pull request or repository was not found on GitHub (404). "
                "Verify the repository where the PR is open (owner/repo) and PR number."
            )
        if "401" in low or "bad credentials" in low:
            return "GitHub rejected authentication (401). Check your configured GITHUB_TOKEN."
        if "403" in low or "rate limit" in low:
            return (
                "GitHub access was denied or rate-limited (403). "
                "Try again later or verify token permissions."
            )
        if "timeout" in low or "deadline" in low:
            return "The review exceeded its time budget before finishing."
        return "The repository review could not complete due to a GitHub or analysis error."

    def _update_manual_job(
        self,
        job_id: str | None,
        *,
        status_val: str,
        step: str | None = None,
        run_id: str | None = None,
        error_summary: str | None = None,
    ) -> None:
        if not job_id or job_id not in self._manual_jobs:
            return
        rec = self._manual_jobs[job_id]
        rec["status"] = status_val
        if step is not None:
            rec["step"] = step
        if run_id is not None:
            rec["run_id"] = run_id
        if error_summary is not None:
            cleaned = redact_secret_text(error_summary)[:200]
            rec["error"] = cleaned
            rec["friendly_error"] = self._friendly_manual_error(cleaned)
        rec["updated_at"] = time.time()

    def get_manual_job(self, job_id: str) -> dict[str, Any] | None:
        rec = self._manual_jobs.get(job_id)
        return dict(rec) if rec is not None else None

    def list_manual_jobs(self, *, limit: int = 20) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for jid in reversed(list(self._manual_order)):
            rec = self._manual_jobs.get(jid)
            if rec is not None:
                out.append(dict(rec))
            if len(out) >= limit:
                break
        return out

    def status_snapshot(self, session_id: str | None = None) -> dict[str, Any]:
        return {
            "running": self._running,
            "queue_depth": self._queue.qsize(),
            "queue_maxsize": self._settings.server.review_queue_maxsize,
            "active_reviews": len(self._active_tasks),
            "worker_count": len(self._workers),
            "scheduler_queue_depth": self._scheduler.queue_depth(),
            "github_auth_configured": self.has_github_auth(session_id),
            "server_github_auth_configured": self.has_server_github_auth(),
            "active_browser_sessions": self.active_session_count(),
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
        """Cancel active reviews, drain queued jobs, and wipe runtime session secrets."""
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
            if queued_job.manual_job_id is not None:
                self._update_manual_job(
                    queued_job.manual_job_id,
                    status_val="failed",
                    step="Cancelled during server shutdown",
                    error_summary="server_shutdown",
                )
            else:
                self._store.update_webhook_delivery(
                    delivery_id=queued_job.delivery_id,
                    status="failed",
                    error_summary="server_shutdown",
                )
            self._queue.task_done()
        self._workers.clear()
        self._active_tasks.clear()
        self._sessions.clear()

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

    def build_session_github_client(self, session_id: str | None) -> GitHubClient:
        """Build an async GitHubClient strictly from the requesting browser session's PAT."""
        sess = self._get_active_session(session_id)
        if sess is None:
            raise ConfigError(
                "Connect a personal GitHub token in this browser session first.",
                code="GITHUB_SESSION_MISSING",
            )
        return GitHubClient(
            TokenAuth(token=sess.token.get_secret_value()),
            settings=self._settings.github,
            timeouts=self._settings.timeouts,
            max_concurrency=self._settings.resources.github_max_concurrency,
        )

    def _resolve_server_auth_context(self) -> JobAuthContext:
        """Resolve an immutable server-level auth snapshot (factory or environment token)."""
        if self._client_factory is not None:
            return JobAuthContext(source="factory")
        resolve_github_auth(self._settings.github)
        env_var = getattr(self._settings.github, "token_env", "GITHUB_TOKEN")
        env_val = os.environ.get(env_var, "").strip()
        return JobAuthContext(
            source="server_env",
            token=SecretStr(env_val) if env_val else None,
        )

    def build_github_client(self, *, auth_context: JobAuthContext | None = None) -> GitHubClient:
        """Build an async GitHubClient from a job's immutable auth snapshot or server env."""
        if auth_context is not None:
            if auth_context.source == "factory":
                if self._client_factory is None:
                    raise ConfigError(
                        "Test GitHub client factory is unavailable.",
                        code="GITHUB_TOKEN_MISSING",
                    )
                return self._client_factory()
            if auth_context.source == "session":
                if auth_context.token is None:
                    raise ConfigError(
                        "Session GitHub credential is missing.",
                        code="GITHUB_TOKEN_MISSING",
                    )
                return GitHubClient(
                    TokenAuth(token=auth_context.token.get_secret_value()),
                    settings=self._settings.github,
                    timeouts=self._settings.timeouts,
                    max_concurrency=self._settings.resources.github_max_concurrency,
                )
            if auth_context.source == "server_env" and auth_context.token is not None:
                return GitHubClient(
                    TokenAuth(token=auth_context.token.get_secret_value()),
                    settings=self._settings.github,
                    timeouts=self._settings.timeouts,
                    max_concurrency=self._settings.resources.github_max_concurrency,
                )

        if self._client_factory is not None:
            return self._client_factory()
        auth = resolve_github_auth(self._settings.github)
        return GitHubClient(
            auth,
            settings=self._settings.github,
            timeouts=self._settings.timeouts,
            max_concurrency=self._settings.resources.github_max_concurrency,
        )

    def _build_github_client(self, job: WebhookJob | None = None) -> GitHubClient:
        # Webhook deliveries strictly use server-configured auth, never browser sessions.
        if job is not None and job.manual_job_id is not None:
            return self.build_github_client(auth_context=job.auth_context)
        return self.build_github_client(auth_context=None)

    async def _execute_job(self, job: WebhookJob) -> None:
        is_manual = job.manual_job_id is not None
        if not is_manual:
            self._store.update_webhook_delivery(delivery_id=job.delivery_id, status="running")
        self._update_manual_job(
            job.manual_job_id,
            status_val="running",
            step="Fetching repository changes and analyzing code",
        )
        orch = ReviewOrchestrator(
            settings=self._settings,
            store=self._store,
            resources=self._resources,
            scheduler=self._scheduler,
            llm_provider=self._llm_provider,
            scanners=self._scanners,
            report_dir=self._report_dir,
        )
        depth_upper = job.depth.strip().upper()
        arm_map = {
            "A1": Arm.A1_STATIC,
            "A2": Arm.A2_LIGHT,
            "A3": Arm.A3_DEEP,
        }
        chosen_arm = arm_map.get(depth_upper)
        route_policy = chosen_arm is None
        expected_sha = None if job.head_sha == "manual-latest" else job.head_sha
        stale_cb = (
            None
            if job.head_sha == "manual-latest"
            else (lambda sha: self.is_stale_sha(job.pr_key, sha))
        )
        try:
            async with self._build_github_client(job) as client:
                result = await orch.review_pull_request(
                    client=client,
                    owner=job.owner,
                    repo=job.repo,
                    pr_number=job.pr_number,
                    arm=chosen_arm,
                    route_with_policy=route_policy,
                    dry_run=True if is_manual else self._settings.server.webhook_dry_run,
                    expected_head_sha=expected_sha,
                    stale_sha_checker=stale_cb,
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
            if not is_manual:
                self._store.update_webhook_delivery(
                    delivery_id=job.delivery_id,
                    status="failed",
                    error_summary=err_msg,
                )
            self._update_manual_job(
                job.manual_job_id,
                status_val="failed",
                step="Review failed before completion",
                error_summary=err_msg,
            )
            return
        except asyncio.CancelledError:
            self._update_manual_job(
                job.manual_job_id,
                status_val="failed",
                step="Review cancelled",
                error_summary="cancelled",
            )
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
            if not is_manual:
                self._store.update_webhook_delivery(
                    delivery_id=job.delivery_id,
                    status="failed",
                    error_summary=err_msg,
                )
            self._update_manual_job(
                job.manual_job_id,
                status_val="failed",
                step="Review encountered an unexpected error",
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

        if not is_manual:
            self._store.update_webhook_delivery(
                delivery_id=job.delivery_id,
                status=final_state,
                run_id=result.run_id,
                error_summary="; ".join(result.partial_reasons[:3])[:200]
                if result.partial_reasons
                else None,
            )
        self._update_manual_job(
            job.manual_job_id,
            status_val=final_state,
            step="Review complete",
            run_id=result.run_id,
            error_summary="; ".join(result.partial_reasons[:2]) if result.partial_reasons else None,
        )

    def submit_manual_review(
        self,
        *,
        repo_slug: str,
        pr_number: int,
        depth: str = "auto",
        session_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Validate and enqueue a manual dashboard PR review bound to submission-time auth."""
        cleaned_repo = repo_slug.strip()
        if not _REPO_SLUG_RE.match(cleaned_repo):
            return status.HTTP_400_BAD_REQUEST, {
                "detail": "Please enter a repository in 'owner/repository' format.",
            }
        if pr_number < 1:
            return status.HTTP_400_BAD_REQUEST, {
                "detail": "Pull request number must be 1 or higher.",
            }
        norm_depth = depth.strip().lower()
        depth_map = {"a1": "A1", "a2": "A2", "a3": "A3", "auto": "auto"}
        if norm_depth not in depth_map:
            return status.HTTP_400_BAD_REQUEST, {
                "detail": "Invalid review depth selection.",
            }
        sess = self._get_active_session(session_id)
        if sess is not None:
            auth_context = JobAuthContext(
                source="session",
                token=sess.token,
                session_id=sess.session_id,
                account_login=sess.account_login,
            )
        else:
            try:
                auth_context = self._resolve_server_auth_context()
            except ConfigError:
                return status.HTTP_400_BAD_REQUEST, {
                    "detail": (
                        "GitHub token is not configured for this session or server. "
                        "Enter a personal access token or set GITHUB_TOKEN before running "
                        "live pull request reviews."
                    ),
                }
        sample = self._resources.sample_once()
        min_intake_ram = self._settings.resources.ram_critical_gib * 0.5
        if sample.available_ram_gib < min_intake_ram:
            return status.HTTP_503_SERVICE_UNAVAILABLE, {
                "detail": "Available system memory is too low to start a new review right now.",
            }
        owner, repo = cleaned_repo.split("/", 1)
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        job = WebhookJob(
            delivery_id=f"manual_{job_id}",
            event_type="manual_dashboard",
            action="manual",
            owner=owner,
            repo=repo,
            pr_number=pr_number,
            head_sha="manual-latest",
            depth=depth_map[norm_depth],
            manual_job_id=job_id,
            auth_context=auth_context,
        )
        now = time.time()
        record: dict[str, Any] = {
            "job_id": job_id,
            "repo": cleaned_repo,
            "pr_number": pr_number,
            "depth": depth_map[norm_depth],
            "status": "queued",
            "step": "Queued for security analysis",
            "run_id": None,
            "error": None,
            "created_at": now,
            "updated_at": now,
        }
        if len(self._manual_order) == self._manual_order.maxlen:
            oldest = self._manual_order.popleft()
            self._manual_jobs.pop(oldest, None)
        self._manual_jobs[job_id] = record
        self._manual_order.append(job_id)
        try:
            self._queue.put_nowait(job)
        except asyncio.QueueFull:
            self._manual_jobs.pop(job_id, None)
            if job_id in self._manual_order:
                self._manual_order.remove(job_id)
            return status.HTTP_503_SERVICE_UNAVAILABLE, {
                "detail": "The review queue is currently full. Please try again shortly.",
            }
        return status.HTTP_202_ACCEPTED, dict(record)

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

    @staticmethod
    def _extract_comment_pr_number(event_type: str, payload: dict[str, Any]) -> int | None:
        if event_type == "pull_request_review_comment":
            pr_obj = payload.get("pull_request")
            if isinstance(pr_obj, dict) and isinstance(pr_obj.get("number"), int):
                return int(pr_obj["number"])
        elif event_type == "issue_comment":
            issue_obj = payload.get("issue")
            if (
                isinstance(issue_obj, dict)
                and isinstance(issue_obj.get("pull_request"), dict)
                and isinstance(issue_obj.get("number"), int)
            ):
                return int(issue_obj["number"])
        return None

    def _resolve_comment_fingerprints(
        self,
        *,
        body: str,
        comment_obj: dict[str, Any],
        repo_slug: str,
        pr_number: int,
    ) -> list[str]:
        fps = extract_fingerprints_from_body(body)
        if fps:
            return fps
        m = re.search(r"\bfp=([0-9a-f]{16,128})\b", body, re.IGNORECASE)
        if m:
            return [m.group(1).lower()]
        reply_raw = comment_obj.get("in_reply_to_id")
        if isinstance(reply_raw, int):
            for row in self._store.list_published_findings(repo=repo_slug, pr_number=pr_number):
                if row.get("comment_id") == reply_raw and isinstance(row.get("fingerprint"), str):
                    return [str(row["fingerprint"])]
        return []

    @staticmethod
    def _ignored_rebuttal(delivery_id: str, reason: str) -> tuple[int, dict[str, Any]]:
        return status.HTTP_200_OK, {
            "status": "ignored",
            "reason": reason,
            "delivery_id": delivery_id,
        }

    def handle_comment_rebuttal_event(
        self,
        *,
        delivery_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        """Capture developer replies to posted ReflexiGuard findings and distill invariants."""
        action = str(payload.get("action") or "").strip().lower()
        if action != "created":
            return self._ignored_rebuttal(
                delivery_id, f"unsupported_comment_action:{action or 'none'}"
            )
        repo_obj = payload.get("repository")
        comment_obj = payload.get("comment")
        if not isinstance(repo_obj, dict) or not isinstance(comment_obj, dict):
            return self._ignored_rebuttal(delivery_id, "missing_repository_or_comment")
        repo_slug = str(repo_obj.get("full_name") or "").strip()
        if not _REPO_SLUG_RE.match(repo_slug):
            return self._ignored_rebuttal(delivery_id, "invalid_repository_slug")
        pr_number = self._extract_comment_pr_number(event_type, payload)
        if pr_number is None or pr_number <= 0:
            return self._ignored_rebuttal(delivery_id, "not_a_pull_request_comment")
        user_obj = comment_obj.get("user")
        author = (
            str(user_obj.get("login") or "developer") if isinstance(user_obj, dict) else "developer"
        )
        if author.endswith("[bot]"):
            return self._ignored_rebuttal(delivery_id, "bot_comment_ignored")
        body = str(comment_obj.get("body") or "").strip()
        fps = self._resolve_comment_fingerprints(
            body=body, comment_obj=comment_obj, repo_slug=repo_slug, pr_number=pr_number
        )
        if not fps:
            return self._ignored_rebuttal(delivery_id, "no_reflexiguard_finding_reference")
        finding = find_finding_in_run_history(
            self._store, repo=repo_slug, pr_number=pr_number, fingerprint=fps[0]
        )
        if finding is None:
            return self._ignored_rebuttal(delivery_id, "referenced_finding_not_found")
        file_lines = load_file_lines_from_run(
            self._store, repo=repo_slug, pr_number=pr_number, file_path=finding.file
        )
        commit_id = str(comment_obj.get("commit_id") or "") or None
        distilled = process_and_store_rebuttal(
            self._store,
            repo=repo_slug,
            pr_number=pr_number,
            finding=finding,
            rebuttal_text=body,
            author=author,
            source="github_reply",
            file_lines=file_lines,
            source_commit_sha=commit_id,
            source_finding_id=finding.fingerprint,
        )
        ver_status = (
            distilled.verification.verification_status.value
            if distilled.verification.verification_status is not None
            else ("VERIFIED" if distilled.verification.passed else "REJECTED")
        )
        return status.HTTP_200_OK, {
            "status": "rebuttal_processed",
            "delivery_id": delivery_id,
            "accepted": distilled.accepted,
            "rebuttal_id": distilled.rebuttal.rebuttal_id,
            "invariant_id": distilled.invariant.invariant_id if distilled.invariant else None,
            "invariant_status": (
                distilled.invariant.status.value if distilled.invariant else "rejected"
            ),
            "verification_status": ver_status,
            "rejected_reason": distilled.verification.rejected_reason,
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

        if event_type in {"pull_request_review_comment", "issue_comment"}:
            code, resp_body = service.handle_comment_rebuttal_event(
                delivery_id=delivery_id,
                event_type=event_type,
                payload=payload,
            )
            return JSONResponse(status_code=code, content=resp_body)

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
    "JobAuthContext",
    "SESSION_COOKIE_NAME",
    "SESSION_COOKIE_PATH",
    "SUPPORTED_PR_ACTIONS",
    "WebhookJob",
    "WebhookReviewService",
    "create_webhook_router",
    "verify_github_signature",
]
