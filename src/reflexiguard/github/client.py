"""Async GitHub REST API client with Deadline, rate-limit, ETag, and budget controls."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from reflexiguard.config.settings import GitHubSettings, TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import DeadlineExceededError, GitHubAPIError, GitHubRateLimitError
from reflexiguard.github.auth import GitHubAuth
from reflexiguard.obs.logging import StructuredLogger

_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


@dataclass(slots=True)
class RateLimitState:
    """Latest observed GitHub API rate-limit metadata."""

    limit: int | None = None
    remaining: int | None = None
    reset_epoch: float | None = None
    retry_after_sec: float | None = None


@dataclass(slots=True)
class _ETagEntry:
    etag: str
    payload: Any
    headers: dict[str, str]


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    stripped = value.strip()
    try:
        return max(0.0, float(stripped))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(stripped)
        return max(0.0, dt.timestamp() - time.time())
    except (TypeError, ValueError):
        return None


def _is_rate_limit_403(response: httpx.Response) -> bool:
    if response.headers.get("X-RateLimit-Remaining") == "0":
        return True
    if "Retry-After" in response.headers or "retry-after" in response.headers:
        return True
    body_lower = response.text.lower()
    return "rate limit" in body_lower or "abuse detection" in body_lower


class GitHubClient:
    """Bounded async GitHub REST API client."""

    def __init__(
        self,
        auth: GitHubAuth,
        *,
        settings: GitHubSettings | None = None,
        timeouts: TimeoutProfile | None = None,
        max_concurrency: int = 4,
        max_retries: int = 3,
        base_backoff_sec: float = 0.5,
        max_backoff_sec: float = 8.0,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        logger: StructuredLogger | None = None,
    ) -> None:
        self._auth = auth
        self._settings = settings or GitHubSettings()
        self._timeouts = timeouts or TimeoutProfile()
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        self._max_retries = max(0, max_retries)
        self._base_backoff_sec = max(0.01, base_backoff_sec)
        self._max_backoff_sec = max(self._base_backoff_sec, max_backoff_sec)
        self._logger = logger

        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self._settings.api_url.rstrip("/"),
            transport=transport,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ReflexiGuard-V2/0.1",
            },
            follow_redirects=False,
        )
        self._etag_cache: dict[str, _ETagEntry] = {}
        self.api_calls_used: int = 0
        self.etag_hits: int = 0
        self.rate_limit = RateLimitState()

    async def __aenter__(self) -> GitHubClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close underlying HTTP client if owned by this instance."""
        if self._owns_client:
            await self._client.aclose()

    def _effective_deadline(self, deadline: Deadline | None) -> Deadline:
        if deadline is not None:
            return deadline
        return Deadline.start(self._timeouts.github_http_sec)

    def _log(self, level: str, event: str, **fields: Any) -> None:
        if self._logger is not None:
            self._logger.log(level, event, **fields)

    def _update_rate_limit(self, headers: httpx.Headers) -> None:
        if "X-RateLimit-Limit" in headers:
            with contextlib.suppress(ValueError):
                self.rate_limit.limit = int(headers["X-RateLimit-Limit"])
        if "X-RateLimit-Remaining" in headers:
            with contextlib.suppress(ValueError):
                self.rate_limit.remaining = int(headers["X-RateLimit-Remaining"])
        if "X-RateLimit-Reset" in headers:
            with contextlib.suppress(ValueError):
                self.rate_limit.reset_epoch = float(headers["X-RateLimit-Reset"])
        retry_after = _parse_retry_after(headers.get("Retry-After"))
        if retry_after is not None:
            self.rate_limit.retry_after_sec = retry_after

    def _consume_budget(self) -> None:
        if self.api_calls_used >= self._settings.per_run_api_budget:
            raise GitHubAPIError(
                f"Per-run GitHub API budget exhausted ({self._settings.per_run_api_budget}).",
                code="GITHUB_API_BUDGET_EXCEEDED",
                retryable=False,
            )
        self.api_calls_used += 1

    def _compute_backoff(self, attempt: int, retry_after: float | None) -> float:
        exp_delay = min(self._max_backoff_sec, self._base_backoff_sec * (2**attempt))
        if retry_after is not None:
            return min(self._max_backoff_sec, max(retry_after, exp_delay))
        return exp_delay

    async def request_raw(
        self,
        method: str,
        path_or_url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        deadline: Deadline | None = None,
        use_etag: bool = True,
    ) -> httpx.Response | _ETagEntry:
        """Perform a single bounded, rate-limit-aware GitHub API request."""
        active_deadline = self._effective_deadline(deadline)
        method_upper = method.upper()
        cache_key = f"{method_upper}:{path_or_url}:{sorted((params or {}).items())}"

        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            active_deadline.check(f"github {method_upper} {path_or_url}")
            self._consume_budget()

            req_headers: dict[str, str] = {}
            if headers:
                req_headers.update(headers)
            auth_headers = await self._auth.get_headers()
            req_headers.update(auth_headers)

            if use_etag and method_upper == "GET" and cache_key in self._etag_cache:
                req_headers["If-None-Match"] = self._etag_cache[cache_key].etag

            per_req_timeout = min(self._timeouts.github_http_sec, active_deadline.remaining())
            if per_req_timeout <= 0:
                raise DeadlineExceededError(
                    f"Deadline expired before GitHub request {path_or_url}.",
                    code="DEADLINE_EXCEEDED",
                )

            try:
                async with self._semaphore:
                    response = await self._client.request(
                        method_upper,
                        path_or_url,
                        params=params,
                        json=json_body,
                        headers=req_headers,
                        timeout=per_req_timeout,
                    )
            except httpx.TimeoutException as exc:
                last_exc = exc
                self._log(
                    "WARNING",
                    "github_request_timeout",
                    method=method_upper,
                    path=path_or_url,
                    attempt=attempt + 1,
                )
                if attempt >= self._max_retries:
                    raise GitHubAPIError(
                        f"GitHub request timed out for {path_or_url}.",
                        code="GITHUB_TIMEOUT",
                        retryable=True,
                    ) from exc
                wait_sec = self._compute_backoff(attempt, None)
                if wait_sec >= active_deadline.remaining():
                    raise DeadlineExceededError(
                        f"Insufficient deadline to retry timed-out request {path_or_url}.",
                        code="DEADLINE_EXCEEDED",
                    ) from exc
                await asyncio.sleep(wait_sec)
                continue
            except httpx.TransportError as exc:
                last_exc = exc
                self._log(
                    "WARNING",
                    "github_transport_error",
                    method=method_upper,
                    path=path_or_url,
                    attempt=attempt + 1,
                )
                if attempt >= self._max_retries:
                    raise GitHubAPIError(
                        f"GitHub transport error for {path_or_url}: {exc}",
                        code="GITHUB_TRANSPORT_ERROR",
                        retryable=True,
                    ) from exc
                wait_sec = self._compute_backoff(attempt, None)
                if wait_sec >= active_deadline.remaining():
                    raise DeadlineExceededError(
                        f"Insufficient deadline to retry transport error for {path_or_url}.",
                        code="DEADLINE_EXCEEDED",
                    ) from exc
                await asyncio.sleep(wait_sec)
                continue

            self._update_rate_limit(response.headers)

            if response.status_code == 304 and cache_key in self._etag_cache:
                self.etag_hits += 1
                self._log("DEBUG", "github_etag_hit", path=path_or_url)
                return self._etag_cache[cache_key]

            if response.status_code in (401, 404, 422):
                raise GitHubAPIError(
                    f"GitHub API {response.status_code} for {path_or_url}",
                    code=f"GITHUB_HTTP_{response.status_code}",
                    retryable=False,
                )

            if response.status_code == 403 and not _is_rate_limit_403(response):
                raise GitHubAPIError(
                    f"GitHub API 403 forbidden for {path_or_url}",
                    code="GITHUB_FORBIDDEN",
                    retryable=False,
                )

            if response.status_code == 429 or (
                response.status_code == 403 and _is_rate_limit_403(response)
            ):
                retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                if retry_after is None and self.rate_limit.reset_epoch is not None:
                    retry_after = max(0.0, self.rate_limit.reset_epoch - time.time())
                self._log(
                    "WARNING",
                    "github_rate_limited",
                    path=path_or_url,
                    status=response.status_code,
                    attempt=attempt + 1,
                    retry_after_sec=retry_after,
                )
                if attempt >= self._max_retries:
                    raise GitHubRateLimitError(
                        f"GitHub rate limit exceeded for {path_or_url}.",
                        code="GITHUB_RATE_LIMIT",
                        retryable=True,
                    )
                wait_sec = self._compute_backoff(attempt, retry_after)
                if wait_sec >= active_deadline.remaining():
                    raise GitHubRateLimitError(
                        f"GitHub rate limit retry ({wait_sec:.2f}s) exceeds deadline.",
                        code="GITHUB_RATE_LIMIT",
                        retryable=True,
                    )
                await asyncio.sleep(wait_sec)
                continue

            if response.status_code >= 500:
                self._log(
                    "WARNING",
                    "github_server_error",
                    path=path_or_url,
                    status=response.status_code,
                    attempt=attempt + 1,
                )
                if attempt >= self._max_retries:
                    raise GitHubAPIError(
                        f"GitHub server error {response.status_code} for {path_or_url}.",
                        code=f"GITHUB_HTTP_{response.status_code}",
                        retryable=True,
                    )
                wait_sec = self._compute_backoff(attempt, None)
                if wait_sec >= active_deadline.remaining():
                    raise DeadlineExceededError(
                        f"Insufficient deadline to retry {response.status_code} for {path_or_url}.",
                        code="DEADLINE_EXCEEDED",
                    )
                await asyncio.sleep(wait_sec)
                continue

            if response.status_code >= 400:
                raise GitHubAPIError(
                    f"GitHub API error {response.status_code} for {path_or_url}",
                    code=f"GITHUB_HTTP_{response.status_code}",
                    retryable=False,
                )

            if use_etag and method_upper == "GET" and "ETag" in response.headers:
                content_type = response.headers.get("Content-Type", "")
                payload: Any = response.json() if "json" in content_type else response.text
                self._etag_cache[cache_key] = _ETagEntry(
                    etag=response.headers["ETag"],
                    payload=payload,
                    headers=dict(response.headers),
                )

            return response

        raise GitHubAPIError(
            f"GitHub request failed for {path_or_url}",
            code="GITHUB_REQUEST_FAILED",
            retryable=True,
        ) from last_exc

    async def request_json(
        self,
        method: str,
        path_or_url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        deadline: Deadline | None = None,
        use_etag: bool = True,
    ) -> Any:
        """Execute a GitHub API request and return decoded JSON."""
        result = await self.request_raw(
            method,
            path_or_url,
            params=params,
            json_body=json_body,
            headers=headers,
            deadline=deadline,
            use_etag=use_etag,
        )
        if isinstance(result, _ETagEntry):
            return result.payload
        return result.json()

    async def request_text(
        self,
        method: str,
        path_or_url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        deadline: Deadline | None = None,
        use_etag: bool = True,
    ) -> str:
        """Execute a GitHub API request and return text content."""
        result = await self.request_raw(
            method,
            path_or_url,
            params=params,
            headers=headers,
            deadline=deadline,
            use_etag=use_etag,
        )
        if isinstance(result, _ETagEntry):
            return str(result.payload)
        return result.text

    async def get_paginated(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        deadline: Deadline | None = None,
        max_pages: int = 20,
    ) -> list[dict[str, Any]]:
        """Fetch paginated list endpoints following RFC 8288 Link rel='next' headers."""
        items: list[dict[str, Any]] = []
        next_url: str | None = path
        current_params = dict(params or {})
        current_params.setdefault("per_page", 100)

        pages = 0
        while next_url is not None and pages < max_pages:
            pages += 1
            result = await self.request_raw(
                "GET",
                next_url,
                params=current_params if pages == 1 else None,
                deadline=deadline,
                use_etag=True,
            )
            if isinstance(result, _ETagEntry):
                page_data = result.payload
                link_header = result.headers.get("Link", "") or result.headers.get("link", "")
            else:
                page_data = result.json()
                link_header = result.headers.get("Link", "")

            if isinstance(page_data, list):
                items.extend(page_data)
            match = _LINK_NEXT_RE.search(link_header)
            if match:
                candidate_next = match.group(1)
                parsed_next = urlparse(candidate_next)
                parsed_base = urlparse(self._settings.api_url)
                if parsed_next.netloc and (
                    parsed_next.scheme != parsed_base.scheme
                    or parsed_next.netloc != parsed_base.netloc
                ):
                    raise GitHubAPIError(
                        f"Refusing off-origin pagination Link URL: {parsed_next.netloc}",
                        code="GITHUB_UNTRUSTED_PAGINATION_URL",
                        retryable=False,
                    )
                next_url = candidate_next
            else:
                next_url = None

        return items

    async def check_auth(self, *, deadline: Deadline | None = None) -> dict[str, Any]:
        """Verify credentials against /rate_limit without mutating any state."""
        data = await self.request_json("GET", "/rate_limit", deadline=deadline, use_etag=False)
        return dict(data) if isinstance(data, dict) else {}

    async def get_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        deadline: Deadline | None = None,
    ) -> dict[str, Any]:
        """Fetch PR metadata."""
        data = await self.request_json(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{pr_number}",
            deadline=deadline,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def list_pull_request_files(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        deadline: Deadline | None = None,
    ) -> list[dict[str, Any]]:
        """List changed files in a PR via paginated endpoint."""
        return await self.get_paginated(
            f"/repos/{owner}/{repo}/pulls/{pr_number}/files",
            deadline=deadline,
        )

    async def get_pull_request_diff(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        deadline: Deadline | None = None,
    ) -> str:
        """Fetch raw unified diff for a pull request."""
        return await self.request_text(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{pr_number}",
            headers={"Accept": "application/vnd.github.v3.diff"},
            deadline=deadline,
        )

    async def get_file_content(
        self,
        owner: str,
        repo: str,
        path: str,
        ref: str,
        *,
        deadline: Deadline | None = None,
        max_bytes: int = 500_000,
    ) -> bytes | None:
        """Fetch bounded file content at a specific ref; returns None if missing (404)."""
        encoded_path = "/".join(quote(part, safe="") for part in path.split("/"))
        try:
            data = await self.request_json(
                "GET",
                f"/repos/{owner}/{repo}/contents/{encoded_path}",
                params={"ref": ref},
                deadline=deadline,
            )
        except GitHubAPIError as exc:
            if exc.code == "GITHUB_HTTP_404":
                return None
            raise

        if not isinstance(data, dict) or data.get("type") not in (None, "file"):
            return None
        size = int(data.get("size", 0) or 0)
        if size > max_bytes:
            raise GitHubAPIError(
                f"File {path} ({size} bytes) exceeds limit ({max_bytes} bytes).",
                code="FILE_TOO_LARGE",
                retryable=False,
            )

        content = data.get("content")
        encoding = data.get("encoding")
        if isinstance(content, str) and encoding == "base64":
            decoded = base64.b64decode(content.encode("ascii"), validate=False)
            if len(decoded) > max_bytes:
                raise GitHubAPIError(
                    f"Decoded file {path} exceeds limit ({max_bytes} bytes).",
                    code="FILE_TOO_LARGE",
                    retryable=False,
                )
            return decoded
        return None

    async def list_review_comments(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        deadline: Deadline | None = None,
    ) -> list[dict[str, Any]]:
        """List existing inline PR review comments."""
        return await self.get_paginated(
            f"/repos/{owner}/{repo}/pulls/{pr_number}/comments",
            deadline=deadline,
        )

    async def list_issue_comments(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        deadline: Deadline | None = None,
    ) -> list[dict[str, Any]]:
        """List existing PR conversation/summary comments."""
        return await self.get_paginated(
            f"/repos/{owner}/{repo}/issues/{pr_number}/comments",
            deadline=deadline,
        )

    async def create_pull_request_review(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        commit_id: str,
        body: str,
        comments: list[dict[str, Any]] | None = None,
        event: str = "COMMENT",
        deadline: Deadline | None = None,
    ) -> dict[str, Any]:
        """Submit a batched pull request review with optional inline comments."""
        payload: dict[str, Any] = {
            "commit_id": commit_id,
            "body": body,
            "event": event,
        }
        if comments:
            payload["comments"] = comments
        data = await self.request_json(
            "POST",
            f"/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
            json_body=payload,
            deadline=deadline,
            use_etag=False,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def create_issue_comment(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        body: str,
        *,
        deadline: Deadline | None = None,
    ) -> dict[str, Any]:
        """Post a top-level PR summary comment."""
        data = await self.request_json(
            "POST",
            f"/repos/{owner}/{repo}/issues/{pr_number}/comments",
            json_body={"body": body},
            deadline=deadline,
            use_etag=False,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def update_issue_comment(
        self,
        owner: str,
        repo: str,
        comment_id: int,
        body: str,
        *,
        deadline: Deadline | None = None,
    ) -> dict[str, Any]:
        """Update an existing top-level PR summary comment."""
        data = await self.request_json(
            "PATCH",
            f"/repos/{owner}/{repo}/issues/comments/{comment_id}",
            json_body={"body": body},
            deadline=deadline,
            use_etag=False,
        )
        return dict(data) if isinstance(data, dict) else {}

    async def add_issue_labels(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        labels: Sequence[str],
        *,
        deadline: Deadline | None = None,
    ) -> list[dict[str, Any]]:
        """Apply labels (e.g., `needs-human-review`) to a pull request."""
        clean = [lbl.strip() for lbl in labels if lbl.strip()]
        if not clean:
            return []
        data = await self.request_json(
            "POST",
            f"/repos/{owner}/{repo}/issues/{pr_number}/labels",
            json_body={"labels": clean},
            deadline=deadline,
            use_etag=False,
        )
        return [dict(item) for item in data] if isinstance(data, list) else []

    async def request_pull_request_reviewers(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        reviewers: Sequence[str],
        *,
        deadline: Deadline | None = None,
    ) -> dict[str, Any]:
        """Request human reviewers on a pull request when escalation triggers."""
        clean = [rev.strip().lstrip("@") for rev in reviewers if rev.strip()]
        if not clean:
            return {}
        data = await self.request_json(
            "POST",
            f"/repos/{owner}/{repo}/pulls/{pr_number}/requested_reviewers",
            json_body={"reviewers": clean},
            deadline=deadline,
            use_etag=False,
        )
        return dict(data) if isinstance(data, dict) else {}
