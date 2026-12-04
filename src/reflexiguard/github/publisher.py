"""Idempotent GitHub PR review publisher with dry-run default and fingerprint markers."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from reflexiguard.cache.keys import sha256_text
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import GitHubAPIError
from reflexiguard.core.models import Finding, ReviewResult, ReviewStatus, Severity
from reflexiguard.github.client import GitHubClient
from reflexiguard.validation.findings import redact_secret_text
from reflexiguard.validation.fingerprint import (
    extract_fingerprints_from_body,
    format_fingerprint_marker,
    format_summary_marker,
    is_summary_comment_body,
)


@dataclass(frozen=True, slots=True)
class PublishSummary:
    """Result of publishing or dry-run formatting PR comments."""

    dry_run: bool
    published_inline: int
    skipped_duplicate: int
    stale_existing: int
    summary_action: str
    comment_ids: tuple[int, ...] = ()
    summary_body: str = ""
    escalation_applied: bool = False
    escalation_attempted: bool = False
    escalation_succeeded: bool = False
    escalation_errors: tuple[str, ...] = ()


class ReviewPublisher:
    """Publishes deduplicated inline review comments and an idempotent PR summary.

    Defaults to `dry_run=True` so no external GitHub writes occur unless explicitly opted in.
    """

    def __init__(
        self,
        client: GitHubClient | None = None,
        *,
        store: SQLiteStore | None = None,
        dry_run: bool = True,
        escalation_label: str = "needs-human-review",
        fallback_reviewers: Sequence[str] = (),
    ) -> None:
        self._client = client
        self._store = store
        self._dry_run = dry_run
        self._escalation_label = escalation_label
        self._fallback_reviewers = tuple(fallback_reviewers)

    @property
    def dry_run(self) -> bool:
        return self._dry_run

    @staticmethod
    def format_inline_comment(finding: Finding) -> str:
        """Format a single inline PR review comment with embedded fingerprint marker."""
        lines = [
            f"**[{finding.severity.value.upper()}] `{finding.rule_id}`** ({finding.category})",
            "",
            finding.message,
        ]
        if finding.cwe:
            lines.append(f"- **CWE:** `{finding.cwe}`")
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence}`")
        if finding.suggested_fix:
            lines.append(f"- **Suggested Fix:** {finding.suggested_fix}")
        lines.append("")
        lines.append(format_fingerprint_marker(finding.fingerprint))
        return "\n".join(lines)

    @staticmethod
    def format_summary_comment(
        result: ReviewResult,
        *,
        inline_count: int = 0,
        skipped_duplicates: int = 0,
        stale_count: int = 0,
    ) -> str:
        """Render the idempotent top-level PR summary markdown body."""
        counts = Counter(f.severity for f in result.findings)
        repo_slug = f"{result.pr.owner}/{result.pr.repo}#{result.pr.pr_number}"
        lines = [
            f"## ReflexiGuard Static Review (`{repo_slug}`)",
            "",
            f"- **Status:** `{result.status.value}`",
            f"- **Head SHA:** `{result.pr.head_sha[:12]}`",
            f"- **Total Validated Findings:** {len(result.findings)} "
            f"(inline={inline_count}, deduped_existing={skipped_duplicates}, stale={stale_count})",
            f"- **Severity Breakdown:** "
            f"CRITICAL={counts[Severity.CRITICAL]}, "
            f"HIGH={counts[Severity.HIGH]}, "
            f"MEDIUM={counts[Severity.MEDIUM]}, "
            f"LOW={counts[Severity.LOW]}, "
            f"INFO={counts[Severity.INFO]}",
        ]
        if result.dropped_findings:
            lines.append(f"- **Dropped Ungrounded Findings:** {result.dropped_findings}")

        if result.status != ReviewStatus.COMPLETE or result.partial_reasons or result.skipped:
            lines.extend(["", "### Coverage & Partial Warnings"])
            for reason in result.partial_reasons:
                lines.append(f"- {reason}")
            for skipped in result.skipped[:15]:
                lines.append(f"- Skipped `{skipped.task}`: {skipped.reason}")

        if result.findings:
            lines.extend(["", "### Top Findings"])
            for finding in result.findings[:25]:
                lines.append(
                    f"- **[{finding.severity.value.upper()}]** "
                    f"`{finding.file}:{finding.line_start}` `{finding.rule_id}` — "
                    f"{finding.message[:160]}"
                )
            if len(result.findings) > 25:
                lines.append(f"- ... and {len(result.findings) - 25} more findings.")
        else:
            lines.extend(["", "No validated static findings reported."])

        if result.escalated_to_human:
            lines.extend(["", "### Human Escalation Required"])
            for reason in result.escalation_reasons or ("Explicit human review required (A4).",):
                lines.append(f"- {reason}")

        if result.decisions:
            arm_summary = Counter(d.chosen_arm.value for d in result.decisions)
            summary_str = ", ".join(f"{k}={v}" for k, v in sorted(arm_summary.items()))
            lines.extend(
                ["", f"### Policy Decisions ({len(result.decisions)} units: {summary_str})"]
            )
            for d in result.decisions[:10]:
                lines.append(f"- `{d.unit_id}` -> `{d.chosen_arm.value}` ({d.rationale})")

        lines.append("")
        lines.append(format_summary_marker(result.pr.pr_number))
        return "\n".join(lines)

    async def _apply_human_escalation(
        self,
        *,
        result: ReviewResult,
        existing_escalation_fps: set[str],
        deadline: Deadline | None,
    ) -> tuple[bool, bool, tuple[str, ...]]:
        """Idempotently apply escalation label and fallback reviewers on GitHub.

        Returns `(attempted, succeeded, errors)` and never reports `succeeded=True`
        if any escalation API write fails.
        """
        if not result.escalated_to_human or self._client is None:
            return False, False, ()

        repo_slug = f"{result.pr.owner}/{result.pr.repo}"
        attempted = False
        any_succeeded = False
        had_failure = False
        errors: list[str] = []

        label = self._escalation_label.strip()
        label_fp = sha256_text(f"escalation:label:{repo_slug}#{result.pr.pr_number}:{label}")
        if label and label_fp not in existing_escalation_fps:
            attempted = True
            try:
                await self._client.add_issue_labels(
                    result.pr.owner,
                    result.pr.repo,
                    result.pr.pr_number,
                    [label],
                    deadline=deadline,
                )
                any_succeeded = True
                if self._store is not None:
                    self._store.upsert_published_finding(
                        fingerprint=label_fp,
                        repo=repo_slug,
                        pr_number=result.pr.pr_number,
                        comment_id=None,
                        body_sha256=label_fp,
                        head_sha=result.pr.head_sha,
                        status="escalation",
                    )
            except GitHubAPIError as exc:
                had_failure = True
                errors.append(redact_secret_text(f"label_failed:{exc.code or exc}"))

        author_lc = result.pr.author.strip().lstrip("@").lower()
        clean_revs = list(
            dict.fromkeys(
                rev.strip().lstrip("@")
                for rev in self._fallback_reviewers
                if rev.strip().lstrip("@") and rev.strip().lstrip("@").lower() != author_lc
            )
        )
        pending_revs = [
            rev
            for rev in clean_revs
            if sha256_text(f"escalation:reviewer:{repo_slug}#{result.pr.pr_number}:{rev.lower()}")
            not in existing_escalation_fps
        ]
        if pending_revs:
            attempted = True
            try:
                await self._client.request_pull_request_reviewers(
                    result.pr.owner,
                    result.pr.repo,
                    result.pr.pr_number,
                    pending_revs,
                    deadline=deadline,
                )
                any_succeeded = True
                if self._store is not None:
                    for rev in pending_revs:
                        rev_fp = sha256_text(
                            f"escalation:reviewer:{repo_slug}#{result.pr.pr_number}:{rev.lower()}"
                        )
                        self._store.upsert_published_finding(
                            fingerprint=rev_fp,
                            repo=repo_slug,
                            pr_number=result.pr.pr_number,
                            comment_id=None,
                            body_sha256=rev_fp,
                            head_sha=result.pr.head_sha,
                            status="escalation",
                        )
            except GitHubAPIError as exc:
                had_failure = True
                errors.append(redact_secret_text(f"reviewers_failed:{exc.code or exc}"))

        succeeded = attempted and any_succeeded and not had_failure
        return attempted, succeeded, tuple(errors)

    async def publish(
        self,
        result: ReviewResult,
        *,
        inline_candidates: Sequence[Finding] | None = None,
        deadline: Deadline | None = None,
    ) -> PublishSummary:
        """Publish review comments idempotently (or render dry-run preview)."""
        inline_list = list(inline_candidates if inline_candidates is not None else result.findings)
        existing_fps: set[str] = set()
        existing_escalation_fps: set[str] = set()
        existing_summary_id: int | None = None

        repo_slug = f"{result.pr.owner}/{result.pr.repo}"
        if self._store is not None:
            for row in self._store.list_published_findings(
                repo=repo_slug,
                pr_number=result.pr.pr_number,
            ):
                fp = row.get("fingerprint")
                if isinstance(fp, str):
                    if row.get("status") == "escalation":
                        existing_escalation_fps.add(fp)
                    else:
                        existing_fps.add(fp)

        if self._client is not None and not self._dry_run:
            review_comments = await self._client.list_review_comments(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                deadline=deadline,
            )
            for comment in review_comments:
                body = str(comment.get("body") or "")
                existing_fps.update(extract_fingerprints_from_body(body))

            issue_comments = await self._client.list_issue_comments(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                deadline=deadline,
            )
            for ic in issue_comments:
                body = str(ic.get("body") or "")
                if is_summary_comment_body(body, result.pr.pr_number):
                    raw_id = ic.get("id")
                    if isinstance(raw_id, int):
                        existing_summary_id = raw_id

        active_fps = {f.fingerprint for f in result.findings}
        stale_existing = len(existing_fps - active_fps)

        to_publish = [f for f in inline_list if f.fingerprint not in existing_fps]
        skipped_duplicate = len(inline_list) - len(to_publish)

        summary_body = self.format_summary_comment(
            result,
            inline_count=len(to_publish),
            skipped_duplicates=skipped_duplicate,
            stale_count=stale_existing,
        )

        if self._dry_run or self._client is None:
            return PublishSummary(
                dry_run=True,
                published_inline=len(to_publish),
                skipped_duplicate=skipped_duplicate,
                stale_existing=stale_existing,
                summary_action="dry_run",
                summary_body=summary_body,
            )

        comment_ids: list[int] = []
        if to_publish:
            review_payload: list[dict[str, Any]] = [
                {
                    "path": f.file,
                    "line": f.line_start,
                    "side": "RIGHT",
                    "body": self.format_inline_comment(f),
                }
                for f in to_publish
            ]
            review_resp = await self._client.create_pull_request_review(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                commit_id=result.pr.head_sha,
                body=f"ReflexiGuard posted {len(to_publish)} inline diagnostic(s).",
                comments=review_payload,
                event="COMMENT",
                deadline=deadline,
            )
            if isinstance(review_resp.get("id"), int):
                comment_ids.append(int(review_resp["id"]))

            if self._store is not None:
                for f in to_publish:
                    comment_body = self.format_inline_comment(f)
                    self._store.upsert_published_finding(
                        fingerprint=f.fingerprint,
                        repo=repo_slug,
                        pr_number=result.pr.pr_number,
                        comment_id=comment_ids[0] if comment_ids else None,
                        body_sha256=sha256_text(comment_body),
                        head_sha=result.pr.head_sha,
                        status="active",
                    )

        if existing_summary_id is not None:
            upd = await self._client.update_issue_comment(
                result.pr.owner,
                result.pr.repo,
                existing_summary_id,
                summary_body,
                deadline=deadline,
            )
            if isinstance(upd.get("id"), int):
                comment_ids.append(int(upd["id"]))
            summary_action = "updated"
        else:
            created = await self._client.create_issue_comment(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                summary_body,
                deadline=deadline,
            )
            if isinstance(created.get("id"), int):
                comment_ids.append(int(created["id"]))
            summary_action = "created"

        esc_attempted, esc_succeeded, esc_errors = await self._apply_human_escalation(
            result=result,
            existing_escalation_fps=existing_escalation_fps,
            deadline=deadline,
        )

        return PublishSummary(
            dry_run=False,
            published_inline=len(to_publish),
            skipped_duplicate=skipped_duplicate,
            stale_existing=stale_existing,
            summary_action=summary_action,
            comment_ids=tuple(comment_ids),
            summary_body=summary_body,
            escalation_applied=esc_succeeded,
            escalation_attempted=esc_attempted,
            escalation_succeeded=esc_succeeded,
            escalation_errors=esc_errors,
        )
