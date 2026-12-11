"""Idempotent GitHub PR review publisher with diff-line mapping, review events, and fallbacks."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from reflexiguard.cache.keys import sha256_text
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import GitHubAPIError
from reflexiguard.core.models import (
    ChangedFile,
    FileChangeStatus,
    Finding,
    ReviewResult,
    ReviewStatus,
    Severity,
)
from reflexiguard.github.client import GitHubClient
from reflexiguard.github.diff import ParsedFileDiff, ParsedHunk
from reflexiguard.validation.findings import redact_secret_text
from reflexiguard.validation.fingerprint import (
    extract_fingerprints_from_body,
    format_fingerprint_marker,
    format_summary_marker,
    is_summary_comment_body,
)
from reflexiguard.validation.presentation import (
    build_github_file_url,
    classify_finding_domain,
    describe_finding,
)


class ReviewEvent(StrEnum):
    """GitHub Pull Request Review status events."""

    COMMENT = "COMMENT"
    APPROVE = "APPROVE"
    REQUEST_CHANGES = "REQUEST_CHANGES"


@dataclass(frozen=True, slots=True)
class ReviewPostingPolicy:
    """Explicit policy controlling automated and manual PR review statuses."""

    mode: Literal["comment_only", "policy_auto", "manual_only"] = "comment_only"
    allow_auto_approve: bool = False
    block_on_severities: tuple[str, ...] = ("CRITICAL", "HIGH")
    block_on_escalation: bool = False


@dataclass(frozen=True, slots=True)
class MappedComment:
    """Validated GitHub inline review comment mapped to changed diff line(s)."""

    finding: Finding
    payload: dict[str, Any]
    is_multiline: bool = False


@dataclass(frozen=True, slots=True)
class PublishSummary:
    """Result of publishing or dry-run formatting PR comments and final review status."""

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
    review_event: str = ReviewEvent.COMMENT.value
    review_id: int | None = None
    review_url: str | None = None
    failed_inline: int = 0
    summary_only_count: int = 0
    review_action: str = "none"
    error_code: str | None = None
    error_detail: str | None = None


def resolve_review_event(
    result: ReviewResult,
    *,
    policy: ReviewPostingPolicy | None = None,
    requested_event: ReviewEvent | None = None,
    explicit_authorization: bool = False,
) -> tuple[ReviewEvent, str]:
    """Determine the safest GitHub review event honoring policy & authorization safeguards."""
    active_policy = policy or ReviewPostingPolicy()

    if requested_event is not None:
        if requested_event == ReviewEvent.APPROVE:
            if explicit_authorization:
                return ReviewEvent.APPROVE, "explicit_user_authorization"
            if (
                active_policy.mode == "policy_auto"
                and active_policy.allow_auto_approve
                and result.status == ReviewStatus.COMPLETE
                and not result.findings
                and not result.escalated_to_human
                and not result.skipped
            ):
                return ReviewEvent.APPROVE, "clean_complete_policy_approved"
            return ReviewEvent.COMMENT, "approve_requires_explicit_policy_or_authorization"
        if requested_event == ReviewEvent.REQUEST_CHANGES:
            if explicit_authorization or active_policy.mode == "policy_auto":
                return ReviewEvent.REQUEST_CHANGES, "authorized_request_changes"
            return ReviewEvent.COMMENT, "request_changes_requires_explicit_policy_or_authorization"
        return ReviewEvent.COMMENT, "explicit_comment"

    if active_policy.mode != "policy_auto":
        return ReviewEvent.COMMENT, "default_comment_only_policy"

    blocking_set = {s.strip().upper() for s in active_policy.block_on_severities if s.strip()}
    if any(f.severity.value.upper() in blocking_set for f in result.findings):
        return ReviewEvent.REQUEST_CHANGES, "blocking_severity_finding"

    if active_policy.block_on_escalation and result.escalated_to_human:
        return ReviewEvent.REQUEST_CHANGES, "human_escalation_required"

    if (
        active_policy.allow_auto_approve
        and result.status == ReviewStatus.COMPLETE
        and not result.findings
        and not result.escalated_to_human
        and not result.skipped
    ):
        return ReviewEvent.APPROVE, "clean_complete_policy_approved"

    return ReviewEvent.COMMENT, "safe_comment_fallback"


def _hunk_right_lines(hunk: ParsedHunk) -> set[int]:
    """Return every valid RIGHT-side line number visible inside `hunk`."""
    if not hunk.raw_lines:
        return set(hunk.added_lines)
    lines_out: set[int] = set()
    cur_new = hunk.new_start
    for raw in hunk.raw_lines:
        if raw.startswith("+"):
            lines_out.add(cur_new)
            cur_new += 1
        elif raw.startswith("-") or raw.startswith("\\ No newline"):
            continue
        else:
            lines_out.add(cur_new)
            cur_new += 1
    return lines_out


def map_findings_to_comments(
    candidates: Sequence[Finding],
    *,
    pr_files: Sequence[ChangedFile],
    diff_files: Sequence[ParsedFileDiff] | None = None,
    format_body: Any,
) -> tuple[list[MappedComment], list[Finding]]:
    """Map findings onto valid single/multiline GitHub diff positions, falling back to summary."""
    file_by_path: dict[str, ChangedFile] = {
        fc.path.replace("\\", "/").lstrip("./"): fc for fc in pr_files
    }
    diff_by_path: dict[str, ParsedFileDiff] = {
        df.path.replace("\\", "/").lstrip("./"): df for df in (diff_files or ())
    }

    mapped: list[MappedComment] = []
    summary_only: list[Finding] = []
    blocked_statuses = {
        FileChangeStatus.DELETED,
        FileChangeStatus.BINARY,
        FileChangeStatus.GENERATED,
    }

    for finding in candidates:
        norm_path = finding.file.replace("\\", "/").lstrip("./")
        fc = file_by_path.get(norm_path)
        df = diff_by_path.get(norm_path)

        if df is not None:
            if df.status in blocked_statuses or df.is_binary:
                summary_only.append(finding)
                continue
            hunk_line_sets = [_hunk_right_lines(h) for h in df.hunks]
            matching_hunk = next(
                (hset for hset in hunk_line_sets if finding.line_start in hset),
                None,
            )
            if matching_hunk is None and finding.line_start not in df.added_lines:
                summary_only.append(finding)
                continue
            body_str = str(format_body(finding))
            if (
                finding.line_end > finding.line_start
                and matching_hunk is not None
                and finding.line_end in matching_hunk
            ):
                mapped.append(
                    MappedComment(
                        finding=finding,
                        is_multiline=True,
                        payload={
                            "path": norm_path,
                            "start_line": finding.line_start,
                            "start_side": "RIGHT",
                            "line": finding.line_end,
                            "side": "RIGHT",
                            "body": body_str,
                        },
                    )
                )
            else:
                mapped.append(
                    MappedComment(
                        finding=finding,
                        is_multiline=False,
                        payload={
                            "path": norm_path,
                            "line": finding.line_start,
                            "side": "RIGHT",
                            "body": body_str,
                        },
                    )
                )
            continue

        if fc is None or fc.status in blocked_statuses:
            summary_only.append(finding)
            continue
        added_set = set(fc.added_lines)
        if finding.line_start not in added_set:
            summary_only.append(finding)
            continue
        body_str = str(format_body(finding))
        if finding.line_end > finding.line_start and all(
            ln in added_set for ln in range(finding.line_start, finding.line_end + 1)
        ):
            mapped.append(
                MappedComment(
                    finding=finding,
                    is_multiline=True,
                    payload={
                        "path": norm_path,
                        "start_line": finding.line_start,
                        "start_side": "RIGHT",
                        "line": finding.line_end,
                        "side": "RIGHT",
                        "body": body_str,
                    },
                )
            )
        else:
            mapped.append(
                MappedComment(
                    finding=finding,
                    is_multiline=False,
                    payload={
                        "path": norm_path,
                        "line": finding.line_start,
                        "side": "RIGHT",
                        "body": body_str,
                    },
                )
            )

    return mapped, summary_only


class ReviewPublisher:
    """Publishes deduplicated inline PR review comments, summary, and final review status.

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
        posting_policy: ReviewPostingPolicy | None = None,
    ) -> None:
        self._client = client
        self._store = store
        self._dry_run = dry_run
        self._escalation_label = escalation_label
        self._fallback_reviewers = tuple(fallback_reviewers)
        self._posting_policy = posting_policy or ReviewPostingPolicy()

    @property
    def dry_run(self) -> bool:
        return self._dry_run

    @staticmethod
    def format_inline_comment(
        finding: Finding,
        *,
        repo: str | None = None,
        head_sha: str | None = None,
    ) -> str:
        """Format a structured inline PR review comment with embedded fingerprint marker."""
        info = describe_finding(
            rule_id=finding.rule_id,
            category=finding.category,
            severity=finding.severity.value,
            raw_message=finding.message,
            raw_suggested_fix=finding.suggested_fix,
        )
        sev_upper = finding.severity.value.upper()
        file_url = build_github_file_url(
            repo, head_sha, finding.file, finding.line_start, finding.line_end
        )
        span = (
            f"{finding.file}:L{finding.line_start}-L{finding.line_end}"
            if finding.line_end > finding.line_start
            else f"{finding.file}:L{finding.line_start}"
        )
        loc_display = f"[{span}]({file_url})" if file_url else f"`{span}`"
        lines = [
            f"**[{sev_upper}] {info['title']}**",
            f"**Domain:** {info['domain_label']} · **Classification:** {info['classification']} "
            f"· **Category:** {info['category_label']} · **Rule:** `{finding.rule_id}` "
            f"· **Source:** `{finding.source.value}` · **Stage:** `{finding.trace.stage}` "
            "· **Status:** Validated",
            "",
            f"**Why this is problematic:** {info['problem_description']}",
            "",
            f"**Potential impact:** {info['technical_impact']}",
            "",
            f"**Recommended fix:** {info['recommendation']}",
            "",
            f"- **Location:** {loc_display}",
            f"- **Finding ID:** `{finding.fingerprint[:16]}`",
            f"- **Confidence:** {finding.confidence:.2f}",
        ]
        if finding.cwe:
            lines.append(f"- **CWE:** `{finding.cwe}`")
        if finding.evidence:
            safe_ev = redact_secret_text(finding.evidence)
            lines.append(f"- **Evidence:** `{safe_ev}`")
        lines.append("")
        lines.append(format_fingerprint_marker(finding.fingerprint))
        return "\n".join(lines)

    @staticmethod
    def _append_category_coverage_section(lines: list[str], result: ReviewResult) -> None:
        cat_sel = getattr(result, "category_selection", None)
        if not (isinstance(cat_sel, dict) and isinstance(cat_sel.get("categories"), list)):
            return
        lines.extend(
            [
                "",
                "### Category Selection & Coverage",
                f"- **Resource Pressure:** `{cat_sel.get('pressure_level', 'normal')}`",
                "",
                "| Category | Status | Depth | Findings | Notes |",
                "| --- | --- | --- | ---: | --- |",
            ]
        )
        for item in cat_sel["categories"]:
            if not isinstance(item, dict):
                continue
            label = redact_secret_text(str(item.get("label") or item.get("category") or ""))
            cat_st = str(item.get("status") or "unknown").upper()
            depth = redact_secret_text(str(item.get("depth") or "none"))
            cnt = int(item.get("finding_count") or 0)
            reasons = item.get("reasons") or []
            note = redact_secret_text(str(reasons[0])) if reasons else ""
            lines.append(f"| {label} | `{cat_st}` | `{depth}` | {cnt} | {note[:140]} |")

    @staticmethod
    def _append_prioritized_findings_section(lines: list[str], result: ReviewResult) -> None:
        sev_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        prioritized = sorted(result.findings, key=lambda f: (sev_rank[f.severity], f.file))
        if not prioritized:
            lines.extend(["", "No validated security or code-quality issues were reported."])
            return
        lines.extend(["", "### Most Important Problems"])
        repo_full = f"{result.pr.owner}/{result.pr.repo}"
        for finding in prioritized[:25]:
            info = describe_finding(
                rule_id=finding.rule_id,
                category=finding.category,
                severity=finding.severity.value,
                raw_message=finding.message,
                raw_suggested_fix=finding.suggested_fix,
            )
            file_url = build_github_file_url(
                repo_full,
                result.pr.head_sha,
                finding.file,
                finding.line_start,
                finding.line_end,
            )
            loc_str = (
                f"[{finding.file}:{finding.line_start}]({file_url})"
                if file_url
                else f"`{finding.file}:{finding.line_start}`"
            )
            cwe_part = f" · `{finding.cwe}`" if finding.cwe else ""
            lines.append(
                f"- **[{finding.severity.value.upper()}] {info['title']}** "
                f"({info['domain_label']} · {loc_str} · `{finding.rule_id}`{cwe_part}) — "
                f"{info['problem_description'][:160]}"
            )
        if len(prioritized) > 25:
            lines.append(f"- ... and {len(prioritized) - 25} more findings.")

    @staticmethod
    def _append_unplaced_findings_section(
        lines: list[str],
        unplaced: Sequence[Finding],
    ) -> None:
        if not unplaced:
            return
        lines.extend(
            [
                "",
                "### Findings Placed in Summary (Not Attached to Changed Lines)",
            ]
        )
        seen_fp: set[str] = set()
        for finding in unplaced:
            if finding.fingerprint in seen_fp:
                continue
            seen_fp.add(finding.fingerprint)
            info = describe_finding(
                rule_id=finding.rule_id,
                category=finding.category,
                severity=finding.severity.value,
                raw_message=finding.message,
                raw_suggested_fix=finding.suggested_fix,
            )
            lines.append(
                f"- **[{finding.severity.value.upper()}] {info['title']}** "
                f"(`{finding.file}:{finding.line_start}-{finding.line_end}`): "
                f"{info['explanation']} **Fix:** {info['recommendation']}"
            )

    @staticmethod
    def format_summary_comment(
        result: ReviewResult,
        *,
        inline_count: int = 0,
        skipped_duplicates: int = 0,
        stale_count: int = 0,
        review_event: ReviewEvent = ReviewEvent.COMMENT,
        summary_only_findings: Sequence[Finding] = (),
        failed_inline_findings: Sequence[Finding] = (),
    ) -> str:
        """Render the idempotent top-level PR summary markdown body."""
        counts = Counter(f.severity for f in result.findings)
        domain_counts = Counter(classify_finding_domain(f.category) for f in result.findings)
        security_count = domain_counts.get("security", 0)
        bug_count = domain_counts.get("correctness", 0)
        quality_count = domain_counts.get("code_quality", 0)
        repo_slug = f"{result.pr.owner}/{result.pr.repo}#{result.pr.pr_number}"

        lines = [
            f"## ReflexiGuard Review (`{repo_slug}`)",
            "",
            f"- **Review Status:** `{result.status.value}`",
            f"- **PR Review Decision:** `{review_event.value}`",
            f"- **Head SHA:** `{result.pr.head_sha[:12]}`",
            f"- **Total Validated Findings:** {len(result.findings)} "
            f"(inline={inline_count}, deduped_existing={skipped_duplicates}, "
            f"summary_only={len(summary_only_findings)}, stale={stale_count})",
            f"- **Category Summary:** Security={security_count}, "
            f"Correctness & Bugs={bug_count}, "
            f"General Code Quality={quality_count}",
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
                lines.append(f"- {redact_secret_text(reason)}")
            for skipped in result.skipped[:15]:
                lines.append(f"- Skipped `{skipped.task}`: {redact_secret_text(skipped.reason)}")

        ReviewPublisher._append_prioritized_findings_section(lines, result)
        ReviewPublisher._append_category_coverage_section(lines, result)
        ReviewPublisher._append_unplaced_findings_section(
            lines, [*summary_only_findings, *failed_inline_findings]
        )

        if result.escalated_to_human:
            lines.extend(["", "### Human Escalation Required"])
            for reason in result.escalation_reasons or ("Explicit human review required (A4).",):
                lines.append(f"- {redact_secret_text(reason)}")

        lines.extend(["", "### Recommended Next Steps"])
        if review_event == ReviewEvent.REQUEST_CHANGES:
            lines.append(
                "- Resolve the high/critical findings above, push updated commits, and re-run "
                "ReflexiGuard review before merging."
            )
            lines.append(
                "- *Note:* `REQUEST_CHANGES` sets the GitHub PR review status; actual merge "
                "blocking depends on your repository branch-protection or ruleset settings."
            )
        elif review_event == ReviewEvent.APPROVE:
            lines.append("- No blocking issues were identified under the active review policy.")
        elif counts[Severity.CRITICAL] > 0 or counts[Severity.HIGH] > 0:
            lines.append(
                "- Prioritize fixing Critical and High severity findings before merging, then "
                "re-run verification checks."
            )
        elif result.findings:
            lines.append("- Review the medium/low advisories above and confirm intended behavior.")
        else:
            lines.append("- Proceed with normal maintainer verification and test checks.")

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
        """Idempotently apply escalation label and fallback reviewers on GitHub."""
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

    async def _collect_existing_state(
        self,
        *,
        result: ReviewResult,
        deadline: Deadline | None,
    ) -> tuple[set[str], set[str], set[str], int | None]:
        existing_fps: set[str] = set()
        existing_escalation_fps: set[str] = set()
        existing_review_fps: set[str] = set()
        existing_summary_id: int | None = None

        repo_slug = f"{result.pr.owner}/{result.pr.repo}"
        if self._store is not None:
            for row in self._store.list_published_findings(
                repo=repo_slug,
                pr_number=result.pr.pr_number,
            ):
                fp = row.get("fingerprint")
                if not isinstance(fp, str):
                    continue
                st_val = str(row.get("status") or "")
                if st_val == "escalation":
                    existing_escalation_fps.add(fp)
                elif st_val.startswith("review:"):
                    existing_review_fps.add(fp)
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
                existing_fps.update(extract_fingerprints_from_body(str(comment.get("body") or "")))

            issue_comments = await self._client.list_issue_comments(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                deadline=deadline,
            )
            for ic in issue_comments:
                body = str(ic.get("body") or "")
                if is_summary_comment_body(body, result.pr.pr_number) and isinstance(
                    ic.get("id"), int
                ):
                    existing_summary_id = int(ic["id"])

        return existing_fps, existing_escalation_fps, existing_review_fps, existing_summary_id

    async def _submit_formal_review(
        self,
        *,
        result: ReviewResult,
        to_publish_mapped: list[MappedComment],
        summary_body: str,
        summary_only_findings: list[Finding],
        resolved_event: ReviewEvent,
        explicit_publish: bool,
        skipped_duplicate: int,
        stale_existing: int,
        review_idem_fp: str,
        deadline: Deadline | None,
    ) -> tuple[str, int | None, str | None, int, int, str, list[int]]:
        assert self._client is not None
        comment_ids: list[int] = []
        posted_inline_count = 0
        failed_inline_count = 0
        review_payload = [m.payload for m in to_publish_mapped]
        review_body_for_api = (
            summary_body
            if (explicit_publish or resolved_event != ReviewEvent.COMMENT)
            else f"ReflexiGuard posted {len(review_payload)} inline diagnostic(s)."
        )
        try:
            review_resp = await self._client.create_pull_request_review(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                commit_id=result.pr.head_sha,
                body=review_body_for_api,
                comments=review_payload,
                event=resolved_event.value,
                deadline=deadline,
            )
            posted_inline_count = len(review_payload)
        except GitHubAPIError as exc:
            if exc.code != "GITHUB_HTTP_422" or not review_payload:
                raise
            failed_inline_findings = [m.finding for m in to_publish_mapped]
            failed_inline_count = len(failed_inline_findings)
            summary_body = self.format_summary_comment(
                result,
                inline_count=0,
                skipped_duplicates=skipped_duplicate,
                stale_count=stale_existing,
                review_event=resolved_event,
                summary_only_findings=summary_only_findings,
                failed_inline_findings=failed_inline_findings,
            )
            review_resp = await self._client.create_pull_request_review(
                result.pr.owner,
                result.pr.repo,
                result.pr.pr_number,
                commit_id=result.pr.head_sha,
                body=summary_body,
                comments=[],
                event=resolved_event.value,
                deadline=deadline,
            )

        review_id = int(review_resp["id"]) if isinstance(review_resp.get("id"), int) else None
        if review_id is not None:
            comment_ids.append(review_id)
        review_url = (
            str(review_resp["html_url"]) if isinstance(review_resp.get("html_url"), str) else None
        )

        if self._store is not None:
            repo_slug = f"{result.pr.owner}/{result.pr.repo}"
            if posted_inline_count > 0:
                for item in to_publish_mapped:
                    comment_body = str(item.payload["body"])
                    self._store.upsert_published_finding(
                        fingerprint=item.finding.fingerprint,
                        repo=repo_slug,
                        pr_number=result.pr.pr_number,
                        comment_id=review_id,
                        body_sha256=sha256_text(comment_body),
                        head_sha=result.pr.head_sha,
                        status="active",
                    )
            self._store.upsert_published_finding(
                fingerprint=review_idem_fp,
                repo=repo_slug,
                pr_number=result.pr.pr_number,
                comment_id=review_id,
                body_sha256=sha256_text(summary_body),
                head_sha=result.pr.head_sha,
                status=f"review:{resolved_event.value}",
            )

        return (
            summary_body,
            review_id,
            review_url,
            posted_inline_count,
            failed_inline_count,
            "submitted",
            comment_ids,
        )

    async def _upsert_summary_comment(
        self,
        *,
        result: ReviewResult,
        summary_body: str,
        existing_summary_id: int | None,
        deadline: Deadline | None,
    ) -> tuple[str, int | None]:
        assert self._client is not None
        if existing_summary_id is not None:
            upd = await self._client.update_issue_comment(
                result.pr.owner,
                result.pr.repo,
                existing_summary_id,
                summary_body,
                deadline=deadline,
            )
            cid = int(upd["id"]) if isinstance(upd.get("id"), int) else None
            return "updated", cid
        created = await self._client.create_issue_comment(
            result.pr.owner,
            result.pr.repo,
            result.pr.pr_number,
            summary_body,
            deadline=deadline,
        )
        cid = int(created["id"]) if isinstance(created.get("id"), int) else None
        return "created", cid

    async def publish(
        self,
        result: ReviewResult,
        *,
        inline_candidates: Sequence[Finding] | None = None,
        diff_files: Sequence[ParsedFileDiff] | None = None,
        review_event: ReviewEvent | None = None,
        posting_policy: ReviewPostingPolicy | None = None,
        explicit_publish: bool = False,
        deadline: Deadline | None = None,
    ) -> PublishSummary:
        """Publish inline comments, summary, and review status idempotently."""
        policy = posting_policy or self._posting_policy
        resolved_event, _decision_reason = resolve_review_event(
            result,
            policy=policy,
            requested_event=review_event,
            explicit_authorization=explicit_publish,
        )

        if policy.mode == "manual_only" and not explicit_publish and not self._dry_run:
            summary_body = self.format_summary_comment(result, review_event=resolved_event)
            return PublishSummary(
                dry_run=True,
                published_inline=0,
                skipped_duplicate=0,
                stale_existing=0,
                summary_action="skipped_policy",
                summary_body=summary_body,
                review_event=resolved_event.value,
                review_action="skipped_policy",
            )

        inline_source = list(
            inline_candidates if inline_candidates is not None else result.findings
        )
        inline_fp_set = {f.fingerprint for f in inline_source}
        non_inline = [f for f in result.findings if f.fingerprint not in inline_fp_set]

        repo_full = f"{result.pr.owner}/{result.pr.repo}"
        mapped_all, unmapped_inline = map_findings_to_comments(
            inline_source,
            pr_files=result.pr.files,
            diff_files=diff_files,
            format_body=lambda f: self.format_inline_comment(
                f, repo=repo_full, head_sha=result.pr.head_sha
            ),
        )
        summary_only_findings = [*non_inline, *unmapped_inline]

        (
            existing_fps,
            existing_escalation_fps,
            existing_review_fps,
            existing_summary_id,
        ) = await self._collect_existing_state(result=result, deadline=deadline)
        stale_existing = len(existing_fps - {f.fingerprint for f in result.findings})
        to_publish_mapped = [m for m in mapped_all if m.finding.fingerprint not in existing_fps]
        skipped_duplicate = len(mapped_all) - len(to_publish_mapped)

        summary_body = self.format_summary_comment(
            result,
            inline_count=len(to_publish_mapped),
            skipped_duplicates=skipped_duplicate,
            stale_count=stale_existing,
            review_event=resolved_event,
            summary_only_findings=summary_only_findings,
        )

        if self._dry_run or self._client is None:
            return PublishSummary(
                dry_run=True,
                published_inline=len(to_publish_mapped),
                skipped_duplicate=skipped_duplicate,
                stale_existing=stale_existing,
                summary_action="dry_run",
                summary_body=summary_body,
                review_event=resolved_event.value,
                summary_only_count=len(summary_only_findings),
                review_action="dry_run",
            )

        repo_slug = f"{result.pr.owner}/{result.pr.repo}"
        review_idem_fp = sha256_text(
            f"review:{repo_slug}#{result.pr.pr_number}:{result.pr.head_sha}:{resolved_event.value}"
        )
        if explicit_publish and review_idem_fp in existing_review_fps and not to_publish_mapped:
            return PublishSummary(
                dry_run=False,
                published_inline=0,
                skipped_duplicate=skipped_duplicate,
                stale_existing=stale_existing,
                summary_action="already_published",
                summary_body=summary_body,
                review_event=resolved_event.value,
                summary_only_count=len(summary_only_findings),
                review_action="already_published",
            )

        comment_ids: list[int] = []
        posted_inline_count = 0
        failed_inline_count = 0
        review_id: int | None = None
        review_url: str | None = None
        review_action = "none"

        if explicit_publish or resolved_event != ReviewEvent.COMMENT or to_publish_mapped:
            (
                summary_body,
                review_id,
                review_url,
                posted_inline_count,
                failed_inline_count,
                review_action,
                rev_cids,
            ) = await self._submit_formal_review(
                result=result,
                to_publish_mapped=to_publish_mapped,
                summary_body=summary_body,
                summary_only_findings=summary_only_findings,
                resolved_event=resolved_event,
                explicit_publish=explicit_publish,
                skipped_duplicate=skipped_duplicate,
                stale_existing=stale_existing,
                review_idem_fp=review_idem_fp,
                deadline=deadline,
            )
            comment_ids.extend(rev_cids)

        summary_action = "embedded_in_review"
        if not explicit_publish:
            summary_action, sum_cid = await self._upsert_summary_comment(
                result=result,
                summary_body=summary_body,
                existing_summary_id=existing_summary_id,
                deadline=deadline,
            )
            if sum_cid is not None:
                comment_ids.append(sum_cid)

        esc_attempted, esc_succeeded, esc_errors = await self._apply_human_escalation(
            result=result,
            existing_escalation_fps=existing_escalation_fps,
            deadline=deadline,
        )

        return PublishSummary(
            dry_run=False,
            published_inline=posted_inline_count,
            skipped_duplicate=skipped_duplicate,
            stale_existing=stale_existing,
            summary_action=summary_action,
            comment_ids=tuple(comment_ids),
            summary_body=summary_body,
            escalation_applied=esc_succeeded,
            escalation_attempted=esc_attempted,
            escalation_succeeded=esc_succeeded,
            escalation_errors=esc_errors,
            review_event=resolved_event.value,
            review_id=review_id,
            review_url=review_url,
            failed_inline=failed_inline_count,
            summary_only_count=len(summary_only_findings) + failed_inline_count,
            review_action=review_action,
        )


__all__ = [
    "MappedComment",
    "PublishSummary",
    "ReviewEvent",
    "ReviewPostingPolicy",
    "ReviewPublisher",
    "map_findings_to_comments",
    "resolve_review_event",
]
