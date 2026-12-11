"""Single production ReviewOrchestrator for A0/A1 GitHub and local PR reviews."""

from __future__ import annotations

import time
import uuid
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from reflexiguard.analysis.incremental import (
    FileClassification,
    SafeWorkdir,
    classify_changed_files,
    compute_content_sha256,
    validate_relative_repo_path,
)
from reflexiguard.analysis.scanners import DeterministicScanner
from reflexiguard.analysis.symbols import SymbolIndex
from reflexiguard.cache.keys import normalize_newlines
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import (
    DeadlineExceededError,
    GitHubAPIError,
    ReflexiGuardError,
    ValidationFailureError,
)
from reflexiguard.core.llm_stage import LLMPipelineOutput, run_llm_review_stage
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    ChangedUnit,
    DecisionRecord,
    FileChangeStatus,
    Finding,
    PRContext,
    ReviewResult,
    ReviewStatus,
    SkippedTask,
    StageResult,
)
from reflexiguard.core.pipeline import StaticAnalysisPipeline, StaticPipelineOutput
from reflexiguard.core.policy_stage import run_policy_routing_stage
from reflexiguard.github.client import GitHubClient
from reflexiguard.github.diff import ParsedFileDiff, parse_unified_diff, summarize_file_patch
from reflexiguard.github.publisher import PublishSummary, ReviewPostingPolicy, ReviewPublisher
from reflexiguard.llm.estimator import LLMTimeEstimator
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.obs.metrics import MetricsCollector
from reflexiguard.obs.report import write_perf_report
from reflexiguard.policy.categories import (
    CategorySelectionPlan,
    finalize_category_statuses,
    plan_review_categories,
)
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.resources.scheduler import PriorityTaskScheduler
from reflexiguard.rid import (
    RevalidationFailureRecord,
    SuppressionRecord,
    enforce_stored_invariants,
)
from reflexiguard.validation.dedupe import deduplicate_findings
from reflexiguard.validation.findings import redact_secret_text
from reflexiguard.validation.presentation import extract_code_context


def _status_from_gh_file(raw_status: str) -> FileChangeStatus:
    mapping = {
        "added": FileChangeStatus.ADDED,
        "modified": FileChangeStatus.MODIFIED,
        "removed": FileChangeStatus.DELETED,
        "deleted": FileChangeStatus.DELETED,
        "renamed": FileChangeStatus.RENAMED,
        "unchanged": FileChangeStatus.UNCHANGED,
    }
    return mapping.get(raw_status.lower(), FileChangeStatus.MODIFIED)


class ReviewOrchestrator:
    """Coordinates PR ingestion, classification, static analysis, validation, and publishing."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        store: SQLiteStore | None = None,
        resources: ResourceManager | None = None,
        scheduler: PriorityTaskScheduler | None = None,
        symbol_index: SymbolIndex | None = None,
        scanners: Sequence[DeterministicScanner] | None = None,
        llm_provider: LLMProvider | None = None,
        logger: StructuredLogger | None = None,
        log_dir: Path | None = None,
        report_dir: Path | None = None,
    ) -> None:
        self._settings = settings or Settings()
        self._store = store
        self._resources = resources or ResourceManager()
        self._scheduler = scheduler or PriorityTaskScheduler(
            llm_slots=self._settings.resources.llm_slots,
            max_queue_size=self._settings.resources.llm_queue_maxsize,
        )
        self._symbol_index = symbol_index
        self._scanners = list(scanners) if scanners is not None else None
        self._llm_provider = llm_provider
        self._logger = logger
        base_artifacts = self._settings.storage.db_path.parent
        self._log_dir = log_dir or (base_artifacts / "logs")
        self._report_dir = report_dir or (base_artifacts / "reports")
        self.last_publish_summary: PublishSummary | None = None

    def _new_logger(self, run_id: str, pr_label: str, head_sha: str) -> StructuredLogger:
        if self._logger is not None:
            return self._logger
        log_path = self._log_dir / f"{run_id}.jsonl"
        return StructuredLogger(log_path, run_id=run_id, pr=pr_label, head_sha=head_sha)

    def _resolve_execution_mode(
        self,
        *,
        arm: Arm | None,
        route_with_policy: bool,
        deadline: Deadline | None,
    ) -> tuple[bool, Arm, Deadline, str]:
        policy_active = route_with_policy or arm is None or arm == Arm.A4_ESCALATE
        if policy_active:
            active_dl = deadline or Deadline.from_arm(
                self._settings.timeouts, self._settings.policy.max_review_depth
            )
            return True, Arm.A1_STATIC, active_dl, "auto"
        assert arm is not None
        active_dl = deadline or Deadline.from_arm(self._settings.timeouts, arm)
        return False, arm, active_dl, arm.value

    async def review_pull_request(
        self,
        *,
        client: GitHubClient,
        owner: str,
        repo: str,
        pr_number: int,
        arm: Arm | None = Arm.A1_STATIC,
        route_with_policy: bool = False,
        dry_run: bool = True,
        deadline: Deadline | None = None,
        write_report: bool = False,
        expected_head_sha: str | None = None,
        stale_sha_checker: Callable[[str], bool] | None = None,
    ) -> ReviewResult:
        """Execute a full bounded A0-A4 review on a GitHub Pull Request."""
        policy_active, effective_arm, active_deadline, mode_label = self._resolve_execution_mode(
            arm=arm,
            route_with_policy=route_with_policy,
            deadline=deadline,
        )
        run_id = f"run_{uuid.uuid4().hex[:12]}"
        started_wall = time.time()
        started_mono = time.monotonic()
        metrics = MetricsCollector(run_id)
        pr_label = f"{owner}/{repo}#{pr_number}"
        logger = self._new_logger(run_id, pr_label, "pending")

        async def _execute() -> ReviewResult:
            stage_results: list[StageResult] = []
            partial_reasons: list[str] = []
            skipped: list[SkippedTask] = []

            fetch_start = time.monotonic()
            pr_meta = await client.get_pull_request(
                owner,
                repo,
                pr_number,
                deadline=active_deadline,
            )
            head_sha = str((pr_meta.get("head") or {}).get("sha") or "HEAD")
            base_sha = str((pr_meta.get("base") or {}).get("sha") or "BASE")
            title = str(pr_meta.get("title") or "")
            description = str(pr_meta.get("body") or "")
            author = str((pr_meta.get("user") or {}).get("login") or "")

            gh_files = await client.list_pull_request_files(
                owner,
                repo,
                pr_number,
                deadline=active_deadline,
            )

            changed_files: list[ChangedFile] = []
            patches_by_path: dict[str, str] = {}
            diff_bytes = 0
            for item in gh_files:
                filename = str(item.get("filename") or "")
                prev = item.get("previous_filename")
                patch_str = str(item.get("patch") or "")
                diff_bytes += len(patch_str.encode("utf-8", errors="ignore"))
                summary = summarize_file_patch(patch_str)
                status = _status_from_gh_file(str(item.get("status") or "modified"))
                patches_by_path[filename] = patch_str
                changed_files.append(
                    ChangedFile(
                        path=filename,
                        previous_path=str(prev) if prev else None,
                        status=status,
                        bytes_size=int(item.get("changes") or 0) * 80
                        if item.get("bytes_size") is None
                        else int(item.get("bytes_size") or 0),
                        added_lines=summary.added_lines,
                        deleted_lines=summary.deleted_lines,
                    )
                )

            if diff_bytes > self._settings.budget.max_diff_bytes:
                partial_reasons.append("diff_bytes_budget_exceeded")

            stage_results.append(
                StageResult(
                    name="github_fetch",
                    arm=effective_arm,
                    status=ReviewStatus.COMPLETE,
                    duration_sec=max(0.0, time.monotonic() - fetch_start),
                )
            )

            classifications = classify_changed_files(changed_files, budget=self._settings.budget)
            pr_ctx = PRContext(
                owner=owner,
                repo=repo,
                pr_number=pr_number,
                title=title,
                description=description,
                author=author,
                base_sha=base_sha,
                head_sha=head_sha,
                files=tuple(c.file for c in classifications),
                diff_bytes=diff_bytes,
            )

            file_bytes_by_path: dict[str, bytes] = {}
            with SafeWorkdir() as workdir:
                for entry in classifications:
                    if entry.skip_reason is not None:
                        continue
                    try:
                        active_deadline.check("fetch_pr_file_content")
                        raw = await client.get_file_content(
                            owner,
                            repo,
                            entry.file.path,
                            head_sha,
                            deadline=active_deadline,
                            max_bytes=self._settings.budget.max_bytes_per_file,
                        )
                    except GitHubAPIError as exc:
                        partial_reasons.append(f"file_fetch_failed:{entry.file.path}:{exc.code}")
                        skipped.append(
                            SkippedTask(
                                task=f"file:{entry.file.path}",
                                reason=exc.code or "fetch_failed",
                            )
                        )
                        continue
                    except DeadlineExceededError:
                        partial_reasons.append("deadline_exceeded_during_file_fetch")
                        skipped.append(
                            SkippedTask(
                                task=f"file:{entry.file.path}",
                                reason="deadline_exceeded",
                            )
                        )
                        break

                    if raw is not None:
                        workdir.write_file(entry.file.path, raw)
                        file_bytes_by_path[entry.file.path] = raw

                result = await self._run_pipeline_and_finalize(
                    run_id=run_id,
                    pr_ctx=pr_ctx,
                    workdir=workdir.root,
                    classifications=classifications,
                    file_bytes_by_path=file_bytes_by_path,
                    patches_by_path=patches_by_path,
                    prior_stages=stage_results,
                    prior_partial_reasons=partial_reasons,
                    prior_skipped=skipped,
                    arm=effective_arm,
                    route_with_policy=policy_active,
                    deadline=active_deadline,
                    client=client,
                    dry_run=dry_run,
                    metrics=metrics,
                    logger=logger,
                    started_wall=started_wall,
                    started_mono=started_mono,
                    write_report=write_report,
                    stale_sha_checker=(
                        lambda sha: (
                            (expected_head_sha is not None and sha != expected_head_sha)
                            or (stale_sha_checker is not None and stale_sha_checker(sha))
                        )
                    ),
                )
            return result

        sha_scope = expected_head_sha or "latest"
        singleflight_key = f"review:{owner}/{repo}#{pr_number}:{mode_label}:{sha_scope}"
        return await self._scheduler.run_singleflight(singleflight_key, _execute)

    async def review_local_diff(
        self,
        *,
        repo_root: Path,
        diff_text: str,
        owner: str = "local",
        repo: str = "self-review",
        pr_number: int = 1,
        base_sha: str = "HEAD",
        head_sha: str = "working-tree",
        arm: Arm | None = Arm.A1_STATIC,
        route_with_policy: bool = False,
        deadline: Deadline | None = None,
        write_report: bool = False,
    ) -> ReviewResult:
        """Run a deterministic local dry-run review over a git unified diff safely."""
        policy_active, effective_arm, active_deadline, _ = self._resolve_execution_mode(
            arm=arm,
            route_with_policy=route_with_policy,
            deadline=deadline,
        )
        run_id = f"self_{uuid.uuid4().hex[:12]}"
        started_wall = time.time()
        started_mono = time.monotonic()
        metrics = MetricsCollector(run_id)
        logger = self._new_logger(run_id, f"{owner}/{repo}#{pr_number}", head_sha)

        parsed = parse_unified_diff(diff_text)
        partial_reasons: list[str] = list(parsed.warnings)
        if parsed.truncated:
            partial_reasons.append("diff_truncated")

        changed_files: list[ChangedFile] = []
        patches_by_path: dict[str, str] = {}
        resolved_root = repo_root.resolve()

        for item in parsed.files:
            patches_by_path[item.path] = item.patch_text
            size = 0
            chash: str | None = None
            try:
                safe_rel = validate_relative_repo_path(item.path)
                target = (resolved_root / safe_rel).resolve()
                if (
                    target.is_relative_to(resolved_root)
                    and target.is_file()
                    and not target.is_symlink()
                ):
                    raw = target.read_bytes()
                    size = len(raw)
                    chash = compute_content_sha256(raw)
            except ValidationFailureError:
                pass
            changed_files.append(item.to_changed_file(bytes_size=size, content_sha256=chash))

        classifications = classify_changed_files(changed_files, budget=self._settings.budget)
        pr_ctx = PRContext(
            owner=owner,
            repo=repo,
            pr_number=pr_number,
            title="Local self-review",
            base_sha=base_sha,
            head_sha=head_sha,
            files=tuple(c.file for c in classifications),
            diff_bytes=len(diff_text.encode("utf-8", errors="ignore")),
        )

        active_paths = [c.file.path for c in classifications if c.skip_reason is None]
        file_bytes_by_path: dict[str, bytes] = {}
        skipped: list[SkippedTask] = []

        with SafeWorkdir() as workdir:
            try:
                copied = workdir.materialize_from_local(
                    resolved_root,
                    active_paths,
                    max_bytes=self._settings.budget.max_bytes_per_file,
                )
            except ValidationFailureError as exc:
                partial_reasons.append(f"unsafe_local_path:{exc.code}")
                copied = {}

            for rel, mat_path in copied.items():
                file_bytes_by_path[rel] = mat_path.read_bytes()

            return await self._run_pipeline_and_finalize(
                run_id=run_id,
                pr_ctx=pr_ctx,
                workdir=workdir.root,
                classifications=classifications,
                file_bytes_by_path=file_bytes_by_path,
                patches_by_path=patches_by_path,
                prior_stages=[],
                prior_partial_reasons=partial_reasons,
                prior_skipped=skipped,
                arm=effective_arm,
                route_with_policy=policy_active,
                deadline=active_deadline,
                client=None,
                dry_run=True,
                metrics=metrics,
                logger=logger,
                started_wall=started_wall,
                started_mono=started_mono,
                write_report=write_report,
            )

    async def _run_llm_arm_subset(
        self,
        *,
        arm: Arm,
        pr_ctx: PRContext,
        units_by_file: dict[str, list[ChangedUnit]],
        changed_by_path: dict[str, ChangedFile],
        file_lines_by_path: dict[str, list[str]],
        patches_by_path: dict[str, str],
        static_findings: tuple[Finding, ...],
        provider: LLMProvider,
        deadline: Deadline,
        include_test_suggestions: bool = True,
    ) -> LLMPipelineOutput:
        return await run_llm_review_stage(
            arm=arm,
            pr=pr_ctx,
            units_by_file=units_by_file,
            changed_files=changed_by_path,
            file_lines_by_path=file_lines_by_path,
            patches_by_path=patches_by_path,
            static_findings=static_findings,
            settings=self._settings,
            store=self._store,
            provider=provider,
            resources=self._resources,
            scheduler=self._scheduler,
            symbol_index=self._symbol_index,
            deadline=deadline,
            include_test_suggestions=include_test_suggestions,
        )

    async def _execute_policy_and_llm_stages(
        self,
        *,
        pr_ctx: PRContext,
        classifications: list[FileClassification],
        file_bytes_by_path: dict[str, bytes],
        patches_by_path: dict[str, str],
        output: StaticPipelineOutput,
        arm: Arm,
        route_with_policy: bool,
        deadline: Deadline,
        logger: StructuredLogger,
    ) -> tuple[
        list[StageResult],
        list[SkippedTask],
        list[str],
        list[Finding],
        list[Finding],
        int,
        int,
        int,
        list[DecisionRecord],
        bool,
        list[str],
        CategorySelectionPlan,
    ]:
        stages: list[StageResult] = []
        skipped: list[SkippedTask] = []
        partial_reasons: list[str] = []
        extra_findings: list[Finding] = []
        extra_inline: list[Finding] = []
        dropped_total = 0
        cache_hits = 0
        cache_misses = 0
        decisions: list[DecisionRecord] = []
        escalated_to_human = False
        escalation_reasons: list[str] = []

        sample = self._resources.sample_once()
        estimator = LLMTimeEstimator(settings=self._settings.llm, store=self._store)
        est_a2 = max(
            1.0,
            estimator.estimate_latency(
                model=self._settings.llm.model,
                prompt_tokens=600,
                expected_output_tokens=300,
            ).total_sec,
        )
        est_a3 = max(
            1.0,
            estimator.estimate_latency(
                model=self._settings.llm.deep_model or self._settings.llm.model,
                prompt_tokens=1600,
                expected_output_tokens=500,
            ).total_sec,
        )

        need_provider = route_with_policy or arm in (Arm.A2_LIGHT, Arm.A3_DEEP)
        if not need_provider:
            plan = plan_review_categories(
                classifications=classifications,
                static_findings=output.deduped_findings,
                units_by_file=output.units_by_file,
                decisions=(),
                settings=self._settings,
                remaining_budget_sec=deadline.remaining(),
                resource_sample=sample,
                llm_enabled=False,
                llm_available=False,
                est_a2_cost_sec=est_a2,
                est_a3_cost_sec=est_a3,
            )
            return (
                stages,
                skipped,
                partial_reasons,
                extra_findings,
                extra_inline,
                dropped_total,
                cache_hits,
                cache_misses,
                decisions,
                escalated_to_human,
                escalation_reasons,
                plan,
            )

        changed_by_path: dict[str, ChangedFile] = {c.file.path: c.file for c in classifications}
        file_lines_by_path: dict[str, list[str]] = {
            path: normalize_newlines(raw.decode("utf-8", errors="replace")).split("\n")
            for path, raw in file_bytes_by_path.items()
        }
        provider = self._llm_provider or OllamaProvider(
            settings=self._settings.llm,
            timeouts=self._settings.timeouts,
            resources=self._resources,
            scheduler=self._scheduler,
            logger=logger,
        )
        owns_provider = self._llm_provider is None
        llm_available = True
        category_plan: CategorySelectionPlan | None = None
        try:
            arm_batches: list[tuple[Arm, dict[str, list[ChangedUnit]]]] = []
            if route_with_policy:
                policy_out = await run_policy_routing_stage(
                    repo_slug=f"{pr_ctx.owner}/{pr_ctx.repo}",
                    units_by_file=output.units_by_file,
                    file_lines_by_path=file_lines_by_path,
                    patches_by_path=patches_by_path,
                    static_findings=output.deduped_findings,
                    settings=self._settings,
                    store=self._store,
                    provider=provider,
                    resources=self._resources,
                    deadline=deadline,
                    static_cache_hits=output.cache_hits,
                    static_cache_misses=output.cache_misses,
                    static_partial_reasons=output.partial_reasons,
                )
                stages.append(policy_out.stage_result)
                partial_reasons.extend(policy_out.partial_reasons)
                decisions.extend(policy_out.decisions)
                escalated_to_human = policy_out.escalated_to_human
                escalation_reasons.extend(policy_out.escalation_reasons)
                llm_available = not any(
                    "unavailable" in r.lower() or "unreachable" in r.lower()
                    for r in policy_out.partial_reasons
                )
                if policy_out.a2_units_by_file:
                    arm_batches.append((Arm.A2_LIGHT, policy_out.a2_units_by_file))
                if policy_out.a3_units_by_file:
                    arm_batches.append((Arm.A3_DEEP, policy_out.a3_units_by_file))
            elif arm in (Arm.A2_LIGHT, Arm.A3_DEEP):
                arm_batches.append((arm, output.units_by_file))

            category_plan = plan_review_categories(
                classifications=classifications,
                static_findings=output.deduped_findings,
                units_by_file=output.units_by_file,
                decisions=decisions,
                settings=self._settings,
                remaining_budget_sec=deadline.remaining(),
                resource_sample=self._resources.sample_once(),
                llm_enabled=True,
                llm_available=llm_available,
                est_a2_cost_sec=est_a2,
                est_a3_cost_sec=est_a3,
            )

            for target_arm, batch_units in arm_batches:
                llm_out = await self._run_llm_arm_subset(
                    arm=target_arm,
                    pr_ctx=pr_ctx,
                    units_by_file=batch_units,
                    changed_by_path=changed_by_path,
                    file_lines_by_path=file_lines_by_path,
                    patches_by_path=patches_by_path,
                    static_findings=output.deduped_findings,
                    provider=provider,
                    deadline=deadline,
                    include_test_suggestions=category_plan.include_llm_testing,
                )
                stages.extend(llm_out.stage_results)
                skipped.extend(llm_out.skipped_tasks)
                partial_reasons.extend(llm_out.partial_reasons)
                extra_findings.extend(llm_out.findings)
                extra_inline.extend(llm_out.inline_candidates)
                dropped_total += llm_out.dropped_findings
                cache_hits += llm_out.cache_hits
                cache_misses += llm_out.cache_misses
        finally:
            if owns_provider:
                await provider.aclose()

        assert category_plan is not None
        return (
            stages,
            skipped,
            partial_reasons,
            extra_findings,
            extra_inline,
            dropped_total,
            cache_hits,
            cache_misses,
            decisions,
            escalated_to_human,
            escalation_reasons,
            category_plan,
        )

    async def _publish_safely(
        self,
        *,
        preliminary: ReviewResult,
        inline_candidates: tuple[Finding, ...],
        patches_by_path: Mapping[str, str] | None = None,
        client: GitHubClient | None,
        dry_run: bool,
        arm: Arm,
        deadline: Deadline,
        stale_sha_checker: Callable[[str], bool] | None,
        partial_reasons: list[str],
    ) -> tuple[PublishSummary, StageResult]:
        pub_start = time.monotonic()
        if stale_sha_checker is not None and stale_sha_checker(preliminary.pr.head_sha):
            partial_reasons.append("stale_head_sha_superseded")
            summary = PublishSummary(
                dry_run=True,
                published_inline=0,
                skipped_duplicate=0,
                stale_existing=0,
                summary_action="superseded_skipped",
            )
            stage = StageResult(
                name="publish",
                arm=arm,
                status=ReviewStatus.PARTIAL,
                duration_sec=max(0.0, time.monotonic() - pub_start),
                reason="stale_head_sha_superseded",
            )
            return summary, stage

        posting_policy = ReviewPostingPolicy(
            mode=self._settings.github.review_posting_mode,
            allow_auto_approve=self._settings.github.allow_auto_approve,
            block_on_severities=self._settings.github.block_on_severities,
            block_on_escalation=self._settings.github.block_on_escalation,
        )
        publisher = ReviewPublisher(
            client=client,
            store=self._store,
            dry_run=dry_run,
            escalation_label=self._settings.github.escalation_label,
            fallback_reviewers=self._settings.github.codeowners_fallback,
            posting_policy=posting_policy,
        )
        diff_files: list[ParsedFileDiff] = []
        if patches_by_path:
            for fc in preliminary.pr.files:
                raw_patch = patches_by_path.get(fc.path, "")
                if not raw_patch:
                    continue
                ps = summarize_file_patch(raw_patch)
                diff_files.append(
                    ParsedFileDiff(
                        path=fc.path,
                        previous_path=fc.previous_path,
                        status=fc.status,
                        hunks=ps.hunks,
                        added_lines=ps.added_lines,
                        deleted_lines=ps.deleted_lines,
                        patch_text=raw_patch,
                    )
                )

        try:
            summary = await publisher.publish(
                preliminary,
                inline_candidates=inline_candidates,
                diff_files=diff_files or None,
                posting_policy=posting_policy,
                deadline=deadline,
            )
            if summary.escalation_errors:
                partial_reasons.append(f"escalation_partial:{';'.join(summary.escalation_errors)}")
            stage_status = (
                ReviewStatus.PARTIAL if summary.escalation_errors else ReviewStatus.COMPLETE
            )
            stage = StageResult(
                name="publish",
                arm=arm,
                status=stage_status,
                duration_sec=max(0.0, time.monotonic() - pub_start),
                reason="; ".join(summary.escalation_errors) if summary.escalation_errors else None,
            )
            return summary, stage
        except GitHubAPIError as exc:
            reason = redact_secret_text(f"publish_failed:{exc.code or exc}")
            partial_reasons.append(reason)
            summary = PublishSummary(
                dry_run=dry_run,
                published_inline=0,
                skipped_duplicate=0,
                stale_existing=0,
                summary_action="publish_failed",
                escalation_attempted=preliminary.escalated_to_human,
                escalation_succeeded=False,
                escalation_errors=(reason,),
            )
            stage = StageResult(
                name="publish",
                arm=arm,
                status=ReviewStatus.PARTIAL,
                duration_sec=max(0.0, time.monotonic() - pub_start),
                reason=reason,
            )
            return summary, stage

    @staticmethod
    def _build_safe_run_summary(
        *,
        final_result: ReviewResult,
        arm_label: str,
        pub_summary: PublishSummary,
        suppressed_invariants: Sequence[SuppressionRecord] = (),
        revalidation_failures: Sequence[RevalidationFailureRecord] = (),
        file_lines_by_path: Mapping[str, Sequence[str]] | None = None,
        category_selection: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sev_counts = Counter(f.severity.value for f in final_result.findings)
        arm_dist = Counter(d.chosen_arm.value for d in final_result.decisions)
        if not arm_dist:
            arm_dist[arm_label] = 1
        lines_lookup = file_lines_by_path or {}
        findings_preview = [
            {
                "fingerprint": f.fingerprint,
                "source": f.source.value,
                "stage": f.trace.stage,
                "model": f.trace.model,
                "cache_hit": f.trace.cache_hit,
                "validation_status": "validated",
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity.value,
                "confidence": f.confidence,
                "file": f.file,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "cwe": f.cwe,
                "evidence": redact_secret_text(f.evidence)[:200],
                "message": redact_secret_text(f.message)[:240],
                "suggested_fix": redact_secret_text(f.suggested_fix)[:320],
                "context_lines": extract_code_context(
                    lines_lookup.get(f.file, ()),
                    line_start=f.line_start,
                    line_end=f.line_end,
                ),
            }
            for f in final_result.findings[:50]
        ]
        files_reviewed = [
            {
                "path": fc.path,
                "status": fc.status.value,
                "language": fc.language,
                "skip_reason": fc.skip_reason,
            }
            for fc in final_result.pr.files[:100]
        ]
        # Store bounded, secret-redacted source previews for files with findings so RID can inspect
        # enclosing functions and call sites even across restarts without calling GitHub again.
        finding_files = list(dict.fromkeys(f.file for f in final_result.findings[:50]))
        file_sources_preview: dict[str, list[str]] = {}
        for fpath in finding_files[:25]:
            raw_lines = lines_lookup.get(fpath)
            if raw_lines:
                file_sources_preview[fpath] = [
                    redact_secret_text(str(ln)).rstrip("\r\n")[:240] for ln in raw_lines[:250]
                ]
        return {
            "findings": len(final_result.findings),
            "dropped": final_result.dropped_findings,
            "arm": arm_label,
            "arm_distribution": dict(sorted(arm_dist.items())),
            "severity_counts": dict(sorted(sev_counts.items())),
            "findings_preview": findings_preview,
            "files_reviewed": files_reviewed,
            "file_sources_preview": file_sources_preview,
            "escalated_to_human": final_result.escalated_to_human,
            "escalation_reasons": list(final_result.escalation_reasons),
            "escalation_attempted": pub_summary.escalation_attempted,
            "escalation_succeeded": pub_summary.escalation_succeeded,
            "escalation_errors": list(pub_summary.escalation_errors),
            "published_inline": pub_summary.published_inline,
            "failed_inline": pub_summary.failed_inline,
            "summary_only_count": pub_summary.summary_only_count,
            "summary_action": pub_summary.summary_action,
            "review_event": pub_summary.review_event,
            "review_action": pub_summary.review_action,
            "review_id": pub_summary.review_id,
            "review_url": pub_summary.review_url,
            "decisions_count": len(final_result.decisions),
            "suppressed_by_invariants": len(suppressed_invariants),
            "invariant_suppressions": [
                s.model_dump(mode="json") for s in suppressed_invariants[:50]
            ],
            "invariant_revalidation_failures": [
                r.model_dump(mode="json") for r in revalidation_failures[:50]
            ],
            "partial_reasons": list(final_result.partial_reasons),
            "timings": dict(final_result.timings),
            "category_selection": (
                category_selection
                if category_selection is not None
                else final_result.category_selection
            ),
        }

    async def _run_pipeline_and_finalize(
        self,
        *,
        run_id: str,
        pr_ctx: PRContext,
        workdir: Path,
        classifications: list[FileClassification],
        file_bytes_by_path: dict[str, bytes],
        patches_by_path: dict[str, str],
        prior_stages: list[StageResult],
        prior_partial_reasons: list[str],
        prior_skipped: list[SkippedTask],
        arm: Arm,
        route_with_policy: bool = False,
        deadline: Deadline,
        client: GitHubClient | None,
        dry_run: bool,
        metrics: MetricsCollector,
        logger: StructuredLogger,
        started_wall: float,
        started_mono: float,
        write_report: bool,
        stale_sha_checker: Callable[[str], bool] | None = None,
    ) -> ReviewResult:
        pipeline = StaticAnalysisPipeline(
            settings=self._settings,
            store=self._store,
            resources=self._resources,
            symbol_index=self._symbol_index,
            scanners=self._scanners,
        )
        repo_slug = f"{pr_ctx.owner}/{pr_ctx.repo}"
        partial_reasons = list(prior_partial_reasons)
        stages = list(prior_stages)
        skipped = list(prior_skipped)

        try:
            output = await pipeline.run(
                repo_slug=repo_slug,
                head_sha=pr_ctx.head_sha,
                workdir=workdir,
                classifications=classifications,
                file_bytes_by_path=file_bytes_by_path,
                patches_by_path=patches_by_path,
                arm=arm,
                deadline=deadline,
            )
        except ReflexiGuardError as exc:
            total_sec = max(0.0, time.monotonic() - started_mono)
            logger.log("ERROR", "review_failed", error=str(exc), code=exc.code)
            return ReviewResult(
                run_id=run_id,
                pr=pr_ctx,
                status=ReviewStatus.FAILED,
                partial_reasons=(*partial_reasons, f"{type(exc).__name__}: {exc}"),
                stages=tuple(stages),
                skipped=tuple(skipped),
                timings={"total_review_sec": total_sec},
            )

        stages.extend(output.stage_results)
        skipped.extend(output.skipped_tasks)
        partial_reasons.extend(output.partial_reasons)

        (
            dyn_stages,
            dyn_skipped,
            dyn_partials,
            dyn_findings,
            dyn_inline,
            dyn_dropped,
            dyn_hits,
            dyn_misses,
            decisions,
            escalated_to_human,
            escalation_reasons,
            category_plan,
        ) = await self._execute_policy_and_llm_stages(
            pr_ctx=pr_ctx,
            classifications=classifications,
            file_bytes_by_path=file_bytes_by_path,
            patches_by_path=patches_by_path,
            output=output,
            arm=arm,
            route_with_policy=route_with_policy,
            deadline=deadline,
            logger=logger,
        )
        stages.extend(dyn_stages)
        skipped.extend(dyn_skipped)
        partial_reasons.extend(dyn_partials)

        combined_findings = deduplicate_findings([*output.deduped_findings, *dyn_findings])
        combined_inline = deduplicate_findings([*output.inline_candidates, *dyn_inline])
        file_lines_by_path = {
            p: raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").split("\n")
            for p, raw in file_bytes_by_path.items()
        }
        revalidation_failures: list[RevalidationFailureRecord] = []
        combined_findings, combined_inline, suppressed_invs = enforce_stored_invariants(
            self._store,
            run_id=run_id,
            repo=repo_slug,
            pr_number=pr_ctx.pr_number,
            findings=combined_findings,
            inline_candidates=combined_inline,
            file_lines_by_path=file_lines_by_path,
            units_by_file=output.units_by_file,
            source_commit_sha=pr_ctx.head_sha,
            revalidation_failures_out=revalidation_failures,
        )
        final_cat_plan = finalize_category_statuses(
            category_plan,
            findings=combined_findings,
            stages=stages,
            skipped_tasks=skipped,
            partial_reasons=partial_reasons,
            llm_timed_out=any(s.timed_out for s in stages),
        )
        category_dict = final_cat_plan.to_dict()
        dropped_total = output.validated.dropped_count + dyn_dropped
        total_cache_hits = output.cache_hits + dyn_hits
        total_cache_misses = output.cache_misses + dyn_misses

        metrics.increment("cache_hits", total_cache_hits)
        metrics.increment("cache_misses", total_cache_misses)

        overall_status = ReviewStatus.PARTIAL if partial_reasons else ReviewStatus.COMPLETE
        preliminary = ReviewResult(
            run_id=run_id,
            pr=pr_ctx,
            status=overall_status,
            partial_reasons=tuple(partial_reasons),
            stages=tuple(stages),
            findings=tuple(combined_findings),
            decisions=tuple(decisions),
            skipped=tuple(skipped),
            escalated_to_human=escalated_to_human,
            escalation_reasons=tuple(escalation_reasons),
            dropped_findings=dropped_total,
            timings={"total_review_sec": max(0.0, time.monotonic() - started_mono)},
            category_selection=category_dict,
        )

        pub_summary, pub_stage = await self._publish_safely(
            preliminary=preliminary,
            inline_candidates=tuple(combined_inline),
            patches_by_path=patches_by_path,
            client=client,
            dry_run=dry_run,
            arm=arm,
            deadline=deadline,
            stale_sha_checker=stale_sha_checker,
            partial_reasons=partial_reasons,
        )
        self.last_publish_summary = pub_summary
        stages.append(pub_stage)

        total_sec = max(0.0, time.monotonic() - started_mono)
        metrics.record_timing("total_review_sec", total_sec)
        sample = self._resources.sample_once()
        metrics.set_gauge("available_ram_min_gib", sample.available_ram_gib)

        final_status = ReviewStatus.PARTIAL if partial_reasons else ReviewStatus.COMPLETE
        final_result = preliminary.model_copy(
            update={
                "status": final_status,
                "partial_reasons": tuple(partial_reasons),
                "stages": tuple(stages),
                "timings": {
                    "total_review_sec": round(total_sec, 4),
                    "cache_hits": float(total_cache_hits),
                    "cache_misses": float(total_cache_misses),
                },
            }
        )

        logger.log(
            "INFO",
            "review_completed",
            status=final_result.status.value,
            findings=len(final_result.findings),
            dropped=final_result.dropped_findings,
            decisions=len(final_result.decisions),
            escalated_to_human=final_result.escalated_to_human,
            escalation_attempted=pub_summary.escalation_attempted,
            escalation_succeeded=pub_summary.escalation_succeeded,
            dry_run=pub_summary.dry_run,
            published_inline=pub_summary.published_inline,
            skipped_duplicate=pub_summary.skipped_duplicate,
        )

        if self._store is not None:
            arm_label = "auto" if route_with_policy else arm.value
            self._store.record_run(
                run_id=run_id,
                repo=repo_slug,
                pr_number=pr_ctx.pr_number,
                head_sha=pr_ctx.head_sha,
                status=final_result.status.value,
                summary_payload=self._build_safe_run_summary(
                    final_result=final_result,
                    arm_label=arm_label,
                    pub_summary=pub_summary,
                    suppressed_invariants=suppressed_invs,
                    revalidation_failures=revalidation_failures,
                    file_lines_by_path=file_lines_by_path,
                    category_selection=category_dict,
                ),
                started_at=started_wall,
                finished_at=time.time(),
            )
            for decision in final_result.decisions:
                self._store.record_decision(
                    run_id=run_id,
                    unit_id=decision.unit_id,
                    decision_payload=decision.model_dump(mode="json"),
                )
            self._store.record_metric(
                run_id=run_id,
                metric_name="total_review_sec",
                metric_value=total_sec,
            )

        if write_report:
            snap: dict[str, Any] = metrics.snapshot()
            write_perf_report(
                self._report_dir,
                run_id,
                pr=f"{repo_slug}#{pr_ctx.pr_number}",
                head_sha=pr_ctx.head_sha,
                status=final_result.status.value,
                metrics_snapshot=snap,
                resource_summary=self._resources.summary(),
                decisions=[d.model_dump(mode="json") for d in final_result.decisions],
            )

        return final_result
