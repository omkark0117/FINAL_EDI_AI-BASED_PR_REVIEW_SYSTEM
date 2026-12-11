"""Bounded A2/A3 local Reviewer-LLM execution stage integrated with scheduler and cache."""

from __future__ import annotations

import asyncio
import contextlib
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from reflexiguard.analysis.incremental import (
    is_dependency_manifest,
    is_generated_or_vendor,
    is_probably_binary,
    is_security_sensitive_path,
)
from reflexiguard.analysis.symbols import SymbolIndex
from reflexiguard.cache.keys import (
    CacheKeyComponents,
    build_cache_key,
    canonical_model_params_hash,
    sha256_text,
)
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import (
    ConfigError,
    DeadlineExceededError,
    LLMError,
    ResourceAdmissionError,
)
from reflexiguard.core.models import (
    AdmissionDecision,
    Arm,
    ChangedFile,
    ChangedUnit,
    Finding,
    LLMRequest,
    LLMResult,
    PRContext,
    ReviewStatus,
    SkippedTask,
    StageResult,
)
from reflexiguard.llm.estimator import LLMTimeEstimator, estimate_tokens
from reflexiguard.llm.prompts import (
    A2_PROMPT_VERSION,
    A3_DEEP_PROMPT_VERSION,
    A3_SECURITY_PROMPT_VERSION,
    A3_TEST_SUGGEST_PROMPT_VERSION,
    RetrievalSnippet,
    build_a2_request,
    build_a3_deep_request,
    build_a3_security_request,
    build_a3_test_suggest_request,
    build_truncation_retry_request,
    format_numbered_lines,
)
from reflexiguard.llm.provider import InstalledModelInfo, LLMProvider
from reflexiguard.llm.structured import (
    RawTestSuggestion,
    parse_and_repair_findings,
    parse_and_repair_test_suggestions,
    test_suggestions_to_advisory_findings,
    validate_and_ground_llm_findings,
)
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.resources.scheduler import PriorityTaskScheduler, TaskPriority
from reflexiguard.retrieval.code_index import CodeContextRetriever
from reflexiguard.retrieval.docs import RepoDocsRetriever


@dataclass(frozen=True, slots=True)
class LLMPipelineOutput:
    """Outputs produced by the optional Phase 4 A2/A3 LLM stage."""

    findings: tuple[Finding, ...]
    inline_candidates: tuple[Finding, ...]
    stage_results: tuple[StageResult, ...]
    skipped_tasks: tuple[SkippedTask, ...]
    partial_reasons: tuple[str, ...]
    dropped_findings: int
    cache_hits: int
    cache_misses: int
    active_model: str
    test_suggestions: tuple[RawTestSuggestion, ...] = ()


@dataclass(frozen=True, slots=True)
class _UnitPreparedContext:
    head_snippet: str
    diff_snippet: str
    static_summary: str
    code_snippets: tuple[RetrievalSnippet, ...]
    test_snippets: tuple[RetrievalSnippet, ...]
    doc_snippets: tuple[RetrievalSnippet, ...]
    cache_key: str


@dataclass(slots=True)
class _StageAccumulator:
    fresh_candidates: list[Finding] = field(default_factory=list)
    cached_candidates: list[Finding] = field(default_factory=list)
    test_suggestions: list[RawTestSuggestion] = field(default_factory=list)
    skipped_tasks: list[SkippedTask] = field(default_factory=list)
    partial_reasons: list[str] = field(default_factory=list)
    cache_hits: int = 0
    cache_misses: int = 0
    dropped_findings: int = 0
    any_partial: bool = False
    any_timed_out: bool = False


def _unit_priority(unit: ChangedUnit, changed_files: Mapping[str, ChangedFile]) -> TaskPriority:
    if is_security_sensitive_path(unit.file_path):
        return TaskPriority.HARD_RULE
    cf = changed_files.get(unit.file_path)
    added_count = len(cf.added_lines) if cf is not None else 0
    if added_count >= 15 or (unit.line_end - unit.line_start) >= 20:
        return TaskPriority.HIGH_VOI
    return TaskPriority.NORMAL


def _summarize_static_findings(file_path: str, findings: Sequence[Finding]) -> str:
    relevant = [f for f in findings if f.file == file_path][:6]
    if not relevant:
        return ""
    return "\n".join(
        f"- line {f.line_start} [{f.severity.value}] {f.rule_id}: {f.message[:120]}"
        for f in relevant
    )


def _clip_diff_patch(patch: str, *, max_chars: int = 2400) -> str:
    if len(patch) <= max_chars:
        return patch
    return patch[:max_chars] + "\n... [diff truncated]"


def _unit_head_snippet(lines: Sequence[str], unit: ChangedUnit) -> str:
    if not lines:
        return ""
    lo = max(1, unit.line_start - 3)
    hi = min(len(lines), unit.line_end + 3)
    return format_numbered_lines(lines, lo, hi)


def _retry_focused_head_snippet(lines: Sequence[str], unit: ChangedUnit | None) -> str:
    if not lines or unit is None:
        return ""
    return format_numbered_lines(lines, unit.line_start, unit.line_end)


def _resolve_model_digest(installed: Sequence[InstalledModelInfo], model_name: str) -> str:
    for item in installed:
        if item.name == model_name or item.name == f"{model_name}:latest":
            return item.digest or item.name
    return model_name


def _record_perf_sample(
    *,
    store: SQLiteStore | None,
    resources: ResourceManager | None,
    llm_res: LLMResult,
    num_ctx: int,
    num_thread: int,
) -> None:
    if store is None:
        return
    rss_mib = 0.0
    if resources is not None:
        sample = resources.sample_once()
        rss_mib = round(sample.app_rss_mib + sample.ollama_rss_mib, 2)
    load_sec = max(0.0, llm_res.load_duration_ns / 1_000_000_000.0)
    ptps = (
        llm_res.prompt_eval_count / (llm_res.prompt_eval_duration_ns / 1_000_000_000.0)
        if llm_res.prompt_eval_count > 0 and llm_res.prompt_eval_duration_ns > 0
        else 0.0
    )
    gtps = (
        llm_res.eval_count / (llm_res.eval_duration_ns / 1_000_000_000.0)
        if llm_res.eval_count > 0 and llm_res.eval_duration_ns > 0
        else 0.0
    )
    store.record_model_perf(
        model=llm_res.model,
        quant="Q4_K_M",
        num_ctx=num_ctx,
        num_thread=num_thread,
        backend="cpu",
        load_sec=round(load_sec, 4),
        prompt_tok_per_sec=round(ptps, 3),
        gen_tok_per_sec=round(gtps, 3),
        peak_rss_mib=rss_mib,
    )


async def _select_active_model(
    *,
    arm: Arm,
    settings: Settings,
    provider: LLMProvider,
    resources: ResourceManager | None,
    deadline: Deadline,
    partial_reasons: list[str],
) -> tuple[str, bool, str | None, str]:
    """Choose primary or deep model obeying residency, swap policy, and RAM admission."""
    primary = settings.llm.model
    deep = settings.llm.deep_model
    candidate = deep if (arm == Arm.A3_DEEP and deep and deep.strip()) else primary

    try:
        health_dl = deadline.child_if_useful(settings.timeouts.llm_connect_sec, min_useful_sec=0.5)
    except DeadlineExceededError:
        health_dl = None

    health = await provider.health_check(model=candidate, deadline=health_dl or deadline)
    if not health.reachable:
        return candidate, False, health.error or "Local Ollama daemon unreachable.", candidate

    if candidate != primary:
        fallback_reason: str | None = None
        other_resident = [
            m for m in health.resident_models if m != candidate and m != f"{candidate}:latest"
        ]
        if not health.model_installed:
            fallback_reason = (
                f"Configured deep_model {candidate!r} is not installed locally; "
                f"falling back to {primary!r}."
            )
        elif other_resident and settings.llm.one_resident_model_only:
            if not settings.llm.allow_model_swap:
                fallback_reason = (
                    f"deep_model {candidate!r} blocked while {other_resident[0]!r} is resident "
                    f"(allow_model_swap=False); falling back to {primary!r}."
                )
            else:
                for res_model in other_resident:
                    await provider.unload_model(res_model, deadline=deadline)

        if fallback_reason is None and resources is not None:
            resources.sample_once()
            adm = resources.admission(
                "llm",
                est_memory_gib=settings.llm.deep_model_ram_gib,
                model_resident=candidate in health.resident_models,
            )
            if adm.decision != AdmissionDecision.ALLOW:
                fallback_reason = (
                    f"deep_model {candidate!r} denied by resource admission ({adm.reason}); "
                    f"falling back to {primary!r}."
                )

        if fallback_reason is not None:
            partial_reasons.append(fallback_reason)
            health = await provider.health_check(model=primary, deadline=health_dl or deadline)
            candidate = primary
            if not health.reachable or not health.model_installed:
                return candidate, False, health.error or f"Model {primary!r} unavailable.", primary

    if not health.model_installed:
        return (
            candidate,
            False,
            health.error or f"Configured model {candidate!r} is not installed locally.",
            candidate,
        )

    installed_list = await provider.list_models(deadline=health_dl or deadline)
    digest = _resolve_model_digest(installed_list, candidate)
    return candidate, True, None, digest


def _collect_eligible_units(
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    file_lines_by_path: Mapping[str, Sequence[str]],
) -> list[ChangedUnit]:
    return [
        unit
        for path, units in sorted(units_by_file.items())
        if not (
            is_probably_binary(path) or is_generated_or_vendor(path) or is_dependency_manifest(path)
        )
        for unit in units
        if path in file_lines_by_path and file_lines_by_path[path]
    ]


def _prioritize_units(
    eligible_units: Sequence[ChangedUnit],
    changed_files: Mapping[str, ChangedFile],
) -> list[ChangedUnit]:
    """Deduplicate by unit_id and sort deterministically by priority, file, and line."""
    seen_ids: set[str] = set()
    unique: list[ChangedUnit] = []
    for unit in eligible_units:
        if unit.unit_id not in seen_ids:
            seen_ids.add(unit.unit_id)
            unique.append(unit)
    return sorted(
        unique,
        key=lambda u: (int(_unit_priority(u, changed_files)), u.file_path, u.line_start),
    )


def _record_skipped_units(
    units: Sequence[ChangedUnit],
    *,
    reason: str,
    partial_prefix: str | None,
    recorded_skips: set[str],
    acc: _StageAccumulator,
    timed_out: bool = False,
) -> None:
    """Record skipped units once without duplicating task entries or partial reasons."""
    for unit in units:
        if unit.unit_id in recorded_skips:
            continue
        recorded_skips.add(unit.unit_id)
        acc.skipped_tasks.append(SkippedTask(task=f"llm:{unit.unit_id}", reason=reason))
        if partial_prefix is not None:
            acc.partial_reasons.append(f"{partial_prefix}{unit.unit_id}")
    if units:
        acc.any_partial = True
        if timed_out:
            acc.any_timed_out = True


@dataclass(slots=True)
class _ScheduleState:
    """Mutable coordinator state shared between bounded producer and consumer."""

    run_owner: str
    prioritized: list[ChangedUnit]
    produced_idx: int = 0
    producer_done: bool = False
    stop_producing: bool = False
    consumed_units: set[str] = field(default_factory=set)
    recorded_skips: set[str] = field(default_factory=set)


async def _produce_units(
    state: _ScheduleState,
    *,
    arm: Arm,
    active_model: str,
    file_lines_by_path: Mapping[str, Sequence[str]],
    changed_files: Mapping[str, ChangedFile],
    settings: Settings,
    store: SQLiteStore | None,
    scheduler: PriorityTaskScheduler,
    deadline: Deadline,
    acc: _StageAccumulator,
) -> None:
    """Enqueue prioritized units into bounded scheduler waiting cleanly for slots."""
    estimator = LLMTimeEstimator(settings=settings.llm, store=store)
    out_budget = settings.llm.num_predict if arm == Arm.A2_LIGHT else settings.llm.a3_num_predict
    try:
        for idx, unit in enumerate(state.prioritized):
            if state.stop_producing:
                break
            if deadline.is_expired() or not deadline.has_useful_budget(3.0):
                _record_skipped_units(
                    state.prioritized[idx:],
                    reason="Deadline budget exhausted before queueing LLM unit.",
                    partial_prefix="Deadline budget exhausted for unit ",
                    recorded_skips=state.recorded_skips,
                    acc=acc,
                    timed_out=True,
                )
                break
            unit_text = _unit_head_snippet(file_lines_by_path[unit.file_path], unit)
            est = estimator.estimate_latency(
                model=active_model,
                prompt_tokens=max(64, estimate_tokens(unit_text)),
                expected_output_tokens=out_budget,
                is_cold_load=False,
            )
            wait_timeout = max(0.01, min(deadline.remaining(), settings.timeouts.llm_total_cap_sec))
            try:
                await scheduler.enqueue_or_wait(
                    f"llm:{unit.unit_id}",
                    priority=_unit_priority(unit, changed_files),
                    est_cost_sec=est.total_sec,
                    model_affinity=active_model,
                    payload=unit,
                    owner=state.run_owner,
                    wait_timeout_sec=wait_timeout,
                )
                state.produced_idx = idx + 1
            except ResourceAdmissionError as exc:
                is_timeout = deadline.is_expired() or not deadline.has_useful_budget(3.0)
                _record_skipped_units(
                    state.prioritized[idx:],
                    reason=(
                        "Deadline budget exhausted while waiting for scheduler queue."
                        if is_timeout
                        else str(exc)
                    ),
                    partial_prefix=(
                        "Deadline budget exhausted for unit "
                        if is_timeout
                        else "Queue limit reached: skipped unit "
                    ),
                    recorded_skips=state.recorded_skips,
                    acc=acc,
                    timed_out=is_timeout,
                )
                break
    finally:
        state.producer_done = True
        scheduler.wake_waiters()


async def _cleanup_schedule(
    state: _ScheduleState,
    *,
    producer_task: asyncio.Task[None],
    scheduler: PriorityTaskScheduler,
    acc: _StageAccumulator,
) -> None:
    """Cancel producer, await cleanly, and record any remaining unconsumed units."""
    state.stop_producing = True
    if not producer_task.done():
        producer_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await producer_task
    leftover_tasks = scheduler.remove_owner_tasks(state.run_owner)
    leftover_units = [
        t.payload for t in leftover_tasks if isinstance(t.payload, ChangedUnit)
    ] + state.prioritized[state.produced_idx :]
    unrecorded = [u for u in leftover_units if u.unit_id not in state.consumed_units]
    if unrecorded:
        _record_skipped_units(
            unrecorded,
            reason="Deadline budget exhausted before remaining LLM units completed.",
            partial_prefix="Deadline budget exhausted for unit ",
            recorded_skips=state.recorded_skips,
            acc=acc,
            timed_out=True,
        )


def _prepare_unit_context(
    *,
    unit: ChangedUnit,
    arm: Arm,
    repo_slug: str,
    active_model: str,
    model_digest: str,
    prompt_ver: str,
    params_hash: str,
    repo_policy_hash: str,
    dep_context_hash_base: str,
    file_lines_by_path: Mapping[str, Sequence[str]],
    patches_by_path: Mapping[str, str],
    static_findings: Sequence[Finding],
    code_retriever: CodeContextRetriever | None,
    docs_retriever: RepoDocsRetriever | None,
) -> _UnitPreparedContext:
    head_snippet = _unit_head_snippet(file_lines_by_path[unit.file_path], unit)
    diff_snippet = _clip_diff_patch(patches_by_path.get(unit.file_path, ""))
    static_summary = _summarize_static_findings(unit.file_path, static_findings)
    static_hash = sha256_text(static_summary)

    code_snippets: tuple[RetrievalSnippet, ...] = ()
    test_snippets: tuple[RetrievalSnippet, ...] = ()
    doc_snippets: tuple[RetrievalSnippet, ...] = ()
    if arm == Arm.A3_DEEP and code_retriever is not None and docs_retriever is not None:
        code_bundle = code_retriever.retrieve_for_unit(
            unit,
            max_passages=3,
            max_tokens=700,
            include_tests=True,
            max_test_passages=2,
            max_test_tokens=360,
        )
        doc_snippets, docs_hash = docs_retriever.retrieve_for_unit(
            repo=repo_slug,
            unit=unit,
            unit_text=head_snippet,
        )
        code_snippets = code_bundle.code_snippets
        test_snippets = code_bundle.test_snippets
        dep_hash = sha256_text(
            f"a3|{dep_context_hash_base}|{code_bundle.context_hash}|{docs_hash}|{static_hash}"
        )
    else:
        dep_hash = sha256_text(f"a2|{dep_context_hash_base}|{static_hash}")

    cache_key = build_cache_key(
        CacheKeyComponents(
            content_hash=unit.ast_sha256 or unit.content_sha256,
            dep_context_hash=dep_hash,
            analyzer_name_version="reflexiguard-llm-v1",
            ruleset_version=f"{arm.value}|{prompt_ver}",
            prompt_version=prompt_ver,
            model_id_digest=model_digest,
            model_params_hash=params_hash,
            repo_policy_hash=repo_policy_hash or active_model,
        )
    )
    return _UnitPreparedContext(
        head_snippet=head_snippet,
        diff_snippet=diff_snippet,
        static_summary=static_summary,
        code_snippets=code_snippets,
        test_snippets=test_snippets,
        doc_snippets=doc_snippets,
        cache_key=cache_key,
    )


async def _attempt_truncation_recovery(
    *,
    request: LLMRequest,
    truncated_result: LLMResult,
    unit: ChangedUnit | None,
    head_snippet: str,
    static_summary: str,
    stage_label: str,
    task_id: str,
    max_findings: int,
    provider: LLMProvider,
    settings: Settings,
    store: SQLiteStore | None,
    resources: ResourceManager | None,
    deadline: Deadline,
    acc: _StageAccumulator,
) -> tuple[list[Finding], bool, bool]:
    """Perform at most one bounded retry when Ollama response hits output truncation."""
    if not settings.llm.truncation_retry_enabled or settings.llm.truncation_max_retries < 1:
        reason = f"Response truncated (done_reason={truncated_result.done_reason})."
        acc.partial_reasons.append(reason)
        acc.skipped_tasks.append(SkippedTask(task=task_id, reason=reason))
        acc.any_partial = True
        return [], True, False

    if deadline.is_expired() or not deadline.has_useful_budget(4.0):
        reason = (
            f"Response truncated (done_reason={truncated_result.done_reason}); "
            "insufficient deadline remaining for retry."
        )
        acc.partial_reasons.append(reason)
        acc.skipped_tasks.append(SkippedTask(task=task_id, reason=reason))
        acc.any_partial = True
        if deadline.is_expired():
            acc.any_timed_out = True
        return [], True, False

    if resources is not None:
        resources.sample_once()
        est_ram = (
            settings.llm.deep_model_ram_gib
            if settings.llm.deep_model and request.model == settings.llm.deep_model
            else settings.llm.expected_model_ram_gib
        )
        adm = resources.admission("llm", est_memory_gib=est_ram, model_resident=True)
        if adm.decision != AdmissionDecision.ALLOW:
            reason = f"{task_id}: LLM truncation retry admission {adm.decision.value}: {adm.reason}"
            acc.partial_reasons.append(reason)
            acc.skipped_tasks.append(SkippedTask(task=task_id, reason=reason))
            acc.any_partial = True
            return [], True, False

    retry_req = build_truncation_retry_request(
        request,
        truncated_result=truncated_result,
        unit=unit,
        head_snippet=head_snippet,
        static_summary=static_summary,
        settings=settings.llm,
        budgets=settings.budget,
    )
    retry_res = await provider.generate(retry_req, deadline=deadline)
    _record_perf_sample(
        store=store,
        resources=resources,
        llm_res=retry_res,
        num_ctx=settings.llm.num_ctx,
        num_thread=settings.llm.num_thread,
    )
    parsed_retry = await parse_and_repair_findings(
        retry_res,
        request=retry_req,
        provider=None,
        stage=stage_label,
        max_findings=max_findings,
        deadline=deadline,
    )
    if parsed_retry.partial:
        reason = parsed_retry.error or (
            f"{stage_label} truncation retry {parsed_retry.status} for {task_id}"
        )
        acc.partial_reasons.append(reason)
        acc.skipped_tasks.append(SkippedTask(task=task_id, reason=reason))
        acc.any_partial = True
        return [], True, True
    return list(parsed_retry.findings), False, True


async def _run_findings_pass(
    *,
    request: LLMRequest,
    stage_label: str,
    task_id: str,
    max_findings: int,
    provider: LLMProvider,
    settings: Settings,
    store: SQLiteStore | None,
    resources: ResourceManager | None,
    deadline: Deadline,
    acc: _StageAccumulator,
    unit: ChangedUnit | None = None,
    retry_head_snippet: str = "",
    static_summary: str = "",
) -> tuple[list[Finding], bool, bool]:
    """Execute one structured findings pass with bounded repair or 1-shot truncation retry."""
    try:
        res = await provider.generate(request, deadline=deadline)
        _record_perf_sample(
            store=store,
            resources=resources,
            llm_res=res,
            num_ctx=settings.llm.num_ctx,
            num_thread=settings.llm.num_thread,
        )
        if res.truncated:
            return await _attempt_truncation_recovery(
                request=request,
                truncated_result=res,
                unit=unit,
                head_snippet=retry_head_snippet,
                static_summary=static_summary,
                stage_label=stage_label,
                task_id=task_id,
                max_findings=max_findings,
                provider=provider,
                settings=settings,
                store=store,
                resources=resources,
                deadline=deadline,
                acc=acc,
            )

        parsed = await parse_and_repair_findings(
            res,
            request=request,
            provider=provider,
            stage=stage_label,
            max_findings=max_findings,
            deadline=deadline,
        )
        if parsed.partial:
            reason = parsed.error or f"{stage_label} response {parsed.status} for {task_id}"
            acc.partial_reasons.append(reason)
            acc.skipped_tasks.append(SkippedTask(task=task_id, reason=reason))
            acc.any_partial = True
            return [], True, False
        return list(parsed.findings), False, False
    except (LLMError, ResourceAdmissionError, ConfigError, DeadlineExceededError) as exc:
        acc.any_partial = True
        if isinstance(exc, DeadlineExceededError):
            acc.any_timed_out = True
        acc.partial_reasons.append(f"{task_id}: {exc}")
        acc.skipped_tasks.append(SkippedTask(task=task_id, reason=str(exc)))
        return [], True, False


async def _run_a3_test_pass(
    *,
    unit: ChangedUnit,
    ctx: _UnitPreparedContext,
    active_model: str,
    file_lines_by_path: Mapping[str, Sequence[str]],
    provider: LLMProvider,
    settings: Settings,
    store: SQLiteStore | None,
    resources: ResourceManager | None,
    deadline: Deadline,
    acc: _StageAccumulator,
) -> list[Finding]:
    task_id = f"llm:{unit.unit_id}:tests"
    if not deadline.has_useful_budget(4.0):
        acc.any_partial = True
        acc.skipped_tasks.append(
            SkippedTask(task=task_id, reason="Insufficient remaining deadline for A3 test pass.")
        )
        return []

    req = build_a3_test_suggest_request(
        unit,
        head_snippet=ctx.head_snippet,
        existing_tests=ctx.test_snippets,
        settings=settings.llm,
        budgets=settings.budget,
        model_override=active_model,
    )
    try:
        res = await provider.generate(req, deadline=deadline)
        _record_perf_sample(
            store=store,
            resources=resources,
            llm_res=res,
            num_ctx=settings.llm.num_ctx,
            num_thread=settings.llm.num_thread,
        )
        parsed = await parse_and_repair_test_suggestions(
            res,
            request=req,
            provider=provider,
            max_suggestions=3,
            deadline=deadline,
        )
        if parsed.partial:
            acc.any_partial = True
            acc.partial_reasons.append(parsed.error or f"A3 test suggest {parsed.status}")
            return []
        acc.test_suggestions.extend(parsed.suggestions)
        return list(
            test_suggestions_to_advisory_findings(
                parsed.suggestions,
                unit=unit,
                file_lines_by_path=file_lines_by_path,
                model=res.model,
                prompt_version=req.prompt_version,
            )
        )
    except (LLMError, ResourceAdmissionError, ConfigError, DeadlineExceededError) as exc:
        acc.any_partial = True
        if isinstance(exc, DeadlineExceededError):
            acc.any_timed_out = True
        acc.partial_reasons.append(f"{unit.unit_id} (tests): {exc}")
        acc.skipped_tasks.append(SkippedTask(task=task_id, reason=str(exc)))
        return []


async def _execute_unit(
    *,
    unit: ChangedUnit,
    arm: Arm,
    ctx: _UnitPreparedContext,
    active_model: str,
    prompt_ver: str,
    file_lines_by_path: Mapping[str, Sequence[str]],
    changed_files: Mapping[str, ChangedFile],
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    allowed_files: set[str],
    provider: LLMProvider,
    settings: Settings,
    store: SQLiteStore | None,
    resources: ResourceManager | None,
    deadline: Deadline,
    acc: _StageAccumulator,
    include_test_suggestions: bool = True,
) -> None:
    cached_rows = store.get_llm_findings(ctx.cache_key) if store is not None else None
    if cached_rows is not None:
        acc.cache_hits += 1
        for row in cached_rows:
            with contextlib.suppress(ValueError):
                loaded = Finding.model_validate(row)
                trace_upd = loaded.trace.model_copy(update={"cache_hit": True})
                acc.cached_candidates.append(loaded.model_copy(update={"trace": trace_upd}))
        return

    if deadline.is_expired() or not deadline.has_useful_budget(3.0):
        acc.any_partial = True
        acc.any_timed_out = True
        msg = f"Deadline budget low before LLM call for {unit.unit_id}"
        acc.skipped_tasks.append(SkippedTask(task=f"llm:{unit.unit_id}", reason=msg))
        acc.partial_reasons.append(msg)
        return

    acc.cache_misses += 1
    unit_findings: list[Finding] = []
    failed_or_malformed = False
    retried_from_truncation = False
    retry_snippet = _retry_focused_head_snippet(file_lines_by_path.get(unit.file_path, ()), unit)

    if arm == Arm.A2_LIGHT:
        req = build_a2_request(
            unit,
            diff_snippet=ctx.diff_snippet,
            head_snippet=ctx.head_snippet,
            static_summary=ctx.static_summary,
            settings=settings.llm,
            budgets=settings.budget,
            model_override=active_model,
        )
        found, err_flag, retried_flag = await _run_findings_pass(
            request=req,
            stage_label="a2_llm_review",
            task_id=f"llm:{unit.unit_id}",
            max_findings=settings.budget.max_findings_per_unit,
            provider=provider,
            settings=settings,
            store=store,
            resources=resources,
            deadline=deadline,
            acc=acc,
            unit=unit,
            retry_head_snippet=retry_snippet,
            static_summary=ctx.static_summary,
        )
        unit_findings.extend(found)
        failed_or_malformed = err_flag
        retried_from_truncation = retried_flag
    else:
        deep_req = build_a3_deep_request(
            unit,
            diff_snippet=ctx.diff_snippet,
            head_snippet=ctx.head_snippet,
            static_summary=ctx.static_summary,
            code_context=ctx.code_snippets,
            doc_context=ctx.doc_snippets,
            settings=settings.llm,
            budgets=settings.budget,
            model_override=active_model,
        )
        deep_found, deep_err, deep_retried = await _run_findings_pass(
            request=deep_req,
            stage_label="a3_deep_logic",
            task_id=f"llm:{unit.unit_id}:deep",
            max_findings=5,
            provider=provider,
            settings=settings,
            store=store,
            resources=resources,
            deadline=deadline,
            acc=acc,
            unit=unit,
            retry_head_snippet=retry_snippet,
            static_summary=ctx.static_summary,
        )
        unit_findings.extend(deep_found)
        failed_or_malformed = deep_err
        retried_from_truncation = deep_retried

        if deadline.has_useful_budget(4.0):
            sec_req = build_a3_security_request(
                unit,
                diff_snippet=ctx.diff_snippet,
                head_snippet=ctx.head_snippet,
                static_summary=ctx.static_summary,
                code_context=ctx.code_snippets,
                doc_context=ctx.doc_snippets,
                settings=settings.llm,
                budgets=settings.budget,
                model_override=active_model,
            )
            sec_found, sec_err, sec_retried = await _run_findings_pass(
                request=sec_req,
                stage_label="a3_security",
                task_id=f"llm:{unit.unit_id}:security",
                max_findings=5,
                provider=provider,
                settings=settings,
                store=store,
                resources=resources,
                deadline=deadline,
                acc=acc,
                unit=unit,
                retry_head_snippet=retry_snippet,
                static_summary=ctx.static_summary,
            )
            unit_findings.extend(sec_found)
            failed_or_malformed = failed_or_malformed or sec_err
            retried_from_truncation = retried_from_truncation or sec_retried
        else:
            failed_or_malformed = True
            acc.any_partial = True
            acc.skipped_tasks.append(
                SkippedTask(
                    task=f"llm:{unit.unit_id}:security",
                    reason="Insufficient remaining deadline for A3 security pass.",
                )
            )

        if include_test_suggestions:
            unit_findings.extend(
                await _run_a3_test_pass(
                    unit=unit,
                    ctx=ctx,
                    active_model=active_model,
                    file_lines_by_path=file_lines_by_path,
                    provider=provider,
                    settings=settings,
                    store=store,
                    resources=resources,
                    deadline=deadline,
                    acc=acc,
                )
            )

    validated_unit = validate_and_ground_llm_findings(
        unit_findings,
        allowed_files=allowed_files,
        file_lines_by_path=file_lines_by_path,
        changed_files=changed_files,
        units_by_file=units_by_file,
        max_evidence_chars=settings.storage.max_evidence_chars,
    )
    acc.dropped_findings += validated_unit.dropped_count
    if retried_from_truncation and unit_findings and not validated_unit.findings:
        failed_or_malformed = True
        acc.any_partial = True
        msg = (
            f"llm:{unit.unit_id}: truncation retry findings failed validation "
            f"({validated_unit.dropped_count} dropped)."
        )
        acc.partial_reasons.append(msg)
        acc.skipped_tasks.append(SkippedTask(task=f"llm:{unit.unit_id}", reason=msg))
    acc.fresh_candidates.extend(validated_unit.findings)

    if store is not None and not failed_or_malformed:
        store.put_llm_findings(
            cache_key=ctx.cache_key,
            unit_id=unit.unit_id,
            model=active_model,
            prompt_version=prompt_ver,
            findings=[f.model_dump(mode="json") for f in validated_unit.findings],
            validated=True,
            ttl_sec=float(settings.storage.cache_ttl_hours * 3600),
        )


def _noop_or_early_output(
    *,
    arm: Arm,
    stage_name: str,
    started: float,
    active_model: str,
    status: ReviewStatus,
    reason: str,
    skipped_tasks: tuple[SkippedTask, ...] = (),
    partial_reasons: tuple[str, ...] = (),
    timed_out: bool = False,
) -> LLMPipelineOutput:
    return LLMPipelineOutput(
        findings=(),
        inline_candidates=(),
        stage_results=(
            StageResult(
                name=stage_name,
                arm=arm,
                status=status,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                timed_out=timed_out,
                reason=reason,
            ),
        ),
        skipped_tasks=skipped_tasks,
        partial_reasons=partial_reasons,
        dropped_findings=0,
        cache_hits=0,
        cache_misses=0,
        active_model=active_model,
    )


async def run_llm_review_stage(
    *,
    arm: Arm,
    pr: PRContext,
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    changed_files: Mapping[str, ChangedFile],
    file_lines_by_path: Mapping[str, Sequence[str]],
    patches_by_path: Mapping[str, str] | None = None,
    static_findings: Sequence[Finding],
    settings: Settings,
    store: SQLiteStore | None,
    provider: LLMProvider,
    resources: ResourceManager | None,
    scheduler: PriorityTaskScheduler | None,
    symbol_index: SymbolIndex | None,
    deadline: Deadline,
    repo_policy_hash: str = "",
    dep_context_hash_base: str = "",
    include_test_suggestions: bool = True,
) -> LLMPipelineOutput:
    """Execute bounded A2 or A3 LLM review stage, preserving deterministic A1 findings."""
    if arm not in (Arm.A2_LIGHT, Arm.A3_DEEP):
        return LLMPipelineOutput(
            findings=(),
            inline_candidates=(),
            stage_results=(),
            skipped_tasks=(),
            partial_reasons=(),
            dropped_findings=0,
            cache_hits=0,
            cache_misses=0,
            active_model=settings.llm.model,
        )

    started = time.monotonic()
    stage_name = "a2_llm_review" if arm == Arm.A2_LIGHT else "a3_llm_deep_review"
    eligible_units = _collect_eligible_units(units_by_file, file_lines_by_path)
    if not eligible_units:
        return _noop_or_early_output(
            arm=arm,
            stage_name=stage_name,
            started=started,
            active_model=settings.llm.model,
            status=ReviewStatus.COMPLETE,
            reason="no_eligible_units",
        )

    if deadline.is_expired() or not deadline.has_useful_budget(3.0):
        reason = "Deadline budget exhausted before LLM stage."
        return _noop_or_early_output(
            arm=arm,
            stage_name=stage_name,
            started=started,
            active_model=settings.llm.model,
            status=ReviewStatus.PARTIAL,
            reason=reason,
            skipped_tasks=tuple(
                SkippedTask(task=f"llm:{u.unit_id}", reason=reason) for u in eligible_units
            ),
            partial_reasons=(reason,),
            timed_out=True,
        )

    acc = _StageAccumulator()
    active_model, available, err_msg, model_digest = await _select_active_model(
        arm=arm,
        settings=settings,
        provider=provider,
        resources=resources,
        deadline=deadline,
        partial_reasons=acc.partial_reasons,
    )
    if acc.partial_reasons:
        acc.any_partial = True
    if not available:
        reason = err_msg or "Local Ollama unavailable; static A1 findings preserved."
        return _noop_or_early_output(
            arm=arm,
            stage_name=stage_name,
            started=started,
            active_model=active_model,
            status=ReviewStatus.PARTIAL,
            reason=reason,
            skipped_tasks=tuple(
                SkippedTask(task=f"llm:{u.unit_id}", reason=reason) for u in eligible_units
            ),
            partial_reasons=(*acc.partial_reasons, reason),
        )

    active_scheduler = scheduler or PriorityTaskScheduler(
        llm_slots=settings.resources.llm_slots,
        max_queue_size=settings.resources.llm_queue_maxsize,
    )
    state = _ScheduleState(
        run_owner=f"llm-stage:{uuid.uuid4().hex[:12]}",
        prioritized=_prioritize_units(eligible_units, changed_files),
    )

    code_retriever = (
        CodeContextRetriever(
            file_lines_by_path=file_lines_by_path,
            symbol_index=symbol_index,
            units_by_file=units_by_file,
            changed_files=changed_files,
        )
        if arm == Arm.A3_DEEP
        else None
    )
    docs_retriever = (
        RepoDocsRetriever(store=store, storage_settings=settings.storage)
        if arm == Arm.A3_DEEP
        else None
    )
    params_hash = canonical_model_params_hash(
        num_ctx=settings.llm.num_ctx,
        temperature=settings.llm.temperature,
        seed=settings.llm.seed,
    )
    prompt_ver = (
        A2_PROMPT_VERSION
        if arm == Arm.A2_LIGHT
        else (
            f"{A3_DEEP_PROMPT_VERSION}+{A3_SECURITY_PROMPT_VERSION}+"
            f"{A3_TEST_SUGGEST_PROMPT_VERSION}"
        )
    )
    allowed_files = set(changed_files.keys()) | set(units_by_file.keys())
    repo_slug = f"{pr.owner}/{pr.repo}"
    patch_map = patches_by_path or {}

    producer_task = asyncio.create_task(
        _produce_units(
            state,
            arm=arm,
            active_model=active_model,
            file_lines_by_path=file_lines_by_path,
            changed_files=changed_files,
            settings=settings,
            store=store,
            scheduler=active_scheduler,
            deadline=deadline,
            acc=acc,
        )
    )
    try:
        while True:
            wait_sec = None if state.producer_done else max(0.01, deadline.remaining())
            task = await active_scheduler.pop_next_wait(
                owner=state.run_owner,
                producer_done=lambda: state.producer_done,
                timeout_sec=wait_sec,
            )
            if task is None:
                break
            if not isinstance(task.payload, ChangedUnit):
                continue
            unit = task.payload
            if unit.unit_id in state.consumed_units:
                continue
            if deadline.is_expired():
                _record_skipped_units(
                    [unit],
                    reason="Deadline budget exhausted before LLM call.",
                    partial_prefix="Deadline budget exhausted for unit ",
                    recorded_skips=state.recorded_skips,
                    acc=acc,
                    timed_out=True,
                )
                break
            state.consumed_units.add(unit.unit_id)
            ctx = _prepare_unit_context(
                unit=unit,
                arm=arm,
                repo_slug=repo_slug,
                active_model=active_model,
                model_digest=model_digest,
                prompt_ver=prompt_ver,
                params_hash=params_hash,
                repo_policy_hash=repo_policy_hash,
                dep_context_hash_base=dep_context_hash_base,
                file_lines_by_path=file_lines_by_path,
                patches_by_path=patch_map,
                static_findings=static_findings,
                code_retriever=code_retriever,
                docs_retriever=docs_retriever,
            )
            await _execute_unit(
                unit=unit,
                arm=arm,
                ctx=ctx,
                active_model=active_model,
                prompt_ver=prompt_ver,
                file_lines_by_path=file_lines_by_path,
                changed_files=changed_files,
                units_by_file=units_by_file,
                allowed_files=allowed_files,
                provider=provider,
                settings=settings,
                store=store,
                resources=resources,
                deadline=deadline,
                acc=acc,
                include_test_suggestions=include_test_suggestions,
            )
    finally:
        await _cleanup_schedule(
            state,
            producer_task=producer_task,
            scheduler=active_scheduler,
            acc=acc,
        )

    validated_cached = validate_and_ground_llm_findings(
        acc.cached_candidates,
        allowed_files=allowed_files,
        file_lines_by_path=file_lines_by_path,
        changed_files=changed_files,
        units_by_file=units_by_file,
        max_evidence_chars=settings.storage.max_evidence_chars,
    )
    validated_fresh = validate_and_ground_llm_findings(
        acc.fresh_candidates,
        allowed_files=allowed_files,
        file_lines_by_path=file_lines_by_path,
        changed_files=changed_files,
        units_by_file=units_by_file,
        max_evidence_chars=settings.storage.max_evidence_chars,
    )

    if resources is not None and resources.should_unload_ollama():
        with contextlib.suppress(LLMError, DeadlineExceededError):
            await provider.unload_model(active_model, deadline=deadline)

    stage_status = ReviewStatus.PARTIAL if acc.any_partial else ReviewStatus.COMPLETE
    stage_reason = "; ".join(acc.partial_reasons[:3]) if acc.partial_reasons else None
    return LLMPipelineOutput(
        findings=(*validated_fresh.findings, *validated_cached.findings),
        inline_candidates=(*validated_fresh.inline_candidates, *validated_cached.inline_candidates),
        stage_results=(
            StageResult(
                name=stage_name,
                arm=arm,
                status=stage_status,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                timed_out=acc.any_timed_out,
                reason=stage_reason,
            ),
        ),
        skipped_tasks=tuple(acc.skipped_tasks),
        partial_reasons=tuple(acc.partial_reasons),
        dropped_findings=acc.dropped_findings + validated_cached.dropped_count,
        cache_hits=acc.cache_hits,
        cache_misses=acc.cache_misses,
        active_model=active_model,
        test_suggestions=tuple(acc.test_suggestions),
    )


__all__ = [
    "LLMPipelineOutput",
    "run_llm_review_stage",
]
