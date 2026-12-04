"""Policy-driven per-unit VOI routing stage bridging A1 static analysis and A2/A3/A4."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from reflexiguard.analysis.incremental import (
    is_dependency_manifest,
    is_generated_or_vendor,
    is_probably_binary,
)
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import ConfigError, DeadlineExceededError, LLMError
from reflexiguard.core.models import (
    AdmissionDecision,
    Arm,
    ChangedUnit,
    DecisionRecord,
    Finding,
    ReviewStatus,
    Severity,
    StageResult,
)
from reflexiguard.llm.estimator import LLMTimeEstimator, estimate_tokens
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.policy.estimators import load_policy_artifact
from reflexiguard.policy.features import finding_intersects_unit
from reflexiguard.policy.voi import build_safe_fallback_decision, evaluate_unit_policy
from reflexiguard.resources.manager import ResourceManager, SystemSample


@dataclass(frozen=True, slots=True)
class PolicyRoutingOutput:
    """Outputs of the deterministic-guarded VOI routing pass across PR units."""

    decisions: tuple[DecisionRecord, ...]
    a2_units_by_file: dict[str, list[ChangedUnit]]
    a3_units_by_file: dict[str, list[ChangedUnit]]
    stage_result: StageResult
    partial_reasons: tuple[str, ...]
    escalated_to_human: bool
    escalation_reasons: tuple[str, ...]


async def _probe_llm_readiness(
    *,
    provider: LLMProvider | None,
    resources: ResourceManager | None,
    settings: Settings,
    deadline: Deadline,
) -> tuple[bool, bool, str | None, bool, SystemSample | None]:
    sample = resources.sample_once() if resources is not None else None
    llm_available = False
    is_resident = False
    if provider is not None:
        try:
            health_dl = deadline.child_if_useful(
                settings.timeouts.llm_connect_sec,
                min_useful_sec=0.4,
            )
            health = await provider.health_check(
                model=settings.llm.model,
                deadline=health_dl or deadline,
            )
            llm_available = health.reachable and health.model_installed
            is_resident = any(
                m == settings.llm.model or m == f"{settings.llm.model}:latest"
                for m in health.resident_models
            )
        except (LLMError, ConfigError, DeadlineExceededError):
            llm_available = False

    adm_allow = llm_available
    adm_reason: str | None = None if llm_available else "Ollama unavailable or model missing"
    if llm_available and resources is not None:
        adm = resources.admission(
            "llm",
            est_memory_gib=settings.llm.expected_model_ram_gib,
            model_resident=is_resident,
        )
        adm_allow = adm.decision == AdmissionDecision.ALLOW
        adm_reason = adm.reason if not adm_allow else None

    return llm_available, adm_allow, adm_reason, is_resident, sample


def _collect_unmapped_a4_reasons(
    *,
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    static_findings: Sequence[Finding],
    dep_partial: bool,
) -> list[str]:
    reasons: list[str] = []
    all_units = [u for units in units_by_file.values() for u in units]
    has_unmapped_crit = any(
        f.severity == Severity.CRITICAL
        and not any(finding_intersects_unit(u, f) for u in all_units)
        for f in static_findings
    )
    if has_unmapped_crit:
        reasons.append("Deterministic CRITICAL finding requires human review.")
    if dep_partial and not all_units:
        reasons.append("Unpinned/unsupported dependency manifest change.")
    return reasons


async def run_policy_routing_stage(
    *,
    repo_slug: str,
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    file_lines_by_path: Mapping[str, Sequence[str]],
    patches_by_path: Mapping[str, str],
    static_findings: Sequence[Finding],
    settings: Settings,
    store: SQLiteStore | None,
    provider: LLMProvider | None,
    resources: ResourceManager | None,
    deadline: Deadline,
    static_cache_hits: int = 0,
    static_cache_misses: int = 0,
    static_partial_reasons: Sequence[str] = (),
) -> PolicyRoutingOutput:
    """Evaluate per-unit VOI escalation policies safely without executing PR code."""
    started = time.monotonic()
    partial_reasons: list[str] = []
    decisions: list[DecisionRecord] = []
    a2_units: dict[str, list[ChangedUnit]] = {}
    a3_units: dict[str, list[ChangedUnit]] = {}
    escalation_reasons: list[str] = []
    escalated_to_human = False

    loaded = load_policy_artifact(
        settings.policy.params_path,
        cold_start_min_samples=settings.policy.cold_start_min_samples,
    )
    artifact = loaded.artifact
    if loaded.fallback_used and artifact.policy_status == "INVALID_FALLBACK":
        partial_reasons.append(f"policy_artifact_fallback:{loaded.error or 'invalid'}")

    llm_available, adm_allow, adm_reason, is_resident, sample = await _probe_llm_readiness(
        provider=provider,
        resources=resources,
        settings=settings,
        deadline=deadline,
    )

    estimator = LLMTimeEstimator(settings=settings.llm, store=store)
    hist_count = store.count_outcomes_for_repo(repo=repo_slug) if store is not None else 0
    dep_partial = any(
        "unsupported" in r.lower() or "partial" in r.lower() for r in static_partial_reasons
    )
    all_static_cached = static_cache_hits > 0 and static_cache_misses == 0
    pr_file_count = max(1, len(units_by_file))

    for file_path, units in sorted(units_by_file.items()):
        if is_probably_binary(file_path) or is_generated_or_vendor(file_path):
            continue
        lines = file_lines_by_path.get(file_path, ())
        patch_text = patches_by_path.get(file_path, "")
        file_dep_partial = dep_partial and is_dependency_manifest(file_path)

        for unit in units:
            snippet = "\n".join(lines[max(0, unit.line_start - 1) : min(len(lines), unit.line_end)])
            prompt_tok = max(64, estimate_tokens(snippet))
            est_a2 = estimator.estimate_latency(
                model=settings.llm.model,
                prompt_tokens=min(settings.budget.a2_prompt_token_cap, prompt_tok + 220),
                expected_output_tokens=settings.llm.num_predict,
                is_cold_load=not is_resident,
            ).total_sec
            est_a3 = (
                estimator.estimate_latency(
                    model=settings.llm.model,
                    prompt_tokens=min(settings.budget.a3_prompt_token_cap, prompt_tok + 700),
                    expected_output_tokens=settings.llm.a3_num_predict,
                    is_cold_load=not is_resident,
                ).total_sec
                * 2.5
            )

            try:
                decision = evaluate_unit_policy(
                    unit=unit,
                    settings=settings,
                    artifact=artifact,
                    pr_changed_files_count=pr_file_count,
                    patch_text=patch_text,
                    head_lines=lines,
                    static_findings=static_findings,
                    historical_repo_findings=hist_count,
                    cache_hit_static=all_static_cached,
                    dep_manifest_partial=file_dep_partial,
                    est_a2_cost_sec=est_a2,
                    est_a3_cost_sec=est_a3,
                    resource_sample=sample,
                    llm_admission_allow=adm_allow,
                    llm_admission_reason=adm_reason,
                    llm_available=llm_available,
                    is_model_resident=is_resident,
                    deadline_remaining_sec=deadline.remaining(),
                )
            except Exception as exc:
                partial_reasons.append(f"policy_unit_fallback:{unit.unit_id}:{exc}")
                decision = build_safe_fallback_decision(
                    unit=unit,
                    error_reason=str(exc),
                    settings=settings,
                )

            decisions.append(decision.record)
            chosen = decision.record.chosen_arm
            if chosen == Arm.A2_LIGHT:
                a2_units.setdefault(file_path, []).append(unit)
            elif chosen == Arm.A3_DEEP:
                a3_units.setdefault(file_path, []).append(unit)

            if decision.escalate_to_human:
                escalated_to_human = True
                for reason in decision.escalation_reasons:
                    if reason not in escalation_reasons:
                        escalation_reasons.append(reason)

    for extra_reason in _collect_unmapped_a4_reasons(
        units_by_file=units_by_file,
        static_findings=static_findings,
        dep_partial=dep_partial,
    ):
        escalated_to_human = True
        if extra_reason not in escalation_reasons:
            escalation_reasons.append(extra_reason)

    stage_status = ReviewStatus.PARTIAL if partial_reasons else ReviewStatus.COMPLETE
    stage = StageResult(
        name="policy_routing",
        arm=Arm.A4_ESCALATE if escalated_to_human else None,
        status=stage_status,
        duration_sec=round(max(0.0, time.monotonic() - started), 4),
        reason="; ".join(partial_reasons[:3]) if partial_reasons else artifact.policy_version,
    )
    return PolicyRoutingOutput(
        decisions=tuple(decisions),
        a2_units_by_file=a2_units,
        a3_units_by_file=a3_units,
        stage_result=stage,
        partial_reasons=tuple(partial_reasons),
        escalated_to_human=escalated_to_human,
        escalation_reasons=tuple(escalation_reasons),
    )


__all__ = [
    "PolicyRoutingOutput",
    "run_policy_routing_stage",
]
