"""Value-of-Information (VOI) escalation router combining hard rules and learned priors."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from reflexiguard.config.settings import Settings
from reflexiguard.core.models import Arm, ChangedUnit, DecisionRecord, Finding
from reflexiguard.policy.estimators import (
    PolicyArtifact,
    PolicyLoadResult,
    default_cold_start_artifact,
    estimate_arm_cost_sec,
    estimate_defect_probability,
    estimate_expected_severity,
    estimate_incremental_detection_gain,
    load_policy_artifact,
)
from reflexiguard.policy.features import (
    ExtractedFeatures,
    extract_unit_features,
    finding_intersects_unit,
)
from reflexiguard.policy.hardrules import ARM_RANK, HardRuleEvaluation, evaluate_hard_rules
from reflexiguard.resources.manager import SystemSample


@dataclass(frozen=True, slots=True)
class VOIStepEvaluation:
    """Telemetry for a single candidate escalation step `current_arm -> candidate_arm`."""

    current_arm: Arm
    candidate_arm: Arm
    delta_detection: float
    expected_benefit: float
    incremental_cost_sec: float
    voi: float
    escalated: bool
    reason: str


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Complete decision output from evaluating hard rules, estimators, and VOI."""

    record: DecisionRecord
    hard_rules: HardRuleEvaluation
    steps: tuple[VOIStepEvaluation, ...]
    escalate_to_human: bool
    escalation_reasons: tuple[str, ...]
    fallback_used: bool = False


def evaluate_unit_policy(
    *,
    unit: ChangedUnit,
    settings: Settings | None = None,
    artifact: PolicyArtifact | None = None,
    extracted_features: ExtractedFeatures | None = None,
    pr_changed_files_count: int = 1,
    patch_text: str | None = None,
    head_lines: Sequence[str] | None = None,
    static_findings: Sequence[Finding] = (),
    historical_repo_findings: int = 0,
    cache_hit_static: bool = False,
    llm_cache_hit: bool = False,
    dep_manifest_partial: bool = False,
    est_a2_cost_sec: float = 15.0,
    est_a3_cost_sec: float = 45.0,
    resource_sample: SystemSample | None = None,
    llm_admission_allow: bool = True,
    llm_admission_reason: str | None = None,
    llm_available: bool = True,
    is_model_resident: bool = False,
    deadline_remaining_sec: float = 180.0,
) -> PolicyDecision:
    """Compute hard-rule-bounded VOI escalation decision and structured DecisionRecord."""
    cfg = settings or Settings()
    fallback_used = False
    if artifact is None:
        loaded: PolicyLoadResult = load_policy_artifact(
            cfg.policy.params_path,
            cold_start_min_samples=cfg.policy.cold_start_min_samples,
        )
        active_artifact = loaded.artifact
        fallback_used = loaded.fallback_used
    else:
        active_artifact = artifact

    avail_ram = resource_sample.available_ram_gib if resource_sample is not None else None
    feats = extracted_features or extract_unit_features(
        unit=unit,
        pr_changed_files_count=pr_changed_files_count,
        patch_text=patch_text,
        head_lines=head_lines,
        static_findings=static_findings,
        historical_repo_findings=historical_repo_findings,
        cache_hit_static=cache_hit_static,
        est_a2_cost_sec=est_a2_cost_sec,
        est_a3_cost_sec=est_a3_cost_sec,
        available_ram_gib=avail_ram,
        deadline_remaining_sec=deadline_remaining_sec,
    )

    unit_findings = [f for f in static_findings if finding_intersects_unit(unit, f)]
    p_defect = estimate_defect_probability(feats.values, active_artifact)
    expected_severity = estimate_expected_severity(feats.values, unit_findings, active_artifact)
    hard_rules = evaluate_hard_rules(
        features=feats.values,
        static_findings=unit_findings,
        policy_settings=cfg.policy,
        llm_admission_allow=llm_admission_allow,
        llm_admission_reason=llm_admission_reason,
        llm_available=llm_available,
        llm_cache_hit=llm_cache_hit,
        dep_manifest_partial=dep_manifest_partial,
        p_defect_hint=p_defect,
    )

    shadow = cfg.policy.lambda_shadow_price
    baseline_arm = Arm.A0_REUSE if cache_hit_static else Arm.A1_STATIC
    chosen_arm = hard_rules.min_arm
    steps: list[VOIStepEvaluation] = []
    last_benefit = 0.0
    last_cost = estimate_arm_cost_sec(
        chosen_arm,
        feats.values,
        settings=cfg,
        resource_sample=resource_sample,
        is_model_resident=is_model_resident,
    )
    last_voi = 0.0

    # Evaluate incremental VOI strictly along allowed deeper escalation steps.
    # Cached A0_REUSE units already possess cached A1 static outputs, so skip redundant A0->A1.
    skip_a1 = chosen_arm == Arm.A0_REUSE and "HR_CACHE_REUSE_ELIGIBLE" in hard_rules.hard_rule_hits
    candidate_chain = [
        a
        for a in (Arm.A1_STATIC, Arm.A2_LIGHT, Arm.A3_DEEP)
        if ARM_RANK[chosen_arm] < ARM_RANK[a] <= ARM_RANK[hard_rules.max_arm]
        and a in hard_rules.allowed_arms
        and not (skip_a1 and a == Arm.A1_STATIC)
    ]
    for next_arm in candidate_chain:
        delta_det = estimate_incremental_detection_gain(chosen_arm, next_arm, active_artifact)
        exp_benefit = round(p_defect * expected_severity * delta_det, 6)
        cost_curr = estimate_arm_cost_sec(
            chosen_arm,
            feats.values,
            settings=cfg,
            resource_sample=resource_sample,
            is_model_resident=is_model_resident,
        )
        cost_next = estimate_arm_cost_sec(
            next_arm,
            feats.values,
            settings=cfg,
            resource_sample=resource_sample,
            is_model_resident=is_model_resident,
        )
        inc_cost = round(max(0.0, cost_next - cost_curr), 4)
        voi_val = round(exp_benefit - shadow * inc_cost, 6)
        should_escalate = voi_val > 0.0
        reason = (
            f"VOI={voi_val:.4f} > 0 (benefit={exp_benefit:.4f} > {shadow:.3f}*{inc_cost:.2f}s)"
            if should_escalate
            else (
                f"VOI={voi_val:.4f} <= 0 "
                f"(benefit={exp_benefit:.4f} <= {shadow:.3f}*{inc_cost:.2f}s)"
            )
        )
        steps.append(
            VOIStepEvaluation(
                current_arm=chosen_arm,
                candidate_arm=next_arm,
                delta_detection=delta_det,
                expected_benefit=exp_benefit,
                incremental_cost_sec=inc_cost,
                voi=voi_val,
                escalated=should_escalate,
                reason=reason,
            )
        )
        last_benefit = exp_benefit
        last_cost = inc_cost
        last_voi = voi_val
        if should_escalate:
            chosen_arm = next_arm
        else:
            break

    # Enforce explicit human escalation when mandatory A4 condition triggers
    escalate_to_human = hard_rules.force_a4
    if hard_rules.force_a4 and ARM_RANK[chosen_arm] < ARM_RANK[Arm.A2_LIGHT]:
        chosen_arm = Arm.A4_ESCALATE
        last_cost = estimate_arm_cost_sec(
            Arm.A4_ESCALATE,
            feats.values,
            settings=cfg,
            resource_sample=resource_sample,
        )

    reasons_list: list[str] = [
        f"policy_status={active_artifact.policy_status}",
        f"p_defect={p_defect:.3f}",
        f"expected_severity={expected_severity:.2f}",
    ]
    if hard_rules.hard_rule_hits:
        reasons_list.append(f"hard_rules={','.join(hard_rules.hard_rule_hits)}")
    if feats.missing_fields:
        reasons_list.append(f"missing_features={','.join(feats.missing_fields)}")
    if steps:
        reasons_list.append(steps[-1].reason)
    if fallback_used:
        reasons_list.append("artifact_fallback_used=True")
    if hard_rules.escalation_reasons:
        reasons_list.extend(hard_rules.escalation_reasons)

    rationale = (
        f"[{active_artifact.policy_status}] {baseline_arm.value}->{chosen_arm.value}: "
        f"p={p_defect:.2f}, sev={expected_severity:.1f}, "
        f"benefit={last_benefit:.3f}, cost={last_cost:.1f}s, "
        f"lambda={shadow:.3f}, VOI={last_voi:.3f}"
    )[:500]

    record = DecisionRecord(
        unit_id=unit.unit_id,
        current_arm=baseline_arm,
        chosen_arm=chosen_arm,
        hard_rule_hits=hard_rules.hard_rule_hits,
        features=feats.values,
        defect_probs={"unit": p_defect},
        expected_benefit=max(0.0, last_benefit),
        estimated_cost_sec=max(0.0, last_cost),
        lambda_shadow_price=shadow,
        voi=last_voi,
        rationale=rationale,
        reasons=tuple(reasons_list),
        policy_version=active_artifact.policy_version,
        propensity=1.0,
    )
    return PolicyDecision(
        record=record,
        hard_rules=hard_rules,
        steps=tuple(steps),
        escalate_to_human=escalate_to_human,
        escalation_reasons=hard_rules.escalation_reasons,
        fallback_used=fallback_used,
    )


def build_safe_fallback_decision(
    *,
    unit: ChangedUnit,
    error_reason: str,
    settings: Settings | None = None,
) -> PolicyDecision:
    """Create a deterministic A1 fallback DecisionRecord if policy evaluation fails."""
    cfg = settings or Settings()
    fallback_art = default_cold_start_artifact(
        status="INVALID_FALLBACK",
        cold_start_min_samples=cfg.policy.cold_start_min_samples,
        note=error_reason,
    )
    return evaluate_unit_policy(
        unit=unit,
        settings=cfg,
        artifact=fallback_art,
        llm_available=False,
        llm_admission_allow=False,
        llm_admission_reason=f"policy_error_fallback: {error_reason}",
    )


__all__ = [
    "PolicyDecision",
    "VOIStepEvaluation",
    "build_safe_fallback_decision",
    "evaluate_unit_policy",
]
