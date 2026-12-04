"""Authoritative deterministic hard-rule guardrails that constrain learned VOI."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from reflexiguard.config.settings import PolicySettings
from reflexiguard.core.models import Arm, Finding, Severity

ARM_RANK: dict[Arm, int] = {
    Arm.A0_REUSE: 0,
    Arm.A1_STATIC: 1,
    Arm.A2_LIGHT: 2,
    Arm.A3_DEEP: 3,
    Arm.A4_ESCALATE: 4,
}


@dataclass(frozen=True, slots=True)
class HardRuleEvaluation:
    """Constraint envelope produced by deterministic safety and resource rules."""

    hard_rule_hits: tuple[str, ...]
    allowed_arms: tuple[Arm, ...]
    min_arm: Arm
    max_arm: Arm
    force_a4: bool
    escalation_reasons: tuple[str, ...]


def _parse_max_depth(raw: str) -> Arm:
    mapping = {
        "A1": Arm.A1_STATIC,
        "A2": Arm.A2_LIGHT,
        "A3": Arm.A3_DEEP,
    }
    return mapping.get(raw.upper(), Arm.A3_DEEP)


def _min_arm(a: Arm, b: Arm) -> Arm:
    return a if ARM_RANK[a] <= ARM_RANK[b] else b


def _max_arm(a: Arm, b: Arm) -> Arm:
    return a if ARM_RANK[a] >= ARM_RANK[b] else b


def evaluate_hard_rules(
    *,
    features: Mapping[str, float],
    static_findings: Sequence[Finding] = (),
    policy_settings: PolicySettings | None = None,
    llm_admission_allow: bool = True,
    llm_admission_reason: str | None = None,
    llm_available: bool = True,
    llm_cache_hit: bool = False,
    dep_manifest_partial: bool = False,
    p_defect_hint: float | None = None,
) -> HardRuleEvaluation:
    """Evaluate authoritative guardrails; learned models may never bypass these bounds."""
    cfg = policy_settings or PolicySettings()
    hits: list[str] = []
    escalation_reasons: list[str] = []

    configured_max = _parse_max_depth(cfg.max_review_depth)
    min_arm = Arm.A1_STATIC
    max_arm = configured_max
    force_a4 = False

    is_bin_gen = features.get("is_binary_or_generated", 0.0) >= 0.5
    is_sec_path = features.get("is_security_sensitive_path", 0.0) >= 0.5
    is_dep = features.get("is_dependency_manifest", 0.0) >= 0.5
    has_auth = features.get("has_auth_crypto_indicator", 0.0) >= 0.5
    has_sink = features.get("has_sql_exec_deser_indicator", 0.0) >= 0.5
    complexity = features.get("max_cyclomatic_complexity", 1.0)
    changed_lines = features.get("changed_lines_count", 0.0)
    cache_hit_static = features.get("cache_hit_static", 0.0) >= 0.5
    est_a2 = max(1.0, features.get("est_a2_cost_sec", 15.0))
    est_a3 = max(1.0, features.get("est_a3_cost_sec", 45.0))
    deadline_rem = features.get("deadline_remaining_sec", 180.0)
    high_crit_cnt = int(features.get("static_high_crit_count", 0.0))

    has_critical_finding = any(f.severity == Severity.CRITICAL for f in static_findings)
    security_flagged = is_sec_path or has_auth or has_sink or is_dep

    if is_bin_gen:
        hits.append("HR_BINARY_OR_GENERATED")
        min_arm = Arm.A0_REUSE if cache_hit_static else Arm.A1_STATIC
        max_arm = min_arm
        return HardRuleEvaluation(
            hard_rule_hits=tuple(hits),
            allowed_arms=(min_arm,),
            min_arm=min_arm,
            max_arm=max_arm,
            force_a4=False,
            escalation_reasons=(),
        )

    if cache_hit_static and (llm_cache_hit or not security_flagged) and high_crit_cnt == 0:
        hits.append("HR_CACHE_REUSE_ELIGIBLE")
        min_arm = Arm.A0_REUSE

    if security_flagged:
        hits.append("HR_SECURITY_SENSITIVE_FLOOR")
        min_arm = _max_arm(min_arm, Arm.A2_LIGHT)
    elif complexity >= 10.0 or changed_lines >= 120.0:
        hits.append("HR_HIGH_COMPLEXITY_FLOOR")
        min_arm = _max_arm(min_arm, Arm.A2_LIGHT)

    # Resource & daemon capacity constraints never overridden by learned VOI
    if not llm_available:
        hits.append("HR_LLM_UNAVAILABLE")
        max_arm = _min_arm(max_arm, Arm.A1_STATIC)
    elif not llm_admission_allow:
        hits.append("HR_RESOURCE_DENIAL_LLM")
        max_arm = _min_arm(max_arm, Arm.A1_STATIC)

    # Deadline feasibility checks
    a2_min_budget = max(4.0, 0.5 * est_a2)
    a3_min_budget = max(8.0, 0.5 * est_a3)
    if deadline_rem < a2_min_budget:
        hits.append("HR_DEADLINE_EXHAUSTED_A2")
        max_arm = _min_arm(max_arm, Arm.A1_STATIC)
    elif deadline_rem < a3_min_budget:
        hits.append("HR_DEADLINE_EXHAUSTED_A3")
        max_arm = _min_arm(max_arm, Arm.A2_LIGHT)

    # Explicit A4 Human Escalation conditions
    if has_critical_finding:
        hits.append("HR_CRITICAL_FINDING_A4")
        force_a4 = True
        escalation_reasons.append("Deterministic CRITICAL finding requires human review.")

    if is_dep and dep_manifest_partial:
        hits.append("HR_UNSAFE_DEPENDENCY_A4")
        force_a4 = True
        escalation_reasons.append("Unpinned/unsupported dependency manifest change.")

    if security_flagged and ARM_RANK[max_arm] < ARM_RANK[Arm.A2_LIGHT]:
        hits.append("HR_SECURITY_BLOCKED_A4")
        force_a4 = True
        reason_detail = llm_admission_reason or "insufficient deadline or unavailable LLM"
        escalation_reasons.append(
            f"Security-sensitive change could not receive LLM audit ({reason_detail})."
        )

    if (
        p_defect_hint is not None
        and cfg.uncertain_prob_low <= p_defect_hint <= cfg.uncertain_prob_high
        and high_crit_cnt > 0
        and ARM_RANK[max_arm] < ARM_RANK[Arm.A3_DEEP]
    ):
        hits.append("HR_UNCERTAIN_HIGH_IMPACT_A4")
        force_a4 = True
        escalation_reasons.append(
            f"Uncertain defect risk (p={p_defect_hint:.2f}) with static high/critical findings "
            "cannot escalate to deep review."
        )

    # Clamp min_arm so infeasible resources cleanly restrict automated escalation to max_arm
    effective_min = _min_arm(min_arm, max_arm)
    allowed: list[Arm] = [
        arm
        for arm in (Arm.A0_REUSE, Arm.A1_STATIC, Arm.A2_LIGHT, Arm.A3_DEEP)
        if ARM_RANK[effective_min] <= ARM_RANK[arm] <= ARM_RANK[max_arm]
    ]
    if not allowed:
        allowed = [max_arm]
    if force_a4:
        allowed.append(Arm.A4_ESCALATE)

    return HardRuleEvaluation(
        hard_rule_hits=tuple(hits),
        allowed_arms=tuple(allowed),
        min_arm=effective_min,
        max_arm=max_arm,
        force_a4=force_a4,
        escalation_reasons=tuple(escalation_reasons),
    )


__all__ = [
    "ARM_RANK",
    "HardRuleEvaluation",
    "evaluate_hard_rules",
]
