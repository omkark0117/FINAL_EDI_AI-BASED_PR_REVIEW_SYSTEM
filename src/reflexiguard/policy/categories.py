"""Time-aware and resource-aware review category selection and coverage tracking."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from reflexiguard.analysis.incremental import (
    FileClassification,
    is_dependency_manifest,
    is_security_sensitive_path,
)
from reflexiguard.config.settings import Settings
from reflexiguard.core.models import (
    Arm,
    ChangedUnit,
    DecisionRecord,
    Finding,
    ReviewStatus,
    SkippedTask,
    StageResult,
)
from reflexiguard.resources.manager import SystemSample


class ReviewCategory(StrEnum):
    """Supported ReflexiGuard PR review focus categories."""

    SECURITY = "security"
    BUG = "bug"
    PERFORMANCE = "performance"
    MAINTAINABILITY = "maintainability"
    CODE_QUALITY = "code_quality"
    TESTING = "testing"


class CategoryStatus(StrEnum):
    """Execution / coverage state of a review category."""

    SELECTED = "selected"
    COMPLETE = "complete"
    PARTIAL = "partial"
    DEFERRED = "deferred"
    UNAVAILABLE = "unavailable"


CATEGORY_DISPLAY_LABELS: dict[ReviewCategory, str] = {
    ReviewCategory.SECURITY: "Security",
    ReviewCategory.BUG: "Code Correctness & Bugs",
    ReviewCategory.PERFORMANCE: "Performance",
    ReviewCategory.MAINTAINABILITY: "Maintainability",
    ReviewCategory.CODE_QUALITY: "Code Quality",
    ReviewCategory.TESTING: "Testing",
}

_FINDING_TO_REVIEW_CATEGORY: dict[str, ReviewCategory] = {
    "security": ReviewCategory.SECURITY,
    "secret_exposure": ReviewCategory.SECURITY,
    "dependency": ReviewCategory.SECURITY,
    "logic": ReviewCategory.BUG,
    "bug": ReviewCategory.BUG,
    "correctness": ReviewCategory.BUG,
    "performance": ReviewCategory.PERFORMANCE,
    "complexity": ReviewCategory.MAINTAINABILITY,
    "maintainability": ReviewCategory.MAINTAINABILITY,
    "lint": ReviewCategory.CODE_QUALITY,
    "code_quality": ReviewCategory.CODE_QUALITY,
    "test_suggestion": ReviewCategory.TESTING,
    "testing": ReviewCategory.TESTING,
}


def map_finding_category_to_review_category(raw_category: str) -> ReviewCategory:
    """Map scanner/LLM finding categories onto the 6 canonical review categories."""
    return _FINDING_TO_REVIEW_CATEGORY.get(
        raw_category.strip().lower(), ReviewCategory.CODE_QUALITY
    )


@dataclass(frozen=True, slots=True)
class CategoryDecision:
    """Explainable planning & final coverage record for a single review category."""

    category: ReviewCategory
    label: str
    status: CategoryStatus
    priority_score: float
    configured_priority: int
    depth: str
    estimated_cost_sec: float
    finding_count: int = 0
    is_clean: bool = False
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a JSON-friendly dictionary."""
        return {
            "category": self.category.value,
            "label": self.label,
            "status": self.status.value,
            "priority_score": round(self.priority_score, 2),
            "configured_priority": self.configured_priority,
            "depth": self.depth,
            "estimated_cost_sec": round(self.estimated_cost_sec, 2),
            "finding_count": self.finding_count,
            "is_clean": self.is_clean,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True, slots=True)
class CategorySelectionPlan:
    """Time-, RAM-, risk-, and VOI-aware category plan for a PR review run."""

    decisions: tuple[CategoryDecision, ...]
    selected_categories: tuple[ReviewCategory, ...]
    deferred_categories: tuple[ReviewCategory, ...]
    unavailable_categories: tuple[ReviewCategory, ...]
    include_llm_deep: bool
    include_llm_testing: bool
    pressure_level: str
    budget_remaining_sec: float
    available_ram_gib: float | None
    estimated_llm_cost_sec: float
    pr_files_count: int
    pr_changed_lines: int
    summary_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize plan and category coverage decisions for persistence & APIs."""
        return {
            "pressure_level": self.pressure_level,
            "budget_remaining_sec": round(self.budget_remaining_sec, 2),
            "available_ram_gib": (
                round(self.available_ram_gib, 2) if self.available_ram_gib is not None else None
            ),
            "estimated_llm_cost_sec": round(self.estimated_llm_cost_sec, 2),
            "pr_files_count": self.pr_files_count,
            "pr_changed_lines": self.pr_changed_lines,
            "include_llm_deep": self.include_llm_deep,
            "include_llm_testing": self.include_llm_testing,
            "selected_categories": [c.value for c in self.selected_categories],
            "deferred_categories": [c.value for c in self.deferred_categories],
            "unavailable_categories": [c.value for c in self.unavailable_categories],
            "summary_reasons": list(self.summary_reasons),
            "categories": [d.to_dict() for d in self.decisions],
        }


@dataclass(frozen=True, slots=True)
class _ContextSignals:
    pr_files_count: int
    pr_changed_lines: int
    security_sensitive_files: int
    code_files: int
    test_files: int
    dependency_files: int
    languages: frozenset[str]
    static_by_cat: dict[ReviewCategory, int]
    voi_deep_units: int
    voi_light_units: int
    voi_human_units: int
    has_voi_decisions: bool
    total_units: int
    available_ram_gib: float | None
    ram_constrained: bool
    pressure_level: str
    estimated_llm_cost_sec: float


def _is_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    name = norm.rsplit("/", 1)[-1]
    return (
        "/tests/" in f"/{norm}"
        or "/test/" in f"/{norm}"
        or name.startswith("test_")
        or name.endswith(("_test.py", "test.java", "tests.java", ".test.ts", ".spec.ts"))
    )


def _extract_signals(
    *,
    classifications: Sequence[FileClassification],
    static_findings: Sequence[Finding],
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    decisions: Sequence[DecisionRecord],
    settings: Settings,
    remaining_budget_sec: float,
    resource_sample: SystemSample | None,
    llm_available: bool,
    est_a2_cost_sec: float,
    est_a3_cost_sec: float,
) -> _ContextSignals:
    reviewable = [c for c in classifications if not c.skip_reason]
    pr_files_count = len(reviewable)
    pr_changed_lines = sum(len(c.file.added_lines) + len(c.file.deleted_lines) for c in reviewable)
    security_sensitive = sum(1 for c in reviewable if is_security_sensitive_path(c.file.path))
    test_files = sum(1 for c in reviewable if _is_test_path(c.file.path))
    dep_files = sum(1 for c in reviewable if is_dependency_manifest(c.file.path))
    languages = frozenset(c.file.language.lower() for c in reviewable if c.file.language)
    code_files = max(0, pr_files_count - dep_files)

    static_counts: Counter[ReviewCategory] = Counter()
    for f in static_findings:
        static_counts[map_finding_category_to_review_category(f.category)] += 1

    voi_deep = sum(1 for d in decisions if d.chosen_arm == Arm.A3_DEEP)
    voi_light = sum(1 for d in decisions if d.chosen_arm == Arm.A2_LIGHT)
    voi_human = sum(1 for d in decisions if d.chosen_arm == Arm.A4_ESCALATE)
    total_units = sum(len(units) for units in units_by_file.values())

    avail_ram = resource_sample.available_ram_gib if resource_sample is not None else None
    ram_constrained = avail_ram is not None and avail_ram < settings.resources.ram_low_gib
    est_llm_cost = max(
        0.0,
        voi_light * est_a2_cost_sec + voi_deep * est_a3_cost_sec,
    )
    if est_llm_cost == 0.0 and total_units > 0 and llm_available:
        est_llm_cost = min(total_units, 3) * est_a2_cost_sec

    if remaining_budget_sec < 10.0 or ram_constrained:
        pressure = "critical"
    elif (
        remaining_budget_sec < max(20.0, est_a2_cost_sec * 1.5)
        or pr_files_count >= 18
        or pr_changed_lines >= 1200
    ):
        pressure = "tight"
    elif (
        remaining_budget_sec < max(45.0, est_a3_cost_sec * 1.5)
        or pr_files_count >= 8
        or (est_llm_cost > remaining_budget_sec * 0.85 and est_llm_cost > 0)
    ):
        pressure = "moderate"
    else:
        pressure = "normal"

    return _ContextSignals(
        pr_files_count=pr_files_count,
        pr_changed_lines=pr_changed_lines,
        security_sensitive_files=security_sensitive,
        code_files=code_files,
        test_files=test_files,
        dependency_files=dep_files,
        languages=languages,
        static_by_cat=dict(static_counts),
        voi_deep_units=voi_deep,
        voi_light_units=voi_light,
        voi_human_units=voi_human,
        has_voi_decisions=len(decisions) > 0,
        total_units=total_units,
        available_ram_gib=avail_ram,
        ram_constrained=ram_constrained,
        pressure_level=pressure,
        estimated_llm_cost_sec=est_llm_cost,
    )


def _priority_value(settings: Settings, cat: ReviewCategory) -> int:
    prio = settings.policy.category_priorities
    return int(getattr(prio, cat.value))


def _decide_security(
    *,
    sig: _ContextSignals,
    cfg_prio: int,
    llm_enabled: bool,
    llm_available: bool,
    est_a3_cost_sec: float,
) -> CategoryDecision:
    reasons = [
        "Mandatory deterministic security baseline (bandit, secret scan, C/C++/Java "
        "security patterns) is always preserved."
    ]
    score = float(cfg_prio) + min(15.0, sig.security_sensitive_files * 5.0)
    if sig.static_by_cat.get(ReviewCategory.SECURITY, 0) > 0:
        score += 10.0
        sec_cnt = sig.static_by_cat[ReviewCategory.SECURITY]
        reasons.append(f"Boosted by {sec_cnt} deterministic security finding(s).")
    if sig.security_sensitive_files > 0:
        reasons.append(f"{sig.security_sensitive_files} security-sensitive file(s) changed.")

    if (
        llm_enabled
        and llm_available
        and not sig.ram_constrained
        and sig.pressure_level != "critical"
    ):
        depth = "deterministic+llm"
        reasons.append("AI deep security pass enabled within deadline and RAM budget.")
    elif llm_enabled and not llm_available:
        depth = "deterministic"
        reasons.append("Local AI engine unavailable; deterministic security checks remain active.")
    elif llm_enabled:
        depth = "deterministic"
        reasons.append(
            f"Deadline/resource pressure is {sig.pressure_level}; deterministic security "
            "layer retained while limiting deep LLM overhead."
        )
    else:
        depth = "deterministic"
        reasons.append("Configured A1 deterministic mode.")

    return CategoryDecision(
        category=ReviewCategory.SECURITY,
        label=CATEGORY_DISPLAY_LABELS[ReviewCategory.SECURITY],
        status=CategoryStatus.SELECTED,
        priority_score=min(100.0, score),
        configured_priority=cfg_prio,
        depth=depth,
        estimated_cost_sec=round(
            1.5 + (est_a3_cost_sec * 0.35 if depth.endswith("llm") else 0.0), 2
        ),
        reasons=tuple(reasons),
    )


def _decide_code_category(
    *,
    cat: ReviewCategory,
    sig: _ContextSignals,
    cfg_prio: int,
    remaining_budget_sec: float,
    llm_enabled: bool,
    llm_available: bool,
    est_a2_cost_sec: float,
    has_deterministic_backing: bool,
) -> CategoryDecision:
    reasons: list[str] = []
    score = float(cfg_prio)
    hits = sig.static_by_cat.get(cat, 0)
    if hits > 0:
        score += min(15.0, hits * 4.0)
        reasons.append(f"{hits} static finding(s) detected in {CATEGORY_DISPLAY_LABELS[cat]}.")
    if sig.voi_deep_units > 0 and cat in (ReviewCategory.BUG, ReviewCategory.PERFORMANCE):
        score += 8.0
        reasons.append(f"VOI escalated {sig.voi_deep_units} unit(s) for deeper inspection.")

    if sig.code_files == 0 and sig.pr_files_count > 0:
        reasons.append(
            "PR changes only dependency manifests or skipped files; source analyzers unavailable."
        )
        return CategoryDecision(
            category=cat,
            label=CATEGORY_DISPLAY_LABELS[cat],
            status=CategoryStatus.UNAVAILABLE,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    if cfg_prio == 0 and not has_deterministic_backing:
        reasons.append("Disabled by user category priority (priority=0).")
        return CategoryDecision(
            category=cat,
            label=CATEGORY_DISPLAY_LABELS[cat],
            status=CategoryStatus.DEFERRED,
            priority_score=0.0,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    # Performance relies primarily on complexity heuristics + LLM semantic analysis.
    if cat == ReviewCategory.PERFORMANCE:
        if sig.ram_constrained:
            reasons.append(
                "Deferred deeper AI performance pass because available RAM is below limit."
            )
            return CategoryDecision(
                category=cat,
                label=CATEGORY_DISPLAY_LABELS[cat],
                status=CategoryStatus.DEFERRED,
                priority_score=score,
                configured_priority=cfg_prio,
                depth="none",
                estimated_cost_sec=0.0,
                reasons=tuple(reasons),
            )
        if (
            sig.pressure_level in ("tight", "critical")
            and cfg_prio < 80
            and sig.voi_deep_units == 0
        ):
            reasons.append(
                f"Deferred under {sig.pressure_level} deadline/size pressure "
                f"({remaining_budget_sec:.1f}s remaining, {sig.pr_files_count} files) "
                "to protect security and bug accuracy."
            )
            return CategoryDecision(
                category=cat,
                label=CATEGORY_DISPLAY_LABELS[cat],
                status=CategoryStatus.DEFERRED,
                priority_score=score,
                configured_priority=cfg_prio,
                depth="none",
                estimated_cost_sec=0.0,
                reasons=tuple(reasons),
            )

    if has_deterministic_backing:
        depth = (
            "deterministic+llm"
            if (llm_enabled and llm_available and sig.pressure_level != "critical")
            else "deterministic"
        )
        if depth == "deterministic+llm":
            reasons.append("Static checks paired with bounded AI semantic analysis.")
        else:
            reasons.append("Covered by deterministic static analysis baseline.")
        return CategoryDecision(
            category=cat,
            label=CATEGORY_DISPLAY_LABELS[cat],
            status=CategoryStatus.SELECTED,
            priority_score=min(100.0, score),
            configured_priority=cfg_prio,
            depth=depth,
            estimated_cost_sec=round(
                1.0 + (est_a2_cost_sec * 0.25 if depth.endswith("llm") else 0.0), 2
            ),
            reasons=tuple(reasons),
        )

    # Category without deterministic backing (e.g., performance when LLM unavailable)
    if not llm_enabled or not llm_available:
        reasons.append(
            "Requires AI semantic review stage, which is inactive or unavailable in this run."
        )
        return CategoryDecision(
            category=cat,
            label=CATEGORY_DISPLAY_LABELS[cat],
            status=CategoryStatus.UNAVAILABLE,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    reasons.append("Scheduled within AI semantic review budget.")
    return CategoryDecision(
        category=cat,
        label=CATEGORY_DISPLAY_LABELS[cat],
        status=CategoryStatus.SELECTED,
        priority_score=min(100.0, score),
        configured_priority=cfg_prio,
        depth="llm",
        estimated_cost_sec=round(est_a2_cost_sec * 0.35, 2),
        reasons=tuple(reasons),
    )


def _decide_testing_category(
    *,
    sig: _ContextSignals,
    cfg_prio: int,
    remaining_budget_sec: float,
    llm_enabled: bool,
    llm_available: bool,
    est_a3_cost_sec: float,
) -> CategoryDecision:
    reasons: list[str] = []
    score = float(cfg_prio) + (10.0 if sig.test_files > 0 else 0.0)
    if sig.total_units == 0:
        reasons.append("No changed source units available for targeted test suggestions.")
        return CategoryDecision(
            category=ReviewCategory.TESTING,
            label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
            status=CategoryStatus.UNAVAILABLE,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    if not llm_enabled or not llm_available:
        reasons.append(
            "Testing suggestions require an active A3 AI review pass; "
            "static-only runs do not synthesize unit tests."
        )
        return CategoryDecision(
            category=ReviewCategory.TESTING,
            label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
            status=CategoryStatus.UNAVAILABLE,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    if cfg_prio == 0:
        reasons.append("Disabled by user category priority (priority=0).")
        return CategoryDecision(
            category=ReviewCategory.TESTING,
            label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
            status=CategoryStatus.DEFERRED,
            priority_score=0.0,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    if sig.ram_constrained:
        reasons.append(
            "Deferred AI test-suggestion generation because available RAM is below admission limit."
        )
        return CategoryDecision(
            category=ReviewCategory.TESTING,
            label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
            status=CategoryStatus.DEFERRED,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    min_budget_for_tests = min(30.0, max(12.0, est_a3_cost_sec * 0.35))
    if sig.pressure_level in ("tight", "critical") or remaining_budget_sec < min_budget_for_tests:
        reasons.append(
            f"Deferred AI test suggestions under {sig.pressure_level} budget "
            f"({remaining_budget_sec:.1f}s remaining < {min_budget_for_tests:.1f}s needed) "
            "to reserve time for security and bug analysis."
        )
        return CategoryDecision(
            category=ReviewCategory.TESTING,
            label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
            status=CategoryStatus.DEFERRED,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    if sig.has_voi_decisions and sig.voi_deep_units == 0 and cfg_prio < 65:
        reasons.append(
            "VOI policy routed units to lighter analysis; A3 test-suggestion pass deferred."
        )
        return CategoryDecision(
            category=ReviewCategory.TESTING,
            label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
            status=CategoryStatus.DEFERRED,
            priority_score=score,
            configured_priority=cfg_prio,
            depth="none",
            estimated_cost_sec=0.0,
            reasons=tuple(reasons),
        )

    reasons.append(
        "Sufficient time, RAM, and A3 deep-analysis units available for test-gap analysis."
    )
    return CategoryDecision(
        category=ReviewCategory.TESTING,
        label=CATEGORY_DISPLAY_LABELS[ReviewCategory.TESTING],
        status=CategoryStatus.SELECTED,
        priority_score=min(100.0, score),
        configured_priority=cfg_prio,
        depth="llm",
        estimated_cost_sec=round(max(4.0, est_a3_cost_sec * 0.35), 2),
        reasons=tuple(reasons),
    )


def plan_review_categories(
    *,
    classifications: Sequence[FileClassification],
    static_findings: Sequence[Finding],
    units_by_file: Mapping[str, Sequence[ChangedUnit]],
    decisions: Sequence[DecisionRecord],
    settings: Settings,
    remaining_budget_sec: float,
    resource_sample: SystemSample | None,
    llm_enabled: bool,
    llm_available: bool,
    est_a2_cost_sec: float = 15.0,
    est_a3_cost_sec: float = 45.0,
) -> CategorySelectionPlan:
    """Compute an explainable, security-preserving category plan from time, size, RAM, and VOI."""
    sig = _extract_signals(
        classifications=classifications,
        static_findings=static_findings,
        units_by_file=units_by_file,
        decisions=decisions,
        settings=settings,
        remaining_budget_sec=remaining_budget_sec,
        resource_sample=resource_sample,
        llm_available=llm_available,
        est_a2_cost_sec=est_a2_cost_sec,
        est_a3_cost_sec=est_a3_cost_sec,
    )

    sec_dec = _decide_security(
        sig=sig,
        cfg_prio=_priority_value(settings, ReviewCategory.SECURITY),
        llm_enabled=llm_enabled,
        llm_available=llm_available,
        est_a3_cost_sec=est_a3_cost_sec,
    )
    bug_dec = _decide_code_category(
        cat=ReviewCategory.BUG,
        sig=sig,
        cfg_prio=_priority_value(settings, ReviewCategory.BUG),
        remaining_budget_sec=remaining_budget_sec,
        llm_enabled=llm_enabled,
        llm_available=llm_available,
        est_a2_cost_sec=est_a2_cost_sec,
        has_deterministic_backing=True,
    )
    perf_dec = _decide_code_category(
        cat=ReviewCategory.PERFORMANCE,
        sig=sig,
        cfg_prio=_priority_value(settings, ReviewCategory.PERFORMANCE),
        remaining_budget_sec=remaining_budget_sec,
        llm_enabled=llm_enabled,
        llm_available=llm_available,
        est_a2_cost_sec=est_a2_cost_sec,
        has_deterministic_backing=False,
    )
    maint_dec = _decide_code_category(
        cat=ReviewCategory.MAINTAINABILITY,
        sig=sig,
        cfg_prio=_priority_value(settings, ReviewCategory.MAINTAINABILITY),
        remaining_budget_sec=remaining_budget_sec,
        llm_enabled=llm_enabled,
        llm_available=llm_available,
        est_a2_cost_sec=est_a2_cost_sec,
        has_deterministic_backing=True,
    )
    qual_dec = _decide_code_category(
        cat=ReviewCategory.CODE_QUALITY,
        sig=sig,
        cfg_prio=_priority_value(settings, ReviewCategory.CODE_QUALITY),
        remaining_budget_sec=remaining_budget_sec,
        llm_enabled=llm_enabled,
        llm_available=llm_available,
        est_a2_cost_sec=est_a2_cost_sec,
        has_deterministic_backing=True,
    )
    test_dec = _decide_testing_category(
        sig=sig,
        cfg_prio=_priority_value(settings, ReviewCategory.TESTING),
        remaining_budget_sec=remaining_budget_sec,
        llm_enabled=llm_enabled,
        llm_available=llm_available,
        est_a3_cost_sec=est_a3_cost_sec,
    )

    ordered = (sec_dec, bug_dec, perf_dec, maint_dec, qual_dec, test_dec)
    selected = tuple(d.category for d in ordered if d.status == CategoryStatus.SELECTED)
    deferred = tuple(d.category for d in ordered if d.status == CategoryStatus.DEFERRED)
    unavailable = tuple(d.category for d in ordered if d.status == CategoryStatus.UNAVAILABLE)

    ram_note = (
        f"{sig.available_ram_gib:.1f} GiB free RAM"
        if sig.available_ram_gib is not None
        else "RAM unknown"
    )
    summary_reasons = [
        f"Resource pressure '{sig.pressure_level}' ({remaining_budget_sec:.1f}s remaining, "
        f"{ram_note}, {sig.pr_files_count} files / {sig.pr_changed_lines} lines).",
        "Security deterministic baseline is unconditionally preserved.",
    ]
    if deferred:
        summary_reasons.append(
            "Deferred lower-priority/expensive checks: "
            + ", ".join(CATEGORY_DISPLAY_LABELS[c] for c in deferred)
            + "."
        )

    include_llm_deep = (
        llm_enabled
        and llm_available
        and not sig.ram_constrained
        and sig.pressure_level in ("normal", "moderate")
    )
    include_llm_testing = test_dec.status == CategoryStatus.SELECTED

    return CategorySelectionPlan(
        decisions=ordered,
        selected_categories=selected,
        deferred_categories=deferred,
        unavailable_categories=unavailable,
        include_llm_deep=include_llm_deep,
        include_llm_testing=include_llm_testing,
        pressure_level=sig.pressure_level,
        budget_remaining_sec=remaining_budget_sec,
        available_ram_gib=sig.available_ram_gib,
        estimated_llm_cost_sec=sig.estimated_llm_cost_sec,
        pr_files_count=sig.pr_files_count,
        pr_changed_lines=sig.pr_changed_lines,
        summary_reasons=tuple(summary_reasons),
    )


def finalize_category_statuses(
    plan: CategorySelectionPlan,
    *,
    findings: Sequence[Finding],
    stages: Sequence[StageResult],
    skipped_tasks: Sequence[SkippedTask],
    partial_reasons: Sequence[str],
    llm_timed_out: bool,
) -> CategorySelectionPlan:
    """Reconcile planned categories with actual execution results (never mark skipped as clean)."""
    finding_counts: Counter[ReviewCategory] = Counter(
        map_finding_category_to_review_category(f.category) for f in findings
    )
    partial_text = " ".join(partial_reasons).lower()
    stage_partial = any(s.status != ReviewStatus.COMPLETE for s in stages)
    llm_skipped = any(t.task.startswith("llm:") for t in skipped_tasks)
    static_sec_partial = (
        "bandit" in partial_text
        or "secret" in partial_text
        or "dependency" in partial_text
        or "clike" in partial_text
        or "java" in partial_text
    )
    static_quality_partial = (
        "ruff" in partial_text or "radon" in partial_text or "parse" in partial_text
    )

    final_decisions: list[CategoryDecision] = []
    for dec in plan.decisions:
        count = finding_counts.get(dec.category, 0)
        reasons = list(dec.reasons)
        status = dec.status

        if status == CategoryStatus.SELECTED:
            llm_backed = "llm" in dec.depth
            if dec.category == ReviewCategory.SECURITY and static_sec_partial:
                status = CategoryStatus.PARTIAL
                reasons.append(
                    "Deterministic security scanner reported file parse or tool warnings."
                )
            elif (
                dec.category
                in (ReviewCategory.BUG, ReviewCategory.MAINTAINABILITY, ReviewCategory.CODE_QUALITY)
                and static_quality_partial
            ):
                status = CategoryStatus.PARTIAL
                reasons.append(
                    "Static analyzer encountered syntax/tool limitations on one or more files."
                )
            elif llm_backed and (llm_timed_out or llm_skipped or stage_partial):
                status = CategoryStatus.PARTIAL
                reasons.append(
                    "AI pass completed partially due to deadline, truncation, or resource limits."
                )
            else:
                status = CategoryStatus.COMPLETE

        is_clean = status == CategoryStatus.COMPLETE and count == 0
        if (
            status in (CategoryStatus.DEFERRED, CategoryStatus.PARTIAL, CategoryStatus.UNAVAILABLE)
            and count == 0
        ):
            reasons.append("Not marked clean because coverage was not complete.")

        final_decisions.append(
            CategoryDecision(
                category=dec.category,
                label=dec.label,
                status=status,
                priority_score=dec.priority_score,
                configured_priority=dec.configured_priority,
                depth=dec.depth,
                estimated_cost_sec=dec.estimated_cost_sec,
                finding_count=count,
                is_clean=is_clean,
                reasons=tuple(dict.fromkeys(reasons)),
            )
        )

    ordered = tuple(final_decisions)
    return CategorySelectionPlan(
        decisions=ordered,
        selected_categories=tuple(
            d.category
            for d in ordered
            if d.status in (CategoryStatus.COMPLETE, CategoryStatus.PARTIAL)
        ),
        deferred_categories=tuple(
            d.category for d in ordered if d.status == CategoryStatus.DEFERRED
        ),
        unavailable_categories=tuple(
            d.category for d in ordered if d.status == CategoryStatus.UNAVAILABLE
        ),
        include_llm_deep=plan.include_llm_deep,
        include_llm_testing=plan.include_llm_testing,
        pressure_level=plan.pressure_level,
        budget_remaining_sec=plan.budget_remaining_sec,
        available_ram_gib=plan.available_ram_gib,
        estimated_llm_cost_sec=plan.estimated_llm_cost_sec,
        pr_files_count=plan.pr_files_count,
        pr_changed_lines=plan.pr_changed_lines,
        summary_reasons=plan.summary_reasons,
    )


__all__ = [
    "CATEGORY_DISPLAY_LABELS",
    "CategoryDecision",
    "CategorySelectionPlan",
    "CategoryStatus",
    "ReviewCategory",
    "finalize_category_statuses",
    "map_finding_category_to_review_category",
    "plan_review_categories",
]
