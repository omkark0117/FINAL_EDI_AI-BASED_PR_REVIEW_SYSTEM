"""Deterministic benchmark replay, baseline comparisons, and calibration evaluation."""

from __future__ import annotations

import hashlib
import math
import random
import statistics
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from benchmarks.replay import BenchmarkCase, SealedTestAccessError, load_split
from reflexiguard.analysis.parsing import parse_source_units
from reflexiguard.cache.keys import normalize_newlines, sha256_text
from reflexiguard.config.settings import PolicySettings, Settings
from reflexiguard.core.models import (
    Arm,
    ChangedUnit,
    DecisionRecord,
    Finding,
    FindingSource,
    FindingTrace,
    Severity,
)
from reflexiguard.github.diff import parse_unified_diff
from reflexiguard.policy.estimators import (
    SEVERITY_WEIGHTS,
    PolicyArtifact,
    default_cold_start_artifact,
    estimate_arm_cost_sec,
    estimate_defect_probability,
)
from reflexiguard.policy.features import extract_unit_features
from reflexiguard.policy.learn import (
    CalibrationReport,
    LabeledUnitExample,
    evaluate_calibration,
)
from reflexiguard.policy.voi import evaluate_unit_policy

StrategyName = Literal[
    "always_a1",
    "always_a2",
    "always_a3",
    "fixed_threshold",
    "learned_voi",
    "oracle",
]

ALL_STRATEGIES: tuple[StrategyName, ...] = (
    "always_a1",
    "always_a2",
    "always_a3",
    "fixed_threshold",
    "learned_voi",
    "oracle",
)


@dataclass(frozen=True, slots=True)
class ReplayGroundTruthUnit:
    """Normalized non-executing benchmark unit with recorded defect expectations."""

    case_id: str
    split: str
    category: str
    unit: ChangedUnit
    head_lines: tuple[str, ...]
    patch_text: str
    changed_file_count: int
    static_findings: tuple[Finding, ...]
    defects: tuple[dict[str, Any], ...]
    severity_weight_total: float
    min_arm_to_detect_all: Arm | None


@dataclass(frozen=True, slots=True)
class StrategyEvaluation:
    """Section 10 metrics for one policy strategy over permitted benchmark splits."""

    strategy: str
    oracle_upper_bound: bool
    splits: tuple[str, ...]
    case_count: int
    unit_count: int
    severity_weighted_recall: float
    precision: float
    false_positive_rate: float
    arm_distribution: dict[str, int]
    total_compute_sec: float
    latency_p50_sec: float
    latency_p95_sec: float
    timeout_rate: float
    resource_denial_rate: float
    escalation_rate: float
    cost_per_detected_defect: float | None
    calibration: CalibrationReport
    compute_sec_per_pr: float = 0.0
    per_severity_detection: dict[str, dict[str, float | int | None]] = field(default_factory=dict)
    resource_consumption: dict[str, float | int] = field(default_factory=dict)
    bootstrap_ci_95: dict[str, list[float]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        return payload


@dataclass(frozen=True, slots=True)
class PolicyComparisonReport:
    """Complete reproducible replay comparison + ablation report."""

    splits: tuple[str, ...]
    policy_version: str
    policy_status: str
    available_ram_gib: float
    lambda_shadow_price: float
    sample_size_note: str
    strategies: tuple[StrategyEvaluation, ...]
    sample_decisions: tuple[DecisionRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "splits": list(self.splits),
            "policy_version": self.policy_version,
            "policy_status": self.policy_status,
            "available_ram_gib": self.available_ram_gib,
            "lambda_shadow_price": self.lambda_shadow_price,
            "sample_size_note": self.sample_size_note,
            "strategies": [s.to_dict() for s in self.strategies],
            "sample_decisions": [d.model_dump(mode="json") for d in self.sample_decisions],
        }


def _severity_from_raw(raw: str) -> Severity:
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }
    return mapping.get(raw.strip().lower(), Severity.MEDIUM)


def _simulated_static_findings(
    *,
    file_path: str,
    head_lines: Sequence[str],
) -> tuple[Finding, ...]:
    """Deterministic static pattern simulator matching Bandit/Secrets/Ruff cues safely."""
    out: list[Finding] = []
    for ln_no, raw_ln in enumerate(head_lines, start=1):
        low = raw_ln.lower()
        if "shell=true" in low or "eval(" in low or "exec(" in low:
            out.append(
                Finding(
                    fingerprint=sha256_text(f"{file_path}:{ln_no}:exec"),
                    source=FindingSource.SCANNER,
                    rule_id="BANDIT:B602" if "shell=true" in low else "BANDIT:B307",
                    category="security",
                    severity=Severity.HIGH,
                    confidence=0.9,
                    file=file_path,
                    line_start=ln_no,
                    line_end=ln_no,
                    evidence=raw_ln.strip()[:120] or file_path,
                    message="Unsafe dynamic execution or shell invocation.",
                    trace=FindingTrace(stage="replay_static", cache_hit=False),
                )
            )
        elif "yaml.load(" in low and "safeloader" not in low:
            out.append(
                Finding(
                    fingerprint=sha256_text(f"{file_path}:{ln_no}:yaml"),
                    source=FindingSource.SCANNER,
                    rule_id="BANDIT:B506",
                    category="security",
                    severity=Severity.MEDIUM,
                    confidence=0.85,
                    file=file_path,
                    line_start=ln_no,
                    line_end=ln_no,
                    evidence=raw_ln.strip()[:120] or file_path,
                    message="Unsafe yaml.load call without SafeLoader.",
                    trace=FindingTrace(stage="replay_static", cache_hit=False),
                )
            )
    return tuple(out)


def _min_arm_for_defect(
    defect: dict[str, Any],
    static_findings: Sequence[Finding],
    head_lines: Sequence[str],
) -> Arm:
    """Deterministic replay ground-truth arm requirement per benchmark defect."""
    lines = [int(ln) for ln in (defect.get("lines") or [])]
    if static_findings and (not lines or any(f.line_start in lines for f in static_findings)):
        return Arm.A1_STATIC
    category = str(defect.get("category") or "").lower()
    desc = str(defect.get("description") or "").lower()
    snippet = "\n".join(head_lines).lower()
    if (
        any(
            kw in desc or kw in snippet
            for kw in ("race", "deadlock", "concurrency", "subtle", "overflow", "auth", "ssrf")
        )
        or category == "dependency"
    ):
        return Arm.A3_DEEP
    return Arm.A2_LIGHT


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 4)


def load_replay_units(
    splits: Sequence[Literal["dev", "val"]] = ("dev", "val"),
    *,
    allow_sealed_test: bool = False,
) -> tuple[list[ReplayGroundTruthUnit], str]:
    """Load non-executing benchmark units from permitted splits only."""
    units_out: list[ReplayGroundTruthUnit] = []
    hashes: list[str] = []

    for split in splits:
        if str(split) == "sealed_test" and not allow_sealed_test:
            raise SealedTestAccessError(
                "sealed_test cannot be loaded during Phase 5 replay/evaluation."
            )
        cases: list[BenchmarkCase] = load_split(split, allow_sealed_test=allow_sealed_test)
        for case in cases:
            hashes.append(f"{case.case_id}:{case.content_sha256}")
            parsed = parse_unified_diff(case.pr_diff)
            must_find = list(case.expected.get("must_find") or [])

            if not parsed.files:
                lines = normalize_newlines(case.pr_diff).split("\n")
                unit = ChangedUnit(
                    unit_id=f"{case.case_id}:module:1",
                    file_path="sample.py",
                    language="unknown",
                    symbol_name=None,
                    symbol_kind="module",
                    line_start=1,
                    line_end=max(1, len(lines)),
                    changed_lines=(1,),
                    hunk_diff=case.pr_diff,
                    content_sha256=case.content_sha256,
                )
                defects = tuple(must_find)
                sev_total = sum(
                    SEVERITY_WEIGHTS[_severity_from_raw(str(d.get("severity", "medium")))]
                    for d in defects
                )
                min_arm = Arm.A3_DEEP if defects else None
                units_out.append(
                    ReplayGroundTruthUnit(
                        case_id=case.case_id,
                        split=split,
                        category=case.category,
                        unit=unit,
                        head_lines=tuple(lines),
                        patch_text=case.pr_diff,
                        changed_file_count=1,
                        static_findings=(),
                        defects=defects,
                        severity_weight_total=sev_total,
                        min_arm_to_detect_all=min_arm,
                    )
                )
                continue

            for cf in parsed.files:
                body_lines = [
                    ln[1:]
                    for ln in cf.patch_text.splitlines()
                    if not ln.startswith(("+++", "---", "@@")) and ln.startswith(("+", " "))
                ]
                if not body_lines:
                    body_lines = [""]
                raw_bytes = normalize_newlines("\n".join(body_lines)).encode("utf-8")
                parsed_units = parse_source_units(
                    cf.path,
                    raw_bytes,
                    changed_lines=cf.added_lines or tuple(range(1, len(body_lines) + 1)),
                    patch_text=cf.patch_text,
                )
                static_f = _simulated_static_findings(file_path=cf.path, head_lines=body_lines)
                for u in parsed_units:
                    unit_defects = tuple(
                        m
                        for m in must_find
                        if str(m.get("file", "")) == cf.path
                        and (
                            not m.get("lines")
                            or any(u.line_start <= int(ln) <= u.line_end for ln in m["lines"])
                        )
                    )
                    sev_total = sum(
                        SEVERITY_WEIGHTS[_severity_from_raw(str(d.get("severity", "medium")))]
                        for d in unit_defects
                    )
                    rank_map = {Arm.A1_STATIC: 1, Arm.A2_LIGHT: 2, Arm.A3_DEEP: 3}
                    if unit_defects:
                        req_arms = [
                            _min_arm_for_defect(d, static_f, body_lines) for d in unit_defects
                        ]
                        min_arm = max(req_arms, key=lambda a: rank_map[a])
                    else:
                        min_arm = None
                    units_out.append(
                        ReplayGroundTruthUnit(
                            case_id=case.case_id,
                            split=split,
                            category=case.category,
                            unit=u,
                            head_lines=tuple(body_lines),
                            patch_text=cf.patch_text,
                            changed_file_count=len(parsed.files),
                            static_findings=tuple(
                                f
                                for f in static_f
                                if u.line_start - 1 <= f.line_start <= u.line_end + 1
                            ),
                            defects=unit_defects,
                            severity_weight_total=sev_total,
                            min_arm_to_detect_all=min_arm,
                        )
                    )

    ds_hash = hashlib.sha256("\n".join(sorted(hashes)).encode("utf-8")).hexdigest()
    return units_out, ds_hash


def build_examples_from_benchmark_splits(
    splits: Sequence[Literal["dev", "val"]] = ("dev", "val"),
) -> tuple[list[LabeledUnitExample], str]:
    """Build sanitized labeled examples from permitted dev/val benchmark splits only."""
    replay_units, ds_hash = load_replay_units(splits, allow_sealed_test=False)
    examples: list[LabeledUnitExample] = []
    for item in replay_units:
        feats = extract_unit_features(
            unit=item.unit,
            pr_changed_files_count=item.changed_file_count,
            patch_text=item.patch_text,
            head_lines=item.head_lines,
            static_findings=item.static_findings,
        )
        arm_det: dict[str, bool] = {}
        if item.min_arm_to_detect_all is not None:
            rank_map = {Arm.A0_REUSE: 0, Arm.A1_STATIC: 1, Arm.A2_LIGHT: 2, Arm.A3_DEEP: 3}
            req_rank = rank_map[item.min_arm_to_detect_all]
            for arm in (Arm.A0_REUSE, Arm.A1_STATIC, Arm.A2_LIGHT, Arm.A3_DEEP):
                arm_det[arm.value] = rank_map[arm] >= req_rank
            arm_det[Arm.A4_ESCALATE.value] = True

        examples.append(
            LabeledUnitExample(
                unit_id=f"{item.case_id}:{item.unit.unit_id}",
                features=feats.values,
                defect_label=1 if item.defects else 0,
                expected_severity=max(2.0, item.severity_weight_total),
                arm_detections=arm_det if item.defects else None,
            )
        )
    return examples, ds_hash


def _select_arm_for_strategy(
    *,
    strategy: StrategyName,
    item: ReplayGroundTruthUnit,
    artifact: PolicyArtifact,
    settings: Settings,
    available_ram_gib: float,
    deadline_remaining_sec: float,
    llm_available: bool,
) -> tuple[Arm, DecisionRecord | None, bool]:
    feats = extract_unit_features(
        unit=item.unit,
        pr_changed_files_count=item.changed_file_count,
        patch_text=item.patch_text,
        head_lines=item.head_lines,
        static_findings=item.static_findings,
        available_ram_gib=available_ram_gib,
        deadline_remaining_sec=deadline_remaining_sec,
    )
    llm_admitted = (
        llm_available
        and available_ram_gib >= settings.resources.ram_critical_gib
        and available_ram_gib
        >= settings.resources.ram_critical_gib + settings.resources.llm_admission_headroom_gib
    )
    if strategy == "always_a1":
        return Arm.A1_STATIC, None, False
    if strategy == "always_a2":
        if not llm_admitted or deadline_remaining_sec < 8.0:
            return Arm.A1_STATIC, None, True
        return Arm.A2_LIGHT, None, False
    if strategy == "always_a3":
        if not llm_admitted or deadline_remaining_sec < 20.0:
            return Arm.A1_STATIC, None, True
        return Arm.A3_DEEP, None, False
    if strategy == "fixed_threshold":
        if not llm_admitted:
            return Arm.A1_STATIC, None, True
        v = feats.values
        if v["max_cyclomatic_complexity"] >= 10.0 or v["static_high_crit_count"] > 0.0:
            return Arm.A3_DEEP, None, False
        if (
            v["changed_lines_count"] >= 12.0
            or v["is_security_sensitive_path"] >= 0.5
            or v["has_auth_crypto_indicator"] >= 0.5
            or v["has_sql_exec_deser_indicator"] >= 0.5
        ):
            return Arm.A2_LIGHT, None, False
        return Arm.A1_STATIC, None, False
    if strategy == "oracle":
        # Evaluation-only reference knowing exact ground truth from expected.json
        target = item.min_arm_to_detect_all or Arm.A1_STATIC
        if target in (Arm.A2_LIGHT, Arm.A3_DEEP) and not llm_admitted:
            return Arm.A1_STATIC, None, True
        return target, None, False

    decision = evaluate_unit_policy(
        unit=item.unit,
        settings=settings,
        artifact=artifact,
        extracted_features=feats,
        static_findings=item.static_findings,
        llm_admission_allow=llm_admitted,
        llm_admission_reason=None if llm_admitted else "RAM_CRITICAL_FOR_LLM",
        llm_available=llm_available,
        deadline_remaining_sec=deadline_remaining_sec,
    )
    denied = (
        "HR_RESOURCE_DENIAL_LLM" in decision.hard_rules.hard_rule_hits
        or "HR_DEADLINE_EXHAUSTED_A2" in decision.hard_rules.hard_rule_hits
    )
    return decision.record.chosen_arm, decision.record, denied


_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


def _score_unit_outcomes(
    *,
    chosen: Arm,
    item: ReplayGroundTruthUnit,
    rank_map: dict[Arm, int],
    sev_totals: Counter[str],
    sev_detected: Counter[str],
) -> tuple[float, float, int, int, int]:
    """Score one benchmark unit and accumulate per-severity detection counts."""
    chosen_rank = rank_map[chosen]
    unit_det_sev = 0.0
    unit_tp = 0
    unit_fp = 0
    unit_tn = 0

    if item.defects:
        for defect in item.defects:
            sev = _severity_from_raw(str(defect.get("severity", "medium")))
            sev_key = sev.value.lower()
            sev_totals[sev_key] += 1
            req = _min_arm_for_defect(defect, item.static_findings, item.head_lines)
            if chosen_rank >= rank_map[req]:
                unit_tp += 1
                unit_det_sev += SEVERITY_WEIGHTS[sev]
                sev_detected[sev_key] += 1
    elif chosen == Arm.A3_DEEP and item.category == "clean":
        # Conservative FP model when unnecessary deep LLM runs on known-clean code.
        unit_fp = 1
    else:
        unit_tn = 1

    return item.severity_weight_total, unit_det_sev, unit_tp, unit_fp, unit_tn


def _build_per_severity_summary(
    sev_totals: Counter[str],
    sev_detected: Counter[str],
) -> dict[str, dict[str, float | int | None]]:
    """Build ordered per-severity detection metrics (None when category count is 0)."""
    out: dict[str, dict[str, float | int | None]] = {}
    for sev_key in _SEVERITY_ORDER:
        total = int(sev_totals.get(sev_key, 0))
        detected = int(sev_detected.get(sev_key, 0))
        recall: float | None = round(detected / total, 4) if total > 0 else None
        out[sev_key] = {"detected": detected, "total": total, "recall": recall}
    return out


def _compute_case_bootstrap_ci(
    case_agg: dict[str, list[float]],
    *,
    n_boot: int = 1000,
    seed: int = 42,
) -> dict[str, list[float]]:
    """Deterministic case-cluster bootstrap 95% CIs reflecting PR-level variance."""
    clusters = [case_agg[cid] for cid in sorted(case_agg)]
    if not clusters:
        return {
            "severity_weighted_recall": [1.0, 1.0],
            "precision": [1.0, 1.0],
            "compute_sec_per_pr": [0.0, 0.0],
        }
    n_cases = len(clusters)
    rng = random.Random(seed)
    recalls: list[float] = []
    precisions: list[float] = []
    comp_per_pr: list[float] = []
    for _ in range(n_boot):
        tot_sev = 0.0
        det_sev = 0.0
        tp_sum = 0.0
        fp_sum = 0.0
        comp_sum = 0.0
        for _ in range(n_cases):
            c = clusters[rng.randrange(n_cases)]
            tot_sev += c[0]
            det_sev += c[1]
            tp_sum += c[2]
            fp_sum += c[3]
            comp_sum += c[4]
        recalls.append((det_sev / tot_sev) if tot_sev > 0 else 1.0)
        precisions.append((tp_sum / (tp_sum + fp_sum)) if (tp_sum + fp_sum) > 0 else 1.0)
        comp_per_pr.append(comp_sum / n_cases)

    def _bounds(vals: list[float]) -> list[float]:
        s = sorted(vals)
        lo_idx = max(0, int(0.025 * len(s)))
        hi_idx = min(len(s) - 1, int(0.975 * len(s)))
        return [round(s[lo_idx], 4), round(s[hi_idx], 4)]

    return {
        "severity_weighted_recall": _bounds(recalls),
        "precision": _bounds(precisions),
        "compute_sec_per_pr": _bounds(comp_per_pr),
    }


def evaluate_strategy_replay(
    *,
    strategy: StrategyName,
    replay_units: Sequence[ReplayGroundTruthUnit],
    splits: Sequence[str],
    artifact: PolicyArtifact,
    settings: Settings,
    available_ram_gib: float = 6.0,
    deadline_remaining_sec: float = 180.0,
    llm_available: bool = True,
) -> tuple[StrategyEvaluation, list[DecisionRecord]]:
    """Deterministically replay a policy strategy over benchmark units."""
    arm_counts: Counter[str] = Counter()
    sev_totals: Counter[str] = Counter()
    sev_detected: Counter[str] = Counter()
    case_agg: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0, 0.0, 0.0, 0.0])
    latencies: list[float] = []
    decisions_out: list[DecisionRecord] = []

    total_sev_possible = 0.0
    detected_sev_weight = 0.0
    tp = 0
    fp = 0
    tn = 0
    timeouts = 0
    denials = 0
    escalations = 0
    llm_compute_sec = 0.0
    llm_ram_gib_sec = 0.0
    probs: list[float] = []
    labels: list[int] = []

    rank_map = {
        Arm.A0_REUSE: 0,
        Arm.A1_STATIC: 1,
        Arm.A2_LIGHT: 2,
        Arm.A3_DEEP: 3,
        Arm.A4_ESCALATE: 4,
    }

    for item in replay_units:
        feats = extract_unit_features(
            unit=item.unit,
            pr_changed_files_count=item.changed_file_count,
            patch_text=item.patch_text,
            head_lines=item.head_lines,
            static_findings=item.static_findings,
            available_ram_gib=available_ram_gib,
            deadline_remaining_sec=deadline_remaining_sec,
        )
        p_def = estimate_defect_probability(feats.values, artifact)
        probs.append(p_def)
        labels.append(1 if item.defects else 0)

        chosen, rec, denied = _select_arm_for_strategy(
            strategy=strategy,
            item=item,
            artifact=artifact,
            settings=settings,
            available_ram_gib=available_ram_gib,
            deadline_remaining_sec=deadline_remaining_sec,
            llm_available=llm_available,
        )
        if rec is not None:
            decisions_out.append(rec)
        arm_counts[chosen.value] += 1
        if denied:
            denials += 1
        if chosen == Arm.A4_ESCALATE or (rec is not None and "A4" in chosen.value):
            escalations += 1

        cost_sec = estimate_arm_cost_sec(chosen, feats.values, settings=settings)
        if chosen in (Arm.A2_LIGHT, Arm.A3_DEEP):
            llm_compute_sec += cost_sec
            arm_ram_gib = (
                settings.llm.deep_model_ram_gib
                if (chosen == Arm.A3_DEEP and settings.llm.deep_model)
                else settings.llm.expected_model_ram_gib
            )
            llm_ram_gib_sec += cost_sec * arm_ram_gib
            if cost_sec > deadline_remaining_sec:
                timeouts += 1
        latencies.append(cost_sec)

        u_tot_sev, u_det_sev, u_tp, u_fp, u_tn = _score_unit_outcomes(
            chosen=chosen,
            item=item,
            rank_map=rank_map,
            sev_totals=sev_totals,
            sev_detected=sev_detected,
        )
        total_sev_possible += u_tot_sev
        detected_sev_weight += u_det_sev
        tp += u_tp
        fp += u_fp
        tn += u_tn

        bucket = case_agg[item.case_id]
        bucket[0] += u_tot_sev
        bucket[1] += u_det_sev
        bucket[2] += float(u_tp)
        bucket[3] += float(u_fp)
        bucket[4] += cost_sec

    sorted_lat = sorted(latencies)
    n_units = max(1, len(replay_units))
    distinct_cases = len({u.case_id for u in replay_units})
    total_compute = round(sum(latencies), 4)
    sev_recall = (
        round(detected_sev_weight / total_sev_possible, 4) if total_sev_possible > 0 else 1.0
    )
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    cost_per_defect = round(total_compute / tp, 4) if tp > 0 else None
    cal = evaluate_calibration(probs, labels)

    a2_inv = int(arm_counts.get(Arm.A2_LIGHT.value, 0))
    a3_inv = int(arm_counts.get(Arm.A3_DEEP.value, 0))
    llm_inv = a2_inv + a3_inv
    res_consumption: dict[str, float | int] = {
        "llm_invocations": llm_inv,
        "a2_invocations": a2_inv,
        "a3_invocations": a3_inv,
        "llm_share": round(llm_inv / n_units, 4),
        "llm_compute_sec": round(llm_compute_sec, 4),
        "assumed_model_ram_gib": round(settings.llm.expected_model_ram_gib, 3),
        "est_model_ram_gib_sec": round(llm_ram_gib_sec, 4),
        "available_ram_gib": round(available_ram_gib, 3),
    }

    eval_obj = StrategyEvaluation(
        strategy=strategy,
        oracle_upper_bound=(strategy == "oracle"),
        splits=tuple(splits),
        case_count=distinct_cases,
        unit_count=len(replay_units),
        severity_weighted_recall=sev_recall,
        precision=precision,
        false_positive_rate=fpr,
        arm_distribution=dict(sorted(arm_counts.items())),
        total_compute_sec=total_compute,
        latency_p50_sec=round(statistics.median(sorted_lat), 4) if sorted_lat else 0.0,
        latency_p95_sec=_percentile(sorted_lat, 95.0),
        timeout_rate=round(timeouts / n_units, 4),
        resource_denial_rate=round(denials / n_units, 4),
        escalation_rate=round(escalations / n_units, 4),
        cost_per_detected_defect=cost_per_defect,
        calibration=cal,
        compute_sec_per_pr=round(total_compute / max(1, distinct_cases), 4),
        per_severity_detection=_build_per_severity_summary(sev_totals, sev_detected),
        resource_consumption=res_consumption,
        bootstrap_ci_95=_compute_case_bootstrap_ci(case_agg),
    )
    return eval_obj, decisions_out


def run_policy_comparison(
    *,
    splits: Sequence[Literal["dev", "val"]] = ("dev", "val"),
    strategies: Sequence[StrategyName] = ALL_STRATEGIES,
    artifact: PolicyArtifact | None = None,
    settings: Settings | None = None,
    available_ram_gib: float = 6.0,
    deadline_remaining_sec: float = 180.0,
    llm_available: bool = True,
) -> PolicyComparisonReport:
    """Compare baseline and learned escalation strategies cleanly on permitted splits."""
    cfg = settings or Settings()
    active_artifact = artifact or default_cold_start_artifact(
        cold_start_min_samples=cfg.policy.cold_start_min_samples
    )
    replay_units, _ = load_replay_units(splits, allow_sealed_test=False)

    evals: list[StrategyEvaluation] = []
    sample_decisions: list[DecisionRecord] = []
    for strat in strategies:
        ev, decs = evaluate_strategy_replay(
            strategy=strat,
            replay_units=replay_units,
            splits=splits,
            artifact=active_artifact,
            settings=cfg,
            available_ram_gib=available_ram_gib,
            deadline_remaining_sec=deadline_remaining_sec,
            llm_available=llm_available,
        )
        evals.append(ev)
        if decs and not sample_decisions:
            sample_decisions = decs[:5]

    case_total = len({u.case_id for u in replay_units})
    note = (
        f"Permitted replay covers {case_total} cases / {len(replay_units)} units "
        f"(cold_start_min_samples={cfg.policy.cold_start_min_samples}); statistical power is "
        "limited on benchmark v0 and sealed_test remains strictly isolated."
    )
    return PolicyComparisonReport(
        splits=tuple(splits),
        policy_version=active_artifact.policy_version,
        policy_status=active_artifact.policy_status,
        available_ram_gib=available_ram_gib,
        lambda_shadow_price=cfg.policy.lambda_shadow_price,
        sample_size_note=note,
        strategies=tuple(evals),
        sample_decisions=tuple(sample_decisions),
    )


def run_policy_ablations(
    *,
    splits: Sequence[Literal["dev", "val"]] = ("dev", "val"),
    artifact: PolicyArtifact | None = None,
    settings: Settings | None = None,
) -> list[dict[str, Any]]:
    """Run controlled shadow-price and memory-pressure ablations on permitted splits."""
    configs: list[tuple[str, float, float]] = [
        ("low_shadow_0.01_ram_6G", 0.01, 6.0),
        ("default_shadow_0.04_ram_6G", 0.04, 6.0),
        ("high_shadow_0.25_ram_6G", 0.25, 6.0),
        ("constrained_ram_1.2G", 0.04, 1.2),
    ]
    rows: list[dict[str, Any]] = []
    base_cfg = settings or Settings()
    for label, shadow, ram_gib in configs:
        cfg = base_cfg.model_copy(update={"policy": PolicySettings(lambda_shadow_price=shadow)})
        rep = run_policy_comparison(
            splits=splits,
            strategies=("learned_voi",),
            artifact=artifact,
            settings=cfg,
            available_ram_gib=ram_gib,
        )
        ev = rep.strategies[0]
        rows.append(
            {
                "ablation": label,
                "lambda_shadow_price": shadow,
                "available_ram_gib": ram_gib,
                "arm_distribution": ev.arm_distribution,
                "severity_weighted_recall": ev.severity_weighted_recall,
                "total_compute_sec": ev.total_compute_sec,
                "resource_denial_rate": ev.resource_denial_rate,
                "escalation_rate": ev.escalation_rate,
            }
        )
    return rows


def format_policy_comparison_markdown(report: PolicyComparisonReport) -> str:
    """Format baseline vs. learned VOI comparison table cleanly."""
    lines = [
        f"# ReflexiGuard Policy Replay Comparison (`splits={','.join(report.splits)}`)",
        "",
        f"- **Policy:** `{report.policy_version}` (`{report.policy_status}`)",
        (
            f"- **Shadow Price (lambda):** `{report.lambda_shadow_price}` | "
            f"**Avail RAM:** `{report.available_ram_gib} GiB`"
        ),
        f"- **Note:** {report.sample_size_note}",
        "",
        (
            "| Strategy | Oracle | Sev Recall (95% CI) | Precision | FPR | "
            "Compute(s) | Compute/PR(s) | P50/P95(s) | Cost/Defect | Arms |"
        ),
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in report.strategies:
        cpd = (
            f"{s.cost_per_detected_defect:.2f}" if s.cost_per_detected_defect is not None else "n/a"
        )
        ci = s.bootstrap_ci_95.get("severity_weighted_recall")
        ci_str = f"[{ci[0]:.3f}, {ci[1]:.3f}]" if ci and len(ci) == 2 else "n/a"
        arms_str = ", ".join(f"{k}:{v}" for k, v in s.arm_distribution.items())
        lines.append(
            f"| {s.strategy} | {s.oracle_upper_bound} | {s.severity_weighted_recall:.3f} "
            f"{ci_str} | {s.precision:.3f} | {s.false_positive_rate:.3f} | "
            f"{s.total_compute_sec:.1f} | {s.compute_sec_per_pr:.2f} | "
            f"{s.latency_p50_sec:.2f}/{s.latency_p95_sec:.2f} | {cpd} | {arms_str} |"
        )
    return "\n".join(lines) + "\n"


__all__ = [
    "ALL_STRATEGIES",
    "PolicyComparisonReport",
    "ReplayGroundTruthUnit",
    "StrategyEvaluation",
    "StrategyName",
    "build_examples_from_benchmark_splits",
    "evaluate_strategy_replay",
    "format_policy_comparison_markdown",
    "load_replay_units",
    "run_policy_ablations",
    "run_policy_comparison",
]
