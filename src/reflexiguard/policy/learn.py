"""Offline L2-regularized logistic regression, Beta calibration, and artifact persistence."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from reflexiguard.core.models import Arm
from reflexiguard.policy.estimators import (
    MIN_TRUSTWORTHY_SAMPLES,
    BetaPrior,
    PolicyArtifact,
    default_cold_start_artifact,
    sigmoid,
)
from reflexiguard.policy.features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    normalize_feature_dict,
)


@dataclass(frozen=True, slots=True)
class LabeledUnitExample:
    """Sanitized labeled training/calibration example (never stores PR source or secrets)."""

    unit_id: str
    features: dict[str, float]
    defect_label: int  # 0 (clean) or 1 (defective)
    expected_severity: float = 2.0
    arm_detections: dict[str, bool] | None = None


@dataclass(frozen=True, slots=True)
class CalibrationBin:
    """Single reliability-diagram bucket in `[low, high]`."""

    bin_low: float
    bin_high: float
    count: int
    mean_pred: float
    empirical_rate: float


@dataclass(frozen=True, slots=True)
class CalibrationReport:
    """Summary calibration and discrimination metrics on validation predictions."""

    sample_count: int
    ece: float
    brier_score: float
    log_loss: float
    accuracy: float
    bins: tuple[CalibrationBin, ...]


@dataclass(frozen=True, slots=True)
class TrainingSummary:
    """Full reproducible output of offline policy training and calibration."""

    artifact: PolicyArtifact
    train_count: int
    val_count: int
    calibration: CalibrationReport
    cold_start_active: bool


def compute_beta_posterior(
    alpha_prior: float,
    beta_prior: float,
    *,
    successes: int,
    trials: int,
) -> BetaPrior:
    """Conjugate Beta-Binomial posterior `(alpha + s, beta + (n - s))`."""
    safe_trials = max(0, trials)
    safe_successes = min(safe_trials, max(0, successes))
    failures = safe_trials - safe_successes
    return BetaPrior(
        alpha=round(alpha_prior + float(safe_successes), 4),
        beta=round(beta_prior + float(failures), 4),
    )


def evaluate_calibration(
    probs: Sequence[float],
    labels: Sequence[int],
    *,
    num_bins: int = 10,
) -> CalibrationReport:
    """Compute ECE, Brier score, log loss, accuracy, and reliability bins cleanly."""
    n = len(probs)
    if n == 0 or n != len(labels):
        return CalibrationReport(
            sample_count=0,
            ece=0.0,
            brier_score=0.0,
            log_loss=0.0,
            accuracy=0.0,
            bins=(),
        )

    brier_sum = 0.0
    logloss_sum = 0.0
    correct = 0
    bin_probs: list[list[float]] = [[] for _ in range(num_bins)]
    bin_labels: list[list[int]] = [[] for _ in range(num_bins)]

    for p_raw, y_raw in zip(probs, labels, strict=True):
        p = min(0.999999, max(1e-6, float(p_raw)))
        y = 1 if int(y_raw) > 0 else 0
        brier_sum += (p - y) ** 2
        logloss_sum += -(y * math.log(p) + (1 - y) * math.log(1.0 - p))
        if (p >= 0.5 and y == 1) or (p < 0.5 and y == 0):
            correct += 1
        idx = min(num_bins - 1, max(0, int(p * num_bins)))
        bin_probs[idx].append(p)
        bin_labels[idx].append(y)

    ece_val = 0.0
    bins_out: list[CalibrationBin] = []
    for idx in range(num_bins):
        cnt = len(bin_probs[idx])
        lo = round(idx / num_bins, 2)
        hi = round((idx + 1) / num_bins, 2)
        if cnt == 0:
            bins_out.append(CalibrationBin(lo, hi, 0, 0.0, 0.0))
            continue
        mean_p = sum(bin_probs[idx]) / cnt
        emp = sum(bin_labels[idx]) / cnt
        ece_val += (cnt / n) * abs(emp - mean_p)
        bins_out.append(
            CalibrationBin(
                bin_low=lo,
                bin_high=hi,
                count=cnt,
                mean_pred=round(mean_p, 4),
                empirical_rate=round(emp, 4),
            )
        )

    return CalibrationReport(
        sample_count=n,
        ece=round(ece_val, 6),
        brier_score=round(brier_sum / n, 6),
        log_loss=round(logloss_sum / n, 6),
        accuracy=round(correct / n, 6),
        bins=tuple(bins_out),
    )


def _standardize_examples(
    examples: Sequence[LabeledUnitExample],
) -> tuple[list[list[float]], list[int], dict[str, float], dict[str, float]]:
    n = max(1, len(examples))
    normalized = [normalize_feature_dict(ex.features).values for ex in examples]
    means: dict[str, float] = {}
    stds: dict[str, float] = {}

    for name in FEATURE_NAMES:
        col = [row[name] for row in normalized]
        mean = sum(col) / n
        var = sum((v - mean) ** 2 for v in col) / n
        std = math.sqrt(var)
        means[name] = round(mean, 6)
        stds[name] = round(std if std > 1e-6 else 1.0, 6)

    matrix: list[list[float]] = []
    labels: list[int] = []
    for row, ex in zip(normalized, examples, strict=True):
        vec = [
            max(-10.0, min(10.0, (row[name] - means[name]) / stds[name])) for name in FEATURE_NAMES
        ]
        matrix.append(vec)
        labels.append(1 if ex.defect_label > 0 else 0)
    return matrix, labels, means, stds


def fit_logistic_regression(
    examples: Sequence[LabeledUnitExample],
    *,
    l2_reg: float = 1.0,
    lr: float = 0.25,
    max_iter: int = 400,
    tol: float = 1e-6,
) -> tuple[dict[str, float], float, dict[str, float], dict[str, float]]:
    """Fit pure-Python L2-regularized logistic regression with Z-score scaling."""
    if not examples:
        prior = default_cold_start_artifact()
        return prior.weights, prior.bias, prior.feature_means, prior.feature_stds

    matrix, labels, means, stds = _standardize_examples(examples)
    n = len(matrix)
    d = len(FEATURE_NAMES)
    weights = [0.0] * d
    pos_cnt = sum(labels)
    pos_rate = min(0.95, max(0.05, pos_cnt / max(1, n)))
    bias = math.log(pos_rate / (1.0 - pos_rate))
    vel_w = [0.0] * d
    vel_b = 0.0
    momentum = 0.8

    for _ in range(max_iter):
        grad_w = [0.0] * d
        grad_b = 0.0
        for vec, y in zip(matrix, labels, strict=True):
            logit = bias + sum(w * x for w, x in zip(weights, vec, strict=True))
            pred = sigmoid(logit)
            err = pred - y
            grad_b += err
            for j in range(d):
                grad_w[j] += err * vec[j]

        grad_b /= n
        max_step = abs(grad_b)
        for j in range(d):
            grad_w[j] = (grad_w[j] / n) + (l2_reg / n) * weights[j]
            max_step = max(max_step, abs(grad_w[j]))

        vel_b = momentum * vel_b - lr * grad_b
        bias += vel_b
        for j in range(d):
            vel_w[j] = momentum * vel_w[j] - lr * grad_w[j]
            weights[j] += vel_w[j]

        if max_step < tol:
            break

    weight_map = {name: round(weights[j], 6) for j, name in enumerate(FEATURE_NAMES)}
    return weight_map, round(bias, 6), means, stds


def fit_platt_calibration(
    raw_logits: Sequence[float],
    labels: Sequence[int],
    *,
    l2_reg: float = 0.1,
    lr: float = 0.1,
    max_iter: int = 200,
) -> tuple[float, float]:
    """Fit 1D Platt scaling `(a, b)` keeping slope `a >= 0.05`."""
    if len(raw_logits) < 4 or len(raw_logits) != len(labels):
        return 1.0, 0.0
    a = 1.0
    b = 0.0
    n = len(raw_logits)
    for _ in range(max_iter):
        ga = 0.0
        gb = 0.0
        for z, y in zip(raw_logits, labels, strict=True):
            err = sigmoid(a * z + b) - (1 if y > 0 else 0)
            ga += err * z
            gb += err
        ga = (ga / n) + (l2_reg / n) * (a - 1.0)
        gb = (gb / n) + (l2_reg / n) * b
        a = max(0.05, min(5.0, a - lr * ga))
        b = max(-5.0, min(5.0, b - lr * gb))
        if max(abs(ga), abs(gb)) < 1e-5:
            break
    return round(a, 6), round(b, 6)


def _compute_dataset_hash(examples: Sequence[LabeledUnitExample]) -> str:
    payload = [
        {
            "unit_id": ex.unit_id,
            "defect_label": ex.defect_label,
            "features": {k: round(float(ex.features.get(k, 0.0)), 6) for k in FEATURE_NAMES},
        }
        for ex in sorted(examples, key=lambda item: item.unit_id)
    ]
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def _predict_raw_logit(
    features: dict[str, float],
    weights: dict[str, float],
    bias: float,
    means: dict[str, float],
    stds: dict[str, float],
) -> float:
    logit = bias
    for name in FEATURE_NAMES:
        std = stds.get(name, 1.0)
        if std <= 1e-9:
            std = 1.0
        z = max(-10.0, min(10.0, (features.get(name, 0.0) - means.get(name, 0.0)) / std))
        logit += weights.get(name, 0.0) * z
    return logit


def _fit_beta_priors_from_examples(
    examples: Sequence[LabeledUnitExample],
) -> dict[str, BetaPrior]:
    base = default_cold_start_artifact().beta_priors
    defective = [ex for ex in examples if ex.defect_label > 0 and ex.arm_detections]
    if not defective:
        return base
    out: dict[str, BetaPrior] = {}
    for arm in (Arm.A0_REUSE, Arm.A1_STATIC, Arm.A2_LIGHT, Arm.A3_DEEP, Arm.A4_ESCALATE):
        prior = base[arm.value]
        trials = sum(1 for ex in defective if ex.arm_detections and arm.value in ex.arm_detections)
        successes = sum(
            1 for ex in defective if ex.arm_detections and ex.arm_detections.get(arm.value, False)
        )
        out[arm.value] = compute_beta_posterior(
            prior.alpha,
            prior.beta,
            successes=successes,
            trials=trials,
        )
    return out


def train_policy_from_examples(
    examples: Sequence[LabeledUnitExample],
    *,
    val_examples: Sequence[LabeledUnitExample] = (),
    cold_start_min_samples: int = MIN_TRUSTWORTHY_SAMPLES,
    l2_reg: float = 1.0,
    dataset_hash: str | None = None,
    policy_version: str | None = None,
) -> TrainingSummary:
    """Train L2 logistic policy offline or remain explicitly COLD_START if `< min_samples`."""
    effective_min = max(MIN_TRUSTWORTHY_SAMPLES, cold_start_min_samples)
    total_n = len(examples)
    distinct_n = len({ex.unit_id for ex in examples if ex.unit_id.strip()})
    trustworthy_n = min(total_n, distinct_n)
    resolved_hash = dataset_hash or _compute_dataset_hash(examples)
    now_iso = datetime.now(UTC).isoformat()

    if val_examples:
        train_set = list(examples)
        val_set = list(val_examples)
    elif total_n >= 10:
        # Deterministic 80/20 stratified-by-index holdout for validation calibration
        val_set = [ex for i, ex in enumerate(examples) if i % 5 == 0]
        train_set = [ex for i, ex in enumerate(examples) if i % 5 != 0]
    else:
        train_set = list(examples)
        val_set = list(examples)

    if trustworthy_n < effective_min:
        cold = default_cold_start_artifact(
            status="COLD_START",
            cold_start_min_samples=effective_min,
            note=(
                f"Only {trustworthy_n}/{effective_min} distinct trustworthy labeled examples "
                "available; using conservative cold-start priors."
            ),
        )
        val_probs = [
            sigmoid(
                _predict_raw_logit(
                    normalize_feature_dict(ex.features).values,
                    cold.weights,
                    cold.bias,
                    cold.feature_means,
                    cold.feature_stds,
                )
            )
            for ex in val_set
        ]
        cal = evaluate_calibration(val_probs, [ex.defect_label for ex in val_set])
        artifact = cold.model_copy(
            update={
                "sample_count": trustworthy_n,
                "dataset_hash": resolved_hash,
                "trained_at_utc": now_iso,
                "calibration_metrics": {
                    "ece": cal.ece,
                    "brier_score": cal.brier_score,
                    "log_loss": cal.log_loss,
                    "accuracy": cal.accuracy,
                },
            }
        )
        return TrainingSummary(
            artifact=artifact,
            train_count=len(train_set),
            val_count=len(val_set),
            calibration=cal,
            cold_start_active=True,
        )

    weights, bias, means, stds = fit_logistic_regression(train_set, l2_reg=l2_reg)
    val_logits = [
        _predict_raw_logit(normalize_feature_dict(ex.features).values, weights, bias, means, stds)
        for ex in val_set
    ]
    val_labels = [ex.defect_label for ex in val_set]
    platt_a, platt_b = fit_platt_calibration(val_logits, val_labels)
    cal_probs = [sigmoid(platt_a * z + platt_b) for z in val_logits]
    cal = evaluate_calibration(cal_probs, val_labels)
    beta_priors = _fit_beta_priors_from_examples(examples)

    ver = policy_version or f"v1-logreg-n{trustworthy_n}-{resolved_hash[:8]}"
    artifact = PolicyArtifact(
        policy_version=ver,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        trained=True,
        policy_status="TRAINED",
        sample_count=trustworthy_n,
        cold_start_min_samples=effective_min,
        dataset_hash=resolved_hash,
        trained_at_utc=now_iso,
        training_config={
            "method": "pure_python_l2_logistic_platt_beta",
            "l2_reg": l2_reg,
            "train_count": len(train_set),
            "val_count": len(val_set),
        },
        calibration_metrics={
            "ece": cal.ece,
            "brier_score": cal.brier_score,
            "log_loss": cal.log_loss,
            "accuracy": cal.accuracy,
        },
        weights=weights,
        bias=bias,
        feature_means=means,
        feature_stds=stds,
        platt_a=platt_a,
        platt_b=platt_b,
        beta_priors=beta_priors,
        severity_priors={
            "base": 2.0,
            "security_boost": 3.0,
            "sink_boost": 2.5,
            "static_high_boost": 2.0,
        },
        notes=f"Trained on {total_n} labeled unit examples with L2={l2_reg} and Platt calibration.",
    )
    return TrainingSummary(
        artifact=artifact,
        train_count=len(train_set),
        val_count=len(val_set),
        calibration=cal,
        cold_start_active=False,
    )


def save_policy_artifact(artifact: PolicyArtifact, path: Path) -> Path:
    """Persist validated PolicyArtifact JSON atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    tmp_path.write_text(
        json.dumps(artifact.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    tmp_path.replace(path)
    return path


__all__ = [
    "CalibrationBin",
    "CalibrationReport",
    "LabeledUnitExample",
    "TrainingSummary",
    "compute_beta_posterior",
    "evaluate_calibration",
    "fit_logistic_regression",
    "fit_platt_calibration",
    "save_policy_artifact",
    "train_policy_from_examples",
]
