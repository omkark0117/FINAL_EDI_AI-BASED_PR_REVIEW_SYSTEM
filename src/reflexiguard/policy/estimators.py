"""Pure-Python policy artifact loading and calibrated defect/severity/cost estimators."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from reflexiguard.config.settings import BudgetSettings, ResourceSettings, Settings
from reflexiguard.core.models import Arm, Finding, Severity
from reflexiguard.policy.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from reflexiguard.resources.manager import SystemSample

DEFAULT_PARAMS_PATH = Path(__file__).resolve().parent / "params.json"
MIN_TRUSTWORTHY_SAMPLES = 200

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 5.0,
    Severity.MEDIUM: 2.0,
    Severity.LOW: 0.7,
    Severity.INFO: 0.2,
}


class BetaPrior(BaseModel):
    """Beta distribution parameters `(alpha, beta)` for smoothed detection rates."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alpha: float = Field(gt=0.0, le=100_000.0)
    beta: float = Field(gt=0.0, le=100_000.0)

    def mean(self) -> float:
        """Return posterior Beta expectation `alpha / (alpha + beta)`."""
        return self.alpha / (self.alpha + self.beta)


class PolicyArtifact(BaseModel):
    """Versioned, serializable pure-Python VOI policy parameters artifact."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_version: str = Field(min_length=1, max_length=128)
    feature_schema_version: str = Field(default=FEATURE_SCHEMA_VERSION, min_length=1)
    trained: bool = False
    policy_status: Literal["COLD_START", "TRAINED", "INVALID_FALLBACK"] = "COLD_START"
    sample_count: int = Field(default=0, ge=0)
    cold_start_min_samples: int = Field(default=200, ge=10)
    dataset_hash: str = ""
    trained_at_utc: str | None = None
    training_config: dict[str, Any] = Field(default_factory=dict)
    calibration_metrics: dict[str, float] = Field(default_factory=dict)

    weights: dict[str, float] = Field(default_factory=dict)
    bias: float = 0.0
    feature_means: dict[str, float] = Field(default_factory=dict)
    feature_stds: dict[str, float] = Field(default_factory=dict)
    platt_a: float = 1.0
    platt_b: float = 0.0
    beta_priors: dict[str, BetaPrior] = Field(default_factory=dict)
    severity_priors: dict[str, float] = Field(default_factory=dict)
    notes: str = ""

    @model_validator(mode="after")
    def _validate_finite_numbers(self) -> PolicyArtifact:
        scalar_checks = (self.bias, self.platt_a, self.platt_b)
        if any(math.isnan(v) or math.isinf(v) for v in scalar_checks):
            raise ValueError("Policy scalar parameters must be finite.")
        for mapping in (
            self.weights,
            self.feature_means,
            self.feature_stds,
            self.calibration_metrics,
            self.severity_priors,
        ):
            for k, v in mapping.items():
                if math.isnan(v) or math.isinf(v):
                    raise ValueError(f"Non-finite parameter for key {k!r}.")
        return self


@dataclass(frozen=True, slots=True)
class PolicyLoadResult:
    """Result of loading a PolicyArtifact with explicit fallback status."""

    artifact: PolicyArtifact
    fallback_used: bool
    error: str | None = None


def _default_beta_priors() -> dict[str, BetaPrior]:
    return {
        Arm.A0_REUSE.value: BetaPrior(alpha=2.0, beta=8.0),
        Arm.A1_STATIC.value: BetaPrior(alpha=5.0, beta=5.0),
        Arm.A2_LIGHT.value: BetaPrior(alpha=7.5, beta=2.5),
        Arm.A3_DEEP.value: BetaPrior(alpha=9.0, beta=1.0),
        Arm.A4_ESCALATE.value: BetaPrior(alpha=9.8, beta=0.2),
    }


def _default_cold_start_weights() -> dict[str, float]:
    weights: dict[str, float] = {name: 0.0 for name in FEATURE_NAMES}
    weights.update(
        {
            "changed_lines_count": 0.015,
            "pr_changed_files_count": 0.04,
            "is_python": 0.05,
            "hunk_count": 0.05,
            "unit_loc": 0.008,
            "max_cyclomatic_complexity": 0.06,
            "static_finding_count": 0.20,
            "static_high_crit_count": 0.85,
            "is_security_sensitive_path": 1.15,
            "is_dependency_manifest": 0.70,
            "has_auth_crypto_indicator": 0.90,
            "has_sql_exec_deser_indicator": 1.25,
            "historical_repo_findings": 0.12,
            "cache_hit_static": -0.25,
            "is_binary_or_generated": -2.0,
        }
    )
    return weights


def default_cold_start_artifact(
    *,
    status: Literal["COLD_START", "INVALID_FALLBACK"] = "COLD_START",
    cold_start_min_samples: int = 200,
    note: str = "Conservative documented Beta/logistic prior (<200 labeled examples).",
) -> PolicyArtifact:
    """Return conservative pure-Python cold-start PolicyArtifact."""
    return PolicyArtifact(
        policy_version="v0-cold-start",
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        trained=False,
        policy_status=status,
        sample_count=0,
        cold_start_min_samples=cold_start_min_samples,
        weights=_default_cold_start_weights(),
        bias=-1.65,
        feature_means={name: 0.0 for name in FEATURE_NAMES},
        feature_stds={name: 1.0 for name in FEATURE_NAMES},
        platt_a=1.0,
        platt_b=0.0,
        beta_priors=_default_beta_priors(),
        severity_priors={
            "base": 2.0,
            "security_boost": 3.0,
            "sink_boost": 2.5,
            "static_high_boost": 2.0,
        },
        notes=note,
    )


def load_policy_artifact(
    path: Path | None = None,
    *,
    cold_start_min_samples: int = MIN_TRUSTWORTHY_SAMPLES,
) -> PolicyLoadResult:
    """Load and validate a policy artifact, failing safely to cold-start fallback."""
    effective_min = max(MIN_TRUSTWORTHY_SAMPLES, cold_start_min_samples)
    target = path or DEFAULT_PARAMS_PATH
    if not target.is_file():
        return PolicyLoadResult(
            artifact=default_cold_start_artifact(
                status="COLD_START",
                cold_start_min_samples=effective_min,
                note=f"Policy artifact {target.name} missing; using cold-start prior.",
            ),
            fallback_used=True,
            error=f"Policy artifact not found at {target}",
        )

    try:
        raw_text = target.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
        if not isinstance(raw_data, dict):
            raise ValueError("Policy JSON root must be an object.")
        if raw_data.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
            raise ValueError(
                f"Feature schema mismatch: expected {FEATURE_SCHEMA_VERSION!r}, "
                f"got {raw_data.get('feature_schema_version')!r}"
            )
        artifact = PolicyArtifact.model_validate(raw_data)
        if not artifact.weights or not artifact.beta_priors:
            raise ValueError("Policy artifact missing weights or beta_priors.")
        if (
            artifact.trained or artifact.policy_status == "TRAINED"
        ) and artifact.sample_count < effective_min:
            return PolicyLoadResult(
                artifact=default_cold_start_artifact(
                    status="COLD_START",
                    cold_start_min_samples=effective_min,
                    note=(
                        f"Artifact claims TRAINED on {artifact.sample_count} < "
                        f"{effective_min} samples; enforcing COLD_START prior."
                    ),
                ),
                fallback_used=True,
                error=(
                    f"Artifact sample_count {artifact.sample_count} < "
                    f"minimum trustworthy floor {effective_min}"
                ),
            )
        return PolicyLoadResult(artifact=artifact, fallback_used=False)
    except (OSError, json.JSONDecodeError, ValidationError, ValueError) as exc:
        return PolicyLoadResult(
            artifact=default_cold_start_artifact(
                status="INVALID_FALLBACK",
                cold_start_min_samples=cold_start_min_samples,
                note=f"Invalid policy artifact ({exc}); fell back to cold-start prior.",
            ),
            fallback_used=True,
            error=str(exc),
        )


def sigmoid(logit: float) -> float:
    """Numerically stable sigmoid clamped against overflow."""
    clipped = max(-30.0, min(30.0, logit))
    return 1.0 / (1.0 + math.exp(-clipped))


def estimate_defect_probability(
    features: Mapping[str, float],
    artifact: PolicyArtifact,
) -> float:
    """Compute calibrated probability `P(defect | features)` in `[0.001, 0.999]`."""
    logit = artifact.bias
    for name in FEATURE_NAMES:
        val = features.get(name, 0.0)
        mean = artifact.feature_means.get(name, 0.0)
        std = artifact.feature_stds.get(name, 1.0)
        if std <= 1e-9:
            std = 1.0
        z = max(-10.0, min(10.0, (val - mean) / std))
        logit += artifact.weights.get(name, 0.0) * z
    cal_logit = artifact.platt_a * logit + artifact.platt_b
    prob = sigmoid(cal_logit)
    return round(min(0.999, max(0.001, prob)), 6)


def estimate_expected_severity(
    features: Mapping[str, float],
    static_findings: Sequence[Finding],
    artifact: PolicyArtifact,
) -> float:
    """Estimate expected severity weight in `[0.5, 10.0]` on SEVERITY_WEIGHTS scale."""
    priors = artifact.severity_priors
    score = priors.get("base", 2.0)

    if (
        features.get("is_security_sensitive_path", 0.0) >= 0.5
        or features.get("has_auth_crypto_indicator", 0.0) >= 0.5
        or features.get("is_dependency_manifest", 0.0) >= 0.5
    ):
        score += priors.get("security_boost", 3.0)

    if features.get("has_sql_exec_deser_indicator", 0.0) >= 0.5:
        score += priors.get("sink_boost", 2.5)

    if features.get("static_high_crit_count", 0.0) > 0.0:
        score += priors.get("static_high_boost", 2.0)

    if static_findings:
        observed_max = max(SEVERITY_WEIGHTS[f.severity] for f in static_findings)
        score = max(score, observed_max)

    return round(min(10.0, max(0.5, score)), 4)


def estimate_detection_rate(arm: Arm, artifact: PolicyArtifact) -> float:
    """Return Beta posterior mean detection rate for `arm`."""
    defaults = _default_beta_priors()
    prior = artifact.beta_priors.get(arm.value) or defaults[arm.value]
    return round(min(0.999, max(0.01, prior.mean())), 6)


def estimate_incremental_detection_gain(
    current_arm: Arm,
    next_arm: Arm,
    artifact: PolicyArtifact,
) -> float:
    """Estimate non-negative detection gain from escalating `current_arm -> next_arm`."""
    d_curr = estimate_detection_rate(current_arm, artifact)
    d_next = estimate_detection_rate(next_arm, artifact)
    return round(max(0.0, d_next - d_curr), 6)


def estimate_arm_cost_sec(
    arm: Arm,
    features: Mapping[str, float],
    *,
    settings: Settings | None = None,
    resource_sample: SystemSample | None = None,
    is_model_resident: bool = False,
) -> float:
    """Estimate effective compute cost in seconds including memory-pressure penalty."""
    cfg = settings or Settings()
    budget: BudgetSettings = cfg.budget
    res_cfg: ResourceSettings = cfg.resources
    unit_loc = max(1.0, features.get("unit_loc", 10.0))

    if arm == Arm.A0_REUSE:
        return 0.05
    if arm == Arm.A1_STATIC:
        return round(1.2 + 0.02 * min(unit_loc, 200.0), 4)
    if arm == Arm.A4_ESCALATE:
        return 0.25

    avail_ram = (
        resource_sample.available_ram_gib
        if resource_sample is not None
        else features.get("available_ram_gib", 4.0)
    )
    if arm == Arm.A2_LIGHT:
        wall = max(0.5, features.get("est_a2_cost_sec", 15.0))
        need = 0.0 if is_model_resident else cfg.llm.expected_model_ram_gib
    else:
        wall = max(1.0, features.get("est_a3_cost_sec", 45.0))
        model_ram = (
            cfg.llm.deep_model_ram_gib if cfg.llm.deep_model else cfg.llm.expected_model_ram_gib
        )
        need = 0.0 if is_model_resident else model_ram

    headroom_margin = max(0.0, avail_ram - res_cfg.ram_low_gib)
    mem_deficit = max(0.0, need - headroom_margin)
    mem_penalty = budget.memory_pressure_penalty_per_gib * mem_deficit
    return round(max(0.0, wall + mem_penalty), 4)


__all__ = [
    "DEFAULT_PARAMS_PATH",
    "MIN_TRUSTWORTHY_SAMPLES",
    "SEVERITY_WEIGHTS",
    "BetaPrior",
    "PolicyArtifact",
    "PolicyLoadResult",
    "default_cold_start_artifact",
    "estimate_arm_cost_sec",
    "estimate_defect_probability",
    "estimate_detection_rate",
    "estimate_expected_severity",
    "estimate_incremental_detection_gain",
    "load_policy_artifact",
    "sigmoid",
]
