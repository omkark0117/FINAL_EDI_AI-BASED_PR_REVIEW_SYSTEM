"""Unit tests for Phase 5 Beta priors, pure-Python learning, calibration, and VOI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from reflexiguard.config.settings import PolicySettings, Settings
from reflexiguard.core.models import (
    Arm,
    ChangedUnit,
    Finding,
    FindingSource,
    FindingTrace,
    Severity,
)
from reflexiguard.policy.estimators import (
    default_cold_start_artifact,
    estimate_arm_cost_sec,
    estimate_detection_rate,
    load_policy_artifact,
)
from reflexiguard.policy.features import FEATURE_NAMES
from reflexiguard.policy.learn import (
    LabeledUnitExample,
    compute_beta_posterior,
    evaluate_calibration,
    save_policy_artifact,
    train_policy_from_examples,
)
from reflexiguard.policy.voi import build_safe_fallback_decision, evaluate_unit_policy
from reflexiguard.resources.manager import SystemSample


def _unit(path: str = "src/service.py") -> ChangedUnit:
    return ChangedUnit(
        unit_id=f"{path}:fn:1",
        file_path=path,
        language="python",
        symbol_name="fn",
        symbol_kind="function",
        line_start=1,
        line_end=15,
        changed_lines=(2, 3, 4),
        hunk_diff="@@ -1,2 +1,4 @@\n+def fn(x):\n+    return x\n",
        content_sha256="sha-fn-1",
    )


def _synthetic_examples(count: int) -> list[LabeledUnitExample]:
    rows: list[LabeledUnitExample] = []
    for i in range(count):
        is_buggy = i % 2 == 1
        feats = {name: 0.0 for name in FEATURE_NAMES}
        feats["is_python"] = 1.0
        feats["changed_lines_count"] = float(40 if is_buggy else 4)
        feats["max_cyclomatic_complexity"] = float(9 if is_buggy else 2)
        feats["static_finding_count"] = float(2 if is_buggy else 0)
        feats["is_security_sensitive_path"] = 1.0 if is_buggy and (i % 4 == 1) else 0.0
        feats["has_sql_exec_deser_indicator"] = 1.0 if is_buggy else 0.0
        rows.append(
            LabeledUnitExample(
                unit_id=f"syn-{i}",
                features=feats,
                defect_label=1 if is_buggy else 0,
                expected_severity=5.0 if is_buggy else 1.5,
                arm_detections=({"A1": i % 4 == 3, "A2": True, "A3": True} if is_buggy else None),
            )
        )
    return rows


@pytest.mark.unit
def test_beta_priors_and_posterior_update() -> None:
    art = default_cold_start_artifact()
    assert art.policy_status == "COLD_START"
    rates = [
        estimate_detection_rate(arm, art)
        for arm in (Arm.A0_REUSE, Arm.A1_STATIC, Arm.A2_LIGHT, Arm.A3_DEEP, Arm.A4_ESCALATE)
    ]
    assert rates == sorted(rates)
    assert rates[0] < rates[-1]

    posterior = compute_beta_posterior(
        alpha_prior=2.0,
        beta_prior=2.0,
        successes=8,
        trials=10,
    )
    assert posterior.alpha == pytest.approx(10.0)
    assert posterior.beta == pytest.approx(4.0)
    assert posterior.mean() == pytest.approx(10.0 / 14.0)


@pytest.mark.unit
def test_artifact_load_and_corrupt_or_mismatched_schema_fallback(tmp_path: Path) -> None:
    missing = load_policy_artifact(tmp_path / "does_not_exist.json")
    assert missing.fallback_used is True
    assert missing.artifact.policy_status == "COLD_START"

    corrupt_path = tmp_path / "corrupt.json"
    corrupt_path.write_text("{broken json", encoding="utf-8")
    corrupt = load_policy_artifact(corrupt_path)
    assert corrupt.fallback_used is True
    assert corrupt.artifact.policy_status == "INVALID_FALLBACK"

    wrong_schema_path = tmp_path / "wrong_schema.json"
    art = default_cold_start_artifact().model_copy(update={"feature_schema_version": "v999"})
    wrong_schema_path.write_text(art.model_dump_json(indent=2), encoding="utf-8")
    mismatched = load_policy_artifact(wrong_schema_path)
    assert mismatched.fallback_used is True
    assert mismatched.artifact.policy_status == "INVALID_FALLBACK"


@pytest.mark.unit
def test_cold_start_rule_below_200_and_full_training_above_200(tmp_path: Path) -> None:
    small_examples = _synthetic_examples(40)
    small_res = train_policy_from_examples(small_examples, cold_start_min_samples=200)
    assert small_res.cold_start_active is True
    assert small_res.artifact.policy_status == "COLD_START"
    assert small_res.artifact.trained is False

    large_examples = _synthetic_examples(220)
    trained_res = train_policy_from_examples(large_examples, cold_start_min_samples=200)
    assert trained_res.cold_start_active is False
    assert trained_res.artifact.policy_status == "TRAINED"
    assert trained_res.artifact.trained is True
    assert trained_res.artifact.sample_count == 220
    assert trained_res.calibration.accuracy > 0.8
    assert 0.0 <= trained_res.calibration.ece <= 1.0
    assert 0.0 <= trained_res.calibration.brier_score <= 1.0

    saved = save_policy_artifact(trained_res.artifact, tmp_path / "trained.json")
    reloaded = load_policy_artifact(saved, cold_start_min_samples=200)
    assert reloaded.fallback_used is False
    assert reloaded.artifact.policy_status == "TRAINED"
    assert json.loads(saved.read_text(encoding="utf-8"))["sample_count"] == 220

    cal = evaluate_calibration([0.9, 0.1, 0.85, 0.15], [1, 0, 1, 0], num_bins=5)
    assert cal.accuracy == pytest.approx(1.0)
    assert cal.brier_score < 0.05


@pytest.mark.unit
def test_voi_escalation_thresholds_resource_penalties_and_fallback() -> None:
    settings_low_lambda = Settings(policy=PolicySettings(lambda_shadow_price=0.01))
    settings_high_lambda = Settings(policy=PolicySettings(lambda_shadow_price=0.50))

    risky_unit = _unit("src/core/parser.py")
    risky_lines = [
        "def fn(query, conn):",
        "    if query:",
        "        return conn.execute(query)",
        "    return None",
    ]
    high_finding = Finding(
        rule_id="BANDIT:B608",
        category="security",
        severity=Severity.HIGH,
        confidence=0.95,
        source=FindingSource.SCANNER,
        file=risky_unit.file_path,
        line_start=3,
        line_end=3,
        evidence="return conn.execute(query)",
        message="Possible SQL injection via string query.",
        fingerprint="fp-sql-00000000000001",
        trace=FindingTrace(stage="scanner"),
    )

    dec_escalate = evaluate_unit_policy(
        unit=risky_unit,
        settings=settings_low_lambda,
        head_lines=risky_lines,
        static_findings=[high_finding],
        est_a2_cost_sec=8.0,
        est_a3_cost_sec=20.0,
        is_model_resident=True,
    )
    assert dec_escalate.record.chosen_arm in (Arm.A2_LIGHT, Arm.A3_DEEP)
    assert dec_escalate.record.expected_benefit > 0.0

    dec_expensive = evaluate_unit_policy(
        unit=_unit("src/utils/helpers.py"),
        settings=settings_high_lambda,
        head_lines=["def helper(x):", "    return x + 1"],
        est_a2_cost_sec=20.0,
        est_a3_cost_sec=60.0,
    )
    assert dec_expensive.record.chosen_arm == Arm.A1_STATIC
    assert dec_expensive.record.voi <= 0.0

    # Memory pressure increases estimated LLM cost
    low_ram = SystemSample(
        ts=0.0,
        available_ram_gib=1.1,
        total_ram_gib=16.0,
        swap_used_gib=0.5,
        swap_percent=5.0,
        cpu_percent=30.0,
        app_rss_mib=100.0,
        ollama_rss_mib=2000.0,
    )
    high_ram = SystemSample(
        ts=0.0,
        available_ram_gib=8.0,
        total_ram_gib=16.0,
        swap_used_gib=0.0,
        swap_percent=0.0,
        cpu_percent=10.0,
        app_rss_mib=100.0,
        ollama_rss_mib=2000.0,
    )
    assert estimate_arm_cost_sec(
        Arm.A2_LIGHT,
        {"est_a2_cost_sec": 12.0},
        resource_sample=low_ram,
    ) > estimate_arm_cost_sec(
        Arm.A2_LIGHT,
        {"est_a2_cost_sec": 12.0},
        resource_sample=high_ram,
    )

    fb = build_safe_fallback_decision(unit=risky_unit, error_reason="corrupt params")
    assert fb.record.chosen_arm == Arm.A1_STATIC
    assert "INVALID_FALLBACK" in fb.record.rationale


@pytest.mark.unit
def test_runtime_policy_has_zero_numpy_or_sklearn_imports() -> None:
    code = (
        "import sys; "
        "from reflexiguard.core.models import ChangedUnit; "
        "from reflexiguard.policy.voi import evaluate_unit_policy; "
        "u = ChangedUnit(unit_id='u1', file_path='a.py', language='python', "
        "line_start=1, line_end=2, changed_lines=(1,)); "
        "evaluate_unit_policy(unit=u); "
        "assert 'numpy' not in sys.modules and 'sklearn' not in sys.modules"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.unit
def test_policy_config_and_artifact_enforce_200_sample_cold_start(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        PolicySettings(cold_start_min_samples=50)
    with pytest.raises(ValidationError):
        PolicySettings(uncertain_prob_low=0.5, uncertain_prob_high=0.5)

    # Even if an artifact claims TRAINED on 35 samples, loader enforces COLD_START below 200
    under_trained = default_cold_start_artifact().model_copy(
        update={
            "trained": True,
            "policy_status": "TRAINED",
            "sample_count": 35,
            "cold_start_min_samples": 10,
        }
    )
    art_path = tmp_path / "under_trained.json"
    save_policy_artifact(under_trained, art_path)
    loaded = load_policy_artifact(art_path, cold_start_min_samples=200)
    assert loaded.fallback_used is True
    assert loaded.artifact.policy_status == "COLD_START"
    assert loaded.artifact.trained is False

    # Duplicated unit IDs below 200 distinct trustworthy units stay COLD_START
    few_distinct = _synthetic_examples(20) * 12  # 240 rows, only 20 distinct unit_ids
    dup_res = train_policy_from_examples(few_distinct, cold_start_min_samples=50)
    assert dup_res.cold_start_active is True
    assert dup_res.artifact.policy_status == "COLD_START"


@pytest.mark.unit
def test_unit_scoped_findings_and_a0_reuse_preservation() -> None:
    crit_on_other = Finding(
        rule_id="BANDIT:B102",
        category="security",
        severity=Severity.CRITICAL,
        confidence=0.99,
        source=FindingSource.SCANNER,
        file="src/other/danger.py",
        line_start=4,
        line_end=4,
        evidence="exec(payload)",
        message="Critical execution sink in another file.",
        fingerprint="fp-other-000000000001",
        trace=FindingTrace(stage="scanner"),
    )
    benign_dec = evaluate_unit_policy(
        unit=_unit("src/utils/benign.py"),
        head_lines=["def fn(x):", "    return x"],
        static_findings=[crit_on_other],
        cache_hit_static=True,
    )
    assert benign_dec.record.chosen_arm == Arm.A0_REUSE
    assert benign_dec.escalate_to_human is False
    assert "HR_CRITICAL_FINDING_A4" not in benign_dec.hard_rules.hard_rule_hits
    assert "HR_CACHE_REUSE_ELIGIBLE" in benign_dec.hard_rules.hard_rule_hits

    danger_dec = evaluate_unit_policy(
        unit=_unit("src/other/danger.py"),
        head_lines=["def fn(payload):", "    return exec(payload)"],
        static_findings=[crit_on_other],
    )
    assert danger_dec.escalate_to_human is True
    assert "HR_CRITICAL_FINDING_A4" in danger_dec.hard_rules.hard_rule_hits
