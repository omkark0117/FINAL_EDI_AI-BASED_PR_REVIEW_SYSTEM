"""Unit tests for Phase 5 deterministic feature extraction and hard-rule guardrails."""

from __future__ import annotations

import math

import pytest

from reflexiguard.config.settings import PolicySettings
from reflexiguard.core.models import (
    Arm,
    ChangedUnit,
    Finding,
    FindingSource,
    FindingTrace,
    Severity,
)
from reflexiguard.policy.features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    extract_unit_features,
    normalize_feature_dict,
)
from reflexiguard.policy.hardrules import evaluate_hard_rules


def _make_unit(
    *,
    unit_id: str = "u1",
    file_path: str = "src/app/service.py",
    language: str = "python",
    line_start: int = 1,
    line_end: int = 12,
    changed_lines: tuple[int, ...] = (3, 4, 5),
    hunk_diff: str = "@@ -1,3 +1,5 @@\n+def compute(x):\n+    return x + 1\n",
) -> ChangedUnit:
    return ChangedUnit(
        unit_id=unit_id,
        file_path=file_path,
        language=language,
        symbol_name="compute",
        symbol_kind="function",
        line_start=line_start,
        line_end=line_end,
        changed_lines=changed_lines,
        hunk_diff=hunk_diff,
        content_sha256="abc123",
    )


@pytest.mark.unit
def test_feature_extraction_is_deterministic_and_secret_safe() -> None:
    unit = _make_unit(
        file_path="src/auth/token_check.py",
        hunk_diff="@@ -1,2 +1,4 @@\n+def verify_signature(token):\n+    return bool(token)\n",
    )
    fake_tok = "ghp_" + "A" * 30
    head_lines = [
        "def verify_signature(token):",
        f"    default_val = '{fake_tok}'",
        "    if token == default_val:",
        "        return True",
        "    return False",
    ]
    finding = Finding(
        rule_id="RADON:CC",
        category="complexity",
        severity=Severity.MEDIUM,
        confidence=0.95,
        source=FindingSource.SCANNER,
        file=unit.file_path,
        line_start=1,
        line_end=5,
        evidence="def verify_signature(token):",
        message="Cyclomatic complexity of verify_signature is 12",
        fingerprint="fp-radon-000000000001",
        trace=FindingTrace(stage="scanner"),
    )

    f1 = extract_unit_features(
        unit=unit,
        pr_changed_files_count=3,
        patch_text=unit.hunk_diff,
        head_lines=head_lines,
        static_findings=[finding],
        historical_repo_findings=2,
        cache_hit_static=False,
        est_a2_cost_sec=14.0,
        est_a3_cost_sec=42.0,
        available_ram_gib=6.5,
        deadline_remaining_sec=175.0,
    )
    f2 = extract_unit_features(
        unit=unit,
        pr_changed_files_count=3,
        patch_text=unit.hunk_diff,
        head_lines=head_lines,
        static_findings=[finding],
        historical_repo_findings=2,
        cache_hit_static=False,
        est_a2_cost_sec=14.0,
        est_a3_cost_sec=42.0,
        available_ram_gib=6.5,
        deadline_remaining_sec=175.0,
    )

    assert f1.schema_version == FEATURE_SCHEMA_VERSION
    assert set(f1.values) == set(FEATURE_NAMES)
    assert f1.values == f2.values
    assert f1.values["is_python"] == 1.0
    assert f1.values["is_security_sensitive_path"] == 1.0
    assert f1.values["has_auth_crypto_indicator"] == 1.0
    assert f1.values["max_cyclomatic_complexity"] == 12.0
    assert f1.values["static_finding_count"] == 1.0
    assert f1.missing_fields == ()


@pytest.mark.unit
def test_normalize_feature_dict_tracks_missing_and_invalid_values() -> None:
    raw = {
        "changed_lines_count": float("nan"),
        "pr_changed_files_count": True,
        "available_ram_gib": None,
        "est_a2_cost_sec": "not-a-number",
        "est_a3_cost_sec": float("inf"),
        "max_cyclomatic_complexity": -5.0,
    }
    norm = normalize_feature_dict(raw)
    assert set(norm.values) == set(FEATURE_NAMES)
    assert all(math.isfinite(v) for v in norm.values.values())
    assert "changed_lines_count" in norm.missing_fields
    assert "pr_changed_files_count" in norm.missing_fields
    assert "available_ram_gib" in norm.missing_fields
    assert "est_a2_cost_sec" in norm.missing_fields
    assert "est_a3_cost_sec" in norm.missing_fields
    assert "is_python" in norm.missing_fields
    assert norm.values["max_cyclomatic_complexity"] == 0.0
    assert norm.values["unit_loc"] == 1.0


@pytest.mark.unit
def test_hard_rules_binary_generated_and_cache_reuse() -> None:
    bin_eval = evaluate_hard_rules(
        features={
            "is_binary_or_generated": 1.0,
            "is_security_sensitive_path": 1.0,
            "cache_hit_static": 0.0,
        }
    )
    assert bin_eval.min_arm == Arm.A1_STATIC
    assert bin_eval.max_arm == Arm.A1_STATIC
    assert "HR_BINARY_OR_GENERATED" in bin_eval.hard_rule_hits
    assert bin_eval.force_a4 is False

    cached_eval = evaluate_hard_rules(
        features={
            "is_binary_or_generated": 0.0,
            "cache_hit_static": 1.0,
            "static_high_crit_count": 0.0,
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        }
    )
    assert cached_eval.min_arm == Arm.A0_REUSE
    assert "HR_CACHE_REUSE_ELIGIBLE" in cached_eval.hard_rule_hits


@pytest.mark.unit
def test_hard_rules_security_floor_complexity_and_resource_precedence() -> None:
    sec_eval = evaluate_hard_rules(
        features={
            "is_security_sensitive_path": 1.0,
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        }
    )
    assert sec_eval.min_arm == Arm.A2_LIGHT
    assert "HR_SECURITY_SENSITIVE_FLOOR" in sec_eval.hard_rule_hits
    assert Arm.A1_STATIC not in sec_eval.allowed_arms
    assert sec_eval.force_a4 is False

    cc_eval = evaluate_hard_rules(
        features={
            "max_cyclomatic_complexity": 14.0,
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        }
    )
    assert cc_eval.min_arm == Arm.A2_LIGHT
    assert "HR_HIGH_COMPLEXITY_FLOOR" in cc_eval.hard_rule_hits

    # RAM denial must cap max_arm at A1 even for security-sensitive code, and trigger A4 escalation
    ram_denied = evaluate_hard_rules(
        features={
            "is_security_sensitive_path": 1.0,
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        },
        llm_admission_allow=False,
        llm_admission_reason="RAM headroom below critical threshold",
    )
    assert ram_denied.max_arm == Arm.A1_STATIC
    assert ram_denied.min_arm == Arm.A1_STATIC
    assert "HR_RESOURCE_DENIAL_LLM" in ram_denied.hard_rule_hits
    assert "HR_SECURITY_BLOCKED_A4" in ram_denied.hard_rule_hits
    assert ram_denied.force_a4 is True
    assert Arm.A4_ESCALATE in ram_denied.allowed_arms


@pytest.mark.unit
def test_hard_rules_deadlines_and_all_a4_triggers() -> None:
    tight_a3 = evaluate_hard_rules(
        features={
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 50.0,
            "deadline_remaining_sec": 18.0,
        }
    )
    assert tight_a3.max_arm == Arm.A2_LIGHT
    assert "HR_DEADLINE_EXHAUSTED_A3" in tight_a3.hard_rule_hits

    tight_a2 = evaluate_hard_rules(
        features={
            "est_a2_cost_sec": 20.0,
            "est_a3_cost_sec": 50.0,
            "deadline_remaining_sec": 4.0,
        }
    )
    assert tight_a2.max_arm == Arm.A1_STATIC
    assert "HR_DEADLINE_EXHAUSTED_A2" in tight_a2.hard_rule_hits

    crit_finding = Finding(
        rule_id="BANDIT:B102",
        category="security",
        severity=Severity.CRITICAL,
        confidence=0.99,
        source=FindingSource.SCANNER,
        file="src/app.py",
        line_start=4,
        line_end=4,
        evidence="exec(user_input)",
        message="Critical execution sink.",
        fingerprint="fp-crit-0000000000001",
        trace=FindingTrace(stage="scanner"),
    )
    crit_eval = evaluate_hard_rules(
        features={
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        },
        static_findings=[crit_finding],
    )
    assert crit_eval.force_a4 is True
    assert "HR_CRITICAL_FINDING_A4" in crit_eval.hard_rule_hits

    dep_eval = evaluate_hard_rules(
        features={
            "is_dependency_manifest": 1.0,
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        },
        dep_manifest_partial=True,
    )
    assert dep_eval.force_a4 is True
    assert "HR_UNSAFE_DEPENDENCY_A4" in dep_eval.hard_rule_hits

    uncertain_high = evaluate_hard_rules(
        features={
            "static_high_crit_count": 2.0,
            "est_a2_cost_sec": 12.0,
            "est_a3_cost_sec": 30.0,
            "deadline_remaining_sec": 180.0,
        },
        policy_settings=PolicySettings(max_review_depth="A2"),
        p_defect_hint=0.50,
    )
    assert uncertain_high.force_a4 is True
    assert "HR_UNCERTAIN_HIGH_IMPACT_A4" in uncertain_high.hard_rule_hits
