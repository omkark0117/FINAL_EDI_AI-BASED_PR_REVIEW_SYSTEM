"""Phase 1 unit tests for frozen Pydantic v2 data contracts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from reflexiguard.core.errors import DeadlineExceededError, ReflexiGuardError
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    ChangedUnit,
    DecisionRecord,
    FileChangeStatus,
    Finding,
    FindingSource,
    FindingTrace,
    LLMRequest,
    LLMResult,
    PRContext,
    ReviewResult,
    ReviewStatus,
    ScanResult,
    Severity,
    SkippedTask,
    StageResult,
)


@pytest.mark.unit
def test_pr_context_and_changed_unit_are_frozen() -> None:
    cf = ChangedFile(
        path="src/app.py",
        status=FileChangeStatus.MODIFIED,
        language="python",
        added_lines=(10, 11),
    )
    pr = PRContext(
        owner="omkark0117",
        repo="FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM",
        pr_number=1,
        base_sha="abc123",
        head_sha="def456",
        files=(cf,),
    )
    with pytest.raises(ValidationError):
        pr.pr_number = 2  # type: ignore[misc]

    unit = ChangedUnit(
        unit_id="src/app.py:fn",
        file_path="src/app.py",
        language="python",
        symbol_name="fn",
        line_start=10,
        line_end=20,
        changed_lines=(10, 11),
    )
    assert unit.line_start == 10

    with pytest.raises(ValidationError):
        ChangedUnit(
            unit_id="bad",
            file_path="src/app.py",
            line_start=20,
            line_end=10,
        )


@pytest.mark.unit
def test_finding_evidence_cap_and_span_validation() -> None:
    trace = FindingTrace(stage="A1", cache_hit=False)
    finding = Finding(
        fingerprint="a" * 32,
        source=FindingSource.SCANNER,
        rule_id="B602",
        category="security",
        severity=Severity.CRITICAL,
        confidence=0.95,
        file="app/backup.py",
        line_start=3,
        line_end=3,
        evidence="subprocess.run(cmd, shell=True)",
        message="Avoid shell=True",
        cwe="CWE-78",
        trace=trace,
    )
    assert finding.cwe == "CWE-78"

    with pytest.raises(ValidationError):
        Finding(
            fingerprint="a" * 32,
            source=FindingSource.SCANNER,
            rule_id="B602",
            category="security",
            severity=Severity.HIGH,
            confidence=0.9,
            file="app/backup.py",
            line_start=5,
            line_end=2,
            evidence="x" * 201,
            message="Invalid span and oversized evidence",
            trace=trace,
        )


@pytest.mark.unit
def test_llm_request_context_budget_guard_and_review_result() -> None:
    with pytest.raises(ValidationError):
        LLMRequest(
            unit_id="u1",
            arm=Arm.A2_LIGHT,
            model="qwen2.5-coder:3b",
            prompt_version="p1",
            system_prompt="sys",
            user_prompt="usr",
            json_schema={"type": "object"},
            num_ctx=2048,
            num_predict=300,
            num_thread=8,
            estimated_prompt_tokens=1900,
        )

    req = LLMRequest(
        unit_id="u1",
        arm=Arm.A2_LIGHT,
        model="qwen2.5-coder:3b",
        prompt_version="p1",
        system_prompt="sys",
        user_prompt="usr",
        json_schema={"type": "object"},
        num_ctx=4096,
        num_predict=300,
        num_thread=8,
        estimated_prompt_tokens=1000,
    )
    assert req.temperature == 0.0

    pr = PRContext(owner="o", repo="r", pr_number=7, base_sha="a", head_sha="b")
    res = ReviewResult(
        run_id="run-1",
        pr=pr,
        status=ReviewStatus.PARTIAL,
        partial_reasons=("DEADLINE_INSUFFICIENT",),
        stages=(
            StageResult(
                name="A1", arm=Arm.A1_STATIC, status=ReviewStatus.COMPLETE, duration_sec=0.4
            ),
        ),
        skipped=(SkippedTask(task="u1:A2", reason="DEADLINE_INSUFFICIENT"),),
        decisions=(
            DecisionRecord(
                unit_id="u1",
                current_arm=Arm.A1_STATIC,
                chosen_arm=Arm.A4_ESCALATE,
                expected_benefit=2.5,
                estimated_cost_sec=80.0,
                lambda_shadow_price=0.1,
                voi=-5.5,
                rationale="Budget insufficient for A2; escalated.",
                policy_version="v0-cold-start",
            ),
        ),
    )
    assert res.status is ReviewStatus.PARTIAL
    assert isinstance(ScanResult(scanner="ruff", duration_sec=0.1), ScanResult)
    assert isinstance(LLMResult(unit_id="u1", model="qwen2.5-coder:3b"), LLMResult)
    err = DeadlineExceededError("timeout")
    assert isinstance(err, ReflexiGuardError)
    assert err.code == "DEADLINE_EXCEEDED"
