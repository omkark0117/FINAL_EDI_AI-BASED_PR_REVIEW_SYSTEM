"""Tests for finding validation, fingerprinting, secret redaction, and deduplication."""

from __future__ import annotations

from reflexiguard.core.models import (
    ChangedFile,
    ChangedUnit,
    FileChangeStatus,
    Finding,
    FindingSource,
    FindingTrace,
    Severity,
)
from reflexiguard.validation.dedupe import deduplicate_findings
from reflexiguard.validation.findings import validate_findings
from reflexiguard.validation.fingerprint import (
    compute_finding_fingerprint,
    extract_fingerprints_from_body,
    format_fingerprint_marker,
    format_summary_marker,
    is_summary_comment_body,
)


def _sample_finding(
    *,
    file: str = "src/app.py",
    line_start: int = 2,
    line_end: int = 2,
    evidence: str = "return eval(cmd)",
    rule_id: str = "BANDIT:B307",
    category: str = "security",
    cwe: str | None = "CWE-78",
    severity: Severity = Severity.HIGH,
    source: FindingSource = FindingSource.SCANNER,
    confidence: float = 0.9,
    message: str = "Avoid eval",
) -> Finding:
    return Finding(
        fingerprint="0" * 32,
        source=source,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        file=file,
        line_start=line_start,
        line_end=line_end,
        evidence=evidence,
        message=message,
        cwe=cwe,
        trace=FindingTrace(stage="bandit"),
    )


def test_fingerprint_stable_across_line_shifts_and_renames_and_markers() -> None:
    fp_original = compute_finding_fingerprint(
        rule_id="BANDIT:B307",
        category="security",
        file_path="src/old_mod.py",
        symbol_name="run_cmd",
        evidence="  return   eval(cmd) ",
        cwe="CWE-78",
    )
    fp_renamed_shifted = compute_finding_fingerprint(
        rule_id="BANDIT:B307",
        category="security",
        file_path="src/new_mod.py",
        symbol_name="run_cmd",
        evidence="return eval(cmd)",
        cwe="CWE-78",
        rename_map={"src/new_mod.py": "src/old_mod.py"},
    )
    assert fp_original == fp_renamed_shifted

    marker = format_fingerprint_marker(fp_original)
    assert extract_fingerprints_from_body(f"Body\n{marker}\n") == [fp_original]
    summary_body = f"Summary\n{format_summary_marker(42)}"
    assert is_summary_comment_body(summary_body, 42) is True
    assert is_summary_comment_body(summary_body, 99) is False


def test_validate_findings_drops_hallucinations_splits_inline_and_redacts_secrets() -> None:
    file_lines = {
        "src/app.py": [
            "def run_cmd(cmd: str) -> object:",
            "    return eval(cmd)",
            "def untouched() -> int:",
            "    return 1",
        ]
    }
    changed = {
        "src/app.py": ChangedFile(
            path="src/app.py",
            status=FileChangeStatus.MODIFIED,
            added_lines=(2,),
        )
    }
    units = {
        "src/app.py": [
            ChangedUnit(
                unit_id="u1",
                file_path="src/app.py",
                language="python",
                symbol_name="run_cmd",
                symbol_kind="function",
                line_start=1,
                line_end=2,
                changed_lines=(2,),
                content_sha256="abc",
            )
        ]
    }

    fake_ghp = "ghp_" + ("z9y8" * 9)
    candidates = [
        _sample_finding(line_start=2, line_end=2, evidence="return eval(cmd)"),
        _sample_finding(line_start=4, line_end=4, evidence="return 1", rule_id="RUFF:RET"),
        _sample_finding(
            line_start=2,
            line_end=2,
            evidence=fake_ghp,
            category="secret_exposure",
            rule_id="SECRET:GitHubToken",
            severity=Severity.CRITICAL,
            message=f"Found token {fake_ghp}",
        ).model_copy(update={"suggested_fix": f"Remove {fake_ghp}"}),
        _sample_finding(file="missing.py", line_start=1, evidence="x"),
        _sample_finding(line_start=99, line_end=99, evidence="return eval(cmd)"),
        _sample_finding(line_start=2, line_end=2, evidence="nonexistent code snippet"),
        _sample_finding(line_start=4, line_end=10, evidence="", rule_id="RUFF:EOF"),
    ]

    result = validate_findings(
        candidates,
        file_lines_by_path=file_lines,
        changed_files=changed,
        units_by_file=units,
    )
    assert result.dropped_count == 3
    assert len(result.findings) == 4
    assert len(result.inline_candidates) == 2
    assert len(result.summary_only) == 2

    secret_finding = next(f for f in result.findings if f.category == "secret_exposure")
    assert secret_finding.evidence == "[REDACTED SECRET]"
    assert fake_ghp not in secret_finding.message
    assert fake_ghp not in secret_finding.suggested_fix
    assert "[REDACTED]" in secret_finding.message
    eof_finding = next(f for f in result.findings if f.rule_id == "RUFF:EOF")
    assert eof_finding.line_end == 4
    assert eof_finding.evidence == "return 1"

    # Cover blank line + no changed_files/units edge paths
    blank_res = validate_findings(
        [_sample_finding(file="blank.py", line_start=1, line_end=1, evidence="", rule_id="RUFF:W")],
        file_lines_by_path={"blank.py": ["   "]},
        changed_files=None,
        units_by_file={"other.py": []},
    )
    assert len(blank_res.findings) == 1
    assert len(blank_res.summary_only) == 1
    assert blank_res.findings[0].evidence == ""


def test_deduplicate_findings_deterministic_first_and_within_three_lines() -> None:
    f_llm = _sample_finding(
        source=FindingSource.LLM,
        rule_id="LLM:INJECTION",
        line_start=12,
        line_end=12,
        severity=Severity.CRITICAL,
        cwe="CWE-78",
        confidence=0.85,
        message="LLM flagged command injection",
    )
    f_bandit = _sample_finding(
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B602",
        line_start=10,
        line_end=10,
        severity=Severity.HIGH,
        cwe="CWE-78",
        confidence=0.9,
        message="subprocess call with shell=True",
    )
    f_far = _sample_finding(
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B602",
        line_start=30,
        line_end=30,
        severity=Severity.HIGH,
        cwe="CWE-78",
        message="Separate call site",
    ).model_copy(update={"fingerprint": "f" * 32})
    f_dup_fp = f_bandit.model_copy(update={"rule_id": "BANDIT:B602"})

    deduped = deduplicate_findings([f_llm, f_bandit, f_far, f_dup_fp], line_tolerance=3)
    assert len(deduped) == 2
    merged = next(f for f in deduped if f.line_start == 10)
    assert merged.source == FindingSource.SCANNER
    assert "LLM:INJECTION" in merged.message


def test_dedupe_matches_rule_and_span_instead_of_higher_severity_neighbor() -> None:
    """llm/b301 (pickle, lines 22-24) must merge into BANDIT:B301, never BANDIT:B602."""
    b602 = _sample_finding(
        file="review_target.py",
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B602",
        line_start=17,
        line_end=20,
        severity=Severity.HIGH,
        cwe="CWE-78",
        evidence="return subprocess.run(cmd, shell=True)",
        message="subprocess call with shell=True identified, security issue.",
    ).model_copy(update={"fingerprint": "1" * 32})

    b301 = _sample_finding(
        file="review_target.py",
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B301",
        line_start=24,
        line_end=24,
        severity=Severity.MEDIUM,
        cwe="CWE-502",
        evidence="return pickle.loads(serialized_data)",
        message="Pickle and modules that wrap it can be unsafe.",
    ).model_copy(update={"fingerprint": "2" * 32})

    llm_b301 = _sample_finding(
        file="review_target.py",
        source=FindingSource.LLM,
        rule_id="llm/b301",
        line_start=22,
        line_end=24,
        severity=Severity.HIGH,
        cwe=None,
        evidence="return pickle.loads(serialized_data)",
        message="Pickle deserialization issue.",
    ).model_copy(update={"fingerprint": "3" * 32})

    deduped = deduplicate_findings([b602, b301, llm_b301], line_tolerance=3)
    assert len(deduped) == 2
    out_b602 = next(f for f in deduped if f.rule_id == "BANDIT:B602")
    out_b301 = next(f for f in deduped if f.rule_id == "BANDIT:B301")
    assert "llm/b301" not in out_b602.message
    assert "[also reported by llm/b301]" in out_b301.message


def test_dedupe_preserves_distinct_adjacent_security_findings_without_overlap() -> None:
    """Distinct adjacent security findings within tolerance must not be swallowed."""
    b602 = _sample_finding(
        file="review_target.py",
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B602",
        line_start=17,
        line_end=20,
        severity=Severity.HIGH,
        cwe="CWE-78",
        evidence="return subprocess.run(cmd, shell=True)",
        message="subprocess call with shell=True identified.",
    ).model_copy(update={"fingerprint": "4" * 32})

    llm_deser = _sample_finding(
        file="review_target.py",
        source=FindingSource.LLM,
        rule_id="llm/unsafe-deserialization",
        line_start=22,
        line_end=24,
        severity=Severity.HIGH,
        cwe=None,
        evidence="return pickle.loads(serialized_data)",
        message="Unsafe pickle.loads call.",
    ).model_copy(update={"fingerprint": "5" * 32})

    deduped = deduplicate_findings([b602, llm_deser], line_tolerance=3)
    assert len(deduped) == 2
    assert {f.rule_id for f in deduped} == {"BANDIT:B602", "llm/unsafe-deserialization"}


def test_validate_findings_accepts_cached_bom_evidence_against_clean_source() -> None:
    """Cached scanner findings with leading UTF-8 BOM evidence must validate against clean lines."""
    bom_finding = _sample_finding(
        file="review_target.py",
        rule_id="BANDIT:B403",
        line_start=1,
        line_end=1,
        severity=Severity.LOW,
        cwe="CWE-502",
        evidence="\ufeffimport pickle",
        message="Consider possible security implications associated with pickle module.",
    )
    clean_finding = bom_finding.model_copy(update={"evidence": "import pickle"})

    res = validate_findings(
        [bom_finding],
        file_lines_by_path={"review_target.py": ["import pickle", ""]},
    )
    res_clean = validate_findings(
        [clean_finding],
        file_lines_by_path={"review_target.py": ["import pickle", ""]},
    )

    assert res.dropped_count == 0
    assert len(res.findings) == 1
    assert res.findings[0].evidence == "import pickle"
    assert res.findings[0].fingerprint == res_clean.findings[0].fingerprint


def test_dedupe_b608_b602_b301_attribution_and_cwe_separation() -> None:
    """B608, B602, and B301 keep separate attributions and distinct CWEs never merge."""
    b608 = _sample_finding(
        file="review_target.py",
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B608",
        line_start=12,
        line_end=13,
        severity=Severity.MEDIUM,
        cwe="CWE-89",
        evidence="cursor.execute(query)",
        message="Possible SQL injection vector.",
    ).model_copy(update={"fingerprint": "a" * 32})
    llm_b608 = _sample_finding(
        file="review_target.py",
        source=FindingSource.LLM,
        rule_id="llm/b608",
        line_start=12,
        line_end=12,
        severity=Severity.HIGH,
        cwe="CWE-89",
        evidence="cursor.execute(query)",
        message="SQL injection via formatted query.",
    ).model_copy(update={"fingerprint": "b" * 32})
    b602 = _sample_finding(
        file="review_target.py",
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B602",
        line_start=17,
        line_end=18,
        severity=Severity.HIGH,
        cwe="CWE-78",
        evidence="subprocess.run(cmd, shell=True)",
        message="subprocess call with shell=True.",
    ).model_copy(update={"fingerprint": "c" * 32})
    b301 = _sample_finding(
        file="review_target.py",
        source=FindingSource.SCANNER,
        rule_id="BANDIT:B301",
        line_start=20,
        line_end=21,
        severity=Severity.MEDIUM,
        cwe="CWE-502",
        evidence="pickle.loads(data)",
        message="Unsafe pickle deserialization.",
    ).model_copy(update={"fingerprint": "d" * 32})
    llm_b301 = _sample_finding(
        file="review_target.py",
        source=FindingSource.LLM,
        rule_id="llm/b301",
        line_start=20,
        line_end=20,
        severity=Severity.HIGH,
        cwe="CWE-502",
        evidence="pickle.loads(data)",
        message="Untrusted pickle deserialization.",
    ).model_copy(update={"fingerprint": "e" * 32})
    diff_cwe_same_line = _sample_finding(
        file="review_target.py",
        source=FindingSource.LLM,
        rule_id="llm/path-traversal",
        line_start=17,
        line_end=17,
        severity=Severity.HIGH,
        cwe="CWE-22",
        evidence="subprocess.run(cmd, shell=True)",
        message="Separate CWE classification on same line.",
    ).model_copy(update={"fingerprint": "f" * 32})

    deduped = deduplicate_findings(
        [b608, llm_b608, b602, b301, llm_b301, diff_cwe_same_line],
        line_tolerance=3,
    )
    by_rule = {f.rule_id: f for f in deduped}
    assert set(by_rule.keys()) == {
        "BANDIT:B608",
        "BANDIT:B602",
        "BANDIT:B301",
        "llm/path-traversal",
    }
    assert "[also reported by llm/b608]" in by_rule["BANDIT:B608"].message
    assert "[also reported by llm/b301]" in by_rule["BANDIT:B301"].message
    assert "llm/b301" not in by_rule["BANDIT:B602"].message
