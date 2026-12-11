"""Regression tests for C++ static analysis accuracy, virtual destructors, and classification."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reflexiguard.adapters.app import create_app
from reflexiguard.analysis.incremental import SafeWorkdir, classify_changed_files
from reflexiguard.analysis.scanners import ScannerContext, ScannerStatus
from reflexiguard.analysis.scanners.c_cpp_scanner import CCppStaticScanner
from reflexiguard.analysis.scanners.clang_tidy_scanner import (
    ClangTidyScanner,
    parse_clang_tidy_output,
)
from reflexiguard.analysis.scanners.cpp_checks import (
    detect_cpp_division_by_zero,
    detect_cpp_missing_virtual_destructors,
)
from reflexiguard.analysis.scanners.cppcheck_scanner import CppcheckScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import BudgetSettings, Settings, StorageSettings
from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    FileChangeStatus,
    PRContext,
    ReviewResult,
    ReviewStatus,
)
from reflexiguard.core.pipeline import StaticAnalysisPipeline
from reflexiguard.github.publisher import ReviewEvent, ReviewPublisher
from reflexiguard.validation.dedupe import deduplicate_findings
from reflexiguard.validation.presentation import describe_finding

_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.mark.asyncio
async def test_cpp_known_issues_fixture_full_detection_and_clean_comparison(
    tmp_path: Path,
) -> None:
    known_path = _FIXTURES_DIR / "cpp_known_issues.cpp"
    clean_path = _FIXTURES_DIR / "cpp_clean_comparison.cpp"
    known_bytes = known_path.read_bytes()
    clean_bytes = clean_path.read_bytes()
    known_lines = known_bytes.decode("utf-8").splitlines()

    files = [
        ChangedFile(
            path="src/cpp_known_issues.cpp",
            previous_path=None,
            status=FileChangeStatus.ADDED,
            added_lines=tuple(range(1, len(known_lines) + 1)),
        ),
        ChangedFile(
            path="src/cpp_clean_comparison.cpp",
            previous_path=None,
            status=FileChangeStatus.ADDED,
            added_lines=tuple(range(1, len(clean_bytes.decode("utf-8").splitlines()) + 1)),
        ),
    ]
    classified = classify_changed_files(files, budget=BudgetSettings())
    bytes_map = {
        "src/cpp_known_issues.cpp": known_bytes,
        "src/cpp_clean_comparison.cpp": clean_bytes,
    }
    store = SQLiteStore(tmp_path / "cpp_reg.db")
    try:
        pipeline = StaticAnalysisPipeline(settings=Settings(), store=store)
        with SafeWorkdir() as wd:
            for p, data in bytes_map.items():
                wd.write_file(p, data)
            out = await pipeline.run(
                repo_slug="acme/native",
                head_sha="sha_cpp_1",
                workdir=wd.root,
                classifications=classified,
                file_bytes_by_path=bytes_map,
                arm=Arm.A1_STATIC,
            )
    finally:
        store.close()

    known_findings = [f for f in out.deduped_findings if f.file == "src/cpp_known_issues.cpp"]
    clean_findings = [f for f in out.deduped_findings if f.file == "src/cpp_clean_comparison.cpp"]
    known_rules = {f.rule_id for f in known_findings}

    # Security risks
    assert "CCPP:UNSAFE_MEM_FUNC" in known_rules
    assert "CCPP:COMMAND_INJECTION" in known_rules
    if shutil.which("cppcheck") is not None:
        assert "CPPCHECK:arrayIndexOutOfBounds" in known_rules
        assert "CPPCHECK:memleak" in known_rules

    # Division-by-zero detected only on provable zero lines (tracked zero & call-site zero),
    # never on computeUncertainAverage(int total, int count)
    div_findings = [
        f for f in known_findings if f.rule_id in {"CPPCHECK:zerodiv", "CCPP:DIV_BY_ZERO"}
    ]
    assert len(div_findings) >= 1
    uncertain_line = next(
        idx for idx, txt in enumerate(known_lines, start=1) if "return total / count;" in txt
    )
    assert all(f.line_start != uncertain_line for f in div_findings)

    # Missing virtual destructor detected on PolymorphicBase
    dtor_findings = [
        f
        for f in known_findings
        if f.rule_id in {"CPPCHECK:virtualDestructor", "CCPP:MISSING_VIRTUAL_DESTRUCTOR"}
    ]
    assert len(dtor_findings) >= 1

    # Comparison clean fixture must NOT emit division-by-zero or missing virtual dtor findings
    clean_rules = {f.rule_id for f in clean_findings}
    assert "CCPP:DIV_BY_ZERO" not in clean_rules
    assert "CPPCHECK:zerodiv" not in clean_rules
    assert "CCPP:MISSING_VIRTUAL_DESTRUCTOR" not in clean_rules
    assert "CPPCHECK:virtualDestructor" not in clean_rules


@pytest.mark.unit
def test_division_by_zero_provable_vs_uncertain_and_guarded(tmp_path: Path) -> None:
    code = "\n".join(
        [
            "int directZero(int x) { return x / 0; }",
            "int trackedZero(int x) { int d = 0; return x / d; }",
            "int reassignedSafe(int x) { int d = 0; d = 5; return x / d; }",
            "int nonzeroLit(int x) { return x / 2; }",
            "int uncertain(int a, int b) { return a / b; }",
            "int guarded(int a, int b) { if (b == 0) return 0; return a / b; }",
            "int ternarySafe(int a, int b) { return b != 0 ? a / b : 0; }",
            "int callTarget(int a, int k) { return a / k; }",
            "int callZero() { return callTarget(10, 0); }",
        ]
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "math.cpp").write_text(code, encoding="utf-8")

    findings = detect_cpp_division_by_zero(
        rel_path="src/math.cpp",
        workdir=tmp_path,
        source_text=code,
    )
    hit_lines = {f.line_start for f in findings}
    assert hit_lines == {1, 2, 8}
    for f in findings:
        assert f.rule_id == "CCPP:DIV_BY_ZERO"
        assert f.category == "logic"
        assert f.cwe == "CWE-369"


@pytest.mark.unit
def test_missing_virtual_destructor_rules_and_false_positive_guards(tmp_path: Path) -> None:
    code = "\n".join(
        [
            "class BadBase {",
            "public:",
            "    virtual void run() {}",
            "    ~BadBase() {}",
            "};",
            "class Child : public BadBase {",
            "public:",
            "    void run() override {}",
            "};",
            "void wipe(BadBase* ptr) {",
            "    delete ptr;",
            "}",
            "class GoodBase {",
            "public:",
            "    virtual ~GoodBase() = default;",
            "    virtual void step() = 0;",
            "};",
            "class GoodChild : public GoodBase {",
            "public:",
            "    ~GoodChild() {}",
            "    void step() override {}",
            "};",
            "class ProtectedBase {",
            "public:",
            "    virtual void view() {}",
            "protected:",
            "    ~ProtectedBase() = default;",
            "};",
            "class ProtectedChild : public ProtectedBase {};",
            "struct PlainData { int x; };",
            "struct DerivedData : PlainData { int y; };",
        ]
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "poly.cpp").write_text(code, encoding="utf-8")

    findings = detect_cpp_missing_virtual_destructors(
        rel_path="src/poly.cpp",
        workdir=tmp_path,
        source_text=code,
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "CCPP:MISSING_VIRTUAL_DESTRUCTOR"
    assert findings[0].line_start == 4
    assert findings[0].category == "logic"
    assert findings[0].cwe == "CWE-404"
    assert "BadBase" in findings[0].message


@pytest.mark.unit
def test_classification_consistency_no_security_label_on_code_quality() -> None:
    # CPPCHECK:passedByValue and constVariable must NEVER show "Confirmed Security Risk"
    pv = describe_finding(
        rule_id="CPPCHECK:passedByValue",
        category="performance",
        severity="LOW",
        raw_message="Function parameter 'payload' should be passed by const reference.",
    )
    assert pv["domain"] == "code_quality"
    assert pv["domain_label"] == "General Code Quality"
    assert pv["classification"] == "Performance Suggestion"
    assert "Confirmed Security Risk" not in pv["classification"]

    cv = describe_finding(
        rule_id="CPPCHECK:constVariable",
        category="lint",
        severity="LOW",
        raw_message="Variable 'arr' can be declared as const array",
    )
    assert cv["domain"] == "code_quality"
    assert cv["classification"] == "Code Quality Warning"
    assert "Confirmed Security Risk" not in cv["classification"]

    # Arbitrary unlisted cppcheck style/lint alert must stay neutral too
    custom_style = describe_finding(
        rule_id="CPPCHECK:unlistedStyleRule",
        category="lint",
        severity="HIGH",
        raw_message="Some style note.",
    )
    assert custom_style["classification"] == "Code Quality Warning"

    # Correctness bugs map to Correctness & Bugs / Correctness Defect
    dz = describe_finding(
        rule_id="CPPCHECK:zerodiv",
        category="logic",
        severity="HIGH",
        raw_message="Division by zero.",
    )
    assert dz["domain"] == "correctness"
    assert dz["domain_label"] == "Correctness & Bugs"
    assert dz["classification"] == "Correctness Defect"

    # True security rules keep Confirmed Security Risk
    cmd = describe_finding(
        rule_id="CCPP:COMMAND_INJECTION",
        category="security",
        severity="HIGH",
        raw_message="system() called.",
    )
    assert cmd["domain"] == "security"
    assert cmd["domain_label"] == "Security"
    assert cmd["classification"] == "Confirmed Security Risk"


@pytest.mark.asyncio
async def test_optional_clang_tidy_missing_timeout_and_diagnostics_and_dedupe(
    tmp_path: Path,
) -> None:
    with SafeWorkdir() as wd:
        wd.write_file("src/a.cpp", b"int f() { int z = 0; return 10 / z; }\n")
        ctx = ScannerContext(
            workdir=wd.root,
            target_files=("src/a.cpp",),
            timeouts=TimeoutProfile(),
        )
        missing = await ClangTidyScanner(executable_path="").scan(ctx)
        assert missing.status == ScannerStatus.PARTIAL
        assert missing.reason == "missing_clang_tidy_binary"
        assert "clang-tidy" in (missing.scan.error or "")

        expired_ctx = ScannerContext(
            workdir=wd.root,
            target_files=("src/a.cpp",),
            deadline=Deadline.start(0.0),
            timeouts=TimeoutProfile(),
        )
        # Missing binary checks cleanly; expired deadline on CppcheckScanner degrades to TIMEOUT
        if shutil.which("cppcheck") is not None:
            timed = await CppcheckScanner().scan(expired_ctx)
            assert timed.status == ScannerStatus.TIMEOUT
            assert timed.scan.timed_out is True

        diag_out = (
            "src/a.cpp:1:31: warning: Division by zero [clang-analyzer-core.DivideZero]\n"
            "src/a.cpp:10:7: warning: destructor of 'Base' is public and non-virtual "
            "[cppcoreguidelines-virtual-class-destructor]\n"
            "src/a.cpp:20:20: warning: the parameter 's' is copied "
            "[performance-unnecessary-value-param]\n"
        )
        parsed = parse_clang_tidy_output(diag_out, workdir=wd.root)
        assert [f.rule_id for f in parsed] == [
            "CLANG_TIDY:clang-analyzer-core.DivideZero",
            "CLANG_TIDY:cppcoreguidelines-virtual-class-destructor",
            "CLANG_TIDY:performance-unnecessary-value-param",
        ]
        assert parsed[0].cwe == "CWE-369"
        assert parsed[1].cwe == "CWE-404"
        assert parsed[2].category == "performance"

    # Overlapping Cppcheck zerodiv + CCPP:DIV_BY_ZERO dedupes on shared CWE-369
    with SafeWorkdir() as wd2:
        src = b"int f() {\n    int z = 0;\n    return 10 / z;\n}\n"
        wd2.write_file("src/div.cpp", src)
        ctx2 = ScannerContext(
            workdir=wd2.root,
            target_files=("src/div.cpp",),
            timeouts=TimeoutProfile(),
        )
        ccpp_res = await CCppStaticScanner().scan(ctx2)
        if shutil.which("cppcheck") is not None:
            cppcheck_res = await CppcheckScanner().scan(ctx2)
            merged = deduplicate_findings([*ccpp_res.scan.findings, *cppcheck_res.scan.findings])
            div_merged = [f for f in merged if f.line_start == 3 and f.cwe == "CWE-369"]
            assert len(div_merged) == 1


@pytest.mark.asyncio
async def test_dashboard_and_github_comments_share_exact_cpp_classification(
    tmp_path: Path,
) -> None:
    known_bytes = (_FIXTURES_DIR / "cpp_known_issues.cpp").read_bytes()
    src_lines = known_bytes.decode("utf-8").splitlines()
    files = [
        ChangedFile(
            path="src/cpp_known_issues.cpp",
            status=FileChangeStatus.ADDED,
            added_lines=tuple(range(1, len(src_lines) + 1)),
        )
    ]
    classified = classify_changed_files(files, budget=BudgetSettings())
    db_path = tmp_path / "dash_cpp.db"
    store = SQLiteStore(db_path)
    try:
        pipeline = StaticAnalysisPipeline(settings=Settings(), store=store)
        with SafeWorkdir() as wd:
            wd.write_file("src/cpp_known_issues.cpp", known_bytes)
            out = await pipeline.run(
                repo_slug="acme/native",
                head_sha="sha_cpp_dash",
                workdir=wd.root,
                classifications=classified,
                file_bytes_by_path={"src/cpp_known_issues.cpp": known_bytes},
                arm=Arm.A1_STATIC,
            )
    finally:
        store.close()

    pr_ctx = PRContext(
        owner="acme",
        repo="native",
        pr_number=15,
        head_sha="sha_cpp_dash",
        base_sha="base_cpp_0",
        files=tuple(files),
    )
    review_res = ReviewResult(
        run_id="run_cpp_cls_1",
        pr=pr_ctx,
        status=ReviewStatus.COMPLETE,
        findings=out.deduped_findings,
    )
    summary_md = ReviewPublisher.format_summary_comment(
        review_res, review_event=ReviewEvent.COMMENT
    )
    assert "Correctness & Bugs=" in summary_md
    assert "General Code Quality=" in summary_md

    # Store run cleanly and verify dashboard API returns matching domain & classification
    store2 = SQLiteStore(db_path)
    try:
        findings_preview = [
            {
                "fingerprint": f.fingerprint,
                "source": f.source.value,
                "stage": f.trace.stage,
                "validation_status": "validated",
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity.value,
                "confidence": f.confidence,
                "file": f.file,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "cwe": f.cwe,
                "evidence": f.evidence,
                "message": f.message,
                "suggested_fix": f.suggested_fix,
            }
            for f in out.deduped_findings
        ]
        store2.record_run(
            run_id="run_cpp_cls_1",
            repo="acme/native",
            pr_number=15,
            head_sha="sha_cpp_dash",
            status="COMPLETE",
            summary_payload={
                "findings": len(findings_preview),
                "arm": "A1",
                "findings_preview": findings_preview,
                "files_reviewed": [
                    {"path": "src/cpp_known_issues.cpp", "status": "added", "language": "cpp"}
                ],
            },
            started_at=100.0,
            finished_at=101.0,
        )
        app = create_app(
            settings=Settings(storage=StorageSettings(db_path=db_path)),
            store=store2,
        )
        with TestClient(app) as client:
            detail = client.get("/api/dashboard/runs/run_cpp_cls_1").json()
            for item in detail["findings"]:
                inline_md = ReviewPublisher.format_inline_comment(
                    next(f for f in out.deduped_findings if f.fingerprint == item["id"]),
                    repo="acme/native",
                    head_sha="sha_cpp_dash",
                )
                assert f"**Domain:** {item['domain_label']}" in inline_md
                assert f"**Classification:** {item['classification']}" in inline_md
                if item["domain"] == "code_quality":
                    assert item["classification"] != "Confirmed Security Risk"
    finally:
        store2.close()
