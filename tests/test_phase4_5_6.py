"""Regression tests covering Phases 4, 5, and 6: categories, structured findings, and branding."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from reflexiguard.adapters.app import create_app
from reflexiguard.analysis.incremental import FileClassification
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import CategoryPrioritySettings, PolicySettings, Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    ChangedUnit,
    DecisionRecord,
    FileChangeStatus,
    Finding,
    FindingSource,
    FindingTrace,
    PRContext,
    ReviewResult,
    ReviewStatus,
    Severity,
    SkippedTask,
    StageResult,
)
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.publisher import ReviewEvent, ReviewPublisher
from reflexiguard.policy.categories import (
    CategoryStatus,
    ReviewCategory,
    finalize_category_statuses,
    plan_review_categories,
)
from reflexiguard.resources.manager import SystemSample
from reflexiguard.validation.presentation import (
    build_github_file_url,
    describe_finding,
    extract_code_context,
)


def _sample_unit(file_path: str = "app/auth.py", line_start: int = 10) -> ChangedUnit:
    return ChangedUnit(
        unit_id=f"{file_path}:fn:{line_start}",
        file_path=file_path,
        language="python",
        symbol_name="check",
        symbol_kind="function",
        line_start=line_start,
        line_end=line_start + 8,
        changed_lines=(line_start + 1, line_start + 2),
        content_sha256="a" * 64,
    )


def _sample_classification(
    path: str = "app/auth.py", language: str = "python"
) -> FileClassification:
    return FileClassification(
        file=ChangedFile(
            path=path,
            status=FileChangeStatus.MODIFIED,
            language=language,
            added_lines=tuple(range(1, 30)),
            deleted_lines=(1, 2),
        ),
        priority_score=10,
        should_scan_code=True,
    )


def _sample_finding(
    *,
    rule_id: str = "BANDIT:B602",
    category: str = "security",
    severity: Severity = Severity.HIGH,
    file_path: str = "app/auth.py",
    line_start: int = 4,
    line_end: int = 5,
    cwe: str | None = "CWE-78",
    message: str = "subprocess call with shell=True identified.",
    suggested_fix: str = "Pass argument list with shell=False.",
    evidence: str = "subprocess.run(cmd, shell=True)",
) -> Finding:
    fp_seed = f"{rule_id}:{file_path}:{line_start}:{line_end}".encode()
    fp = (fp_seed.hex() + "0" * 64)[:64]
    return Finding(
        fingerprint=fp,
        source=FindingSource.SCANNER,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=0.91,
        file=file_path,
        line_start=line_start,
        line_end=line_end,
        evidence=evidence,
        message=message,
        suggested_fix=suggested_fix,
        cwe=cwe,
        trace=FindingTrace(stage="a1_bandit"),
    )


def test_phase4_category_selection_adapts_to_time_ram_and_preserves_security() -> None:
    cfg = Settings()
    classifications = [
        _sample_classification("app/auth.py"),
        _sample_classification("app/utils.py"),
    ]
    units_by_file = {
        "app/auth.py": [_sample_unit("app/auth.py", 10)],
        "app/utils.py": [_sample_unit("app/utils.py", 20)],
    }
    voi_deep = [
        DecisionRecord(
            unit_id="app/auth.py:fn:10",
            current_arm=Arm.A1_STATIC,
            chosen_arm=Arm.A3_DEEP,
            expected_benefit=0.8,
            estimated_cost_sec=20.0,
            lambda_shadow_price=0.04,
            voi=0.35,
            rationale="security-sensitive unit escalated",
            policy_version="test-v1",
        )
    ]

    ample_ram = SystemSample(
        ts=1.0,
        total_ram_gib=16.0,
        available_ram_gib=8.5,
        swap_used_gib=0.1,
        swap_percent=1.0,
        cpu_percent=12.0,
        app_rss_mib=180.0,
        ollama_rss_mib=1200.0,
    )
    normal_plan = plan_review_categories(
        classifications=classifications,
        static_findings=[_sample_finding()],
        units_by_file=units_by_file,
        decisions=voi_deep,
        settings=cfg,
        remaining_budget_sec=95.0,
        resource_sample=ample_ram,
        llm_enabled=True,
        llm_available=True,
        est_a2_cost_sec=8.0,
        est_a3_cost_sec=22.0,
    )
    assert normal_plan.pressure_level == "normal"
    assert ReviewCategory.SECURITY in normal_plan.selected_categories
    assert ReviewCategory.TESTING in normal_plan.selected_categories
    assert normal_plan.include_llm_testing is True

    # Tight deadline + low RAM defers testing/performance while keeping deterministic security
    low_ram = SystemSample(
        ts=2.0,
        total_ram_gib=8.0,
        available_ram_gib=0.4,
        swap_used_gib=1.2,
        swap_percent=25.0,
        cpu_percent=85.0,
        app_rss_mib=220.0,
        ollama_rss_mib=2000.0,
    )
    tight_plan = plan_review_categories(
        classifications=classifications,
        static_findings=[_sample_finding()],
        units_by_file=units_by_file,
        decisions=voi_deep,
        settings=cfg,
        remaining_budget_sec=8.0,
        resource_sample=low_ram,
        llm_enabled=True,
        llm_available=True,
        est_a2_cost_sec=10.0,
        est_a3_cost_sec=30.0,
    )
    assert tight_plan.pressure_level == "critical"
    assert ReviewCategory.SECURITY in tight_plan.selected_categories
    assert ReviewCategory.SECURITY not in tight_plan.deferred_categories
    assert ReviewCategory.TESTING in tight_plan.deferred_categories
    assert ReviewCategory.PERFORMANCE in tight_plan.deferred_categories
    assert tight_plan.include_llm_testing is False

    # Deferred/unavailable/partial categories must NEVER be marked clean
    finalized = finalize_category_statuses(
        tight_plan,
        findings=(),
        stages=(
            StageResult(
                name="llm", arm=Arm.A2_LIGHT, status=ReviewStatus.PARTIAL, duration_sec=2.0
            ),
        ),
        skipped_tasks=(SkippedTask(task="llm:unit1", reason="Deadline low"),),
        partial_reasons=("Deadline low",),
        llm_timed_out=True,
    )
    by_cat = {d.category: d for d in finalized.decisions}
    assert by_cat[ReviewCategory.SECURITY].status == CategoryStatus.COMPLETE
    assert by_cat[ReviewCategory.TESTING].status == CategoryStatus.DEFERRED
    assert by_cat[ReviewCategory.TESTING].is_clean is False
    assert by_cat[ReviewCategory.PERFORMANCE].status == CategoryStatus.DEFERRED
    assert by_cat[ReviewCategory.PERFORMANCE].is_clean is False
    assert by_cat[ReviewCategory.BUG].status == CategoryStatus.COMPLETE
    assert by_cat[ReviewCategory.MAINTAINABILITY].is_clean is True


def test_phase4_category_priorities_bound_security_and_orchestrator_persists(
    tmp_path: Path,
) -> None:
    # Cannot set security priority below 50
    prio = CategoryPrioritySettings(bug=95, testing=0)
    assert prio.security == 100
    assert prio.testing == 0

    cfg = Settings(
        storage={"db_path": tmp_path / "p4.db"},
        policy=PolicySettings(category_priorities=prio),
    )
    store = SQLiteStore(tmp_path / "p4.db")
    try:
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        src_file = repo_dir / "service.py"
        src_file.write_text(
            "import subprocess\ndef run(user_cmd):\n    subprocess.run(user_cmd, shell=True)\n",
            encoding="utf-8",
        )
        diff = (
            "diff --git a/service.py b/service.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/service.py\n"
            "@@ -0,0 +1,3 @@\n"
            "+import subprocess\n"
            "+def run(user_cmd):\n"
            "+    subprocess.run(user_cmd, shell=True)\n"
        )
        import asyncio

        orch = ReviewOrchestrator(settings=cfg, store=store)
        res = asyncio.run(
            orch.review_local_diff(
                repo_root=repo_dir,
                diff_text=diff,
                owner="acme",
                repo="webapp",
                pr_number=42,
                arm=Arm.A1_STATIC,
                deadline=Deadline.start(30.0),
            )
        )
        assert res.category_selection is not None
        cats = {c["category"]: c for c in res.category_selection["categories"]}
        assert cats["security"]["status"] in {"complete", "partial"}
        assert cats["testing"]["status"] == "unavailable"
        assert cats["testing"]["is_clean"] is False

        run_row = store.get_run(res.run_id)
        assert run_row is not None
        assert run_row["summary"]["category_selection"] is not None
        assert run_row["summary"]["findings_preview"][0]["context_lines"]
    finally:
        store.close()


def _sample_category_summary() -> dict[str, Any]:
    return {
        "pressure_level": "normal",
        "categories": [
            {
                "category": "security",
                "label": "Security",
                "status": "complete",
                "depth": "deterministic",
                "finding_count": 1,
                "reasons": ["Deterministic security baseline active."],
            },
            {
                "category": "testing",
                "label": "Testing",
                "status": "deferred",
                "depth": "none",
                "finding_count": 0,
                "reasons": ["Deferred to prioritize security checks."],
            },
        ],
    }


def test_phase5_context_links_and_markdown_consistency() -> None:
    fake_tok = "ghp_" + "SyntheticTok" * 3
    lines = [
        "import os",
        "import subprocess",
        f"API_TOKEN = '{fake_tok}'",
        "def run_cmd(arg):",
        "    return subprocess.run(arg, shell=True)",
        "print('done')",
    ]
    ctx = extract_code_context(lines, line_start=4, line_end=5, context_radius=1)
    assert [row["line"] for row in ctx] == [3, 4, 5, 6]
    assert ctx[0]["highlight"] is False
    assert fake_tok not in ctx[0]["code"]
    assert ctx[1]["highlight"] is True
    assert ctx[2]["highlight"] is True
    assert ctx[3]["highlight"] is False
    assert extract_code_context(lines, line_start=99, line_end=105) == []

    gh_url = build_github_file_url("acme/payments", "sha_head_01", "app/auth.py", 4, 5)
    assert gh_url == "https://github.com/acme/payments/blob/sha_head_01/app/auth.py#L4-L5"
    assert build_github_file_url("local/self-review", "working-tree", "app/auth.py", 4, 5) is None

    guided = describe_finding(
        rule_id="BANDIT:B602",
        category="security",
        severity="HIGH",
        raw_message="Subprocess invoked with shell=True",
        raw_suggested_fix="Use argument list without shell=True",
    )
    assert guided["domain"] == "security"
    assert guided["domain_label"] == "Security"
    assert "shell=True" in guided["problem_description"]
    assert guided["technical_impact"]

    finding = _sample_finding(cwe=None, line_start=4, line_end=5)
    inline_md = ReviewPublisher.format_inline_comment(
        finding, repo="acme/payments", head_sha="sha_head_01"
    )
    assert "**[HIGH] Potential Command Injection**" in inline_md
    assert "**Domain:** Security" in inline_md
    assert "**Why this is problematic:**" in inline_md
    assert "**Potential impact:**" in inline_md
    assert "**Recommended fix:**" in inline_md
    assert "**CWE:**" not in inline_md
    assert "https://github.com/acme/payments/blob/sha_head_01/app/auth.py#L4-L5" in inline_md

    pr_ctx = PRContext(
        owner="acme",
        repo="payments",
        pr_number=7,
        head_sha="sha_head_01",
        base_sha="sha_base_00",
        files=(ChangedFile(path="app/auth.py", status=FileChangeStatus.MODIFIED),),
    )
    res_obj = ReviewResult(
        run_id="run_p5_1",
        pr=pr_ctx,
        status=ReviewStatus.COMPLETE,
        findings=(finding,),
        category_selection=_sample_category_summary(),
    )
    summary_md = ReviewPublisher.format_summary_comment(res_obj, review_event=ReviewEvent.COMMENT)
    assert "### Category Selection & Coverage" in summary_md
    assert "| Security | `COMPLETE` | `deterministic` | 1 |" in summary_md
    assert "| Testing | `DEFERRED` | `none` | 0 |" in summary_md


def test_phase5_dashboard_api_structured_findings_and_rid(tmp_path: Path) -> None:
    lines = [
        "import os",
        "import subprocess",
        "def run_cmd(arg):",
        "    subprocess.run(arg, shell=True)",
    ]
    ctx = extract_code_context(lines, line_start=3, line_end=4, context_radius=1)
    finding = _sample_finding(cwe=None, line_start=3, line_end=4)
    store = SQLiteStore(tmp_path / "p5_api.db")
    try:
        store.upsert_project_invariant(
            {
                "invariant_id": "inv_p5_test",
                "repo": "acme/payments",
                "title": "Subprocess fixed args",
                "rationale": "Verified command allowlist",
                "extracted_rule": "Only constant executable paths allowed.",
                "source_rebuttal_id": "reb_1",
                "source_finding_fingerprint": finding.fingerprint,
                "source_pr_number": 7,
                "source_author": "alice",
                "scope": {"rule_ids": ["BANDIT:B602"], "path_patterns": ["app/*"]},
                "verification": {"passed": True},
                "status": "active",
                "suppression_count": 1,
                "created_at": 1_700_000_000.0,
                "updated_at": 1_700_000_000.0,
            }
        )
        store.record_run(
            run_id="run_api_p5",
            repo="acme/payments",
            pr_number=7,
            head_sha="sha_head_02",
            status="COMPLETE",
            summary_payload={
                "findings": 1,
                "arm": "A1",
                "severity_counts": {"HIGH": 1},
                "category_selection": _sample_category_summary(),
                "findings_preview": [
                    {
                        "fingerprint": finding.fingerprint,
                        "source": "static",
                        "stage": "a1_bandit",
                        "validation_status": "validated",
                        "rule_id": "BANDIT:B602",
                        "category": "security",
                        "severity": "HIGH",
                        "confidence": None,
                        "file": "app/auth.py",
                        "line_start": 3,
                        "line_end": 4,
                        "cwe": None,
                        "evidence": "subprocess.run(arg, shell=True)",
                        "message": "Shell invocation on line 4",
                        "suggested_fix": "Use shell=False.",
                        "context_lines": ctx,
                    }
                ],
                "files_reviewed": [
                    {"path": "app/auth.py", "status": "modified", "language": "python"}
                ],
            },
            started_at=1_700_000_010.0,
            finished_at=1_700_000_012.0,
        )
        app = create_app(
            settings=Settings(storage={"db_path": tmp_path / "p5_api.db"}), store=store
        )
        with TestClient(app) as client:
            detail = client.get("/api/dashboard/runs/run_api_p5").json()
            assert detail["category_selection"]["pressure_level"] == "normal"
            f0 = detail["findings"][0]
            assert f0["domain"] == "security"
            assert f0["domain_label"] == "Security"
            assert f0["technical"]["confidence"] is None
            assert f0["technical"]["cwe"] is None
            assert f0["stage"] == "a1_bandit"
            assert f0["validation_status"] == "validated"
            assert len(f0["context_lines"]) == 3
            assert (
                f0["github_url"]
                == "https://github.com/acme/payments/blob/sha_head_02/app/auth.py#L3-L4"
            )
            assert f0["related_invariant"]["invariant_id"] == "inv_p5_test"

            sec_only = client.get("/api/dashboard/findings?domain=security").json()
            assert sec_only["total"] == 1
            qual_only = client.get("/api/dashboard/findings?domain=code_quality").json()
            assert qual_only["total"] == 0
    finally:
        store.close()


def test_phase6_dashboard_title_manifest_and_no_welcome_banner(tmp_path: Path) -> None:
    app = create_app(settings=Settings(storage={"db_path": tmp_path / "p6.db"}))
    routes = [
        "/dashboard",
        "/dashboard/pull-requests",
        "/dashboard/findings",
        "/dashboard/history",
        "/dashboard/status",
        "/dashboard/settings",
        "/dashboard/reviews/demo_run_id",
    ]
    with TestClient(app) as client:
        for route in routes:
            res = client.get(route)
            assert res.status_code in {200, 404}
            assert "<title>ReflexiGuard</title>" in res.text
            assert "AI-Powered Pull Request Security Reviewer" not in res.text
            assert "Welcome to ReflexiGuard" not in res.text

        man = client.get("/dashboard/manifest.json")
        assert man.status_code == 200
        man_json: dict[str, Any] = man.json()
        assert man_json["name"] == "ReflexiGuard"
        assert man_json["short_name"] == "ReflexiGuard"

        fav = client.get("/dashboard/favicon.svg")
        assert fav.status_code == 200
        assert "<svg" in fav.text

    # Built frontend bundle must not contain the old welcome banner text
    web_assets = (
        Path(__file__).resolve().parents[1] / "src" / "reflexiguard" / "adapters" / "web" / "assets"
    )
    if web_assets.is_dir():
        for js_file in web_assets.glob("*.js"):
            content = js_file.read_text(encoding="utf-8", errors="ignore")
            assert "Welcome to ReflexiGuard" not in content
