"""Integration tests for Phase 5 offline replay, ReviewOrchestrator routing, and CLI."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from benchmarks.policy_eval import (
    ALL_STRATEGIES,
    build_examples_from_benchmark_splits,
    load_replay_units,
    run_policy_ablations,
    run_policy_comparison,
)
from benchmarks.replay import SealedTestAccessError
from typer.testing import CliRunner

from reflexiguard.adapters.cli import app
from reflexiguard.analysis.scanners.bandit_scanner import BanditScanner
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import (
    GitHubSettings,
    LLMSettings,
    PolicySettings,
    ResourceSettings,
    Settings,
    StorageSettings,
)
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    FileChangeStatus,
    Finding,
    FindingSource,
    FindingTrace,
    PRContext,
    ReviewResult,
    ReviewStatus,
    Severity,
)
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.core.policy_stage import run_policy_routing_stage
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.github.publisher import ReviewPublisher
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager, SystemSample

runner = CliRunner()


class _FixedRamManager(ResourceManager):
    """Deterministic RAM/CPU telemetry stub for Phase 5 integration tests."""

    def __init__(self, *, avail_ram_gib: float = 8.0) -> None:
        super().__init__(settings=ResourceSettings())
        self._avail = avail_ram_gib

    def sample_once(self) -> SystemSample:
        sample = SystemSample(
            ts=0.0,
            available_ram_gib=self._avail,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=10.0,
            app_rss_mib=110.0,
            ollama_rss_mib=1800.0,
        )
        self._last_sample = sample
        return sample


def _mock_pr(
    mock: respx.MockRouter,
    *,
    pr_number: int,
    files: list[tuple[str, str, bytes]],
) -> None:
    mock.get(f"/repos/octo/demo/pulls/{pr_number}").mock(
        return_value=httpx.Response(
            200,
            json={
                "number": pr_number,
                "title": "Policy Routing Test PR",
                "body": "Phase 5 test",
                "user": {"login": "alice"},
                "base": {"sha": "base100"},
                "head": {"sha": "head200"},
            },
        )
    )
    pr_files = []
    for path, patch, raw in files:
        pr_files.append(
            {
                "filename": path,
                "status": "added",
                "changes": len(patch.splitlines()),
                "patch": patch,
            }
        )
        mock.get(f"/repos/octo/demo/contents/{path}").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(raw),
                    "encoding": "base64",
                    "content": base64.b64encode(raw).decode("ascii"),
                },
            )
        )
    mock.get(f"/repos/octo/demo/pulls/{pr_number}/files").mock(
        return_value=httpx.Response(200, json=pr_files)
    )


@pytest.mark.unit
def test_replay_evaluates_all_strategies_and_blocks_sealed_test() -> None:
    with pytest.raises(SealedTestAccessError):
        load_replay_units(("sealed_test",))  # type: ignore[arg-type]

    examples, ds_hash = build_examples_from_benchmark_splits(("dev",))
    assert len(examples) >= 14
    assert len(ds_hash) == 64

    report = run_policy_comparison(splits=("dev", "val"))
    names = {s.strategy for s in report.strategies}
    assert names == set(ALL_STRATEGIES)
    oracle = next(s for s in report.strategies if s.strategy == "oracle")
    assert oracle.oracle_upper_bound is True
    for strat in report.strategies:
        if strat.strategy != "oracle":
            assert strat.oracle_upper_bound is False

    ablations = run_policy_ablations(splits=("dev", "val"))
    assert len(ablations) == 4
    low_shadow = next(r for r in ablations if r["ablation"] == "low_shadow_0.01_ram_6G")
    high_shadow = next(r for r in ablations if r["ablation"] == "high_shadow_0.25_ram_6G")
    ram_low = next(r for r in ablations if r["ablation"] == "constrained_ram_1.2G")
    assert low_shadow["total_compute_sec"] >= high_shadow["total_compute_sec"]
    assert ram_low["resource_denial_rate"] >= 0.0
    assert "A2" not in ram_low["arm_distribution"]
    assert "A3" not in ram_low["arm_distribution"]


@pytest.mark.asyncio
async def test_orchestrator_policy_routing_selective_llm_and_decision_persistence(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "p5.db"
    report_dir = tmp_path / "reports"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        llm=LLMSettings(model="qwen2.5-coder:3b"),
        policy=PolicySettings(mode="auto", lambda_shadow_price=0.04),
    )

    safe_file = b"def add(a: int, b: int) -> int:\n    return a + b\n"
    auth_file = (
        b"def check_password(password: str, expected: str) -> bool:\n"
        b"    return password == expected\n"
    )
    files = [
        (
            "src/utils/math_ops.py",
            "@@ -0,0 +1,2 @@\n+def add(a: int, b: int) -> int:\n+    return a + b\n",
            safe_file,
        ),
        (
            "src/auth/login.py",
            "@@ -0,0 +1,2 @@\n+def check_password(password: str, expected: str) -> bool:\n"
            "+    return password == expected\n",
            auth_file,
        ),
    ]

    llm_chat_calls = 0

    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        respx.mock(base_url="http://localhost:11434") as ollama_mock,
    ):
        _mock_pr(gh_mock, pr_number=41, files=files)
        ollama_mock.get("/api/tags").mock(
            return_value=httpx.Response(
                200, json={"models": [{"name": "qwen2.5-coder:3b", "size": 2_000_000_000}]}
            )
        )
        ollama_mock.get("/api/ps").mock(
            return_value=httpx.Response(
                200,
                json={
                    "models": [{"name": "qwen2.5-coder:3b", "size_vram": 0, "size": 2_000_000_000}]
                },
            )
        )

        def _chat_handler(request: httpx.Request) -> httpx.Response:
            nonlocal llm_chat_calls
            llm_chat_calls += 1
            payload = {
                "findings": [
                    {
                        "file": "src/auth/login.py",
                        "line_start": 2,
                        "line_end": 2,
                        "severity": "MEDIUM",
                        "category": "security",
                        "rule_id": "auth-timing",
                        "message": "Use hmac.compare_digest for password checks.",
                        "evidence": "return password == expected",
                        "suggested_fix": "Use hmac.compare_digest(password, expected).",
                        "confidence": 0.9,
                    }
                ]
            }
            frame = json.dumps(
                {
                    "message": {"content": json.dumps(payload)},
                    "done": True,
                    "done_reason": "stop",
                    "eval_count": 40,
                    "eval_duration": 1_000_000_000,
                    "prompt_eval_count": 120,
                    "prompt_eval_duration": 500_000_000,
                }
            )
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))

        ollama_mock.post("/api/chat").mock(side_effect=_chat_handler)

        with SQLiteStore(db_path) as store:
            res_mgr = _FixedRamManager(avail_ram_gib=8.0)
            provider = OllamaProvider(
                settings=settings.llm,
                timeouts=settings.timeouts,
                resources=res_mgr,
            )
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=res_mgr,
                scanners=[RuffScanner(), BanditScanner()],
                llm_provider=provider,
                report_dir=report_dir,
            )
            async with GitHubClient(
                TokenAuth("tok_" + "test_orchestrator"),
                timeouts=settings.timeouts,
            ) as client:
                result = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=41,
                    arm=None,
                    route_with_policy=True,
                    dry_run=True,
                    write_report=True,
                )
            await provider.aclose()

            persisted = store.list_decisions(run_id=result.run_id)
            assert len(persisted) == len(result.decisions) >= 2

    auth_dec = next(
        d for d in result.decisions if d.features.get("is_security_sensitive_path", 0.0) >= 0.5
    )
    math_dec = next(
        d for d in result.decisions if d.features.get("is_security_sensitive_path", 0.0) < 0.5
    )
    assert auth_dec.chosen_arm in (Arm.A2_LIGHT, Arm.A3_DEEP)
    assert math_dec.chosen_arm == Arm.A1_STATIC
    assert llm_chat_calls >= 1
    assert any(f.source == FindingSource.LLM for f in result.findings)
    assert result.status in (ReviewStatus.COMPLETE, ReviewStatus.PARTIAL)

    reports = list(report_dir.glob("*.json"))
    assert len(reports) == 1
    rep_json = json.loads(reports[0].read_text(encoding="utf-8"))
    assert len(rep_json["decisions"]) == len(result.decisions)


@pytest.mark.asyncio
async def test_orchestrator_a4_human_escalation_and_corrupt_artifact_recovery(
    tmp_path: Path,
) -> None:
    corrupt_params = tmp_path / "broken_params.json"
    corrupt_params.write_text("{broken json", encoding="utf-8")

    db_path = tmp_path / "p5_a4.db"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        github=GitHubSettings(
            escalation_label="needs-human-review",
            codeowners_fallback=("sec-lead",),
        ),
        policy=PolicySettings(mode="auto", params_path=corrupt_params),
    )

    auth_file = b"def verify_jwt(token: str) -> bool:\n    return token.startswith('Bearer ')\n"
    files = [
        (
            "src/auth/jwt_helper.py",
            "@@ -0,0 +1,2 @@\n+def verify_jwt(token: str) -> bool:\n"
            "+    return token.startswith('Bearer ')\n",
            auth_file,
        ),
    ]

    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        respx.mock(base_url="http://localhost:11434") as ollama_mock,
    ):
        _mock_pr(gh_mock, pr_number=42, files=files)
        gh_mock.get("/repos/octo/demo/pulls/42/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        gh_mock.get("/repos/octo/demo/issues/42/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        gh_mock.post("/repos/octo/demo/issues/42/comments").mock(
            return_value=httpx.Response(201, json={"id": 901})
        )
        label_route = gh_mock.post("/repos/octo/demo/issues/42/labels").mock(
            return_value=httpx.Response(200, json=[{"name": "needs-human-review"}])
        )
        reviewer_route = gh_mock.post("/repos/octo/demo/pulls/42/requested_reviewers").mock(
            return_value=httpx.Response(201, json={"id": 902})
        )
        # Unreachable Ollama + security-sensitive unit -> HR_SECURITY_BLOCKED_A4
        ollama_mock.get("/api/tags").mock(side_effect=httpx.ConnectError("down"))

        with SQLiteStore(db_path) as store:
            res_mgr = _FixedRamManager(avail_ram_gib=8.0)
            provider = OllamaProvider(
                settings=settings.llm,
                timeouts=settings.timeouts,
                resources=res_mgr,
            )
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=res_mgr,
                scanners=[RuffScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(
                TokenAuth("tok_" + "test_a4"),
                timeouts=settings.timeouts,
            ) as client:
                result = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=42,
                    arm=None,
                    route_with_policy=True,
                    dry_run=False,
                )
            await provider.aclose()

    assert result.escalated_to_human is True
    assert any("Security-sensitive change" in r for r in result.escalation_reasons)
    assert any(d.chosen_arm == Arm.A4_ESCALATE for d in result.decisions)
    assert any("policy_artifact_fallback" in r for r in result.partial_reasons)
    assert orch.last_publish_summary is not None
    assert orch.last_publish_summary.escalation_applied is True
    assert "### Human Escalation Required" in orch.last_publish_summary.summary_body
    assert "### Policy Decisions" in orch.last_publish_summary.summary_body
    assert label_route.called
    assert reviewer_route.called


@pytest.mark.unit
def test_cli_policy_commands_and_auto_self_review(tmp_path: Path) -> None:
    cfg = tmp_path / "rg.toml"
    db_path = tmp_path / "cli_p5.db"
    cfg.write_text(f'[storage]\ndb_path = "{db_path.as_posix()}"\n', encoding="utf-8")

    st = runner.invoke(app, ["policy", "status", "--config", str(cfg), "--json"])
    assert st.exit_code == 0, st.stdout
    assert json.loads(st.stdout)["policy_status"] == "COLD_START"

    val = runner.invoke(app, ["policy", "validate", "--config", str(cfg), "--json"])
    assert val.exit_code == 0, val.stdout
    assert json.loads(val.stdout)["valid"] is True

    bad_params = tmp_path / "bad.json"
    bad_params.write_text("{", encoding="utf-8")
    bad_val = runner.invoke(
        app,
        ["policy", "validate", "--params", str(bad_params), "--config", str(cfg), "--json"],
    )
    assert bad_val.exit_code == 1
    assert json.loads(bad_val.stdout)["valid"] is False

    out_art = tmp_path / "trained.json"
    tr = runner.invoke(
        app,
        [
            "policy",
            "train",
            "--splits",
            "dev",
            "--out",
            str(out_art),
            "--config",
            str(cfg),
            "--json",
        ],
    )
    assert tr.exit_code == 0, tr.stdout
    tr_data = json.loads(tr.stdout)
    assert tr_data["cold_start_active"] is True
    assert out_art.is_file()

    rep = runner.invoke(
        app,
        ["policy", "replay", "--splits", "dev", "--ablations", "--config", str(cfg), "--json"],
    )
    assert rep.exit_code == 0, rep.stdout
    rep_data = json.loads(rep.stdout)
    assert len(rep_data["strategies"]) == 6
    assert len(rep_data["ablations"]) == 4

    blocked = runner.invoke(app, ["policy", "replay", "--splits", "sealed_test"])
    assert blocked.exit_code == 1

    with SQLiteStore(db_path) as store:
        store.record_decision(
            run_id="r1",
            unit_id="u1",
            decision_payload={"chosen_arm": "A1", "voi": 0.0, "hard_rule_hits": []},
        )
    dec_res = runner.invoke(
        app, ["policy", "decisions", "--run-id", "r1", "--config", str(cfg), "--json"]
    )
    assert dec_res.exit_code == 0, dec_res.stdout
    assert json.loads(dec_res.stdout)["count"] == 1

    # self-review --depth auto on temporary git repo
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "a@b.c"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True
    )
    target = repo / "app.py"
    target.write_text("def hi():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    target.write_text("def hi():\n    return 2\n", encoding="utf-8")

    sr = runner.invoke(
        app,
        [
            "self-review",
            "--repo-root",
            str(repo),
            "--depth",
            "auto",
            "--no-fail-on-high",
            "--config",
            str(cfg),
            "--json",
        ],
    )
    assert sr.exit_code == 0, sr.stdout
    sr_json = json.loads(sr.stdout)
    assert sr_json["decisions_count"] >= 1


@pytest.mark.asyncio
async def test_publisher_escalation_idempotency_and_pr_author_exclusion(tmp_path: Path) -> None:
    db_path = tmp_path / "pub_esc.db"
    pr = PRContext(
        owner="octo",
        repo="demo",
        pr_number=77,
        title="Security escalation PR",
        author="alice",
        base_sha="base77",
        head_sha="head77",
        files=(ChangedFile(path="src/auth.py", status=FileChangeStatus.MODIFIED),),
    )
    res = ReviewResult(
        run_id="run_esc_1",
        pr=pr,
        status=ReviewStatus.COMPLETE,
        escalated_to_human=True,
        escalation_reasons=("Deterministic CRITICAL finding requires human review.",),
    )

    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        SQLiteStore(db_path) as store,
    ):
        gh_mock.get("/repos/octo/demo/pulls/77/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        gh_mock.get("/repos/octo/demo/issues/77/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        gh_mock.post("/repos/octo/demo/issues/77/comments").mock(
            return_value=httpx.Response(201, json={"id": 501})
        )
        lbl_route = gh_mock.post("/repos/octo/demo/issues/77/labels").mock(
            return_value=httpx.Response(200, json=[{"name": "needs-human-review"}])
        )
        rev_route = gh_mock.post("/repos/octo/demo/pulls/77/requested_reviewers").mock(
            return_value=httpx.Response(201, json={"id": 502})
        )

        async with GitHubClient(TokenAuth("tok_" + "esc_pub")) as client:
            pub = ReviewPublisher(
                client=client,
                store=store,
                dry_run=False,
                escalation_label="needs-human-review",
                fallback_reviewers=("@alice", "sec-lead", "sec-lead"),
            )
            first = await pub.publish(res, deadline=Deadline.start(30.0))
            assert first.escalation_applied is True
            assert lbl_route.call_count == 1
            assert rev_route.call_count == 1
            sent_revs = json.loads(rev_route.calls[0].request.content.decode("utf-8"))["reviewers"]
            assert sent_revs == ["sec-lead"]

            # Repeat publish on same PR/store must skip duplicate label & reviewer POSTs
            second = await pub.publish(res, deadline=Deadline.start(30.0))
            assert second.escalation_applied is False
            assert second.stale_existing == 0
            assert lbl_route.call_count == 1
            assert rev_route.call_count == 1


@pytest.mark.asyncio
async def test_policy_stage_unmapped_critical_and_no_secret_or_source_leaks(
    tmp_path: Path,
) -> None:
    crit = Finding(
        rule_id="SECRETS:RAW",
        category="security",
        severity=Severity.CRITICAL,
        confidence=1.0,
        source=FindingSource.SCANNER,
        file="src/deleted_or_unparsed.py",
        line_start=5,
        line_end=5,
        evidence="[REDACTED]",
        message="Unmapped critical finding",
        fingerprint="fp-unmapped-00000001",
        trace=FindingTrace(stage="scanner"),
    )
    out = await run_policy_routing_stage(
        repo_slug="octo/demo",
        units_by_file={},
        file_lines_by_path={},
        patches_by_path={},
        static_findings=[crit],
        settings=Settings(),
        store=None,
        provider=None,
        resources=_FixedRamManager(avail_ram_gib=8.0),
        deadline=Deadline.start(30.0),
    )
    assert out.escalated_to_human is True
    assert any("CRITICAL" in r for r in out.escalation_reasons)

    # Verify ReviewOrchestrator + SQLite + report JSON + logger never leak source lines or tokens
    db_path = tmp_path / "noleak.db"
    report_dir = tmp_path / "reports"
    log_path = tmp_path / "run.jsonl"
    logger = StructuredLogger(log_path, run_id="noleak", pr="octo/demo#99", head_sha="head99")
    fake_tok = "ghp_" + "Z" * 30
    source_marker = "SECRET_MARKER_LINE_SHOULD_NOT_LEAK"
    code = (
        f"def verify_secret(tok: str) -> bool:\n"
        f"    # {source_marker}\n"
        f"    return tok == '{fake_tok}'\n"
    ).encode()
    files = [("src/auth/sec.py", "@@ -0,0 +1,3 @@\n+def verify_secret(tok: str) -> bool:\n", code)]

    settings = Settings(storage=StorageSettings(db_path=db_path))
    with (
        respx.mock(base_url="https://api.github.com") as gh_mock,
        respx.mock(base_url="http://localhost:11434") as ollama_mock,
        SQLiteStore(db_path) as store,
    ):
        _mock_pr(gh_mock, pr_number=99, files=files)
        ollama_mock.get("/api/tags").mock(side_effect=httpx.ConnectError("offline"))
        res_mgr = _FixedRamManager(avail_ram_gib=8.0)
        provider = OllamaProvider(
            settings=settings.llm, timeouts=settings.timeouts, resources=res_mgr
        )
        orch = ReviewOrchestrator(
            settings=settings,
            store=store,
            resources=res_mgr,
            scanners=[RuffScanner()],
            llm_provider=provider,
            logger=logger,
            report_dir=report_dir,
        )
        async with GitHubClient(TokenAuth("tok_" + "noleak_gh")) as client:
            result = await orch.review_pull_request(
                client=client,
                owner="octo",
                repo="demo",
                pr_number=99,
                arm=None,
                route_with_policy=True,
                dry_run=True,
                write_report=True,
            )
        await provider.aclose()

        db_decisions_blob = json.dumps(store.list_decisions(run_id=result.run_id))

    report_blob = next(report_dir.glob("*.json")).read_text(encoding="utf-8")
    log_blob = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
    decisions_blob = json.dumps([d.model_dump(mode="json") for d in result.decisions])

    for surface in (db_decisions_blob, report_blob, log_blob, decisions_blob):
        assert fake_tok not in surface
        assert source_marker not in surface
        assert "verify_secret" not in surface
