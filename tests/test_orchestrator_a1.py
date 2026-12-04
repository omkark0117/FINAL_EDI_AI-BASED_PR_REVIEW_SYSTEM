"""End-to-end tests for A1/A0 ReviewOrchestrator and ReviewPublisher idempotency."""

from __future__ import annotations

import base64
from pathlib import Path

import httpx
import pytest
import respx

from reflexiguard.analysis.scanners import ScannerContext, ScannerRunResult, ScannerStatus
from reflexiguard.analysis.scanners.bandit_scanner import BanditScanner
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings, StorageSettings
from reflexiguard.core.models import Arm, ReviewStatus, ScanResult
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient


@pytest.mark.asyncio
async def test_orchestrator_a1_end_to_end_publish_idempotency_and_a0_reuse(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "rg.db"
    settings = Settings(storage=StorageSettings(db_path=db_path))

    bad_py = b"import os\ndef run_user(cmd: str) -> object:\n    return eval(cmd)\n"
    patch = (
        "@@ -1,0 +1,3 @@\n+import os\n+def run_user(cmd: str) -> object:\n+    return eval(cmd)\n"
    )

    auth = TokenAuth("tok_" + "e2e_test_value")
    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/repos/octo/demo/pulls/12").mock(
            return_value=httpx.Response(
                200,
                json={
                    "number": 12,
                    "title": "Add runner",
                    "body": "Testing",
                    "user": {"login": "alice"},
                    "base": {"sha": "base1111"},
                    "head": {"sha": "head2222"},
                },
            )
        )
        mock.get("/repos/octo/demo/pulls/12/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "src/runner.py",
                        "status": "added",
                        "changes": 3,
                        "patch": patch,
                    }
                ],
            )
        )
        mock.get("/repos/octo/demo/contents/src/runner.py").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(bad_py),
                    "encoding": "base64",
                    "content": base64.b64encode(bad_py).decode("ascii"),
                },
            )
        )
        review_comments_route = mock.get("/repos/octo/demo/pulls/12/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        issue_comments_route = mock.get("/repos/octo/demo/issues/12/comments").mock(
            return_value=httpx.Response(200, json=[])
        )
        post_review_route = mock.post("/repos/octo/demo/pulls/12/reviews").mock(
            return_value=httpx.Response(201, json={"id": 501})
        )
        post_issue_route = mock.post("/repos/octo/demo/issues/12/comments").mock(
            return_value=httpx.Response(201, json={"id": 601})
        )
        patch_issue_route = mock.patch("/repos/octo/demo/issues/comments/601").mock(
            return_value=httpx.Response(200, json={"id": 601})
        )

        with SQLiteStore(db_path) as store:
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                scanners=[RuffScanner(), BanditScanner()],
            )
            async with GitHubClient(auth) as client:
                # 1. Dry-run A1 makes ZERO write API calls and populates SQLite scan cache
                dry_res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=12,
                    arm=Arm.A1_STATIC,
                    dry_run=True,
                    write_report=True,
                )
                assert dry_res.status == ReviewStatus.COMPLETE
                assert len(dry_res.findings) >= 2
                assert post_review_route.call_count == 0
                assert post_issue_route.call_count == 0
                assert review_comments_route.call_count == 0
                assert orch.last_publish_summary is not None
                assert orch.last_publish_summary.dry_run is True
                assert (tmp_path / "reports" / f"perf_{dry_res.run_id}.json").exists()

                # 2. Second run on Arm A0 reuses SQLite cache AND publishes once
                a0_res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=12,
                    arm=Arm.A0_REUSE,
                    dry_run=False,
                )
                assert a0_res.status == ReviewStatus.COMPLETE
                assert a0_res.timings["cache_hits"] == 2.0
                assert a0_res.timings["cache_misses"] == 0.0
                assert len(a0_res.findings) == len(dry_res.findings)
                assert all(f.trace.cache_hit is True for f in a0_res.findings)
                assert post_review_route.call_count == 1
                assert post_issue_route.call_count == 1

                # 3. Retry/re-push with existing comments -> 0 duplicate inline reviews
                review_comments_route.mock(
                    return_value=httpx.Response(
                        200,
                        json=[
                            {
                                "id": 900 + i,
                                "body": f"prior\n<!-- reflexiguard:fp={f.fingerprint} -->",
                            }
                            for i, f in enumerate(a0_res.findings)
                        ],
                    )
                )
                issue_comments_route.mock(
                    return_value=httpx.Response(
                        200,
                        json=[
                            {
                                "id": 601,
                                "body": "## Prior\n<!-- reflexiguard:summary:pr=12 -->",
                            }
                        ],
                    )
                )
                retry_res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=12,
                    arm=Arm.A0_REUSE,
                    dry_run=False,
                )
                assert post_review_route.call_count == 1  # unchanged -> no duplicate inline review!
                assert patch_issue_route.call_count == 1
                assert orch.last_publish_summary is not None
                assert orch.last_publish_summary.published_inline == 0
                assert orch.last_publish_summary.skipped_duplicate == len(retry_res.findings)
                assert orch.last_publish_summary.summary_action == "updated"


@pytest.mark.asyncio
async def test_orchestrator_survives_scanner_timeout_and_reviews_local_diff(
    tmp_path: Path,
) -> None:
    class TimeoutScanner:
        name = "timeout-sim"
        version = "1"
        ruleset_version = "v1"

        async def scan(self, context: ScannerContext) -> ScannerRunResult:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.TIMEOUT,
                scan=ScanResult(
                    scanner=self.name,
                    duration_sec=0.2,
                    timed_out=True,
                    error="Simulated scanner timeout",
                ),
                reason="scanner_timeout",
            )

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    mod = repo_dir / "mod.py"
    mod.write_text("import os\ndef f(x):\n    return eval(x)\n", encoding="utf-8")

    diff = (
        "diff --git a/mod.py b/mod.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/mod.py\n"
        "@@ -0,0 +1,3 @@\n"
        "+import os\n"
        "+def f(x):\n"
        "+    return eval(x)\n"
    )
    settings = Settings(
        storage=StorageSettings(
            db_path=tmp_path / "db.sqlite",
        )
    )
    orch = ReviewOrchestrator(
        settings=settings,
        scanners=[BanditScanner(), TimeoutScanner()],
    )
    result = await orch.review_local_diff(repo_root=repo_dir, diff_text=diff, arm=Arm.A1_STATIC)
    assert result.status == ReviewStatus.PARTIAL
    assert any("timeout-sim" in r for r in result.partial_reasons)
    assert any("B307" in f.rule_id for f in result.findings)


@pytest.mark.asyncio
async def test_orchestrator_respects_resource_manager_aimd_throttling(tmp_path: Path) -> None:
    import asyncio as aio

    from reflexiguard.resources.manager import ResourceManager, SystemSample

    active = {"cur": 0, "max": 0}

    class SlowStubScanner:
        def __init__(self, name: str) -> None:
            self.name = name
            self.version = "1"
            self.ruleset_version = "v1"

        async def scan(self, context: ScannerContext) -> ScannerRunResult:
            active["cur"] += 1
            active["max"] = max(active["max"], active["cur"])
            await aio.sleep(0.05)
            active["cur"] -= 1
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SUCCESS,
                scan=ScanResult(scanner=self.name, duration_sec=0.05),
            )

    low_ram_sample = SystemSample(0.0, 1.20, 15.69, 1.0, 20.0, 30.0, 100.0, 0.0)
    rm = ResourceManager(sampler=lambda: low_ram_sample)

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "a.txt").write_text("hello\n", encoding="utf-8")
    diff = (
        "diff --git a/a.txt b/a.txt\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/a.txt\n"
        "@@ -0,0 +1,1 @@\n"
        "+hello\n"
    )
    settings = Settings(storage=StorageSettings(db_path=tmp_path / "db.sqlite"))
    orch = ReviewOrchestrator(
        settings=settings,
        resources=rm,
        scanners=[SlowStubScanner("detect-secrets"), SlowStubScanner("custom-extra")],
    )
    res = await orch.review_local_diff(repo_root=repo_dir, diff_text=diff, arm=Arm.A1_STATIC)
    assert res.status == ReviewStatus.COMPLETE
    assert rm.recommended_scanner_workers() == 1
    assert active["max"] == 1
