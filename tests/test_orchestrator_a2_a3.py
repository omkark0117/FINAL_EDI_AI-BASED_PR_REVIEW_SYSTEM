"""Mocked integration tests for A2/A3 ReviewOrchestrator, caching, fallback, and queue caps."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from reflexiguard.analysis.scanners.bandit_scanner import BanditScanner
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import LLMSettings, ResourceSettings, Settings, StorageSettings
from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import Arm, FindingSource, ReviewStatus
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.resources.manager import ResourceManager, SystemSample
from reflexiguard.resources.scheduler import PriorityTaskScheduler, TaskPriority
from reflexiguard.retrieval import index_markdown_files


class _HealthyHostResourceManager(ResourceManager):
    """Deterministic host telemetry stub so mocked tests do not depend on desktop RAM."""

    def sample_once(self) -> SystemSample:
        sample = SystemSample(
            ts=0.0,
            available_ram_gib=8.0,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=12.0,
            app_rss_mib=120.0,
            ollama_rss_mib=2048.0,
        )
        self._last_sample = sample
        return sample


def _setup_github_mock(
    mock: respx.MockRouter,
    *,
    files_payload: list[tuple[str, str, bytes]],
    pr_number: int = 21,
) -> None:
    mock.get(f"/repos/octo/demo/pulls/{pr_number}").mock(
        return_value=httpx.Response(
            200,
            json={
                "number": pr_number,
                "title": "Update service",
                "body": "Phase 4 test",
                "user": {"login": "alice"},
                "base": {"sha": "base0001"},
                "head": {"sha": "head0002"},
            },
        )
    )
    pr_files_json = []
    for path, patch, _content in files_payload:
        pr_files_json.append(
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
                    "size": len(_content),
                    "encoding": "base64",
                    "content": base64.b64encode(_content).decode("ascii"),
                },
            )
        )
    mock.get(f"/repos/octo/demo/pulls/{pr_number}/files").mock(
        return_value=httpx.Response(200, json=pr_files_json)
    )


@pytest.mark.asyncio
async def test_orchestrator_a2_dedupe_grounding_and_cache_reuse(tmp_path: Path) -> None:
    db_path = tmp_path / "rg.db"
    settings = Settings(storage=StorageSettings(db_path=db_path))
    code_bytes = (
        b"def run_calc(x: str, denom: int) -> float:\n"
        b"    res = eval(x)\n"
        b"    return float(res) / denom\n"
    )
    patch = (
        "@@ -0,0 +1,3 @@\n"
        "+def run_calc(x: str, denom: int) -> float:\n"
        "+    res = eval(x)\n"
        "+    return float(res) / denom\n"
    )

    llm_calls = 0

    def ollama_handler(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={"models": [{"name": "qwen2.5-coder:3b", "digest": "digest-3b-v1"}]},
            )
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            llm_calls += 1
            out = {
                "findings": [
                    {
                        "file": "app/calc.py",
                        "line_start": 2,
                        "line_end": 2,
                        "severity": "MEDIUM",
                        "category": "security",
                        "rule_id": "dup-eval",
                        "message": "Duplicate eval notice from LLM.",
                        "evidence": "res = eval(x)",
                        "suggested_fix": "Use ast.literal_eval",
                        "confidence": 0.7,
                    },
                    {
                        "file": "app/calc.py",
                        "line_start": 3,
                        "line_end": 3,
                        "severity": "HIGH",
                        "category": "logic",
                        "rule_id": "div-zero",
                        "message": "denom can be zero causing ZeroDivisionError.",
                        "evidence": "return float(res) / denom",
                        "suggested_fix": "Check denom == 0.",
                        "confidence": 0.9,
                    },
                    {
                        "file": "app/hallucinated.py",
                        "line_start": 1,
                        "line_end": 1,
                        "severity": "HIGH",
                        "category": "logic",
                        "rule_id": "ghost-file",
                        "message": "Should be dropped.",
                        "evidence": "ghost()",
                        "suggested_fix": "",
                        "confidence": 0.9,
                    },
                ]
            }
            frame = json.dumps(
                {
                    "message": {"content": json.dumps(out)},
                    "done": True,
                    "done_reason": "stop",
                    "prompt_eval_count": 90,
                    "prompt_eval_duration": 100_000_000,
                    "eval_count": 40,
                    "eval_duration": 200_000_000,
                }
            )
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    auth = TokenAuth("tok_" + "a2_test_token")
    with (
        SQLiteStore(db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        _setup_github_mock(gh_mock, files_payload=[("app/calc.py", patch, code_bytes)])
        provider = OllamaProvider(transport=httpx.MockTransport(ollama_handler))
        orch = ReviewOrchestrator(
            settings=settings,
            store=store,
            scanners=[RuffScanner(), BanditScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(auth) as client:
                first = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
                assert first.status == ReviewStatus.COMPLETE
                assert first.dropped_findings >= 1
                assert llm_calls == 1
                # Deterministic scanner won over LLM duplicate on eval line 2
                sources = {f.rule_id: f.source for f in first.findings}
                assert "llm/dup-eval" not in sources
                assert "llm/div-zero" in sources
                assert any(f.source == FindingSource.SCANNER for f in first.findings)
                assert any("llm/dup-eval" in f.message for f in first.findings)

                # Second identical A2 run hits SQLite LLM cache -> no new /api/chat calls
                second = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
                assert llm_calls == 1
                assert any(
                    f.rule_id == "llm/div-zero" and f.trace.cache_hit for f in second.findings
                )
        finally:
            await provider.aclose()

        # Different prompt/model parameter invalidates LLM cache cleanly
        settings_diff = Settings(
            storage=StorageSettings(db_path=db_path),
            llm=LLMSettings(num_ctx=2048),
        )
        provider2 = OllamaProvider(
            settings=settings_diff.llm,
            transport=httpx.MockTransport(ollama_handler),
        )
        orch2 = ReviewOrchestrator(
            settings=settings_diff,
            store=store,
            scanners=[RuffScanner()],
            llm_provider=provider2,
        )
        try:
            async with GitHubClient(auth) as client2:
                await orch2.review_pull_request(
                    client=client2,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
            assert llm_calls == 2
        finally:
            await provider2.aclose()


@pytest.mark.asyncio
async def test_orchestrator_a3_deep_security_test_suggest_and_deep_model_swap(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "rg_a3.db"
    repo_docs_dir = tmp_path / "repo_docs"
    repo_docs_dir.mkdir()
    (repo_docs_dir / "SECURITY.md").write_text(
        "# Auth Rules\n\nEvery execute_sql caller must use parameterized queries.\n",
        encoding="utf-8",
    )

    code_bytes = (
        b"def fetch_account(db, acct_id: str) -> object:\n"
        b"    sql = f'SELECT * FROM accounts WHERE id = {acct_id}'\n"
        b"    return db.execute(sql)\n"
    )
    patch = (
        "@@ -0,0 +1,3 @@\n"
        "+def fetch_account(db, acct_id: str) -> object:\n"
        "+    sql = f'SELECT * FROM accounts WHERE id = {acct_id}'\n"
        "+    return db.execute(sql)\n"
    )

    seen_prompts: list[str] = []
    seen_models: list[str] = []
    unloaded_models: list[str] = []

    def ollama_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "qwen2.5-coder:3b", "digest": "d3b"},
                        {"name": "qwen2.5-coder:7b", "digest": "d7b"},
                    ]
                },
            )
        if request.url.path == "/api/ps":
            resident = [{"name": "qwen2.5-coder:3b"}] if not unloaded_models else []
            return httpx.Response(200, json={"models": resident})
        if request.url.path == "/api/generate":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("keep_alive") == 0:
                unloaded_models.append(str(body.get("model")))
            return httpx.Response(200, json={"done": True})
        if request.url.path == "/api/chat":
            body = json.loads(request.content.decode("utf-8"))
            seen_models.append(str(body.get("model")))
            user_msg = body["messages"][1]["content"]
            seen_prompts.append(user_msg)
            schema = body.get("format") or {}
            if "test_suggestions" in (schema.get("properties") or {}):
                resp_obj: dict[str, Any] = {
                    "test_suggestions": [
                        {
                            "target_symbol": "fetch_account",
                            "file": "tests/test_accounts.py",
                            "title": "Reject injected acct_id",
                            "rationale": "Ensure SQL parameters bind safely.",
                            "test_sketch": "def test_acct(): assert True",
                        }
                    ]
                }
            elif "Dedicated Security Audit" in user_msg:
                resp_obj = {
                    "findings": [
                        {
                            "file": "app/accounts.py",
                            "line_start": 2,
                            "line_end": 3,
                            "severity": "CRITICAL",
                            "category": "security",
                            "rule_id": "sql-interp",
                            "message": "Formatted SQL allows SQL injection.",
                            "evidence": "return db.execute(sql)",
                            "suggested_fix": "Use bound SQL parameters.",
                            "confidence": 0.95,
                        }
                    ]
                }
            else:
                resp_obj = {
                    "findings": [
                        {
                            "file": "app/accounts.py",
                            "line_start": 1,
                            "line_end": 1,
                            "severity": "MEDIUM",
                            "category": "logic",
                            "rule_id": "none-return",
                            "message": "Empty account handling missing.",
                            "evidence": "def fetch_account(db, acct_id: str) -> object:",
                            "suggested_fix": "Document None return contract.",
                            "confidence": 0.8,
                        }
                    ]
                }
            frame = json.dumps({"message": {"content": json.dumps(resp_obj)}, "done": True})
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        llm=LLMSettings(
            model="qwen2.5-coder:3b",
            deep_model="qwen2.5-coder:7b",
            one_resident_model_only=True,
            allow_model_swap=True,
            deep_model_ram_gib=0.2,
        ),
    )
    auth = TokenAuth("tok_" + "a3_test_token")
    with (
        SQLiteStore(db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        index_markdown_files(repo="octo/demo", repo_root=repo_docs_dir, store=store)
        _setup_github_mock(gh_mock, files_payload=[("app/accounts.py", patch, code_bytes)])
        rm = _HealthyHostResourceManager(ResourceSettings(ram_low_gib=0.2, ram_critical_gib=0.15))
        provider = OllamaProvider(
            settings=settings.llm,
            resources=rm,
            transport=httpx.MockTransport(ollama_handler),
        )
        orch = ReviewOrchestrator(
            settings=settings,
            store=store,
            resources=rm,
            scanners=[RuffScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(auth) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A3_DEEP,
                    dry_run=True,
                )
        finally:
            await provider.aclose()

    assert res.status == ReviewStatus.COMPLETE
    assert "qwen2.5-coder:3b" in unloaded_models
    assert len(seen_models) == 3
    assert all(m == "qwen2.5-coder:7b" for m in seen_models)
    rule_ids = {f.rule_id for f in res.findings}
    assert "llm/sql-interp" in rule_ids
    assert "llm/none-return" in rule_ids
    assert "llm/test-suggestion" in rule_ids
    # Repo doc retrieval should appear in deep/security prompts
    assert any("SECURITY.md" in prompt for prompt in seen_prompts)


@pytest.mark.asyncio
async def test_orchestrator_a2_preserves_static_findings_when_ollama_unavailable(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "rg_down.db"
    settings = Settings(storage=StorageSettings(db_path=db_path))
    bad_py = b"def bad(x: str) -> object:\n    return eval(x)\n"
    patch = "@@ -0,0 +1,2 @@\n+def bad(x: str) -> object:\n+    return eval(x)\n"

    def down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    auth = TokenAuth("tok_" + "fallback_token")
    with (
        SQLiteStore(db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        _setup_github_mock(gh_mock, files_payload=[("app/bad.py", patch, bad_py)])
        provider = OllamaProvider(transport=httpx.MockTransport(down_handler))
        orch = ReviewOrchestrator(
            settings=settings,
            store=store,
            scanners=[BanditScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(auth) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
        finally:
            await provider.aclose()

    assert res.status == ReviewStatus.PARTIAL
    assert any(f.source == FindingSource.SCANNER for f in res.findings)
    assert any(s.task.startswith("llm:") for s in res.skipped)


def _twelve_unit_files() -> list[tuple[str, str, bytes]]:
    auth_lines = [
        "def verify_token(tok: str) -> bool:\n    return tok.startswith('ok')\n",
        "def sign_cookie(val: str) -> str:\n    return val.strip()\n",
    ]
    auth_src = "".join(auth_lines).encode("utf-8")
    auth_patch = f"@@ -0,0 +1,{len(auth_src.splitlines())} @@\n" + "".join(
        f"+{ln}\n" for ln in auth_src.decode("utf-8").splitlines()
    )
    util_lines = [f"def util_{i}(x: int) -> int:\n    return x + {i}\n" for i in range(10)]
    util_src = "".join(util_lines).encode("utf-8")
    util_patch = f"@@ -0,0 +1,{len(util_src.splitlines())} @@\n" + "".join(
        f"+{ln}\n" for ln in util_src.decode("utf-8").splitlines()
    )
    return [
        ("app/auth_guard.py", auth_patch, auth_src),
        ("app/helpers.py", util_patch, util_src),
    ]


@pytest.mark.asyncio
async def test_orchestrator_a2_bounded_producer_consumer_processes_all_12_units_with_cap_4(
    tmp_path: Path,
) -> None:
    """Bounded producer-consumer executes all 12 units with queue maxsize=4 in priority order."""
    db_path = tmp_path / "rg_q12.db"
    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        resources=ResourceSettings(llm_queue_maxsize=4, llm_slots=1),
    )
    files_payload = _twelve_unit_files()
    seen_prompts: list[str] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            body = json.loads(request.content.decode("utf-8"))
            seen_prompts.append(str(body["messages"][1]["content"]))
            frame = json.dumps({"message": {"content": '{"findings": []}'}, "done": True})
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    sched = PriorityTaskScheduler(llm_slots=1, max_queue_size=4)
    rm = _HealthyHostResourceManager(settings.resources)
    auth = TokenAuth("tok_" + "queue12_token")
    with (
        SQLiteStore(db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        _setup_github_mock(gh_mock, files_payload=files_payload)
        provider = OllamaProvider(
            settings=settings.llm,
            resources=rm,
            scheduler=sched,
            transport=httpx.MockTransport(ok_handler),
        )
        orch = ReviewOrchestrator(
            settings=settings,
            store=store,
            resources=rm,
            scheduler=sched,
            scanners=[RuffScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(auth) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
        finally:
            await provider.aclose()

    assert res.status == ReviewStatus.COMPLETE
    assert res.skipped == ()
    assert res.partial_reasons == ()
    assert len(seen_prompts) == 12
    assert sched.peak_queue_depth() <= 4
    assert sched.queue_depth() == 0
    # Security-sensitive path (HARD_RULE) runs strictly before app/helpers.py units
    assert "app/auth_guard.py" in seen_prompts[0]
    assert "app/auth_guard.py" in seen_prompts[1]
    assert all(any(f"def util_{i}(" in p for p in seen_prompts[2:]) for i in range(10))


@pytest.mark.asyncio
async def test_orchestrator_a2_shared_queue_saturation_and_cancellation(tmp_path: Path) -> None:
    """Saturated external queue triggers bounded backpressure; cancellation cleans owner tasks."""
    files_payload = _twelve_unit_files()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            frame = json.dumps({"message": {"content": '{"findings": []}'}, "done": True})
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    # (a) Shared queue permanently occupied by external owner -> backpressure PARTIAL without crash
    sat_sched = PriorityTaskScheduler(llm_slots=1, max_queue_size=2)
    sat_sched.enqueue("ext-1", priority=TaskPriority.NORMAL, est_cost_sec=5.0, owner="external")
    sat_sched.enqueue("ext-2", priority=TaskPriority.NORMAL, est_cost_sec=5.0, owner="external")
    sat_settings = Settings(
        storage=StorageSettings(db_path=tmp_path / "sat.db"),
        resources=ResourceSettings(llm_queue_maxsize=2),
        timeouts=TimeoutProfile(
            review_deadline_a1_sec=0.4,
            review_deadline_a2_sec=0.4,
            review_deadline_a3_sec=0.4,
        ),
    )
    rm = _HealthyHostResourceManager(sat_settings.resources)
    with (
        SQLiteStore(sat_settings.storage.db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        _setup_github_mock(gh_mock, files_payload=files_payload)
        provider = OllamaProvider(
            settings=sat_settings.llm,
            resources=rm,
            scheduler=sat_sched,
            transport=httpx.MockTransport(ok_handler),
        )
        orch = ReviewOrchestrator(
            settings=sat_settings,
            store=store,
            resources=rm,
            scheduler=sat_sched,
            scanners=[RuffScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(TokenAuth("tok_sat")) as client:
                res_sat = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
        finally:
            await provider.aclose()

    assert res_sat.status == ReviewStatus.PARTIAL
    assert len(res_sat.skipped) == 12
    assert sat_sched.count_owner("external") == 2

    # (b) Outer task cancellation cleans up producer & queued owner tasks
    async def _slow_chat_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            await asyncio.sleep(5.0)
            frame = json.dumps({"message": {"content": '{"findings": []}'}, "done": True})
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    cancel_sched = PriorityTaskScheduler(llm_slots=1, max_queue_size=4)
    cancel_settings = Settings(
        storage=StorageSettings(db_path=tmp_path / "cancel.db"),
        resources=ResourceSettings(llm_queue_maxsize=4),
    )
    with (
        SQLiteStore(cancel_settings.storage.db_path) as store2,
        respx.mock(base_url="https://api.github.com") as gh_mock2,
    ):
        _setup_github_mock(gh_mock2, files_payload=files_payload)
        provider2 = OllamaProvider(
            settings=cancel_settings.llm,
            resources=rm,
            scheduler=cancel_sched,
            transport=httpx.MockTransport(_slow_chat_handler),
        )
        orch2 = ReviewOrchestrator(
            settings=cancel_settings,
            store=store2,
            resources=rm,
            scheduler=cancel_sched,
            scanners=[RuffScanner()],
            llm_provider=provider2,
        )
        try:
            async with GitHubClient(TokenAuth("tok_cancel")) as client2:
                review_task = asyncio.create_task(
                    orch2.review_pull_request(
                        client=client2,
                        owner="octo",
                        repo="demo",
                        pr_number=21,
                        arm=Arm.A2_LIGHT,
                        dry_run=True,
                    )
                )
                await asyncio.sleep(0.15)
                review_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await review_task
        finally:
            await provider2.aclose()

    assert cancel_sched.queue_depth() == 0


@pytest.mark.asyncio
async def test_orchestrator_a2_ram_admission_denial_and_deadline_expiration(
    tmp_path: Path,
) -> None:
    """RAM admission denial and deadline expiration yield PARTIAL with zero lost/dup units."""
    files_payload = _twelve_unit_files()

    chat_count = 0

    class _DroppingRAMManager(ResourceManager):
        def sample_once(self) -> SystemSample:
            avail = 8.0 if chat_count < 2 else 0.70
            sample = SystemSample(
                ts=0.0,
                available_ram_gib=avail,
                total_ram_gib=16.0,
                swap_used_gib=0.0,
                swap_percent=0.0,
                cpu_percent=10.0,
                app_rss_mib=120.0,
                ollama_rss_mib=2048.0,
            )
            self._last_sample = sample
            return sample

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_count
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_count += 1
            frame = json.dumps({"message": {"content": '{"findings": []}'}, "done": True})
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    ram_settings = Settings(
        storage=StorageSettings(db_path=tmp_path / "ram_drop.db"),
        resources=ResourceSettings(llm_queue_maxsize=4),
    )
    dropping_rm = _DroppingRAMManager(ram_settings.resources)
    with (
        SQLiteStore(ram_settings.storage.db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        _setup_github_mock(gh_mock, files_payload=files_payload)
        provider = OllamaProvider(
            settings=ram_settings.llm,
            resources=dropping_rm,
            transport=httpx.MockTransport(ok_handler),
        )
        orch = ReviewOrchestrator(
            settings=ram_settings,
            store=store,
            resources=dropping_rm,
            scanners=[RuffScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(TokenAuth("tok_ram")) as client:
                res_ram = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
        finally:
            await provider.aclose()

    assert res_ram.status == ReviewStatus.PARTIAL
    assert chat_count == 2
    assert len(res_ram.skipped) == 10
    assert len({s.task for s in res_ram.skipped}) == 10

    # Expired shared deadline reports remaining units cleanly without duplicates
    from reflexiguard.analysis.parsing import parse_source_units
    from reflexiguard.core.llm_stage import run_llm_review_stage
    from reflexiguard.core.models import ChangedFile, FileChangeStatus, PRContext

    cf_auth = ChangedFile(
        path=files_payload[0][0],
        status=FileChangeStatus.ADDED,
        bytes_size=len(files_payload[0][2]),
        added_lines=tuple(range(1, len(files_payload[0][2].splitlines()) + 1)),
    )
    cf_util = ChangedFile(
        path=files_payload[1][0],
        status=FileChangeStatus.ADDED,
        bytes_size=len(files_payload[1][2]),
        added_lines=tuple(range(1, len(files_payload[1][2].splitlines()) + 1)),
    )
    units_map = {
        cf_auth.path: parse_source_units(
            cf_auth.path, files_payload[0][2], changed_lines=cf_auth.added_lines
        ),
        cf_util.path: parse_source_units(
            cf_util.path, files_payload[1][2], changed_lines=cf_util.added_lines
        ),
    }
    lines_map = {
        cf_auth.path: files_payload[0][2].decode("utf-8").splitlines(),
        cf_util.path: files_payload[1][2].decode("utf-8").splitlines(),
    }
    dl_rm = _HealthyHostResourceManager(ram_settings.resources)
    provider_dl = OllamaProvider(
        settings=ram_settings.llm,
        resources=dl_rm,
        transport=httpx.MockTransport(ok_handler),
    )
    try:
        out_dl = await run_llm_review_stage(
            arm=Arm.A2_LIGHT,
            pr=PRContext(
                owner="octo",
                repo="demo",
                pr_number=21,
                base_sha="b1",
                head_sha="h1",
                files=(cf_auth, cf_util),
            ),
            units_by_file=units_map,
            changed_files={cf_auth.path: cf_auth, cf_util.path: cf_util},
            file_lines_by_path=lines_map,
            static_findings=(),
            settings=ram_settings,
            store=None,
            provider=provider_dl,
            resources=dl_rm,
            scheduler=PriorityTaskScheduler(llm_slots=1, max_queue_size=4),
            symbol_index=None,
            deadline=Deadline.start(0.01),
        )
    finally:
        await provider_dl.aclose()

    assert out_dl.stage_results[0].status == ReviewStatus.PARTIAL
    assert len(out_dl.skipped_tasks) == 12
    assert len({s.task for s in out_dl.skipped_tasks}) == 12


@pytest.mark.asyncio
async def test_orchestrator_a3_deep_model_fallbacks_when_missing_or_swap_disallowed(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "rg_fb.db"
    code_bytes = b"def fn(x: int) -> int:\n    return x + 1\n"
    patch = "@@ -0,0 +1,2 @@\n+def fn(x: int) -> int:\n+    return x + 1\n"

    seen_models: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/chat":
            body = json.loads(request.content.decode("utf-8"))
            seen_models.append(str(body.get("model")))
            schema = body.get("format") or {}
            if "test_suggestions" in (schema.get("properties") or {}):
                resp: dict[str, Any] = {"test_suggestions": []}
            else:
                resp = {"findings": []}
            frame = json.dumps({"message": {"content": json.dumps(resp)}, "done": True})
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        llm=LLMSettings(
            model="qwen2.5-coder:3b",
            deep_model="missing-model:14b",
            one_resident_model_only=True,
            allow_model_swap=False,
        ),
    )
    auth = TokenAuth("tok_" + "fb_token")
    with (
        SQLiteStore(db_path) as store,
        respx.mock(base_url="https://api.github.com") as gh_mock,
    ):
        _setup_github_mock(gh_mock, files_payload=[("app/fn.py", patch, code_bytes)])
        provider = OllamaProvider(
            settings=settings.llm,
            transport=httpx.MockTransport(handler),
        )
        orch = ReviewOrchestrator(
            settings=settings,
            store=store,
            scanners=[RuffScanner()],
            llm_provider=provider,
        )
        try:
            async with GitHubClient(auth) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=21,
                    arm=Arm.A3_DEEP,
                    dry_run=True,
                )
        finally:
            await provider.aclose()

    assert res.status == ReviewStatus.PARTIAL
    assert any("falling back to 'qwen2.5-coder:3b'" in r for r in res.partial_reasons)
    assert seen_models and all(m == "qwen2.5-coder:3b" for m in seen_models)
