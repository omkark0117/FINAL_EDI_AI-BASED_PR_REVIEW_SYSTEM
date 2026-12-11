"""Regression tests for bounded Ollama response truncation recovery and module unit spans."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from reflexiguard.analysis.parsing import parse_source_units
from reflexiguard.analysis.scanners.bandit_scanner import BanditScanner
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings, StorageSettings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    FileChangeStatus,
    FindingSource,
    PRContext,
    ReviewStatus,
)
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.prompts import (
    build_a2_request,
    build_a3_deep_request,
    build_truncation_retry_request,
    compute_truncation_retry_num_predict,
)
from reflexiguard.resources.manager import ResourceManager, SystemSample
from reflexiguard.resources.scheduler import PriorityTaskScheduler


class _HealthyHostResources(ResourceManager):
    def sample_once(self) -> SystemSample:
        sample = SystemSample(
            ts=0.0,
            available_ram_gib=8.0,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=10.0,
            app_rss_mib=120.0,
            ollama_rss_mib=2048.0,
        )
        self._last_sample = sample
        return sample


def _setup_mock_pr(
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
                "title": "Sample PR",
                "body": "Test body",
                "user": {"login": "alice"},
                "base": {"sha": "base0001"},
                "head": {"sha": "head0002"},
            },
        )
    )
    entries = []
    for path, patch, content in files:
        entries.append(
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
                    "size": len(content),
                    "encoding": "base64",
                    "content": base64.b64encode(content).decode("ascii"),
                },
            )
        )
    mock.get(f"/repos/octo/demo/pulls/{pr_number}/files").mock(
        return_value=httpx.Response(200, json=entries)
    )


def _ndjson(content: str, *, done_reason: str = "stop", eval_count: int = 40) -> bytes:
    frame = json.dumps(
        {
            "message": {"content": content},
            "done": True,
            "done_reason": done_reason,
            "prompt_eval_count": 120,
            "prompt_eval_duration": 100_000_000,
            "eval_count": eval_count,
            "eval_duration": 200_000_000,
        }
    )
    return (frame + "\n").encode("utf-8")


@pytest.mark.asyncio
async def test_truncation_recovery_succeeds_and_completes(tmp_path: Path) -> None:
    """Test 1: done_reason='length' retries once with shorter prompt + higher cap -> COMPLETE."""
    code = b"def div_val(a: int, b: int) -> float:\n    return a / b\n"
    patch = "@@ -0,0 +1,2 @@\n+def div_val(a: int, b: int) -> float:\n+    return a / b\n"
    seen_chat_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            body = json.loads(request.content.decode("utf-8"))
            seen_chat_bodies.append(body)
            if len(seen_chat_bodies) == 1:
                return httpx.Response(
                    200,
                    content=_ndjson('{"findings": [{"broken', done_reason="length", eval_count=300),
                )
            recovered = {
                "findings": [
                    {
                        "file": "app/calc.py",
                        "line_start": 2,
                        "line_end": 2,
                        "severity": "HIGH",
                        "category": "logic",
                        "rule_id": "zero-division",
                        "message": "Dividing by zero raises ZeroDivisionError.",
                        "evidence": "return a / b",
                        "suggested_fix": "Check b == 0 before division.",
                        "confidence": 0.9,
                    }
                ]
            }
            return httpx.Response(
                200,
                content=_ndjson(json.dumps(recovered), done_reason="stop", eval_count=95),
            )
        return httpx.Response(404)

    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t1.db"))
    resources = _HealthyHostResources(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        with (
            SQLiteStore(settings.storage.db_path) as store,
            respx.mock(base_url="https://api.github.com") as gh_mock,
        ):
            _setup_mock_pr(gh_mock, pr_number=101, files=[("app/calc.py", patch, code)])
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=resources,
                scanners=[RuffScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(TokenAuth("tok_t1")) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=101,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
    finally:
        await provider.aclose()

    assert len(seen_chat_bodies) == 2
    assert seen_chat_bodies[0]["options"]["num_predict"] == 300
    assert seen_chat_bodies[1]["options"]["num_predict"] == 450
    assert len(seen_chat_bodies[1]["messages"][1]["content"]) < len(
        seen_chat_bodies[0]["messages"][1]["content"]
    )
    assert res.status == ReviewStatus.COMPLETE
    assert res.partial_reasons == ()
    assert res.skipped == ()
    assert any(f.rule_id == "llm/zero-division" for f in res.findings)


@pytest.mark.asyncio
async def test_truncation_recovery_twice_truncated_stays_partial_with_no_third_call(
    tmp_path: Path,
) -> None:
    """Test 2: consecutive truncated responses stop after 1 retry and preserve PARTIAL."""
    code = b"def div_val(a: int, b: int) -> float:\n    return a / b\n"
    patch = "@@ -0,0 +1,2 @@\n+def div_val(a: int, b: int) -> float:\n+    return a / b\n"
    chat_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            return httpx.Response(
                200,
                content=_ndjson('{"findings": [{"incomplete', done_reason="length", eval_count=300),
            )
        return httpx.Response(404)

    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t2.db"))
    resources = _HealthyHostResources(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        with (
            SQLiteStore(settings.storage.db_path) as store,
            respx.mock(base_url="https://api.github.com") as gh_mock,
        ):
            _setup_mock_pr(gh_mock, pr_number=102, files=[("app/calc.py", patch, code)])
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=resources,
                scanners=[RuffScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(TokenAuth("tok_t2")) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=102,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
    finally:
        await provider.aclose()

    assert chat_calls == 2
    assert res.status == ReviewStatus.PARTIAL
    assert any("done_reason=length" in r for r in res.partial_reasons)
    assert not any(f.source == FindingSource.LLM for f in res.findings)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["malformed_json", "invalid_evidence"])
async def test_truncation_retry_invalid_output_rejected_and_remains_partial(
    tmp_path: Path,
    failure_mode: str,
) -> None:
    """Test 3: malformed JSON or invalid evidence on retry is rejected and keeps PARTIAL."""
    code = b"def div_val(a: int, b: int) -> float:\n    return a / b\n"
    patch = "@@ -0,0 +1,2 @@\n+def div_val(a: int, b: int) -> float:\n+    return a / b\n"
    chat_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            if chat_calls == 1:
                return httpx.Response(
                    200,
                    content=_ndjson('{"findings": [{"cut', done_reason="length", eval_count=300),
                )
            if failure_mode == "malformed_json":
                return httpx.Response(200, content=_ndjson("{NOT_VALID_JSON", done_reason="stop"))
            invalid_payload = {
                "findings": [
                    {
                        "file": "app/calc.py",
                        "line_start": 2,
                        "line_end": 2,
                        "severity": "HIGH",
                        "category": "logic",
                        "rule_id": "hallucinated-line",
                        "message": "Invented evidence.",
                        "evidence": "totally_nonexistent_call()",
                        "suggested_fix": "Fix it.",
                        "confidence": 0.9,
                    }
                ]
            }
            return httpx.Response(
                200, content=_ndjson(json.dumps(invalid_payload), done_reason="stop")
            )
        return httpx.Response(404)

    settings = Settings(storage=StorageSettings(db_path=tmp_path / f"t3_{failure_mode}.db"))
    resources = _HealthyHostResources(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        with (
            SQLiteStore(settings.storage.db_path) as store,
            respx.mock(base_url="https://api.github.com") as gh_mock,
        ):
            _setup_mock_pr(gh_mock, pr_number=103, files=[("app/calc.py", patch, code)])
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=resources,
                scanners=[RuffScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(TokenAuth("tok_t3")) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=103,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
    finally:
        await provider.aclose()

    assert chat_calls == 2
    assert res.status == ReviewStatus.PARTIAL
    assert not any(f.source == FindingSource.LLM for f in res.findings)
    if failure_mode == "invalid_evidence":
        assert res.dropped_findings == 1


@pytest.mark.asyncio
async def test_truncation_retry_skipped_when_deadline_insufficient(tmp_path: Path) -> None:
    """Test 4: insufficient remaining deadline skips retry cleanly and retains PARTIAL."""
    from reflexiguard.core.llm_stage import run_llm_review_stage

    now = 0.0

    def fake_clock() -> float:
        return now

    chat_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls, now
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            now = 7.5  # Only 2.5s left out of 10.0s (< 4.0s retry guard)
            return httpx.Response(
                200,
                content=_ndjson('{"findings": [{"cut', done_reason="length", eval_count=300),
            )
        return httpx.Response(404)

    code = "def div_val(a: int, b: int) -> float:\n    return a / b\n"
    raw_bytes = code.encode("utf-8")
    cf = ChangedFile(
        path="app/calc.py",
        status=FileChangeStatus.ADDED,
        bytes_size=len(raw_bytes),
        added_lines=(1, 2),
    )
    units = parse_source_units("app/calc.py", raw_bytes, changed_lines=(1, 2))
    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t4.db"))
    resources = _HealthyHostResources(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        out = await run_llm_review_stage(
            arm=Arm.A2_LIGHT,
            pr=PRContext(
                owner="octo",
                repo="demo",
                pr_number=104,
                base_sha="b1",
                head_sha="h1",
                files=(cf,),
            ),
            units_by_file={"app/calc.py": units},
            changed_files={"app/calc.py": cf},
            file_lines_by_path={"app/calc.py": code.splitlines()},
            static_findings=(),
            settings=settings,
            store=None,
            provider=provider,
            resources=resources,
            scheduler=PriorityTaskScheduler(llm_slots=1, max_queue_size=4),
            symbol_index=None,
            deadline=Deadline.start(10.0, clock=fake_clock),
        )
    finally:
        await provider.aclose()

    assert chat_calls == 1
    assert out.stage_results[0].status == ReviewStatus.PARTIAL
    assert any("insufficient deadline remaining" in r for r in out.partial_reasons)


@pytest.mark.asyncio
async def test_truncation_retry_respects_ram_admission_failure(tmp_path: Path) -> None:
    """Test 5: low RAM after attempt #1 causes ResourceManager to deny retry safely."""
    code = b"def div_val(a: int, b: int) -> float:\n    return a / b\n"
    patch = "@@ -0,0 +1,2 @@\n+def div_val(a: int, b: int) -> float:\n+    return a / b\n"
    chat_calls = 0

    class _DroppingRAM(_HealthyHostResources):
        def sample_once(self) -> SystemSample:
            avail = 8.0 if chat_calls == 0 else 0.75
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

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            return httpx.Response(
                200,
                content=_ndjson('{"findings": [{"cut', done_reason="length", eval_count=300),
            )
        return httpx.Response(404)

    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t5.db"))
    resources = _DroppingRAM(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        with (
            SQLiteStore(settings.storage.db_path) as store,
            respx.mock(base_url="https://api.github.com") as gh_mock,
        ):
            _setup_mock_pr(gh_mock, pr_number=105, files=[("app/calc.py", patch, code)])
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=resources,
                scanners=[RuffScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(TokenAuth("tok_t5")) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=105,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
    finally:
        await provider.aclose()

    assert chat_calls == 1
    assert res.status == ReviewStatus.PARTIAL
    assert any("RAM_CRITICAL_FOR_LLM" in r for r in res.partial_reasons)


@pytest.mark.asyncio
async def test_truncation_retry_cancellation_leaves_no_pending_tasks(tmp_path: Path) -> None:
    """Test 6: task cancellation during retry stream cleans up scheduler with zero pending."""
    from reflexiguard.core.llm_stage import run_llm_review_stage

    retry_started = asyncio.Event()
    stream_closed = False
    chat_calls = 0

    class _HangingRetryStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            retry_started.set()
            await asyncio.sleep(30.0)
            yield b""

        async def aclose(self) -> None:
            nonlocal stream_closed
            stream_closed = True

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            if chat_calls == 1:
                return httpx.Response(
                    200,
                    content=_ndjson('{"findings": [{"cut', done_reason="length", eval_count=300),
                )
            return httpx.Response(200, stream=_HangingRetryStream())
        return httpx.Response(404)

    code = "def div_val(a: int, b: int) -> float:\n    return a / b\n"
    raw_bytes = code.encode("utf-8")
    cf = ChangedFile(
        path="app/calc.py",
        status=FileChangeStatus.ADDED,
        bytes_size=len(raw_bytes),
        added_lines=(1, 2),
    )
    units = parse_source_units("app/calc.py", raw_bytes, changed_lines=(1, 2))
    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t6.db"))
    resources = _HealthyHostResources(settings.resources)
    scheduler = PriorityTaskScheduler(llm_slots=1, max_queue_size=4)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        scheduler=scheduler,
        transport=httpx.MockTransport(handler),
    )

    task = asyncio.create_task(
        run_llm_review_stage(
            arm=Arm.A2_LIGHT,
            pr=PRContext(
                owner="octo",
                repo="demo",
                pr_number=106,
                base_sha="b1",
                head_sha="h1",
                files=(cf,),
            ),
            units_by_file={"app/calc.py": units},
            changed_files={"app/calc.py": cf},
            file_lines_by_path={"app/calc.py": code.splitlines()},
            static_findings=(),
            settings=settings,
            store=None,
            provider=provider,
            resources=resources,
            scheduler=scheduler,
            symbol_index=None,
            deadline=Deadline.start(30.0),
        )
    )
    try:
        await asyncio.wait_for(retry_started.wait(), timeout=5.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await provider.aclose()

    assert stream_closed is True
    assert scheduler.queue_depth() == 0


@pytest.mark.asyncio
async def test_no_regression_normal_a1_a2_a3_contracts(tmp_path: Path) -> None:
    """Test 7: normal LLM stop, A1 static-only, and A2/A3 retry budget contracts."""
    code = b"def clean_add(a: int, b: int) -> int:\n    return a + b\n"
    patch = "@@ -0,0 +1,2 @@\n+def clean_add(a: int, b: int) -> int:\n+    return a + b\n"
    chat_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            return httpx.Response(200, content=_ndjson('{"findings": []}', done_reason="stop"))
        return httpx.Response(404)

    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t7.db"))
    resources = _HealthyHostResources(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        with (
            SQLiteStore(settings.storage.db_path) as store,
            respx.mock(base_url="https://api.github.com") as gh_mock,
        ):
            _setup_mock_pr(gh_mock, pr_number=107, files=[("app/clean.py", patch, code)])
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=resources,
                scanners=[RuffScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(TokenAuth("tok_t7")) as client:
                a1_res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=107,
                    arm=Arm.A1_STATIC,
                    dry_run=True,
                )
                assert a1_res.status == ReviewStatus.COMPLETE
                assert chat_calls == 0

                a2_res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=107,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
                assert a2_res.status == ReviewStatus.COMPLETE
                assert chat_calls == 1
    finally:
        await provider.aclose()

    # Verify A2 and A3 retry budget scaling and schema preservation
    units = parse_source_units("app/clean.py", code, changed_lines=(1, 2))
    a2_req = build_a2_request(
        units[0],
        diff_snippet=patch,
        head_snippet="1: def clean_add(a: int, b: int) -> int:\n2:     return a + b",
        static_summary="",
    )
    a3_req = build_a3_deep_request(
        units[0],
        diff_snippet=patch,
        head_snippet="1: def clean_add(a: int, b: int) -> int:\n2:     return a + b",
        static_summary="",
    )
    trunc_a2 = _ndjson_res_stub(a2_req.unit_id, eval_count=300)
    trunc_a3 = _ndjson_res_stub(a3_req.unit_id, eval_count=500)
    assert compute_truncation_retry_num_predict(request=a2_req, truncated_result=trunc_a2) == 450
    assert compute_truncation_retry_num_predict(request=a3_req, truncated_result=trunc_a3) == 600
    retry_req = build_truncation_retry_request(a3_req, truncated_result=trunc_a3, unit=units[0])
    assert retry_req.unit_id == f"{a3_req.unit_id}:retry"
    assert retry_req.json_schema == a3_req.json_schema
    assert retry_req.arm == Arm.A3_DEEP


def _ndjson_res_stub(unit_id: str, *, eval_count: int) -> Any:
    from reflexiguard.core.models import LLMResult

    return LLMResult(
        unit_id=unit_id,
        model="qwen2.5-coder:3b",
        raw_text='{"findings": [',
        done_reason="length",
        eval_count=eval_count,
        wall_clock_sec=1.0,
        truncated=True,
    )


@pytest.mark.asyncio
async def test_truncation_retry_prevents_duplicate_findings_across_scanner_and_retry(
    tmp_path: Path,
) -> None:
    """Test 8: same issue in truncated draft, retry output, and scanner is emitted once."""
    code = (
        b"import pickle\n\ndef load_session(raw: bytes) -> object:\n    return pickle.loads(raw)\n"
    )
    patch = (
        "@@ -0,0 +1,4 @@\n"
        "+import pickle\n+\n"
        "+def load_session(raw: bytes) -> object:\n"
        "+    return pickle.loads(raw)\n"
    )
    chat_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chat_calls
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            chat_calls += 1
            if chat_calls == 1:
                partial_draft = (
                    '{"findings": [{"file": "app/deser.py", "line_start": 4, '
                    '"rule_id": "b301", "message": "Unsafe pickle'
                )
                return httpx.Response(
                    200,
                    content=_ndjson(partial_draft, done_reason="length", eval_count=300),
                )
            retry_payload = {
                "findings": [
                    {
                        "file": "app/deser.py",
                        "line_start": 4,
                        "line_end": 4,
                        "severity": "MEDIUM",
                        "category": "security",
                        "rule_id": "b301",
                        "message": "Unsafe pickle deserialization.",
                        "evidence": "return pickle.loads(raw)",
                        "suggested_fix": "Use JSON instead.",
                        "confidence": 0.9,
                    }
                ]
            }
            return httpx.Response(
                200,
                content=_ndjson(json.dumps(retry_payload), done_reason="stop", eval_count=90),
            )
        return httpx.Response(404)

    settings = Settings(storage=StorageSettings(db_path=tmp_path / "t8.db"))
    resources = _HealthyHostResources(settings.resources)
    provider = OllamaProvider(
        settings=settings.llm,
        resources=resources,
        transport=httpx.MockTransport(handler),
    )
    try:
        with (
            SQLiteStore(settings.storage.db_path) as store,
            respx.mock(base_url="https://api.github.com") as gh_mock,
        ):
            _setup_mock_pr(gh_mock, pr_number=108, files=[("app/deser.py", patch, code)])
            orch = ReviewOrchestrator(
                settings=settings,
                store=store,
                resources=resources,
                scanners=[BanditScanner()],
                llm_provider=provider,
            )
            async with GitHubClient(TokenAuth("tok_t8")) as client:
                res = await orch.review_pull_request(
                    client=client,
                    owner="octo",
                    repo="demo",
                    pr_number=108,
                    arm=Arm.A2_LIGHT,
                    dry_run=True,
                )
    finally:
        await provider.aclose()

    assert res.status == ReviewStatus.COMPLETE
    b301_findings = [f for f in res.findings if "B301" in f.rule_id.upper() or f.line_start == 4]
    assert len(b301_findings) == 1
    assert b301_findings[0].source == FindingSource.SCANNER
    assert "llm/b301" in b301_findings[0].message


def test_parse_source_units_module_bounds_exclude_inter_function_blank_lines() -> None:
    """Module fallback units exclude separator blanks and split cleanly across functions."""
    src = (
        b"import os\n"
        b'TOKEN = "abc"\n'
        b"\n"
        b"def fn_a(x: int) -> int:\n"
        b"    return x + 1\n"
        b"\n\n"
        b"def fn_b(y: int) -> int:\n"
        b"    return y + 2\n"
    )
    units = parse_source_units("src/mod.py", src, changed_lines=tuple(range(1, 10)))
    mod_units = [u for u in units if u.symbol_kind == "module"]
    assert len(mod_units) == 1
    assert mod_units[0].line_start == 1
    assert mod_units[0].line_end == 2
