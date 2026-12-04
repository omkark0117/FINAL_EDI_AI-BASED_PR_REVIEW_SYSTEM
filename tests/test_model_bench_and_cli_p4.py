"""Tests for Phase 4 CLI commands, model benchmarking harness, and opt-in live test."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest
import respx
from benchmarks.model_bench import format_model_bench_markdown, run_model_benchmark
from typer.testing import CliRunner

from reflexiguard.adapters.cli import app
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings, StorageSettings
from reflexiguard.core.deadline import Deadline
from reflexiguard.llm.ollama import OllamaProvider
from reflexiguard.llm.prompts import build_a2_request
from reflexiguard.resources.manager import ResourceManager, SystemSample


class _HealthyBenchResourceManager(ResourceManager):
    """Deterministic host telemetry stub so mocked benchmarks stay independent of free RAM."""

    def sample_once(self) -> SystemSample:
        sample = SystemSample(
            ts=0.0,
            available_ram_gib=8.0,
            total_ram_gib=16.0,
            swap_used_gib=0.0,
            swap_percent=0.0,
            cpu_percent=10.0,
            app_rss_mib=100.0,
            ollama_rss_mib=1800.0,
        )
        self._last_sample = sample
        return sample


runner = CliRunner()


def test_cli_ollama_config_and_mocked_health_and_models(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = tmp_path / "rg.toml"
    cfg.write_text(
        f'[storage]\ndb_path = "{(tmp_path / "rg.db").as_posix()}"\n'
        '[llm]\nmodel = "qwen2.5-coder:3b"\n',
        encoding="utf-8",
    )

    cfg_res = runner.invoke(app, ["ollama", "config", "--config", str(cfg), "--json"])
    assert cfg_res.exit_code == 0
    cfg_data = json.loads(cfg_res.stdout)
    assert cfg_data["model"] == "qwen2.5-coder:3b"
    assert cfg_data["default_review_depth"] == "A1"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": "qwen2.5-coder:3b",
                            "size": 1_900_000_000,
                            "digest": "d3b",
                            "details": {"parameter_size": "3B", "quantization_level": "Q4_K_M"},
                        }
                    ]
                },
            )
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig_init = OllamaProvider.__init__

    def _patched_init(self: OllamaProvider, **kwargs: object) -> None:
        kwargs.setdefault("transport", transport)
        orig_init(self, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(OllamaProvider, "__init__", _patched_init)

    health_res = runner.invoke(app, ["ollama", "health", "--config", str(cfg), "--json"])
    assert health_res.exit_code == 0
    assert json.loads(health_res.stdout)["model_installed"] is True

    models_res = runner.invoke(app, ["ollama", "models", "--config", str(cfg), "--json"])
    assert models_res.exit_code == 0
    assert json.loads(models_res.stdout)["models"][0]["name"] == "qwen2.5-coder:3b"


def test_cli_review_repo_pr_depth_a2_dry_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "tok_" + "cli_a2_secret")
    cfg = tmp_path / "rg.toml"
    cfg.write_text(
        f'[storage]\ndb_path = "{(tmp_path / "rg.db").as_posix()}"\n',
        encoding="utf-8",
    )

    code_bytes = b"def check(v: int) -> int:\n    return 10 // v\n"
    with respx.mock(base_url="https://api.github.com") as gh_mock:
        gh_mock.get("/repos/octo/demo/pulls/12").mock(
            return_value=httpx.Response(
                200,
                json={
                    "number": 12,
                    "title": "Demo A2",
                    "base": {"sha": "base0"},
                    "head": {"sha": "head1"},
                    "user": {"login": "dev"},
                },
            )
        )
        gh_mock.get("/repos/octo/demo/pulls/12/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "src/check.py",
                        "status": "added",
                        "changes": 2,
                        "patch": (
                            "@@ -0,0 +1,2 @@\n+def check(v: int) -> int:\n+    return 10 // v\n"
                        ),
                    }
                ],
            )
        )
        gh_mock.get("/repos/octo/demo/contents/src/check.py").mock(
            return_value=httpx.Response(
                200,
                json={
                    "type": "file",
                    "size": len(code_bytes),
                    "encoding": "base64",
                    "content": base64.b64encode(code_bytes).decode("ascii"),
                },
            )
        )

        # Mock local Ollama HTTP inside CLI invocation cleanly without real network
        def ollama_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
            if request.url.path == "/api/ps":
                return httpx.Response(200, json={"models": []})
            if request.url.path == "/api/chat":
                frame = json.dumps({"message": {"content": '{"findings": []}'}, "done": True})
                return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
            return httpx.Response(404)

        transport = httpx.MockTransport(ollama_handler)
        orig_init = OllamaProvider.__init__

        def _patched_init(self: OllamaProvider, **kwargs: object) -> None:
            kwargs.setdefault("transport", transport)
            orig_init(self, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(OllamaProvider, "__init__", _patched_init)

        res = runner.invoke(
            app,
            [
                "review",
                "--repo",
                "octo/demo",
                "--pr",
                "12",
                "--depth",
                "A2",
                "--dry-run",
                "--config",
                str(cfg),
                "--json",
            ],
        )
        assert res.exit_code == 0
        payload = json.loads(res.stdout)
        assert payload["dry_run"] is True
        assert payload["pr"] == "octo/demo#12"


@pytest.mark.asyncio
async def test_model_benchmark_mocked_and_refuses_sealed_test(tmp_path: Path) -> None:
    settings = Settings(storage=StorageSettings(db_path=tmp_path / "bench.db"))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5-coder:3b"}]})
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        if request.url.path == "/api/chat":
            frame = json.dumps(
                {
                    "message": {"content": '{"findings": []}'},
                    "done": True,
                    "done_reason": "stop",
                    "load_duration": 500_000_000,
                    "prompt_eval_count": 80,
                    "prompt_eval_duration": 2_000_000_000,
                    "eval_count": 10,
                    "eval_duration": 1_000_000_000,
                }
            )
            return httpx.Response(200, content=(frame + "\n").encode("utf-8"))
        return httpx.Response(404)

    with SQLiteStore(settings.storage.db_path) as store:
        rm = _HealthyBenchResourceManager()
        provider = OllamaProvider(resources=rm, transport=httpx.MockTransport(handler))
        report = await run_model_benchmark(
            settings=settings,
            provider=provider,
            store=store,
            resources=rm,
            split="dev",
            arms=("A2", "A3"),
            max_cases=2,
            measure_cold_load=True,
        )
        assert report.total_runs == 4
        assert report.cold_load_sec == 0.5
        assert report.json_validity_rate == 1.0
        assert report.timeout_failure_rate == 0.0
        md = format_model_bench_markdown(report)
        assert "ReflexiGuard Local Model Benchmark" in md
        perf_rows = store.query_model_perf(
            model="qwen2.5-coder:3b",
            quant="Q4_K_M",
            num_ctx=4096,
            num_thread=8,
            backend="cpu",
        )
        assert len(perf_rows) == 4

        with pytest.raises(ValueError):
            await run_model_benchmark(
                settings=settings,
                provider=provider,
                split="sealed_test",  # type: ignore[arg-type]
            )
        await provider.aclose()


@pytest.mark.real_model
@pytest.mark.asyncio
async def test_real_ollama_a2_smoke() -> None:
    """Opt-in live Ollama smoke check (excluded from default gate via -m 'not real_model')."""
    from reflexiguard.cache.keys import sha256_text
    from reflexiguard.core.models import ChangedUnit

    provider = OllamaProvider()
    try:
        health = await provider.health_check(deadline=Deadline.start(5.0))
        if not health.reachable or not health.model_installed:
            pytest.skip(f"Local Ollama not ready: {health.error}")
        unit = ChangedUnit(
            unit_id="live-smoke-1",
            file_path="app/demo.py",
            language="python",
            symbol_name="divide",
            symbol_kind="function",
            line_start=1,
            line_end=2,
            changed_lines=(1, 2),
            hunk_diff="+def divide(a, b):\n+    return a / b",
            content_sha256=sha256_text("def divide(a, b):\n    return a / b"),
        )
        req = build_a2_request(
            unit,
            diff_snippet="+def divide(a, b):\n+    return a / b",
            head_snippet="1: def divide(a, b):\n2:     return a / b",
            static_summary="",
        )
        res = await provider.generate(req, deadline=Deadline.start(90.0))
        assert res.raw_text.strip().startswith("{")
    finally:
        await provider.aclose()
