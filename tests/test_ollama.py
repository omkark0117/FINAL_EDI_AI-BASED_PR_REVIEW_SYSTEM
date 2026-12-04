"""Unit and mocked streaming tests for local-only OllamaProvider and estimator."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import LLMSettings, ResourceSettings
from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import (
    ConfigError,
    DeadlineExceededError,
    LLMTimeoutError,
    ResourceAdmissionError,
)
from reflexiguard.core.models import Arm, LLMRequest
from reflexiguard.llm.estimator import LLMTimeEstimator, estimate_tokens, truncate_to_token_budget
from reflexiguard.llm.ollama import OllamaProvider, validate_local_ollama_url
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager


def _make_request(
    *,
    unit_id: str = "unit-1",
    model: str = "qwen2.5-coder:3b",
    prompt: str = "Review this code",
) -> LLMRequest:
    return LLMRequest(
        unit_id=unit_id,
        arm=Arm.A2_LIGHT,
        model=model,
        prompt_version="a2-logic-v1",
        system_prompt="Return ONLY JSON.",
        user_prompt=prompt,
        json_schema={"type": "object"},
        num_ctx=4096,
        num_predict=300,
        num_thread=8,
        temperature=0.0,
        seed=42,
        keep_alive="10m",
        estimated_prompt_tokens=max(1, estimate_tokens("Return ONLY JSON." + prompt)),
    )


def test_validate_local_ollama_url_rejects_cloud_and_allows_localhost() -> None:
    assert validate_local_ollama_url("http://localhost:11434/") == "http://localhost:11434"
    assert validate_local_ollama_url("http://127.0.0.1:11434") == "http://127.0.0.1:11434"
    assert validate_local_ollama_url("http://[::1]:11434") == "http://[::1]:11434"

    with pytest.raises(ConfigError) as exc_cloud:
        validate_local_ollama_url("https://api.openai.com/v1")
    assert exc_cloud.value.code == "CLOUD_LLM_FORBIDDEN"

    with pytest.raises(ConfigError) as exc_remote:
        validate_local_ollama_url("http://192.168.1.50:11434")
    assert exc_remote.value.code == "CLOUD_LLM_FORBIDDEN"

    with pytest.raises(ConfigError) as exc_scheme:
        validate_local_ollama_url("ftp://localhost:11434")
    assert exc_scheme.value.code == "INVALID_OLLAMA_URL"


def test_ollama_provider_rejects_non_ollama_provider_name() -> None:
    with pytest.raises(ConfigError):
        OllamaProvider(settings=LLMSettings(provider="openai"))


@pytest.mark.asyncio
async def test_ollama_health_and_models_mocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": "qwen2.5-coder:3b",
                            "size": 1_900_000_000,
                            "digest": "sha256:abc123",
                            "details": {
                                "parameter_size": "3B",
                                "quantization_level": "Q4_K_M",
                                "family": "qwen2",
                            },
                        }
                    ]
                },
            )
        if request.url.path == "/api/ps":
            return httpx.Response(
                200,
                json={"models": [{"name": "qwen2.5-coder:3b", "size_vram": 0}]},
            )
        return httpx.Response(404)

    provider = OllamaProvider(transport=httpx.MockTransport(handler))
    try:
        health_ok = await provider.health_check()
        assert health_ok.reachable is True
        assert health_ok.model_installed is True
        assert health_ok.resident_models == ("qwen2.5-coder:3b",)
        assert health_ok.gpu_active is False

        health_missing = await provider.health_check(model="qwen2.5-coder:14b")
        assert health_missing.reachable is True
        assert health_missing.model_installed is False
        assert "ollama pull" in (health_missing.error or "")

        models = await provider.list_models()
        assert len(models) == 1
        assert models[0].quantization_level == "Q4_K_M"
    finally:
        await provider.aclose()


@pytest.mark.asyncio
async def test_ollama_health_unreachable_returns_non_raising_snapshot() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    provider = OllamaProvider(transport=httpx.MockTransport(handler))
    try:
        health = await provider.health_check()
        assert health.reachable is False
        assert health.model_installed is False
        assert health.error is not None
    finally:
        await provider.aclose()


@pytest.mark.asyncio
async def test_ollama_streaming_ndjson_and_zero_prompt_logging(tmp_path: Path) -> None:
    seen_chat_payload: dict[str, Any] = {}
    frames = [
        json.dumps({"message": {"content": '{"findings": '}, "done": False}),
        json.dumps({"message": {"content": "[]}"}, "done": False}),
        json.dumps(
            {
                "done": True,
                "done_reason": "stop",
                "total_duration": 1_200_000_000,
                "load_duration": 100_000_000,
                "prompt_eval_count": 42,
                "prompt_eval_duration": 400_000_000,
                "eval_count": 6,
                "eval_duration": 600_000_000,
            }
        ),
    ]

    class _Stream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            for f in frames:
                yield (f + "\n").encode("utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/chat":
            seen_chat_payload.update(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, stream=_Stream())
        return httpx.Response(404)

    log_path = tmp_path / "run.jsonl"
    logger = StructuredLogger(log_path, run_id="r1", pr="o/r#1", head_sha="abc")
    prompt_marker = "CONFIDENTIAL_SOURCE_BODY_XYZ"
    req = _make_request(prompt=prompt_marker)

    provider = OllamaProvider(transport=httpx.MockTransport(handler), logger=logger)
    try:
        res = await provider.generate(req, deadline=Deadline.start(10.0))
        assert res.raw_text == '{"findings": []}'
        assert res.truncated is False
        assert res.prompt_eval_count == 42
        assert res.eval_count == 6
        assert seen_chat_payload["stream"] is True
        assert seen_chat_payload["options"]["temperature"] == 0.0
    finally:
        await provider.aclose()

    log_contents = log_path.read_text(encoding="utf-8")
    assert prompt_marker not in log_contents
    assert "ollama_generate_done" in log_contents


@pytest.mark.asyncio
async def test_ollama_stream_stall_closes_stream_and_raises_timeout() -> None:
    stream_closed = False

    class _StallingStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield (json.dumps({"message": {"content": "{"}, "done": False}) + "\n").encode("utf-8")
            await asyncio.sleep(2.0)

        async def aclose(self) -> None:
            nonlocal stream_closed
            stream_closed = True

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(200, stream=_StallingStream())

    timeouts = TimeoutProfile(
        llm_load_sec=0.1,
        llm_stall_sec=0.15,
        llm_ttft_max_sec=0.5,
        llm_total_cap_sec=2.0,
    )
    provider = OllamaProvider(
        timeouts=timeouts,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(LLMTimeoutError):
            await provider.generate(_make_request(), deadline=Deadline.start(2.0))
        assert stream_closed is True
    finally:
        await provider.aclose()


@pytest.mark.asyncio
async def test_ollama_deadline_cancellation_aborts_stream() -> None:
    stream_closed = False

    class _SlowTTFTStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            await asyncio.sleep(1.5)
            yield b'{"done": true}\n'

        async def aclose(self) -> None:
            nonlocal stream_closed
            stream_closed = True

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(200, stream=_SlowTTFTStream())

    provider = OllamaProvider(
        timeouts=TimeoutProfile(
            llm_load_sec=0.5,
            llm_ttft_max_sec=5.0,
            llm_stall_sec=5.0,
            llm_total_cap_sec=5.0,
        ),
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises((DeadlineExceededError, LLMTimeoutError)):
            await provider.generate(_make_request(), deadline=Deadline.start(0.15))
        assert stream_closed is True
    finally:
        await provider.aclose()


@pytest.mark.asyncio
async def test_ollama_truncated_done_reason_length() -> None:
    frame = json.dumps(
        {"message": {"content": '{"findings": ['}, "done": True, "done_reason": "length"}
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(200, content=(frame + "\n").encode("utf-8"))

    provider = OllamaProvider(transport=httpx.MockTransport(handler))
    try:
        res = await provider.generate(_make_request(), deadline=Deadline.start(5.0))
        assert res.truncated is True
        assert res.done_reason == "length"
    finally:
        await provider.aclose()


@pytest.mark.asyncio
async def test_ollama_resident_model_conflict_and_ram_admission_denial() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": [{"name": "other-model:7b"}]})
        return httpx.Response(200, content=b'{"done":true}\n')

    provider = OllamaProvider(
        settings=LLMSettings(
            model="qwen2.5-coder:3b",
            one_resident_model_only=True,
            allow_model_swap=False,
        ),
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ResourceAdmissionError) as exc:
            await provider.generate(_make_request(), deadline=Deadline.start(5.0))
        assert exc.value.code == "RESIDENT_MODEL_CONFLICT"
    finally:
        await provider.aclose()

    # Now test RAM admission denial when no other model conflicts
    def empty_ps_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(200, content=b'{"done":true}\n')

    strict_rm = ResourceManager(ResourceSettings(ram_critical_gib=32.0, ram_low_gib=64.0))
    provider_ram = OllamaProvider(
        resources=strict_rm,
        transport=httpx.MockTransport(empty_ps_handler),
    )
    try:
        with pytest.raises(ResourceAdmissionError):
            await provider_ram.generate(_make_request(), deadline=Deadline.start(5.0))
    finally:
        await provider_ram.aclose()


def test_estimator_calibration_and_truncation(tmp_path: Path) -> None:
    clipped = truncate_to_token_budget("word " * 200, 10)
    assert len(clipped) <= 45
    assert "truncated" in clipped

    with SQLiteStore(tmp_path / "perf.db") as store:
        est = LLMTimeEstimator(store=store)
        cold_default = est.estimate_latency(
            model="qwen2.5-coder:3b",
            prompt_tokens=350,
            expected_output_tokens=75,
            is_cold_load=True,
        )
        assert cold_default.calibrated_samples == 0
        assert cold_default.load_sec > 0.0

        store.record_model_perf(
            model="qwen2.5-coder:3b",
            quant="Q4_K_M",
            num_ctx=4096,
            num_thread=8,
            backend="cpu",
            load_sec=4.2,
            prompt_tok_per_sec=70.0,
            gen_tok_per_sec=15.0,
            peak_rss_mib=2100.0,
        )
        calibrated = est.estimate_latency(
            model="qwen2.5-coder:3b",
            prompt_tokens=350,
            expected_output_tokens=75,
            is_cold_load=True,
        )
        assert calibrated.calibrated_samples == 1
        assert calibrated.load_sec == 4.2
        assert calibrated.prompt_eval_sec == 5.0
        assert calibrated.gen_sec == 5.0
