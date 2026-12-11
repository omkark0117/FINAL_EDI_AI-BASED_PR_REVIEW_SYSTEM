"""Local-only async OllamaProvider with streaming timeouts and resource controls."""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse

import httpx

from reflexiguard.config.settings import LLMSettings
from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.errors import (
    ConfigError,
    DeadlineExceededError,
    LLMError,
    LLMResponseFormatError,
    LLMTimeoutError,
    LLMTransientError,
    ResourceAdmissionError,
)
from reflexiguard.core.models import AdmissionDecision, LLMRequest, LLMResult
from reflexiguard.llm.estimator import estimate_tokens
from reflexiguard.llm.provider import InstalledModelInfo, LLMProvider, OllamaHealth
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.resources.scheduler import PriorityTaskScheduler

_ALLOWED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def validate_local_ollama_url(raw_url: str) -> str:
    """Enforce strictly local Ollama endpoints; refuse cloud LLM APIs."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ConfigError(
            f"Unsupported Ollama URL scheme {parsed.scheme!r}.",
            code="INVALID_OLLAMA_URL",
        )
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_LOCAL_HOSTS:
        raise ConfigError(
            f"Refusing non-local LLM endpoint host {host!r}; cloud LLM APIs are forbidden.",
            code="CLOUD_LLM_FORBIDDEN",
        )
    return raw_url.rstrip("/")


class OllamaProvider(LLMProvider):
    """Production local Ollama HTTP streaming provider implementing LLMProvider."""

    def __init__(
        self,
        *,
        settings: LLMSettings | None = None,
        timeouts: TimeoutProfile | None = None,
        resources: ResourceManager | None = None,
        scheduler: PriorityTaskScheduler | None = None,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        logger: StructuredLogger | None = None,
    ) -> None:
        self._settings = settings or LLMSettings()
        if self._settings.provider.lower() != "ollama":
            raise ConfigError(
                f"Unsupported LLM provider {self._settings.provider!r}; only 'ollama' is allowed.",
                code="UNSUPPORTED_LLM_PROVIDER",
            )
        self._base_url = validate_local_ollama_url(self._settings.base_url)
        self._timeouts = timeouts or TimeoutProfile()
        self._resources = resources
        self._scheduler = scheduler or PriorityTaskScheduler(llm_slots=1, max_queue_size=4)
        self._logger = logger

        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self._base_url,
            transport=transport,
            timeout=httpx.Timeout(
                connect=self._timeouts.llm_connect_sec,
                read=self._timeouts.llm_total_cap_sec,
                write=10.0,
                pool=5.0,
            ),
            follow_redirects=False,
        )

    @property
    def provider_name(self) -> str:
        return "ollama"

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _log(self, level: str, event: str, **fields: Any) -> None:
        if self._logger is not None:
            self._logger.log(level, event, **fields)

    def _effective_deadline(self, deadline: Deadline | None) -> Deadline:
        if deadline is not None:
            return deadline
        return Deadline.start(self._timeouts.llm_total_cap_sec)

    async def _get_json(self, path: str, *, deadline: Deadline | None = None) -> dict[str, Any]:
        active_deadline = self._effective_deadline(deadline)
        active_deadline.check(f"ollama GET {path}")
        timeout_sec = min(self._timeouts.llm_connect_sec, max(0.05, active_deadline.remaining()))
        try:
            resp = await self._client.get(path, timeout=timeout_sec)
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                f"Ollama timed out on GET {path}.",
                code="OLLAMA_CONNECT_TIMEOUT",
            ) from exc
        except httpx.TransportError as exc:
            raise LLMTransientError(
                f"Ollama daemon unreachable at {self._base_url}: {exc}",
                code="OLLAMA_UNAVAILABLE",
                retryable=True,
            ) from exc
        if resp.status_code >= 500:
            raise LLMTransientError(
                f"Ollama server error {resp.status_code} on {path}.",
                code=f"OLLAMA_HTTP_{resp.status_code}",
            )
        if resp.status_code >= 400:
            raise LLMError(
                f"Ollama error {resp.status_code} on {path}.",
                code=f"OLLAMA_HTTP_{resp.status_code}",
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMResponseFormatError(
                f"Malformed JSON from Ollama {path}: {exc}",
                code="OLLAMA_INVALID_JSON",
            ) from exc
        return dict(data) if isinstance(data, dict) else {}

    async def list_models(self, *, deadline: Deadline | None = None) -> list[InstalledModelInfo]:
        """List models currently installed in local Ollama."""
        payload = await self._get_json("/api/tags", deadline=deadline)
        models: list[InstalledModelInfo] = []
        for raw in payload.get("models") or []:
            if not isinstance(raw, dict):
                continue
            details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
            models.append(
                InstalledModelInfo(
                    name=str(raw.get("name") or raw.get("model") or ""),
                    size_bytes=int(raw.get("size") or 0),
                    digest=str(raw.get("digest") or ""),
                    parameter_size=str((details or {}).get("parameter_size") or ""),
                    quantization_level=str((details or {}).get("quantization_level") or ""),
                    family=str((details or {}).get("family") or ""),
                )
            )
        return [m for m in models if m.name]

    async def ps_running_models(
        self,
        *,
        deadline: Deadline | None = None,
    ) -> list[dict[str, Any]]:
        """Inspect currently resident models from /api/ps."""
        payload = await self._get_json("/api/ps", deadline=deadline)
        raw_list = payload.get("models") or []
        return [dict(m) for m in raw_list if isinstance(m, dict)]

    async def show_model_metadata(
        self,
        model: str,
        *,
        deadline: Deadline | None = None,
    ) -> dict[str, Any] | None:
        """Inspect model metadata via POST /api/show if available."""
        active_deadline = self._effective_deadline(deadline)
        if active_deadline.is_expired():
            return None
        timeout_sec = min(self._timeouts.llm_connect_sec, max(0.05, active_deadline.remaining()))
        try:
            resp = await self._client.post(
                "/api/show",
                json={"model": model},
                timeout=timeout_sec,
            )
        except httpx.HTTPError:
            return None
        if resp.status_code != 200:
            return None
        try:
            data = resp.json()
        except ValueError:
            return None
        return dict(data) if isinstance(data, dict) else None

    async def health_check(
        self,
        *,
        model: str | None = None,
        deadline: Deadline | None = None,
    ) -> OllamaHealth:
        """Check local Ollama reachability, configured model installation, and residency."""
        target_model = model or self._settings.model
        try:
            installed = await self.list_models(deadline=deadline)
        except (LLMError, DeadlineExceededError) as exc:
            return OllamaHealth(
                reachable=False,
                base_url=self._base_url,
                configured_model=target_model,
                model_installed=False,
                error=str(exc),
            )

        installed_names = tuple(m.name for m in installed)
        model_installed = any(
            name == target_model or name == f"{target_model}:latest" for name in installed_names
        )

        resident_names: tuple[str, ...] = ()
        gpu_active = False
        try:
            ps_models = await self.ps_running_models(deadline=deadline)
            resident_names = tuple(
                str(m.get("name") or m.get("model") or "")
                for m in ps_models
                if m.get("name") or m.get("model")
            )
            gpu_active = any(int(m.get("size_vram") or 0) > 0 for m in ps_models)
        except LLMError:
            pass

        err = None
        if not model_installed:
            err = (
                f"Configured model {target_model!r} is not installed locally; "
                f"run `ollama pull {target_model}` manually."
            )
        return OllamaHealth(
            reachable=True,
            base_url=self._base_url,
            configured_model=target_model,
            model_installed=model_installed,
            installed_models=installed_names,
            resident_models=resident_names,
            gpu_active=gpu_active,
            error=err,
        )

    def _est_ram_gib_for_model(self, model: str) -> float:
        if self._settings.deep_model and model == self._settings.deep_model:
            return self._settings.deep_model_ram_gib
        return self._settings.expected_model_ram_gib

    async def _check_residency_and_admission(
        self,
        request: LLMRequest,
        *,
        deadline: Deadline,
    ) -> bool:
        """Verify residency rules, model availability, and ResourceManager admission."""
        ps_models = await self.ps_running_models(deadline=deadline)
        resident_names = [
            str(m.get("name") or m.get("model") or "")
            for m in ps_models
            if m.get("name") or m.get("model")
        ]
        is_resident = any(
            r == request.model or r == f"{request.model}:latest" for r in resident_names
        )
        other_resident = [
            r for r in resident_names if r != request.model and r != f"{request.model}:latest"
        ]
        if (
            other_resident
            and self._settings.one_resident_model_only
            and not self._settings.allow_model_swap
        ):
            raise ResourceAdmissionError(
                f"Refusing to load {request.model!r} while {other_resident[0]!r} is resident "
                "(one_resident_model_only=True, allow_model_swap=False).",
                code="RESIDENT_MODEL_CONFLICT",
            )

        if self._resources is not None:
            self._resources.sample_once()
            adm = self._resources.admission(
                "llm",
                est_memory_gib=self._est_ram_gib_for_model(request.model),
                model_resident=is_resident,
            )
            if adm.decision != AdmissionDecision.ALLOW:
                raise ResourceAdmissionError(
                    f"LLM admission {adm.decision.value}: {adm.reason}",
                    code=f"LLM_ADMISSION_{adm.decision.value}",
                )
        return is_resident

    async def generate(
        self,
        request: LLMRequest,
        *,
        deadline: Deadline | None = None,
    ) -> LLMResult:
        """Execute a bounded streaming local Ollama chat call under single LLM slot."""
        active_deadline = self._effective_deadline(deadline)
        return await self._scheduler.run_llm_slot(
            lambda: self._generate_locked(request, deadline=active_deadline),
            model=request.model,
        )

    async def _generate_locked(
        self,
        request: LLMRequest,
        *,
        deadline: Deadline,
    ) -> LLMResult:
        deadline.check(f"llm start {request.unit_id}")
        await self._check_residency_and_admission(request, deadline=deadline)

        call_deadline = deadline.child(self._timeouts.llm_total_cap_sec)
        start = time.monotonic()
        if self._resources is not None:
            self._resources.set_activity(llm_active=True)

        payload: dict[str, Any] = {
            "model": request.model,
            "messages": [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.user_prompt},
            ],
            "stream": True,
            "format": request.json_schema if request.json_schema else "json",
            "keep_alive": request.keep_alive,
            "options": {
                "num_ctx": request.num_ctx,
                "num_predict": request.num_predict,
                "num_thread": request.num_thread,
                "temperature": request.temperature,
                "seed": request.seed,
            },
        }

        try:
            result = await self._stream_chat(request, payload, call_deadline, start)
        finally:
            if self._resources is not None:
                self._resources.set_activity(llm_active=False)

        self._log(
            "INFO",
            "ollama_generate_done",
            unit_id=request.unit_id,
            arm=request.arm.value,
            model=request.model,
            num_predict=request.num_predict,
            prompt_eval_count=result.prompt_eval_count,
            eval_count=result.eval_count,
            wall_clock_sec=round(result.wall_clock_sec, 3),
            done_reason=result.done_reason,
            truncated=result.truncated,
        )

        if self._resources is not None and self._resources.should_unload_ollama():
            with contextlib.suppress(Exception):
                await self.unload_model(request.model)

        return result

    async def _stream_chat(
        self,
        request: LLMRequest,
        payload: dict[str, Any],
        call_deadline: Deadline,
        started_mono: float,
    ) -> LLMResult:
        chunks: list[str] = []
        total_duration_ns = 0
        load_duration_ns = 0
        prompt_eval_count = 0
        prompt_eval_duration_ns = 0
        eval_count = 0
        eval_duration_ns = 0
        done_reason: str | None = None
        got_first_token = False

        try:
            async with self._client.stream(
                "POST",
                "/api/chat",
                json=payload,
                timeout=httpx.Timeout(
                    connect=min(
                        self._timeouts.llm_connect_sec,
                        max(0.05, call_deadline.remaining()),
                    ),
                    read=max(0.05, call_deadline.remaining()),
                    write=10.0,
                    pool=5.0,
                ),
            ) as response:
                if response.status_code == 404:
                    raise ConfigError(
                        f"Ollama model {request.model!r} not found; "
                        f"run `ollama pull {request.model}`.",
                        code="OLLAMA_MODEL_MISSING",
                    )
                if response.status_code >= 500:
                    raise LLMTransientError(
                        f"Ollama returned HTTP {response.status_code} during chat.",
                        code=f"OLLAMA_HTTP_{response.status_code}",
                    )
                if response.status_code >= 400:
                    raise LLMError(
                        f"Ollama rejected chat request with HTTP {response.status_code}.",
                        code=f"OLLAMA_HTTP_{response.status_code}",
                    )

                line_iter: AsyncIterator[str] = response.aiter_lines()
                try:
                    while True:
                        rem = call_deadline.remaining()
                        if rem <= 0.0:
                            await response.aclose()
                            raise DeadlineExceededError(
                                f"LLM call cap exceeded for {request.unit_id}.",
                                code="DEADLINE_EXCEEDED",
                            )
                        step_budget = (
                            self._timeouts.llm_stall_sec
                            if got_first_token
                            else self._timeouts.llm_ttft_max_sec
                        )
                        try:
                            raw_line = await asyncio.wait_for(
                                line_iter.__anext__(),
                                timeout=min(rem, step_budget),
                            )
                        except StopAsyncIteration:
                            break
                        except TimeoutError as exc:
                            await response.aclose()
                            if call_deadline.is_expired():
                                raise DeadlineExceededError(
                                    f"LLM total deadline expired for {request.unit_id}.",
                                    code="DEADLINE_EXCEEDED",
                                ) from exc
                            if got_first_token:
                                raise LLMTimeoutError(
                                    f"Ollama stream stalled > {self._timeouts.llm_stall_sec}s.",
                                    code="LLM_STALL_TIMEOUT",
                                ) from exc
                            raise LLMTimeoutError(
                                f"Ollama TTFT exceeded {self._timeouts.llm_ttft_max_sec}s.",
                                code="LLM_TTFT_TIMEOUT",
                            ) from exc
                        except asyncio.CancelledError:
                            await response.aclose()
                            raise

                        if not raw_line.strip():
                            continue
                        try:
                            frame = json.loads(raw_line)
                        except json.JSONDecodeError as exc:
                            await response.aclose()
                            raise LLMResponseFormatError(
                                f"Malformed NDJSON frame from Ollama: {exc}",
                                code="OLLAMA_MALFORMED_STREAM",
                            ) from exc

                        if frame.get("error"):
                            await response.aclose()
                            err_text = str(frame["error"])
                            if "not found" in err_text.lower():
                                raise ConfigError(err_text, code="OLLAMA_MODEL_MISSING")
                            raise LLMError(err_text, code="OLLAMA_STREAM_ERROR")

                        msg = frame.get("message")
                        token_piece = ""
                        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                            token_piece = msg["content"]
                        elif isinstance(frame.get("response"), str):
                            token_piece = frame["response"]

                        if token_piece:
                            got_first_token = True
                            chunks.append(token_piece)

                        if frame.get("done"):
                            total_duration_ns = int(frame.get("total_duration") or 0)
                            load_duration_ns = int(frame.get("load_duration") or 0)
                            prompt_eval_count = int(frame.get("prompt_eval_count") or 0)
                            prompt_eval_duration_ns = int(frame.get("prompt_eval_duration") or 0)
                            eval_count = int(frame.get("eval_count") or 0)
                            eval_duration_ns = int(frame.get("eval_duration") or 0)
                            raw_reason = frame.get("done_reason")
                            done_reason = str(raw_reason) if raw_reason is not None else "stop"
                            break
                finally:
                    await response.aclose()
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                f"Ollama connection/read timed out for {request.unit_id}.",
                code="OLLAMA_TIMEOUT",
            ) from exc
        except httpx.TransportError as exc:
            raise LLMTransientError(
                f"Ollama connection lost for {request.unit_id}: {exc}",
                code="OLLAMA_CONNECTION_LOST",
                retryable=True,
            ) from exc

        wall_sec = max(0.0, time.monotonic() - started_mono)
        raw_text = "".join(chunks)
        truncated = done_reason == "length" or (
            prompt_eval_count > 0 and prompt_eval_count >= (request.num_ctx - request.num_predict)
        )
        return LLMResult(
            unit_id=request.unit_id,
            model=request.model,
            raw_text=raw_text,
            total_duration_ns=total_duration_ns,
            load_duration_ns=load_duration_ns,
            prompt_eval_count=prompt_eval_count,
            prompt_eval_duration_ns=prompt_eval_duration_ns,
            eval_count=eval_count,
            eval_duration_ns=eval_duration_ns,
            done_reason=done_reason,
            wall_clock_sec=wall_sec,
            truncated=truncated,
        )

    async def repair_json(
        self,
        request: LLMRequest,
        *,
        malformed_text: str,
        error_hint: str,
        deadline: Deadline | None = None,
    ) -> LLMResult:
        """Perform one bounded JSON syntax repair call without modifying semantics."""
        clipped_raw = malformed_text[:2000]
        sys_prompt = (
            "You repair malformed JSON into valid JSON matching the requested schema. "
            "Do not invent findings, files, lines, or evidence. Return only JSON."
        )
        user_prompt = (
            f"Validation error: {error_hint[:300]}\n"
            f"Malformed JSON:\n{clipped_raw}\n"
            'Return repaired JSON matching the schema or {"findings": []} if unrecoverable.'
        )
        est_tokens = min(
            request.num_ctx - 151,
            max(1, estimate_tokens(sys_prompt) + estimate_tokens(user_prompt)),
        )
        repair_req = LLMRequest(
            unit_id=f"{request.unit_id}:repair",
            arm=request.arm,
            model=request.model,
            prompt_version=f"{request.prompt_version}:repair",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
            json_schema=request.json_schema,
            num_ctx=request.num_ctx,
            num_predict=min(150, request.num_predict),
            num_thread=request.num_thread,
            temperature=0.0,
            seed=request.seed,
            keep_alive=request.keep_alive,
            estimated_prompt_tokens=est_tokens,
        )
        res = await self.generate(repair_req, deadline=deadline)
        return res.model_copy(update={"repaired_json": True})

    async def unload_model(self, model: str, *, deadline: Deadline | None = None) -> None:
        """Ask Ollama to unload `model` immediately by setting keep_alive=0."""
        active_deadline = self._effective_deadline(deadline)
        if active_deadline.is_expired():
            return
        timeout_sec = min(self._timeouts.llm_connect_sec, max(0.05, active_deadline.remaining()))
        with contextlib.suppress(httpx.HTTPError):
            await self._client.post(
                "/api/generate",
                json={"model": model, "keep_alive": 0},
                timeout=timeout_sec,
            )
