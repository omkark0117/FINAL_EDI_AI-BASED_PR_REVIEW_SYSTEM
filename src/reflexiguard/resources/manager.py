"""psutil-backed resource telemetry, AIMD throttling, and admission control."""

from __future__ import annotations

import asyncio
import contextlib
import os
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import psutil

from reflexiguard.config.settings import ResourceSettings
from reflexiguard.core.models import AdmissionDecision

TaskClass = Literal["essential", "hard_rule", "scanner", "llm", "optional", "background"]


@dataclass(frozen=True)
class SystemSample:
    """Single point-in-time host and process resource telemetry snapshot."""

    ts: float
    available_ram_gib: float
    total_ram_gib: float
    swap_used_gib: float
    swap_percent: float
    cpu_percent: float
    app_rss_mib: float
    ollama_rss_mib: float
    active_scanners: int = 0
    llm_active: bool = False
    queue_depth: int = 0


@dataclass(frozen=True)
class AdmissionResult:
    """Result of evaluating whether a task may execute under current resources."""

    decision: AdmissionDecision
    reason: str
    available_ram_gib: float
    cpu_high_sustained: bool
    recommended_scanners: int


def _read_psutil_sample(
    *,
    clock: Callable[[], float],
    active_scanners: int,
    llm_active: bool,
    queue_depth: int,
) -> SystemSample:
    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()
    cpu_pct = float(psutil.cpu_percent(interval=None))
    pid = os.getpid()
    app_rss = 0
    ollama_rss = 0
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            info = proc.info
            mem = info.get("memory_info")
            if mem is None:
                continue
            rss = int(mem.rss)
            if info.get("pid") == pid:
                app_rss = rss
            name = (info.get("name") or "").lower()
            if "ollama" in name or "llama" in name:
                ollama_rss += rss
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return SystemSample(
        ts=clock(),
        available_ram_gib=round(vm.available / (1024**3), 4),
        total_ram_gib=round(vm.total / (1024**3), 4),
        swap_used_gib=round(sm.used / (1024**3), 4),
        swap_percent=float(sm.percent),
        cpu_percent=cpu_pct,
        app_rss_mib=round(app_rss / (1024**2), 2),
        ollama_rss_mib=round(ollama_rss / (1024**2), 2),
        active_scanners=active_scanners,
        llm_active=llm_active,
        queue_depth=queue_depth,
    )


class ResourceManager:
    """Monitors CPU/RAM/swap/RSS into a ring buffer and gates task admission."""

    def __init__(
        self,
        settings: ResourceSettings | None = None,
        *,
        sampler: Callable[[], SystemSample] | None = None,
        clock: Callable[[], float] = time.monotonic,
        ring_size: int = 60,
        stable_window_samples: int = 3,
    ) -> None:
        self.settings = settings or ResourceSettings()
        self._sampler = sampler
        self._clock = clock
        self._ring: deque[SystemSample] = deque(maxlen=ring_size)
        self._stable_window_samples = stable_window_samples
        self._lock = threading.Lock()

        self._active_scanners = 0
        self._llm_active = False
        self._queue_depth = 0

        self._scanner_limit = self.settings.scanner_max_workers
        self._healthy_streak = 0
        self._cpu_high_since: float | None = None
        self._sampler_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        if sampler is None:
            # Prime psutil's non-blocking CPU delta baseline without affecting injected samplers.
            psutil.cpu_percent(interval=None)

    def set_activity(
        self,
        *,
        active_scanners: int | None = None,
        llm_active: bool | None = None,
        queue_depth: int | None = None,
    ) -> None:
        """Update live worker/queue counters recorded in subsequent samples."""
        with self._lock:
            if active_scanners is not None:
                self._active_scanners = max(0, active_scanners)
            if llm_active is not None:
                self._llm_active = llm_active
            if queue_depth is not None:
                self._queue_depth = max(0, queue_depth)

    def sample_once(self) -> SystemSample:
        """Collect one resource sample, update AIMD/CPU state, and append to ring buffer."""
        with self._lock:
            act_sc = self._active_scanners
            llm_act = self._llm_active
            q_depth = self._queue_depth

        sample = (
            self._sampler()
            if self._sampler is not None
            else _read_psutil_sample(
                clock=self._clock,
                active_scanners=act_sc,
                llm_active=llm_act,
                queue_depth=q_depth,
            )
        )

        with self._lock:
            self._ring.append(sample)
            if sample.cpu_percent >= self.settings.cpu_high_percent:
                if self._cpu_high_since is None:
                    self._cpu_high_since = sample.ts
            else:
                self._cpu_high_since = None

            cpu_sustained = self._is_cpu_high_sustained_locked(sample.ts)
            under_pressure = sample.available_ram_gib < self.settings.ram_low_gib or cpu_sustained
            if under_pressure:
                self._scanner_limit = max(1, self._scanner_limit // 2)
                self._healthy_streak = 0
            else:
                self._healthy_streak += 1
                if self._healthy_streak >= self._stable_window_samples:
                    self._scanner_limit = min(
                        self.settings.scanner_max_workers, self._scanner_limit + 1
                    )
                    self._healthy_streak = 0
        return sample

    def _is_cpu_high_sustained_locked(self, now_ts: float) -> bool:
        if self._cpu_high_since is None:
            return False
        return (now_ts - self._cpu_high_since) >= self.settings.cpu_high_duration_sec

    def history(self) -> tuple[SystemSample, ...]:
        """Return a snapshot of the ring buffer (oldest to newest)."""
        with self._lock:
            return tuple(self._ring)

    def latest(self) -> SystemSample:
        """Return latest sample, taking one immediately if the buffer is empty."""
        with self._lock:
            if self._ring:
                return self._ring[-1]
        return self.sample_once()

    def recommended_scanner_workers(self) -> int:
        """Return AIMD scanner concurrency, clamped during local LLM generation."""
        sample = self.latest()
        with self._lock:
            limit = self._scanner_limit
            if self._llm_active or sample.llm_active:
                limit = min(limit, self.settings.scanner_workers_during_llm)
            return max(1, limit)

    def should_unload_ollama(self) -> bool:
        """Return True if Ollama runner RSS or free RAM warrants unloading after run."""
        sample = self.latest()
        return (
            sample.ollama_rss_mib >= self.settings.ollama_rss_soft_cap_mib
            or sample.available_ram_gib < self.settings.ram_low_gib
        )

    def admission(
        self,
        task_class: TaskClass,
        est_memory_gib: float = 0.0,
        *,
        model_resident: bool = False,
    ) -> AdmissionResult:
        """Evaluate ``ALLOW | DEFER | DENY`` for a task under current memory/CPU state."""
        sample = self.latest()
        with self._lock:
            cpu_sustained = self._is_cpu_high_sustained_locked(sample.ts)
            rec_scanners = self._scanner_limit
            if self._llm_active or sample.llm_active:
                rec_scanners = min(rec_scanners, self.settings.scanner_workers_during_llm)
            rec_scanners = max(1, rec_scanners)

        avail = sample.available_ram_gib
        critical = self.settings.ram_critical_gib
        low = self.settings.ram_low_gib
        headroom = self.settings.llm_admission_headroom_gib

        if task_class in {"optional", "background"}:
            if avail < critical:
                return AdmissionResult(
                    AdmissionDecision.DENY,
                    "RAM_CRITICAL",
                    avail,
                    cpu_sustained,
                    rec_scanners,
                )
            if avail < low or cpu_sustained:
                return AdmissionResult(
                    AdmissionDecision.DEFER,
                    "RAM_LOW_OR_CPU_HIGH",
                    avail,
                    cpu_sustained,
                    rec_scanners,
                )
            return AdmissionResult(
                AdmissionDecision.ALLOW, "OK", avail, cpu_sustained, rec_scanners
            )

        if task_class == "llm":
            if avail < critical:
                return AdmissionResult(
                    AdmissionDecision.DENY,
                    "RAM_CRITICAL_FOR_LLM",
                    avail,
                    cpu_sustained,
                    rec_scanners,
                )
            required = (
                (critical + 0.25) if model_resident else (max(0.0, est_memory_gib) + headroom)
            )
            if avail < required:
                return AdmissionResult(
                    AdmissionDecision.DENY,
                    f"RAM_INSUFFICIENT_FOR_LLM(avail={avail:.2f}<req={required:.2f})",
                    avail,
                    cpu_sustained,
                    rec_scanners,
                )
            if cpu_sustained:
                return AdmissionResult(
                    AdmissionDecision.DEFER,
                    "CPU_HIGH_SUSTAINED",
                    avail,
                    cpu_sustained,
                    rec_scanners,
                )
            return AdmissionResult(
                AdmissionDecision.ALLOW, "OK", avail, cpu_sustained, rec_scanners
            )

        # Essential, hard_rule, and deterministic scanners remain allowed (AIMD throttles count)
        if avail < critical and task_class == "scanner":
            return AdmissionResult(
                AdmissionDecision.ALLOW,
                "ESSENTIAL_SCANNER_THROTTLED",
                avail,
                cpu_sustained,
                1,
            )
        return AdmissionResult(AdmissionDecision.ALLOW, "OK", avail, cpu_sustained, rec_scanners)

    async def start_sampling(self) -> None:
        """Start periodic background sampling into the ring buffer."""
        if self._sampler_task is not None and not self._sampler_task.done():
            return
        self._stop_event = asyncio.Event()
        stop_ev = self._stop_event

        async def _loop() -> None:
            while not stop_ev.is_set():
                self.sample_once()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        stop_ev.wait(), timeout=self.settings.sample_interval_sec
                    )

        self._sampler_task = asyncio.create_task(_loop())

    async def stop_sampling(self) -> None:
        """Stop periodic background sampling cleanly."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._sampler_task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._sampler_task
            self._sampler_task = None

    def summary(self) -> dict[str, Any]:
        """Return compact summary statistics from the ring buffer."""
        samples = self.history()
        if not samples:
            samples = (self.sample_once(),)
        return {
            "samples": len(samples),
            "available_ram_min_gib": min(s.available_ram_gib for s in samples),
            "available_ram_latest_gib": samples[-1].available_ram_gib,
            "cpu_percent_max": max(s.cpu_percent for s in samples),
            "app_rss_peak_mib": max(s.app_rss_mib for s in samples),
            "ollama_rss_peak_mib": max(s.ollama_rss_mib for s in samples),
            "recommended_scanners": self.recommended_scanner_workers(),
        }
