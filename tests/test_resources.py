"""Phase 2 synthetic memory-pressure, AIMD, and priority scheduler tests."""

from __future__ import annotations

import asyncio

import pytest

from reflexiguard.config.settings import ResourceSettings
from reflexiguard.core.errors import ResourceAdmissionError
from reflexiguard.core.models import AdmissionDecision
from reflexiguard.resources.manager import ResourceManager, SystemSample
from reflexiguard.resources.scheduler import PriorityTaskScheduler, TaskPriority


class _FakeClock:
    def __init__(self, t: float = 0.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += dt


@pytest.mark.unit
def test_resource_manager_synthetic_memory_pressure_and_aimd() -> None:
    clock = _FakeClock(0.0)
    samples = [
        SystemSample(0.0, 3.80, 15.69, 0.5, 10.0, 25.0, 120.0, 0.0),
        # Drop below ram_low (1.50 GiB) -> AIMD halves 2 -> 1
        SystemSample(2.0, 1.30, 15.69, 1.2, 25.0, 40.0, 130.0, 2200.0),
        # Drop below ram_critical (0.95 GiB)
        SystemSample(4.0, 0.80, 15.69, 2.0, 40.0, 50.0, 130.0, 3300.0),
        # Recover for 3 healthy samples -> AIMD steps 1 -> 2
        SystemSample(6.0, 2.90, 15.69, 0.5, 10.0, 30.0, 120.0, 0.0),
        SystemSample(8.0, 3.10, 15.69, 0.5, 10.0, 25.0, 120.0, 0.0),
        SystemSample(10.0, 3.20, 15.69, 0.5, 10.0, 20.0, 120.0, 0.0),
    ]
    idx = {"i": 0}

    def _sampler() -> SystemSample:
        s = samples[idx["i"]]
        idx["i"] = min(idx["i"] + 1, len(samples) - 1)
        return s

    rm = ResourceManager(ResourceSettings(), sampler=_sampler, clock=clock, stable_window_samples=3)

    # Healthy idle (3.80 GiB): 3b (2.15+0.50=2.65) allowed, 7b (4.80+0.50=5.30) denied
    rm.sample_once()
    assert rm.recommended_scanner_workers() == 2
    assert rm.admission("llm", est_memory_gib=2.15).decision is AdmissionDecision.ALLOW
    assert rm.admission("llm", est_memory_gib=4.80).decision is AdmissionDecision.DENY

    # Low RAM (1.30 GiB): scanners drop to 1, unloaded denied, resident allowed
    rm.sample_once()
    assert rm.recommended_scanner_workers() == 1
    assert rm.should_unload_ollama() is True
    assert (
        rm.admission("llm", est_memory_gib=2.15, model_resident=False).decision
        is AdmissionDecision.DENY
    )
    assert (
        rm.admission("llm", est_memory_gib=2.15, model_resident=True).decision
        is AdmissionDecision.ALLOW
    )
    assert rm.admission("optional").decision is AdmissionDecision.DEFER

    # Critical RAM (0.80 GiB): even resident llm denied, essential scanner throttled to 1
    rm.sample_once()
    assert (
        rm.admission("llm", est_memory_gib=2.15, model_resident=True).decision
        is AdmissionDecision.DENY
    )
    assert rm.admission("optional").decision is AdmissionDecision.DENY
    scan_adm = rm.admission("scanner")
    assert scan_adm.decision is AdmissionDecision.ALLOW
    assert scan_adm.recommended_scanners == 1

    # 3 healthy samples restore scanner workers back to 2
    rm.sample_once()
    rm.sample_once()
    rm.sample_once()
    assert rm.recommended_scanner_workers() == 2
    assert rm.summary()["samples"] == 6


@pytest.mark.unit
def test_resource_manager_sustained_cpu_high() -> None:
    clock = _FakeClock(0.0)
    state = {"cpu": 92.0, "t": 0.0}

    def _sampler() -> SystemSample:
        return SystemSample(state["t"], 3.50, 15.69, 0.2, 5.0, state["cpu"], 100.0, 2100.0)

    rm = ResourceManager(ResourceSettings(), sampler=_sampler, clock=clock)
    rm.sample_once()
    # Transient spike (< 5.0s) does not defer LLM
    assert (
        rm.admission("llm", est_memory_gib=2.15, model_resident=True).decision
        is AdmissionDecision.ALLOW
    )

    state["t"] = 6.0
    rm.sample_once()
    assert (
        rm.admission("llm", est_memory_gib=2.15, model_resident=True).decision
        is AdmissionDecision.DEFER
    )

    # Clamped during LLM activity
    rm.set_activity(llm_active=True, active_scanners=1, queue_depth=2)
    assert rm.recommended_scanner_workers() == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_resource_manager_background_sampling_and_live_psutil() -> None:
    rm = ResourceManager(ResourceSettings(sample_interval_sec=0.5))
    sample = rm.sample_once()
    assert sample.total_ram_gib > 0.0
    await rm.start_sampling()
    await asyncio.sleep(0.05)
    await rm.stop_sampling()
    assert len(rm.history()) >= 1


@pytest.mark.unit
def test_scheduler_priority_aging_affinity_and_backpressure() -> None:
    clock = _FakeClock(0.0)
    sched = PriorityTaskScheduler(
        llm_slots=1, max_queue_size=4, aging_interval_sec=10.0, clock=clock
    )

    sched.enqueue("bg-old", priority=TaskPriority.BACKGROUND, est_cost_sec=5.0, model_affinity="m1")
    sched.enqueue("norm-slow", priority=TaskPriority.NORMAL, est_cost_sec=20.0, model_affinity="m2")
    sched.enqueue("norm-fast", priority=TaskPriority.NORMAL, est_cost_sec=4.0, model_affinity="m2")
    sched.enqueue("sec", priority=TaskPriority.HARD_RULE, est_cost_sec=10.0, model_affinity="m1")

    with pytest.raises(ResourceAdmissionError):
        sched.enqueue("overflow", priority=TaskPriority.NORMAL, est_cost_sec=1.0)

    # Hard rule runs first (sets active_model = "m1")
    first = sched.pop_next()
    assert first is not None and first.task_id == "sec"
    assert sched.active_model == "m1"

    # Test aging cleanly against a newly arrived NORMAL task at t=35
    sched2 = PriorityTaskScheduler(max_queue_size=4, aging_interval_sec=10.0, clock=clock)
    clock.t = 0.0
    sched2.enqueue("aged-bg", priority=TaskPriority.BACKGROUND, est_cost_sec=5.0)
    clock.t = 35.0
    sched2.enqueue("fresh-norm", priority=TaskPriority.NORMAL, est_cost_sec=1.0)
    popped = sched2.pop_next()
    assert popped is not None and popped.task_id == "aged-bg"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_scheduler_llm_slot_and_singleflight() -> None:
    sched = PriorityTaskScheduler(llm_slots=1, max_queue_size=4)
    active = {"n": 0, "max": 0}

    async def llm_job(i: int) -> int:
        active["n"] += 1
        active["max"] = max(active["max"], active["n"])
        await asyncio.sleep(0.02)
        active["n"] -= 1
        return i

    results = await asyncio.gather(
        *[
            sched.run_llm_slot(lambda i=idx: llm_job(i), model="qwen2.5-coder:3b")
            for idx in range(3)
        ]
    )
    assert results == [0, 1, 2]
    assert active["max"] == 1

    calls = {"count": 0}

    async def expensive() -> str:
        calls["count"] += 1
        await asyncio.sleep(0.03)
        return "shared-result"

    sf_res = await asyncio.gather(
        *[sched.run_singleflight("same-key", expensive) for _ in range(5)]
    )
    assert sf_res == ["shared-result"] * 5
    assert calls["count"] == 1

    async def boom() -> str:
        await asyncio.sleep(0.01)
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await sched.run_singleflight("err-key", boom)


@pytest.mark.unit
def test_resource_manager_cpu_baseline_priming(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[float | None] = []
    readings = iter([0.0, 42.5])

    def _fake_cpu_percent(interval: float | None = None) -> float:
        calls.append(interval)
        return next(readings)

    monkeypatch.setattr("reflexiguard.resources.manager.psutil.cpu_percent", _fake_cpu_percent)

    # Injected sampler must not trigger psutil baseline priming
    injected_calls = {"n": 0}

    def _injected() -> SystemSample:
        injected_calls["n"] += 1
        return SystemSample(1.0, 3.5, 15.69, 0.2, 5.0, 12.0, 100.0, 0.0)

    rm_mock = ResourceManager(ResourceSettings(), sampler=_injected)
    assert calls == []
    assert injected_calls["n"] == 0
    assert rm_mock.sample_once().cpu_percent == 12.0

    # Real psutil path primes baseline at __init__, so first sample_once gets the delta (42.5)
    rm_real = ResourceManager(ResourceSettings())
    assert calls == [None]
    first = rm_real.sample_once()
    assert calls == [None, None]
    assert first.cpu_percent == 42.5


@pytest.mark.unit
@pytest.mark.asyncio
async def test_scheduler_bounded_producer_consumer_owner_isolation_and_dedupe() -> None:
    sched = PriorityTaskScheduler(llm_slots=1, max_queue_size=4)
    consumed: list[str] = []
    depths: list[int] = []

    # Pre-seed an external owner task occupying 1 slot; must remain untouched by owner="run-a"
    sched.enqueue("ext-1", priority=TaskPriority.NORMAL, est_cost_sec=5.0, owner="external")

    producer_done = False

    async def _produce() -> None:
        nonlocal producer_done
        try:
            for i in range(12):
                pri = TaskPriority.HARD_RULE if i in (0, 1) else TaskPriority.NORMAL
                await sched.enqueue_or_wait(
                    f"unit-{i}",
                    priority=pri,
                    est_cost_sec=2.0,
                    owner="run-a",
                    wait_timeout_sec=2.0,
                )
                # Duplicate enqueue for same owner & task_id must not double-queue
                await sched.enqueue_or_wait(
                    f"unit-{i}",
                    priority=pri,
                    est_cost_sec=2.0,
                    owner="run-a",
                    wait_timeout_sec=2.0,
                )
                depths.append(sched.queue_depth())
        finally:
            producer_done = True
            sched.wake_waiters()

    prod_task = asyncio.create_task(_produce())
    while True:
        item = await sched.pop_next_wait(
            owner="run-a",
            producer_done=lambda: producer_done,
            timeout_sec=2.0,
        )
        if item is None:
            break
        consumed.append(item.task_id)
        await asyncio.sleep(0.002)

    await prod_task
    assert len(consumed) == 12
    assert len(set(consumed)) == 12
    assert consumed[:2] == ["unit-0", "unit-1"]
    assert sched.peak_queue_depth() <= 4
    assert all(d <= 4 for d in depths)
    assert sched.count_owner("external") == 1
    assert len(sched.remove_owner_tasks("external")) == 1
    assert sched.queue_depth() == 0
