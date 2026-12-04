"""Priority queue scheduler with aging, model affinity, and singleflight."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, TypeVar

from reflexiguard.core.errors import ResourceAdmissionError

T = TypeVar("T")


class TaskPriority(IntEnum):
    """Scheduling classes ordered from highest to lowest priority."""

    HARD_RULE = 0
    HIGH_VOI = 1
    NORMAL = 2
    BACKGROUND = 3


@dataclass
class ScheduledTask:
    """Queued work item scored with aging and optional model affinity."""

    task_id: str
    priority: TaskPriority
    est_cost_sec: float
    enqueued_at: float
    seq: int
    model_affinity: str | None = None
    payload: Any = field(default=None)

    def sort_key(
        self,
        *,
        now: float,
        aging_interval_sec: float,
        active_model: str | None,
    ) -> tuple[float, int, float, int]:
        """Order by effective aged priority, model affinity match, shortest cost, FIFO."""
        age = max(0.0, now - self.enqueued_at)
        effective_priority = max(0.0, float(self.priority) - (age / max(1.0, aging_interval_sec)))
        affinity_penalty = 0 if (active_model and self.model_affinity == active_model) else 1
        return (round(effective_priority, 4), affinity_penalty, self.est_cost_sec, self.seq)


class PriorityTaskScheduler:
    """Bounded priority scheduler with aging, model affinity, LLM slot, and singleflight."""

    def __init__(
        self,
        *,
        llm_slots: int = 1,
        max_queue_size: int = 4,
        aging_interval_sec: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if llm_slots < 1 or max_queue_size < 1:
            raise ValueError("llm_slots and max_queue_size must be >= 1.")
        self._llm_semaphore = asyncio.Semaphore(llm_slots)
        self._max_queue_size = max_queue_size
        self._aging_interval_sec = aging_interval_sec
        self._clock = clock
        self._seq = 0
        self._queue: list[ScheduledTask] = []
        self._active_model: str | None = None
        self._in_flight: dict[str, asyncio.Future[Any]] = {}

    @property
    def active_model(self) -> str | None:
        return self._active_model

    @active_model.setter
    def active_model(self, model: str | None) -> None:
        self._active_model = model

    def queue_depth(self) -> int:
        return len(self._queue)

    def enqueue(
        self,
        task_id: str,
        *,
        priority: TaskPriority,
        est_cost_sec: float,
        model_affinity: str | None = None,
        payload: Any = None,
    ) -> ScheduledTask:
        """Enqueue a task or raise ``ResourceAdmissionError`` on full queue backpressure."""
        if len(self._queue) >= self._max_queue_size:
            raise ResourceAdmissionError(
                f"Scheduler queue full ({self._max_queue_size}); backpressure applied."
            )
        self._seq += 1
        item = ScheduledTask(
            task_id=task_id,
            priority=priority,
            est_cost_sec=max(0.0, est_cost_sec),
            enqueued_at=self._clock(),
            seq=self._seq,
            model_affinity=model_affinity,
            payload=payload,
        )
        self._queue.append(item)
        return item

    def pop_next(self) -> ScheduledTask | None:
        """Pop the highest-priority task accounting for aging and model affinity."""
        if not self._queue:
            return None
        now = self._clock()
        best_idx = min(
            range(len(self._queue)),
            key=lambda i: self._queue[i].sort_key(
                now=now,
                aging_interval_sec=self._aging_interval_sec,
                active_model=self._active_model,
            ),
        )
        chosen = self._queue.pop(best_idx)
        if chosen.model_affinity is not None:
            self._active_model = chosen.model_affinity
        return chosen

    async def run_llm_slot(
        self,
        coro_factory: Callable[[], Awaitable[T]],
        *,
        model: str | None = None,
    ) -> T:
        """Run an LLM coroutine under the bounded local LLM concurrency slot."""
        async with self._llm_semaphore:
            if model is not None:
                self._active_model = model
            return await coro_factory()

    async def run_singleflight(
        self,
        key: str,
        coro_factory: Callable[[], Awaitable[T]],
    ) -> T:
        """Deduplicate concurrent identical async work sharing ``key``."""
        existing = self._in_flight.get(key)
        if existing is not None:
            return await asyncio.shield(existing)  # type: ignore[no-any-return]

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        fut.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
        self._in_flight[key] = fut
        try:
            result = await coro_factory()
        except BaseException as exc:
            if not fut.done():
                fut.set_exception(exc)
            raise
        else:
            if not fut.done():
                fut.set_result(result)
            return result
        finally:
            self._in_flight.pop(key, None)
