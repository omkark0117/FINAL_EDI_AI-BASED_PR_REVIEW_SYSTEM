"""Priority queue scheduler with aging, model affinity, and singleflight."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections import deque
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
    owner: str | None = None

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
        self._peak_queue_depth = 0
        self._active_model: str | None = None
        self._in_flight: dict[str, asyncio.Future[Any]] = {}
        self._slot_waiters: deque[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = deque()
        self._work_waiters: deque[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = deque()

    @property
    def max_queue_size(self) -> int:
        return self._max_queue_size

    @property
    def active_model(self) -> str | None:
        return self._active_model

    @active_model.setter
    def active_model(self, model: str | None) -> None:
        self._active_model = model

    def queue_depth(self) -> int:
        return len(self._queue)

    def peak_queue_depth(self) -> int:
        """Return highest concurrent queue occupancy observed by this scheduler."""
        return self._peak_queue_depth

    def count_owner(self, owner: str) -> int:
        """Return queued task count matching ``owner``."""
        return sum(1 for item in self._queue if item.owner == owner)

    @staticmethod
    def _wake(waiters: deque[tuple[asyncio.AbstractEventLoop, asyncio.Event]]) -> None:
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        while waiters:
            loop, ev = waiters.popleft()
            if running_loop is loop:
                ev.set()
            elif not loop.is_closed():
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(ev.set)

    def wake_waiters(self) -> None:
        """Wake any async producer/consumer waiters checking queue or completion state."""
        self._wake(self._slot_waiters)
        self._wake(self._work_waiters)

    def enqueue(
        self,
        task_id: str,
        *,
        priority: TaskPriority,
        est_cost_sec: float,
        model_affinity: str | None = None,
        payload: Any = None,
        owner: str | None = None,
    ) -> ScheduledTask:
        """Enqueue a task or raise ``ResourceAdmissionError`` on full queue backpressure."""
        for existing in self._queue:
            if existing.task_id == task_id and existing.owner == owner:
                return existing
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
            owner=owner,
        )
        self._queue.append(item)
        self._peak_queue_depth = max(self._peak_queue_depth, len(self._queue))
        self._wake(self._work_waiters)
        return item

    async def enqueue_or_wait(
        self,
        task_id: str,
        *,
        priority: TaskPriority,
        est_cost_sec: float,
        model_affinity: str | None = None,
        payload: Any = None,
        owner: str | None = None,
        wait_timeout_sec: float | None = None,
    ) -> ScheduledTask:
        """Enqueue when capacity permits, waiting for slot release on backpressure."""
        loop = asyncio.get_running_loop()
        deadline_at = (
            None if wait_timeout_sec is None else (loop.time() + max(0.0, wait_timeout_sec))
        )
        while True:
            for existing in self._queue:
                if existing.task_id == task_id and existing.owner == owner:
                    return existing
            if len(self._queue) < self._max_queue_size:
                return self.enqueue(
                    task_id,
                    priority=priority,
                    est_cost_sec=est_cost_sec,
                    model_affinity=model_affinity,
                    payload=payload,
                    owner=owner,
                )

            remaining: float | None = None
            if deadline_at is not None:
                remaining = deadline_at - loop.time()
                if remaining <= 0.0:
                    raise ResourceAdmissionError(
                        f"Scheduler queue full ({self._max_queue_size}); backpressure applied."
                    )

            entry = (loop, asyncio.Event())
            self._slot_waiters.append(entry)
            try:
                if remaining is None:
                    await entry[1].wait()
                else:
                    try:
                        await asyncio.wait_for(entry[1].wait(), timeout=remaining)
                    except TimeoutError as exc:
                        raise ResourceAdmissionError(
                            f"Scheduler queue full ({self._max_queue_size}); backpressure applied."
                        ) from exc
            finally:
                with contextlib.suppress(ValueError):
                    self._slot_waiters.remove(entry)

    def pop_next(self, *, owner: str | None = None) -> ScheduledTask | None:
        """Pop the highest-priority task accounting for aging and model affinity."""
        candidates = (
            range(len(self._queue))
            if owner is None
            else [i for i, item in enumerate(self._queue) if item.owner == owner]
        )
        if not candidates:
            return None
        now = self._clock()
        best_idx = min(
            candidates,
            key=lambda i: self._queue[i].sort_key(
                now=now,
                aging_interval_sec=self._aging_interval_sec,
                active_model=self._active_model,
            ),
        )
        chosen = self._queue.pop(best_idx)
        if chosen.model_affinity is not None:
            self._active_model = chosen.model_affinity
        self._wake(self._slot_waiters)
        return chosen

    async def pop_next_wait(
        self,
        *,
        owner: str | None = None,
        producer_done: Callable[[], bool],
        timeout_sec: float | None = None,
    ) -> ScheduledTask | None:
        """Wait for and pop the next queued task until available, done, or timed out."""
        loop = asyncio.get_running_loop()
        deadline_at = None if timeout_sec is None else (loop.time() + max(0.0, timeout_sec))
        while True:
            task = self.pop_next(owner=owner)
            if task is not None:
                return task
            if producer_done():
                return None

            remaining: float | None = None
            if deadline_at is not None:
                remaining = deadline_at - loop.time()
                if remaining <= 0.0:
                    return None

            entry = (loop, asyncio.Event())
            self._work_waiters.append(entry)
            try:
                if remaining is None:
                    await entry[1].wait()
                else:
                    try:
                        await asyncio.wait_for(entry[1].wait(), timeout=remaining)
                    except TimeoutError:
                        return self.pop_next(owner=owner)
            finally:
                with contextlib.suppress(ValueError):
                    self._work_waiters.remove(entry)

    def remove_owner_tasks(self, owner: str) -> list[ScheduledTask]:
        """Remove and return any pending queued tasks belonging to ``owner``."""
        removed: list[ScheduledTask] = []
        kept: list[ScheduledTask] = []
        for item in self._queue:
            if item.owner == owner:
                removed.append(item)
            else:
                kept.append(item)
        if removed:
            self._queue = kept
            self.wake_waiters()
        return removed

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
