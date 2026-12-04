"""Monotonic deadline propagation and budget enforcement for ReflexiGuard V2."""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Callable, Coroutine
from typing import TypeVar

from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.errors import DeadlineExceededError

T = TypeVar("T")


class Deadline:
    """Monotonic clock deadline passed across every stage and I/O call.

    A child deadline created via :meth:`child` never outlives its parent.
    """

    def __init__(
        self,
        *,
        budget_sec: float,
        clock: Callable[[], float] = time.monotonic,
        started_at: float | None = None,
        deadline_at: float | None = None,
    ) -> None:
        if budget_sec < 0.0:
            raise ValueError("budget_sec must be >= 0.0.")
        self._clock = clock
        now = clock() if started_at is None else started_at
        self.started_at = now
        self.budget_sec = budget_sec
        self.deadline_at = (now + budget_sec) if deadline_at is None else deadline_at

    @classmethod
    def start(
        cls,
        budget_sec: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> Deadline:
        """Create and start a root deadline from ``budget_sec``."""
        return cls(budget_sec=budget_sec, clock=clock)

    @classmethod
    def from_arm(
        cls,
        profile: TimeoutProfile,
        arm: str,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> Deadline:
        """Create a root deadline sized for a given review arm."""
        return cls(budget_sec=profile.review_deadline_for_arm(arm), clock=clock)

    def elapsed(self) -> float:
        """Return non-negative elapsed seconds since this deadline started."""
        return max(0.0, self._clock() - self.started_at)

    def remaining(self) -> float:
        """Return remaining seconds before expiration (clamped at 0.0)."""
        return max(0.0, self.deadline_at - self._clock())

    def is_expired(self) -> bool:
        """Return True if the deadline has expired."""
        return self.remaining() <= 0.0

    def has_useful_budget(self, min_useful_sec: float) -> bool:
        """Return True if at least ``min_useful_sec`` remains (and > 0)."""
        if min_useful_sec < 0.0:
            raise ValueError("min_useful_sec must be >= 0.0.")
        rem = self.remaining()
        return rem > 0.0 and rem >= min_useful_sec

    def check(self, context: str = "") -> float:
        """Raise ``DeadlineExceededError`` if expired, else return remaining seconds."""
        rem = self.remaining()
        if rem <= 0.0:
            suffix = f" ({context})" if context else ""
            raise DeadlineExceededError(f"Review deadline exceeded{suffix}.")
        return rem

    def child(self, budget_sec: float) -> Deadline:
        """Create a child deadline bounded by ``min(parent.remaining(), budget_sec)``."""
        if budget_sec < 0.0:
            raise ValueError("child budget_sec must be >= 0.0.")
        now = self._clock()
        clamped_deadline = min(self.deadline_at, now + budget_sec)
        effective_budget = max(0.0, clamped_deadline - now)
        return Deadline(
            budget_sec=effective_budget,
            clock=self._clock,
            started_at=now,
            deadline_at=clamped_deadline,
        )

    def child_if_useful(
        self,
        budget_sec: float,
        *,
        min_useful_sec: float,
    ) -> Deadline | None:
        """Return a child deadline only if ``min_useful_sec`` remains, else ``None``."""
        if not self.has_useful_budget(min_useful_sec):
            return None
        return self.child(budget_sec)


async def run_with_deadline(
    coro: Coroutine[object, object, T],
    deadline: Deadline,
    *,
    context: str = "",
) -> T:
    """Await ``coro`` bounded strictly by ``deadline.remaining()``.

    Closes ``coro`` safely if it has not started yet and the deadline has
    already expired, preventing ``RuntimeWarning: coroutine was never awaited``.
    """
    try:
        rem = deadline.check(context)
    except BaseException:
        if inspect.iscoroutine(coro) and inspect.getcoroutinestate(coro) == inspect.CORO_CREATED:
            coro.close()
        raise
    try:
        return await asyncio.wait_for(coro, timeout=rem)
    except TimeoutError as exc:
        suffix = f" ({context})" if context else ""
        raise DeadlineExceededError(f"Operation exceeded deadline{suffix}.") from exc
