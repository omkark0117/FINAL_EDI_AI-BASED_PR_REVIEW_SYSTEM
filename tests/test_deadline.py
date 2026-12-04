"""Phase 2 fake-clock tests for monotonic Deadline enforcement."""

from __future__ import annotations

import asyncio
import inspect

import pytest

from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.deadline import Deadline, run_with_deadline
from reflexiguard.core.errors import DeadlineExceededError


class FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, sec: float) -> None:
        self.now += sec


@pytest.mark.unit
def test_deadline_elapsed_remaining_and_arm() -> None:
    clock = FakeClock(10.0)
    dl = Deadline.from_arm(TimeoutProfile(), "A2", clock=clock)
    assert dl.budget_sec == 180.0
    assert dl.elapsed() == 0.0
    assert dl.remaining() == 180.0
    assert not dl.is_expired()

    clock.advance(50.0)
    assert dl.elapsed() == 50.0
    assert dl.remaining() == 130.0
    assert dl.check("stage") == 130.0

    clock.advance(135.0)
    assert dl.remaining() == 0.0
    assert dl.is_expired()
    with pytest.raises(DeadlineExceededError):
        dl.check("stage")


@pytest.mark.unit
def test_deadline_child_clamps_to_parent_and_useful_budget() -> None:
    clock = FakeClock(0.0)
    parent = Deadline.start(30.0, clock=clock)
    clock.advance(20.0)

    # Child requesting 50s is clamped to parent's remaining 10s
    child = parent.child(50.0)
    assert child.remaining() == 10.0

    assert parent.child_if_useful(20.0, min_useful_sec=15.0) is None
    usable = parent.child_if_useful(20.0, min_useful_sec=10.0)
    assert usable is not None
    assert usable.remaining() == 10.0

    clock.advance(10.0)
    assert child.is_expired()
    assert parent.is_expired()


@pytest.mark.unit
def test_deadline_validation_errors() -> None:
    with pytest.raises(ValueError):
        Deadline.start(-1.0)
    dl = Deadline.start(10.0)
    with pytest.raises(ValueError):
        dl.child(-0.5)
    with pytest.raises(ValueError):
        dl.has_useful_budget(-1.0)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_run_with_deadline_success_and_timeout() -> None:
    async def fast() -> str:
        await asyncio.sleep(0.01)
        return "ok"

    async def slow() -> str:
        await asyncio.sleep(0.2)
        return "late"

    dl_ok = Deadline.start(1.0)
    assert await run_with_deadline(fast(), dl_ok, context="fast") == "ok"

    dl_short = Deadline.start(0.02)
    with pytest.raises(DeadlineExceededError):
        await run_with_deadline(slow(), dl_short, context="slow")

    clock = FakeClock(0.0)
    dl_expired = Deadline.start(5.0, clock=clock)
    clock.advance(6.0)
    coro = fast()
    with pytest.raises(DeadlineExceededError):
        await run_with_deadline(coro, dl_expired, context="expired")
    assert inspect.getcoroutinestate(coro) == inspect.CORO_CLOSED
