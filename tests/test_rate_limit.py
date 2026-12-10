import threading
import time

import pytest

from common import rate_limit
from common.rate_limit import AsyncRateLimiter


async def test_allows_max_calls_immediately() -> None:
    limiter = AsyncRateLimiter(max_calls=3, period=60.0)
    start = time.monotonic()
    for _ in range(3):
        await limiter.acquire()
    elapsed = time.monotonic() - start
    assert elapsed < 0.1


async def test_blocks_on_overflow() -> None:
    limiter = AsyncRateLimiter(max_calls=2, period=0.2)
    await limiter.acquire()
    await limiter.acquire()
    start = time.monotonic()
    await limiter.acquire()
    elapsed = time.monotonic() - start
    assert elapsed >= 0.15


async def test_disabled_when_zero() -> None:
    limiter = AsyncRateLimiter(max_calls=0)
    start = time.monotonic()
    for _ in range(20):
        await limiter.acquire()
    elapsed = time.monotonic() - start
    assert elapsed < 0.1


async def test_cancel_stops_a_wait_for_a_free_slot() -> None:
    limiter = AsyncRateLimiter(max_calls=1, period=60.0)
    await limiter.acquire()
    cancel = threading.Event()
    threading.Timer(0.1, cancel.set).start()
    start = time.monotonic()
    with pytest.raises(rate_limit.ScanCancelledError):
        await limiter.acquire(cancel)
    assert time.monotonic() - start < 1


async def test_request_retries_once_after_the_per_minute_quota() -> None:
    import vt

    calls = []

    async def call():
        calls.append(1)
        if len(calls) == 1:
            raise vt.APIError("QuotaExceededError", "per-minute quota")
        return "ok"

    assert await AsyncRateLimiter(max_calls=0).request(call) == "ok"
    assert len(calls) == 2


async def test_request_gives_up_when_the_quota_stays_used_up() -> None:
    import pytest
    import vt

    calls = []

    async def call():
        calls.append(1)
        raise vt.APIError("QuotaExceededError", "daily quota")

    with pytest.raises(vt.APIError):
        await AsyncRateLimiter(max_calls=0).request(call)
    assert len(calls) == 2


async def test_sleep_without_cancel_event() -> None:
    await rate_limit.sleep_with_cancel_async(0)


async def test_sleep_raises_when_cancelled() -> None:
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(rate_limit.ScanCancelledError):
        await rate_limit.sleep_with_cancel_async(5, cancel)
