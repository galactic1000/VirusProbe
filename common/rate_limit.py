"""Shared rate limiting and cancellable waiting for VirusTotal requests."""

import asyncio
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable

import vt

from .api_errors import QUOTA_EXCEEDED_ERROR_CODE

_CANCEL_CHECK_INTERVAL = 0.25  # seconds between cancel checks while waiting
QUOTA_RETRY_DELAY = 60.0  # VirusTotal's per-minute quota frees up within a minute


class ScanCancelledError(Exception):
    """The user cancelled while this item was still in progress."""


def is_cancelled(cancel_event: threading.Event | None) -> bool:
    return cancel_event is not None and cancel_event.is_set()


def check_cancel(cancel_event: threading.Event | None) -> None:
    if is_cancelled(cancel_event):
        raise ScanCancelledError()


async def sleep_with_cancel_async(seconds: float, cancel_event: threading.Event | None = None) -> None:
    end = time.monotonic() + max(0.0, seconds)
    while (remaining := end - time.monotonic()) > 0:
        check_cancel(cancel_event)
        await asyncio.sleep(min(_CANCEL_CHECK_INTERVAL, remaining))
    check_cancel(cancel_event)


class AsyncRateLimiter:

    def __init__(self, max_calls: int, period: float = 60.0) -> None:
        self._max_calls = max_calls
        self._period = period
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self, cancel_event: threading.Event | None = None) -> None:
        """Wait for a free slot. Raises ScanCancelledError if the user cancels meanwhile,
        so a cancelled scan neither hangs for up to a minute nor spends more quota."""
        check_cancel(cancel_event)
        if self._max_calls <= 0:
            return
        while True:
            async with self._lock:
                now = time.monotonic()
                while self._timestamps and now - self._timestamps[0] >= self._period:
                    self._timestamps.popleft()
                if len(self._timestamps) < self._max_calls:
                    self._timestamps.append(now)
                    return
                wait = self._timestamps[0] + self._period - now
            await sleep_with_cancel_async(wait, cancel_event)

    async def request[T](self, call: Callable[[], Awaitable[T]], cancel_event: threading.Event | None = None) -> T:
        """Wait for a slot, then make the call.

        VirusTotal answers QuotaExceededError both for its per-minute limit (e.g. when
        another app uses the same key) and for the daily one. Wait a minute and try once
        more; a second refusal is raised and stops the batch.
        """
        await self.acquire(cancel_event)
        try:
            return await call()
        except vt.APIError as exc:
            if exc.code != QUOTA_EXCEEDED_ERROR_CODE:
                raise
        await sleep_with_cancel_async(QUOTA_RETRY_DELAY, cancel_event)
        await self.acquire(cancel_event)
        return await call()
