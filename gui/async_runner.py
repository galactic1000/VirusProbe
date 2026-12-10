"""Runs coroutines on an event loop in a background thread, so the Tk thread never blocks."""

import asyncio
import concurrent.futures
import threading
from collections.abc import Coroutine
from typing import Any


class BackgroundAsyncRunner:
    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(target=self._run, name="virusprobe-async", daemon=True)
        self._thread.start()
        self._ready.wait()

    def _run(self) -> None:
        # On exit, Runner cancels leftover tasks and shuts down async generators and the
        # default executor (used by asyncio.to_thread) before closing the loop.
        with asyncio.Runner() as runner:
            self._loop = runner.get_loop()
            self._ready.set()
            self._loop.run_forever()

    def submit(self, coro: Coroutine[Any, Any, Any]) -> concurrent.futures.Future[Any]:
        if self._loop is None:
            raise RuntimeError("Background async runner is not available")
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def close(self) -> None:
        if self._loop is None:
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop = None
