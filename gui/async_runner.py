"""Runs coroutines on an event loop in a background thread, so the Tk thread never blocks."""

lazy import asyncio
lazy import concurrent.futures
lazy import threading
lazy from collections.abc import Coroutine
lazy from typing import Any


class BackgroundAsyncRunner:
    """Starts its thread on the first submit, so the app opens without loading asyncio."""

    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closed = False
        self._thread = threading.Thread(target=self._run, name="virusprobe-async", daemon=True)

    def _run(self) -> None:
        # On exit, Runner cancels leftover tasks and shuts down the loop cleanly.
        with asyncio.Runner() as runner:
            self._loop = runner.get_loop()
            self._ready.set()
            self._loop.run_forever()

    def submit(self, coro: Coroutine[Any, Any, Any]) -> concurrent.futures.Future[Any]:
        if self._closed:
            raise RuntimeError("Background async runner is not available")
        if self._loop is None:
            self._thread.start()
            self._ready.wait()
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def close(self) -> None:
        self._closed = True
        if self._loop is None:
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop = None
