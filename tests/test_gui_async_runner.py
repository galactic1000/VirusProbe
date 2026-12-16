import asyncio

import pytest

from gui.async_runner import BackgroundAsyncRunner


@pytest.fixture
def runner():
    r = BackgroundAsyncRunner()
    yield r
    r.close()


# -- submit ----------------------------------------------------------------------


def test_thread_starts_on_first_submit(runner) -> None:
    async def _coro():
        return 1

    assert not runner._thread.is_alive()
    runner.submit(_coro()).result(timeout=2)
    assert runner._thread.is_alive()


def test_submit_propagates_exception(runner) -> None:
    async def _coro():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        runner.submit(_coro()).result(timeout=2)


def test_submit_runs_concurrently(runner) -> None:
    """The first coroutine waits on an event that only a second one sets."""
    event = asyncio.Event()

    async def _set_event():
        event.set()

    async def _submit_second_and_wait():
        runner.submit(_set_event())
        await asyncio.wait_for(event.wait(), timeout=1)
        return "done"

    result = runner.submit(_submit_second_and_wait()).result(timeout=2)
    assert result == "done"


# -- close -----------------------------------------------------------------------


def test_close_stops_the_thread_and_can_be_repeated(runner) -> None:
    async def _coro():
        return 1

    runner.submit(_coro()).result(timeout=2)
    thread = runner._thread
    runner.close()
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert runner._loop is None
    runner.close()  # a second close does nothing


def test_submit_after_close_raises() -> None:
    r = BackgroundAsyncRunner()
    r.close()

    async def _coro():
        return 1

    coro = _coro()
    with pytest.raises(RuntimeError, match="not available"):
        r.submit(coro)
    coro.close()


def test_close_cancels_pending_tasks() -> None:
    r = BackgroundAsyncRunner()
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def _long_running():
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    r.submit(_long_running())
    r.submit(_wait_for_event(started)).result(timeout=2)
    r.close()
    assert cancelled.is_set()


async def _wait_for_event(ev: asyncio.Event) -> None:
    await asyncio.wait_for(ev.wait(), timeout=2)
