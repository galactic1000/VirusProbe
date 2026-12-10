"""Concurrency helpers for the scanner."""

import asyncio
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from pathlib import Path

from .rate_limit import check_cancel


def _first_error(group: BaseExceptionGroup) -> BaseException:
    first = group.exceptions[0]
    return _first_error(first) if isinstance(first, BaseExceptionGroup) else first


@asynccontextmanager
async def task_group() -> AsyncIterator[asyncio.TaskGroup]:
    """A TaskGroup that re-raises the first underlying error.

    A plain TaskGroup wraps failures in an ExceptionGroup whose message is just
    "unhandled errors in a TaskGroup", which hides errors like a rejected API key.
    """
    try:
        async with asyncio.TaskGroup() as tg:
            yield tg
    except BaseExceptionGroup as group:
        raise _first_error(group) from None


async def run_bounded[T](items: Iterable[T], worker: Callable[[T], Awaitable[None]], limit: int) -> None:
    """Run `worker` over `items`, at most `limit` at a time.

    Uses a fixed pool of tasks pulling from one iterator rather than a task per item,
    so scanning a folder of 100k files doesn't create 100k tasks up front.
    """
    iterator = iter(items)

    async def drain() -> None:
        for item in iterator:
            await worker(item)

    async with task_group() as tg:
        for _ in range(limit):
            tg.create_task(drain())


def list_directory(
    path: str,
    recursive: bool,
    cancel_event: threading.Event | None = None,
    on_error: Callable[[OSError], None] | None = None,
) -> list[str]:
    """The files in a folder, sorted. If the folder itself can't be read, that raises. So does a
    subfolder that can't be read, unless on_error is given: then it gets the error and the rest
    of the tree is still listed."""
    root = Path(path)
    if not root.is_dir():
        raise NotADirectoryError(f"'{path}' does not exist or is not a directory")
    if not recursive:
        return sorted(str(entry) for entry in root.iterdir() if entry.is_file())

    def unreadable(exc: OSError) -> None:
        if on_error is None or exc.filename is None or Path(exc.filename) == root:
            raise exc
        on_error(exc)

    # Path.walk doesn't descend into symlinked folders or NTFS junctions (rglob follows
    # junctions), so a link back up the tree can't repeat files and one elsewhere can't
    # pull in, and upload, files from outside the chosen folder.
    files = []
    for folder, _dirs, names in root.walk(on_error=unreadable):
        check_cancel(cancel_event)  # a big tree takes a while: don't make Ctrl+C wait for it
        files += (str(path) for name in names if (path := folder / name).is_file())
    return sorted(files)
