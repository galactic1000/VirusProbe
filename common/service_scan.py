lazy import asyncio
lazy import threading
lazy from collections.abc import Awaitable, Callable, Iterable
lazy from pathlib import Path

lazy from .rate_limit import check_cancel


async def run_bounded[T](items: Iterable[T], worker: Callable[[T], Awaitable[None]], limit: int) -> None:
    """At most `limit` at a time, with a fixed pool rather than a task per item."""
    iterator = iter(items)

    async def drain() -> None:
        for item in iterator:
            await worker(item)

    try:
        async with asyncio.TaskGroup() as tg:
            for _ in range(limit):
                tg.create_task(drain())
    except BaseExceptionGroup as group:
        raise group.exceptions[0] from None  # the first error, not the group


def list_directory(
    path: str,
    recursive: bool,
    cancel_event: threading.Event | None = None,
    on_error: Callable[[OSError], None] | None = None,
) -> list[str]:
    """Sorted. An unreadable folder raises; unreadable subfolders go to on_error if given."""
    root = Path(path)
    if not root.is_dir():
        raise NotADirectoryError(f"'{path}' doesn't exist or isn't a folder")
    if not recursive:
        return sorted(str(entry) for entry in root.iterdir() if entry.is_file(follow_symlinks=False))

    def unreadable(exc: OSError) -> None:
        if on_error is None or exc.filename is None or Path(exc.filename) == root:
            raise exc
        on_error(exc)

    # Path.walk doesn't follow links.
    files = []
    for folder, _dirs, names in root.walk(on_error=unreadable):
        check_cancel(cancel_event)  # so Ctrl+C needn't wait
        for name in names:
            file = folder / name
            if file.is_file(follow_symlinks=False):
                files.append(str(file))
    return sorted(files)
