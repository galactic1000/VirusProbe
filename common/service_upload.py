"""Submitting unknown files and URLs to VirusTotal and waiting for the verdict."""

import asyncio
import math
import threading
from collections.abc import Awaitable
from pathlib import Path
from time import monotonic
from typing import Any

import aiohttp
from vt import Client as VTClient
from vt.client import ClientResponse

from .models import Stats
from .rate_limit import AsyncRateLimiter, ScanCancelledError, check_cancel, is_cancelled, sleep_with_cancel_async
from .service_results import extract_stats

__all__ = [
    "poll_analysis_async", "poll_interval_seconds", "submit_url_async", "upload_file_async", "upload_timeout",
]

_DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024  # bigger files need a one-off upload URL
_UPLOAD_MAX_SIZE = 650 * 1024 * 1024  # VirusTotal's hard limit
_MIN_POLL_INTERVAL = 15  # seconds
_UPLOAD_BASE_TIMEOUT = 300  # seconds, vt-py's default for every request
_SLOWEST_UPLOAD_SPEED = 64 * 1024  # bytes/second (~0.5 Mbit/s) a big upload is allowed to take


def _file_form(file: Any, filename: str) -> aiohttp.MultipartWriter:
    # Built by hand like vt-py does: aiohttp.FormData adds an RFC 5987 filename*= field
    # that VirusTotal's upload server rejects.
    part = aiohttp.get_payload(file)
    safe_name = filename.replace('"', "'").replace("\r", "").replace("\n", "")
    part.headers["Content-Disposition"] = f'form-data; name="file"; filename="{safe_name}"'
    form = aiohttp.MultipartWriter("form-data")
    form.append_payload(part)
    return form


def upload_timeout(file_size: int) -> aiohttp.ClientTimeout:
    """vt-py gives every request 5 minutes in total, which a big file on a slow line can't meet."""
    return aiohttp.ClientTimeout(total=_UPLOAD_BASE_TIMEOUT + file_size / _SLOWEST_UPLOAD_SPEED)


async def _post_file(client: Any, url: str, form: aiohttp.MultipartWriter, timeout: aiohttp.ClientTimeout) -> Any:
    if not isinstance(client, VTClient):  # test doubles
        return await client.post_async(url, data=form)
    # vt-py's post_async has no per-request timeout, so post on its session directly.
    session = client._get_session()
    return ClientResponse(
        await session.post(client._full_url(url), data=form, proxy=client._proxy, timeout=timeout)
    )


async def _until_cancelled[T](awaitable: Awaitable[T], cancel_event: threading.Event | None) -> T:
    """Await, but give up as soon as the user cancels: an upload can take many minutes."""
    if cancel_event is None:
        return await awaitable
    task = asyncio.ensure_future(awaitable)
    try:
        while not task.done():
            await asyncio.wait({task}, timeout=0.25)
            if not task.done() and is_cancelled(cancel_event):
                raise ScanCancelledError()
        return task.result()
    finally:
        # Also when this task itself is cancelled, e.g. because another item hit a rejected key:
        # the upload mustn't run on after its file and connection are closed.
        if not task.done():
            task.cancel()
            await asyncio.wait({task})  # returns once it has stopped; its CancelledError stays in it


async def upload_file_async(
    client: Any,
    rate_limiter: AsyncRateLimiter,
    file_path: str,
    cancel_event: threading.Event | None = None,
) -> str:
    """Upload a file and return the analysis ID. Only the file name is sent, never the local path."""
    path = Path(file_path)
    file_size = (await asyncio.to_thread(path.stat)).st_size
    if file_size > _UPLOAD_MAX_SIZE:
        raise ValueError("File exceeds VirusTotal upload limit (max 650 MB)")
    upload_url = "/files"
    if file_size >= _DIRECT_UPLOAD_LIMIT:
        upload_url = await rate_limiter.request(lambda: client.get_data_async("/files/upload_url"), cancel_event)
    file = await asyncio.to_thread(path.open, "rb")  # in a thread: opening can block (OneDrive, antivirus)
    with file:  # closed directly, so even a second cancel can't leave it open
        async def post() -> Any:
            file.seek(0)  # from the start again if the quota retry repeats it
            response = await _post_file(client, upload_url, _file_form(file, path.name), upload_timeout(file_size))
            if error := await client.get_error_async(response):
                raise error
            return await response.json_async()

        body = await rate_limiter.request(lambda: _until_cancelled(post(), cancel_event), cancel_event)
    return body["data"]["id"]


async def submit_url_async(
    client: Any,
    rate_limiter: AsyncRateLimiter,
    url: str,
    cancel_event: threading.Event | None = None,
) -> str:
    """Ask VirusTotal to scan a URL and return the analysis ID."""
    analysis = await rate_limiter.request(lambda: client.scan_url_async(url), cancel_event)
    return analysis.id


def poll_interval_seconds(requests_per_minute: int) -> int:
    """Spend at most about half the rate limit on polling, leaving the rest for other lookups."""
    if requests_per_minute <= 0:
        return _MIN_POLL_INTERVAL
    return max(_MIN_POLL_INTERVAL, math.ceil(120 / requests_per_minute))


async def poll_analysis_async(
    client: Any,
    rate_limiter: AsyncRateLimiter,
    analysis_id: str,
    *,
    requests_per_minute: int,
    timeout_minutes: int,
    cancel_event: threading.Event | None = None,
) -> Stats:
    deadline = monotonic() + timeout_minutes * 60 if timeout_minutes > 0 else None
    while True:
        check_cancel(cancel_event)
        if deadline is not None and monotonic() > deadline:
            raise TimeoutError(f"VirusTotal analysis timed out after {timeout_minutes} minute(s)")
        analysis = await rate_limiter.request(lambda: client.get_object_async(f"/analyses/{analysis_id}"), cancel_event)
        if analysis.status == "completed":
            return extract_stats(analysis.stats)
        await sleep_with_cancel_async(poll_interval_seconds(requests_per_minute), cancel_event)
