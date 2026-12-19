import asyncio
import itertools
import pathlib
import threading

import pytest
import vt
from aiohttp import web
from aiohttp.test_utils import TestServer

from common import service_upload
from common.models import Stats
from common.rate_limit import AsyncRateLimiter, ScanCanceledError
from tests.helpers import FakeVT


def _content_disposition(form) -> str:
    [(part, _encoding, _te)] = form._parts
    return part.headers["Content-Disposition"]


async def test_small_file_upload(file_factory, limiter) -> None:
    client = FakeVT()
    sample = file_factory("folder/sample.exe", b"MZ")
    analysis_id = await service_upload.upload_file_async(client, limiter, str(sample))
    assert analysis_id == "file-analysis"
    [(url, form)] = client.uploads
    assert url == "/files"
    assert limiter.acquire.await_count == 1
    # Only the file name leaves the machine.
    assert _content_disposition(form) == 'form-data; name="file"; filename="sample.exe"'


async def test_large_file_uses_upload_url(file_factory, limiter, monkeypatch) -> None:
    monkeypatch.setattr(service_upload, "_DIRECT_UPLOAD_LIMIT", 1)
    client = FakeVT()
    await service_upload.upload_file_async(client, limiter, str(file_factory("big.bin", b"xx")))
    assert [url for url, _ in client.uploads] == ["https://upload.example.com/big"]
    assert limiter.acquire.await_count == 2


async def test_a_quota_retry_opens_the_file_again(file_factory) -> None:
    client = FakeVT()
    upload = client.post_async
    errors = [vt.APIError("QuotaExceededError", "quota"), None]

    async def closing_upload(path, data=None):
        await data.close()  # as aiohttp does after a response
        return await upload(path, data)

    async def quota_once(_response):
        return errors.pop(0)

    client.post_async, client.get_error_async = closing_upload, quota_once
    sample = str(file_factory("sample.bin", b"MZ"))
    assert await service_upload.upload_file_async(client, AsyncRateLimiter(0), sample) == "file-analysis"
    assert len(client.uploads) == 2


def test_quotes_and_newlines_in_file_name_are_neutralized() -> None:
    form = service_upload._file_form(b"data", 'a"b\r\n.bin')
    assert _content_disposition(form) == "form-data; name=\"file\"; filename=\"a'b.bin\""


async def test_rejects_over_650mb_without_opening_file(file_factory, monkeypatch, limiter, mocker) -> None:
    sample = file_factory("too_big.bin")
    monkeypatch.setattr(service_upload, "_UPLOAD_MAX_SIZE", 0)
    open_spy = mocker.patch("pathlib.Path.open")
    with pytest.raises(ValueError, match="max 650 MB"):
        await service_upload.upload_file_async(FakeVT(), limiter, str(sample))
    open_spy.assert_not_called()


@pytest.fixture
def opened_files(monkeypatch) -> list:
    """Every file opened through Path.open while the test runs."""
    files = []
    real_open = pathlib.Path.open

    def recording_open(self, *args, **kwargs):
        file = real_open(self, *args, **kwargs)
        files.append(file)
        return file

    monkeypatch.setattr(pathlib.Path, "open", recording_open)
    return files


async def test_the_file_is_closed_however_the_upload_ends(file_factory, limiter, opened_files) -> None:
    sample = str(file_factory("sample.bin", b"MZ"))
    opened_files.clear()  # only the uploads' files from here
    await service_upload.upload_file_async(FakeVT(), limiter, sample)  # succeeds

    failing = FakeVT()

    async def error_for(_response):
        return vt.APIError("ForbiddenError", "forbidden")

    failing.get_error_async = error_for  # an error response is raised
    with pytest.raises(vt.APIError, match="forbidden"):
        await service_upload.upload_file_async(failing, limiter, sample)

    async def endless_upload(path, data=None):
        await asyncio.sleep(30)

    slow = FakeVT()
    slow.post_async = endless_upload
    cancel = threading.Event()
    threading.Timer(0.2, cancel.set).start()
    started = asyncio.get_running_loop().time()
    with pytest.raises(ScanCanceledError):  # at once, not after 30 s
        await service_upload.upload_file_async(slow, limiter, sample, cancel)
    assert asyncio.get_running_loop().time() - started < 2

    assert len(opened_files) == 3
    assert all(file.closed for file in opened_files)


async def test_poll_until_completed(limiter, monkeypatch) -> None:
    monkeypatch.setattr(service_upload, "poll_interval_seconds", lambda _rpm: 0)
    client = FakeVT(analysis_stats=Stats(3, 0, 50, 5), pending_polls=2)
    stats = await service_upload.poll_analysis_async(client, limiter, "id", requests_per_minute=4, timeout_minutes=0)
    assert stats == Stats(3, 0, 50, 5)
    assert limiter.acquire.await_count == 3


async def test_poll_times_out(limiter, monkeypatch) -> None:
    clock = itertools.count(0, 31)  # each reading is 31 s later
    monkeypatch.setattr(service_upload, "monotonic", lambda: next(clock))
    monkeypatch.setattr(service_upload, "poll_interval_seconds", lambda _rpm: 0)
    with pytest.raises(service_upload.AnalysisTimeoutError, match="1 minute"):
        await service_upload.poll_analysis_async(
            FakeVT(pending_polls=5), limiter, "id", requests_per_minute=4, timeout_minutes=1
        )


async def test_poll_stops_when_canceled(limiter) -> None:
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCanceledError):
        await service_upload.poll_analysis_async(
            FakeVT(), limiter, "id", requests_per_minute=4, timeout_minutes=0, cancel_event=cancel
        )
    limiter.acquire.assert_not_awaited()


@pytest.mark.parametrize(("rpm", "expected"), [(0, 15), (4, 30), (8, 15), (100, 15)])
def test_poll_interval_follows_rate_limit(rpm, expected) -> None:
    assert service_upload.poll_interval_seconds(rpm) == expected


async def test_a_slow_upload_outlasts_the_clients_own_timeout(file_factory) -> None:
    """Uploads get a timeout scaled to the file, not vt-py's fixed one for every request."""
    async def slow_upload(request: web.Request) -> web.Response:
        await request.read()
        await asyncio.sleep(0.4)
        return web.json_response({"data": {"id": "analysis-1", "type": "analysis"}})

    app = web.Application()
    app.router.add_post("/api/v3/files", slow_upload)
    sample = file_factory("slow.bin", b"x" * 1000)
    async with TestServer(app, host="127.0.0.1") as server:
        client = service_upload.VTClient("k" * 64, host=str(server.make_url("")).rstrip("/"), timeout=0.2)
        try:
            assert await service_upload.upload_file_async(client, AsyncRateLimiter(0), str(sample)) == "analysis-1"
        finally:
            await client.close_async()


def test_upload_timeout_grows_with_the_file() -> None:
    assert service_upload.upload_timeout(0).total == 300
    assert service_upload.upload_timeout(650 * 1024 * 1024).total > 2 * 60 * 60


async def test_an_upload_stops_when_its_scan_task_is_canceled(limiter, file_factory) -> None:
    started, stopped = asyncio.Event(), asyncio.Event()

    async def endless_upload(path, data=None):
        started.set()
        try:
            await asyncio.sleep(30)
        finally:
            stopped.set()

    slow = FakeVT()
    slow.post_async = endless_upload
    upload = asyncio.create_task(
        service_upload.upload_file_async(slow, limiter, str(file_factory("big.bin")), threading.Event())
    )
    await asyncio.wait_for(started.wait(), 2)
    upload.cancel()  # as the TaskGroup does
    with pytest.raises(asyncio.CancelledError):
        await upload
    assert stopped.is_set()  # not left running
