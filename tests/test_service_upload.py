"""Unit tests for the upload, URL-submit and polling helpers."""

import asyncio
import itertools
import pathlib
import threading

import pytest
import vt

from common import service_upload
from common.models import Stats
from common.rate_limit import ScanCancelledError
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
    # Only the bare file name leaves the machine, never the local path.
    assert _content_disposition(form) == 'form-data; name="file"; filename="sample.exe"'


async def test_large_file_uses_upload_url(file_factory, limiter, monkeypatch) -> None:
    monkeypatch.setattr(service_upload, "_DIRECT_UPLOAD_LIMIT", 1)
    client = FakeVT()
    await service_upload.upload_file_async(client, limiter, str(file_factory("big.bin", b"xx")))
    assert [url for url, _ in client.uploads] == ["https://upload.example.com/big"]
    assert limiter.acquire.await_count == 2


def test_quotes_and_newlines_in_file_name_are_neutralised() -> None:
    form = service_upload._file_form(b"data", 'a"b\r\n.bin')
    assert _content_disposition(form) == "form-data; name=\"file\"; filename=\"a'b.bin\""


async def test_rejects_over_650mb_without_opening_file(file_factory, monkeypatch, limiter, mocker) -> None:
    sample = file_factory("too_big.bin")
    monkeypatch.setattr(service_upload, "_UPLOAD_MAX_SIZE", 0)
    open_spy = mocker.patch("pathlib.Path.open")
    with pytest.raises(ValueError, match="max 650 MB"):
        await service_upload.upload_file_async(FakeVT(), limiter, str(sample))
    open_spy.assert_not_called()


async def test_error_response_is_raised(file_factory, limiter) -> None:
    client = FakeVT()

    async def error_for(_response):
        return vt.APIError("ForbiddenError", "forbidden")

    client.get_error_async = error_for
    with pytest.raises(vt.APIError, match="forbidden"):
        await service_upload.upload_file_async(client, limiter, str(file_factory("x.bin")))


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


async def test_the_file_is_closed_however_the_upload_ends(file_factory, limiter, fake_vt, opened_files) -> None:
    sample = str(file_factory("sample.bin", b"MZ"))
    opened_files.clear()  # only the uploads' own files from here on
    await service_upload.upload_file_async(FakeVT(), limiter, sample)  # succeeds

    failing = FakeVT()

    async def error_for(_response):
        return vt.APIError("ForbiddenError", "forbidden")

    failing.get_error_async = error_for
    with pytest.raises(vt.APIError):
        await service_upload.upload_file_async(failing, limiter, sample)

    async def endless_upload(path, data=None):
        await asyncio.sleep(30)

    fake_vt.post_async = endless_upload
    cancel = threading.Event()
    threading.Timer(0.2, cancel.set).start()
    with pytest.raises(ScanCancelledError):
        await service_upload.upload_file_async(fake_vt, limiter, sample, cancel)

    assert len(opened_files) == 3
    assert all(file.closed for file in opened_files)


async def test_submit_url(limiter) -> None:
    client = FakeVT()
    assert await service_upload.submit_url_async(client, limiter, "https://a.example.com/") == "url-analysis"
    assert client.submitted_urls == ["https://a.example.com/"]
    assert limiter.acquire.await_count == 1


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
    with pytest.raises(TimeoutError, match="1 minute"):
        await service_upload.poll_analysis_async(
            FakeVT(pending_polls=5), limiter, "id", requests_per_minute=4, timeout_minutes=1
        )


async def test_poll_stops_when_cancelled(limiter) -> None:
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        await service_upload.poll_analysis_async(
            FakeVT(), limiter, "id", requests_per_minute=4, timeout_minutes=0, cancel_event=cancel
        )
    limiter.acquire.assert_not_awaited()


@pytest.mark.parametrize("rpm,expected", [(0, 15), (4, 30), (8, 15), (100, 15)])
def test_poll_interval_follows_rate_limit(rpm, expected) -> None:
    assert service_upload.poll_interval_seconds(rpm) == expected


async def test_a_slow_upload_outlasts_the_clients_own_timeout(file_factory) -> None:
    """Uploads get a timeout scaled to the file, not vt-py's fixed one for every request."""
    from aiohttp import web
    from aiohttp.test_utils import TestServer

    from common.rate_limit import AsyncRateLimiter

    async def slow_upload(request: web.Request) -> web.Response:
        await request.read()
        await asyncio.sleep(1.5)
        return web.json_response({"data": {"id": "analysis-1", "type": "analysis"}})

    app = web.Application()
    app.router.add_post("/api/v3/files", slow_upload)
    sample = file_factory("slow.bin", b"x" * 1000)
    async with TestServer(app, host="127.0.0.1") as server:
        client = service_upload.VTClient("k" * 64, host=str(server.make_url("")).rstrip("/"), timeout=1)
        try:
            assert await service_upload.upload_file_async(client, AsyncRateLimiter(0), str(sample)) == "analysis-1"
        finally:
            await client.close_async()


async def test_cancel_interrupts_an_upload_in_progress(fake_vt, limiter, file_factory) -> None:
    import threading

    async def endless_upload(path, data=None):
        await asyncio.sleep(30)

    fake_vt.post_async = endless_upload
    cancel = threading.Event()
    threading.Timer(0.2, cancel.set).start()
    started = asyncio.get_running_loop().time()
    with pytest.raises(ScanCancelledError):
        await service_upload.upload_file_async(fake_vt, limiter, str(file_factory("big.bin")), cancel)
    assert asyncio.get_running_loop().time() - started < 2


def test_upload_timeout_grows_with_the_file() -> None:
    from common.service_upload import upload_timeout

    assert upload_timeout(0).total == 300
    assert upload_timeout(650 * 1024 * 1024).total > 2 * 60 * 60


async def test_an_upload_stops_when_its_scan_task_is_cancelled(limiter, file_factory, fake_vt) -> None:
    started, stopped = asyncio.Event(), asyncio.Event()

    async def endless_upload(path, data=None):
        started.set()
        try:
            await asyncio.sleep(30)
        finally:
            stopped.set()

    fake_vt.post_async = endless_upload
    upload = asyncio.create_task(
        service_upload.upload_file_async(fake_vt, limiter, str(file_factory("big.bin")), threading.Event())
    )
    await asyncio.wait_for(started.wait(), 2)
    upload.cancel()  # as the TaskGroup does when another item hits a rejected key
    with pytest.raises(asyncio.CancelledError):
        await upload
    assert stopped.is_set()  # not left running after its file and connection are closed
