"""Shared non-fixture test helpers."""

from dataclasses import dataclass, field
from typing import Any

import vt

from common.models import Stats


class FakeRateLimiter:
    def __init__(self, mocker) -> None:
        self.acquire = mocker.AsyncMock(return_value=None)

    async def request(self, call, cancel_event=None):
        await self.acquire(cancel_event)
        return await call()


def stats_dict(stats: Stats) -> dict[str, int]:
    return stats._asdict()


def vt_object(kind: str, object_id: str, attributes: dict[str, Any]) -> vt.Object:
    """A real vt.Object, so tests see the same types as production (e.g. UserDict, not dict)."""
    return vt.Object.from_dict({"type": kind, "id": object_id, "attributes": attributes})


@dataclass
class FakeResponse:
    analysis_id: str

    async def json_async(self) -> dict:
        return {"data": {"id": self.analysis_id}}


@dataclass
class FakeVT:
    """In-memory stand-in for vt.Client.

    `objects` maps API paths (e.g. "/files/<sha256>") to attribute dicts; unknown paths
    raise NotFoundError, and `errors` maps paths to exceptions to raise instead.
    Uploads and URL submissions produce an analysis that completes with `analysis_stats`
    after `pending_polls` "queued" responses.
    """

    objects: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: dict[str, BaseException] = field(default_factory=dict)
    analysis_stats: Stats = Stats(0, 0, 60, 10)
    pending_polls: int = 0
    upload_error: BaseException | None = None
    requests: list[str] = field(default_factory=list)
    uploads: list[tuple[str, Any]] = field(default_factory=list)
    submitted_urls: list[str] = field(default_factory=list)
    closed: bool = False

    def add(self, path: str, stats: Stats, **attributes: Any) -> None:
        self.objects[path] = {"last_analysis_stats": stats_dict(stats), **attributes}

    async def get_object_async(self, path: str) -> vt.Object:
        self.requests.append(path)
        if path in self.errors:
            raise self.errors[path]
        if path.startswith("/analyses/"):
            if self.pending_polls > 0:
                self.pending_polls -= 1
                return vt_object("analysis", path, {"status": "queued", "stats": {}})
            return vt_object("analysis", path, {"status": "completed", "stats": stats_dict(self.analysis_stats)})
        if path in self.objects:
            return vt_object("object", path, self.objects[path])
        raise vt.APIError("NotFoundError", f"{path} not found")

    async def get_data_async(self, path: str) -> str:
        assert path == "/files/upload_url"
        self.requests.append(path)
        return "https://upload.example.com/big"

    async def post_async(self, path: str, data: Any = None) -> FakeResponse:
        if self.upload_error is not None:
            raise self.upload_error
        self.uploads.append((path, data))
        return FakeResponse("file-analysis")

    async def get_error_async(self, response: Any) -> None:
        return None

    async def scan_url_async(self, url: str) -> vt.Object:
        self.submitted_urls.append(url)
        return vt_object("analysis", "url-analysis", {})

    async def close_async(self) -> None:
        self.closed = True
