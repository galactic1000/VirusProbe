"""The VirusTotal scanner shared by the CLI and GUI."""

import asyncio
import contextlib
import hashlib
import sqlite3
import threading
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import vt

from .api_errors import NOT_FOUND_ERROR_CODE, describe_error, is_batch_fatal_api_error
from .cache import CacheEntry, ScanCache
from .defaults import default_workers
from .models import ScannerConfig, ScanResult, ScanTarget, ScanTargetKind, Stats
from .rate_limit import AsyncRateLimiter, ScanCancelledError, is_cancelled
from .service_results import (
    cancelled_result,
    error_result,
    extract_details,
    extract_stats,
    found_result,
    undetected_result,
)
from .service_scan import list_directory, run_bounded
from .service_upload import poll_analysis_async, submit_url_async, upload_file_async
from .targets import normalize, unique

ResultCallback = Callable[[ScanResult], None]

_HASH_CHUNK_SIZE = 1024 * 1024
_INVALID_INPUT = {
    ScanTargetKind.HASH: "Invalid hash (expected MD5, SHA-1, or SHA-256)",
    ScanTargetKind.URL: "Invalid URL",
    ScanTargetKind.DOMAIN: "Invalid domain",
    ScanTargetKind.IP: "Invalid IP address",
}


def _api_path(kind: ScanTargetKind, value: str) -> str:
    match kind:
        case ScanTargetKind.FILE | ScanTargetKind.HASH:
            return f"/files/{value}"
        case ScanTargetKind.URL:
            return f"/urls/{vt.url_id(value)}"
        case ScanTargetKind.DOMAIN:
            return f"/domains/{value}"
        case ScanTargetKind.IP:
            return f"/ip_addresses/{value}"
    raise ValueError(f"{kind} targets are not looked up directly")


def _cache_key(kind: ScanTargetKind, value: str) -> str:
    # Files and hashes share entries: scanning a file then its hash costs one lookup.
    return f"file:{value}" if kind in (ScanTargetKind.FILE, ScanTargetKind.HASH) else f"{kind}:{value}"


def _sha256_file(path: str, cancel_event: threading.Event | None) -> str:
    file = Path(path)
    if not file.is_file():
        raise FileNotFoundError(f"'{path}' does not exist or is not a file")
    digest = hashlib.sha256()
    with file.open("rb") as f:
        while chunk := f.read(_HASH_CHUNK_SIZE):
            if is_cancelled(cancel_event):
                raise ScanCancelledError()
            digest.update(chunk)
    return digest.hexdigest()


def _expand(
    targets: Iterable[ScanTarget], cancel_event: threading.Event | None = None
) -> list[ScanTarget | ScanResult]:
    """Replace directories with their files and drop repeated inputs.

    Bad directories, unreadable subfolders and folders with no files become error results
    straight away, so a report never looks complete when it isn't. Runs in a thread: listing a
    big tree is slow.
    """
    errors: list[ScanResult] = []
    expanded: list[ScanTarget] = []
    for target in targets:
        if target.kind is not ScanTargetKind.DIRECTORY:
            expanded.append(target)
            continue
        unreadable: list[OSError] = []
        try:
            files = list_directory(target.value, target.recursive, cancel_event, unreadable.append)
        except ScanCancelledError:
            errors.append(cancelled_result(ScanTargetKind.DIRECTORY, target.value))
            continue
        except OSError as exc:
            errors.append(error_result(ScanTargetKind.DIRECTORY, target.value, str(exc)))
            continue
        errors.extend(
            error_result(ScanTargetKind.DIRECTORY, str(exc.filename), f"Couldn't read this folder: {exc.strerror}")
            for exc in unreadable
        )
        if not files and not unreadable:
            errors.append(error_result(ScanTargetKind.DIRECTORY, target.value, "No files in this folder"))
        expanded.extend(ScanTarget.from_file_path(path) for path in files)
    return [*errors, *unique(expanded)]


class ScannerService:
    """Looks things up on VirusTotal, using a local cache and a shared rate limit.

    Scanning needs an open session: `async with service: await service.scan_targets(...)`.
    """

    def __init__(
        self,
        api_key: str,
        cache_db: Path,
        config: ScannerConfig | None = None,
        *,
        client_factory: Callable[[str], Any] | None = None,
    ) -> None:
        self.api_key = api_key
        self.config = config or ScannerConfig()
        self._rpm = max(0, self.config.requests_per_minute)
        self.max_workers = max(1, self.config.max_workers or default_workers(self._rpm))
        self._cache = ScanCache(cache_db)
        self._cache_ready = False
        self._client_factory = client_factory or vt.Client
        self._client: Any = None
        self._limiter = AsyncRateLimiter(self._rpm)

    # -- cache and session -------------------------------------------------

    def init_cache(self) -> None:
        """Open the cache. Scanning still works without one, e.g. from a read-only folder."""
        try:
            self._cache.open()
            self._cache_ready = True
        except (sqlite3.Error, OSError):
            self._cache_ready = False

    def clear_cache(self) -> int:
        return self._cache.clear() if self._cache_ready else 0

    def close(self) -> None:
        self._cache.close()
        self._cache_ready = False

    async def __aenter__(self) -> ScannerService:
        if not self._cache_ready:
            await asyncio.to_thread(self.init_cache)
        self._client = self._client_factory(self.api_key)
        return self

    async def __aexit__(self, *_exc: object) -> None:
        client, self._client = self._client, None
        if client is not None:
            await client.close_async()

    def _session_client(self) -> Any:
        if self._client is None:
            raise RuntimeError("Use 'async with service:' before scanning")
        return self._client

    async def _cache_get(self, key: str) -> CacheEntry | None:
        if not self._cache_ready:
            return None
        try:
            return await asyncio.to_thread(self._cache.get, key)
        except sqlite3.Error:
            return None

    async def _cache_delete(self, key: str) -> None:
        if self._cache_ready:
            with contextlib.suppress(sqlite3.Error):
                await asyncio.to_thread(self._cache.delete, key)

    async def _cache_put(self, key: str, stats: Stats | None, details: dict[str, str] | None = None) -> None:
        if not self._cache_ready:
            return
        with contextlib.suppress(sqlite3.Error):  # a failed cache write only costs a repeat lookup later
            await asyncio.to_thread(self._cache.put, key, stats, details)

    # -- scanning ----------------------------------------------------------

    async def scan_targets(
        self,
        targets: Iterable[ScanTarget],
        on_result: ResultCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[ScanResult]:
        """Scan files, folders, hashes, URLs, domains and IPs. Results come back in input order.

        Errors on one item become an error result for that item. Errors that would fail
        every item (rejected API key, quota used up) stop the scan and are raised.
        """
        self._session_client()
        jobs = await asyncio.to_thread(_expand, targets, cancel_event)
        in_flight: dict[str, asyncio.Future[ScanResult]] = {}

        async def scan(job: ScanTarget | ScanResult) -> ScanResult:
            return job if isinstance(job, ScanResult) else await self._scan_one(job, in_flight, cancel_event)

        return await self._run_in_order(jobs, scan, on_result)

    async def _run_in_order[T](
        self, items: Sequence[T], scan: Callable[[T], Awaitable[ScanResult]], on_result: ResultCallback | None
    ) -> list[ScanResult]:
        """Scan up to max_workers items at once, reporting each as it finishes; results in input order."""
        results: list[ScanResult | None] = [None] * len(items)

        async def run(entry: tuple[int, T]) -> None:
            index, item = entry
            results[index] = result = await scan(item)
            if on_result is not None:
                on_result(result)

        await run_bounded(enumerate(items), run, self.max_workers)
        return cast(list[ScanResult], results)  # run_bounded returns once every slot is filled

    @staticmethod
    async def _hash_file(path: str, cancel_event: threading.Event | None) -> str | ScanResult:
        """The file's SHA-256, or the result to report instead (cancelled, unreadable)."""
        try:
            return await asyncio.to_thread(_sha256_file, path, cancel_event)
        except ScanCancelledError:
            return cancelled_result(ScanTargetKind.FILE, path)
        except OSError as exc:
            return error_result(ScanTargetKind.FILE, path, str(exc))

    async def _scan_one(
        self,
        target: ScanTarget,
        in_flight: dict[str, asyncio.Future[ScanResult]],
        cancel_event: threading.Event | None,
    ) -> ScanResult:
        kind = target.kind
        if is_cancelled(cancel_event):
            return cancelled_result(kind, target.value)

        file_path = None
        if kind is ScanTargetKind.FILE:
            file_path = target.value
            value = await self._hash_file(file_path, cancel_event)
            if isinstance(value, ScanResult):
                return value
        else:
            value = normalize(kind, target.value)
            if value is None:
                return error_result(kind, target.value.strip(), _INVALID_INPUT[kind])

        result = await self._lookup_once(kind, value, file_path, in_flight, cancel_event)
        # A shared lookup may have been started by a different file with the same contents.
        item = file_path if file_path is not None else value
        file_hash = value if kind in (ScanTargetKind.FILE, ScanTargetKind.HASH) else ""
        return replace(result, item=item, kind=kind, file_hash=file_hash)

    async def _lookup_once(
        self,
        kind: ScanTargetKind,
        value: str,
        file_path: str | None,
        in_flight: dict[str, asyncio.Future[ScanResult]],
        cancel_event: threading.Event | None,
    ) -> ScanResult:
        """Run one lookup per distinct item; duplicates (e.g. identical files) wait for it.

        An item that may be uploaded never waits on one that may not (say its hash, or an
        identical file the upload filter excludes): that lookup would end at "not found".
        """
        key = _cache_key(kind, value)
        upload_key = f"{key} upload"
        if self._should_submit(kind, file_path):
            shared = (upload_key,)
            key = upload_key
        else:
            shared = (upload_key, key)  # an upload's result answers this item too
        for candidate in shared:
            if (pending := in_flight.get(candidate)) is not None:
                return await pending
        future = in_flight[key] = asyncio.get_running_loop().create_future()
        try:
            result = await self._lookup(kind, value, file_path, cancel_event)
        except asyncio.CancelledError:
            future.cancel()
            raise
        except BaseException as exc:
            future.set_exception(exc)
            future.exception()  # mark retrieved: nobody may be waiting on it
            raise
        future.set_result(result)
        return result

    async def _lookup(
        self,
        kind: ScanTargetKind,
        value: str,
        file_path: str | None,
        cancel_event: threading.Event | None,
    ) -> ScanResult:
        key = _cache_key(kind, value)
        if cached := await self._cache_get(key):
            if cached.stats is not None:
                return found_result(kind, value, cached.stats, details=cached.details, cached=True)
            # A saved "not found" (e.g. from a scan with uploads off) mustn't stop an upload now.
            if self._should_submit(kind, file_path):
                return await self._submit_and_wait(kind, value, file_path, cancel_event)
            return undetected_result(kind, value, cached=True)

        client = self._session_client()
        try:
            obj = await self._limiter.request(lambda: client.get_object_async(_api_path(kind, value)), cancel_event)
        except ScanCancelledError:
            return cancelled_result(kind, value)
        except vt.APIError as exc:
            if is_batch_fatal_api_error(exc):
                raise
            if exc.code != NOT_FOUND_ERROR_CODE:
                return error_result(kind, value, describe_error(exc))
            if self._should_submit(kind, file_path):
                return await self._submit_and_wait(kind, value, file_path, cancel_event)
            await self._cache_put(key, None)
            return undetected_result(kind, value)
        except Exception as exc:  # e.g. network failure: report it on this item and carry on
            return error_result(kind, value, describe_error(exc))

        stats = extract_stats(obj.get("last_analysis_stats") or {})
        details = extract_details(kind, obj)
        await self._cache_put(key, stats, details)
        return found_result(kind, value, stats, details=details)

    def _should_submit(self, kind: ScanTargetKind, file_path: str | None) -> bool:
        if not self.config.upload_undetected:
            return False
        if kind is ScanTargetKind.URL:
            return True
        upload_filter = self.config.upload_filter
        return file_path is not None and (upload_filter is None or upload_filter(file_path))

    async def _submit_and_wait(
        self,
        kind: ScanTargetKind,
        value: str,
        file_path: str | None,
        cancel_event: threading.Event | None,
    ) -> ScanResult:
        """Upload a file (or submit a URL), then poll until VirusTotal has a verdict."""
        client = self._session_client()
        action, submitted = ("Submission", "Submitted") if kind is ScanTargetKind.URL else ("Upload", "Uploaded")
        try:
            if file_path is not None:
                analysis_id = await upload_file_async(client, self._limiter, file_path, cancel_event)
                # The verdict is saved under the hash taken before the upload, so it has to
                # be for those bytes: a file still being written may have changed meanwhile.
                if await asyncio.to_thread(_sha256_file, file_path, cancel_event) != value:
                    return error_result(kind, value, "The file changed while it was being uploaded; scan it again")
            else:
                analysis_id = await submit_url_async(client, self._limiter, value, cancel_event)
        except ScanCancelledError:
            return cancelled_result(kind, value)
        except Exception as exc:
            return self._failed(kind, value, f"{action} failed", exc)
        try:
            stats = await poll_analysis_async(
                client,
                self._limiter,
                analysis_id,
                requests_per_minute=self._rpm,
                timeout_minutes=self.config.upload_timeout_minutes,
                cancel_event=cancel_event,
            )
        except ScanCancelledError:
            return cancelled_result(kind, value)
        except TimeoutError:
            minutes = self.config.upload_timeout_minutes
            message = f"{submitted}, but VirusTotal had no verdict after {minutes} minute(s): scan it again later"
            return error_result(kind, value, message)
        except Exception as exc:
            return self._failed(kind, value, f"{submitted}, but getting the verdict failed", exc)
        # The analysis gives the engine counts but none of the details (threat name, file type...), so
        # rather than keep this verdict for a week, drop any saved "not found": the next scan looks
        # it up properly.
        await self._cache_delete(_cache_key(kind, value))
        return found_result(kind, value, stats, uploaded=True)

    @staticmethod
    def _failed(kind: ScanTargetKind, value: str, what: str, exc: Exception) -> ScanResult:
        if is_batch_fatal_api_error(exc):
            raise exc
        return error_result(kind, value, f"{what}: {describe_error(exc)}")

    # -- manual submission (the GUI's "Upload" button) ------------------------

    async def submit(
        self,
        targets: list[ScanTarget],
        on_result: ResultCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[ScanResult]:
        """Upload files and submit URLs for a fresh analysis, then wait for the verdicts."""
        self._session_client()
        return await self._run_in_order(targets, lambda target: self._submit_one(target, cancel_event), on_result)

    async def _submit_one(self, target: ScanTarget, cancel_event: threading.Event | None) -> ScanResult:
        kind = target.kind
        if is_cancelled(cancel_event):
            return cancelled_result(kind, target.value)
        if kind is ScanTargetKind.URL:
            url = normalize(kind, target.value)
            if url is None:
                return error_result(kind, target.value.strip(), _INVALID_INPUT[kind])
            return await self._submit_and_wait(kind, url, None, cancel_event)
        if kind is not ScanTargetKind.FILE:
            return error_result(kind, target.value, "Only files and URLs can be submitted for analysis")
        path = target.value
        sha256 = await self._hash_file(path, cancel_event)
        if isinstance(sha256, ScanResult):
            return sha256
        result = await self._submit_and_wait(kind, sha256, path, cancel_event)
        return replace(result, item=path, file_hash=sha256)
