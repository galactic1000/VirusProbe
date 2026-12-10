"""Behaviour of ScannerService.scan_targets / submit, driven through a fake VirusTotal."""

import asyncio
import hashlib
import threading

import pytest
import vt

from common.models import ResultStatus, ScanResult, ScanTarget, ScanTargetKind, Stats, ThreatLevel
from common.service import ScannerService

SHA = "a" * 64
MALICIOUS = Stats(malicious=40, suspicious=2, harmless=0, undetected=20)
CLEAN = Stats(malicious=0, suspicious=0, harmless=60, undetected=10)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def scan(service: ScannerService, *targets: ScanTarget, **kwargs) -> list[ScanResult]:
    async with service:
        return await service.scan_targets(list(targets), **kwargs)


def target(kind: str, value: str, recursive: bool = False) -> ScanTarget:
    return ScanTarget(ScanTargetKind(kind), value, recursive)


# -- hashes ------------------------------------------------------------------


async def test_hash_found(make_scanner, fake_vt) -> None:
    fake_vt.add(f"/files/{SHA}", MALICIOUS, popular_threat_classification={"suggested_threat_label": "trojan.emotet"})
    [result] = await scan(make_scanner(), ScanTarget.from_hash(SHA.upper()))
    assert (result.item, result.kind, result.file_hash) == (SHA, ScanTargetKind.HASH, SHA)
    assert result.stats == MALICIOUS
    assert result.threat_level is ThreatLevel.MALICIOUS
    assert result.details["threat_label"] == "trojan.emotet"
    assert not result.was_cached


async def test_hash_not_found(make_scanner) -> None:
    [result] = await scan(make_scanner(), ScanTarget.from_hash(SHA))
    assert result.status is ResultStatus.UNDETECTED
    assert result.threat_level is ThreatLevel.UNDETECTED


@pytest.mark.parametrize("value", ["xyz", "a" * 63, "g" * 64])
async def test_invalid_hash_is_an_error_without_api_call(make_scanner, fake_vt, value) -> None:
    [result] = await scan(make_scanner(), ScanTarget.from_hash(value))
    assert result.status is ResultStatus.ERROR
    assert "Invalid hash" in result.message
    assert fake_vt.requests == []


async def test_md5_and_sha1_hashes_are_looked_up(make_scanner, fake_vt) -> None:
    md5, sha1 = "b" * 32, "c" * 40
    fake_vt.add(f"/files/{md5}", CLEAN)
    fake_vt.add(f"/files/{sha1}", CLEAN)
    results = await scan(make_scanner(), ScanTarget.from_hash(md5), ScanTarget.from_hash(sha1))
    assert [r.threat_level for r in results] == [ThreatLevel.CLEAN, ThreatLevel.CLEAN]


async def test_duplicate_inputs_are_scanned_once(make_scanner, fake_vt) -> None:
    fake_vt.add(f"/files/{SHA}", CLEAN)
    results = await scan(make_scanner(), ScanTarget.from_hash(SHA), ScanTarget.from_hash(f" {SHA.upper()} "))
    assert len(results) == 1
    assert fake_vt.requests == [f"/files/{SHA}"]


async def test_results_keep_input_order(make_scanner, fake_vt) -> None:
    hashes = [c * 64 for c in "abcdef"]
    for h in hashes:
        fake_vt.add(f"/files/{h}", CLEAN)
    results = await scan(make_scanner(max_workers=3), *(ScanTarget.from_hash(h) for h in hashes))
    assert [r.item for r in results] == hashes


async def test_on_result_fires_for_every_item(make_scanner) -> None:
    seen = []
    await scan(make_scanner(), ScanTarget.from_hash(SHA), ScanTarget.from_hash("nope"), on_result=seen.append)
    assert sorted(r.status for r in seen) == [ResultStatus.ERROR, ResultStatus.UNDETECTED]


async def test_empty_input(make_scanner) -> None:
    assert await scan(make_scanner()) == []


async def test_scanning_requires_a_session(make_scanner) -> None:
    with pytest.raises(RuntimeError, match="async with"):
        await make_scanner().scan_targets([ScanTarget.from_hash(SHA)])


# -- caching -----------------------------------------------------------------


async def test_second_scan_uses_cache(make_scanner, fake_vt) -> None:
    fake_vt.add(f"/files/{SHA}", CLEAN)
    service = make_scanner()
    await scan(service, ScanTarget.from_hash(SHA))
    [result] = await scan(service, ScanTarget.from_hash(SHA))
    assert result.was_cached
    assert result.stats == CLEAN
    assert fake_vt.requests == [f"/files/{SHA}"]


async def test_not_found_is_cached_too(make_scanner, fake_vt) -> None:
    service = make_scanner()
    await scan(service, ScanTarget.from_hash(SHA))
    [result] = await scan(service, ScanTarget.from_hash(SHA))
    assert result.status is ResultStatus.UNDETECTED and result.was_cached
    assert len(fake_vt.requests) == 1


async def test_file_and_its_hash_share_a_cache_entry(make_scanner, fake_vt, file_factory) -> None:
    path = file_factory("sample.bin", b"payload")
    fake_vt.add(f"/files/{sha256(b'payload')}", MALICIOUS)
    service = make_scanner()
    await scan(service, ScanTarget.from_file_path(str(path)))
    [result] = await scan(service, ScanTarget.from_hash(sha256(b"payload")))
    assert result.was_cached
    assert len(fake_vt.requests) == 1


async def test_cached_details_survive(make_scanner, fake_vt) -> None:
    fake_vt.add("/domains/example.com", CLEAN, registrar="Example Registrar")
    service = make_scanner()
    await scan(service, target("domain", "example.com"))
    [result] = await scan(service, target("domain", "example.com"))
    assert result.was_cached
    assert result.details == {"registrar": "Example Registrar"}


async def test_works_without_a_cache(make_scanner, fake_vt, tmp_path) -> None:
    fake_vt.add(f"/files/{SHA}", CLEAN)
    service = make_scanner()
    service._cache.path = tmp_path / "missing.txt" / "nested" / "db"  # parent is a file below
    (tmp_path / "missing.txt").write_text("not a folder")
    [result] = await scan(service, ScanTarget.from_hash(SHA))
    assert result.stats == CLEAN
    assert service.clear_cache() == 0


async def test_clear_cache(make_scanner, fake_vt) -> None:
    fake_vt.add(f"/files/{SHA}", CLEAN)
    service = make_scanner()
    await scan(service, ScanTarget.from_hash(SHA))
    assert service.clear_cache() == 1
    await scan(service, ScanTarget.from_hash(SHA))
    assert len(fake_vt.requests) == 2


# -- files and folders -------------------------------------------------------


async def test_file_is_hashed_and_looked_up(make_scanner, fake_vt, file_factory) -> None:
    path = file_factory("sample.exe", b"MZ")
    fake_vt.add(f"/files/{sha256(b'MZ')}", MALICIOUS)
    [result] = await scan(make_scanner(), ScanTarget.from_file_path(str(path)))
    assert (result.item, result.kind, result.file_hash) == (str(path), ScanTargetKind.FILE, sha256(b"MZ"))
    assert result.threat_level is ThreatLevel.MALICIOUS


async def test_missing_file_is_an_error(make_scanner, tmp_path) -> None:
    [result] = await scan(make_scanner(), ScanTarget.from_file_path(str(tmp_path / "gone.bin")))
    assert result.status is ResultStatus.ERROR
    assert "does not exist" in result.message


async def test_identical_files_cost_one_lookup(make_scanner, fake_vt, file_factory) -> None:
    paths = [str(file_factory(f"copy{i}.bin", b"same")) for i in range(5)]
    fake_vt.add(f"/files/{sha256(b'same')}", CLEAN)
    results = await scan(make_scanner(max_workers=5), *(ScanTarget.from_file_path(p) for p in paths))
    assert [r.item for r in results] == paths
    assert {r.stats for r in results} == {CLEAN}
    assert len(fake_vt.requests) == 1


async def test_directory_scan(make_scanner, fake_vt, file_factory, tmp_path) -> None:
    top = file_factory("dir/top.bin", b"top")
    nested = file_factory("dir/sub/nested.bin", b"nested")
    flat = await scan(make_scanner(), target("directory", str(tmp_path / "dir")))
    deep = await scan(make_scanner(), target("directory", str(tmp_path / "dir"), recursive=True))
    assert [r.item for r in flat] == [str(top)]
    assert sorted(r.item for r in deep) == sorted([str(top), str(nested)])


async def test_bad_directory_is_an_error(make_scanner, tmp_path) -> None:
    seen = []
    [result] = await scan(make_scanner(), target("directory", str(tmp_path / "nope")), on_result=seen.append)
    assert result.status is ResultStatus.ERROR
    assert "not a directory" in result.message
    assert seen == [result]


# -- URLs, domains and IPs ---------------------------------------------------


async def test_url_lookup(make_scanner, fake_vt) -> None:
    url = "https://evil.example.com/login"
    fake_vt.add(f"/urls/{vt.url_id(url)}", MALICIOUS, title="Sign in")
    [result] = await scan(make_scanner(), target("url", url))
    assert (result.item, result.kind) == (url, ScanTargetKind.URL)
    assert result.threat_level is ThreatLevel.MALICIOUS
    assert result.details["title"] == "Sign in"


async def test_defanged_url_is_refanged(make_scanner, fake_vt) -> None:
    fake_vt.add(f"/urls/{vt.url_id('http://evil.example.com/x')}", MALICIOUS)
    [result] = await scan(make_scanner(), target("url", "hxxp://evil[.]example[.]com/x"))
    assert result.item == "http://evil.example.com/x"
    assert result.threat_level is ThreatLevel.MALICIOUS


async def test_domain_lookup(make_scanner, fake_vt) -> None:
    categories = {
        "Sophos": "reference",
        "alphaMountain.ai": "Education, Reference (alphaMountain.ai)",
        "X": "reference",
    }
    fake_vt.add("/domains/example.com", CLEAN, categories=categories)
    [result] = await scan(make_scanner(), target("domain", "EXAMPLE.com."))
    assert result.item == "example.com"
    # One list: vendor tags dropped, case-only duplicates merged.
    assert result.details["categories"] == "education, reference"


async def test_ip_lookup(make_scanner, fake_vt) -> None:
    fake_vt.add("/ip_addresses/8.8.8.8", CLEAN, country="US", as_owner="GOOGLE")
    [result] = await scan(make_scanner(), target("ip", " 8.8.8.8 "))
    assert result.details == {"country": "US", "network_owner": "GOOGLE"}


@pytest.mark.parametrize("kind,value,message", [
    ("url", "ftp://example.com", "Invalid URL"),
    ("domain", "not a domain", "Invalid domain"),
    ("ip", "999.1.1.1", "Invalid IP address"),
])
async def test_invalid_network_inputs(make_scanner, fake_vt, kind, value, message) -> None:
    [result] = await scan(make_scanner(), target(kind, value))
    assert result.status is ResultStatus.ERROR and result.message == message
    assert fake_vt.requests == []


# -- errors ------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "WrongCredentialsError", "AuthenticationRequiredError", "UserNotActiveError",
        "QuotaExceededError", "ForbiddenError",
    ],
)
@pytest.mark.parametrize("workers", [1, 4])
async def test_fatal_api_errors_stop_the_scan_unwrapped(make_scanner, fake_vt, code, workers) -> None:
    for h in ("b" * 64, "c" * 64):
        fake_vt.errors[f"/files/{h}"] = vt.APIError(code, "nope")
    with pytest.raises(vt.APIError) as exc_info:
        await scan(make_scanner(max_workers=workers), ScanTarget.from_hash("b" * 64), ScanTarget.from_hash("c" * 64))
    assert exc_info.value.code == code


async def test_other_api_errors_fail_only_that_item(make_scanner, fake_vt) -> None:
    fake_vt.errors[f"/files/{SHA}"] = vt.APIError("TransientError", "try later")
    fake_vt.add(f"/files/{'b' * 64}", CLEAN)
    bad, good = await scan(make_scanner(), ScanTarget.from_hash(SHA), ScanTarget.from_hash("b" * 64))
    assert bad.status is ResultStatus.ERROR and bad.message == "try later (TransientError)"
    assert good.stats == CLEAN


async def test_network_errors_fail_only_that_item(make_scanner, fake_vt) -> None:
    fake_vt.errors[f"/files/{SHA}"] = ConnectionResetError("connection reset")
    [result] = await scan(make_scanner(), ScanTarget.from_hash(SHA))
    assert result.status is ResultStatus.ERROR and result.message == "connection reset"


# -- cancellation ------------------------------------------------------------


async def test_cancelled_before_start(make_scanner, fake_vt) -> None:
    cancel = threading.Event()
    cancel.set()
    results = await scan(
        make_scanner(), ScanTarget.from_hash(SHA), target("domain", "example.com"), cancel_event=cancel
    )
    assert {r.status for r in results} == {ResultStatus.CANCELLED}
    assert fake_vt.requests == []


async def test_cancel_mid_scan_marks_the_rest_cancelled(make_scanner, fake_vt) -> None:
    cancel = threading.Event()
    hashes = [c * 64 for c in "abcd"]
    original = fake_vt.get_object_async

    async def cancel_after_first(path):
        cancel.set()
        return await original(path)

    fake_vt.get_object_async = cancel_after_first
    results = await scan(make_scanner(max_workers=1), *(ScanTarget.from_hash(h) for h in hashes), cancel_event=cancel)
    assert [r.status for r in results] == [ResultStatus.UNDETECTED] + [ResultStatus.CANCELLED] * 3


# -- upload / submit unknown items --------------------------------------------


async def test_unknown_file_is_uploaded_when_enabled(make_scanner, fake_vt, file_factory) -> None:
    path = file_factory("new.exe", b"new")
    [result] = await scan(make_scanner(upload_undetected=True), ScanTarget.from_file_path(str(path)))
    assert result.was_uploaded and result.stats == fake_vt.analysis_stats
    assert result.item == str(path) and result.file_hash == sha256(b"new")
    assert [path for path, _ in fake_vt.uploads] == ["/files"]


@pytest.mark.parametrize("kind", ["file", "url"])
async def test_saved_not_found_is_uploaded_once_uploads_are_on(make_scanner, fake_vt, file_factory, kind) -> None:
    item = ScanTarget.from_file_path(str(file_factory("new.exe", b"new"))) if kind == "file" else target("url", "https://new.example.com/")
    [first] = await scan(make_scanner(), item)  # uploads off: "not found" is saved
    assert first.status is ResultStatus.UNDETECTED
    [second] = await scan(make_scanner(upload_undetected=True), item)  # like re-running with --upload
    assert second.was_uploaded and second.stats == fake_vt.analysis_stats
    assert len(fake_vt.uploads) + len(fake_vt.submitted_urls) == 1


async def test_unknown_file_not_uploaded_by_default(make_scanner, fake_vt, file_factory) -> None:
    path = file_factory("new.exe", b"new")
    [result] = await scan(make_scanner(), ScanTarget.from_file_path(str(path)))
    assert result.status is ResultStatus.UNDETECTED
    assert fake_vt.uploads == []


async def test_upload_filter(make_scanner, fake_vt, file_factory) -> None:
    exe, txt = file_factory("a.exe", b"1"), file_factory("a.txt", b"2")
    service = make_scanner(upload_undetected=True, upload_filter=lambda p: p.endswith(".exe"))
    exe_result, txt_result = await scan(
        service, ScanTarget.from_file_path(str(exe)), ScanTarget.from_file_path(str(txt))
    )
    assert exe_result.was_uploaded
    assert txt_result.status is ResultStatus.UNDETECTED


async def test_hash_lookups_are_never_uploaded(make_scanner, fake_vt) -> None:
    [result] = await scan(make_scanner(upload_undetected=True), ScanTarget.from_hash(SHA))
    assert result.status is ResultStatus.UNDETECTED
    assert fake_vt.uploads == []


async def test_unknown_url_is_submitted_when_enabled(make_scanner, fake_vt) -> None:
    [result] = await scan(make_scanner(upload_undetected=True), target("url", "https://new.example.com/"))
    assert fake_vt.submitted_urls == ["https://new.example.com/"]
    assert result.was_uploaded and result.kind is ScanTargetKind.URL


async def test_after_an_upload_the_next_scan_looks_the_file_up_for_its_details(
    make_scanner, fake_vt, file_factory
) -> None:
    path = file_factory("new.exe", b"new")
    service = make_scanner(upload_undetected=True)
    await scan(service, ScanTarget.from_file_path(str(path)))  # caches "not found", then uploads
    fake_vt.add(f"/files/{sha256(b'new')}", fake_vt.analysis_stats, type_description="Win32 EXE")
    [again] = await scan(make_scanner(), ScanTarget.from_hash(sha256(b"new")))  # uploads off
    assert not again.was_cached  # not the saved "not found", nor a verdict without details
    assert again.details == {"file_type": "Win32 EXE"}


async def test_upload_waits_for_analysis(make_scanner, fake_vt, file_factory, monkeypatch) -> None:
    monkeypatch.setattr("common.service_upload.poll_interval_seconds", lambda _rpm: 0)
    fake_vt.pending_polls = 2
    [result] = await scan(make_scanner(upload_undetected=True), ScanTarget.from_file_path(str(file_factory("n", b"n"))))
    assert result.was_uploaded
    assert sum(p.startswith("/analyses/") for p in fake_vt.requests) == 3


async def test_upload_failure_is_an_item_error(make_scanner, fake_vt, file_factory) -> None:
    fake_vt.upload_error = ConnectionError("upload broke")
    [result] = await scan(make_scanner(upload_undetected=True), ScanTarget.from_file_path(str(file_factory("n", b"n"))))
    assert result.status is ResultStatus.ERROR
    assert result.message == "Upload failed: upload broke"


async def test_fatal_upload_error_stops_the_scan(make_scanner, fake_vt, file_factory) -> None:
    fake_vt.upload_error = vt.APIError("QuotaExceededError", "quota")
    with pytest.raises(vt.APIError):
        await scan(make_scanner(upload_undetected=True), ScanTarget.from_file_path(str(file_factory("n", b"n"))))


async def test_upload_timeout(make_scanner, fake_vt, file_factory, monkeypatch) -> None:
    monkeypatch.setattr("common.service_upload.poll_interval_seconds", lambda _rpm: 0)
    fake_vt.pending_polls = 10**6
    clock = iter(range(0, 10**6, 60))
    monkeypatch.setattr("common.service_upload.monotonic", lambda: next(clock))
    service = make_scanner(upload_undetected=True, upload_timeout_minutes=2)
    [result] = await scan(service, ScanTarget.from_file_path(str(file_factory("n", b"n"))))
    assert result.status is ResultStatus.ERROR
    assert result.message == "Uploaded, but VirusTotal had no verdict after 2 minute(s): scan it again later"


async def test_cancel_while_waiting_for_analysis(make_scanner, fake_vt, file_factory) -> None:
    cancel = threading.Event()
    fake_vt.pending_polls = 10**6
    service = make_scanner(upload_undetected=True)

    async def cancel_soon():
        await asyncio.sleep(0.05)
        cancel.set()

    async with service:
        _, results = await asyncio.gather(
            cancel_soon(),
            service.scan_targets([ScanTarget.from_file_path(str(file_factory("n", b"n")))], cancel_event=cancel),
        )
    assert results[0].status is ResultStatus.CANCELLED


async def test_submit_files_and_urls(make_scanner, fake_vt, file_factory) -> None:
    sample = file_factory("a.bin", b"a")
    targets = [
        ScanTarget.from_file_path(str(sample)),
        ScanTarget(ScanTargetKind.URL, "hxxps://evil[.]example[.]com/x"),
        ScanTarget(ScanTargetKind.DOMAIN, "evil.example.com"),
    ]
    seen = []
    async with make_scanner() as service:
        results = await service.submit(targets, on_result=seen.append)
    file_result, url_result, domain_result = results
    assert (file_result.item, file_result.file_hash, file_result.was_uploaded) == (str(sample), sha256(b"a"), True)
    assert (url_result.item, url_result.was_uploaded) == ("https://evil.example.com/x", True)
    assert (file_result.message, url_result.message) == (
        "Uploaded to VirusTotal and scanned",
        "Submitted to VirusTotal and scanned",
    )
    assert domain_result.status is ResultStatus.ERROR
    assert len(seen) == 3


async def test_submit_missing_file(make_scanner, tmp_path) -> None:
    async with make_scanner() as service:
        [result] = await service.submit([ScanTarget.from_file_path(str(tmp_path / "gone"))])
    assert result.status is ResultStatus.ERROR


async def test_submit_after_cancel(make_scanner, file_factory) -> None:
    cancel = threading.Event()
    cancel.set()
    async with make_scanner() as service:
        [result] = await service.submit([ScanTarget.from_file_path(str(file_factory("a")))], cancel_event=cancel)
    assert result.status is ResultStatus.CANCELLED


async def test_session_closes_client(make_scanner, fake_vt) -> None:
    async with make_scanner():
        pass
    assert fake_vt.closed


# -- edge cases ----------------------------------------------------------------


async def test_a_file_is_uploaded_even_when_its_hash_is_looked_up_first(make_scanner, fake_vt, file_factory) -> None:
    sample = file_factory("new.exe", b"brand new")
    results = await scan(
        make_scanner(upload_undetected=True, max_workers=1),
        target("hash", sha256(b"brand new")),
        ScanTarget.from_file_path(str(sample)),
    )
    assert [r.was_uploaded for r in results] == [False, True]
    assert len(fake_vt.uploads) == 1


async def test_a_file_the_filter_allows_is_uploaded_despite_an_identical_one_it_excludes(
    make_scanner, fake_vt, file_factory
) -> None:
    excluded = file_factory("a.txt", b"same bytes")
    allowed = file_factory("b.exe", b"same bytes")
    service = make_scanner(upload_undetected=True, upload_filter=lambda path: path.endswith(".exe"))
    results = await scan(service, ScanTarget.from_file_path(str(excluded)), ScanTarget.from_file_path(str(allowed)))
    assert results[1].was_uploaded
    assert len(fake_vt.uploads) == 1


async def test_identical_uploadable_files_are_uploaded_once(make_scanner, fake_vt, file_factory) -> None:
    files = [file_factory(f"{n}.exe", b"twins") for n in "ab"]
    results = await scan(make_scanner(upload_undetected=True), *(ScanTarget.from_file_path(str(f)) for f in files))
    assert all(r.was_uploaded for r in results)
    assert len(fake_vt.uploads) == 1


async def test_odd_values_from_virustotal_fail_nothing(make_scanner, fake_vt) -> None:
    fake_vt.add("/domains/old.example.com", CLEAN, creation_date=-946080000)  # 1940
    fake_vt.add("/domains/future.example.com", CLEAN, creation_date=10**13)  # milliseconds
    fake_vt.objects["/domains/nulls.example.com"] = {"last_analysis_stats": {"malicious": None, "harmless": 50}}
    results = await scan(
        make_scanner(), *(target("domain", d) for d in ("old.example.com", "future.example.com", "nulls.example.com"))
    )
    assert [r.status for r in results] == [ResultStatus.OK] * 3
    assert results[0].details["created"] == "1940-01-09"
    assert "created" not in results[1].details
    assert (results[2].malicious, results[2].harmless) == (0, 50)


async def test_cancel_does_not_wait_for_the_rate_limit(make_scanner, fake_vt) -> None:
    cancel = threading.Event()
    original = fake_vt.get_object_async
    first_sent: list[float] = []

    async def cancel_while_the_rest_wait(path):
        if not first_sent:
            first_sent.append(asyncio.get_running_loop().time())
            threading.Timer(0.3, cancel.set).start()
        return await original(path)

    fake_vt.get_object_async = cancel_while_the_rest_wait
    service = make_scanner(requests_per_minute=1, max_workers=3)
    results = await scan(service, *(target("hash", c * 64) for c in "abc"), cancel_event=cancel)
    assert asyncio.get_running_loop().time() - first_sent[0] < 2
    assert len(fake_vt.requests) == 1  # nothing is sent after Cancel
    assert sorted(r.status for r in results).count(ResultStatus.CANCELLED) == 2


async def test_a_file_that_changes_during_upload_is_not_given_the_new_verdict(
    make_scanner, fake_vt, file_factory
) -> None:
    sample = file_factory("growing.exe", b"version 1")
    original_post = fake_vt.post_async

    async def post_then_change(path, data=None):
        sample.write_bytes(b"version 2")
        return await original_post(path, data)

    fake_vt.post_async = post_then_change
    [result] = await scan(make_scanner(upload_undetected=True), ScanTarget.from_file_path(str(sample)))
    assert result.status is ResultStatus.ERROR
    assert "changed while it was being uploaded" in result.message
    [again] = await scan(make_scanner(), target("hash", sha256(b"version 1")))
    assert not again.was_cached  # no verdict was saved under the old hash


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="NTFS junctions")
def test_folder_scans_do_not_follow_junctions(tmp_path) -> None:
    import subprocess

    from common.service_scan import list_directory

    (tmp_path / "sub").mkdir()
    (tmp_path / "one.txt").write_text("x")
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(tmp_path / "sub" / "loop"), str(tmp_path)], check=True, capture_output=True
    )
    assert list_directory(str(tmp_path), recursive=True) == [str(tmp_path / "one.txt")]


def test_threat_label_without_a_suggested_label() -> None:
    from common.service_results import extract_details
    from tests.helpers import vt_object

    classification = {
        "popular_threat_category": [{"count": 2, "value": "dropper"}, {"count": 5, "value": "trojan"}],
        "popular_threat_name": [{"count": 3, "value": "emotet"}],
    }
    obj = vt_object("file", "x", {"popular_threat_classification": classification, "type_description": "Win32 EXE"})
    assert extract_details(ScanTargetKind.FILE, obj) == {"threat_label": "trojan.emotet", "file_type": "Win32 EXE"}


def test_empty_vendor_categories_are_skipped() -> None:
    from common.service_results import extract_details
    from tests.helpers import vt_object

    obj = vt_object("domain", "x", {"categories": {"A": "", "B": "news", "C": "News, , blogs"}})
    assert extract_details(ScanTargetKind.DOMAIN, obj) == {"categories": "blogs, news"}


def test_listing_a_folder_stops_when_cancelled(tmp_path) -> None:
    from common.rate_limit import ScanCancelledError
    from common.service_scan import list_directory

    (tmp_path / "a.txt").write_text("x")
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        list_directory(str(tmp_path), recursive=True, cancel_event=cancel)


async def test_a_folder_cancelled_while_listed_reports_cancelled(make_scanner, tmp_path) -> None:
    (tmp_path / "a.txt").write_text("x")
    cancel = threading.Event()
    cancel.set()
    async with make_scanner() as service:
        [result] = await service.scan_targets([target("directory", str(tmp_path), recursive=True)], cancel_event=cancel)
    assert result.status is ResultStatus.CANCELLED


# -- folders that can't be fully read --------------------------------------------------


@pytest.fixture
def unreadable(monkeypatch):
    """Make listing the given folders fail with "Access is denied", as a locked folder would."""
    import os

    locked: set[str] = set()
    real_scandir = os.scandir

    def scandir(path="."):
        if os.path.normcase(os.fspath(path)) in locked:
            raise PermissionError(13, "Access is denied", os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    return lambda folder: locked.add(os.path.normcase(str(folder)))


def test_a_locked_subfolder_raises_unless_errors_are_collected(tmp_path, unreadable) -> None:
    from common.service_scan import list_directory

    (tmp_path / "locked").mkdir()
    (tmp_path / "a.txt").write_text("x")
    unreadable(tmp_path / "locked")
    with pytest.raises(PermissionError):
        list_directory(str(tmp_path), recursive=True)
    errors: list[OSError] = []
    assert list_directory(str(tmp_path), recursive=True, on_error=errors.append) == [str(tmp_path / "a.txt")]
    assert [e.filename for e in errors] == [str(tmp_path / "locked")]


def test_a_locked_root_folder_raises_even_when_errors_are_collected(tmp_path, unreadable) -> None:
    from common.service_scan import list_directory

    unreadable(tmp_path)
    with pytest.raises(PermissionError):
        list_directory(str(tmp_path), recursive=True, on_error=lambda _e: None)


async def test_a_locked_subfolder_becomes_an_error_result(make_scanner, fake_vt, tmp_path, unreadable) -> None:
    folder = tmp_path / "scanned"  # apart from the test's cache in tmp_path
    (folder / "locked").mkdir(parents=True)
    (folder / "a.txt").write_bytes(b"a")
    fake_vt.add(f"/files/{sha256(b'a')}", CLEAN)
    unreadable(folder / "locked")
    results = await scan(make_scanner(), target("directory", str(folder), recursive=True))
    assert [(r.item, r.threat_level) for r in results] == [
        (str(folder / "locked"), ThreatLevel.ERROR),
        (str(folder / "a.txt"), ThreatLevel.CLEAN),
    ]
    assert "Access is denied" in results[0].message


async def test_an_empty_folder_gets_a_result(make_scanner, tmp_path) -> None:
    (tmp_path / "empty").mkdir()
    results = await scan(make_scanner(), target("directory", str(tmp_path / "empty")))
    assert [(r.item, r.threat_level, r.message) for r in results] == [
        (str(tmp_path / "empty"), ThreatLevel.ERROR, "No files in this folder")
    ]
