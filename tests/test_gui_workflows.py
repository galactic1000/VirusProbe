"""run_batch, driven through a real ScannerService and a fake VirusTotal."""

import hashlib
from threading import Event

from common.models import ResultStatus, ScanTarget, Stats
from common.models import ScanTargetKind as K
from gui.workflows import run_batch


async def test_results_come_back_with_their_row_ids(make_scanner, fake_vt, file_factory) -> None:
    sample = file_factory("a.bin", b"a")
    fake_vt.add(f"/files/{hashlib.sha256(b'a').hexdigest()}", Stats(5, 0, 50, 5))
    fake_vt.add("/domains/a.example.com", Stats(0, 0, 60, 0))
    targets = {
        "row1": ScanTarget.from_file_path(str(sample)),
        "row2": ScanTarget(K.DOMAIN, "a.example.com"),
        "row3": ScanTarget(K.HASH, "b" * 64),
        "row4": ScanTarget(K.IP, "203.0.113.7"),
    }
    seen = {}
    await run_batch(make_scanner(), targets, lambda iid, result: seen.setdefault(iid, result), Event())
    assert set(seen) == set(targets)
    assert seen["row1"].malicious == 5
    assert seen["row2"].status is ResultStatus.OK
    assert seen["row3"].status is ResultStatus.NOT_FOUND


async def test_submit_mode_uploads(make_scanner, fake_vt, file_factory) -> None:
    sample = file_factory("new.bin", b"new")
    seen = {}
    targets = {"row1": ScanTarget.from_file_path(str(sample)), "row2": ScanTarget(K.URL, "http://new.example.com/")}
    await run_batch(make_scanner(), targets, seen.__setitem__, Event(), submit=True)
    assert seen["row1"].was_uploaded and seen["row2"].was_uploaded
    assert fake_vt.submitted_urls == ["http://new.example.com/"]


async def test_cancelled_before_start(make_scanner) -> None:
    cancel = Event()
    cancel.set()
    seen = {}
    await run_batch(make_scanner(), {"row1": ScanTarget(K.DOMAIN, "a.example.com")}, seen.__setitem__, cancel)
    assert seen["row1"].status is ResultStatus.CANCELLED
