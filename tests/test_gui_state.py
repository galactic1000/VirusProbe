import os

import pytest

from common.models import ScanResult, ScanTarget, Stats, ThreatLevel
from common.models import ScanTargetKind as K
from common.service_results import canceled_result, error_result, found_result, not_found_result
from gui.state import PENDING, SCANNING, ItemList, Row, search_text, virustotal_link


def _file(path: str = "C:/samples/a.exe") -> ScanTarget:
    return ScanTarget(K.FILE, path)


def test_add_ignores_duplicates() -> None:
    items = ItemList()
    first = items.add(ScanTarget(K.DOMAIN, "a.example.com"))
    assert first is not None and first.status == PENDING
    assert items.add(ScanTarget(K.DOMAIN, "a.example.com")) is None
    assert items.add(ScanTarget(K.URL, "a.example.com")) is not None  # same text, different kind
    assert len(items) == 2


def test_file_duplicates_match_on_resolved_path(tmp_path) -> None:
    items = ItemList()
    assert items.add(_file(str(tmp_path / "a.bin"))) is not None
    assert items.add(_file(os.path.join(str(tmp_path), ".", "a.bin"))) is None


def test_remove_and_clear_allow_re_adding() -> None:
    items = ItemList()
    row = items.add(ScanTarget(K.IP, "8.8.8.8"))
    items.remove([row.iid, "missing"])
    assert len(items) == 0
    assert items.add(ScanTarget(K.IP, "8.8.8.8")) is not None
    items.clear()
    assert not len(items)


def test_apply_records_result_and_verdict() -> None:
    items = ItemList()
    row = items.add(ScanTarget(K.HASH, "a" * 64))
    row.status = SCANNING
    items.apply(row.iid, found_result(K.HASH, "a" * 64, Stats(12, 0, 50, 10), file_hash="a" * 64))
    assert row.status == "Malicious"
    assert row.hits == "12/72"
    assert items.pending() == []
    assert items.results() == [row.result]
    assert items.counts() == {ThreatLevel.MALICIOUS: 1}


def test_canceled_result_puts_item_back_in_queue() -> None:
    items = ItemList()
    row = items.add(_file())
    row.status = SCANNING
    items.apply(row.iid, canceled_result(K.FILE, row.target.value))
    assert row.status == PENDING and row.result is None
    assert items.pending() == [row]


def test_apply_for_removed_row_is_ignored() -> None:
    assert ItemList().apply("row99", error_result(K.URL, "x", "boom")) is None


def test_requeue_unfinished_keeps_finished_rows() -> None:
    items = ItemList()
    done = items.add(ScanTarget(K.DOMAIN, "done.example.com"))
    stuck = items.add(ScanTarget(K.DOMAIN, "stuck.example.com"))
    done.status = stuck.status = SCANNING
    items.apply(done.iid, found_result(K.DOMAIN, "done.example.com", Stats(0, 0, 10, 0)))
    assert items.requeue_unfinished() == [stuck]
    assert (done.status, stuck.status) == ("Clean", PENDING)


def test_submittable_only_not_found_files_and_urls() -> None:
    items = ItemList()
    rows = {
        kind: items.add(target)
        for kind, target in [
            (K.FILE, _file()),
            (K.URL, ScanTarget(K.URL, "http://a.example.com/")),
            (K.DOMAIN, ScanTarget(K.DOMAIN, "a.example.com")),
        ]
    }
    for row in rows.values():
        items.apply(row.iid, not_found_result(row.kind, row.target.value))
    clean = items.add(_file("C:/samples/b.exe"))
    items.apply(clean.iid, found_result(K.FILE, "x", Stats(0, 0, 5, 0)))
    assert items.submittable() == [rows[K.FILE], rows[K.URL]]
    assert items.submittable([rows[K.URL].iid, clean.iid, "gone"]) == [rows[K.URL]]


def test_row_display_fields() -> None:
    row = Row("row1", _file("C:/samples/setup.exe"))
    assert (row.name, row.hits, row.file_hash, row.threat_level) == ("setup.exe", "—", "", None)
    row.result = found_result(K.FILE, "x", Stats(1, 2, 3, 4), file_hash="b" * 64)
    assert (row.hits, row.file_hash) == ("1/10", "b" * 64)  # malicious only, like virustotal.com
    assert Row("row2", ScanTarget(K.HASH, "c" * 32)).file_hash == "c" * 32


@pytest.mark.parametrize(("kind", "value", "file_hash", "expected"), [
    (K.FILE, "C:/a.exe", "f" * 64, "https://www.virustotal.com/gui/file/" + "f" * 64),
    (K.FILE, "C:/Users/me/tax return.pdf", "", None),  # not hashed yet: never the path
    (K.HASH, "e" * 32, "", "https://www.virustotal.com/gui/file/" + "e" * 32),
    (K.DOMAIN, "a.example.com", "", "https://www.virustotal.com/gui/domain/a.example.com"),
    (K.IP, "2001:db8::1", "", "https://www.virustotal.com/gui/ip-address/2001:db8::1"),
    (K.URL, "http://a.example.com/?q=1", "", "https://www.virustotal.com/gui/search/http%3A%2F%2Fa.example.com%2F%3Fq%3D1"),
])
def test_virustotal_link(kind, value, file_hash, expected) -> None:
    assert virustotal_link(kind, value, file_hash) == expected


@pytest.mark.parametrize(
    ("target", "file_hash", "what"),
    [
        (ScanTarget(K.FILE, "C:/a.exe"), "", "path"),
        (ScanTarget(K.FILE, "C:/a.exe"), "f" * 64, "hash"),
        (ScanTarget(K.HASH, "d" * 64), "", "hash"),
        (ScanTarget(K.URL, "https://example.com/"), "", "URL"),
        (ScanTarget(K.DOMAIN, "example.com"), "", "domain"),
        (ScanTarget(K.IP, "8.8.8.8"), "", "IP"),
    ],
)
def test_copy_names_what_it_copies(target, file_hash, what) -> None:
    row = Row("row1", target)
    if file_hash:
        row.result = found_result(target.kind, target.value, Stats(0, 0, 1, 0), file_hash=file_hash)
    assert row.copy_what == what


def test_search_looks_in_the_full_path_and_the_hash() -> None:
    result = ScanResult("C:/Scans/Invoice.exe", K.FILE, file_hash="AB12CD")
    assert search_text(Row("a", _file("C:/Scans/Invoice.exe"), result=result)) == "c:/scans/invoice.exe\nab12cd"
