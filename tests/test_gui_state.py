import os

import pytest

from common.models import ScanResult, ScanTarget, ScanTargetKind, Stats, ThreatLevel
from common.service_results import cancelled_result, error_result, found_result, not_found_result
from gui.state import PENDING, SCANNING, ItemList, Row, TableRows, search_text, sort_keys, virustotal_link

K = ScanTargetKind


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
    assert list(items) == []


def test_apply_records_result_and_verdict() -> None:
    items = ItemList()
    row = items.add(ScanTarget(K.HASH, "a" * 64))
    items.set_status([row], SCANNING)
    items.apply(row.iid, found_result(K.HASH, "a" * 64, Stats(12, 0, 50, 10), file_hash="a" * 64))
    assert row.status == "Malicious"
    assert row.hits == "12/72"
    assert items.pending() == []
    assert items.results() == [row.result]
    assert items.counts() == {ThreatLevel.MALICIOUS: 1}


def test_cancelled_result_puts_item_back_in_queue() -> None:
    items = ItemList()
    row = items.add(_file())
    items.set_status([row], SCANNING)
    items.apply(row.iid, cancelled_result(K.FILE, row.target.value))
    assert row.status == PENDING and row.result is None
    assert items.pending() == [row]


def test_apply_for_removed_row_is_ignored() -> None:
    assert ItemList().apply("row99", error_result(K.URL, "x", "boom")) is None


def test_requeue_unfinished_keeps_finished_rows() -> None:
    items = ItemList()
    done = items.add(ScanTarget(K.DOMAIN, "done.example.com"))
    stuck = items.add(ScanTarget(K.DOMAIN, "stuck.example.com"))
    items.set_status([done, stuck], SCANNING)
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
    assert (row.hits, row.file_hash) == ("1/10", "b" * 64)  # malicious only, as on virustotal.com
    assert Row("row2", ScanTarget(K.HASH, "c" * 32)).file_hash == "c" * 32


@pytest.mark.parametrize("kind,value,file_hash,expected", [
    (K.FILE, "C:/a.exe", "f" * 64, "https://www.virustotal.com/gui/file/" + "f" * 64),
    (K.FILE, "C:/Users/me/tax return.pdf", "", None),  # not hashed yet: never the path
    (K.HASH, "e" * 32, "", "https://www.virustotal.com/gui/file/" + "e" * 32),
    (K.DOMAIN, "a.example.com", "", "https://www.virustotal.com/gui/domain/a.example.com"),
    (K.IP, "2001:db8::1", "", "https://www.virustotal.com/gui/ip-address/2001:db8::1"),
    (K.URL, "http://a.example.com/?q=1", "", "https://www.virustotal.com/gui/search/http%3A%2F%2Fa.example.com%2F%3Fq%3D1"),
])
def test_virustotal_link(kind, value, file_hash, expected) -> None:
    assert virustotal_link(kind, value, file_hash) == expected


def _table(**levels: ThreatLevel | None) -> TableRows:
    table = TableRows()
    for iid, level in levels.items():
        table.update(iid, level)
    return table


def test_filter_shows_everything_by_default() -> None:
    table = _table(a=ThreatLevel.MALICIOUS, b=None, c=ThreatLevel.CLEAN)
    assert table.shown() == table.all() == ["a", "b", "c"]


def test_filter_shows_one_verdict_in_the_order_added() -> None:
    table = _table(a=ThreatLevel.MALICIOUS, b=ThreatLevel.CLEAN, c=ThreatLevel.MALICIOUS, d=None)
    table.level = ThreatLevel.MALICIOUS
    assert table.shown() == ["a", "c"]
    assert not table.shows("d")  # not checked yet: only under All


def test_a_row_shown_again_goes_back_to_its_place() -> None:
    table = _table(a=ThreatLevel.MALICIOUS, b=None, c=ThreatLevel.MALICIOUS, d=None)
    table.level = ThreatLevel.MALICIOUS
    on_show = table.shown()
    table.update("b", ThreatLevel.MALICIOUS)  # its result arrives while the filter is on
    assert table.index_among("b", on_show) == 1  # between a and c
    table.update("d", ThreatLevel.MALICIOUS)
    assert table.index_among("d", on_show) == 2  # after both


def test_a_changed_verdict_keeps_the_original_place() -> None:
    table = _table(a=ThreatLevel.ERROR, b=ThreatLevel.CLEAN)
    table.update("a", ThreatLevel.CLEAN)  # retried
    assert table.all() == ["a", "b"]
    table.level = ThreatLevel.CLEAN
    assert table.shown() == ["a", "b"]


def test_removed_rows_are_forgotten() -> None:
    table = _table(a=None, b=None, c=None)
    table.remove(["b", "missing"])
    assert table.all() == ["a", "c"]
    assert len(table) == 2
    table.clear()
    assert len(table) == 0


def _checked(iid: str, value: str, malicious: int = 0, total: int = 90, level=ThreatLevel.CLEAN, kind=K.DOMAIN) -> Row:
    result = ScanResult(value, kind, malicious=malicious, undetected=total - malicious, threat_level=level)
    return Row(iid, ScanTarget(kind, value), result=result)


def _sorted_table(*rows: Row) -> TableRows:
    table = TableRows()
    for row in rows:
        table.update(row.iid, row.threat_level, sort_keys(row))
    return table


def test_sorting_cycles_through_both_ways_and_back_to_the_order_added() -> None:
    table = _sorted_table(_checked("b", "b.example"), _checked("c", "C.example"), _checked("a", "a.example"))
    table.toggle_sort("item")
    assert table.shown() == ["a", "b", "c"]  # A to Z, ignoring case
    table.toggle_sort("item")
    assert table.shown() == ["c", "b", "a"]
    table.toggle_sort("item")
    assert table.sort is None
    assert table.shown() == ["b", "c", "a"]
    table.toggle_sort("item")
    table.toggle_sort("type")  # another column starts again from its first order
    assert table.sort == ("type", False)


def test_numbers_in_names_sort_as_numbers() -> None:
    names = {"a": "report10.pdf", "b": "Report2.pdf", "c": "10.0.0.1", "d": "9.1.1.1", "e": "report2b.pdf"}
    table = _sorted_table(*(_checked(iid, name) for iid, name in names.items()))
    table.toggle_sort("item")
    assert table.shown() == ["d", "c", "b", "e", "a"]


def test_hits_and_verdict_put_the_worst_first_and_unchecked_rows_last() -> None:
    table = _sorted_table(
        Row("pending", ScanTarget(K.DOMAIN, "new.example")),
        _checked("few", "few.example", malicious=2, level=ThreatLevel.SUSPICIOUS),
        _checked("none", "none.example"),
        _checked("many", "many.example", malicious=40, level=ThreatLevel.MALICIOUS),
    )
    table.toggle_sort("hits")
    assert table.shown() == ["many", "few", "none", "pending"]
    table.toggle_sort("hits")
    assert table.shown() == ["pending", "none", "few", "many"]
    table.toggle_sort("hits")
    table.toggle_sort("verdict")
    assert table.shown() == ["many", "few", "none", "pending"]


def test_rows_that_sort_alike_keep_the_order_added_both_ways() -> None:
    table = _sorted_table(*(_checked(iid, f"{iid}.example") for iid in "xyz"))
    table.toggle_sort("type")
    assert table.shown() == ["x", "y", "z"]
    table.toggle_sort("type")
    assert table.shown() == ["x", "y", "z"]


def test_a_new_or_changed_row_goes_to_its_sorted_place() -> None:
    table = _sorted_table(_checked("a", "a.example", malicious=1), _checked("c", "c.example", malicious=9))
    table.toggle_sort("hits")
    on_show = table.shown()
    assert on_show == ["c", "a"]
    row = _checked("b", "b.example", malicious=5)
    table.update(row.iid, row.threat_level, sort_keys(row))
    assert table.index_among("b", on_show) == 1  # between 9 and 1 hits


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


def test_search_narrows_what_the_verdict_filter_shows() -> None:
    table = TableRows()
    table.update("a", ThreatLevel.CLEAN, text="c:/scans/report.pdf\n")
    table.update("b", ThreatLevel.MALICIOUS, text="c:/scans/invoice.exe\nab12cd")
    table.update("c", ThreatLevel.MALICIOUS, text="c:/old/report2.pdf\n")
    table.query = "report"
    assert table.shown() == ["a", "c"]
    table.level = ThreatLevel.MALICIOUS
    assert table.shown() == ["c"]
    table.query = "ab12"
    assert table.shown() == ["b"]
    table.query = ""
    assert table.shown() == ["b", "c"]
