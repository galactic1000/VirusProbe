"""The results table's model and proxy: what it shows, and in which order."""

import pytest
from PySide6.QtCore import QObject, Qt

from common.models import ScanTarget, Stats, ThreatLevel
from common.models import ScanTargetKind as K
from common.service_results import found_result
from gui.results_model import HITS, ITEM, VERDICT, ResultsFilterProxyModel, ResultsTableModel

UP, DOWN = Qt.SortOrder.AscendingOrder, Qt.SortOrder.DescendingOrder


@pytest.fixture
def table(qapp):
    parent = QObject()
    model = ResultsTableModel(parent)
    yield ResultsFilterProxyModel(parent, model), model


def _shown(proxy) -> list[str]:
    return [proxy.index(row, ITEM).data() for row in range(proxy.rowCount())]


def _add(model, **malicious: int | None) -> None:
    """One domain per name, with its number of malicious hits (None: not checked)."""
    model.add([ScanTarget(K.DOMAIN, name) for name in malicious])
    for row in model.rows:
        if (hits := malicious.get(row.name)) is not None:
            model.apply(row.iid, found_result(K.DOMAIN, row.name, Stats(hits, 0, 90 - hits, 0)))


def test_sorting_puts_the_worst_first_and_can_go_back_to_the_order_added(table) -> None:
    proxy, model = table
    _add(model, new=None, few=2, none=0, many=40, none2=0)
    proxy.sort(HITS, UP)
    assert _shown(proxy) == ["many", "few", "none", "none2", "new"]  # ties stay as added
    proxy.sort(HITS, DOWN)
    assert _shown(proxy) == ["new", "none", "none2", "few", "many"]
    proxy.sort(VERDICT, UP)
    assert _shown(proxy) == ["many", "few", "none", "none2", "new"]
    proxy.sort(-1)
    assert _shown(proxy) == ["new", "few", "none", "many", "none2"]


def test_numbers_in_names_sort_as_numbers(table) -> None:
    proxy, model = table
    model.add([ScanTarget(K.FILE, f"C:/{name}") for name in ("report10.pdf", "Report2.pdf", "9.txt", "report2b.pdf")])
    proxy.sort(ITEM, UP)
    assert _shown(proxy) == ["9.txt", "Report2.pdf", "report2b.pdf", "report10.pdf"]


def test_a_result_moves_its_row_to_its_sorted_place(table) -> None:
    proxy, model = table
    _add(model, a=1, b=None, c=9)
    proxy.sort(HITS, UP)
    model.apply(model.rows[1].iid, found_result(K.DOMAIN, "b", Stats(5, 0, 85, 0)))
    assert _shown(proxy) == ["c", "b", "a"]


def test_search_and_verdict_narrow_the_table_together(table) -> None:
    proxy, model = table
    _add(model, bad1=40, good=0, bad2=40)
    proxy.set_filter(ThreatLevel.MALICIOUS, "")
    assert _shown(proxy) == ["bad1", "bad2"]
    proxy.set_filter(ThreatLevel.MALICIOUS, " BAD2 ")
    assert _shown(proxy) == ["bad2"]
    proxy.set_filter(None, "")
    assert _shown(proxy) == ["bad1", "good", "bad2"]


def test_scattered_rows_are_removed_and_the_rest_still_update(table) -> None:
    proxy, model = table
    _add(model, a=None, b=None, c=None, d=None, e=None)
    model.remove([model.rows[i] for i in (3, 0, 1)])
    assert _shown(proxy) == ["c", "e"]
    model.apply(model.rows[1].iid, found_result(K.DOMAIN, "e", Stats(0, 0, 90, 0)))
    assert proxy.index(1, VERDICT).data() == "Clean"
    assert model.add([ScanTarget(K.DOMAIN, "a"), ScanTarget(K.DOMAIN, "c")]) == 1  # c is still there
