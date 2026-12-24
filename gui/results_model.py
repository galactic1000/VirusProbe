"""The results table's data for Qt: the item list as a model, and a proxy that sorts and filters it."""

from functools import lru_cache
from typing import override
lazy import re
lazy from collections.abc import Iterable, Sequence
lazy from itertools import groupby

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QObject, QSortFilterProxyModel, Qt

from common import ThreatLevel
lazy from common import ResultStatus, ScanResult, ScanTarget

lazy from .state import ItemList, Row, search_text

ITEM, TYPE, HITS, VERDICT = range(4)
HEADERS = ("Item", "Type", "Hits", "Verdict")
ROW_ROLE = Qt.ItemDataRole.UserRole  # the whole Row, for painting
_ROOT = QModelIndex()

# Sorted by verdict, the worst comes first.
_SEVERITY = frozendict({
    level: rank
    for rank, level in enumerate((
        ThreatLevel.MALICIOUS, ThreatLevel.SUSPICIOUS, ThreatLevel.NOT_FOUND,
        ThreatLevel.CLEAN, ThreatLevel.ERROR, ThreatLevel.CANCELED,
    ))
})


class ResultsTableModel(QAbstractTableModel):
    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.items = ItemList()
        self.rows: list[Row] = []
        self._positions: dict[str, int] = {}

    @override
    def rowCount(self, parent: QModelIndex = _ROOT) -> int:
        return 0 if parent.isValid() else len(self.rows)

    @override
    def columnCount(self, parent: QModelIndex = _ROOT) -> int:
        return 0 if parent.isValid() else len(HEADERS)

    @override
    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> object:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return HEADERS[section]
        return None

    @override
    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> object:
        row, column = self.rows[index.row()], index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return (row.name, row.kind.label, row.hits, row.status)[column]
        return row if role == ROW_ROLE else None

    def add(self, targets: Iterable[ScanTarget]) -> int:
        """How many were new to the list."""
        new = [row for row in map(self.items.add, targets) if row is not None]
        if new:
            first = len(self.rows)
            self.beginInsertRows(_ROOT, first, first + len(new) - 1)
            self.rows += new
            self._reindex()
            self.endInsertRows()
        return len(new)

    def remove(self, rows: Sequence[Row]) -> None:
        self.items.remove(row.iid for row in rows)
        positions = sorted(self._positions[row.iid] for row in rows)
        blocks = [[i for _, i in block] for _, block in groupby(enumerate(positions), lambda pair: pair[1] - pair[0])]
        for block in reversed(blocks):
            self.beginRemoveRows(_ROOT, block[0], block[-1])
            del self.rows[block[0]:block[-1] + 1]
            self.endRemoveRows()
        self._reindex()

    def clear(self) -> None:
        self.beginResetModel()
        self.items.clear()
        self.rows.clear()
        self._reindex()
        self.endResetModel()

    def apply(self, iid: str, result: ScanResult) -> None:
        if (row := self.items.apply(iid, result)) is not None:
            self.changed([row])

    def changed(self, rows: Sequence[Row]) -> None:
        if rows:
            positions = [self._positions[row.iid] for row in rows]
            self.dataChanged.emit(self.index(min(positions), ITEM), self.index(max(positions), VERDICT))

    def _reindex(self) -> None:
        self._positions = {row.iid: position for position, row in enumerate(self.rows)}


class ResultsFilterProxyModel(QSortFilterProxyModel):
    """Ties, and an unsorted table, stay in the order added."""

    def __init__(self, parent: QObject, model: ResultsTableModel) -> None:
        super().__init__(parent)
        self.level: ThreatLevel | None = None  # None shows everything
        self.query = ""
        self._rows = model.rows
        self.setSourceModel(model)

    def set_filter(self, level: ThreatLevel | None, query: str) -> None:
        self.beginFilterChange()
        self.level, self.query = level, query.strip().casefold()
        self.endFilterChange()

    @override
    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        row = self._rows[source_row]
        return (self.level is None or row.threat_level is self.level) and self.query in search_text(row)

    @override
    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        column = left.column()
        return sort_key(self._rows[left.row()], column) < sort_key(self._rows[right.row()], column)


def sort_key(row: Row, column: int) -> tuple:
    """The first click's order: A to Z, most hits, worst verdict. Items not checked yet go last."""
    if column == TYPE:
        return (row.kind.label,)
    if column == ITEM:
        return _name_key(row.name)
    if column == VERDICT:
        return (_SEVERITY.get(row.threat_level, len(_SEVERITY)),)
    if row.result is None or row.result.status is not ResultStatus.OK:
        return (1,)
    return 0, -row.result.malicious, -sum(row.result.stats)


@lru_cache(maxsize=20_000)
def _name_key(text: str) -> tuple:
    """Case-insensitive, with numbers inside compared as numbers: report2 before report10."""
    parts = re.split(r"(\d+)", text.casefold())  # text and numbers alternate
    return tuple(int(part) if i % 2 else part for i, part in enumerate(parts))
