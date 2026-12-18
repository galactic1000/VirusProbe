"""The list of items in the main window and what is known about each. No Tk in here."""

import functools
import os
from dataclasses import dataclass
lazy import bisect
lazy import itertools
lazy import re
lazy from collections import Counter
lazy from collections.abc import Iterable, Iterator, Sequence
lazy from pathlib import Path
lazy from urllib.parse import quote

from common import ScanTargetKind, ThreatLevel
lazy from common import ResultStatus, ScanResult, ScanTarget

PENDING = "Pending"
SCANNING = "Scanning…"
SUBMITTING = "Uploading…"

_SUBMITTABLE_KINDS = (ScanTargetKind.FILE, ScanTargetKind.URL)
_COPY_WHAT = frozendict({
    ScanTargetKind.FILE: "path",
    ScanTargetKind.URL: "URL",
    ScanTargetKind.DOMAIN: "domain",
    ScanTargetKind.IP: "IP",
})


def virustotal_link(kind: ScanTargetKind, value: str, file_hash: str = "") -> str | None:
    """The item's page on virustotal.com. None for a file not hashed yet: its path mustn't go in the URL."""
    base = "https://www.virustotal.com/gui"
    if kind is ScanTargetKind.FILE:
        return f"{base}/file/{file_hash}" if file_hash else None
    if kind is ScanTargetKind.HASH:
        return f"{base}/file/{file_hash or value}"
    if kind is ScanTargetKind.DOMAIN:
        return f"{base}/domain/{value}"
    if kind is ScanTargetKind.IP:
        return f"{base}/ip-address/{value}"
    return f"{base}/search/{quote(value, safe='')}"


@dataclass(slots=True)
class Row:
    iid: str
    target: ScanTarget
    status: str = PENDING
    result: ScanResult | None = None

    @property
    def kind(self) -> ScanTargetKind:
        return self.target.kind

    @property
    def name(self) -> str:
        """Short text for the table: a file's name, or the indicator itself."""
        return Path(self.target.value).name if self.kind is ScanTargetKind.FILE else self.target.value

    @property
    def file_hash(self) -> str:
        if self.result is not None and self.result.file_hash:
            return self.result.file_hash
        return self.target.value if self.kind is ScanTargetKind.HASH else ""

    @property
    def hits(self) -> str:
        result = self.result
        if result is None or result.status is not ResultStatus.OK:
            return "—"
        return result.hits

    @property
    def threat_level(self) -> ThreatLevel | None:
        return self.result.threat_level if self.result is not None else None

    def show_last_result(self) -> None:
        """Status from the latest result (the verdict), or Pending if there is none yet."""
        self.status = str(self.result.threat_level) if self.result is not None else PENDING

    @property
    def copy_what(self) -> str:
        """What Copy puts on the clipboard, as in "Copy hash"."""
        if self.file_hash:
            return "hash"
        return _COPY_WHAT.get(self.kind, "item")

    @property
    def can_submit(self) -> bool:
        return (
            self.kind in _SUBMITTABLE_KINDS
            and self.result is not None
            and self.result.status is ResultStatus.NOT_FOUND
        )

    @property
    def link(self) -> str | None:
        return virustotal_link(self.kind, self.target.value, self.file_hash)


def _key(target: ScanTarget) -> tuple[ScanTargetKind, str]:
    if target.kind is ScanTargetKind.FILE:
        return target.kind, os.path.normcase(os.path.abspath(target.value))
    return target.kind, target.value


class ItemList:
    """Items in the order they were added. Adding the same item twice does nothing."""

    def __init__(self) -> None:
        self._rows: dict[str, Row] = {}
        self._iid_by_key: dict[tuple[ScanTargetKind, str], str] = {}
        self._ids = itertools.count(1)

    def __len__(self) -> int:
        return len(self._rows)

    def __iter__(self) -> Iterator[Row]:
        return iter(list(self._rows.values()))

    def __getitem__(self, iid: str) -> Row:
        return self._rows[iid]

    def __contains__(self, iid: object) -> bool:
        return iid in self._rows

    def add(self, target: ScanTarget) -> Row | None:
        key = _key(target)
        if key in self._iid_by_key:
            return None
        row = Row(f"row{next(self._ids)}", target)
        self._rows[row.iid] = row
        self._iid_by_key[key] = row.iid
        return row

    def remove(self, iids: Iterable[str]) -> None:
        for iid in iids:
            row = self._rows.pop(iid, None)
            if row is not None:
                del self._iid_by_key[_key(row.target)]

    def clear(self) -> None:
        self._rows.clear()
        self._iid_by_key.clear()

    def pending(self) -> list[Row]:
        """What Scan checks: new items, and ones whose last check or upload failed."""
        return [
            row for row in self._rows.values()
            if row.status == PENDING or (row.result is not None and row.result.status is ResultStatus.ERROR)
        ]

    def set_status(self, rows: Iterable[Row], status: str) -> None:
        for row in rows:
            row.status = status

    def apply(self, iid: str, result: ScanResult) -> Row | None:
        """Record a result. A cancelled item goes back to how it was before the run."""
        row = self._rows.get(iid)
        if row is None:  # removed while it was being scanned
            return None
        if result.status is not ResultStatus.CANCELLED:
            row.result = result
        row.show_last_result()
        return row

    def requeue_unfinished(self) -> list[Row]:
        """After a stopped run, put items that never got a result back in the queue."""
        rows = [row for row in self._rows.values() if row.status in (SCANNING, SUBMITTING)]
        for row in rows:
            row.show_last_result()
        return rows

    def results(self) -> list[ScanResult]:
        return [row.result for row in self._rows.values() if row.result is not None]

    def counts(self) -> Counter[ThreatLevel]:
        return Counter(row.result.threat_level for row in self._rows.values() if row.result is not None)

    def submittable(self, iids: Iterable[str] | None = None) -> list[Row]:
        if iids is None:
            rows = list(self._rows.values())
        else:
            rows = [self._rows[iid] for iid in iids if iid in self._rows]
        return [row for row in rows if row.can_submit]


# The first click's order (A to Z, most hits, worst verdict first); a second click reverses it.
_SEVERITY = frozendict({
    level: rank
    for rank, level in enumerate((
        ThreatLevel.MALICIOUS, ThreatLevel.SUSPICIOUS, ThreatLevel.NOT_FOUND,
        ThreatLevel.CLEAN, ThreatLevel.ERROR, ThreatLevel.CANCELLED,
    ))
})
SortKeys = dict[str, tuple]


def sort_keys(row: Row) -> SortKeys:
    """What each column sorts by. Rows not checked yet go last in the first direction."""
    result = row.result
    checked = result is not None and result.status is ResultStatus.OK
    hits = (0, -result.malicious, -sum(result.stats)) if checked else (1, 0, 0)
    return {
        "item": _natural(row.name),
        "type": (row.kind.label.casefold(),),
        "hits": hits,
        "verdict": (_SEVERITY.get(row.threat_level, len(_SEVERITY)),),
    }


def search_text(row: Row) -> str:
    """What search looks in: the item (a file's full path) and its hash once known."""
    return f"{row.target.value}\n{row.file_hash}".casefold()


def _natural(text: str) -> tuple:
    """Case-insensitive, with numbers inside compared as numbers: report2 before report10."""
    parts = re.split(r"(\d+)", text.casefold())  # text and numbers take turns, so the types line up
    return tuple(int(part) if i % 2 else part for i, part in enumerate(parts))


@functools.total_ordering
@dataclass(frozen=True, slots=True)
class _Reversed:
    key: tuple

    def __lt__(self, other: _Reversed) -> bool:
        return other.key < self.key


class TableRows:
    """Which rows the table shows (by verdict and search), in the order added or sorted by a column."""

    def __init__(self) -> None:
        self.level: ThreatLevel | None = None  # None shows everything
        self.query = ""  # casefolded; empty matches everything
        self.sort: tuple[str, bool] | None = None  # (column, reversed); None: the order added
        self._levels: dict[str, ThreatLevel | None] = {}  # in the order rows were added
        self._keys: dict[str, SortKeys] = {}
        self._texts: dict[str, str] = {}  # what search looks in
        self._positions: dict[str, int] = {}
        self._next_position = itertools.count()

    def __len__(self) -> int:
        return len(self._levels)

    def update(self, iid: str, level: ThreatLevel | None, keys: SortKeys | None = None, text: str = "") -> None:
        """Track a new row, or a row whose verdict changed (None: no verdict yet)."""
        if iid not in self._positions:
            self._positions[iid] = next(self._next_position)
        self._levels[iid] = level
        self._keys[iid] = keys or {}
        self._texts[iid] = text

    def remove(self, iids: Iterable[str]) -> None:
        for iid in iids:
            self._levels.pop(iid, None)
            self._keys.pop(iid, None)
            self._texts.pop(iid, None)
            self._positions.pop(iid, None)

    def clear(self) -> None:
        self._levels.clear()
        self._keys.clear()
        self._texts.clear()
        self._positions.clear()

    def toggle_sort(self, column: str) -> None:
        """A click on a column's heading: sort by it, then the other way, then back to the order added."""
        if self.sort is None or self.sort[0] != column:
            self.sort = (column, False)
        elif not self.sort[1]:
            self.sort = (column, True)
        else:
            self.sort = None

    def shows(self, iid: str) -> bool:
        level = self.level is None or self._levels.get(iid) is self.level
        return level and self.query in self._texts.get(iid, "")

    def all(self) -> list[str]:
        return list(self._levels)

    def shown(self) -> list[str]:
        """The rows on show, in order."""
        shown = [iid for iid in self._levels if self.shows(iid)]
        return shown if self.sort is None else sorted(shown, key=self._order)

    def index_among(self, iid: str, shown: Sequence[str]) -> int:
        """Where a row goes among the rows on show (in their order)."""
        return bisect.bisect(shown, self._order(iid), key=self._order)

    def _order(self, iid: str) -> tuple:
        position = self._positions[iid]
        if self.sort is None:
            return (position,)
        column, reverse = self.sort
        key = self._keys[iid].get(column, ())
        return (_Reversed(key) if reverse else key, position)
