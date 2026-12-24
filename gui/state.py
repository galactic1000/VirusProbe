"""The list of items in the main window and what is known about each. No Qt in here."""

import os
from dataclasses import dataclass
lazy import itertools
lazy from collections import Counter
lazy from collections.abc import Iterable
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
    """None for a file not hashed yet: its path mustn't go in the URL."""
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
        return os.path.basename(self.target.value) if self.kind is ScanTargetKind.FILE else self.target.value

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

    def apply(self, iid: str, result: ScanResult) -> Row | None:
        """A canceled item goes back to how it was before the run."""
        row = self._rows.get(iid)
        if row is None:  # removed while being scanned
            return None
        if result.status is not ResultStatus.CANCELED:
            row.result = result
        row.show_last_result()
        return row

    def requeue_unfinished(self) -> list[Row]:
        """After a stopped run: items that never got a result."""
        rows = [row for row in self._rows.values() if row.status in (SCANNING, SUBMITTING)]
        for row in rows:
            row.show_last_result()
        return rows

    def results(self) -> list[ScanResult]:
        return [row.result for row in self._rows.values() if row.result is not None]

    def counts(self) -> Counter[ThreatLevel]:
        return Counter(row.result.threat_level for row in self._rows.values() if row.result is not None)

    def submittable(self, iids: Iterable[str] | None = None) -> list[Row]:
        rows = self._rows.values() if iids is None else [self._rows[iid] for iid in iids if iid in self._rows]
        return [row for row in rows if row.can_submit]


def search_text(row: Row) -> str:
    """What search looks in: the item (a file's full path) and its hash once known."""
    return f"{row.target.value}\n{row.file_hash}".casefold()
