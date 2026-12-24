"""Running a scan or upload for a set of table rows."""

lazy import asyncio
lazy from collections.abc import Callable, Mapping
lazy from threading import Event

from PySide6.QtCore import QObject, QThread, Signal

lazy from common import ScannerService, ScanResult, ScanTarget


async def run_batch(
    scanner: ScannerService,
    targets: Mapping[str, ScanTarget],
    on_result: Callable[[str, ScanResult], None],
    cancel_event: Event,
    *,
    submit: bool = False,
) -> None:
    """Scan (or submit) `targets`, keyed by row id, reporting each result with its row id."""
    row_by_item = {(target.kind, target.value): iid for iid, target in targets.items()}

    def forward(result: ScanResult) -> None:
        iid = row_by_item.get((result.kind, result.item))
        if iid is not None:
            on_result(iid, result)

    async with scanner:
        run = scanner.submit if submit else scanner.scan_targets
        await run(list(targets.values()), on_result=forward, cancel_event=cancel_event)


class BatchWorker(QThread):
    """Runs one batch off the window's thread. Once `finished`, `error` is what stopped it, if anything."""

    result_ready = Signal(str, object)

    def __init__(
        self,
        parent: QObject,
        scanner: ScannerService,
        targets: Mapping[str, ScanTarget],
        cancel_event: Event,
        *,
        submit: bool,
    ) -> None:
        super().__init__(parent)
        self.error: Exception | None = None
        self._batch = (scanner, targets, self.result_ready.emit, cancel_event)
        self._submit = submit

    def run(self) -> None:
        try:
            asyncio.run(run_batch(*self._batch, submit=self._submit))
        except Exception as exc:  # noqa: BLE001  # shown to the user
            self.error = exc
