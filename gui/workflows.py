"""Running a scan or submission for a set of table rows."""

lazy from collections.abc import Callable, Mapping
lazy from threading import Event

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
