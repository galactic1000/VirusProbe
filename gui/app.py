"""The VirusProbe desktop app: connects the window to the scanner."""

from typing import override
lazy import asyncio
lazy import os
import sys
lazy import sqlite3
lazy import threading
lazy from collections.abc import Iterable
lazy from dataclasses import replace
lazy from datetime import datetime
lazy from pathlib import Path

lazy import qasync
lazy from PySide6.QtCore import QEvent, Qt, QTimer, QUrl
lazy from PySide6.QtGui import QCloseEvent, QDesktopServices, QDragEnterEvent, QDropEvent, QIcon
from PySide6.QtWidgets import QMainWindow
lazy from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QSystemTrayIcon

from common import ThreatLevel
lazy from common import (
    CACHE_DB, THEME_AUTO, TOOL_VERSION, UPLOAD_AUTO, UPLOAD_MANUAL, ResultStatus, ScanResult, ScanTarget,
    describe_error, format_for_path, use_env_file_only, write_report
)
lazy from common.service_scan import list_directory

lazy from .dialogs import AddItemsDialog, SettingsDialog, SetupWizard, ask, show_message
lazy from .model import Scanners, Settings
lazy from .results_model import ResultsTableModel
lazy from .state import SCANNING, SUBMITTING, Row
lazy from .style import ASSETS, apply_theme
lazy from .view import MainWindow
lazy from .workflows import run_batch

_REPORT_FILTERS = "JSON (*.json);;CSV (*.csv);;Markdown (*.md);;Text (*.txt)"
_SUMMARY_ORDER = (
    ThreatLevel.MALICIOUS, ThreatLevel.SUSPICIOUS, ThreatLevel.CLEAN, ThreatLevel.NOT_FOUND, ThreatLevel.ERROR
)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def summarize(counts: dict[ThreatLevel, int]) -> str:
    parts = [f"{counts[level]} {str(level).lower()}" for level in _SUMMARY_ORDER if counts.get(level)]
    return ", ".join(parts) or "nothing checked"


class VirusProbeGUI(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.settings, bad_saved_key = Settings.load()
        apply_theme(self.settings.theme_mode)
        self.setWindowTitle("VirusProbe")
        self.resize(1080, 680)
        self.setMinimumHeight(520)  # the buttons decide the width
        self.setAcceptDrops(True)

        self.model = ResultsTableModel(self)
        self.scanners = Scanners(CACHE_DB)
        self.task: asyncio.Task[None] | None = None
        self.cancel_event = threading.Event()
        self.busy: str | None = None  # SCANNING or SUBMITTING during a run
        self.closing = False
        self._progress = [0, 0]
        self._report_dir = Path.home()
        self._refresh_timer = QTimer(self, singleShot=True, interval=50)  # once per batch of results
        self._refresh_timer.timeout.connect(self._refresh)
        self.tray = QSystemTrayIcon(self)  # shown only for a notice
        self.tray.messageClicked.connect(self._come_forward)
        self.tray.activated.connect(lambda _reason: self._come_forward())

        self.view = MainWindow(self, self.model)
        self._refresh()
        QApplication.styleHints().colorSchemeChanged.connect(self._follow_system_theme)
        if not self.settings.api_key and (bad_saved_key or not self.settings.setup_done):
            note = "The saved API key isn't valid, so it was ignored. Add a new one." if bad_saved_key else ""
            QTimer.singleShot(0, self, lambda: self.on_setup(note))

    # -- adding items ----------------------------------------------------------

    def on_add_files(self) -> None:
        self.add_paths(QFileDialog.getOpenFileNames(self, "Choose files to scan")[0])

    def on_add_folder(self) -> None:
        if folder := QFileDialog.getExistingDirectory(self, "Choose a folder to scan"):
            self.add_paths([folder])

    def on_add_items(self) -> None:
        AddItemsDialog(self, self._add_targets).exec()

    @override
    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls() and not self.busy and QApplication.activeModalWidget() is None:
            event.acceptProposedAction()

    @override
    def dropEvent(self, event: QDropEvent) -> None:
        self.add_paths(url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile())
        event.acceptProposedAction()

    def add_paths(self, paths: Iterable[str]) -> None:
        """A folder adds everything inside it."""
        files: list[str] = []
        problems: list[str] = []
        for path in paths:
            if Path(path).is_dir():
                try:
                    files += list_directory(path, recursive=True)
                except OSError as exc:
                    problems.append(f"Couldn't read {path}: {exc.strerror or exc}")
            elif Path(path).is_file():
                files.append(path)
            else:
                problems.append(f"Skipped {path}: not a file or folder")
        if files:
            self._add_targets(ScanTarget.from_file_path(os.path.abspath(path)) for path in files)
        if problems:
            more = f" (and {_plural(len(problems) - 1, 'other problem')})" if len(problems) > 1 else ""
            self.view.set_status(problems[0] + more)

    def _add_targets(self, targets: Iterable[ScanTarget]) -> int:
        added = self.model.add(targets)
        self.view.set_status(f"{_plural(len(self.model.items.pending()), 'item')} ready to scan")
        self._refresh()
        return added

    # -- the table -------------------------------------------------------------

    def on_select(self) -> None:
        rows = self.view.selected_rows()
        self.view.show_details(rows)
        self.view.open_link.setEnabled(len(rows) == 1 and rows[0].link is not None)
        self.view.copy.setEnabled(bool(rows))
        self.view.upload_selected.setVisible(self.view.upload.isEnabled() and any(row.can_submit for row in rows))
        self.view.remove.setEnabled(bool(rows) and not self.busy)

    def on_remove_selected(self) -> None:
        rows = self.view.selected_rows()
        self.model.remove(rows)
        self.view.set_status(f"Removed {_plural(len(rows), 'item')}")
        self._refresh()

    def on_clear(self) -> None:
        if not self.model.rows:
            return
        if self.settings.confirm_clear:
            text = f"Remove all {_plural(len(self.model.rows), 'item')} from the list?"
            clear, dont_ask = ask(self, "Clear list", text, "Clear list", checkbox="Don't ask again", danger=True)
            if not clear:
                return
            if dont_ask:
                self._apply_settings(replace(self.settings, confirm_clear=False))
        self.model.clear()
        self.view.set_status("Ready")
        self._refresh()

    def on_open_link(self) -> None:
        QDesktopServices.openUrl(QUrl(self.view.selected_rows()[0].link))

    def on_copy(self) -> None:
        rows = self.view.selected_rows()
        QApplication.clipboard().setText("\n".join(row.file_hash or row.target.value for row in rows))
        self.view.set_status(f"Copied {_plural(len(rows), 'item')}")

    # -- scanning and uploading ---------------------------------------------------

    def on_scan(self) -> None:
        if self.busy:
            self._cancel()
            return
        rows = self.model.items.pending()
        if self.settings.upload_mode == UPLOAD_AUTO:
            rows += self.model.items.submittable()  # unknown items from before auto upload
        if rows:
            self._start(SCANNING, rows)
        else:
            done = "Everything in the list has been checked"
            self.view.set_status(done if self.model.rows else "Add some items first")

    def on_upload(self) -> None:
        """The selected unknown items, or all of them."""
        items = self.model.items
        rows = items.submittable(row.iid for row in self.view.selected_rows()) or items.submittable()
        self._start(SUBMITTING, rows)

    def _start(self, kind: str, rows: list[Row]) -> None:
        if not self.settings.api_key and not self.on_setup(key_page=True):
            self.view.set_status("Add an API key first")
            return
        self.busy = kind
        self.cancel_event.clear()
        for row in rows:
            row.status = kind
        self.model.changed(rows)
        self._progress = [0, len(rows)]
        self._show_progress()
        self.view.set_busy(True)
        self._refresh()
        batch = run_batch(
            self.scanners.get(self.settings.api_key, self.settings.scanner_config()),
            {row.iid: row.target for row in rows},
            self._on_result,
            self.cancel_event,
            submit=kind == SUBMITTING,
        )
        self.task = asyncio.create_task(batch)
        self.task.add_done_callback(self._on_finished)

    def _cancel(self) -> None:
        self.cancel_event.set()
        self.view.scan.setEnabled(False)
        self.view.set_status("Stopping…")

    def _on_result(self, iid: str, result: ScanResult) -> None:
        self.model.apply(iid, result)
        if result.status is not ResultStatus.CANCELED:  # items not reached report in too
            self._progress[0] += 1
            self._show_progress()
        if not self._refresh_timer.isActive():
            self._refresh_timer.start()

    def _on_finished(self, task: asyncio.Task[None]) -> None:
        error = task.exception()
        self.task = None
        action = "Scan" if self.busy == SCANNING else "Upload"
        self.busy = None
        self.model.changed(self.model.items.requeue_unfinished())
        self.view.set_busy(False)
        self.view.set_progress(0, 0)
        self._refresh()
        if self.closing:
            self.close()
        elif error is not None:
            self.view.set_status(f"{action} stopped")
            show_message(self, f"{action} stopped", describe_error(error))
        elif self.cancel_event.is_set():
            done, total = self._progress
            not_done = "scanned" if action == "Scan" else "uploaded"
            self.view.set_status(f"{action} canceled; {_plural(total - done, 'item')} not {not_done}")
        else:
            counts = self.model.items.counts()
            retry = " · press Scan to retry the errors" if counts.get(ThreatLevel.ERROR) else ""
            self.view.set_status(f"{action} complete: {summarize(counts)}{retry}")
            if QApplication.activeWindow() is None:
                self._notify(f"{action} complete", summarize(counts))

    def _show_progress(self) -> None:
        done, total = self._progress
        self.view.set_progress(done, total)
        if not self.cancel_event.is_set():  # keep "Stopping…"
            self.view.set_status(f"{'Scanning' if self.busy == SCANNING else 'Uploading'} {done} of {total}…")

    def _notify(self, title: str, text: str) -> None:
        QApplication.alert(self)
        self.tray.setIcon(self.windowIcon())
        self.tray.show()
        self.tray.showMessage(title, text, self.windowIcon())

    def _come_forward(self) -> None:
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()

    @override
    def changeEvent(self, event: QEvent) -> None:
        super().changeEvent(event)
        if event.type() == QEvent.Type.ActivationChange and self.isActiveWindow():
            self.tray.hide()

    # -- reports and settings -----------------------------------------------------

    def on_report(self) -> None:
        name = f"virusprobe_report_{datetime.now():%Y%m%d_%H%M%S}.json"
        chosen, _filter = QFileDialog.getSaveFileName(
            self, "Save report", str(self._report_dir / name), _REPORT_FILTERS
        )
        if not chosen:
            return
        path = Path(chosen)
        report_format = format_for_path(chosen) or ("" if path.suffix else "json")
        if not report_format:  # e.g., notes.log
            text = f"Can't tell the report format from {path.name}: use .json, .csv, .md, or .txt"
            show_message(self, "Save report", text)
            return
        try:
            write_report(self.model.items.results(), chosen, report_format)
        except OSError as exc:
            show_message(self, "Save report", f"Couldn't save the report:\n{exc.strerror or exc}")
            return
        self._report_dir = path.parent
        self.view.set_status(f"Saved {path.name}")
        open_it = self.settings.open_report
        if open_it is None:
            text = f"Saved {path.name}. Open it now?"
            open_it, remember = ask(self, "Report saved", text, "Open", "Not now", "Remember my choice")
            if remember:
                self._apply_settings(replace(self.settings, open_report=open_it))
        if open_it and not QDesktopServices.openUrl(QUrl.fromLocalFile(chosen)):  # e.g., no app for .md files
            self.view.set_status("Report saved, but no app could open it")

    def on_setup(self, note: str = "", *, key_page: bool = False) -> bool:
        """Where to get a key, then a place to paste it. True once a key is set."""
        wizard = SetupWizard(self, note, key_page=key_page)
        if wizard.exec():
            self._apply_settings(replace(self.settings, api_key=wizard.key.edit.key(), setup_done=True))
        elif wizard.skipped:
            self._apply_settings(replace(self.settings, setup_done=True))
        return bool(self.settings.api_key)

    def on_settings(self) -> None:
        dialog = SettingsDialog(self, self.settings, self._clear_cache)
        if dialog.exec():
            self._apply_settings(dialog.settings())

    def _clear_cache(self) -> str:
        try:
            return f"Removed {_plural(self.scanners.clear_cache(), 'saved result')}"
        except (sqlite3.Error, OSError) as exc:
            return f"Couldn't clear them: {exc}"

    def on_about(self) -> None:
        text = f"VirusProbe {TOOL_VERSION}\nA VirusTotal scanner"
        show_message(self, "About VirusProbe", text, QMessageBox.Icon.Information)

    def _apply_settings(self, new: Settings) -> None:
        if new == self.settings:
            return
        old, self.settings = self.settings, new
        if new.theme_mode != old.theme_mode:
            self._restyle()
        self._refresh()
        try:
            new.save()
        except (OSError, UnicodeDecodeError) as exc:
            reason = "the .env file isn't UTF-8 text" if isinstance(exc, UnicodeDecodeError) else exc.strerror or exc
            text = f"Couldn't save your settings: {reason}.\nThey'll work until you close VirusProbe."
            show_message(self, "Settings not saved", text, QMessageBox.Icon.Warning)

    def _follow_system_theme(self) -> None:
        if self.settings.theme_mode == THEME_AUTO:
            self._restyle()

    def _restyle(self) -> None:
        apply_theme(self.settings.theme_mode)
        self.view.refresh_theme()
        self.on_select()

    # -- keeping the window up to date ----------------------------------------------

    def _refresh(self) -> None:
        """Bring the labels, counts, details, and buttons up to date."""
        settings, view, items = self.settings, self.view, self.model.items
        rate = f"{settings.requests_per_minute} requests/min" if settings.requests_per_minute else "no rate limit"
        view.has_key = bool(settings.api_key)
        view.key_button.setText(f"{'API key set' if view.has_key else 'No API key set'} · {rate}")
        view.set_counts(items.counts())
        view.report.setEnabled(not self.busy and bool(items.results()))
        view.upload.setVisible(settings.upload_mode == UPLOAD_MANUAL)
        view.upload.setEnabled(not self.busy and bool(items.submittable()))
        self.on_select()

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        if self.busy:
            self.closing = True  # _on_finished closes it
            self._cancel()
            event.ignore()
            return
        self.scanners.close()
        self.tray.hide()
        event.accept()


def main() -> None:
    use_env_file_only()
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName("VirusProbe")
    # .ico on Windows: sharper when small
    app.setWindowIcon(QIcon(str(ASSETS / ("icon.ico" if sys.platform == "win32" else "icon.png"))))
    with qasync.QEventLoop(app) as loop:
        window = VirusProbeGUI()
        window.show()
        loop.run_forever()
