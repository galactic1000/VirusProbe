"""The VirusProbe desktop app: connects the window to the scanner."""

import os
import sys
lazy import concurrent.futures
lazy import queue
lazy import sqlite3
lazy import subprocess
lazy import threading
lazy import tkinter as tk
lazy import webbrowser
lazy from collections.abc import Callable, Iterable
lazy from dataclasses import replace
lazy from datetime import datetime
lazy from pathlib import Path

import ttkbootstrap as ttk
lazy from tkinterdnd2 import TkinterDnD
lazy from ttkbootstrap.dialogs import Messagebox, Querybox  # Querybox: the OS file dialogs; themed ones on Linux
lazy from ttkbootstrap.utils import scale_size, windowing_system

from common import ThreatLevel
lazy from common import (
    CACHE_DB,
    THEME_AUTO,
    TOOL_VERSION,
    UPLOAD_AUTO,
    UPLOAD_MANUAL,
    ResultStatus,
    ScanResult,
    ScanTarget,
    ScanTargetKind,
    describe_error,
    detect,
    format_for_path,
    indicator_lines,
    use_env_file_only,
    write_report,
)
lazy from common.service_scan import list_directory
lazy from common.targets import hash_type, unrecognised_hint

lazy from .async_runner import BackgroundAsyncRunner
lazy from .dialogs import ConfirmDialog, SettingsDialog, SetupDialog
lazy from .model import Scanners, Settings
lazy from .popup import Toast
lazy from .state import SCANNING, SUBMITTING, ItemList, Row
lazy from .style import THEME, apply_theme, apply_titlebar_theme, light_or_dark, watch_system_theme
lazy from .view import ASSETS, MainWindow
lazy from .workflows import run_batch

_REPORT_TYPES = (("JSON", "*.json"), ("CSV", "*.csv"), ("Markdown", "*.md"), ("Text", "*.txt"))


def setup_at_start(settings: Settings, bad_saved_key: bool) -> bool:
    """Open setup at startup if there's no key and it wasn't done, or if the saved key was invalid."""
    return not settings.api_key and (bad_saved_key or not settings.setup_done)


def add_mac_menu(
    window: tk.Tk, *, on_about: Callable[[], object], on_settings: Callable[[], object], on_quit: Callable[[], object]
) -> None:
    """On a Mac, the app menu (About, Settings…, Quit) and Window menu. Elsewhere, no menu bar."""
    if windowing_system(window) != "aqua":
        return

    def unless_in_a_dialog(command: Callable[[], object]) -> Callable[[], object]:
        return lambda: None if window.grab_current() else command()

    menubar = ttk.Menu(window)
    app_menu = menubar.add_application_menu()
    app_menu.add_command(label="About VirusProbe", command=unless_in_a_dialog(on_about))
    app_menu.add_separator()
    app_menu.on_preferences(unless_in_a_dialog(on_settings))
    app_menu.on_quit(on_quit)  # instead of Tk's default, which exits mid-scan
    menubar.add_window_menu()
    window.configure(menu=menubar)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def skipped_message(added: int, rejected: list[str]) -> str:
    """Status after adding text: the first few lines skipped, and what they were likely meant as."""
    names = ", ".join(line if len(line) <= 40 else line[:39] + "…" for line in rejected[:3])
    if len(rejected) > 3:
        names += f" and {len(rejected) - 3} more"
    hints = (unrecognised_hint(line, "to scan a file, use the Files button or drop it here") for line in rejected)
    unique_hints = list(dict.fromkeys(filter(None, hints)))[:2]
    sentences = [f"Added {added}; skipped {names}: not a hash, URL, domain or IP"]
    sentences += [hint[0].upper() + hint[1:] for hint in unique_hints]
    return ". ".join(sentences)


def describe_input(text: str) -> str | None:
    """What the input box shows next to the text being typed."""
    if not text.strip():
        return None
    if "\n" in text.strip():
        return _plural(len(indicator_lines(text)), "line")
    target = detect(text)
    if target is None:
        return "Not recognised"
    if target.kind is ScanTargetKind.HASH:
        return f"{hash_type(target.value)} hash"
    return f"{target.kind.label} detected"


_SUMMARY_ORDER = (
    ThreatLevel.MALICIOUS, ThreatLevel.SUSPICIOUS, ThreatLevel.CLEAN, ThreatLevel.NOT_FOUND, ThreatLevel.ERROR
)


def summarize(counts: dict[ThreatLevel, int]) -> str:
    parts = [f"{counts[level]} {str(level).lower()}" for level in _SUMMARY_ORDER if counts.get(level)]
    return ", ".join(parts) or "nothing checked"


def open_path(path: str) -> None:
    if sys.platform == "win32":
        os.startfile(path)
    else:
        subprocess.run(["open" if sys.platform == "darwin" else "xdg-open", path], check=False)


class VirusProbeGUI(ttk.Window):
    _SIZE = (1040, 680)
    _MIN_SIZE = (860, 560)

    def __init__(self) -> None:
        self.settings, bad_saved_key = Settings.load()
        theme = f"{THEME}-{light_or_dark(self.settings.theme_mode)}"
        # On Windows the .ico, whose ready-made small sizes stay sharp.
        icon = ASSETS / ("icon.ico" if sys.platform == "win32" else "icon.png")
        super().__init__(title="VirusProbe", themename=theme, iconphoto=str(icon))
        self.withdraw()
        apply_theme(self.settings.theme_mode)  # macOS can only ask Tk once the window exists
        self.geometry("{}x{}".format(*scale_size(self, self._SIZE)))
        self.minsize(*scale_size(self, self._MIN_SIZE))
        TkinterDnD.require(self)  # drag and drop

        self.items = ItemList()
        self.scanners = Scanners(CACHE_DB)
        self.runner = BackgroundAsyncRunner()
        self.cancel_event = threading.Event()
        self.busy: str | None = None  # SCANNING or SUBMITTING while a run is in progress
        self.closing = False
        self._progress = [0, 0]
        self._inbox: queue.SimpleQueue[tuple[Callable[..., object], tuple[object, ...]]] = queue.SimpleQueue()
        self._report_dir = str(Path.home())

        self.view = MainWindow(self)
        self.toast = Toast(self, icon)
        self._refresh()
        self.protocol("WM_DELETE_WINDOW", self.on_window_close)
        add_mac_menu(self, on_about=self._show_about, on_settings=self.on_settings, on_quit=self.on_window_close)
        self._bind_shortcuts()
        self.bind_all("<Map>", self._style_new_window, add=True)
        self.place_window_center()
        self.style.on_theme_change(lambda _style: self._style_title_bars())
        if sys.platform == "darwin":  # Tk reports macOS switches itself
            self.bind("<<AppearanceChanged>>", lambda _e: self._follow_system_theme(), add=True)
        else:
            watch_system_theme(lambda: self._inbox.put((self._follow_system_theme, ())))
        self.deiconify()
        self.after(50, self._drain_inbox)
        if setup_at_start(self.settings, bad_saved_key):
            note = "The saved API key isn't valid, so it was ignored. Add a new one." if bad_saved_key else ""
            self.after(200, lambda: self.on_setup(note))

    def _bind_shortcuts(self) -> None:
        """Ctrl (Cmd on a Mac) shortcuts for the main buttons, and Ctrl+Q on Linux; the Mac menu has the rest."""
        system = windowing_system(self)
        mod = "Command" if system == "aqua" else "Control"
        shortcuts: list[tuple[str, Callable[[], object], bool]] = [  # key, command, works mid-scan
            ("o", self.on_add_files, False),
            ("s", self.on_report, False),
            ("l", self.focus_entry, False),
            ("Return", self.on_scan, True),
            ("KP_Enter", self.on_scan, True),
        ]
        if system != "aqua":
            shortcuts.append(("comma", self.on_settings, False))
        if system == "x11":
            shortcuts.append(("q", self.on_window_close, True))
        for key, command, mid_scan in shortcuts:
            keys = {key, key.upper()} if len(key) == 1 else {key}  # a letter works with Caps Lock on too
            for name in keys:
                self.bind(f"<{mod}-{name}>", self._shortcut(command, mid_scan))
        self.bind("<F5>", self._shortcut(self.on_scan, True))

    def _shortcut(self, command: Callable[[], object], mid_scan: bool) -> Callable[[tk.Event], str]:
        """Like pressing the button: nothing while a dialog is open, or mid-scan if its button is greyed out."""

        def run(_event: tk.Event) -> str:
            if not self.grab_current() and (mid_scan or not self.busy):
                command()
            return "break"

        return run

    def focus_entry(self) -> None:
        self.view.entry.focus_set()
        self.view.entry.select_range(0, tk.END)

    # -- adding items ----------------------------------------------------------

    def on_entry_changed(self, text: str) -> None:
        self.view.show_placeholder(not text)
        self.view.set_detected(describe_input(text))

    def on_add(self) -> list[str]:
        """Add what's typed in the box; return the lines that weren't recognised."""
        if self.busy:
            return []
        text = self.view.entry_var.get()
        if not text.strip():
            return []
        rejected = self.add_text(text)
        if rejected and len(indicator_lines(text)) == 1:
            self.view.entry_var.set(rejected[0])  # a single unrecognised line stays in the box to fix
        else:
            self.view.entry_var.set("")
        return rejected

    def on_paste(self) -> str | None:
        """Pasting several lines adds them all, rather than squashing them into the box."""
        try:
            text = self.clipboard_get()
        except tk.TclError:
            return None
        if "\n" not in text.strip():
            return None
        self.add_text(text)
        return "break"

    def add_text(self, text: str) -> list[str]:
        """Add every recognised line of `text`; return the lines that weren't recognised."""
        if self.busy:
            return []
        targets, rejected = [], []
        for line in indicator_lines(text):
            target = detect(line)
            if target is None:
                rejected.append(line)
            else:
                targets.append(target)
        added = self._add_targets(targets)
        if rejected:
            self._set_status(skipped_message(added, rejected))
        return rejected

    def on_add_files(self) -> None:
        self.add_paths(Querybox.get_open_filenames(self, title="Choose files to scan") or ())

    def on_add_folder(self) -> None:
        folder = Querybox.get_directory(self, title="Choose a folder to scan", mustexist=True)
        if folder:
            self.add_paths([folder])

    def on_import_list(self) -> None:
        path = Querybox.get_open_filename(
            self,
            title="Import a list of hashes, URLs, domains or IPs",
            filetypes=[("Text files", "*.txt *.csv *.ioc"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except OSError as exc:
            Messagebox.show_error(f"Couldn't read {path}:\n{exc.strerror or exc}", title="Import list", parent=self)
            return
        except UnicodeDecodeError:
            message = f"Couldn't read {path}:\nit isn't UTF-8 text. Save it as UTF-8 and try again."
            Messagebox.show_error(message, title="Import list", parent=self)
            return
        self.add_text(text)

    def on_drop(self, event: object) -> None:
        self.add_paths(self.tk.splitlist(getattr(event, "data", "")))

    def add_paths(self, paths: Iterable[str]) -> None:
        """Add files; a folder adds everything inside it."""
        if self.busy:
            return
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
        self._add_targets(ScanTarget.from_file_path(os.path.abspath(path)) for path in files)
        if problems:  # after _add_targets, which sets its own status
            more = f" (and {_plural(len(problems) - 1, 'other problem')})" if len(problems) > 1 else ""
            self._set_status(problems[0] + more)

    def _add_targets(self, targets: Iterable[ScanTarget]) -> int:
        rows = [row for row in map(self.items.add, targets) if row is not None]
        self.view.show_rows(rows)
        self._set_status(f"{_plural(len(self.items.pending()), 'item')} ready to scan")
        self._refresh()
        return len(rows)

    # -- the table -------------------------------------------------------------

    def selected_rows(self) -> list[Row]:
        return [self.items[iid] for iid in self.view.selected_iids() if iid in self.items]

    def on_select(self) -> None:
        rows = self.selected_rows()
        self.view.show_details(rows[0] if len(rows) == 1 else None, len(rows))

    def on_remove_selected(self) -> None:
        if self.busy:
            return
        iids = self.view.selected_iids()
        self.items.remove(iids)
        self.view.delete_rows(iids)
        self._refresh()

    def on_clear(self) -> None:
        if self.busy or not len(self.items):
            return
        if self.settings.confirm_clear:
            dialog = ConfirmDialog(
                f"Remove all {_plural(len(self.items), 'item')} from the list?",
                title="Clear list",
                parent=self,
                buttons=["Cancel:neutral-outline", "Clear list:danger"],
                default="Cancel",
            )
            dialog.show()
            if dialog.result != "Clear list":
                return
            if dialog.dont_ask.get():
                self._apply_settings(replace(self.settings, confirm_clear=False))
        self.items.clear()
        self.view.delete_all()
        self._set_status("Ready")
        self._refresh()

    def on_open_link(self) -> None:
        rows = self.selected_rows()
        if len(rows) != 1:
            return
        if (link := rows[0].link) is None:
            self._set_status("This file has no VirusTotal page yet: scan it first")
        else:
            webbrowser.open(link)

    def can_open_selection(self) -> bool:
        rows = self.selected_rows()
        return len(rows) == 1 and rows[0].link is not None

    def on_copy(self) -> None:
        rows = self.selected_rows()
        if rows:
            self.clipboard_clear()
            self.clipboard_append("\n".join(row.file_hash or row.target.value for row in rows))
            self._set_status(f"Copied {_plural(len(rows), 'item')}")

    @property
    def uploads_by_hand(self) -> bool:
        """Only in manual mode: in auto mode Scan uploads, and otherwise nothing is ever sent."""
        return self.settings.upload_mode == UPLOAD_MANUAL

    def can_upload_selection(self) -> bool:
        return self.uploads_by_hand and not self.busy and bool(self.items.submittable(self.view.selected_iids()))

    # -- scanning and uploading ---------------------------------------------------

    def on_scan(self) -> None:
        if self.busy:
            self._cancel()
            return
        if self.on_add():  # Scan takes what's typed too; stop if some wasn't recognised
            return
        rows = {row.iid: row for row in self.items.pending()}
        if self.settings.upload_mode == UPLOAD_AUTO:
            # Unknown files and URLs left from before auto upload was switched on.
            rows |= {row.iid: row for row in self.items.submittable()}
        if not rows:
            self._set_status(
                "Add some items first." if not len(self.items) else "Everything in the list has been checked."
            )
            return
        self._start(SCANNING, list(rows.values()))

    def on_upload(self) -> None:
        if self.busy or not self.uploads_by_hand:
            return
        rows = self.items.submittable(self.view.selected_iids()) or self.items.submittable()
        if rows:
            self._start(SUBMITTING, rows)

    def _start(self, kind: str, rows: list[Row]) -> None:
        if not self.settings.api_key and not self.on_setup(key_page=True):
            self._set_status("Add an API key to scan." if kind == SCANNING else "Add an API key to upload.")
            return
        self.busy = kind
        self.cancel_event.clear()
        self.items.set_status(rows, kind)
        for row in rows:
            self.view.show_row(row)
        self._progress = [0, len(rows)]
        self.view.set_busy(True)
        self._show_progress()
        scanner = self.scanners.get(self.settings.api_key, self.settings.scanner_config())
        future = self.runner.submit(
            run_batch(
                scanner,
                {row.iid: row.target for row in rows},
                lambda iid, result: self._inbox.put((self._apply_result, (iid, result))),
                self.cancel_event,
                submit=kind == SUBMITTING,
            )
        )
        future.add_done_callback(lambda f: self._inbox.put((self._finish, (f,))))
        self._refresh()

    def _cancel(self) -> None:
        self.cancel_event.set()
        self.view.set_cancelling()
        self._set_status("Stopping…")

    def _apply_result(self, iid: str, result: ScanResult) -> None:
        row = self.items.apply(iid, result)
        if row is None:
            return
        self.view.show_row(row)
        if result.status is not ResultStatus.CANCELLED:  # after Cancel, items not reached report in too
            self._progress[0] += 1
            self._show_progress()
        self._refresh()

    def _finish(self, future: concurrent.futures.Future[None]) -> None:
        kind, self.busy = self.busy, None
        error = None if future.cancelled() else future.exception()
        left_over = self.items.requeue_unfinished()
        for row in left_over:
            self.view.show_row(row)
        self.view.set_busy(False)
        self.view.set_progress(0, 0)
        self._refresh()
        if self.closing:
            self.on_window_close()
            return
        action = "Scan" if kind == SCANNING else "Upload"
        if error is not None:
            self._set_status(f"{action} stopped")
            Messagebox.show_error(describe_error(error), title=f"{action} stopped", parent=self)
        elif self.cancel_event.is_set():
            done, total = self._progress
            not_done = "not scanned" if kind == SCANNING else "not uploaded"
            self._set_status(f"{action} cancelled; {_plural(total - done, 'item')} {not_done}")
        else:
            counts = self.items.counts()
            summary = summarize(counts)
            retry = " · press Scan to retry the errors" if counts.get(ThreatLevel.ERROR) else ""
            self._set_status(f"{action} complete: {summary}{retry}")
            if self.focus_displayof() is None:  # only when the window is in the background
                self.toast.show(f"{action} complete", summary)

    def _drain_inbox(self) -> None:
        """Run callbacks queued by the scanner thread; Tk may only be used from this thread."""
        while True:
            try:
                callback, args = self._inbox.get_nowait()
            except queue.Empty:
                break
            try:
                callback(*args)
            except Exception:  # noqa: BLE001  # one failed update mustn't stop the rest
                self.report_callback_exception(*sys.exc_info())
            if self.closing and not self.busy:
                return  # the window is gone
        self.after(50, self._drain_inbox)

    # -- reports, settings, closing ---------------------------------------------

    def on_report(self) -> None:
        results = self.items.results()
        if not results:
            self._set_status("Nothing to report yet. Run a scan first.")
            return
        path = Querybox.get_save_filename(
            self,
            title="Save report",
            initialdir=self._report_dir,
            initialfile=f"virusprobe_report_{datetime.now():%Y%m%d_%H%M%S}.json",
            defaultextension=".json",
            filetypes=_REPORT_TYPES,
        )
        if not path:
            return
        if (report_format := format_for_path(path)) is None:
            report_format, path = "json", f"{path}.json"
        try:
            write_report(results, path, report_format)
        except OSError as exc:
            Messagebox.show_error(f"Couldn't save the report:\n{exc.strerror or exc}", title="Save report", parent=self)
            return
        self._report_dir = str(Path(path).parent)
        self._set_status(f"Saved {Path(path).name}")
        open_it = self.settings.open_report
        if open_it is None:
            dialog = ConfirmDialog(
                f"Saved {Path(path).name}. Open it now?",
                title="Report saved",
                parent=self,
                buttons=["Not now:neutral-outline", "Open:primary"],
                checkbox="Remember my choice",
            )
            dialog.show()
            if dialog.result is None:  # closed without answering
                return
            open_it = dialog.result == "Open"
            if dialog.dont_ask.get():
                self._apply_settings(replace(self.settings, open_report=open_it))
        if open_it:
            open_path(path)

    def on_settings(self) -> None:
        if self.busy:  # the key/rate line opens it too, and isn't disabled
            return
        dialog = SettingsDialog(self, self.settings, self._clear_cache)
        dialog.show()
        if dialog.result is not None:
            self._apply_settings(dialog.result)

    def on_setup(self, note: str = "", *, key_page: bool = False) -> bool:
        """Where to get a key, then a place to paste it. True once a key is set."""
        dialog = SetupDialog(self, note, key_page=key_page)
        dialog.show()
        if dialog.result:
            self._apply_settings(replace(self.settings, api_key=dialog.result, setup_done=True))
        elif dialog.skipped:
            self._apply_settings(replace(self.settings, setup_done=True))
        return bool(self.settings.api_key)

    def _apply_settings(self, new: Settings) -> None:
        if new == self.settings:
            return
        old, self.settings = self.settings, new
        try:
            new.save()
        except (OSError, UnicodeDecodeError) as exc:
            if isinstance(exc, UnicodeDecodeError):
                reason = "the .env file isn't UTF-8 text"
            else:
                reason = exc.strerror or exc
            Messagebox.show_warning(
                f"These settings will be used until VirusProbe closes, but couldn't be saved:\n{reason}",
                title="Settings not saved",
                parent=self,
            )
            if self.closing:
                return
        if new.theme_mode != old.theme_mode:
            self._style_title_bars()  # first: on macOS, isdark reads the window, which must be back on auto
            apply_theme(new.theme_mode)
        self._refresh()

    def _show_about(self) -> None:
        Messagebox.show_info(f"VirusProbe {TOOL_VERSION}\nA VirusTotal scanner", title="About VirusProbe", parent=self)

    def _clear_cache(self) -> str:
        try:
            removed = self.scanners.clear_cache()
        except (sqlite3.Error, OSError) as exc:
            return f"Couldn't clear it: {exc}"
        return f"Removed {_plural(removed, 'saved result')}"

    def on_window_close(self) -> None:
        self.closing = True
        if self.busy:
            self._cancel()  # _finish calls on_window_close again once the run has stopped
            return
        self.runner.close()
        self.scanners.close()
        self.destroy()

    # -- helpers -----------------------------------------------------------------

    def _refresh(self) -> None:
        """Bring the key and rate line, filter counts, details and Upload button up to date."""
        rpm = self.settings.requests_per_minute
        limit = f"{rpm} requests/min" if rpm else "no rate limit"
        key = "API key set" if self.settings.api_key else "No API key set"
        self.view.header_var.set(f"{key} · {limit}")
        self.view.set_has_key(bool(self.settings.api_key))
        self.view.set_counts(self.items.counts())
        self.view.set_upload_button(
            visible=self.uploads_by_hand,
            enabled=not self.busy and bool(self.items.submittable()),
        )
        self.on_select()

    def _show_progress(self) -> None:
        done, total = self._progress
        self.view.set_progress(done, total)
        verb = "Scanning" if self.busy == SCANNING else "Uploading"
        self._set_status(f"{verb} {done} of {total}…")

    def _set_status(self, text: str) -> None:
        self.view.status_var.set(text)

    def _follow_system_theme(self) -> None:
        """The system switched between light and dark: follow it if Settings says System."""
        if self.settings.theme_mode == THEME_AUTO:
            apply_theme(THEME_AUTO)

    def _style_title_bars(self) -> None:
        """Restyle every shown window's title bar, dialogs included: the setting can change while one is open."""
        shown = self.tk.splitlist(self.tk.call("wm", "stackorder", self))
        for window in {self, *map(self.nametowidget, shown)}:  # self too: it isn't listed while hidden
            apply_titlebar_theme(window, self.settings.theme_mode)

    def _style_new_window(self, event: tk.Event) -> None:
        if isinstance(event.widget, tk.Toplevel):
            apply_titlebar_theme(event.widget, self.settings.theme_mode)


def main() -> None:
    use_env_file_only()
    VirusProbeGUI().mainloop()
