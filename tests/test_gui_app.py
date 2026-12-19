"""Controller behavior of VirusProbeGUI, with a mock view and no window."""

import concurrent.futures
import json
import tkinter as tk
from dataclasses import replace
from types import SimpleNamespace

import pytest
import vt

from common import UPLOAD_AUTO, UPLOAD_MANUAL, UPLOAD_NEVER
from common.models import ScanTarget, Stats, ThreatLevel
from common.models import ScanTargetKind as K
from common.service_results import canceled_result, error_result, found_result, not_found_result
from gui import app as app_module
from gui.app import summarize
from gui.model import Settings
from gui.state import PENDING, SCANNING, SUBMITTING


@pytest.fixture
def started(app_stub, mocker):
    """runner.submit closes the coroutine and returns a future the test controls."""
    future = concurrent.futures.Future()

    def submit(coro):
        coro.close()
        return future

    app_stub.runner.submit.side_effect = submit
    return future


def _add(app, *targets: ScanTarget):
    return [app.items.add(target) for target in targets]


# -- adding items -----------------------------------------------------------------


def test_summarize() -> None:
    counts = {ThreatLevel.CLEAN: 3, ThreatLevel.MALICIOUS: 1, ThreatLevel.SUSPICIOUS: 0}
    assert summarize(counts) == "1 malicious, 3 clean"
    assert summarize({}) == "nothing checked"


def test_add_paths_expands_folders(app_stub, file_factory, tmp_path) -> None:
    single = file_factory("single.bin")
    file_factory("folder/one.bin")
    file_factory("folder/nested/two.bin")
    app_stub.add_paths([str(single), str(tmp_path / "folder"), str(tmp_path / "missing")])
    assert sorted(row.name for row in app_stub.items.pending()) == ["one.bin", "single.bin", "two.bin"]
    assert all(row.kind is K.FILE for row in app_stub.items.pending())


def test_dropped_paths_with_spaces_are_added_unless_a_dialog_is_open(app_stub, tk_root, file_factory, mocker) -> None:
    app_stub.tk = tk_root.tk  # splits Tk's braced paths
    grab = mocker.patch.object(app_stub, "grab_current", return_value="dialog", create=True)
    spaced, plain = file_factory("My Files/a.exe"), file_factory("b.exe")
    drop = SimpleNamespace(data=f"{{{spaced.as_posix()}}} {plain.as_posix()}")
    app_stub.on_drop(drop)
    assert not len(app_stub.items)
    grab.return_value = None
    app_stub.on_drop(drop)
    assert sorted(row.name for row in app_stub.items.pending()) == ["a.exe", "b.exe"]


def test_nothing_is_added_during_a_scan(app_stub, started, file_factory) -> None:
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    app_stub.add_paths([str(file_factory("late.bin"))])
    assert len(app_stub.items) == 1


# -- scanning --------------------------------------------------------------------


def test_scan_starts_pending_rows(app_stub, started) -> None:
    rows = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"), ScanTarget(K.IP, "8.8.8.8"))
    app_stub.on_scan()
    assert app_stub.busy == SCANNING
    assert [row.status for row in rows] == [SCANNING, SCANNING]
    app_stub.view.set_busy.assert_called_once_with(True)
    app_stub.scanners.get.assert_called_once_with("a" * 64, app_stub.settings.scanner_config())


def test_scan_with_nothing_queued_only_sets_status(app_stub) -> None:
    app_stub.on_scan()
    app_stub.runner.submit.assert_not_called()
    app_stub.view.status_var.set.assert_called_with("Add some items first")


def test_scan_without_key_opens_setup(app_stub, mocker) -> None:
    app_stub.settings = Settings()
    setup = mocker.patch.object(app_module, "SetupDialog")
    setup.return_value.result = None
    setup.return_value.skipped = False
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    assert setup.call_args.kwargs["key_page"] is True  # welcome page seen at startup
    setup.return_value.show.assert_called_once()
    assert app_stub.busy is None
    app_stub.view.status_var.set.assert_called_with("Add an API key to scan")


def test_a_key_from_setup_is_saved_and_the_scan_starts(app_stub, mocker, started) -> None:
    app_stub.settings = Settings()
    setup = mocker.patch.object(app_module, "SetupDialog")
    setup.return_value.result = "b" * 64
    save = mocker.patch.object(Settings, "save")
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    save.assert_called_once()
    assert app_stub.settings.api_key == "b" * 64
    assert app_stub.busy == SCANNING


@pytest.mark.parametrize("skipped", [True, False])  # False: the window was closed
def test_skipping_the_setup_marks_it_done_but_closing_it_does_not(app_stub, mocker, skipped) -> None:
    app_stub.settings = Settings()
    setup = mocker.patch.object(app_module, "SetupDialog")
    setup.return_value.result = None
    setup.return_value.skipped = skipped
    save = mocker.patch.object(Settings, "save")
    assert app_stub.on_setup() is False
    assert app_stub.settings.setup_done is skipped
    assert save.call_count == skipped


@pytest.mark.parametrize(("settings", "bad_saved_key", "opens"), [
    (Settings(), False, True),
    (Settings(setup_done=True), False, False),  # skipped, or a key was saved and later removed
    (Settings(setup_done=True), True, True),  # the saved key was invalid
    (Settings(api_key="a" * 64), False, False),
])
def test_setup_at_start(settings, bad_saved_key, opens) -> None:
    assert app_module.setup_at_start(settings, bad_saved_key) is opens


def test_a_key_from_setup_keeps_the_other_settings_and_marks_the_setup_done(app_stub, mocker) -> None:
    app_stub.settings = Settings(requests_per_minute=500, theme_mode="dark")
    setup = mocker.patch.object(app_module, "SetupDialog")
    setup.return_value.result = "b" * 64
    mocker.patch.object(Settings, "save")
    assert app_stub.on_setup() is True
    assert app_stub.settings == Settings(api_key="b" * 64, requests_per_minute=500, theme_mode="dark", setup_done=True)


def test_scan_button_cancels_a_running_scan(app_stub, started) -> None:
    [row] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    app_stub.on_scan()
    assert app_stub.cancel_event.is_set()
    app_stub.view.set_canceling.assert_called_once()
    app_stub._apply_result(row.iid, found_result(K.DOMAIN, "a.example.com", Stats(0, 0, 9, 0)))  # sent before Cancel
    app_stub.view.status_var.set.assert_called_with("Stopping…")


def test_results_update_rows_and_progress(app_stub, started) -> None:
    [row, _] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"), ScanTarget(K.DOMAIN, "b.example.com"))
    app_stub.on_scan()
    app_stub._apply_result(row.iid, found_result(K.DOMAIN, "a.example.com", Stats(0, 0, 9, 0)))
    assert row.status == "Clean"
    assert app_stub._progress == [1, 2]
    app_stub.view.set_progress.assert_called_with(1, 2)
    app_stub.view.status_var.set.assert_called_with("Scanning 1 of 2…")


@pytest.mark.parametrize(("result", "status"), [
    (found_result(K.DOMAIN, "a.example.com", Stats(20, 0, 0, 0)), "Scan complete: 1 malicious"),
    (error_result(K.DOMAIN, "a.example.com", "Cannot connect"),
     "Scan complete: 1 error · press Scan to retry the errors"),
])
def test_finish_reports_summary(app_stub, started, mocker, result, status) -> None:
    mocker.patch.object(app_stub, "focus_displayof", return_value=object(), create=True)
    [row] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    app_stub._apply_result(row.iid, result)
    started.set_result(None)
    app_stub._finish(started)
    assert app_stub.busy is None
    app_stub.view.set_busy.assert_called_with(False)
    app_stub.view.status_var.set.assert_called_with(status)


@pytest.mark.parametrize(("focused", "shown"), [(None, True), ("entry", False)])
def test_toast_only_when_window_is_in_background(app_stub, started, mocker, focused, shown) -> None:
    mocker.patch.object(app_stub, "focus_displayof", return_value=focused, create=True)
    app_stub.toast = mocker.MagicMock()
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    started.set_result(None)
    app_stub._finish(started)
    assert app_stub.toast.show.called is shown
    if shown:
        assert app_stub.toast.show.call_args.args[0] == "Scan complete"


def test_finish_after_fatal_error(app_stub, started, mocker) -> None:
    error = mocker.patch.object(app_module.Messagebox, "show_error")
    rows = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"), ScanTarget(K.DOMAIN, "b.example.com"))
    app_stub.on_scan()
    started.set_exception(vt.APIError("QuotaExceededError", "Quota exceeded"))
    app_stub._finish(started)
    assert [row.status for row in rows] == [PENDING, PENDING]
    error.assert_called_once()
    assert error.call_args.args[0] == "Quota exceeded (QuotaExceededError)"


def test_canceled_scan_requeues_items(app_stub, started) -> None:
    [done, canceled, never_started] = _add(
        app_stub, *(ScanTarget(K.DOMAIN, f"{name}.example.com") for name in ("done", "canceled", "never"))
    )
    app_stub.on_scan()
    app_stub._apply_result(done.iid, found_result(K.DOMAIN, "done.example.com", Stats(0, 0, 1, 0)))
    app_stub.on_scan()  # cancel
    app_stub._apply_result(canceled.iid, canceled_result(K.DOMAIN, "canceled.example.com"))
    assert app_stub._progress == [1, 3]  # a canceled item isn't "done"
    started.set_result(None)
    app_stub._finish(started)
    assert [row.status for row in (done, canceled, never_started)] == ["Clean", PENDING, PENDING]
    app_stub.view.status_var.set.assert_called_with("Scan canceled; 2 items not scanned")


def test_closing_during_scan_waits_for_it(app_stub, started, mocker) -> None:
    destroy = mocker.patch.object(app_stub, "destroy", create=True)
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    app_stub.on_window_close()
    assert app_stub.cancel_event.is_set()
    destroy.assert_not_called()
    started.set_result(None)
    app_stub._finish(started)
    app_stub.runner.close.assert_called_once()
    app_stub.scanners.close.assert_called_once()
    destroy.assert_called_once()


def test_a_failing_callback_does_not_stop_the_inbox(app_stub, mocker) -> None:
    after = mocker.patch.object(app_stub, "after", create=True)
    reported = mocker.patch.object(app_stub, "report_callback_exception", create=True)
    calls = []
    app_stub._inbox.put((lambda: 1 / 0, ()))
    app_stub._inbox.put((calls.append, ("after the failure",)))
    app_stub._drain_inbox()
    assert calls == ["after the failure"]
    assert reported.call_args.args[0] is ZeroDivisionError
    after.assert_called_once_with(50, app_stub._drain_inbox)


def test_a_batch_of_results_refreshes_once(app_stub, started, mocker) -> None:
    mocker.patch.object(app_stub, "after", create=True)
    rows = _add(app_stub, *(ScanTarget(K.DOMAIN, f"{n}.example.com") for n in range(3)))
    app_stub.on_scan()
    refresh = mocker.patch.object(app_stub, "_refresh")
    for row in rows:
        result = found_result(K.DOMAIN, row.target.value, Stats(0, 0, 1, 0))
        app_stub._inbox.put((app_stub._apply_result, (row.iid, result)))
    app_stub._drain_inbox()
    refresh.assert_called_once_with()


# -- uploading -------------------------------------------------------------------


def _not_found_urls(app_stub, *urls: str) -> list:
    rows = _add(app_stub, *(ScanTarget(K.URL, url) for url in urls))
    for row in rows:
        app_stub.items.apply(row.iid, not_found_result(K.URL, row.target.value))
    return rows


@pytest.fixture
def manual_uploads(app_stub) -> None:
    app_stub.settings = replace(app_stub.settings, upload_mode=UPLOAD_MANUAL)


@pytest.mark.usefixtures("manual_uploads")
def test_upload_uses_selection_when_it_has_uploadable_rows(app_stub, started) -> None:
    rows = _not_found_urls(app_stub, "http://a.example.com/", "http://b.example.com/")
    app_stub.view.selected_iids.return_value = [rows[1].iid]
    app_stub.on_upload()
    assert [row.status for row in rows] == ["Not found", SUBMITTING]


@pytest.mark.usefixtures("manual_uploads")
def test_upload_falls_back_to_all_uploadable_rows(app_stub, started) -> None:
    rows = _add(app_stub, ScanTarget(K.URL, "http://a.example.com/"), ScanTarget(K.DOMAIN, "b.example.com"))
    for row in rows:
        app_stub.items.apply(row.iid, not_found_result(row.kind, row.target.value))
    app_stub.view.selected_iids.return_value = [rows[1].iid]
    app_stub.on_upload()
    assert [row.status for row in rows] == [SUBMITTING, "Not found"]


@pytest.mark.parametrize(("mode", "allowed"), [(UPLOAD_NEVER, False), (UPLOAD_MANUAL, True), (UPLOAD_AUTO, False)])
def test_right_click_upload_only_in_manual_mode(app_stub, mode, allowed) -> None:
    [row] = _not_found_urls(app_stub, "http://a.example.com/")
    app_stub.view.selected_iids.return_value = [row.iid]
    app_stub.settings = replace(app_stub.settings, upload_mode=mode)
    assert app_stub.can_upload_selection() is allowed


@pytest.mark.parametrize(("mode", "rescanned"), [(UPLOAD_AUTO, True), (UPLOAD_MANUAL, False), (UPLOAD_NEVER, False)])
def test_scan_picks_up_leftover_unknown_items_in_auto_mode(app_stub, started, mode, rescanned) -> None:
    [unknown_url] = _not_found_urls(app_stub, "http://a.example.com/")
    [unknown_domain, new] = _add(app_stub, ScanTarget(K.DOMAIN, "b.example.com"), ScanTarget(K.DOMAIN, "c.example.com"))
    app_stub.items.apply(unknown_domain.iid, not_found_result(K.DOMAIN, "b.example.com"))  # can't be uploaded
    app_stub.settings = replace(app_stub.settings, upload_mode=mode)
    app_stub.on_scan()
    assert new.status == SCANNING and unknown_domain.status == "Not found"
    assert (unknown_url.status == SCANNING) is rescanned


def test_report_only_mode_never_uploads(app_stub, started) -> None:
    [row] = _not_found_urls(app_stub, "http://a.example.com/")
    app_stub.view.selected_iids.return_value = [row.iid]
    app_stub.on_upload()  # e.g., a stale menu
    assert row.status == "Not found"
    app_stub.runner.submit.assert_not_called()


# -- table actions -------------------------------------------------------------------


def test_remove_selected(app_stub) -> None:
    rows = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"), ScanTarget(K.DOMAIN, "b.example.com"))
    app_stub.view.selected_iids.return_value = [rows[0].iid]
    app_stub.on_remove_selected()
    assert app_stub.items.pending() == [rows[1]]
    app_stub.view.delete_rows.assert_called_once_with([rows[0].iid])
    app_stub.view.status_var.set.assert_called_with("Removed 1 item")



def _confirm(mocker, answer: str | None, dont_ask: bool = False):
    """Answer the next ConfirmDialog with `answer` (None: closed with X)."""
    ask = mocker.patch.object(app_module, "ConfirmDialog")
    ask.return_value.result = answer
    ask.return_value.dont_ask.get.return_value = dont_ask
    return ask


def test_clear(app_stub, mocker) -> None:
    ask = _confirm(mocker, "Clear list")
    save = mocker.patch.object(Settings, "save")
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_clear()
    assert "Remove all 1 item" in ask.call_args.args[0]
    assert len(app_stub.items) == 0
    app_stub.view.delete_all.assert_called_once()
    save.assert_not_called()


def test_clear_keeps_the_list_unless_confirmed(app_stub, mocker) -> None:
    _confirm(mocker, "Cancel", dont_ask=True)
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_clear()
    assert len(app_stub.items) == 1
    app_stub.view.delete_all.assert_not_called()
    assert app_stub.settings.confirm_clear


def test_clear_asks_nothing_when_the_list_is_empty(app_stub, mocker) -> None:
    ask = _confirm(mocker, "Clear list")
    app_stub.on_clear()
    ask.assert_not_called()


def test_dont_ask_again_is_saved_and_then_clear_just_clears(app_stub, mocker) -> None:
    ask = _confirm(mocker, "Clear list", dont_ask=True)
    save = mocker.patch.object(Settings, "save")
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_clear()
    assert app_stub.settings.confirm_clear is False
    save.assert_called_once()
    _add(app_stub, ScanTarget(K.DOMAIN, "b.example.com"))
    app_stub.on_clear()
    ask.assert_called_once()
    assert len(app_stub.items) == 0


def test_copy_prefers_hashes(app_stub, mocker) -> None:
    mocker.patch.object(app_stub, "clipboard_clear", create=True)
    append = mocker.patch.object(app_stub, "clipboard_append", create=True)
    file_row, domain_row = _add(app_stub, ScanTarget(K.FILE, "C:/a.exe"), ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.items.apply(file_row.iid, found_result(K.FILE, "C:/a.exe", Stats(0, 0, 1, 0), file_hash="f" * 64))
    app_stub.view.selected_iids.return_value = [file_row.iid, domain_row.iid]
    app_stub.on_copy()
    append.assert_called_once_with("f" * 64 + "\na.example.com")


def test_a_file_not_yet_hashed_does_not_open_a_link_with_its_path(app_stub, mocker, tmp_path) -> None:
    opened = mocker.patch.object(app_module.webbrowser, "open")
    [row] = _add(app_stub, ScanTarget.from_file_path(str(tmp_path / "tax return.pdf")))
    app_stub.view.selected_iids.return_value = [row.iid]
    assert not app_stub.can_open_selection()
    app_stub.on_open_link()
    opened.assert_not_called()
    app_stub.view.status_var.set.assert_called_with("This file has no VirusTotal page yet: scan it first")


def test_open_link_for_single_selection(app_stub, mocker) -> None:
    opened = mocker.patch.object(app_module.webbrowser, "open")
    [row] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.view.selected_iids.return_value = [row.iid]
    app_stub.on_open_link()
    opened.assert_called_once_with("https://www.virustotal.com/gui/domain/a.example.com")


# -- reports and settings --------------------------------------------------------


def test_report_without_results(app_stub, mocker) -> None:
    dialog = mocker.patch.object(app_module.Querybox, "get_save_filename")
    app_stub.on_report()
    dialog.assert_not_called()


@pytest.mark.parametrize(("chosen", "written"), [("report.csv", "report.csv"), ("report", "report")])
def test_report_format_follows_extension(app_stub, mocker, tmp_path, chosen, written) -> None:
    [row] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.items.apply(row.iid, found_result(K.DOMAIN, "a.example.com", Stats(0, 0, 1, 0)))
    mocker.patch.object(app_module.Querybox, "get_save_filename", return_value=str(tmp_path / chosen))
    _confirm(mocker, "Not now")
    app_stub.on_report()
    text = (tmp_path / written).read_text(encoding="utf-8-sig")  # a BOM for Excel
    if written == "report":  # no extension: JSON
        assert json.loads(text)["summary"]["clean"] == 1
    else:
        assert text.startswith("item,type")
    assert app_stub._report_dir == str(tmp_path)


def _save_a_report(app_stub, mocker, tmp_path) -> None:
    if not app_stub.items.results():
        [row] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
        app_stub.items.apply(row.iid, found_result(K.DOMAIN, "a.example.com", Stats(0, 0, 1, 0)))
    mocker.patch.object(app_module.Querybox, "get_save_filename", return_value=str(tmp_path / "report.json"))
    app_stub.on_report()


@pytest.mark.parametrize(("answer", "opened"), [("Open", True), (None, False)])  # None: closed with X
def test_report_asks_whether_to_open_it(app_stub, mocker, tmp_path, answer, opened) -> None:
    ask = _confirm(mocker, answer)
    open_path = mocker.patch.object(app_module, "open_path")
    save = mocker.patch.object(Settings, "save")
    _save_a_report(app_stub, mocker, tmp_path)
    assert "Open it now?" in ask.call_args.args[0]
    assert open_path.called is opened
    save.assert_not_called()
    assert app_stub.settings.open_report is None


@pytest.mark.parametrize(("answer", "opened"), [("Open", True), ("Not now", False)])
def test_report_answer_remembered(app_stub, mocker, tmp_path, answer, opened) -> None:
    ask = _confirm(mocker, answer, dont_ask=True)
    open_path = mocker.patch.object(app_module, "open_path")
    save = mocker.patch.object(Settings, "save")
    _save_a_report(app_stub, mocker, tmp_path)
    assert app_stub.settings.open_report is opened
    save.assert_called_once()
    _save_a_report(app_stub, mocker, tmp_path)  # the next save doesn't ask
    ask.assert_called_once()
    assert open_path.call_count == (2 if opened else 0)


def test_a_report_that_cannot_be_opened_says_so(app_stub, mocker, tmp_path) -> None:
    _confirm(mocker, "Open")
    mocker.patch.object(app_module, "open_path", side_effect=FileNotFoundError(2, "No such file or directory"))
    _save_a_report(app_stub, mocker, tmp_path)
    app_stub.view.status_var.set.assert_called_with("Report saved, but couldn't open it: No such file or directory")


def test_settings_saved_and_theme_applied(app_stub, mocker) -> None:
    new = Settings(api_key="b" * 64, theme_mode="dark")
    dialog = mocker.patch.object(app_module, "SettingsDialog")
    dialog.return_value.result = new
    save = mocker.patch.object(Settings, "save")
    calls = mocker.Mock()
    mocker.patch.object(app_stub, "_style_title_bars", calls.title_bars)
    mocker.patch.object(app_module, "apply_theme", calls.apply_theme)
    app_stub.on_settings()
    assert app_stub.settings is new
    save.assert_called_once()
    assert calls.mock_calls == [mocker.call.title_bars(), mocker.call.apply_theme("dark")]


@pytest.mark.parametrize(("mode", "followed"), [("auto", True), ("light", False), ("dark", False)])
def test_a_system_theme_switch_is_followed_only_on_system(app_stub, mocker, mode, followed) -> None:
    app_stub.settings = Settings(theme_mode=mode)
    apply = mocker.patch.object(app_module, "apply_theme")
    app_stub._follow_system_theme(False)
    assert apply.call_args_list == ([mocker.call(app_module.THEME_LIGHT)] if followed else [])


def test_a_theme_switch_restyles_every_shown_window(app_stub, mocker, tk_root) -> None:
    settings = tk.Toplevel(tk_root)
    message = tk.Toplevel(settings)  # e.g., a message box from Settings
    tk_root.update()
    app_stub.tk, app_stub._w = tk_root.tk, "."  # the hidden main window
    mocker.patch.object(app_stub, "nametowidget", tk_root.nametowidget)
    apply = mocker.patch.object(app_module, "apply_titlebar_theme")
    try:
        app_stub._style_title_bars()
    finally:
        settings.destroy()
    assert {call.args for call in apply.call_args_list} == {(w, "auto") for w in (app_stub, settings, message)}


def test_settings_canceled(app_stub, mocker) -> None:
    dialog = mocker.patch.object(app_module, "SettingsDialog")
    dialog.return_value.result = None
    before = app_stub.settings
    app_stub.on_settings()
    assert app_stub.settings is before


def test_settings_do_not_open_mid_scan(app_stub, mocker) -> None:
    dialog = mocker.patch.object(app_module, "SettingsDialog")
    app_stub.busy = SCANNING
    app_stub.on_settings()  # e.g., from the key/rate line
    dialog.assert_not_called()


def test_clear_cache_message(app_stub) -> None:
    app_stub.scanners.clear_cache.return_value = 1
    assert app_stub._clear_cache() == "Removed 1 saved result"


# -- edge cases ----------------------------------------------------------------


def test_settings_that_cannot_be_saved_still_apply_and_the_scan_starts(app_stub, mocker, started) -> None:
    app_stub.settings = Settings()
    warning = mocker.patch.object(app_module.Messagebox, "show_warning")
    setup = mocker.patch.object(app_module, "SetupDialog")
    setup.return_value.result = "b" * 64
    mocker.patch.object(Settings, "save", side_effect=PermissionError(13, "Permission denied"))
    _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.on_scan()
    warning.assert_called_once()
    assert app_stub.settings.api_key == "b" * 64
    assert app_stub.busy == SCANNING


def test_quitting_during_the_settings_not_saved_warning_stops_there(app_stub, mocker) -> None:
    def quit_from_the_mac_menu(*_args, **_kwargs) -> None:
        app_stub.closing = True

    mocker.patch.object(app_module.Messagebox, "show_warning", side_effect=quit_from_the_mac_menu)
    dialog = mocker.patch.object(app_module, "SettingsDialog")
    dialog.return_value.result = Settings(api_key="b" * 64, theme_mode="dark")
    mocker.patch.object(Settings, "save", side_effect=PermissionError(13, "Permission denied"))
    apply = mocker.patch.object(app_module, "apply_theme")
    refresh = mocker.patch.object(app_stub, "_refresh")
    app_stub.on_settings()
    apply.assert_not_called()
    refresh.assert_not_called()


def test_a_failed_check_can_be_scanned_again(app_stub, started) -> None:
    [row] = _add(app_stub, ScanTarget(K.DOMAIN, "a.example.com"))
    app_stub.items.apply(row.iid, error_result(K.DOMAIN, "a.example.com", "network blip"))
    app_stub.on_scan()
    assert app_stub.busy == SCANNING and row.status == SCANNING


@pytest.mark.usefixtures("manual_uploads")
def test_a_failed_upload_can_be_retried(app_stub, started, mocker) -> None:
    mocker.patch.object(app_stub, "focus_displayof", create=True, return_value=object())  # window in front: no toast
    [row] = _not_found_urls(app_stub, "http://new.example.com/")
    app_stub.on_upload()
    app_stub._apply_result(row.iid, error_result(K.URL, "http://new.example.com/", "Submission failed: network blip"))
    started.set_result(None)
    app_stub._finish(started)
    app_stub.on_scan()  # looks it up again
    assert app_stub.busy == SCANNING


@pytest.mark.usefixtures("manual_uploads")
def test_a_canceled_upload_leaves_rows_not_found(app_stub, started) -> None:
    rows = _not_found_urls(app_stub, "http://a.example.com/", "http://b.example.com/")
    app_stub.on_upload()
    app_stub.on_scan()  # cancel
    for row in rows:
        app_stub._apply_result(row.iid, canceled_result(K.URL, row.target.value))
    started.set_result(None)
    app_stub._finish(started)
    assert [row.status for row in rows] == ["Not found", "Not found"]
    assert app_stub.items.pending() == []
    app_stub.view.status_var.set.assert_called_with("Upload canceled; 2 items not uploaded")


def test_a_folder_that_cannot_be_read_is_reported(app_stub, mocker, tmp_path) -> None:
    mocker.patch.object(app_module, "list_directory", side_effect=PermissionError(13, "Access is denied"))
    app_stub.add_paths([str(tmp_path), str(tmp_path / "gone.txt")])
    app_stub.view.status_var.set.assert_called_with(f"Couldn't read {tmp_path}: Access is denied (and 1 other problem)")


def test_canceling_the_files_dialog_adds_nothing(app_stub, mocker) -> None:
    mocker.patch.object(app_module.Querybox, "get_open_filenames", return_value=None)  # what a cancel returns
    app_stub.on_add_files()
    assert not len(app_stub.items)


def test_add_items_adds_what_the_dialog_recognized(app_stub, mocker) -> None:
    dialog = mocker.patch.object(app_module, "AddItemsDialog")
    app_stub.on_add_items()
    [add] = dialog.call_args.args[1:]
    add([ScanTarget(K.IP, "1.1.1.1"), ScanTarget(K.DOMAIN, "example.com")])
    assert [row.target.value for row in app_stub.items.pending()] == ["1.1.1.1", "example.com"]
    app_stub.view.status_var.set.assert_called_with("2 items ready to scan")


# -- the Mac menu bar -------------------------------------------------------------


@pytest.fixture
def mac_window(tk_root, mocker):
    """A window that add_mac_menu and ttkbootstrap's menu helpers treat as a Mac one."""
    mocker.patch("gui.app.windowing_system", return_value="aqua")
    mocker.patch("ttkbootstrap.menu.windowing_system", return_value="aqua")
    window = tk.Toplevel(tk_root)
    yield window
    window.destroy()
    for command in ("::tk::mac::ShowPreferences", "::tk::mac::Quit"):
        if tk_root.tk.call("info", "commands", command):
            tk_root.tk.call("rename", command, "")


def test_mac_menu_has_about_settings_and_quit(mac_window, mocker) -> None:
    about, settings, quit_ = mocker.Mock(), mocker.Mock(), mocker.Mock()
    app_module.add_mac_menu(mac_window, on_about=about, on_settings=settings, on_quit=quit_)
    menubar = mac_window.nametowidget(mac_window.cget("menu"))
    app_menu, window_menu = menubar.children["apple"], menubar.children["window"]
    assert app_menu.entrycget("About*", "label") == "About VirusProbe"
    assert window_menu.winfo_class() == "Menu"

    app_menu.invoke("About*")  # Tk adds a tear-off line off a Mac
    mac_window.tk.call("::tk::mac::ShowPreferences")  # what Settings… and Cmd+, run
    mac_window.tk.call("::tk::mac::Quit")  # what Quit and Cmd+Q run
    about.assert_called_once()
    settings.assert_called_once()
    quit_.assert_called_once()


def test_mac_menu_opens_nothing_over_a_dialog(mac_window, mocker) -> None:
    about, settings = mocker.Mock(), mocker.Mock()
    app_module.add_mac_menu(mac_window, on_about=about, on_settings=settings, on_quit=mocker.Mock())
    mocker.patch.object(mac_window, "grab_current", return_value=mac_window)  # a dialog is open
    mac_window.nametowidget(mac_window.cget("menu")).children["apple"].invoke("About*")
    mac_window.tk.call("::tk::mac::ShowPreferences")
    about.assert_not_called()
    settings.assert_not_called()


def test_no_menu_bar_off_a_mac(tk_root, mocker) -> None:
    mocker.patch("gui.app.windowing_system", return_value="win32")
    window = tk.Toplevel(tk_root)
    try:
        app_module.add_mac_menu(window, on_about=mocker.Mock(), on_settings=mocker.Mock(), on_quit=mocker.Mock())
        assert window.cget("menu") == ""
    finally:
        window.destroy()


# -- keyboard shortcuts ----------------------------------------------------------


@pytest.mark.parametrize(("system", "present", "absent"), [
    ("win32", ["<Control-o>", "<Control-O>", "<Control-s>", "<Control-l>", "<Control-Return>", "<Control-comma>",
               "<F5>"], ["<Control-q>"]),
    ("x11", ["<Control-comma>", "<Control-q>", "<Control-Q>"], []),
    ("aqua", ["<Command-o>", "<Command-s>", "<Command-Return>", "<F5>"],
     ["<Command-comma>", "<Command-q>", "<Control-o>"]),  # the Mac app menu already has Cmd+, and Cmd+Q
])
def test_shortcuts_per_system(app_stub, mocker, system, present, absent) -> None:
    mocker.patch.object(app_module, "windowing_system", return_value=system)
    bind = mocker.patch.object(app_stub, "bind", create=True)
    app_stub._bind_shortcuts()
    bound = {call.args[0] for call in bind.call_args_list}
    assert set(present) <= bound
    assert not set(absent) & bound


@pytest.mark.parametrize(("dialog", "busy", "mid_scan", "runs"), [
    (None, None, False, True),  # does what its button does
    (".settings", None, True, False),  # nothing while a dialog is open
    (None, SCANNING, False, False),  # mid-scan, like its grayed-out button
    (None, SCANNING, True, True),  # Scan (to cancel) and Quit still work mid-scan
])
def test_shortcuts_act_like_their_buttons(app_stub, mocker, dialog, busy, mid_scan, runs) -> None:
    mocker.patch.object(app_stub, "grab_current", return_value=dialog, create=True)
    app_stub.busy = busy
    command = mocker.Mock()
    assert app_stub._shortcut(command, mid_scan)(None) == "break"
    assert command.called is runs


def test_the_app_ignores_environment_variables_before_reading_its_settings(mocker) -> None:
    calls = []

    def make_app():
        calls.append("app")
        return mocker.Mock()

    mocker.patch.object(app_module, "use_env_file_only", side_effect=lambda: calls.append("env"))
    mocker.patch.object(app_module, "VirusProbeGUI", side_effect=make_app)
    app_module.main()
    assert calls == ["env", "app"]
