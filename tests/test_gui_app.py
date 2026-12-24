"""The window as a whole: what its buttons do, and what a scan does to it. Nothing is sent."""

import hashlib
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest
import qasync
import vt
from PySide6.QtCore import QMimeData, Qt, QUrl
from PySide6.QtWidgets import QApplication

from common import UPLOAD_AUTO, UPLOAD_MANUAL
from common.models import ScanTarget, Stats
from common.models import ScanTargetKind as K
from common.service_results import canceled_result, error_result, found_result, not_found_result
from gui import app as app_module
from gui.model import Settings
from gui.state import PENDING, SCANNING, SUBMITTING
from gui.view import details_html

CLEAN = Stats(0, 0, 9, 0)


def _add(window, *names: str, kind: K = K.DOMAIN) -> list:
    """Domains, unless `kind` says otherwise."""
    first = len(window.model.rows)
    window.model.add([ScanTarget(kind, name) for name in names])
    window._refresh()
    return window.model.rows[first:]


def _finish(window, error: Exception | None = None) -> None:
    window._on_finished(Mock(exception=lambda: error))


def _status(window) -> str:
    return window.view.status_label.text()


# -- adding items -----------------------------------------------------------------


def test_add_paths_expands_folders(window, file_factory, tmp_path) -> None:
    single = file_factory("single.bin")
    file_factory("folder/nested/two.bin")
    window.add_paths([str(single), str(tmp_path / "folder")])
    assert sorted(row.name for row in window.model.rows) == ["single.bin", "two.bin"]
    assert _status(window) == "2 items ready to scan"


def test_a_folder_that_cannot_be_read_is_reported(window, mocker, tmp_path) -> None:
    mocker.patch.object(app_module, "list_directory", side_effect=PermissionError(13, "Access is denied"))
    window.add_paths([str(tmp_path), str(tmp_path / "gone.txt")])
    assert _status(window) == f"Couldn't read {tmp_path}: Access is denied (and 1 other problem)"


def test_dropped_files_are_added_but_not_mid_scan(window, mocker, file_factory) -> None:
    data = QMimeData()
    data.setUrls([QUrl.fromLocalFile(str(file_factory("My Files/a.exe"))), QUrl("https://example.com/")])
    event = mocker.Mock(mimeData=lambda: data)
    window.busy = SCANNING
    window.dragEnterEvent(event)
    event.acceptProposedAction.assert_not_called()
    window.busy = None
    window.dragEnterEvent(event)
    event.acceptProposedAction.assert_called_once()
    window.dropEvent(event)
    assert [row.name for row in window.model.rows] == ["a.exe"]


# -- scanning --------------------------------------------------------------------


def test_scan_and_its_results(window) -> None:
    rows = _add(window, "a.example.com", "b.example.com")
    window.view.scan.trigger()
    assert window.busy == SCANNING and {row.status for row in rows} == {SCANNING}
    assert window.view.scan_button.text() == "Cancel" and not window.view._find("filesButton").isEnabled()
    window._on_result(rows[0].iid, found_result(K.DOMAIN, "a.example.com", Stats(20, 0, 0, 0)))
    assert _status(window) == "Scanning 1 of 2…"
    window._on_result(rows[1].iid, error_result(K.DOMAIN, "b.example.com", "Cannot connect"))
    _finish(window)
    assert _status(window) == "Scan complete: 1 malicious, 1 error · press Scan to retry the errors"
    assert window.view.scan_button.text() == "Scan" and window.view.report.isEnabled()
    window.view.scan.trigger()
    assert [row.status for row in rows] == ["Malicious", SCANNING]  # only the error again


def test_a_real_worker_reports_back_to_the_window(window, mocker, make_scanner, fake_vt, file_factory) -> None:
    mocker.stopall()  # let the worker start
    mocker.patch.object(Settings, "save")
    sample = file_factory("a.bin", b"a")
    fake_vt.add(f"/files/{hashlib.sha256(b'a').hexdigest()}", Stats(0, 0, 50, 5))
    window.scanners = mocker.Mock(get=lambda *_: make_scanner())
    window.add_paths([str(sample)])
    with qasync.QEventLoop(QApplication.instance()) as loop:

        async def scan() -> None:
            window.on_scan()
            await window.task

        loop.run_until_complete(scan())
    assert window.busy is None and window.model.rows[0].status == "Clean"


def test_scan_with_nothing_to_do_only_sets_the_status(window) -> None:
    window.on_scan()
    assert window.busy is None and _status(window) == "Add some items first"


def test_canceled_scan_requeues_items(window) -> None:
    done, canceled, never_started = _add(window, "done.example.com", "canceled.example.com", "never.example.com")
    window.on_scan()
    window._on_result(done.iid, found_result(K.DOMAIN, "done.example.com", CLEAN))
    window.view.scan_button.click()
    assert window.cancel_event.is_set() and not window.view.scan_button.isEnabled()
    window._on_result(canceled.iid, canceled_result(K.DOMAIN, "canceled.example.com"))
    assert _status(window) == "Stopping…"
    _finish(window)
    assert [row.status for row in (done, canceled, never_started)] == ["Clean", PENDING, PENDING]
    assert _status(window) == "Scan canceled; 2 items not scanned"


def test_a_fatal_error_is_shown_and_items_requeued(window, mocker) -> None:
    show = mocker.patch.object(app_module, "show_message")
    [row] = _add(window, "a.example.com")
    window.on_scan()
    _finish(window, vt.APIError("QuotaExceededError", "Quota exceeded"))
    assert row.status == PENDING
    assert show.call_args.args[1:] == ("Scan stopped", "Quota exceeded (QuotaExceededError)")


def test_closing_during_a_scan_waits_for_it(window) -> None:
    _add(window, "a.example.com")
    window.show()
    window.on_scan()
    assert not window.close() and window.cancel_event.is_set()
    _finish(window)
    assert not window.isVisible()
    window.scanners.close.assert_called_once()


@pytest.mark.parametrize("in_front", [True, False])
def test_notice_only_when_the_app_is_in_the_background(window, mocker, in_front) -> None:
    mocker.patch.object(app_module.QApplication, "activeWindow", return_value=window if in_front else None)
    notify = mocker.patch.object(window, "_notify")
    _add(window, "a.example.com")
    window.on_scan()
    _finish(window)
    assert notify.called is not in_front


# -- uploading -------------------------------------------------------------------


def _not_found(window, *urls: str) -> list:
    rows = _add(window, *urls, kind=K.URL)
    for row in rows:
        window.model.apply(row.iid, not_found_result(K.URL, row.target.value))
    window._refresh()
    return rows


def test_upload_button_only_in_manual_mode(window) -> None:
    _not_found(window, "http://a.example.com/")
    assert not window.view.upload.isVisible()  # by default nothing is ever sent
    window._apply_settings(replace(window.settings, upload_mode=UPLOAD_MANUAL))
    assert window.view.upload.isVisible() and window.view.upload.isEnabled()


def test_the_menu_only_offers_to_upload_the_selected_rows(window) -> None:
    window._apply_settings(replace(window.settings, upload_mode=UPLOAD_MANUAL))
    _not_found(window, "http://a.example.com/")
    _add(window, "http://b.example.com/", kind=K.URL)
    offered = []
    for row in range(2):
        window.view.table.setCurrentIndex(window.view.proxy.index(row, 0))
        offered.append(window.view.upload_selected.isVisible())
    assert offered == [True, False]


def test_upload_uses_the_selection_or_else_everything(window) -> None:
    window._apply_settings(replace(window.settings, upload_mode=UPLOAD_MANUAL))
    rows = _not_found(window, "http://a.example.com/", "http://b.example.com/")
    window.view.table.setCurrentIndex(window.view.proxy.index(1, 0))
    window.view.upload.trigger()
    assert [row.status for row in rows] == ["Not found", SUBMITTING]
    window.view.scan.trigger()  # cancel
    _finish(window)
    assert _status(window) == "Upload canceled; 1 item not uploaded"
    window.view.table.clearSelection()
    window.view.upload.trigger()
    assert [row.status for row in rows] == [SUBMITTING, SUBMITTING]


@pytest.mark.parametrize("mode", [UPLOAD_AUTO, UPLOAD_MANUAL])
def test_scan_picks_up_unknown_items_only_in_auto_mode(window, mode) -> None:
    [unknown] = _not_found(window, "http://a.example.com/")
    window._apply_settings(replace(window.settings, upload_mode=mode))
    window.on_scan()
    assert (unknown.status == SCANNING) is (mode == UPLOAD_AUTO)


# -- the table -------------------------------------------------------------------


def test_filters_count_and_pressing_one_again_goes_back_to_all(window) -> None:
    bad, _new = _add(window, "bad.example.com", "new.example.com")
    window.model.apply(bad.iid, found_result(K.DOMAIN, "bad.example.com", Stats(20, 0, 0, 0)))
    window._refresh()
    malicious = window.view.filters.button(1)
    assert window.view._find("settingsButton").nextInFocusChain() is window.view.filters.button(0)
    assert malicious.text() == "Malicious  1"
    malicious.click()
    assert window.view.proxy.rowCount() == 1
    malicious.click()
    assert window.view.filters.checkedId() == 0 and window.view.proxy.rowCount() == 2


def test_clicking_the_empty_list_starts_the_next_step(window, qtbot, mocker) -> None:
    setup, add = mocker.patch.object(window, "on_setup"), mocker.patch.object(window, "on_add_items")
    qtbot.mouseClick(window.view.table.viewport(), Qt.MouseButton.LeftButton)
    assert add.called and not setup.called
    window.view.has_key = False
    _add(window, "a.example.com")
    window.view.search_edit.setText("nothing like it")
    qtbot.mouseClick(window.view.table.viewport(), Qt.MouseButton.LeftButton)  # filtered out, not empty
    assert not setup.called


def test_dragging_a_divider_only_moves_the_columns_beside_it(window) -> None:
    window.show()
    header = window.view.table.header()
    item, kind, *rest = before = [header.sectionSize(column) for column in range(4)]
    header.resizeSection(0, item - 60)  # as a drag does
    assert [header.sectionSize(column) for column in range(4)] == [item - 60, kind + 60, *rest]
    header.resizeSection(0, 5000)
    assert sum(header.sectionSize(column) for column in range(4)) == sum(before)


def test_selection_drives_the_details_and_actions(window, mocker) -> None:
    opened = mocker.patch.object(app_module.QDesktopServices, "openUrl")
    [file_row] = _add(window, "C:/a.exe", kind=K.FILE)
    _add(window, "a.example.com")
    view = window.view
    assert not view.open_link.isEnabled() and not view.remove.isEnabled()
    view.table.setCurrentIndex(view.proxy.index(0, 0))
    assert not view.open_link.isEnabled()  # no hash yet: its path mustn't go in a link
    window.model.apply(file_row.iid, found_result(K.FILE, "C:/a.exe", CLEAN, file_hash="f" * 64))
    window._refresh()
    view.open_link.trigger()
    assert opened.call_args.args[0].toString() == f"https://www.virustotal.com/gui/file/{'f' * 64}"
    view.table.selectAll()
    view.copy.trigger()
    assert QApplication.clipboard().text() == "f" * 64 + "\na.example.com"
    view.table.setCurrentIndex(view.proxy.index(0, 0))
    view.remove.trigger()
    assert [row.name for row in window.model.rows] == ["a.example.com"]
    assert _status(window) == "Removed 1 item"


def test_details_escape_what_comes_from_outside(window) -> None:
    [row] = _add(window, "http://x.example.com/<img src=y>", kind=K.URL)
    window.model.apply(row.iid, error_result(K.URL, row.target.value, "<b>boom</b>"))
    html = details_html(row)
    assert "<img" not in html and "<b>" not in html and "&lt;b&gt;boom" in html


@pytest.mark.parametrize(("answer", "left"), [((True, True), 0), ((False, True), 1)])
def test_clear_asks_first(window, mocker, answer, left) -> None:
    ask = mocker.patch.object(app_module, "ask", return_value=answer)
    window.on_clear()
    ask.assert_not_called()  # nothing to clear
    _add(window, "a.example.com")
    window.on_clear()
    assert "Remove all 1 item" in ask.call_args.args[2]
    assert ask.call_args.kwargs["danger"]  # so Enter cancels
    assert len(window.model.rows) == left
    assert window.settings.confirm_clear is bool(left)  # "Don't ask again" only counts with a yes


# -- reports and settings --------------------------------------------------------


@pytest.mark.parametrize(("name", "saved"), [("report.csv", True), ("report", True), ("notes.log", False)])
def test_report_format_follows_the_extension(window, mocker, tmp_path, name, saved) -> None:
    mocker.patch.object(app_module, "ask", return_value=(False, False))
    show = mocker.patch.object(app_module, "show_message")
    mocker.patch.object(app_module.QFileDialog, "getSaveFileName", return_value=(str(tmp_path / name), ""))
    [row] = _add(window, "a.example.com")
    window.model.apply(row.iid, found_result(K.DOMAIN, "a.example.com", CLEAN))
    window.on_report()
    assert (tmp_path / name).exists() is saved and show.called is not saved
    if name == "report":  # no extension: JSON
        assert json.loads((tmp_path / name).read_text(encoding="utf-8"))["summary"]["clean"] == 1


@pytest.mark.parametrize("answer", [(True, True), (False, True), (True, False)])
def test_report_opens_if_asked_and_remembers(window, mocker, tmp_path, answer) -> None:
    open_it, remember = answer
    ask = mocker.patch.object(app_module, "ask", return_value=answer)
    opened = mocker.patch.object(app_module.QDesktopServices, "openUrl", return_value=False)
    mocker.patch.object(app_module.QFileDialog, "getSaveFileName", return_value=(str(tmp_path / "r.json"), ""))
    [row] = _add(window, "a.example.com")
    window.model.apply(row.iid, found_result(K.DOMAIN, "a.example.com", CLEAN))
    window.on_report()
    assert opened.called is open_it
    assert _status(window) == ("Report saved, but no app could open it" if open_it else "Saved r.json")
    assert window.settings.open_report is (open_it if remember else None)
    window.on_report()
    assert ask.call_count == (1 if remember else 2)


@pytest.mark.parametrize(("done", "skipped", "saved"), [
    (True, False, True), (False, True, True), (False, False, False),  # the last: closed with X
])
def test_scan_without_a_key_opens_the_setup(window, mocker, done, skipped, saved) -> None:
    window.settings = Settings(requests_per_minute=500)
    setup = mocker.patch.object(app_module, "SetupWizard")
    setup.return_value.exec.return_value = done
    setup.return_value.skipped = skipped
    setup.return_value.key.edit.key.return_value = "b" * 64
    _add(window, "a.example.com")
    window.on_scan()
    assert setup.call_args.kwargs["key_page"] is True
    assert window.settings == Settings(
        api_key="b" * 64 if done else None, requests_per_minute=500, setup_done=saved
    )
    assert window.busy == (SCANNING if done else None)


def test_settings_that_cannot_be_saved_still_apply(window, mocker) -> None:
    show = mocker.patch.object(app_module, "show_message")
    mocker.patch.object(Settings, "save", side_effect=PermissionError(13, "Permission denied"))
    dialog = mocker.patch.object(app_module, "SettingsDialog")
    dialog.return_value.settings.return_value = Settings(api_key="b" * 64, theme_mode="dark")
    theme = mocker.patch.object(app_module, "apply_theme")
    window.on_settings()
    assert "Permission denied" in show.call_args.args[2]
    assert window.settings.api_key == "b" * 64
    theme.assert_called_once_with("dark")


@pytest.mark.parametrize(("mode", "followed"), [("auto", True), ("light", False)])
def test_a_system_theme_switch_is_followed_only_on_system(window, mocker, mode, followed) -> None:
    window.settings = Settings(theme_mode=mode)
    theme = mocker.patch.object(app_module, "apply_theme")
    window._follow_system_theme()
    assert theme.called is followed


def test_the_app_ignores_environment_variables_before_reading_its_settings(mocker) -> None:
    calls = mocker.Mock()
    mocker.patch.object(app_module, "use_env_file_only", calls.env)
    mocker.patch.object(app_module, "QApplication", calls.qt)
    mocker.patch.object(app_module, "QIcon")
    mocker.patch.object(app_module.qasync, "QEventLoop", mocker.MagicMock())
    mocker.patch.object(app_module, "VirusProbeGUI", calls.window)
    app_module.main()
    names = [call[0] for call in calls.mock_calls]
    assert names.index("env") < names.index("window")
