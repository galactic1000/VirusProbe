"""The setup wizard, Settings, and Add items."""

import os
import re
from pathlib import Path

import pytest
from PySide6.QtCore import Qt, QUrl
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton, QWidget

from common.models import ScanTarget
from common.models import ScanTargetKind as K
from gui import dialogs
from gui.dialogs import AddItemsDialog, KeyEdit, SettingsDialog, SetupWizard
from gui.model import Settings


@pytest.fixture
def parent(qapp):
    return QWidget()


# -- Settings ------------------------------------------------------------------------


@pytest.fixture
def settings_dialog(parent):
    return lambda settings: SettingsDialog(parent, settings, lambda: "")


def test_settings_come_back_unchanged(settings_dialog) -> None:
    settings = Settings(api_key="a" * 64, requests_per_minute=5000, workers=7, upload_timeout_minutes=0,
                        upload_mode="manual", theme_mode="dark", confirm_clear=False, open_report=True)
    assert settings_dialog(settings).settings() == settings


def test_parallel_lookups_follow_the_rate_while_at_the_default(settings_dialog) -> None:
    box = settings_dialog(Settings(requests_per_minute=4, workers=4))
    for rpm, workers in ((5, 5), (50, 50), (0, 4)):
        box.rpm.setValue(rpm)
        assert box.workers.value() == workers
    box.workers.setValue(10)
    box.rpm.setValue(500)
    assert box.workers.value() == 10


def test_wait_for_results_only_matters_when_uploading(settings_dialog) -> None:
    box = settings_dialog(Settings(upload_mode="never"))
    assert not box.timeout.isEnabled()
    box.upload_modes["auto"].click()
    assert box.timeout.isEnabled()


def test_a_bad_key_is_not_saved(settings_dialog) -> None:
    box = settings_dialog(Settings())
    box.key.setText("short")
    box.accept()
    assert not box.result() and "API key" in box.error.text()
    box.key.setText(f" {'A' * 64} ")
    box.accept()
    assert box.result() and box.settings().api_key == "A" * 64


def test_key_shows_only_when_asked(qtbot) -> None:
    edit = KeyEdit("a" * 64)
    assert edit.echoMode() is QLineEdit.EchoMode.Password
    qtbot.mouseClick(edit.findChild(QPushButton), Qt.MouseButton.LeftButton)
    assert edit.echoMode() is QLineEdit.EchoMode.Normal


def test_about_links_to_the_licenses_that_qt_needs(parent, mocker) -> None:
    show = mocker.patch.object(dialogs, "show_message")
    dialogs.show_about(parent)
    files = [QUrl(url).toLocalFile() for url in re.findall(r'"(file:[^"]+)"', show.call_args.args[2])]
    assert [Path(file).stem for file in files] == ["LGPL-3.0", "GPL-3.0"] and all(map(os.path.exists, files))


# -- setup -----------------------------------------------------------------------------


@pytest.mark.parametrize(("typed", "message"), [("", "Paste your API key first."), ("nope", "doesn't look right")])
def test_setup_wants_a_real_key(parent, typed, message) -> None:
    wizard = SetupWizard(parent)
    wizard.restart()
    wizard.next()
    assert wizard.currentPage() is wizard.key
    wizard.key.edit.setText(typed)
    wizard.accept() if wizard.validateCurrentPage() else None
    assert message in wizard.key.error.text()
    wizard.key.edit.setText(" " + "c" * 64)
    assert wizard.validateCurrentPage() and wizard.key.edit.key() == "c" * 64


def test_setup_from_scan_starts_on_the_key_and_remembers_skip(parent) -> None:
    wizard = SetupWizard(parent, key_page=True)
    wizard.restart()
    assert wizard.currentPage() is wizard.key
    wizard.button(SetupWizard.WizardButton.CustomButton1).click()
    assert wizard.skipped and not wizard.result()


def test_tab_goes_through_setup_in_order(parent, qtbot) -> None:
    wizard = SetupWizard(parent, key_page=True)
    with qtbot.waitActive(wizard):
        wizard.show()
    assert wizard.key.edit.hasFocus()
    skip, save = map(wizard.button, (SetupWizard.WizardButton.CustomButton1, SetupWizard.WizardButton.FinishButton))
    for expected in (wizard.key.edit.findChild(QPushButton), skip, save, wizard.key.findChild(QLabel), wizard.key.edit):
        qtbot.keyClick(QApplication.focusWidget(), Qt.Key.Key_Tab)
        assert QApplication.focusWidget() is expected


# -- Add items ----------------------------------------------------------------------------


@pytest.fixture
def add_items(parent, mocker):
    return AddItemsDialog(parent, mocker.Mock(side_effect=len))


def test_add_items_adds_every_line_and_closes(add_items) -> None:
    add_items.box.setPlainText("# feed\nevil[.]example[.]com\n\n8.8.8.8")
    add_items.add_button.click()
    add_items._add.assert_called_once_with([ScanTarget(K.DOMAIN, "evil.example.com"), ScanTarget(K.IP, "8.8.8.8")])
    assert add_items.result()


def test_lines_that_are_not_recognized_stay_to_fix(add_items) -> None:
    add_items.box.setPlainText("8.8.8.8\nnonsense here\n10.0.0.0/8")
    add_items.add_button.click()
    add_items._add.assert_called_once_with([ScanTarget(K.IP, "8.8.8.8")])
    assert add_items.box.toPlainText() == "nonsense here\n10.0.0.0/8"
    message, hint = add_items.error.text().splitlines()
    assert message == "Added 1. What's left isn't a hash, URL, domain, or IP."
    assert "IP ranges" in hint
    assert not add_items.result()
    add_items.box.setPlainText("nonsense")
    add_items.add_button.click()
    assert add_items.error.text() == "That isn't a hash, URL, domain, or IP."


def test_add_items_needs_something_to_add(add_items) -> None:
    add_items.box.setPlainText("  \n# just a comment")
    add_items.add_button.click()
    add_items._add.assert_not_called()
    assert add_items.error.text() == "Paste or type something to add first."


@pytest.mark.parametrize(("encoding", "text", "error"), [
    ("utf-8-sig", "8.8.8.8\n1.1.1.1\n", ""),  # with a BOM
    ("utf-16", "8.8.8.8", "isn't UTF-8 text"),
])
def test_a_list_file_is_added_after_what_was_typed(add_items, mocker, tmp_path, encoding, text, error) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("1.1.1.1\n", encoding=encoding)
    mocker.patch.object(dialogs.QFileDialog, "getOpenFileName", return_value=(str(iocs), ""))
    add_items.box.setPlainText("8.8.8.8")
    add_items._on_load()
    assert add_items.box.toPlainText() == text
    assert error in add_items.error.text()
