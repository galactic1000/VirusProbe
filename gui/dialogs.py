"""The setup wizard, Add items, Settings, and message boxes."""

from typing import override
lazy from collections.abc import Callable
lazy from dataclasses import replace
lazy from pathlib import Path

lazy from PySide6.QtCore import QSize, Qt, QUrl, qVersion
lazy from PySide6.QtGui import QFocusEvent
from PySide6.QtWidgets import QDialog, QLabel, QLineEdit, QWidget, QWizard, QWizardPage
lazy from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialogButtonBox, QFileDialog, QFormLayout, QGridLayout, QHBoxLayout,
    QMessageBox, QPlainTextEdit, QPushButton, QRadioButton, QSizePolicy, QSpinBox, QVBoxLayout
)

from common import API_KEY_RULE, THEME_AUTO, THEME_DARK, THEME_LIGHT, UPLOAD_AUTO, UPLOAD_MANUAL, UPLOAD_NEVER
lazy from common import TOOL_VERSION, ScanTarget, default_workers, detect, indicator_lines, is_valid_api_key
lazy from common.targets import unrecognized_hint

lazy from .model import Settings
lazy from .style import ASSETS, ICON_SIZE, icon, set_kind

_UPLOAD_MODES = (
    ("Leave as not found", UPLOAD_NEVER),
    ("Let me choose (Upload button)", UPLOAD_MANUAL),
    ("Upload automatically (uses more quota)", UPLOAD_AUTO),
)
_THEMES = (("System", THEME_AUTO), ("Light", THEME_LIGHT), ("Dark", THEME_DARK))
_SIGN_UP = "https://www.virustotal.com/gui/join-us"
_API_KEY_PAGE = "https://www.virustotal.com/gui/my-apikey"
_RELEASES = "https://github.com/galactic1000/VirusProbe/releases/latest"
_QT_SOURCE = "https://download.qt.io"
_BAD_KEY = f"That API key doesn't look right: it should be {API_KEY_RULE}."
_NO_LIMIT = 1_000_000  # Qt's number boxes need a maximum


def show_message(
    parent: QWidget, title: str, text: str, symbol: QMessageBox.Icon | None = None, *, links: bool = False
) -> None:
    box = QMessageBox(symbol or QMessageBox.Icon.Critical, title, text, QMessageBox.StandardButton.Ok, parent)
    box.setTextFormat(Qt.TextFormat.RichText if links else Qt.TextFormat.PlainText)
    if links:
        box.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
    if symbol == QMessageBox.Icon.Warning:
        set_kind(box, "warning")
        box.setIcon(symbol)  # at its new size
    set_kind(box.button(QMessageBox.StandardButton.Ok), "primary")
    box.layout().setContentsMargins(20, 16, 20, 16)
    box.exec()


def show_about(parent: QWidget) -> None:
    """The LGPL asks for the notice, both license texts, and a way to get Qt's source."""
    qt = qVersion()
    lgpl, gpl = (QUrl.fromLocalFile(f"{ASSETS}/licenses/{name}-3.0.txt").toString() for name in ("LGPL", "GPL"))
    text = (
        f"<b>VirusProbe {TOOL_VERSION}</b><br>A VirusTotal scanner"
        f"<p>Made with Qt and PySide6 {qt}, © The Qt Company Ltd. and other contributors, used under the GNU LGPL, "
        "version 3. You can change them and use your own copies.</p>"
        f'<p><a href="{lgpl}">LGPL</a> · <a href="{gpl}">GPL</a> · '
        f'<a href="{_QT_SOURCE}/archive/qt/{qt.rpartition(".")[0]}/{qt}/single/">Qt source ↗</a> · '
        f'<a href="{_QT_SOURCE}/official_releases/QtForPython/pyside6/PySide6-{qt}-src/">PySide6 source ↗</a></p>'
    )
    show_message(parent, "About VirusProbe", text, QMessageBox.Icon.Information, links=True)


def ask(
    parent: QWidget, title: str, text: str, yes: str, no: str = "Cancel", checkbox: str = "", *, danger: bool = False
) -> tuple[bool, bool]:
    """Whether `yes` was pressed, and whether the checkbox was ticked. Enter picks `yes`, or `no` with `danger`."""
    box = QMessageBox(QMessageBox.Icon.NoIcon, title, text, parent=parent, textFormat=Qt.TextFormat.PlainText)
    yes_button = box.addButton(yes, QMessageBox.ButtonRole.AcceptRole)
    no_button = box.addButton(no, QMessageBox.ButtonRole.RejectRole)
    set_kind(yes_button, "danger" if danger else "primary")
    box.setDefaultButton(no_button if danger else yes_button)
    remember = QCheckBox(checkbox)
    if checkbox:
        box.setCheckBox(remember)
    box.layout().setContentsMargins(0, 16, 20, 16)  # Qt indents the text
    box.layout().setVerticalSpacing(12)
    box.exec()
    return box.clickedButton() is yes_button, remember.isChecked()


class KeyEdit(QLineEdit):
    """Shown as dots, with a Show button at its end."""

    def __init__(self, key: str = "") -> None:
        super().__init__(key, echoMode=QLineEdit.EchoMode.Password, minimumWidth=320)
        show = QPushButton("Show", checkable=True, autoDefault=False, focusPolicy=Qt.FocusPolicy.TabFocus)
        show.setProperty("kind", "quiet")
        show.toggled.connect(self._show)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.addWidget(show, alignment=Qt.AlignmentFlag.AlignRight)
        self.setTextMargins(0, 0, show.sizeHint().width(), 0)

    def _show(self, on: bool) -> None:
        self.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password)

    def key(self) -> str:
        return self.text().strip()


class _LinkLabel(QLabel):
    """A label with one link, which Tab goes to and leaves like a button; Qt's needs two presses."""

    @override
    def focusInEvent(self, event: QFocusEvent) -> None:
        super().focusInEvent(event)
        if event.reason() in (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason):
            super().focusNextPrevChild(True)  # selects the link

    @override
    def focusNextPrevChild(self, forward: bool) -> bool:
        return QWidget.focusNextPrevChild(self, forward)


def _label(text: str, kind: str = "") -> QLabel:
    label = (_LinkLabel if "<a " in text else QLabel)(text, wordWrap=True, openExternalLinks=True)
    label.setProperty("kind", kind)
    if "<a " in text:
        label.setTextInteractionFlags(label.textInteractionFlags() | Qt.TextInteractionFlag.LinksAccessibleByKeyboard)
    return label


class SetupWizard(QWizard):
    """Where to get a free API key, then where to paste it. `skipped` is set by Skip."""

    def __init__(self, parent: QWidget, note: str = "", *, key_page: bool = False) -> None:
        super().__init__(parent, windowTitle="Set up VirusProbe", wizardStyle=QWizard.WizardStyle.ClassicStyle)
        self.skipped = False
        self.setOptions(
            QWizard.WizardOption.NoCancelButton | QWizard.WizardOption.HaveCustomButton1
            | QWizard.WizardOption.NoBackButtonOnStartPage
        )
        for button, text in (
            (QWizard.WizardButton.CustomButton1, "Skip"), (QWizard.WizardButton.BackButton, "Back"),
            (QWizard.WizardButton.NextButton, "Next"), (QWizard.WizardButton.FinishButton, "Save"),
        ):
            self.setButtonText(button, text)
        for button in (QWizard.WizardButton.NextButton, QWizard.WizardButton.FinishButton):
            set_kind(self.button(button), "primary")
        self.customButtonClicked.connect(self._skip)

        guide = QWizardPage(title="Welcome to VirusProbe")
        layout = QVBoxLayout(guide, spacing=12)
        if note:
            layout.addWidget(_label(note, "error"))
        layout.addWidget(_label(
            "VirusProbe looks things up on VirusTotal, so it needs a VirusTotal API key. "
            "A free key works: it allows 4 lookups a minute."
        ))
        steps = QGridLayout(horizontalSpacing=10, verticalSpacing=10)
        steps.setColumnStretch(1, 1)
        for row, (step, link, url) in enumerate((
            ("Create a free VirusTotal account.", "Sign up ↗", _SIGN_UP),
            ("Sign in, then copy your key from your API key page.", "Open the API key page ↗", _API_KEY_PAGE),
            ("Press Next and paste it in.", "", ""),
        )):
            steps.addWidget(QLabel(f"{row + 1}."), row, 0, Qt.AlignmentFlag.AlignTop)
            steps.addWidget(_label(f'{step}<br><a href="{url}">{link}</a>' if link else step), row, 1)
        layout.addLayout(steps)
        layout.addStretch()
        layout.addWidget(_label(
            "Not now? Press Skip. You can add a key later in Settings, or when you press Scan.",
            "muted",
        ))
        self.addPage(guide)
        self.key = _KeyPage()
        self.addPage(self.key)
        for button in (QWizard.WizardButton.FinishButton, QWizard.WizardButton.NextButton,
                       QWizard.WizardButton.BackButton):
            self.setTabOrder(self.button(QWizard.WizardButton.CustomButton1), self.button(button))  # Skip comes first
        self.currentIdChanged.connect(self._focus_page)
        if key_page:
            self.setStartId(1)
        self.resize(540, 400 if note else 350)

    def _focus_page(self) -> None:
        (self.key.edit if self.currentPage() is self.key else self.button(QWizard.WizardButton.NextButton)).setFocus()

    def _skip(self) -> None:
        self.skipped = True
        self.reject()


class _KeyPage(QWizardPage):
    def __init__(self) -> None:
        super().__init__(title="Add your API key")
        self.edit = KeyEdit()
        self.error = _label("", "error")
        layout = QVBoxLayout(self)
        layout.addWidget(_label(f'Paste the key from <a href="{_API_KEY_PAGE}">your VirusTotal API key page</a>.'))
        layout.addWidget(self.edit)
        layout.addWidget(self.error)
        layout.addStretch()
        layout.addWidget(
            _label("It's saved in a .env file on this computer. You can change it any time in Settings.", "muted")
        )

    @override
    def validatePage(self) -> bool:
        valid = is_valid_api_key(self.edit.key())
        self.error.setText("" if valid else _BAD_KEY if self.edit.key() else "Paste your API key first.")
        return valid


class AddItemsDialog(QDialog):
    """Paste, type, or load hashes, URLs, domains, and IPs. Unrecognized lines stay in the box to fix."""

    def __init__(self, parent: QWidget, add: Callable[[list[ScanTarget]], int]) -> None:
        super().__init__(parent, windowTitle="Add items")
        self._add = add
        self.resize(600, 400)
        self.box = QPlainTextEdit(
            placeholderText="Example: 8.8.8.8", lineWrapMode=QPlainTextEdit.LineWrapMode.NoWrap, tabChangesFocus=True
        )
        self.error = _label("", "error")
        self.error.setTextFormat(Qt.TextFormat.PlainText)
        self.error.hide()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        load = buttons.addButton("Load from file…", QDialogButtonBox.ButtonRole.ResetRole)  # on the left
        self.add_button = buttons.addButton("Add", QDialogButtonBox.ButtonRole.AcceptRole)
        set_kind(self.add_button, "primary")
        load.setIcon(icon("file-earmark-text"))
        load.setIconSize(QSize(*ICON_SIZE))
        self.add_button.setShortcut("Ctrl+Return")
        load.clicked.connect(self._on_load)
        buttons.accepted.connect(self._on_add)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self, spacing=12)
        layout.setContentsMargins(24, 16, 24, 20)
        for widget in (_label("Paste or type hashes, URLs, domains, or IPs, one per line."), self.box, self.error,
                       buttons):
            layout.addWidget(widget)

    def _show_error(self, text: str) -> None:
        self.error.setText(text)
        self.error.setVisible(bool(text))  # no gap while there's none

    def _on_load(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(
            self, "Load a list", "", "Text files (*.txt *.csv *.ioc);;All files (*)"
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except OSError as exc:
            self._show_error(f"Couldn't read {path}: {exc.strerror or exc}")
        except UnicodeDecodeError:
            self._show_error(f"Couldn't read {path}: it isn't UTF-8 text. Save it as UTF-8 and try again.")
        else:
            self.box.appendPlainText(text)
            self._show_error("")

    def _on_add(self) -> None:
        found = {line: detect(line) for line in indicator_lines(self.box.toPlainText())}
        targets = [target for target in found.values() if target]
        rejected = [line for line, target in found.items() if not target]
        if not found:
            self._show_error("Paste or type something to add first.")
            return
        added = self._add(targets)  # skips what's already listed
        if not rejected:
            self.accept()
            return
        self.box.setPlainText("\n".join(rejected))
        not_one = "a hash, URL, domain, or IP"
        if targets:
            message = f"Added {added}. What's left isn't {not_one}."
        else:
            message = f"{"That isn't" if len(rejected) == 1 else "These aren't"} {not_one}."
        hints = (unrecognized_hint(line, "To scan a file, use Files") for line in rejected)
        if hint := next(filter(None, hints), ""):  # one at a time
            message += f"\n{hint}."
        self._show_error(message)


def _row(widget: QWidget, note: QLabel) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row, spacing=10)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.addWidget(widget)
    layout.addWidget(note, 1)
    return row


class SettingsDialog(QDialog):
    def __init__(self, parent: QWidget, settings: Settings, clear_cache: Callable[[], str]) -> None:
        super().__init__(parent, windowTitle="Settings")
        self._settings = settings
        self._last_rpm = settings.requests_per_minute
        self.key = KeyEdit(settings.api_key or "")
        self.rpm = self._number(0, settings.requests_per_minute)
        self.workers = self._number(1, settings.workers)
        self.upload_modes = {mode: QRadioButton(text) for text, mode in _UPLOAD_MODES}
        self.upload_modes[settings.upload_mode].setChecked(True)
        self.timeout = self._number(0, settings.upload_timeout_minutes)
        self._wait_row = _row(self.timeout, _label("minutes (0 = no limit)", "muted"))
        self.theme = QComboBox(minimumWidth=130)
        for text, mode in _THEMES:
            self.theme.addItem(text, mode)
        self.theme.setCurrentIndex(max(self.theme.findData(settings.theme_mode), 0))
        self.theme.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        cache = QPushButton("Clear saved results", autoDefault=False)
        set_kind(cache, "warning")
        cache_status = _label("Kept up to a week", "muted")
        cache.clicked.connect(lambda: cache_status.setText(clear_cache()))
        self.error = _label("", "error")
        self.error.hide()
        self.rpm.valueChanged.connect(self._follow_rpm)
        self.upload_modes[UPLOAD_NEVER].toggled.connect(self._follow_upload_mode)

        self._form = form = QFormLayout(self, horizontalSpacing=24, verticalSpacing=10)
        form.setContentsMargins(24, 12, 24, 20)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for section, *fields in (
            ("VirusTotal", ("API key", self.key),
             ("Requests per minute", _row(self.rpm, _label("0 = no limit; free keys allow 4", "muted"))),
             ("Parallel lookups", _row(self.workers, _label("set from requests per minute", "muted")))),
            ("Upload unknown items", *((button,) for button in self.upload_modes.values()),
             ("Wait for results up to", self._wait_row)),
            ("App", ("Theme", self.theme), ("Cache", _row(cache, cache_status))),
        ):
            form.addRow(_label(section, "heading"))
            for field in fields:
                form.addRow(*field)
        form.addRow(self.error)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        set_kind(buttons.button(QDialogButtonBox.StandardButton.Save), "primary")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        about = _label('<a href="about">About</a>')
        about.setOpenExternalLinks(False)
        about.linkActivated.connect(lambda: show_about(self))
        form.addRow(_row(_label(f'<a href="{_RELEASES}">VirusProbe {TOOL_VERSION} ↗</a>'), about), buttons)
        self._follow_upload_mode()

    @staticmethod
    def _number(minimum: int, value: int) -> QSpinBox:
        box = QSpinBox(minimum=minimum, maximum=_NO_LIMIT, value=value)
        box.setFixedWidth(92)
        return box

    def _follow_rpm(self, rpm: int) -> None:
        """While Parallel lookups is at its default, keep it at the default for the new rate."""
        if self.workers.value() == default_workers(self._last_rpm):
            self.workers.setValue(default_workers(rpm))
        self._last_rpm = rpm

    def _follow_upload_mode(self) -> None:
        """The wait only matters when something can be uploaded."""
        uploads = not self.upload_modes[UPLOAD_NEVER].isChecked()
        self._form.labelForField(self._wait_row).setEnabled(uploads)
        self._wait_row.setEnabled(uploads)

    @override
    def accept(self) -> None:
        if self.key.key() and not is_valid_api_key(self.key.key()):
            self.error.setText(_BAD_KEY)
            self.error.show()
            return
        super().accept()

    def settings(self) -> Settings:
        return replace(
            self._settings,
            api_key=self.key.key() or None,
            requests_per_minute=self.rpm.value(),
            workers=self.workers.value(),
            upload_mode=next(mode for mode, button in self.upload_modes.items() if button.isChecked()),
            upload_timeout_minutes=self.timeout.value(),
            theme_mode=self.theme.currentData(),
        )
