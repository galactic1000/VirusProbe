"""The main window's widgets, laid out in assets/main_window.ui, and the actions behind its buttons."""

from typing import TYPE_CHECKING, override
lazy import sys
lazy from collections import Counter
lazy from collections.abc import Callable
lazy from html import escape
lazy from pathlib import Path

lazy from PySide6.QtCore import QModelIndex, QPoint, QRect, QRectF, QSignalBlocker, QSize, QUrl
from PySide6.QtCore import Qt, Signal
lazy from PySide6.QtGui import (
    QAction, QDesktopServices, QKeySequence, QMouseEvent, QPainter, QPaintEvent, QPen, QResizeEvent, QTextOption
)
lazy from PySide6.QtUiTools import QUiLoader
from PySide6.QtWidgets import QStyledItemDelegate, QTreeView, QWidget
lazy from PySide6.QtWidgets import (
    QButtonGroup, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QProgressBar, QPushButton, QSplitter,
    QStyleOptionViewItem, QTextBrowser
)

from common import ScanTargetKind, ThreatLevel
lazy from common import ResultStatus
lazy from common.service_results import detail_label
lazy from common.targets import hash_type

lazy from .results_model import HITS, ITEM, ROW_ROLE, TYPE, VERDICT, ResultsFilterProxyModel, ResultsTableModel
lazy from .state import Row
lazy from .style import ASSETS, ICON_SIZE, color, dot, icon, mark_color, set_kind, status_color

if TYPE_CHECKING:
    from .app import VirusProbeGUI

_FILTERS = (
    (None, "All"),
    (ThreatLevel.MALICIOUS, "Malicious"),
    (ThreatLevel.SUSPICIOUS, "Suspicious"),
    (ThreatLevel.CLEAN, "Clean"),
    (ThreatLevel.NOT_FOUND, "Not found"),
    (ThreatLevel.ERROR, "Errors"),
)
_COPY_LINK = "copy:"
_MIN_WIDTHS = (120, 72, 72, 112)  # the table's columns


class ResultsView(QTreeView):
    """A tree view, since it highlights whole rows under the mouse; a table view only highlights cells."""

    empty_clicked = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.empty_text: Callable[[], tuple[str, str]] = lambda: ("", "")

    def is_empty(self) -> bool:
        return self.model() is None or not self.model().rowCount()

    @override
    def resizeEvent(self, event: QResizeEvent) -> None:
        """Item takes the width the others leave; if that's too little, they shrink too."""
        super().resizeEvent(event)
        if self.model() is None:
            return
        widths = [self.columnWidth(column) for column in range(len(_MIN_WIDTHS))]
        widths[ITEM] += self.viewport().width() - sum(widths)
        for column in (HITS, TYPE, VERDICT):
            taken = min(max(_MIN_WIDTHS[ITEM] - widths[ITEM], 0), widths[column] - _MIN_WIDTHS[column])
            widths[column] -= taken
            widths[ITEM] += taken
        self._set_widths(dict(enumerate(widths)))

    def on_divider_dragged(self, column: int, old: int, new: int) -> None:
        """The columns on each side trade width, so the divider follows the mouse and the rest stay put."""
        if column == VERDICT:
            return
        both = old + self.columnWidth(column + 1)
        new = max(_MIN_WIDTHS[column], min(new, both - _MIN_WIDTHS[column + 1]))
        self._set_widths({column: new, column + 1: both - new})

    def _set_widths(self, widths: dict[int, int]) -> None:
        with QSignalBlocker(self.header()):
            for column, width in widths.items():
                self.setColumnWidth(column, width)
        self.updateGeometries()
        self.viewport().update()

    @override
    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        super().mouseReleaseEvent(event)
        if self.is_empty() and event.button() == Qt.MouseButton.LeftButton:
            self.empty_clicked.emit()

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        """A drop area while there are no rows."""
        super().paintEvent(event)
        if not self.is_empty():
            return
        painter = QPainter(self.viewport())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        area = self.viewport().rect().adjusted(12, 12, -12, -12)
        painter.setPen(QPen(color("scroll"), 1.5, Qt.PenStyle.DashLine))
        painter.drawRoundedRect(area, 10, 10)
        middle = area.center().y()
        icon("plus-lg", "active").paint(painter, QRect(area.center().x() - 16, middle - 72, 44, 32))
        title, hint = self.empty_text()
        font = self.font()
        painter.setPen(color("muted"))
        painter.drawText(QRect(area.x(), middle + 14, area.width(), 48), Qt.AlignmentFlag.AlignHCenter, hint)
        font.setPointSize(15)
        font.setWeight(font.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(color("text"))
        painter.drawText(QRect(area.x(), middle - 26, area.width(), 34), Qt.AlignmentFlag.AlignCenter, title)
        painter.end()


class ResultDelegate(QStyledItemDelegate):
    """Draws the verdict as a badge, and the hits with a bar showing their share."""

    @override
    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        return QSize(0, option.fontMetrics.height() + 16)

    @override
    def initStyleOption(self, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        super().initStyleOption(option, index)
        if index.column() == VERDICT:
            option.text = ""

    @override
    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        super().paint(painter, option, index)
        row: Row = index.data(ROW_ROLE)
        tint = status_color(row.status)
        cell = QRectF(option.rect)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        if index.column() == VERDICT:
            height = option.fontMetrics.height() + 4
            width = option.fontMetrics.horizontalAdvance(row.status) + 18
            badge = QRectF(cell.x() + 2, cell.center().y() - height / 2, width, height)
            painter.setBrush(color("surface"))  # as readable on a selected row
            painter.drawRoundedRect(badge, height / 2, height / 2)
            painter.setOpacity(0.14)
            painter.setBrush(tint)
            painter.drawRoundedRect(badge, height / 2, height / 2)
            painter.setOpacity(1)
            painter.setPen(tint)
            painter.drawText(badge, Qt.AlignmentFlag.AlignCenter, row.status)
        elif (
            row.result is not None and row.result.status is ResultStatus.OK and cell.width() >= 116  # room for the bar
            and (total := sum(row.result.stats))
        ):
            bar = QRectF(cell.right() - 54, cell.center().y() - 2, 44, 4)
            painter.setBrush(color("scroll"))
            painter.drawRoundedRect(bar, 2, 2)
            if row.result.malicious:
                bar.setWidth(max(bar.width() * row.result.malicious / total, 4))
                painter.setBrush(mark_color(row.status))
                painter.drawRoundedRect(bar, 2, 2)
        painter.restore()


class MainWindow:
    def __init__(self, root: VirusProbeGUI, model: ResultsTableModel) -> None:
        self.root = root
        self.model = model
        self.has_key = False
        loader = QUiLoader()
        loader.registerCustomWidget(ResultsView)
        self._ui = loader.load(str(ASSETS / "main_window.ui"), root)
        root.setCentralWidget(self._ui)

        self.search_edit: QLineEdit = self._find("searchEdit")
        self.scan_button: QPushButton = self._find("scanButton")
        self.key_button: QPushButton = self._find("keyButton")
        self.status_label: QLabel = self._find("statusLabel")
        self.progress_bar: QProgressBar = self._find("progressBar")
        self.details: QTextBrowser = self._find("detailsView")
        self._icons: list[tuple[QWidget, str]] = []
        self.progress_bar.hide()
        self._build_table()
        self._build_filters()
        self._build_actions()
        self.refresh_theme()
        self.table.setFocus()

    def _find(self, name: str) -> QWidget:
        return self._ui.findChild(QWidget, name)

    def _build_table(self) -> None:
        self.table: ResultsView = self._find("resultsTable")
        self.table.empty_text = self._empty_text
        self.table.empty_clicked.connect(self._on_empty_clicked)
        self.proxy = ResultsFilterProxyModel(self.table, self.model)
        header = self.table.header()
        header.setSortIndicatorClearable(True)  # a third click restores the order added
        self.table.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        self.table.setModel(self.proxy)
        for column in (HITS, VERDICT):
            self.table.setItemDelegateForColumn(column, ResultDelegate(self.table))
        header.setStretchLastSection(False)
        header.setSectionsMovable(False)
        header.setSectionResizeMode(VERDICT, QHeaderView.ResizeMode.Fixed)  # no divider at the right edge
        for column, width in ((TYPE, 84), (HITS, 128), (VERDICT, 124)):
            self.table.setColumnWidth(column, width)
        header.sectionResized.connect(self.table.on_divider_dragged)
        self.table.selectionModel().selectionChanged.connect(self.root.on_select)

        splitter: QSplitter = self._find("splitter")
        splitter.setStretchFactor(0, 1)
        splitter.setSizes([700, 300])
        self.details.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.details.anchorClicked.connect(self._on_link)

    def _build_filters(self) -> None:
        self.filters = QButtonGroup(self._ui)
        layout = self._ui.findChild(QHBoxLayout, "filterLayout")
        for index, _filter in enumerate(_FILTERS):
            chip = QPushButton(checkable=True, checked=index == 0)
            chip.setProperty("kind", "chip")
            self.filters.addButton(chip, index)
            layout.insertWidget(index + (index > 0), chip)  # the divider comes after All
        for chip in reversed(self.filters.buttons()):
            QWidget.setTabOrder(self._find("settingsButton"), chip)
        self._chosen_filter = 0
        self.filters.idClicked.connect(self._on_filter)
        self.search_edit.textChanged.connect(self._filter)

    def _build_actions(self) -> None:
        """Each button, menu item, and shortcut runs one of these actions, and is grayed out with it."""
        root = self.root
        key = QKeySequence.StandardKey
        add_items = self._action(
            "Add items", root.on_add_items, "Ctrl+N", button="itemsButton", icon_name="clipboard-plus"
        )
        add_files = self._action(
            "Files", root.on_add_files, key.Open, button="filesButton", icon_name="file-earmark-plus"
        )
        add_folder = self._action("Folder", root.on_add_folder, button="folderButton", icon_name="folder-plus")
        settings = self._action("Settings", root.on_settings, "Ctrl+,", button="settingsButton", icon_name="gear")
        clear = self._action("Clear list", root.on_clear, button="clearButton", icon_name="trash3")
        self.scan = self._action("Scan", root.on_scan, "Ctrl+Return", "Ctrl+Enter", "F5", button="scanButton")
        self.upload = self._action("Upload", root.on_upload, button="uploadButton", icon_name="upload")
        self.report = self._action("Save report", root.on_report, key.Save, button="reportButton", icon_name="download")
        self._action("Find", self._focus_search, key.Find, "Ctrl+L")
        self.search_edit.addAction(self._action("Clear search", self.search_edit.clear, "Esc", on_focus=True))
        self.open_link = self._action("Open in VirusTotal", root.on_open_link)
        self.upload_selected = self._action("Upload", root.on_upload)  # hidden when it would upload other rows
        self.copy = self._action("Copy", root.on_copy, key.Copy, on_focus=True)
        self.remove = self._action("Remove", root.on_remove_selected, key.Delete, on_focus=True)
        self._idle_only = (add_items, add_files, add_folder, settings, clear, self.key_button)

        self.key_button.clicked.connect(settings.trigger)
        self.table.addActions([self.open_link, self.copy, self.upload_selected, self.remove])
        self.table.customContextMenuRequested.connect(self._open_menu)
        self.table.doubleClicked.connect(self.open_link.trigger)
        if sys.platform == "darwin":  # Qt moves these to the app menu
            app_menu = root.menuBar().addMenu("VirusProbe")
            about = self._action("About VirusProbe", root.on_about)
            about.setMenuRole(QAction.MenuRole.AboutRole)
            settings.setMenuRole(QAction.MenuRole.PreferencesRole)
            app_menu.addActions([about, settings])
        elif sys.platform != "win32":
            self._action("Quit", root.close, "Ctrl+Q")

    def _action(
        self, text: str, slot: Callable[[], object], *keys: object, button: str = "", icon_name: str = "",
        on_focus: bool = False,
    ) -> QAction:
        action = QAction(text, self.root, shortcutVisibleInContextMenu=False)
        action.setShortcuts([QKeySequence(key) for key in keys])
        action.triggered.connect(lambda: slot())
        if on_focus:  # the table and the search box each have their own Copy
            action.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        else:
            self.root.addAction(action)
        if button:
            widget = self._find(button)
            widget.clicked.connect(action.trigger)
            action.enabledChanged.connect(widget.setEnabled)
            action.visibleChanged.connect(lambda: widget.setVisible(action.isVisible()))
            if keys:
                widget.setToolTip(action.shortcut().toString(QKeySequence.SequenceFormat.NativeText))
            if icon_name:
                self._icons.append((widget, icon_name))
        return action

    def _open_menu(self, position: QPoint) -> None:
        """What can be done with the selected rows."""
        if not self.copy.isEnabled():  # nothing selected
            return
        menu = QMenu(self.table, objectName="rowMenu")
        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)  # for the rounded corners
        menu.setWindowFlags(
            menu.windowFlags() | Qt.WindowType.FramelessWindowHint | Qt.WindowType.NoDropShadowWindowHint
        )
        usable = [action for action in self.table.actions() if action.isEnabled() and action.isVisible()]
        menu.addActions(usable)
        if self.remove in usable:
            menu.insertSeparator(self.remove)
        menu.popup(self.table.viewport().mapToGlobal(position))

    def refresh_theme(self) -> None:
        """Redraw what the style sheet doesn't color."""
        icons = [(widget, icon(name)) for widget, name in self._icons]
        icons += [(self.filters.button(index), dot(str(level))) for index, (level, _) in enumerate(_FILTERS) if level]
        for widget, image in icons:
            widget.setIcon(image)
            widget.setIconSize(QSize(*ICON_SIZE))
        self.details.setProperty("shown", "")

    def _focus_search(self) -> None:
        self.search_edit.setFocus()
        self.search_edit.selectAll()

    # -- the table -------------------------------------------------------------

    def _on_filter(self, index: int) -> None:
        """Pressing the chosen filter again goes back to All."""
        if index == self._chosen_filter:
            index = 0
            self.filters.button(0).setChecked(True)
        self._chosen_filter = index
        self._filter()

    def _filter(self) -> None:
        self.proxy.set_filter(_FILTERS[self._chosen_filter][0], self.search_edit.text())
        self.table.viewport().update()  # the empty message may differ

    def _on_empty_clicked(self) -> None:
        if self.model.rows:  # only filtered out
            return
        if self.has_key:
            self.root.on_add_items()
        else:
            self.root.on_setup()

    def _empty_text(self) -> tuple[str, str]:
        if self.model.rows:
            return "Nothing to show", "No items match the search and filter"
        if not self.has_key:
            return "Welcome to VirusProbe", "Click here to add your VirusTotal API key; a free one works"
        return "Drop files or folders here", "or click to paste hashes, URLs, domains, and IPs"

    def selected_rows(self) -> list[Row]:
        indexes = self.table.selectionModel().selectedRows()
        return [self.model.rows[self.proxy.mapToSource(index).row()] for index in sorted(indexes)]

    def set_counts(self, counts: Counter[ThreatLevel]) -> None:
        for index, (level, caption) in enumerate(_FILTERS):
            count = len(self.model.rows) if level is None else counts.get(level, 0)
            self.filters.button(index).setText(f"{caption}  {count}")

    def show_details(self, rows: list[Row]) -> None:
        self.details.setVisible(bool(self.model.rows))  # an empty list gets the whole width
        self.table.header().setVisible(bool(self.model.rows))
        if len(rows) == 1:
            html = details_html(rows[0])
        else:
            text = f"{len(rows)} items selected" if rows else "Select an item to see its details"
            html = f'<p style="color:{color("muted").name()}">{text}</p>'
        if html != self.details.property("shown"):  # keeps the scroll position
            self.details.setProperty("shown", html)
            self.details.setHtml(html)

    def _on_link(self, url: QUrl) -> None:
        if url.toString() == _COPY_LINK:
            self.root.on_copy()
        else:
            QDesktopServices.openUrl(url)

    # -- status and busy state ---------------------------------------------------

    def set_status(self, text: str) -> None:
        self.status_label.setText(text)

    def set_progress(self, done: int, total: int) -> None:
        self.progress_bar.setVisible(total > 0)
        self.progress_bar.setMaximum(max(total, 1))
        self.progress_bar.setValue(done)

    def set_busy(self, busy: bool) -> None:
        for control in self._idle_only:
            control.setEnabled(not busy)
        self.scan_button.setText("Cancel" if busy else "Scan")
        set_kind(self.scan_button, "danger" if busy else "primary")
        self.scan.setEnabled(True)


def details_html(row: Row) -> str:
    """Everything known about one item. All of it is escaped: names and results come from outside."""
    is_hash = row.kind is ScanTargetKind.HASH
    title = f"{hash_type(row.target.value)} hash" if is_hash else row.name
    muted, link = color("muted").name(), f'style="color:{color("active").name()}; text-decoration:none"'
    links = f'<a href="{_COPY_LINK}" {link}>Copy {row.copy_what}</a>'
    if row.link is not None:
        links = f'<a href="{escape(row.link)}" {link}>Open in VirusTotal ↗</a> &nbsp; &nbsp; {links}'
    bullet = f'<span style="color:{mark_color(row.status).name()}">●</span>'
    parts = [
        f'<p style="font-size:13pt; font-weight:600">{escape(title)}</p>',
        f'<p style="color:{status_color(row.status).name()}; font-weight:600">{bullet} {escape(row.status)}</p>',
    ]
    if row.file_hash:
        parts.append(f'<p style="color:{muted}; font-family:Consolas,Menlo,monospace">{escape(row.file_hash)}</p>')
    parts.append(f"<p>{links}</p>")
    parts += [
        f'<p><span style="color:{muted}">{escape(caption)}</span><br>{escape(value).replace("\n", "<br>")}</p>'
        for caption, value in _fields(row)
    ]
    return "".join(parts)


def _fields(row: Row) -> list[tuple[str, str]]:
    fields = []
    result = row.result
    if result is not None:
        if result.reason:
            fields.append(("Why", result.reason))
        if result.status is ResultStatus.OK:
            breakdown = (
                f"{result.malicious} malicious · {result.suspicious} suspicious\n"
                f"{result.harmless} harmless · {result.undetected} undetected"
            )
            fields.append(("Detections", breakdown))
        fields += [(detail_label(key), value) for key, value in result.details.items()]
        if result.status is ResultStatus.ERROR:
            fields.append(("Error", result.message))
    if row.kind is ScanTargetKind.FILE:
        fields.append(("Location", str(Path(row.target.value).parent)))
    return fields
