"""The main window's widgets, and the actions behind its buttons."""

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
from PySide6.QtWidgets import QStyledItemDelegate, QTreeView, QWidget
lazy from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QProgressBar, QPushButton, QSplitter,
    QStyleOptionViewItem, QTextBrowser, QVBoxLayout
)

from common import ScanTargetKind, ThreatLevel
lazy from common import ResultStatus
lazy from common.service_results import detail_label
lazy from common.targets import hash_type

lazy from .results_model import HITS, ITEM, ROW_ROLE, TYPE, VERDICT, ResultsFilterProxyModel, ResultsTableModel
lazy from .state import Row
lazy from .style import ICON_SIZE, color, dot, icon, mark_color, set_kind, status_color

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
        super().__init__(
            parent, minimumWidth=460, contextMenuPolicy=Qt.ContextMenuPolicy.CustomContextMenu,
            editTriggers=self.EditTrigger.NoEditTriggers, selectionMode=self.SelectionMode.ExtendedSelection,
            verticalScrollMode=self.ScrollMode.ScrollPerPixel, rootIsDecorated=False, uniformRowHeights=True,
            allColumnsShowFocus=False, sortingEnabled=True,
        )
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


def _button(text: str, kind: str = "", **properties: object) -> QPushButton:
    button = QPushButton(text, **properties)
    button.setProperty("kind", kind)
    return button


def _row(spacing: int, *widgets: QWidget | None, stretch: QWidget | None = None) -> QHBoxLayout:
    """The widgets side by side; None is empty space, which pushes the rest to the right."""
    row = QHBoxLayout(spacing=spacing)
    for widget in widgets:
        if widget is None:
            row.addStretch()
        else:
            row.addWidget(widget, int(widget is stretch))
    return row


class MainWindow:
    def __init__(self, root: VirusProbeGUI, model: ResultsTableModel) -> None:
        self.root = root
        self.model = model
        self.has_key = False
        self._icons: list[tuple[QWidget, str]] = []
        self._build_layout()
        self._build_table()
        self._build_actions()
        self.refresh_theme()
        self.table.setFocus()

    def _build_layout(self) -> None:
        self.search_edit = QLineEdit(
            placeholderText="Search by name, path, or hash", clearButtonEnabled=True, acceptDrops=False
        )
        self.search_edit.textChanged.connect(self._filter)
        self.scan_button, self.settings_button = _button("Scan", "primary"), _button("Settings", "flat")
        self.items_button, self.files_button, self.folder_button = map(_button, ("Add items", "Files", "Folder"))
        self.key_button = _button("", "quiet")
        self.clear_button, self.upload_button, self.report_button = map(
            _button, ("Clear list", "Upload", "Save report")
        )
        self.table = ResultsView()
        self.details = QTextBrowser(minimumWidth=240, openLinks=False)
        self.progress_bar = QProgressBar(textVisible=False)
        self.progress_bar.setFixedSize(180, 6)
        self.progress_bar.hide()
        self.status_label = QLabel("Ready", textFormat=Qt.TextFormat.PlainText, wordWrap=True)
        self.status_label.setProperty("kind", "muted")

        self._chosen_filter = 0
        self.filters = QButtonGroup(self.root)
        self.filters.idClicked.connect(self._on_filter)
        for index, _filter in enumerate(_FILTERS):
            self.filters.addButton(_button("", "chip", checkable=True, checked=index == 0), index)
        everything, *others = self.filters.buttons()

        splitter = QSplitter(handleWidth=12, childrenCollapsible=False)
        splitter.addWidget(self.table)
        splitter.addWidget(self.details)
        splitter.setStretchFactor(0, 1)
        splitter.setSizes([700, 300])
        page = QWidget()
        layout = QVBoxLayout(page, spacing=12)
        layout.setContentsMargins(16, 14, 16, 10)
        layout.addLayout(_row(8, self.search_edit, self.scan_button, self.settings_button))
        layout.addLayout(_row(
            6, everything, QFrame(objectName="filterDivider"), *others, None,
            self.items_button, self.files_button, self.folder_button,
        ))
        layout.addWidget(splitter, 1)
        layout.addLayout(_row(
            10, self.progress_bar, self.status_label, self.key_button, self.clear_button, self.upload_button,
            self.report_button, stretch=self.status_label,
        ))
        self.root.setCentralWidget(page)

    def _build_table(self) -> None:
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
        self.details.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.details.anchorClicked.connect(self._on_link)

    def _build_actions(self) -> None:
        """Each button, menu item, and shortcut runs one of these actions, and is grayed out with it."""
        root = self.root
        key = QKeySequence.StandardKey
        add_items = self._action(
            "Add items", root.on_add_items, "Ctrl+N", button=self.items_button, icon_name="clipboard-plus"
        )
        add_files = self._action(
            "Files", root.on_add_files, key.Open, button=self.files_button, icon_name="file-earmark-plus"
        )
        add_folder = self._action("Folder", root.on_add_folder, button=self.folder_button, icon_name="folder-plus")
        settings = self._action("Settings", root.on_settings, "Ctrl+,", button=self.settings_button, icon_name="gear")
        clear = self._action("Clear list", root.on_clear, button=self.clear_button, icon_name="trash3")
        self.scan = self._action("Scan", root.on_scan, "Ctrl+Return", "Ctrl+Enter", "F5", button=self.scan_button)
        self.upload = self._action("Upload", root.on_upload, button=self.upload_button, icon_name="upload")
        self.report = self._action(
            "Save report", root.on_report, key.Save, button=self.report_button, icon_name="download"
        )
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
        self, text: str, slot: Callable[[], object], *keys: object, button: QPushButton | None = None,
        icon_name: str = "", on_focus: bool = False,
    ) -> QAction:
        action = QAction(text, self.root, shortcutVisibleInContextMenu=False)
        action.setShortcuts([QKeySequence(key) for key in keys])
        action.triggered.connect(lambda: slot())
        if on_focus:  # the table and the search box each have their own Copy
            action.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        else:
            self.root.addAction(action)
        if button:
            button.clicked.connect(action.trigger)
            action.enabledChanged.connect(button.setEnabled)
            action.visibleChanged.connect(lambda: button.setVisible(action.isVisible()))
            if keys:
                button.setToolTip(action.shortcut().toString(QKeySequence.SequenceFormat.NativeText))
            if icon_name:
                self._icons.append((button, icon_name))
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
