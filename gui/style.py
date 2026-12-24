"""Light and dark themes: Fusion plus assets/theme.qss, and icons tinted to match."""

from pathlib import Path
lazy from collections.abc import Callable
lazy from string import Template

lazy from PySide6.QtCore import QDir, Qt
lazy from PySide6.QtGui import QColor, QGuiApplication, QIcon, QPainter, QPalette, QPixmap
lazy from PySide6.QtWidgets import QApplication, QWidget

from common import THEME_DARK, THEME_LIGHT, ThreatLevel

from .state import PENDING, SCANNING, SUBMITTING

ASSETS = Path(__file__).resolve().parent / "assets"
ICON_SIZE = (22, 16)  # drawn at the left, leaving a gap before the text

_THEMES = frozendict({
    "light": {
        "window": "#f5f6f8", "surface": "#ffffff", "menu": "#ffffff", "border": "#d9dde2",
        "hover": "#eef1f5", "selected": "#d3e2fb",
        "text": "#212529", "muted": "#626b75", "disabled": "#a4abb3", "scroll": "#c3c9d0",
        "primary": "#0a58ca", "primary_hover": "#0b4fb3", "primary_pressed": "#0a3f8f",
        "danger": "#b42318", "danger_pressed": "#8f1d13", "warning": "#c89a10",
        "malicious": "#c0141f", "suspicious": "#9c5200", "clean": "#146c43", "unknown": "#3a6684", "active": "#0a58ca",
        "malicious_mark": "#d3212c", "suspicious_mark": "#e56f00",
    },
    "dark": {
        "window": "#191c1f", "surface": "#212529", "menu": "#2b3036", "border": "#373d43",
        "hover": "#323941", "selected": "#2a4163",
        "text": "#f1f3f5", "muted": "#a2abb5", "disabled": "#646c75", "scroll": "#4a525a",
        "primary": "#2b6fe3", "primary_hover": "#3b7df0", "primary_pressed": "#2257b5",
        "danger": "#c13a30", "danger_pressed": "#9b2d25", "warning": "#ffc93c",
        "malicious": "#ff7070", "suspicious": "#ffa640", "clean": "#5fc492", "unknown": "#8abbd8", "active": "#74aaff",
    },
})
_STATUS_COLORS = frozendict({
    str(ThreatLevel.MALICIOUS): "malicious",
    str(ThreatLevel.SUSPICIOUS): "suspicious",
    str(ThreatLevel.CLEAN): "clean",
    str(ThreatLevel.NOT_FOUND): "unknown",
    str(ThreatLevel.ERROR): "muted",
    PENDING: "muted",
    SCANNING: "active",
    SUBMITTING: "active",
})


def _mode() -> str:
    return "dark" if QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark else "light"


def color(name: str) -> QColor:
    return QColor(_THEMES[_mode()][name])


def status_color(status: str) -> QColor:
    return color(_STATUS_COLORS.get(status, "muted"))


def mark_color(status: str) -> QColor:
    """For dots and bars, which can be brighter than text."""
    name, theme = _STATUS_COLORS.get(status, "muted"), _THEMES[_mode()]
    return QColor(theme.get(f"{name}_mark", theme[name]))


def apply_theme(theme_mode: str) -> None:
    """Title bars follow too."""
    schemes = {THEME_DARK: Qt.ColorScheme.Dark, THEME_LIGHT: Qt.ColorScheme.Light}
    QGuiApplication.styleHints().setColorScheme(schemes.get(theme_mode, Qt.ColorScheme.Unknown))  # as the system
    palette = QPalette()  # what style sheets can't color
    palette.setColor(QPalette.ColorRole.Link, color("active"))
    palette.setColor(QPalette.ColorRole.Accent, color("primary"))
    palette.setColor(QPalette.ColorRole.PlaceholderText, color("muted"))
    QApplication.setPalette(palette)
    QDir.setSearchPaths("icons", [str(ASSETS / "icons")])
    sheet = Template((ASSETS / "theme.qss").read_text(encoding="utf-8"))
    QApplication.instance().setStyleSheet(sheet.substitute(_THEMES[_mode()], mode=_mode()))


def icon(name: str, color_name: str = "text") -> QIcon:
    """An icon from assets/icons, which are white, in one of the theme's colors."""
    glyph = QPixmap(f"icons:{name}.png")
    return _button_icon(
        lambda painter: painter.drawPixmap(0, 0, glyph),
        {QIcon.Mode.Normal: color(color_name), QIcon.Mode.Disabled: color("disabled")},
    )


def dot(status: str) -> QIcon:
    return _button_icon(lambda painter: painter.drawEllipse(12, 14, 40, 40), {QIcon.Mode.Normal: mark_color(status)})


def _button_icon(draw: Callable[[QPainter], None], tints: dict[QIcon.Mode, QColor]) -> QIcon:
    result = QIcon()
    for mode, tint in tints.items():
        pixmap = QPixmap(ICON_SIZE[0] * 4, ICON_SIZE[1] * 4)  # sharp at any display scaling
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(tint)
        draw(painter)
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceIn)
        painter.fillRect(pixmap.rect(), tint)
        painter.end()
        result.addPixmap(pixmap, mode)
    return result


def set_kind(widget: QWidget, kind: str) -> None:
    """Which look theme.qss gives it: primary, danger, flat, chip, muted..."""
    widget.setProperty("kind", kind)
    widget.style().unpolish(widget)
    widget.style().polish(widget)
