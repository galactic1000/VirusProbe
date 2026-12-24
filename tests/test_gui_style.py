import pytest
from PySide6.QtGui import QColor

from common import THEME_AUTO, THEME_DARK, THEME_LIGHT
from common.models import ThreatLevel
from gui import style


def _contrast(a, b) -> float:
    """WCAG contrast ratio, from 1 (none) to 21 (black on white)."""

    def luminance(color) -> float:
        channels = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
                    for c in (color.redF(), color.greenF(), color.blueF())]
        return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]

    low, high = sorted((luminance(a), luminance(b)))
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("mode", [THEME_LIGHT, THEME_DARK])
def test_each_theme_is_complete_and_readable(qapp, mocker, mode) -> None:
    mocker.patch.object(style, "_mode", return_value=mode)
    style.apply_theme(THEME_AUTO)
    assert "$" not in qapp.styleSheet()
    surface = style.color("surface")
    for level in ThreatLevel:
        tint = style.status_color(str(level))
        mixed = (0.86 * a + 0.14 * b for a, b in zip(surface.getRgbF()[:3], tint.getRgbF()[:3]))  # as badges draw it
        assert _contrast(tint, QColor.fromRgbF(*mixed)) >= 4.5
        assert _contrast(style.mark_color(str(level)), surface) >= 3
    for background in ("surface", "selected", "hover"):
        assert _contrast(style.color("text"), style.color(background)) >= 7


def test_every_icon_named_in_the_code_exists(window) -> None:
    for _widget, name in window.view._icons:
        assert (style.ASSETS / "icons" / f"{name}.png").is_file()
