"""Light and dark themes, including following the system setting, colour helpers and links."""

import re
import sys
lazy import ctypes  # Windows only, like winreg
lazy import subprocess
lazy import tkinter as tk
lazy import winreg
lazy from collections.abc import Callable

lazy import ttkbootstrap as ttk
lazy from ttkbootstrap import Style

lazy from common import THEME_DARK, THEME_LIGHT

THEME = "bootstrap"  # ttkbootstrap's bootstrap-light and bootstrap-dark
_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DWMWA_WINDOW_CORNER_PREFERENCE = 33
_GNOME_COLOR_SCHEME = re.compile(r"uint32\s+(\d+)")
_DWMWCP_ROUND = 2  # the radius Windows 11 gives windows and notifications
_DWMWCP_ROUNDSMALL = 3  # the smaller one it gives its own menus
READABLE = 4.5  # the contrast WCAG asks of text


def _rgb(color: str) -> list[int]:
    """The red, green and blue of a #rrggbb colour, 0 to 255."""
    return [int(color[i : i + 2], 16) for i in (1, 3, 5)]


def mix(color: str, other: str, amount: float) -> str:
    """Blend two #rrggbb colours: amount=0 gives `color`, 1 gives `other`."""
    pairs = zip(_rgb(color), _rgb(other), strict=True)
    return "#" + "".join(f"{round(x + (y - x) * amount):02x}" for x, y in pairs)


def contrast(color: str, other: str) -> float:
    """WCAG contrast ratio of two #rrggbb colours, from 1 (none) to 21 (black on white)."""

    def linear(x: float) -> float:
        return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4

    def luminance(c: str) -> float:
        r, g, b = (linear(x / 255) for x in _rgb(c))
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    light, dark = sorted((luminance(color), luminance(other)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def readable(color: str, background: str, text: str) -> str:
    """`color`, moved towards `text` just enough to be readable on `background`."""
    for step in range(21):
        candidate = mix(color, text, step / 20)
        if contrast(candidate, background) >= READABLE:
            return candidate
    return text


def light_or_dark(theme_mode: str) -> str:
    """The setting itself, or for auto whichever the system uses."""
    if theme_mode in (THEME_LIGHT, THEME_DARK):
        return theme_mode
    return THEME_DARK if system_prefers_dark() else THEME_LIGHT


def apply_theme(theme_mode: str) -> None:
    """Switch to the light or dark theme; on_theme_change hooks recolour the rest."""
    Style.get_instance().theme_mode = light_or_dark(theme_mode)


def link_button(parent: tk.Misc, text: str, command: Callable[[], object]) -> ttk.Button:
    """Blue link text that shows a hand on hover."""
    return ttk.Button(parent, text=text, command=command, bootstyle="primary-link", padding=0, cursor="hand2")


def apply_titlebar_theme(window: tk.Misc) -> None:
    """Windows draws title bars itself; tell it to match the app's theme."""
    style = Style.get_instance()
    dark = style is not None and style.theme.mode == "dark"
    _set_window_attribute(window, _DWMWA_USE_IMMERSIVE_DARK_MODE, int(dark))


def round_corners(window: tk.Misc, *, small: bool = True) -> None:
    """Rounded corners like Windows 11's own: small for menus, else as for notifications; older Windows ignores it."""
    _set_window_attribute(window, _DWMWA_WINDOW_CORNER_PREFERENCE, _DWMWCP_ROUNDSMALL if small else _DWMWCP_ROUND)


def _set_window_attribute(window: tk.Misc, attribute: int, value: int) -> None:
    """Set one of the window frame's attributes that Windows draws itself; nothing elsewhere."""
    if sys.platform != "win32":
        return
    window.update_idletasks()
    hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
    number = ctypes.c_int(value)
    size = ctypes.sizeof(number)
    ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), attribute, ctypes.byref(number), size)


def system_prefers_dark() -> bool:
    if sys.platform == "win32":
        return _windows_prefers_dark()
    if sys.platform == "darwin":
        return _run(["defaults", "read", "-g", "AppleInterfaceStyle"]).strip().lower() == "dark"
    if sys.platform.startswith("linux"):
        return _gnome_prefers_dark()
    return False


def _windows_prefers_dark() -> bool:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
        ) as key:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


def _gnome_prefers_dark() -> bool:
    output = _run([
        "gdbus", "call", "--session",
        "--dest", "org.freedesktop.portal.Desktop",
        "--object-path", "/org/freedesktop/portal/desktop",
        "--method", "org.freedesktop.portal.Settings.Read",
        "org.freedesktop.appearance", "color-scheme",
    ])
    match = _GNOME_COLOR_SCHEME.search(output)
    return match is not None and match.group(1) == "1"


def _run(command: list[str]) -> str:
    """Run a command and return its output, or "" if it's missing or fails."""
    try:
        proc = subprocess.run(command, capture_output=True, text=True, check=False, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout if proc.returncode == 0 else ""
