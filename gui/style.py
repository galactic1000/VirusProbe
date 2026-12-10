"""Light and dark themes, including following the system setting."""

import re
import subprocess
import sys
import tkinter as tk

from ttkbootstrap import Style

from common import THEME_DARK, THEME_LIGHT

LIGHT_THEME = "flatly"
DARK_THEME = "darkly"
_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DWMWA_WINDOW_CORNER_PREFERENCE = 33
_DWMWCP_ROUNDSMALL = 3  # the radius Windows 11 gives its own menus
_GNOME_COLOR_SCHEME = re.compile(r"uint32\s+(\d+)")


def theme_name(theme_mode: str) -> str:
    if theme_mode == THEME_DARK:
        return DARK_THEME
    if theme_mode == THEME_LIGHT:
        return LIGHT_THEME
    return DARK_THEME if system_prefers_dark() else LIGHT_THEME


def apply_theme(root: tk.Misc, theme_mode: str) -> None:
    Style.get_instance().theme_use(theme_name(theme_mode))
    apply_titlebar_theme(root)


def apply_titlebar_theme(window: tk.Misc) -> None:
    """Windows draws title bars itself; tell it to match the app's theme."""
    if sys.platform != "win32":
        return
    import ctypes

    style = Style.get_instance()
    dark = style is not None and style.theme.type == "dark"
    window.update_idletasks()
    hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
    value = ctypes.c_int(int(dark))
    ctypes.windll.dwmapi.DwmSetWindowAttribute(
        ctypes.c_void_p(hwnd), _DWMWA_USE_IMMERSIVE_DARK_MODE, ctypes.byref(value), ctypes.sizeof(value)
    )


def round_corners(window: tk.Misc) -> None:
    """Small rounded corners, like Windows 11's own menus; older Windows ignores it."""
    if sys.platform != "win32":
        return
    import ctypes

    window.update_idletasks()
    hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
    value = ctypes.c_int(_DWMWCP_ROUNDSMALL)
    ctypes.windll.dwmapi.DwmSetWindowAttribute(
        ctypes.c_void_p(hwnd), _DWMWA_WINDOW_CORNER_PREFERENCE, ctypes.byref(value), ctypes.sizeof(value)
    )


def system_prefers_dark() -> bool:
    if sys.platform == "win32":
        return _windows_prefers_dark()
    if sys.platform == "darwin":
        return _run(["defaults", "read", "-g", "AppleInterfaceStyle"]).strip().lower() == "dark"
    if sys.platform.startswith("linux"):
        return _gnome_prefers_dark()
    return False


def _windows_prefers_dark() -> bool:
    import winreg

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
