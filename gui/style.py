"""Light and dark themes, including following the system setting, colour helpers, and links."""

import sys
from functools import cache
lazy import ctypes  # Windows only, like winreg
lazy import threading
lazy import tkinter as tk
lazy import winreg
lazy from collections.abc import Callable, Iterator
lazy from tkinter import font as tkfont

lazy import ttkbootstrap as ttk
lazy from jeepney import DBusAddress, MatchRule, message_bus, new_method_call  # Linux only
lazy from jeepney.io.blocking import Proxy, open_dbus_connection
lazy from jeepney.wrappers import DBusErrorResponse, unwrap_msg
lazy from ttkbootstrap import Style

lazy from common import THEME_DARK, THEME_LIGHT

THEME = "bootstrap"  # ttkbootstrap's bootstrap-light and bootstrap-dark
_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DWMWA_WINDOW_CORNER_PREFERENCE = 33
_DWMWCP_ROUND = 2  # the radius Windows 11 gives windows and notifications
_DWMWCP_ROUNDSMALL = 3  # the smaller one it gives its own menus
_WM_NCACTIVATE = 0x86
_PERSONALIZE = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
_REG_NOTIFY_CHANGE_LAST_SET = 4
_PORTAL = "org.freedesktop.portal.Desktop"
_PORTAL_PATH = "/org/freedesktop/portal/desktop"
_PORTAL_SETTINGS = "org.freedesktop.portal.Settings"
_COLOR_SCHEME = ("org.freedesktop.appearance", "color-scheme")
READABLE = 4.5  # the contrast WCAG asks of text


def _rgb(color: str) -> list[int]:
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
    """The setting itself, or for auto whichever the system uses; dark if it can't be read."""
    if theme_mode in (THEME_LIGHT, THEME_DARK):
        return theme_mode
    return THEME_LIGHT if system_prefers_dark() is False else THEME_DARK


def apply_theme(theme_mode: str) -> None:
    """on_theme_change hooks recolour the rest."""
    Style.get_instance().theme_mode = light_or_dark(theme_mode)


def muted(colors: ttk.Colors) -> str:
    return readable(mix(colors.fg, colors.bg, 0.4), colors.bg, colors.fg)


def selection_colour(style: Style) -> str:
    """A subtle grey: the theme's drowns coloured text, and blue reads as Not found."""
    field = style.lookup("Treeview", "background") or style.colors.inputbg
    return mix(field, style.colors.fg, 0.16)


def flat_colours(style: Style) -> list[tuple[str, ...]]:
    disabled = style.lookup("TButton", "foreground", ["disabled"])
    return [("disabled", disabled), ("hover", "!disabled", style.colors.primary)]


@cache
def _underline_font() -> tkfont.Font:
    font = tkfont.nametofont("TkDefaultFont").copy()
    font.configure(underline=True)
    return font


def app_styles(style: Style) -> None:
    """Styles the main window, dialogs, and menu share. Pass it to on_theme_change."""
    colors = style.colors
    style.configure("Muted.TLabel", foreground=muted(colors))
    style.configure("Error.TLabel", foreground=readable(colors.danger, colors.bg, colors.fg))  # dim on dark
    # Flat buttons of our own: ttkbootstrap's links turn a pale cyan on hover, hard to read on white.
    style.configure("Flat.TButton", foreground=colors.fg, background=colors.bg, relief=tk.FLAT, focuscolor=colors.fg)
    style.map("Flat.TButton", foreground=flat_colours(style), background=[])
    # Links underline on hover: blue ones stay blue, muted ones go full-strength.
    hover = [("hover", "!disabled", _underline_font())]
    style.configure("Hyperlink.Flat.TButton", foreground=colors.primary, focuscolor=colors.primary, padding=0)
    style.map("Hyperlink.Flat.TButton", font=hover)
    style.configure("Quiet.Flat.TButton", foreground=muted(colors), focuscolor=muted(colors), padding=0)
    style.map("Quiet.Flat.TButton", font=hover, foreground=[("hover", "!disabled", colors.fg)])
    # The hovered item in the right-click menu looks like a selected table row.
    style.configure("PopupActive.TLabel", background=selection_colour(style), foreground=colors.fg)


def link_button(parent: tk.Misc, text: str, command: Callable[[], object]) -> ttk.Button:
    return ttk.Button(parent, text=text, command=command, style="Hyperlink.Flat.TButton", cursor="hand2")


def quiet_link(parent: tk.Misc, command: Callable[[], object], **options: object) -> ttk.Button:
    return ttk.Button(parent, command=command, style="Quiet.Flat.TButton", cursor="hand2", **options)


def apply_titlebar_theme(window: tk.Wm, theme_mode: str) -> None:
    """Windows and macOS draw title bars themselves; tell them to match the app's theme."""
    if sys.platform not in ("win32", "darwin") or window.wm_overrideredirect():  # the menu and notice have none
        return
    if sys.platform == "darwin":  # left alone, macOS follows the system's setting, not the app's
        try:
            window.wm_attributes("-appearance", theme_mode)  # Tk 9.1 takes auto, light, and dark as they are
        except tk.TclError:  # Tk 9.0 calls them aqua and darkaqua
            window.wm_attributes("-appearance", {"light": "aqua", "dark": "darkaqua"}.get(theme_mode, theme_mode))
        return
    style = Style.get_instance()
    dark = style is not None and style.theme.mode == "dark"
    _set_window_attribute(window, _DWMWA_USE_IMMERSIVE_DARK_MODE, int(dark))
    # Windows 10 only redraws it on a focus change, so fake one, as Tk 9.1 does.
    frame = _frame(window)
    focused = ctypes.windll.user32.GetForegroundWindow() == frame
    for active in (not focused, focused):
        ctypes.windll.user32.SendMessageW(ctypes.c_void_p(frame), _WM_NCACTIVATE, active, 0)


def round_corners(window: tk.Misc, *, small: bool = True) -> None:
    """Rounded corners like Windows 11's own: small for menus, else as for notifications; older Windows ignores it."""
    _set_window_attribute(window, _DWMWA_WINDOW_CORNER_PREFERENCE, _DWMWCP_ROUNDSMALL if small else _DWMWCP_ROUND)


def _set_window_attribute(window: tk.Misc, attribute: int, value: int) -> None:
    """Does nothing off Windows."""
    if sys.platform != "win32":
        return
    number = ctypes.c_int(value)
    size = ctypes.sizeof(number)
    ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(_frame(window)), attribute, ctypes.byref(number), size)


def _frame(window: tk.Misc) -> int:
    """The window Windows draws the title bar and border of; Tk's own sits inside it."""
    window.update_idletasks()
    return ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()


def watch_system_theme(on_change: Callable[[], object]) -> None:
    """Windows and Linux: wait on a thread for the system to announce a change; call on_change there after a switch."""
    follow = _windows_theme if sys.platform == "win32" else _linux_theme

    def watch() -> None:
        answers = follow()
        dark = next(answers, None)
        for now in answers:
            if now is not None and now != dark:  # a failed read is no reason to switch
                dark = now
                on_change()

    threading.Thread(target=watch, name="theme-watch", daemon=True).start()


def system_prefers_dark() -> bool | None:
    """None if it can't be read."""
    if sys.platform == "win32":
        return next(_windows_theme())
    if sys.platform == "darwin":
        return _mac_prefers_dark()
    if sys.platform.startswith("linux"):
        return next(_linux_theme(), None)
    return None


def _windows_theme() -> Iterator[bool]:
    """Whether Windows is dark now, then again after each change to its theme settings."""
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _PERSONALIZE)
    except OSError:  # Windows from before dark mode (2018) has no such setting: it's light
        yield False
        return
    with key:
        notify = ctypes.windll.advapi32.RegNotifyChangeKeyValue
        while True:
            try:
                yield winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
            except OSError:
                yield False
            if notify(ctypes.c_void_p(key.handle), False, _REG_NOTIFY_CHANGE_LAST_SET, None, False) != 0:  # waits
                return


def _mac_prefers_dark() -> bool | None:
    """Ask Tk, which needs the app's window: None until it exists, or if this Tk can't tell."""
    style = Style.get_instance()
    if style is None:
        return None
    root = style.master
    for command in (("winfo", "isdark", root), ("wm", "attributes", root, "-isdark")):  # Tk 9.1, then 9.0
        try:
            return bool(root.tk.call(*command))
        except tk.TclError:
            pass
    return None


def _linux_theme() -> Iterator[bool]:
    """Whether the desktop is dark now, then again each time its portal announces a new colour scheme."""
    rule = MatchRule(type="signal", interface=_PORTAL_SETTINGS, member="SettingChanged", path=_PORTAL_PATH)
    rule.add_arg_condition(0, _COLOR_SCHEME[0])  # only appearance settings wake the thread
    read = new_method_call(DBusAddress(_PORTAL_PATH, _PORTAL, _PORTAL_SETTINGS), "Read", "ss", _COLOR_SCHEME)
    try:
        with open_dbus_connection(bus="SESSION") as bus, bus.filter(rule) as signals:
            Proxy(message_bus, bus).AddMatch(rule)  # before reading, so no switch is missed in between
            yield _is_dark(unwrap_msg(bus.send_and_get_reply(read, timeout=2.5))[0])
            while True:
                _namespace, name, value = bus.recv_until_filtered(signals).body
                if name == _COLOR_SCHEME[1]:
                    yield _is_dark(value)
    except (OSError, KeyError, DBusErrorResponse):  # no session bus, no portal, or no answer in time
        return


def _is_dark(color_scheme: tuple) -> bool:
    while isinstance(color_scheme, tuple):  # wrapped in variants: ("v", ("u", 1))
        color_scheme = color_scheme[1]
    return color_scheme == 1  # 0 is no preference, which GNOME's Light mode gives
