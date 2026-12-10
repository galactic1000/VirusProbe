"""The Settings dialog."""

import tkinter as tk
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from tkinter import font as tkfont

import ttkbootstrap as ttk
from ttkbootstrap.dialogs.base import Dialog
from ttkbootstrap.utils import scale_size

from common import (
    API_KEY_RULE,
    THEME_AUTO,
    THEME_DARK,
    THEME_LIGHT,
    UPLOAD_AUTO,
    UPLOAD_MANUAL,
    UPLOAD_NEVER,
    default_workers,
    is_valid_api_key,
)

from .model import Settings
from .style import mix, readable

_UPLOAD_CHOICES = (
    (UPLOAD_NEVER, "Mark as undetected"),
    (UPLOAD_MANUAL, "Let me choose (Upload button)"),
    (UPLOAD_AUTO, "Upload automatically (uses more quota)"),
)
_THEMES = {THEME_AUTO: "System", THEME_LIGHT: "Light", THEME_DARK: "Dark"}  # System follows the OS


class SettingsDialog(Dialog):
    """Edit settings. After show(), `result` is the new Settings, or None if cancelled."""

    def __init__(self, parent: tk.Misc, settings: Settings, clear_cache: Callable[[], str] | None) -> None:
        super().__init__(parent, "Settings")
        self._settings = settings
        self._clear_cache = clear_cache
        self._key = tk.StringVar(value=settings.api_key or "")
        self._reveal = tk.BooleanVar(value=False)
        self._rpm = tk.StringVar(value=str(settings.requests_per_minute))
        self._workers = tk.StringVar(value=str(settings.workers))
        self._last_rpm = settings.requests_per_minute
        self._rpm.trace_add("write", lambda *_: self._follow_rpm())
        self._timeout = tk.StringVar(value=str(settings.upload_timeout_minutes))
        self._upload_mode = tk.StringVar(value=settings.upload_mode)
        self._theme = tk.StringVar(value=_THEMES.get(settings.theme_mode, _THEMES[THEME_AUTO]))
        self._error = tk.StringVar()
        self._cache_status = tk.StringVar(value="results kept up to a week")

    def create_body(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)  # sizes at 100% display scaling
        body = ttk.Frame(master, padding=px((20, 16, 20, 4)))
        body.pack(fill=tk.BOTH, expand=True)
        body.columnconfigure(2, weight=1)  # extra width from the key field goes after the hints
        heading = tkfont.nametofont("TkDefaultFont").copy()
        heading.configure(weight="bold")
        row = 0

        def section(title: str) -> None:
            nonlocal row
            ttk.Label(body, text=title, font=heading).grid(
                row=row, column=0, columnspan=3, sticky=tk.W, pady=px((12, 4))
            )
            row += 1

        def field(label: str, widget: tk.Widget, hint: str = "") -> list[tk.Widget]:
            """Add a row; return its widgets."""
            nonlocal row
            widgets = [ttk.Label(body, text=label), widget]
            widgets[0].grid(row=row, column=0, sticky=tk.W, pady=px(3), padx=px((0, 12)))
            widget.grid(row=row, column=1, columnspan=1 if hint else 2, sticky=tk.W, pady=px(3))
            if hint:
                widgets.append(ttk.Label(body, text=hint, style="Muted.TLabel"))
                widgets[-1].grid(row=row, column=2, sticky=tk.W, padx=px((8, 0)))
            row += 1
            return widgets

        section("VirusTotal")
        key_row = ttk.Frame(body)
        self._key_entry = ttk.Entry(key_row, textvariable=self._key, width=46, show="•")
        self._key_entry.pack(side=tk.LEFT)
        ttk.Checkbutton(key_row, text="Show", variable=self._reveal, command=self._toggle_reveal).pack(
            side=tk.LEFT, padx=px((8, 0))
        )
        field("API key", key_row)
        field(
            "Requests per minute",
            ttk.Spinbox(body, from_=0, to=1000, textvariable=self._rpm, width=6),
            "0 = no limit; free keys allow 4",
        )
        field(
            "Parallel lookups",
            ttk.Spinbox(body, from_=1, to=1000, textvariable=self._workers, width=6),
            "set from requests per minute",
        )

        section("Upload unknown items")  # files and URLs VirusTotal has no record of
        for value, text in _UPLOAD_CHOICES:
            ttk.Radiobutton(body, text=text, value=value, variable=self._upload_mode).grid(
                row=row, column=0, columnspan=3, sticky=tk.W, pady=px(2)
            )
            row += 1
        self._wait_row = field(
            "Wait for results up to",
            ttk.Spinbox(body, from_=0, to=720, textvariable=self._timeout, width=6),
            "minutes (0 = no limit)",
        )
        self._upload_mode.trace_add("write", lambda *_: self._follow_upload_mode())
        self._follow_upload_mode()

        section("App")
        field(
            "Theme",
            ttk.Combobox(body, textvariable=self._theme, values=list(_THEMES.values()), state="readonly", width=14),
        )

        cache_row = ttk.Frame(body)
        # On white the theme's yellow is faint, and fully readable it's brown: a light theme gets halfway.
        colors = ttk.Style().colors
        darkest = readable(colors.warning, colors.bg, colors.fg)
        yellow = "warning" if darkest == colors.warning else mix(colors.warning, darkest, 0.5)
        clear_btn = ttk.Button(cache_row, text="Clear", command=self._on_clear_cache, bootstyle=f"{yellow}-outline")
        clear_btn.pack(side=tk.LEFT)
        ttk.Label(cache_row, textvariable=self._cache_status, style="Muted.TLabel").pack(side=tk.LEFT, padx=px((10, 0)))
        if self._clear_cache is None:
            clear_btn.configure(state=tk.DISABLED)
            self._cache_status.set("Not available while a scan is running")
        field("Cache", cache_row)

        # Takes no room until there's something to say.
        self._error_label = ttk.Label(body, textvariable=self._error, bootstyle="danger")
        self._error_label.grid(row=row, column=0, columnspan=3, sticky=tk.W, pady=px((10, 0)))
        self._error_label.grid_remove()
        self._initial_focus = self._key_entry

    def create_buttonbox(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)
        buttons = ttk.Frame(master, padding=px((20, 8, 20, 16)))
        buttons.pack(fill=tk.X)
        ttk.Button(buttons, text="Save", command=self._on_save, bootstyle="primary").pack(side=tk.RIGHT)
        ttk.Button(buttons, text="Cancel", command=self._toplevel.destroy, bootstyle="neutral-outline").pack(
            side=tk.RIGHT, padx=px((0, 8))
        )
        self._toplevel.bind("<Return>", self._on_return)

    def _follow_rpm(self) -> None:
        """While Parallel lookups is at its default, keep it at the default for the new rate."""
        try:
            rpm = int(self._rpm.get())
        except ValueError:  # mid-typing
            return
        if self._workers.get().strip() == str(default_workers(self._last_rpm)):
            self._workers.set(str(default_workers(rpm)))
        self._last_rpm = rpm

    def _follow_upload_mode(self) -> None:
        """The wait only matters when something can be uploaded."""
        state = ["disabled"] if self._upload_mode.get() == UPLOAD_NEVER else ["!disabled"]
        for widget in self._wait_row:
            widget.state(state)

    def _toggle_reveal(self) -> None:
        self._key_entry.configure(show="" if self._reveal.get() else "•")

    def _on_return(self, event: tk.Event) -> None:
        """Enter saves, except on a button: there it presses only that button (e.g. Clear)."""
        if event.widget.winfo_class() != "TButton":
            self._on_save()

    def _on_clear_cache(self) -> None:
        if self._clear_cache is not None:
            self._cache_status.set(self._clear_cache())

    def _on_save(self) -> None:
        try:
            self._result = read_settings(
                self._settings,
                api_key=self._key.get(),
                requests_per_minute=self._rpm.get(),
                workers=self._workers.get(),
                upload_timeout_minutes=self._timeout.get(),
                upload_mode=self._upload_mode.get(),
                theme_label=self._theme.get(),
            )
        except ValueError as exc:
            self._error.set(str(exc))
            self._error_label.grid()
            return
        self._toplevel.destroy()


def read_settings(
    current: Settings,
    *,
    api_key: str,
    requests_per_minute: str,
    workers: str,
    upload_timeout_minutes: str,
    upload_mode: str,
    theme_label: str,
) -> Settings:
    """Validate what was typed into the dialog. Raises ValueError with a message to show."""
    key = api_key.strip()
    if key and not is_valid_api_key(key):
        raise ValueError(f"That API key doesn't look right: it should be {API_KEY_RULE}.")

    def number(text: str, name: str, minimum: int) -> int:
        try:
            value = int(text.strip())
        except ValueError:
            raise ValueError(f"{name} must be a whole number.") from None
        if value < minimum:
            raise ValueError(f"{name} must be at least {minimum}.")
        return value

    try:
        timeout = number(upload_timeout_minutes, "Wait for results", 0)
    except ValueError:
        if upload_mode != UPLOAD_NEVER:
            raise
        timeout = current.upload_timeout_minutes
    theme = next((mode for mode, label in _THEMES.items() if label == theme_label), THEME_AUTO)
    return replace(
        current,
        api_key=key or None,
        requests_per_minute=number(requests_per_minute, "Requests per minute", 0),
        workers=number(workers, "Parallel lookups", 1),
        upload_timeout_minutes=timeout,
        upload_mode=upload_mode,
        theme_mode=theme,
    )
