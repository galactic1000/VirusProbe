"""Settings, the setup shown when there's no API key, Add items, and questions with "Don't ask again"."""

from typing import override
lazy import tkinter as tk
lazy import webbrowser
lazy from collections.abc import Callable
lazy from dataclasses import replace
lazy from functools import partial
lazy from pathlib import Path
lazy from typing import Any

import ttkbootstrap as ttk
from ttkbootstrap.dialogs.base import Dialog
from ttkbootstrap.dialogs.message import MessageDialog
lazy from ttkbootstrap.dialogs import Querybox  # the OS file dialog; a themed one on Linux
lazy from ttkbootstrap.utils import scale_size, windowing_system
lazy from ttkbootstrap.widgets.scrolled import ScrolledFrame, ScrolledText

from common import THEME_AUTO, THEME_DARK, THEME_LIGHT, UPLOAD_AUTO, UPLOAD_MANUAL, UPLOAD_NEVER
lazy from common import (
    API_KEY_RULE, TOOL_VERSION, ScanTarget, default_workers, detect, indicator_lines, is_valid_api_key
)
lazy from common.targets import unrecognized_hint

lazy from .model import Settings
lazy from .style import default_font, link_button, mix, readable

_UPLOAD_CHOICES = (
    (UPLOAD_NEVER, "Leave as not found"),
    (UPLOAD_MANUAL, "Let me choose (Upload button)"),
    (UPLOAD_AUTO, "Upload automatically (uses more quota)"),
)
_SIGN_UP = "https://www.virustotal.com/gui/join-us"
_API_KEY_PAGE = "https://www.virustotal.com/gui/my-apikey"
_RELEASES = "https://github.com/galactic1000/VirusProbe/releases/latest"
_THEMES = frozendict({THEME_AUTO: "System", THEME_LIGHT: "Light", THEME_DARK: "Dark"})  # System follows the OS
_SCREEN_MARGIN = 120  # kept free for the taskbar or dock and the title bar, at 100% scaling


class KeyField(ttk.Frame):
    """Shown as dots, with a Show checkbox. Used by the setup and Settings."""

    def __init__(self, master: tk.Misc, variable: tk.StringVar) -> None:
        super().__init__(master)
        self._reveal = tk.BooleanVar(value=False)
        self.entry = ttk.Entry(self, textvariable=variable, width=46, show="•")
        self.entry.pack(side=tk.LEFT)
        ttk.Checkbutton(self, text="Show", variable=self._reveal, command=self._toggle_reveal).pack(
            side=tk.LEFT, padx=scale_size(self, (8, 0))
        )

    def _toggle_reveal(self) -> None:
        self.entry.configure(show="" if self._reveal.get() else "•")


class ConfirmDialog(MessageDialog):
    """A question with a box to remember the answer. After show(), `result` is the button; `dont_ask` the box."""

    def __init__(self, message: str, *, checkbox: str = "Don't ask again", **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self._checkbox = checkbox
        self.dont_ask = tk.BooleanVar(value=False)

    @override
    def create_body(self, master: tk.Misc) -> None:
        super().create_body(master)
        ttk.Checkbutton(master, text=self._checkbox, variable=self.dont_ask).pack(
            anchor=tk.W, padx=scale_size(master, 20), pady=scale_size(master, (0, 12))
        )


class SetupDialog(Dialog):
    """Where to get a free API key, then where to paste it. After show(), `result` is the key or None; `skipped` is set
    by Skip."""

    def __init__(self, parent: tk.Misc, note: str = "", *, key_page: bool = False) -> None:
        super().__init__(parent, "Set up VirusProbe")
        self.skipped = False
        self._note = note
        self._key = tk.StringVar()
        self._error = tk.StringVar()
        self._page = "key" if key_page else "guide"

    @override
    def create_body(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)
        wrap = px(440)
        heading = default_font(weight="bold")
        pages = ttk.Frame(master, padding=px((24, 20, 24, 4)))
        pages.pack(fill=tk.BOTH, expand=True)

        self._guide = ttk.Frame(pages)
        self._guide.grid(row=0, column=0, sticky=tk.NSEW)
        if self._note:
            ttk.Label(self._guide, text=self._note, style="Error.TLabel", wraplength=wrap).pack(
                anchor=tk.W, pady=px((0, 10))
            )
        ttk.Label(self._guide, text="Welcome to VirusProbe", font=heading).pack(anchor=tk.W)
        ttk.Label(
            self._guide,
            text="VirusProbe looks things up on VirusTotal, so it needs a VirusTotal API key. "
            "A free key works: it allows 4 lookups a minute.",
            wraplength=wrap,
        ).pack(anchor=tk.W, pady=px((6, 12)))
        steps = ttk.Frame(self._guide)
        steps.pack(anchor=tk.W, fill=tk.X)
        for index, (text, link, url) in enumerate((
            ("Create a free VirusTotal account.", "Sign up ↗", _SIGN_UP),
            ("Sign in, then copy your key from your API key page.", "Open the API key page ↗", _API_KEY_PAGE),
            ("Press Next and paste it in.", None, None),
        )):
            ttk.Label(steps, text=f"{index + 1}.").grid(row=index, column=0, sticky=tk.NW, padx=px((0, 8)), pady=px(3))
            cell = ttk.Frame(steps)
            cell.grid(row=index, column=1, sticky=tk.W, pady=px(3))
            ttk.Label(cell, text=text).pack(anchor=tk.W)
            if link:
                link_button(cell, link, partial(webbrowser.open, url)).pack(anchor=tk.W)
        ttk.Label(
            self._guide,
            text="Not now? Press Skip. You can add a key later in Settings, or when you press Scan.",
            style="Muted.TLabel",
            wraplength=wrap,
        ).pack(anchor=tk.W, pady=px((12, 0)))

        self._key_page = ttk.Frame(pages)
        self._key_page.grid(row=0, column=0, sticky=tk.NSEW)
        ttk.Label(self._key_page, text="Add your API key", font=heading).pack(anchor=tk.W)
        ttk.Label(self._key_page, text="Paste the key from your VirusTotal API key page.", wraplength=wrap).pack(
            anchor=tk.W, pady=px((6, 10))
        )
        key_field = KeyField(self._key_page, self._key)
        key_field.pack(anchor=tk.W)
        self._key_entry = key_field.entry
        self._error_label = ttk.Label(self._key_page, textvariable=self._error, style="Error.TLabel", wraplength=wrap)
        ttk.Label(
            self._key_page,
            text="It's saved in a .env file on this computer. You can change it any time in Settings.",
            style="Muted.TLabel",
            wraplength=wrap,
        ).pack(side=tk.BOTTOM, anchor=tk.W, pady=px((10, 0)))
        pages.update_idletasks()
        width, height = pages.grid_bbox(0, 0)[2:]  # the larger page: the size stays put
        pages.grid_columnconfigure(0, minsize=width)
        pages.grid_rowconfigure(0, minsize=height)

    @override
    def create_buttonbox(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)
        buttons = ttk.Frame(master, padding=px((24, 8, 24, 16)))
        buttons.pack(fill=tk.X)
        self._primary = ttk.Button(buttons, bootstyle="primary")
        self._primary.pack(side=tk.RIGHT)
        self._other = ttk.Button(buttons, bootstyle="neutral-outline")
        self._other.pack(side=tk.RIGHT, padx=px((0, 8)))
        self._other.lower()  # Tab goes left to right
        for key in ("<Return>", "<KP_Enter>"):
            self._toplevel.bind(key, self._on_return)
        self._go(self._page)

    def _go(self, page: str) -> None:
        """Reuses the buttons: one may still be handling Enter."""
        self._page = page
        guide = page == "guide"
        (self._key_page if guide else self._guide).grid_remove()
        (self._guide if guide else self._key_page).grid()
        if guide:
            self._primary.configure(text="Next", command=partial(self._go, "key"))
            self._other.configure(text="Skip", command=self._on_skip)
        else:
            self._primary.configure(text="Save", command=self._on_save)
            self._other.configure(text="Back", command=partial(self._go, "guide"))
        self._initial_focus = self._primary if guide else self._key_entry
        self._initial_focus.focus_set()
        self._error.set("")  # from an earlier visit
        self._error_label.pack_forget()

    def _on_skip(self) -> None:
        self.skipped = True
        self._toplevel.destroy()

    def _on_return(self, event: tk.Event) -> None:
        """Enter moves on (Next, then Save), except on a button: there it presses only that button."""
        if event.widget.winfo_class() != "TButton":
            self._primary.invoke()

    def _on_save(self) -> None:
        try:
            key = check_api_key(self._key.get())
            if not key:
                raise ValueError("Paste your API key first.")
        except ValueError as exc:
            self._error.set(str(exc))
            self._error_label.pack(anchor=tk.W, pady=scale_size(self._key_page, (8, 0)))
            return
        self._result = key
        self._toplevel.destroy()


class AddItemsDialog(Dialog):
    """Paste, type, or load hashes, URLs, domains, and IPs. Unrecognized lines stay in the box to fix."""

    def __init__(self, parent: tk.Misc, add: Callable[[list[ScanTarget]], int]) -> None:
        super().__init__(parent, "Add items")
        self._add = add
        self._error = tk.StringVar()

    @override
    def create_body(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)
        body = ttk.Frame(master, padding=px((20, 16, 20, 4)))
        body.pack(fill=tk.BOTH, expand=True)
        ttk.Label(body, text="Paste or type hashes, URLs, domains, or IPs, one per line.").pack(anchor=tk.W)
        self._box = ScrolledText(body, width=64, height=12, wrap=tk.NONE, auto_hide=True)
        self._box.pack(fill=tk.BOTH, expand=True, pady=px((8, 0)))
        self._error_label = ttk.Label(body, textvariable=self._error, style="Error.TLabel")
        self._initial_focus = self._box.text

    @override
    def create_buttonbox(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)
        buttons = ttk.Frame(master, padding=px((20, 8, 20, 16)))
        buttons.pack(fill=tk.X)
        ttk.Button(
            buttons, text="Load from file…", icon="file-earmark-text", command=self._on_load_file,
            bootstyle="neutral-outline",
        ).pack(side=tk.LEFT)
        add = ttk.Button(buttons, text="Add", command=self._on_add, bootstyle="primary")
        add.pack(side=tk.RIGHT)
        ttk.Button(buttons, text="Cancel", command=self._toplevel.destroy, bootstyle="neutral-outline").pack(
            side=tk.RIGHT, padx=px((0, 8))
        )
        add.lift()  # Tab goes left to right
        self._box.text.bind("<Tab>", lambda event: event.widget.tk_focusNext().focus_set() or "break")
        mod = "Command" if windowing_system(master) == "aqua" else "Control"
        for key in ("Return", "KP_Enter"):  # Enter alone adds a line
            self._box.text.bind(f"<{mod}-{key}>", lambda _e: self._on_add() or "break")  # before Text adds a line

    def _on_load_file(self) -> None:
        path = Querybox.get_open_filename(
            self._toplevel,
            title="Load a list of hashes, URLs, domains, or IPs",
            filetypes=[("Text files", "*.txt *.csv *.ioc"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except OSError as exc:
            self._show_error(f"Couldn't read {path}: {exc.strerror or exc}")
            return
        except UnicodeDecodeError:
            self._show_error(f"Couldn't read {path}: it isn't UTF-8 text. Save it as UTF-8 and try again.")
            return
        if (typed := self._text()) and not typed.endswith("\n"):
            self._box.insert(tk.END, "\n")
        self._box.insert(tk.END, text)
        self._error_label.pack_forget()

    def _on_add(self) -> None:
        targets, rejected = [], []
        for line in indicator_lines(self._text()):
            if (target := detect(line)) is None:
                rejected.append(line)
            else:
                targets.append(target)
        if not targets and not rejected:
            self._show_error("Paste or type something to add first.")
            return
        added = self._add(targets)  # skips what's already listed
        if not rejected:
            self._toplevel.destroy()
            return
        self._box.delete("1.0", tk.END)
        self._box.insert("1.0", "\n".join(rejected))
        not_one = "a hash, URL, domain, or IP"
        if targets:
            message = f"Added {added}. What's left isn't {not_one}."
        else:
            message = f"{"That isn't" if len(rejected) == 1 else "These aren't"} {not_one}."
        hints = (unrecognized_hint(line, "To scan a file, use Files") for line in rejected)
        if hint := next(filter(None, hints), ""):  # one at a time
            message += f"\n{hint}."
        self._show_error(message)

    def _text(self) -> str:
        return self._box.get("1.0", "end-1c")

    def _show_error(self, message: str) -> None:
        top = self._toplevel
        self._error.set(message)
        self._error_label.configure(wraplength=self._box.winfo_reqwidth())
        self._error_label.pack(anchor=tk.W, pady=scale_size(top, (8, 0)))
        top.update_idletasks()
        top.geometry(f"{top.winfo_reqwidth()}x{top.winfo_reqheight()}")  # Dialog fixes it when built


class SettingsDialog(Dialog):
    """After show(), `result` is the new Settings, or None if canceled."""

    def __init__(self, parent: tk.Misc, settings: Settings, clear_cache: Callable[[], str]) -> None:
        super().__init__(parent, "Settings")
        self._settings = settings
        self._clear_cache = clear_cache
        self._key = tk.StringVar(value=settings.api_key or "")
        self._rpm = tk.StringVar(value=str(settings.requests_per_minute))
        self._workers = tk.StringVar(value=str(settings.workers))
        self._last_rpm = settings.requests_per_minute
        self._rpm.trace_add("write", lambda *_: self._follow_rpm())
        self._timeout = tk.StringVar(value=str(settings.upload_timeout_minutes))
        self._upload_mode = tk.StringVar(value=settings.upload_mode)
        self._theme = tk.StringVar(value=_THEMES.get(settings.theme_mode, _THEMES[THEME_AUTO]))
        self._error = tk.StringVar()
        self._cache_status = tk.StringVar(value="Kept up to a week")

    @override
    def create_body(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)  # sizes at 100% display scaling
        # Scrolls only on short screens.
        self._scroller = ScrolledFrame(master, padding=0)
        self._scroller.pack(fill=tk.BOTH, expand=True)
        body = self._body = ttk.Frame(self._scroller, padding=px((20, 16, 20, 4)))
        body.pack(fill=tk.BOTH, expand=True)
        body.columnconfigure(2, weight=1)  # extra width goes after the hints
        heading = default_font(weight="bold")
        row = 0

        def section(title: str) -> None:
            nonlocal row
            ttk.Label(body, text=title, font=heading).grid(
                row=row, column=0, columnspan=3, sticky=tk.W, pady=px((12, 4))
            )
            row += 1

        def field(label: str, widget: tk.Widget, hint: str = "") -> list[tk.Widget]:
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
        key_field = KeyField(body, self._key)
        self._key_entry = key_field.entry
        field("API key", key_field)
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

        section("Upload unknown items")  # unknown to VirusTotal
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
        clear_btn = ttk.Button(cache_row, text="Clear saved results", command=self._on_clear_cache)
        _color_clear_button(clear_btn)
        clear_btn.bind("<<ThemeChanged>>", lambda _e: _color_clear_button(clear_btn), add=True)
        clear_btn.pack(side=tk.LEFT)
        ttk.Label(cache_row, textvariable=self._cache_status, style="Muted.TLabel").pack(side=tk.LEFT, padx=px((10, 0)))
        field("Cache", cache_row)

        # No room until needed.
        self._error_label = ttk.Label(body, textvariable=self._error, style="Error.TLabel")
        self._error_label.grid(row=row, column=0, columnspan=3, sticky=tk.W, pady=px((10, 0)))
        self._error_label.grid_remove()
        self._initial_focus = self._key_entry

    @override
    def create_buttonbox(self, master: tk.Misc) -> None:
        px = partial(scale_size, master)
        buttons = self._buttons = ttk.Frame(master, padding=px((20, 8, 20, 16)))
        buttons.pack(fill=tk.X)
        link_button(buttons, f"VirusProbe {TOOL_VERSION} ↗", partial(webbrowser.open, _RELEASES)).pack(side=tk.LEFT)
        save = ttk.Button(buttons, text="Save", command=self._on_save, bootstyle="primary")
        save.pack(side=tk.RIGHT)
        ttk.Button(buttons, text="Cancel", command=self._toplevel.destroy, bootstyle="neutral-outline").pack(
            side=tk.RIGHT, padx=px((0, 8))
        )
        save.lift()  # Tab goes left to right
        for key in ("<Return>", "<KP_Enter>"):
            self._toplevel.bind(key, self._on_return)

    @override
    def build(self) -> None:
        super().build()
        self._toplevel.bind("<FocusIn>", self._scroll_to_focus, add=True)
        self._fit()

    def _fit(self) -> None:
        """Size the window to its content, scrolling the settings if the screen is too short for them."""
        top = self._toplevel
        top.update_idletasks()
        width, height = self._body.winfo_reqwidth(), self._body.winfo_reqheight()
        room = top.winfo_screenheight() - scale_size(top, _SCREEN_MARGIN) - self._buttons.winfo_reqheight()
        scrolls = height > room
        bar = self._scroller.vbar.winfo_reqwidth() if scrolls else 0
        self._scroller.container.grid_columnconfigure(1, minsize=bar)
        self._scroller.master.configure(width=width, height=min(height, room))  # the canvas that scrolls
        if scrolls:
            self._scroller.show_scrollbars()
        else:
            self._scroller.hide_scrollbars()
        top.update_idletasks()
        top.geometry(f"{top.winfo_reqwidth()}x{top.winfo_reqheight()}")

    def _scroll_to_focus(self, event: tk.Event) -> None:
        """Tabbing to a setting below or above the visible part scrolls it into view."""
        widget = event.widget
        if not isinstance(widget, tk.Misc) or not str(widget).startswith(f"{self._body}."):
            return
        canvas = self._scroller.master  # the canvas that scrolls
        view = int(canvas.cget("height"))  # the size _fit asked for
        total = self._body.winfo_reqheight()
        if total <= view:
            return
        top = widget.winfo_rooty() - self._body.winfo_rooty()
        bottom = top + widget.winfo_height()
        first = canvas.canvasy(0)
        context = scale_size(widget, 40)  # roughly a heading's height
        if top < first:  # above (snaps to the top)
            if bottom + context <= view:
                canvas.yview_moveto(0)
            else:
                canvas.yview_moveto((top - context) / total)
        elif bottom > first + view:  # below (snaps to the bottom)
            if total - top + context <= view:
                canvas.yview_moveto(1)
            else:
                canvas.yview_moveto((bottom + context - view) / total)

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

    def _on_return(self, event: tk.Event) -> None:
        """Enter saves, except on a button: there it presses only that button (e.g., Clear)."""
        if event.widget.winfo_class() != "TButton":
            self._on_save()

    def _on_clear_cache(self) -> None:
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
            self._fit()
            return
        self._toplevel.destroy()


def _color_clear_button(button: ttk.Button) -> None:
    """The theme's yellow is faint on white, so light themes get a darker one."""
    colors = ttk.Style().colors
    darkest = readable(colors.warning, colors.bg, colors.fg)
    yellow = "warning" if darkest == colors.warning else mix(colors.warning, darkest, 0.5)
    button.configure(bootstyle=f"{yellow}-outline")


def check_api_key(text: str) -> str:
    """The key as typed, trimmed; empty if nothing was typed. Raises ValueError if it can't be a key."""
    key = text.strip()
    if key and not is_valid_api_key(key):
        raise ValueError(f"That API key doesn't look right: it should be {API_KEY_RULE}.")
    return key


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
    """Raises ValueError with a message to show."""
    key = check_api_key(api_key)

    def number(text: str, name: str, minimum: int) -> int:
        try:
            value = int(text.strip())
        except ValueError:
            raise ValueError(f"{name} must be a whole number.") from None
        if value < minimum:
            raise ValueError(f"{name} must be at least {minimum}.")
        return value

    rpm = number(requests_per_minute, "Requests per minute", 0)  # in the order shown
    lookups = number(workers, "Parallel lookups", 1)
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
        requests_per_minute=rpm,
        workers=lookups,
        upload_timeout_minutes=timeout,
        upload_mode=upload_mode,
        theme_mode=theme,
    )
