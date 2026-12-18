"""The right-click menu and the "scan complete" notice, in the app's theme (tk.Menu can't be themed)."""

import sys
from collections.abc import Callable
from typing import override
lazy import tkinter as tk
lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from tkinter import font as tkfont

import ttkbootstrap as ttk
lazy from PIL import Image, ImageTk
lazy from ttkbootstrap.utils import scale_size

lazy from .style import round_corners

MenuItem = tuple[str, Callable[[], object]] | None  # None draws a dividing line
_PANEL = "@card.bordered"  # a raised panel with a hairline border, in either theme
_ON_PANEL = "@card"  # labels and lines on it


class PopupMenu:
    """Opens at the pointer; closes on a choice, Escape, or a click anywhere else."""

    def __init__(self, root: tk.Misc) -> None:
        self.root = root
        self._window: tk.Toplevel | None = None
        self._items: list[tuple[ttk.Label, Callable[[], object]]] = []
        self._active = -1
        self._plain = ""  # an item's style when not hovered

    def show(self, items: Sequence[MenuItem], x: int, y: int) -> None:
        self.close()
        window = tk.Toplevel(self.root)
        window.withdraw()
        window.overrideredirect(True)  # no title bar or native border
        body = ttk.Frame(window, bootstyle=_PANEL, padding=scale_size(window, 4))
        body.pack(fill=tk.BOTH, expand=True)

        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        padding = (line * 3 // 4, line // 3, line * 2, line // 3)
        self._items = []
        for item in items:
            if item is None:
                ttk.Separator(body, bootstyle=_ON_PANEL).pack(fill=tk.X, padx=scale_size(window, 8), pady=line // 4)
                continue
            text, command = item
            label = ttk.Label(body, text=text, bootstyle=_ON_PANEL, padding=padding)
            self._plain = label.cget("style")
            label.pack(fill=tk.X)
            index = len(self._items)
            label.bind("<Enter>", lambda _e, i=index: self._highlight(i))
            label.bind("<Leave>", lambda _e: self._highlight(-1))
            label.bind("<ButtonRelease-1>", lambda _e, c=command: self._choose(c))
            self._items.append((label, command))

        window.bind("<Escape>", lambda _e: self.close())
        window.bind("<Down>", lambda _e: self._move(1))
        window.bind("<Up>", lambda _e: self._move(-1))
        window.bind("<Return>", lambda _e: self._choose_active())
        window.bind("<FocusOut>", lambda _e: self.root.after(1, self._close_if_unfocused))

        # Flip above or left when there's no room; no clamping, as monitors can sit at negative x/y.
        window.update_idletasks()
        width, height = window.winfo_reqwidth(), window.winfo_reqheight()
        if x + width > window.winfo_screenwidth():
            x -= width
        if y + height > window.winfo_screenheight():
            y -= height
        window.geometry(f"+{x}+{y}")
        window.deiconify()
        round_corners(window)
        window.focus_force()
        self._window = window
        self._active = -1

    def close(self) -> None:
        if self._window is not None:
            self._window.destroy()
        self._window = None
        self._items = []

    def _close_if_unfocused(self) -> None:
        window = self._window
        if window is None:
            return
        focus = window.focus_get()
        if focus is None or focus.winfo_toplevel() is not window:
            self.close()

    def _highlight(self, index: int) -> None:
        for i, (label, _command) in enumerate(self._items):
            label.configure(style="PopupActive.TLabel" if i == index else self._plain)
        self._active = index

    def _move(self, step: int) -> None:
        if not self._items:
            return
        if self._active >= 0:
            start = self._active
        else:  # nothing highlighted: Down goes to the first item, Up to the last
            start = -1 if step > 0 else 0
        self._highlight((start + step) % len(self._items))

    def _choose_active(self) -> None:
        if 0 <= self._active < len(self._items):
            self._choose(self._items[self._active][1])

    def _choose(self, command: Callable[[], object]) -> None:
        self.close()
        command()


class _Notice(ttk.ToastNotification):
    """ttkbootstrap's toast with the app's icon and a click handler, added after it's built."""

    def __init__(self, title: str, message: str, *, icon: ImageTk.PhotoImage, fonts: tuple[tkfont.Font, tkfont.Font],
                 on_click: Callable[[], object], duration: int, position: tuple[int, int, str]) -> None:
        super().__init__(title, message, duration=duration, icon="", position=position, topmost=True, alpha=1.0)
        self._image, self._fonts, self._on_click = icon, fonts, on_click

    @override
    def show_toast(self) -> _Notice:
        super().show_toast()
        self.container.configure(bootstyle=_PANEL)
        for label in self.container.winfo_children():
            label.configure(bootstyle=_ON_PANEL)
        self.container.grid_content(row=0, column=0)[0].configure(image=self._image)  # where its glyph would be
        title_font, body_font = self._fonts
        self.container.grid_content(row=0, column=1)[0].configure(font=title_font)
        self.container.grid_content(row=1, column=1)[0].configure(font=body_font)
        # Replaces its close-on-click, bound on the window.
        self.toplevel.bind("<ButtonPress>", lambda _e: self._on_click())
        self._reposition()  # the icon and text made it bigger
        round_corners(self.toplevel, small=False)
        return self


class Toast:
    """A corner notice for a scan that finishes in the background. A click brings the app forward."""

    def __init__(self, root: tk.Tk, icon: Path) -> None:
        self.root = root
        self._icon_path = icon
        self._icon: ImageTk.PhotoImage | None = None
        self._notice: _Notice | None = None
        self._body_font = tkfont.nametofont("TkDefaultFont").copy()  # kept here: Tk deletes a font once Python drops it
        if sys.platform != "darwin":  # notifications use larger text, except on macOS
            self._body_font.configure(size=self._body_font.actual("size") + 2)  # Linux's default is in pixels
        self._title_font = self._body_font.copy()
        if sys.platform == "win32":
            self._title_font.configure(family="Segoe UI Semibold")  # as Windows 11's toasts; Tk has no semibold weight
        else:
            self._title_font.configure(weight="bold")

    def show(self, title: str, message: str, duration_ms: int = 4000) -> None:
        self.close()
        line = self._body_font.metrics("linespace")
        # Top right on macOS, below the menu bar; elsewhere bottom right, clear of the taskbar.
        right, top, bottom = scale_size(self.root, (16, 40, 64 if sys.platform == "win32" else 16))
        position = (right, top, "ne") if sys.platform == "darwin" else (right, bottom, "se")
        self._notice = _Notice(
            title, message, icon=self._app_icon(line * 2), fonts=(self._title_font, self._body_font),
            on_click=self._bring_app_forward,
            duration=duration_ms, position=position,
        ).show_toast()

    def close(self) -> None:
        """Close it at once; it only fades out when its time is up."""
        if self._notice is not None:
            if self._notice.toplevel is not None:
                self._notice.toplevel.destroy()  # first, or hide() starts a fade that outlives the window
            self._notice.hide()  # takes it off ttkbootstrap's list
            self._notice = None

    def _bring_app_forward(self) -> None:
        self.close()
        self.root.deiconify()  # in case it was minimised
        self.root.lift()
        self.root.focus_force()

    def _app_icon(self, size: int) -> ImageTk.PhotoImage:
        """Scaled smoothly: Tk's scaling drops pixels."""
        if self._icon is None or self._icon.width() != size:
            with Image.open(self._icon_path) as image:
                small = image.convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
            self._icon = ImageTk.PhotoImage(small, master=self.root)
        return self._icon
