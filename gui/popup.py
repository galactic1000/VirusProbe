"""Small windows drawn in the app's own theme: the right-click menu and the "scan complete" notice.

tk.Menu is a native menu on Windows: it can only be recoloured, and keeps its white 3D border,
its own font and spacing, and embossed grey for disabled items, so it looks out of place.
ttkbootstrap's ToastNotification ignores the app's theme too (a flat grey box with a Windows logo).
"""

import sys
import tkinter as tk
from collections.abc import Callable, Sequence
from pathlib import Path
from tkinter import font as tkfont

import ttkbootstrap as ttk
from PIL import Image, ImageTk

from .style import round_corners

MenuItem = tuple[str, Callable[[], object]] | None  # None draws a dividing line


class PopupMenu:
    """Opens at the pointer; closes on a choice, Escape, or a click anywhere else."""

    def __init__(self, root: tk.Misc) -> None:
        self.root = root
        self._window: tk.Toplevel | None = None
        self._items: list[tuple[ttk.Label, Callable[[], object]]] = []
        self._active = -1

    def show(self, items: Sequence[MenuItem], x: int, y: int) -> None:
        self.close()
        window = tk.Toplevel(self.root)
        window.withdraw()
        window.overrideredirect(True)  # no title bar or native border
        window.configure(background=ttk.Style().lookup("PopupBorder.TFrame", "background"))
        body = ttk.Frame(window, style="Popup.TFrame", padding=4)
        body.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)  # the 1 px around it is the border

        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        padding = (line * 3 // 4, line // 3, line * 2, line // 3)  # grows with the display's scaling
        self._items = []
        for item in items:
            if item is None:
                ttk.Frame(body, style="PopupBorder.TFrame", height=1).pack(fill=tk.X, padx=8, pady=line // 4)
                continue
            text, command = item
            label = ttk.Label(body, text=text, style="PopupItem.TLabel", padding=padding)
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

        # Keep it on screen: open above or to the left of the pointer when there's no room below or
        # right. No clamping at 0: a monitor left of or above the main one has negative coordinates.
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
            label.configure(style="PopupActive.TLabel" if i == index else "PopupItem.TLabel")
        self._active = index

    def _move(self, step: int) -> None:
        if self._items:
            start = self._active if self._active >= 0 else (-1 if step > 0 else 0)
            self._highlight((start + step) % len(self._items))

    def _choose_active(self) -> None:
        if 0 <= self._active < len(self._items):
            self._choose(self._items[self._active][1])

    def _choose(self, command: Callable[[], object]) -> None:
        self.close()
        command()


class Toast:
    """A notice in a corner of the screen, for when a scan finishes while the window is in the
    background. Looks like the right-click menu; a click on it brings the app to the front."""

    def __init__(self, root: tk.Tk, icon: Path) -> None:
        self.root = root
        self._icon_path = icon
        self._icon: ImageTk.PhotoImage | None = None
        self._window: tk.Toplevel | None = None
        self._timer: str | None = None
        self._bold: tkfont.Font | None = None  # kept here: Tk deletes a font once Python drops it

    def show(self, title: str, message: str, duration_ms: int = 4000) -> None:
        self.close()
        window = tk.Toplevel(self.root)
        window.withdraw()
        window.overrideredirect(True)  # no title bar or taskbar entry
        window.attributes("-topmost", True)  # the app is in the background, so it would be hidden
        style = ttk.Style()
        window.configure(background=style.lookup("PopupBorder.TFrame", "background"))
        body = ttk.Frame(window, style="Popup.TFrame", padding=self._px(12, 10, 18, 12))
        body.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)  # the 1 px around it is the border

        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        self._bold = bold = tkfont.nametofont("TkDefaultFont").copy()
        bold.configure(weight="bold")
        muted = style.lookup("Muted.TLabel", "foreground")
        icon = ttk.Label(body, image=self._app_icon(line * 2), style="PopupItem.TLabel")
        icon.grid(row=0, column=0, rowspan=2, sticky=tk.N, padx=(0, line * 2 // 3))
        heading = ttk.Label(body, text=title, font=bold, style="PopupItem.TLabel")
        heading.grid(row=0, column=1, sticky=tk.W)
        text = ttk.Label(body, text=message, style="PopupItem.TLabel", foreground=muted, wraplength=line * 18)
        text.grid(row=1, column=1, sticky=tk.W)
        for widget in (window, body, icon, heading, text):
            widget.bind("<Button-1>", lambda _e: self._bring_app_forward())

        window.update_idletasks()
        window.geometry(self._corner(window.winfo_reqwidth(), window.winfo_reqheight()))
        window.deiconify()
        round_corners(window)
        self._window = window
        self._timer = self.root.after(duration_ms, self.close)

    def close(self) -> None:
        if self._timer is not None:
            self.root.after_cancel(self._timer)
            self._timer = None
        if self._window is not None:
            self._window.destroy()
            self._window = None

    def _bring_app_forward(self) -> None:
        self.close()
        self.root.deiconify()  # in case it was minimised
        self.root.lift()
        self.root.focus_force()

    def _app_icon(self, size: int) -> ImageTk.PhotoImage:
        """The app's icon at about `size` pixels, scaled smoothly (Tk's own scaling drops pixels)."""
        if self._icon is None or self._icon.width() != size:
            with Image.open(self._icon_path) as image:
                small = image.convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
            self._icon = ImageTk.PhotoImage(small, master=self.root)
        return self._icon

    def _px(self, *sizes: int) -> tuple[int, ...]:
        """Sizes in pixels at 100% display scaling, for the display's actual scaling."""
        scale = self.root.winfo_fpixels("1i") / 96  # 96 pixels an inch is 100%
        return tuple(round(size * scale) for size in sizes)

    def _corner(self, width: int, height: int) -> str:
        """Where notices usually appear: top right on macOS, under the menu bar; bottom right
        elsewhere, clear of the Windows taskbar."""
        right, top, bottom = self._px(16, 40, 64 if sys.platform == "win32" else 16)
        x = self.root.winfo_screenwidth() - width - right
        if sys.platform == "darwin":
            return f"+{x}+{top}"
        return f"+{x}+{self.root.winfo_screenheight() - height - bottom}"
