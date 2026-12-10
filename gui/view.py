"""Widgets for the main window. Event handling lives in app.py.

Layout, top to bottom: a search bar (input box, Scan, Settings); verdict filters with the buttons
for adding files; the table across the full width; a details drawer for the selected row; and a
status bar with the API key and rate limit (a click opens Settings), Upload when it applies,
Clear and Save report.
"""

import tkinter as tk
import tkinter.ttk as tkinter_ttk
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from tkinter import font as tkfont
from typing import TYPE_CHECKING

import ttkbootstrap as ttk
from tkinterdnd2 import DND_FILES
from ttkbootstrap.widgets.scrolled import ScrolledFrame

from common import ResultStatus, ScanTargetKind, ThreatLevel, detail_label
from common.targets import hash_type

from .popup import MenuItem, PopupMenu
from .state import Row, TableRows, sort_keys

if TYPE_CHECKING:
    from .app import VirusProbeGUI

ASSETS = Path(__file__).resolve().parent / "assets"
_ALL = ""  # the filter that shows every row
_FILTERS = (  # value, caption, colour
    (_ALL, "All", "secondary"),
    (str(ThreatLevel.MALICIOUS), "Malicious", "danger"),
    (str(ThreatLevel.SUSPICIOUS), "Suspicious", "warning"),  # made red-orange in refresh_theme
    (str(ThreatLevel.CLEAN), "Clean", "success"),
    (str(ThreatLevel.UNDETECTED), "Undetected", "info"),  # unknown to VirusTotal: blue, not a verdict colour
    (str(ThreatLevel.ERROR), "Errors", "danger"),  # made yellow in refresh_theme: the theme has no yellow
)
# Errors aren't a verdict but "look at this, then retry": yellow, which the theme lacks. Darker on a light
# background, where bright yellow can't be read.
_ERROR_YELLOW = {"dark": "#f1c40f", "light": "#b8960b"}
_DARK_TEXT = "#222222"  # on a filled yellow filter, where white can't be read
# Suspicious: a red-orange, the step below Malicious's red. The theme's orange is nearly amber, too close
# to the yellow of Errors.
_SUSPICIOUS_ORANGE = "#e8651a"
_SUSPICIOUS_TINT = "#f07d1a"  # a touch more orange for its rows, which are only faintly tinted
_SELECTED_TINT = 0.24  # how much more of its tint a selected row gets (the hover adds 0.08)
_READABLE = 4.5  # the contrast WCAG asks of text

_ROW_TAG = {
    ThreatLevel.MALICIOUS: "danger",
    ThreatLevel.SUSPICIOUS: "suspicious",
    ThreatLevel.UNDETECTED: "undetected",
    ThreatLevel.ERROR: "error",
}
_PLACEHOLDER = "Paste a hash, URL, domain or IP address and press Enter, or drop files"
_EMPTY = "Drop files here, or paste hashes, URLs, domains and IPs above"
_EMPTY_FILTERED = "Nothing here with this verdict. Choose All to see every item."
_IDENTITY_WIDTH = 260  # the drawer's left column: what the item is, and its links
_FIELD_WIDTH = 170  # the narrowest a column of fields gets before the drawer uses fewer columns


def _row_height(line: int) -> int:
    """A table row's height for a font line height: room around the text, so rows aren't cramped."""
    return int(line * 1.9)


def _mix(color: str, other: str, amount: float) -> str:
    """Blend two #rrggbb colours: amount=0 gives `color`, 1 gives `other`."""
    a = [int(color[i : i + 2], 16) for i in (1, 3, 5)]
    b = [int(other[i : i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * amount):02x}" for x, y in zip(a, b, strict=True))


def _contrast(color: str, other: str) -> float:
    """WCAG contrast ratio of two #rrggbb colours, from 1 (none) to 21 (black on white)."""

    def luminance(c: str) -> float:
        channels = (int(c[i : i + 2], 16) / 255 for i in (1, 3, 5))
        r, g, b = (x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in channels)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    light, dark = sorted((luminance(color), luminance(other)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def _readable(color: str, background: str, text: str) -> str:
    """`color`, moved towards the usual text colour just enough to be read on `background`. The theme's
    green, orange, yellow and blue are too pale for text on white."""
    for step in range(21):
        candidate = _mix(color, text, step / 20)
        if _contrast(candidate, background) >= _READABLE:
            return candidate
    return text


class MainWindow:
    def __init__(self, root: VirusProbeGUI) -> None:
        self.root = root
        base = tkfont.nametofont("TkDefaultFont")
        self.bold_font = base.copy()
        self.bold_font.configure(weight="bold")
        self.mono_font = tkfont.nametofont("TkFixedFont")

        self.entry_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready")
        self.header_var = tk.StringVar()
        self.filter_var = tk.StringVar(value=_ALL)
        self._rows = TableRows()
        self._hidden: set[str] = set()  # rows detached from the table by the filter
        self._row_tag: dict[str, str] = {}  # each row's colour tag ("" for none)
        self._hover: str | None = None  # the row under the mouse
        self._selected: set[str] = set()  # drawn with "-selected" tags; see _tags
        self._selection_colour = ""  # a selected row's background when it has no tint; set with the theme
        self._chips: dict[str, tuple[ttk.Radiobutton, str]] = {}
        self._shown_details: tuple[Row | None, int] = (None, 0)
        self._details_content: tuple | None = None  # what the drawer shows, to skip rebuilding the same
        self._field_columns = 3
        self._field_wrap = _FIELD_WIDTH
        self._value_labels: list[ttk.Label] = []
        self._empty_message: str | None = None  # what the empty table says; None while it has rows

        # ttkbootstrap ignores a style name that doesn't exist yet, so define styles before any widget uses them.
        self._configure_styles()
        outer = ttk.Frame(root)
        outer.pack(fill=tk.BOTH, expand=True)
        self._build_search_bar(outer)
        self._build_filters(outer)
        # Packed from the bottom before the table, so they keep their space when the window shrinks.
        self._build_bottom_bar(outer)
        ttk.Separator(outer).pack(side=tk.BOTTOM, fill=tk.X)
        # The table and the details drawer share the rest, split by a bar that can be dragged up or
        # down. The table takes any extra room when the window grows; the drawer keeps its height.
        self.panes = ttk.Panedwindow(outer, orient=tk.VERTICAL)
        self.panes.pack(fill=tk.BOTH, expand=True)
        self._build_results(self.panes)
        self._build_details(self.panes)
        for event in ("<B1-Motion>", "<ButtonRelease-1>", "<Configure>"):  # dragged, or the window resized
            self.panes.bind(event, lambda _e: self.root.after_idle(self._keep_panes_visible), "+")
        self._build_menu()
        self._set_tab_order()
        for widget in (outer, self.tree, self.empty_label):
            widget.drop_target_register(DND_FILES)
            widget.dnd_bind("<<Drop>>", root.on_drop)
        self.refresh_theme()
        self.entry.focus_set()

    # -- layout --------------------------------------------------------------

    def _build_search_bar(self, parent: tk.Misc) -> None:
        bar = ttk.Frame(parent, padding=(14, 12, 14, 8))
        bar.pack(fill=tk.X)
        self.settings_btn = ttk.Button(bar, text="⚙ Settings", command=self.root.on_settings, bootstyle="link")
        self.settings_btn.pack(side=tk.RIGHT, padx=(6, 0))
        self.scan_btn = ttk.Button(bar, text="Scan", width=9, command=self.root.on_scan, bootstyle="primary")
        self.scan_btn.pack(side=tk.RIGHT, padx=(8, 0), fill=tk.Y)
        self.entry = ttk.Entry(bar, textvariable=self.entry_var)
        self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=4)
        self.entry.bind("<Return>", lambda _e: self.root.on_add())
        self.entry.bind("<KP_Enter>", lambda _e: self.root.on_add())
        self.entry.bind("<<Paste>>", lambda _e: self.root.on_paste())
        self.placeholder = ttk.Label(self.entry, text=_PLACEHOLDER, style="Placeholder.TLabel", cursor="xterm")
        self.placeholder.bind("<Button-1>", lambda _e: self.entry.focus_set())
        self.chip = ttk.Label(self.entry, style="Chip.TLabel", padding=(8, 1))
        self.entry_var.trace_add("write", lambda *_: self.root.on_entry_changed(self.entry_var.get()))
        self.show_placeholder(True)

    def _build_filters(self, parent: tk.Misc) -> None:
        row = ttk.Frame(parent, padding=(14, 0, 14, 10))
        row.pack(fill=tk.X)
        # Packed from the right first, so if the window gets narrow the filters lose space, not these.
        self.source_buttons = []
        for text, command in (
            ("Import list", self.root.on_import_list),
            ("+ Folder", self.root.on_add_folder),
            ("+ Files", self.root.on_add_files),
        ):
            button = ttk.Button(row, text=text, command=command, bootstyle="secondary")
            button.pack(side=tk.RIGHT, padx=(6, 0))
            self.source_buttons.insert(0, button)
        for value, caption, color in _FILTERS:
            chip = ttk.Radiobutton(
                row,
                text=caption,
                value=value,
                variable=self.filter_var,
                command=self._on_filter,
                bootstyle=f"{color}-outline-toolbutton",
            )
            chip.pack(side=tk.LEFT, padx=(0, 6))
            self._chips[value] = (chip, caption)
            if value == _ALL:  # All isn't a verdict: a line sets it apart from the rest
                divider = ttk.Separator(row, orient=tk.VERTICAL, bootstyle="secondary")
                divider.pack(side=tk.LEFT, fill=tk.Y, padx=(4, 10), pady=4)

    def _build_results(self, parent: tk.Misc) -> None:
        table = ttk.Frame(parent, padding=(14, 0, 14, 8))
        self.panes.add(table, weight=1)
        columns = {"item": ("Item", 420), "type": ("Type", 90), "hits": ("Hits", 80), "verdict": ("Verdict", 130)}
        self.tree = ttk.Treeview(table, columns=list(columns), show="headings", selectmode="extended")
        self._headings = {name: heading for name, (heading, _width) in columns.items()}
        for name, (heading, width) in columns.items():
            self.tree.heading(name, text=heading, anchor=tk.W, command=lambda name=name: self._on_sort(name))
            self.tree.column(name, width=width, minwidth=60, stretch=name == "item", anchor=tk.W)
        self.tree.bind("<ButtonPress-1>", self._on_tree_press, add=True)
        self.tree.bind("<ButtonRelease-1>", self._on_tree_release, add=True)
        self.tree.bind("<Motion>", lambda e: self._update_hover(e.x, e.y), add=True)
        self.tree.bind("<MouseWheel>", lambda _e: self.tree.after_idle(self._hover_at_pointer), add=True)
        self.tree.bind("<Leave>", lambda _e: self._set_hover(None), add=True)
        scrollbar = ttk.Scrollbar(table, orient=tk.VERTICAL, command=self.tree.yview, bootstyle="round")
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.LEFT, fill=tk.Y)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._show_selection())
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.root.on_select(), add=True)
        self.tree.bind("<Delete>", lambda _e: self.root.on_remove_selected())
        self.tree.bind("<Double-1>", self._on_double_click)
        for key in ("<App>", "<Shift-F10>"):  # the Menu key, and the usual shortcut for it
            self.tree.bind(key, lambda _e: self._popup_menu_from_keyboard())
        self.tree.bind("<Control-c>", lambda _e: self.root.on_copy())
        self.tree.bind("<Button-3>", self._popup_menu)
        if self.tree.tk.call("tk", "windowingsystem") == "aqua":
            self.tree.bind("<Button-2>", self._popup_menu)  # right click on some Mac mice; elsewhere the middle button

        self.empty_label = ttk.Label(self.tree, style="Empty.TLabel", justify=tk.CENTER)
        self._update_empty_state()

    def _set_tab_order(self) -> None:
        """Tab goes through the window as it looks: left to right, top to bottom. Tk's order is the
        order widgets were made in (raising one moves it last), and some were made out of order so
        that packing from the right or the bottom keeps them on screen in a narrow window."""
        for widget in (
            self.scan_btn, self.settings_btn,  # after the entry
            *self.source_buttons,  # after the filters: + Files, + Folder, Import list
            self.bottom_bar,  # after the table
            self.upload_btn, self.clear_btn, self.report_btn,
        ):
            widget.lift()

    def _keep_panes_visible(self) -> None:
        """Stop the split short of hiding either side, which is easily lost: keep the table's heading and
        three rows, and three lines of the drawer. In a window too small for both, the table wins."""
        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        table_min = 4 * _row_height(line)
        details_min = 3 * line + 14  # and the drawer's padding
        height = self.panes.winfo_height()
        if height <= 1:  # not laid out yet
            return
        position = self.panes.sashpos(0)
        kept = max(table_min, min(position, height - details_min))
        if kept != position:
            self.panes.sashpos(0, kept)

    def _build_details(self, parent: tk.Misc) -> None:
        # Starts about eight lines tall; it scrolls when a URL's title, categories and final URL need more.
        height = round(self.bold_font.metrics("linespace") * 8.5)
        self.details = ScrolledFrame(parent, height=height, padding=(14, 10, 14, 4))
        self.panes.add(self.details.container, weight=0)  # the container: the ScrolledFrame itself sits inside it
        self.details.bind("<Configure>", self._on_details_resize)
        self.details.bind("<Configure>", lambda _e: self._show_details_scrollbar(), "+")
        self.details.container.bind("<Configure>", lambda _e: self._show_details_scrollbar(), "+")
        self.details.hide_scrollbars()
        self.show_details(None, 0)

    def _build_bottom_bar(self, parent: tk.Misc) -> None:
        bar = ttk.Frame(parent, padding=(14, 8, 14, 10))
        bar.pack(side=tk.BOTTOM, fill=tk.X)
        self.bottom_bar = bar
        self.progress = ttk.Progressbar(bar, length=150, mode="determinate", bootstyle="info")
        self.report_btn = ttk.Button(bar, text="Save report", command=self.root.on_report, bootstyle="secondary")
        self.report_btn.pack(side=tk.RIGHT)
        self.upload_btn = ttk.Button(bar, text="Upload", command=self.root.on_upload, bootstyle="warning-outline")
        self.clear_btn = ttk.Button(bar, text="Clear", command=self.root.on_clear, bootstyle="secondary")
        self.clear_btn.pack(side=tk.RIGHT, padx=(0, 8))
        self.header_label = ttk.Label(bar, textvariable=self.header_var, cursor="hand2", style="Muted.TLabel")
        self.header_label.pack(side=tk.RIGHT, padx=(10, 16))
        self.header_label.bind("<Button-1>", lambda _e: self.root.on_settings())
        # Packed after the rest so it takes only the space left, and wraps there instead of running under them.
        self.status_label = ttk.Label(bar, textvariable=self.status_var, style="Muted.TLabel")
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.status_label.bind("<Configure>", lambda e: self.status_label.configure(wraplength=max(e.width, 100)))

    # Item stretches so a wider window goes to the long URLs and hashes. But Tk hands the stretching
    # column back whatever a drag takes from it, so its border would snap back: while a border is
    # dragged, the last column stretches instead and takes up the difference, as in Wireshark.
    def _on_tree_press(self, event: tk.Event) -> None:
        if self.tree.identify_region(event.x, event.y) == "separator":
            self._set_stretching(self.tree["columns"][-1])

    def _on_tree_release(self, _event: tk.Event) -> None:
        self.tree.after_idle(self._set_stretching, "item")

    def _set_stretching(self, stretching: str) -> None:
        for name in self.tree["columns"]:
            self.tree.column(name, stretch=name == stretching)

    # A row's colour tag says its verdict. A selected row keeps it, a shade deeper, rather than the
    # table's one selection grey, which would hide the verdict; and the row under the mouse is faintly
    # highlighted, to help follow it across the wide table. Tk's table can do neither itself, so a
    # "-selected" or "-hover" variant of the row's tag stands in meanwhile.
    def _tags(self, iid: str) -> tuple[str, ...]:
        tag = self._row_tag.get(iid, "")
        if iid in self._selected:
            state = "selected"
        elif iid == self._hover:
            state = "hover"
        else:
            return (tag,) if tag else ()
        return (f"{tag}-{state}" if tag else state,)

    def _show_selection(self) -> None:
        """Redraw the rows that were selected or unselected since last time."""
        selected = set(self.tree.selection())
        changed, self._selected = selected ^ self._selected, selected
        for iid in changed:
            if self.tree.exists(iid):
                self.tree.item(iid, tags=self._tags(iid))

    def _update_hover(self, x: int, y: int) -> None:
        on_row = self.tree.identify_region(x, y) in ("cell", "tree")
        self._set_hover(self.tree.identify_row(y) if on_row else None)

    def _hover_at_pointer(self) -> None:
        """After scrolling with the wheel, a different row is under the mouse."""
        x = self.tree.winfo_pointerx() - self.tree.winfo_rootx()
        y = self.tree.winfo_pointery() - self.tree.winfo_rooty()
        inside = 0 <= x < self.tree.winfo_width() and 0 <= y < self.tree.winfo_height()
        if inside:
            self._update_hover(x, y)
        else:
            self._set_hover(None)

    def _set_hover(self, iid: str | None) -> None:
        if iid == self._hover:
            return
        previous, self._hover = self._hover, iid or None
        for row in (previous, self._hover):
            if row is not None and self.tree.exists(row):
                self.tree.item(row, tags=self._tags(row))

    def _on_double_click(self, event: tk.Event) -> None:
        """Open the row's page, but only for a double-click on the row itself: not on a heading
        (sorting) or the empty space below the rows."""
        if self.tree.identify_region(event.x, event.y) in ("cell", "tree") and self.tree.identify_row(event.y):
            self.root.on_open_link()

    def _build_menu(self) -> None:
        self.menu = PopupMenu(self.root)  # drawn in the app's theme; tk.Menu is a native Windows menu

    def _popup_menu(self, event: tk.Event) -> None:
        if row := self.tree.identify_row(event.y):
            self._open_menu(row, event.x_root, event.y_root)

    def _popup_menu_from_keyboard(self) -> str:
        """The Menu key or Shift+F10: the menu for the focused row, opened beside it."""
        row = self.tree.focus() or next(iter(self.tree.selection()), "")
        if row and self.tree.exists(row) and row not in self._hidden:
            self.tree.see(row)
            self.tree.update_idletasks()
            if box := self.tree.bbox(row):
                x, y, _width, height = box
                self._open_menu(row, self.tree.winfo_rootx() + x + 40, self.tree.winfo_rooty() + y + height)
        return "break"

    def _open_menu(self, row: str, x_root: int, y_root: int) -> None:
        if row not in self.tree.selection():
            self.tree.selection_set(row)
        items: list[MenuItem] = []
        if self.root.can_open_selection():
            items.append(("Open in VirusTotal", self.root.on_open_link))
        items.append(("Copy", self.root.on_copy))
        # Left out, not greyed out, when it can't be used: most of the time, as it needs manual
        # upload mode and a file or URL that VirusTotal has no record of.
        if self.root.can_upload_selection():
            items.append(("Upload for analysis", self.root.on_upload))
        if not self.root.busy:  # rows can't be removed during a scan
            items += [None, ("Remove", self.root.on_remove_selected)]
        self.menu.show(items, x_root, y_root)

    # -- theme ---------------------------------------------------------------

    def _configure_styles(self) -> str:
        """Set the theme-dependent styles; returns the table's background."""
        style = ttk.Style()
        colors = style.colors
        muted = _mix(colors.fg, colors.bg, 0.4)
        field = style.lookup("Treeview", "background") or colors.inputbg
        style.configure("Muted.TLabel", foreground=muted)
        style.configure("Placeholder.TLabel", foreground=muted, background=colors.inputbg)
        style.configure("Chip.TLabel", foreground=colors.selectfg, background=colors.info)
        style.configure("Empty.TLabel", background=field, foreground=muted)
        style.configure("Treeview", rowheight=_row_height(tkfont.nametofont("TkDefaultFont").metrics("linespace")))
        # A faint line on each heading's right and bottom edge marks the columns (and where to drag them):
        # the theme draws headings flat, with nothing between them.
        heading = style.lookup("Treeview.Heading", "background") or colors.bg
        line = _mix(heading, colors.fg, 0.16)
        tkinter_ttk.Style.configure(
            style, "Treeview.Heading", relief=tk.RAISED, borderwidth=1,
            lightcolor=heading, darkcolor=line, bordercolor=heading,
        )
        # The right-click menu: a raised surface with a hairline border; the hovered item looks like
        # a selected table row.
        # On white, a faint grey and a darker border, or the menu blends into the white table behind it.
        dark = style.theme.type == "dark"
        popup = _mix(colors.bg, colors.fg, 0.08 if dark else 0.025)
        style.configure("Popup.TFrame", background=popup)
        style.configure("PopupBorder.TFrame", background=_mix(popup, colors.fg, 0.22 if dark else 0.32))
        style.configure("PopupItem.TLabel", background=popup, foreground=colors.fg)
        selected, on_selected = colors.selectbg, colors.selectfg
        if style.theme.type == "light":
            # The light theme selects in mid-grey with white text, which is hard to read: a light grey
            # with dark text instead, for table rows and menu items alike. Grey, like the dark theme's,
            # as blue would look like the Undetected colour.
            selected, on_selected = _mix(colors.bg, colors.fg, 0.15), colors.fg
        # Table rows show their selection with tags (see _tags), so the table's own selection colours,
        # which would cover them, go.
        for option in ("background", "foreground"):
            states = [(*state, value) for *state, value in tkinter_ttk.Style.map(style, "Treeview").get(option, [])
                      if "selected" not in state]
            tkinter_ttk.Style.map(style, "Treeview", **{option: states})
        self._selection_colour = selected
        style.configure("PopupActive.TLabel", background=selected, foreground=on_selected)
        return field

    def refresh_theme(self) -> None:
        """(Re)apply colours that come from the current light or dark theme."""
        field = self._configure_styles()
        colors = ttk.Style().colors
        # The row tints differ in strength as well as hue: two reddish tints alone look alike on dark grey.
        dark = ttk.Style().theme.type == "dark"
        # On white a faint tint washes out to beige, so Suspicious needs more of its orange there.
        tints = {
            "danger": (colors.danger, 0.26 if dark else 0.32),
            "suspicious": (_SUSPICIOUS_TINT, 0.17 if dark else 0.32),
        }
        yellow = _ERROR_YELLOW[ttk.Style().theme.type]
        # The row under the mouse: a little more of its tint, or a faint grey (well short of the selection's).
        hover = _mix(field, colors.fg, 0.06)
        # A selected row: the theme's selection grey, or much more of its tint (well past the hover's).
        selected = self._selection_colour
        # Blue and yellow, like their filters; readable on the hover grey, the darker of the two backgrounds.
        texts = {"undetected": _readable(colors.info, hover, colors.fg), "error": _readable(yellow, hover, colors.fg)}
        self.tree.tag_configure("hover", background=hover)
        self.tree.tag_configure("selected", background=selected)
        for tag, (colour, strength) in tints.items():
            self.tree.tag_configure(tag, background=_mix(field, colour, strength))
            self.tree.tag_configure(f"{tag}-hover", background=_mix(field, colour, strength + 0.08))
            self.tree.tag_configure(f"{tag}-selected", background=_mix(field, colour, strength + _SELECTED_TINT))
        for tag, colour in texts.items():
            self.tree.tag_configure(tag, foreground=colour)
            self.tree.tag_configure(f"{tag}-hover", foreground=colour, background=hover)
            # On the selection grey, blue and yellow text need to be a little nearer the usual text colour.
            on_selected = _readable(_mix(colour, colors.fg, 0.35), selected, colors.fg)
            self.tree.tag_configure(f"{tag}-selected", foreground=on_selected, background=selected)
        # The filters, each in its verdict's colour, made readable on the window. Yellow and orange aren't
        # in the theme at all.
        filters = {
            ThreatLevel.MALICIOUS: colors.danger,
            ThreatLevel.SUSPICIOUS: _SUSPICIOUS_ORANGE,
            ThreatLevel.CLEAN: colors.success,
            ThreatLevel.UNDETECTED: colors.info,
            ThreatLevel.ERROR: yellow,
        }
        for level, colour in filters.items():
            colour = _readable(colour, colors.bg, colors.fg)
            on_fill = _DARK_TEXT if _contrast("#ffffff", colour) < 2 else "#ffffff"  # white, but not on yellow
            chip = self._chips[str(level)][0]
            self._colour_chip(chip, f"{level.name.title()}.danger.Outline.Toolbutton", colour, on_fill)
        # The All filter would otherwise be grey, which reads as disabled.
        neutral = self._chips[_ALL][0].cget("style")
        ttk.Style().configure(neutral, foreground=colors.fg)
        if ttk.Style().theme.type == "light":
            self._lighten_grey_buttons(neutral)
        # The bar between the table and the drawer: ttkbootstrap's is 2 px, too thin to grab. Set with
        # tkinter's own call (ttkbootstrap's rejects "Sash"), after the widgets, so its defaults don't win.
        thickness = round(6 * self.root.winfo_fpixels("1i") / 96)
        tkinter_ttk.Style.configure(ttk.Style(), "Sash", sashthickness=thickness, gripcount=0)
        tkinter_ttk.Style.configure(ttk.Style(), "Vertical.TPanedwindow", background=_mix(colors.bg, colors.fg, 0.14))

    @staticmethod
    def _lighten_grey_buttons(neutral_chip: str) -> None:
        """The light theme's grey buttons are mid-grey with white text, which looks disabled: make them
        light grey with dark text, darker on hover and when pressed. The chosen All filter likewise."""
        style = ttk.Style()
        colors = style.colors

        def grey(amount: float) -> str:
            return _mix(colors.bg, colors.fg, amount)

        configure, set_map = tkinter_ttk.Style.configure, tkinter_ttk.Style.map
        face, edge = grey(0.08), grey(0.22)
        hover, pressed = grey(0.14), grey(0.2)
        faded = _mix(colors.fg, colors.bg, 0.55)
        button = "secondary.TButton"  # every grey button, the Settings dialog's too
        configure(style, button, background=face, lightcolor=face, darkcolor=face, bordercolor=edge,
                  foreground=colors.fg, focuscolor=colors.fg)
        states = [("disabled", grey(0.04)), ("pressed", "!disabled", pressed), ("hover", "!disabled", hover)]
        set_map(style, button, background=states, lightcolor=states, darkcolor=states,
                bordercolor=[("disabled", grey(0.08))], foreground=[("disabled", faded)])
        configure(style, neutral_chip, bordercolor=edge)
        on = [("pressed", "!disabled", pressed), ("selected", "!disabled", hover), ("hover", "!disabled", hover)]
        set_map(style, neutral_chip, background=on, lightcolor=on, darkcolor=on, bordercolor=on,
                foreground=[("disabled", faded), ("!disabled", colors.fg)])

    @staticmethod
    def _colour_chip(chip: ttk.Radiobutton, name: str, colour: str, on_fill: str) -> None:
        """Give a filter chip its colour: the red outline button's style, recoloured."""
        style = ttk.Style()
        red = style.colors.danger
        base = tkinter_ttk.Style.configure(style, "danger.Outline.Toolbutton")
        tkinter_ttk.Style.configure(
            style, name, **{key: colour for key, value in base.items() if value == red}
        )
        for option, states in tkinter_ttk.Style.map(style, "danger.Outline.Toolbutton").items():
            recoloured = []
            for *state, value in states:
                if value == red:
                    value = colour
                elif option == "foreground" and "disabled" not in state:
                    value = on_fill  # the text on a filled (chosen or hovered) chip
                recoloured.append((*state, value))
            tkinter_ttk.Style.map(style, name, **{option: recoloured})
        chip.configure(style=name)

    # -- input bar -----------------------------------------------------------

    def show_placeholder(self, visible: bool) -> None:
        if visible:
            self.placeholder.place(x=6, rely=0.5, anchor=tk.W)
        else:
            self.placeholder.place_forget()

    def set_detected(self, text: str | None) -> None:
        if text:
            self.chip.configure(text=text)
            self.chip.place(relx=1.0, x=-6, rely=0.5, anchor=tk.E)
        else:
            self.chip.place_forget()

    # -- table and filters ---------------------------------------------------

    def show_rows(self, rows: Iterable[Row]) -> None:
        """show_row for many rows at once. With a sort on, the table is laid out once at the end:
        placing each row in turn takes many seconds for a folder of thousands of files."""
        sort, self._rows.sort = self._rows.sort, None
        try:
            for row in rows:
                self.show_row(row)
        finally:
            self._rows.sort = sort
        if sort is not None:
            self._reorder()

    def show_row(self, row: Row) -> None:
        values = (row.name, row.kind.label, row.hits, row.status)
        level = row.threat_level
        self._row_tag[row.iid] = _ROW_TAG.get(level, "")
        tags = self._tags(row.iid)
        if self.tree.exists(row.iid):
            self.tree.item(row.iid, values=values, tags=tags)
        else:
            self.tree.insert("", tk.END, iid=row.iid, values=values, tags=tags)  # the newest row goes last
        self._rows.update(row.iid, level, sort_keys(row))
        self._sync_visibility(row.iid)

    def _sync_visibility(self, iid: str) -> None:
        """Show, hide or move one row after it was added or its verdict changed."""
        hidden = iid in self._hidden
        if not self._rows.shows(iid):
            if not hidden:
                self.tree.detach(iid)
                self._hidden.add(iid)
        elif hidden or self._rows.sort is not None:  # coming back, or its place in the sort may have changed
            if not hidden:
                self.tree.detach(iid)
            self.tree.move(iid, "", self._rows.index_among(iid, self.tree.get_children()))
            self._hidden.discard(iid)
        self._update_empty_state()

    def _on_filter(self) -> None:
        value = self.filter_var.get()
        current = str(self._rows.level) if self._rows.level is not None else _ALL
        if value == current != _ALL:  # the filter on already: a second click turns it off
            value = _ALL
            self.filter_var.set(value)
        self._rows.level = ThreatLevel(value) if value else None
        self._reorder()
        # Rows the filter hides drop out of selection() (and so out of Copy, Remove and the drawer)
        # but stay selected in Tk, and come back selected when the filter is turned off. Tk sends
        # no <<TreeviewSelect>> for that, so update the drawer here.
        self.root.on_select()
        if focus := self.tree.focus():  # keep the row being worked on in view, as sorting does
            if focus not in self._hidden:
                self.tree.see(focus)

    def _on_sort(self, column: str) -> None:
        self._rows.toggle_sort(column)
        for name, heading in self._headings.items():
            arrow = ""
            if self._rows.sort is not None and self._rows.sort[0] == name:
                # ▼ for the first click (names A to Z, the most hits and the worst verdict on top), ▲ reversed.
                arrow = "  ▲" if self._rows.sort[1] else "  ▼"
            self.tree.heading(name, text=heading + arrow)
        self._reorder()
        if focus := self.tree.focus():
            self.tree.see(focus)

    def _reorder(self) -> None:
        """Lay out the rows on show again, after the filter or the sort changed."""
        self._set_hover(None)  # a different row is under the mouse now; the next move finds it
        every, shown = self._rows.all(), self._rows.shown()
        if every:
            self.tree.detach(*every)
        for iid in shown:  # reattached one by one, in order
            self.tree.move(iid, "", tk.END)
        self._hidden = set(every) - set(shown)
        self._show_selection()  # a row the filter hid comes back still selected
        self._update_empty_state()

    def delete_rows(self, iids: list[str]) -> None:
        if iids:
            self.tree.delete(*iids)  # detached rows too
        self._rows.remove(iids)
        self._hidden.difference_update(iids)
        for iid in iids:
            self._row_tag.pop(iid, None)
        if self._hover in iids:
            self._hover = None
        self._selected.difference_update(iids)
        self._update_empty_state()

    def delete_all(self) -> None:
        self.delete_rows(self._rows.all())

    def _update_empty_state(self) -> None:
        # Counted, not get_children(), and only redrawn on a change: this runs for every row added.
        if len(self._rows) > len(self._hidden):
            message = None
        else:
            message = _EMPTY_FILTERED if len(self._rows) else _EMPTY
        if message == self._empty_message:
            return
        self._empty_message = message
        if message is None:
            self.empty_label.place_forget()
        else:
            self.empty_label.configure(text=message)
            self.empty_label.place(relx=0.5, rely=0.45, anchor=tk.CENTER)

    def selected_iids(self) -> list[str]:
        return list(self.tree.selection())

    def set_counts(self, counts: Counter[ThreatLevel]) -> None:
        for value, (chip, caption) in self._chips.items():
            count = counts.get(ThreatLevel(value), 0) if value else len(self._rows)
            chip.configure(text=f"{caption}  {count}")

    # -- details drawer ------------------------------------------------------

    def _on_details_resize(self, event: tk.Event) -> None:
        """Fit as many columns of fields as the width allows, and wrap their text to the column."""
        room = event.width - 28 - _IDENTITY_WIDTH - 24  # the drawer's padding, then the left column and its gap
        columns = max(1, min(4, room // _FIELD_WIDTH))
        self._field_wrap = max(100, room // columns - 20)
        if columns != self._field_columns:
            self._field_columns = columns
            self.show_details(*self._shown_details, force=True)
        else:
            for label in self._value_labels:
                label.configure(wraplength=self._field_wrap)

    def _show_details_scrollbar(self) -> None:
        """A scrollbar whenever the details don't fit, not only under the mouse: without one, text cut off
        at the bottom looks like the end."""
        overflows = self.details.winfo_height() > self.details.container.winfo_height()
        if overflows != bool(self.details.vscroll.winfo_manager()):
            if overflows:
                self.details.show_scrollbars()
            else:
                self.details.hide_scrollbars()

    def show_details(self, row: Row | None, selected: int, *, force: bool = False) -> None:
        """Show one row's details, or how many are selected. Called for every result during a scan, so
        unchanged details are left alone: rebuilding them would reset the scroll position."""
        self._shown_details = (row, selected)
        content = (row and (row.iid, row.status, row.result), selected)
        if content == self._details_content and not force:
            return
        self._details_content = content
        for child in self.details.winfo_children():
            child.destroy()
        self.details.yview_moveto(0)
        self._value_labels = []
        if row is None:
            text = f"{selected} items selected" if selected > 1 else "Select an item to see its details"
            ttk.Label(self.details, text=text, style="Muted.TLabel").pack(anchor=tk.W, pady=(4, 0))
        else:
            self._fill_details(row)
        # ScrolledFrame binds the mouse wheel when the pointer comes in, to the widgets there then: bind
        # the new ones too, or the wheel stops working until the pointer leaves and comes back.
        self.details.enable_scrolling()

    def _fill_details(self, row: Row) -> None:
        body = ttk.Frame(self.details)
        body.pack(fill=tk.X)
        body.columnconfigure(0, minsize=_IDENTITY_WIDTH)
        for column in range(1, self._field_columns + 1):
            body.columnconfigure(column, weight=1, uniform="fields")

        fields = self._fields(row)
        identity = ttk.Frame(body)
        # The gap after this column belongs to it, so the field columns are all alike and as wide as their
        # text wraps (a gap on the first of them made its text overflow into the next).
        rows = max(1, -(-len(fields) // self._field_columns))
        identity.grid(row=0, column=0, rowspan=rows, sticky=tk.NW, padx=(0, 24))
        is_hash = row.kind is ScanTargetKind.HASH
        title = f"{hash_type(row.target.value)} hash" if is_hash else row.name
        ttk.Label(identity, text=title, font=self.bold_font, wraplength=_IDENTITY_WIDTH).pack(anchor=tk.W)
        if row.file_hash:
            ttk.Label(
                identity, text=row.file_hash, font=self.mono_font, style="Muted.TLabel", wraplength=_IDENTITY_WIDTH
            ).pack(anchor=tk.W, pady=(2, 0))
        links = ttk.Frame(identity)
        links.pack(anchor=tk.W, pady=(8, 0))
        if row.link is not None:
            ttk.Button(
                links, text="Open in VirusTotal ↗", command=self.root.on_open_link, bootstyle="link", padding=0
            ).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Button(links, text="Copy", command=self.root.on_copy, bootstyle="link", padding=0).pack(side=tk.LEFT)

        for index, (caption, value) in enumerate(fields):
            cell = ttk.Frame(body)
            row_index, column = divmod(index, self._field_columns)
            cell.grid(row=row_index, column=column + 1, sticky=tk.NW, padx=(0, 20), pady=(0, 8))
            ttk.Label(cell, text=caption, style="Muted.TLabel").pack(anchor=tk.W)
            value_label = ttk.Label(cell, text=value, wraplength=self._field_wrap)
            value_label.pack(anchor=tk.W)
            self._value_labels.append(value_label)

    @staticmethod
    def _fields(row: Row) -> list[tuple[str, str]]:
        fields = [("Verdict", row.status)]
        if row.result is not None:
            if row.result.reason:
                fields.append(("Why", row.result.reason))
            if row.result.status is ResultStatus.OK:
                r = row.result
                breakdown = (
                    f"{r.malicious} malicious · {r.suspicious} suspicious\n"
                    f"{r.harmless} harmless · {r.undetected} undetected"
                )
                fields.append(("Detections", breakdown))
            fields += [(detail_label(key), value) for key, value in row.result.details.items()]
            if row.result.status is ResultStatus.ERROR:
                fields.append(("Error", row.result.message))
        if row.kind is ScanTargetKind.FILE:
            fields.append(("Location", str(Path(row.target.value).parent)))
        return fields

    # -- bottom bar and busy state -------------------------------------------

    def set_progress(self, done: int, total: int) -> None:
        if total <= 0:
            self.progress.pack_forget()
            return
        if not self.progress.winfo_manager():
            self.progress.pack(side=tk.LEFT, padx=(0, 10), before=self.status_label)
        self.progress.configure(maximum=total, value=min(done, total))

    def set_busy(self, busy: bool) -> None:
        state = tk.DISABLED if busy else tk.NORMAL
        for widget in (self.entry, *self.source_buttons, self.clear_btn, self.report_btn, self.settings_btn):
            widget.configure(state=state)
        self.scan_btn.configure(text="Cancel" if busy else "Scan", state=tk.NORMAL)

    def set_cancelling(self) -> None:
        self.scan_btn.configure(state=tk.DISABLED)

    def set_upload_button(self, visible: bool, enabled: bool) -> None:
        if visible and not self.upload_btn.winfo_manager():
            self.upload_btn.pack(side=tk.RIGHT, padx=(0, 8), before=self.clear_btn)
        elif not visible:
            self.upload_btn.pack_forget()
        self.upload_btn.configure(state=tk.NORMAL if enabled else tk.DISABLED)
