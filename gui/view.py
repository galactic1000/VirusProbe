"""Widgets for the main window. Event handling lives in app.py."""

from pathlib import Path
lazy import math
lazy import tkinter as tk
lazy from collections import Counter
lazy from collections.abc import Callable, Iterable
lazy from tkinter import font as tkfont
lazy from typing import Any

from tkinterdnd2 import DND_FILES  # not lazy: loading it gives widgets drop_target_register
lazy import ttkbootstrap as ttk
lazy from ttkbootstrap.utils import scale_size, windowing_system
lazy from ttkbootstrap.widgets.scrolled import ScrolledFrame

from common import ThreatLevel
lazy from common import ResultStatus, ScanTargetKind, detail_label
lazy from common.targets import hash_type

lazy from .app import VirusProbeGUI
lazy from .popup import MenuItem, PopupMenu
lazy from .state import Row, TableRows, search_text, sort_keys
lazy from .style import READABLE, contrast, link_button, mix, readable

ASSETS = Path(__file__).resolve().parent / "assets"
_ALL = ""  # the filter that shows every row
_FILTERS = (  # value, caption, colour
    (_ALL, "All", "neutral"),  # colours set in refresh_theme, as are the verdicts'
    (str(ThreatLevel.MALICIOUS), "Malicious", "danger"),
    (str(ThreatLevel.SUSPICIOUS), "Suspicious", "warning"),
    (str(ThreatLevel.CLEAN), "Clean", "success"),
    (str(ThreatLevel.NOT_FOUND), "Not found", "info"),
    (str(ThreatLevel.ERROR), "Errors", "secondary"),
)
_SUSPICIOUS_ORANGE = "#e8651a"  # a red-orange, one step below Malicious; the theme's reads as amber
_MALICIOUS_RED_LIGHT = "#b01e1e"  # plain red: Bootstrap's leans pink
_MALICIOUS_RED_DARK = "#e35151"
_SUSPICIOUS_TINT = "#f07d1a"  # for the faintly tinted rows
_NOT_FOUND_GREY = 0.6  # how far Not found's blue is greyed, so it doesn't stand out
_SELECTED_TINT_DARK = 0.24  # extra tint on a selected row
_SELECTED_TINT_LIGHT = 0.44  # pale tints on white need more to look selected

_ROW_TAG = frozendict({
    ThreatLevel.MALICIOUS: "danger",
    ThreatLevel.SUSPICIOUS: "suspicious",
    ThreatLevel.CLEAN: "clean",
    ThreatLevel.NOT_FOUND: "not-found",
    ThreatLevel.ERROR: "error",
})
_PLACEHOLDER = "Search by name, path, or hash"
_EMPTY = "Drop files here, or use Add items to paste hashes, URLs, domains, and IPs"
_NO_KEY = "First, add your VirusTotal API key; a free one works.\nClick here to set it up."
_EMPTY_FILTERED = "Nothing here with this verdict. Choose All to see every item."
_NO_MATCH = "Nothing matches the search."
# Sizes at 100% display scaling (see _px).
_IDENTITY_WIDTH = 260  # the drawer's left column
_FIELD_WIDTH = 170  # the narrowest a column of fields gets


def _row_height(line: int) -> int:
    """A table row's height for a font's line height."""
    return int(line * 1.9)


def _replace_states(style: ttk.Style, name: str, option: str, dropping: str, *added: tuple[str, ...]) -> None:
    """Change part of a style's state map: drop the entries for one state, keep the rest, add `added`."""
    entries = style.map(name).get(option, [])
    kept = [(*state, value) for *state, value in entries if dropping not in state]
    style.map(name, **{option: [*kept, *added]})


def _quiet_link(parent: tk.Misc, command: Callable[[], object], **options: Any) -> ttk.Label:
    """Muted text that runs `command` when clicked; full-strength and underlined on hover."""
    label = ttk.Label(parent, cursor="hand2", style="Muted.TLabel", **options)
    label.bind("<Button-1>", lambda _e: command())
    label.bind("<Enter>", lambda _e: label.configure(style="Hover.TLabel"))
    label.bind("<Leave>", lambda _e: label.configure(style="Muted.TLabel"))
    return label


class MainWindow:
    def __init__(self, root: VirusProbeGUI) -> None:
        self.root = root
        base = tkfont.nametofont("TkDefaultFont")
        self.bold_font = base.copy()
        self.bold_font.configure(weight="bold")
        self.title_font = self.bold_font.copy()  # the details' title, above their bold field labels
        self.title_font.configure(size=base.actual("size") + 2)
        self.mono_font = tkfont.nametofont("TkFixedFont")
        self.underline_font = base.copy()
        self.underline_font.configure(underline=True)

        self.search_var = tk.StringVar()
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
        self._identity_width = self._px(_IDENTITY_WIDTH)
        self._field_width = self._px(_FIELD_WIDTH)
        self._field_wrap = self._field_width
        self._value_labels: list[ttk.Label] = []
        self._empty_message: str | None = None  # what the empty table says; None while it has rows
        self._has_key = True

        # Styles first: ttkbootstrap ignores a style name that doesn't exist yet.
        self._configure_layout()
        self._configure_styles()
        outer = ttk.Frame(root)
        outer.pack(fill=tk.BOTH, expand=True)
        self._build_search_bar(outer)
        self._build_filters(outer)
        # Packed before the table, so they keep their space when the window shrinks.
        self._build_bottom_bar(outer)
        ttk.Separator(outer).pack(side=tk.BOTTOM, fill=tk.X)
        # The table and the details drawer, split by a draggable bar; the table takes any extra room.
        self.panes = ttk.Panedwindow(outer, orient=tk.VERTICAL)
        self.panes.pack(fill=tk.BOTH, expand=True)
        self._build_results(self.panes)
        self._build_details(self.panes)
        for event in ("<B1-Motion>", "<ButtonRelease-1>", "<Configure>"):  # dragged, or the window resized
            self.panes.bind(event, lambda _e: self.root.after_idle(self._keep_panes_visible), "+")
        self.menu = PopupMenu(root)  # drawn in the app's theme; tk.Menu is a native Windows menu
        self._set_tab_order()
        for widget in (outer, self.tree, self.empty_label):
            widget.drop_target_register(DND_FILES)
            widget.dnd_bind("<<Drop>>", root.on_drop)
        ttk.Style().on_theme_change(lambda _style: self.refresh_theme())  # now, and after every theme switch
        self.search_entry.focus_set()

    # -- layout --------------------------------------------------------------

    def _px(self, size: int | tuple[int, ...]) -> int | list[int]:
        """A size, or sizes, at 100% display scaling, in pixels for the actual display."""
        return scale_size(self.root, size)

    def _build_search_bar(self, parent: tk.Misc) -> None:
        bar = ttk.Frame(parent, padding=self._px((14, 12, 14, 8)))
        bar.pack(fill=tk.X)
        self.settings_btn = ttk.Button(
            bar, text="Settings", icon="gear", command=self.root.on_settings, style="Flat.TButton"
        )
        self.settings_btn.pack(side=tk.RIGHT, padx=self._px((6, 0)))
        self.scan_btn = ttk.Button(bar, text="Scan", width=9, command=self.root.on_scan, bootstyle="primary")
        self.scan_btn.pack(side=tk.RIGHT, padx=self._px((8, 0)), fill=tk.Y)
        self.search_entry = ttk.Entry(bar, textvariable=self.search_var, style="Search.TEntry")
        self.search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=self._px(4))
        self.search_btn = ttk.Button(
            self.search_entry, icon="search", command=self.search, style="Field.Flat.TButton", takefocus=False,
            cursor="hand2",
        )
        self.search_btn.place(relx=1.0, x=-self._px(2), rely=0.5, anchor=tk.E)
        for key in ("<Return>", "<KP_Enter>"):
            self.search_entry.bind(key, lambda _e: self.search())
        self.search_entry.bind("<Escape>", lambda _e: self.search_var.set(""))
        self.placeholder = ttk.Label(self.search_entry, text=_PLACEHOLDER, style="Placeholder.TLabel", cursor="xterm")
        self.placeholder.bind("<Button-1>", lambda _e: self.search_entry.focus_set())
        self.search_var.trace_add("write", lambda *_: self._on_search_typed())
        self._on_search_typed()

    def _build_filters(self, parent: tk.Misc) -> None:
        row = ttk.Frame(parent, padding=self._px((14, 0, 14, 10)))
        row.pack(fill=tk.X)
        # Packed first, so a narrow window squeezes the filters, not these.
        self.source_buttons = []
        for text, icon, command in (  # packed from the right
            ("Folder", "folder-plus", self.root.on_add_folder),
            ("Files", "file-earmark-plus", self.root.on_add_files),
            ("Add items", "clipboard-plus", self.root.on_add_items),
        ):
            button = ttk.Button(row, text=text, icon=icon, command=command, bootstyle="neutral-outline")
            button.pack(side=tk.RIGHT, padx=self._px((6, 0)))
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
            chip.pack(side=tk.LEFT, padx=self._px((0, 6)))
            self._chips[value] = (chip, caption)
            if value == _ALL:  # a line sets All apart from the verdicts
                divider = ttk.Separator(row, orient=tk.VERTICAL)
                divider.pack(side=tk.LEFT, fill=tk.Y, padx=self._px((4, 10)), pady=self._px(4))

    def _build_results(self, parent: tk.Misc) -> None:
        table = ttk.Frame(parent, padding=self._px((14, 0, 14, 8)))
        self.panes.add(table, weight=1)
        columns = {"item": ("Item", 420), "type": ("Type", 90), "hits": ("Hits", 80), "verdict": ("Verdict", 130)}
        self.tree = ttk.Treeview(table, columns=list(columns), show="headings", selectmode="extended")
        self._headings = {name: heading for name, (heading, _width) in columns.items()}
        for name, (heading, width) in columns.items():
            self.tree.heading(name, text=heading, anchor=tk.W, command=lambda name=name: self._on_sort(name))
            self.tree.column(name, width=self._px(width), minwidth=self._px(60), stretch=name == "item", anchor=tk.W)
        self.tree.bind("<ButtonPress-1>", self._on_tree_press, add=True)
        self.tree.bind("<ButtonRelease-1>", self._on_tree_release, add=True)
        self.tree.bind("<Motion>", lambda e: self._update_hover(e.x, e.y), add=True)
        for wheel in ("<MouseWheel>", "<Button-4>", "<Button-5>"):  # Tk 8.6 on Linux sends the wheel as buttons 4 and 5
            self.tree.bind(wheel, lambda _e: self.tree.after_idle(self._hover_at_pointer), add=True)
        self.tree.bind("<Leave>", lambda _e: self._set_hover(None), add=True)
        scrollbar = ttk.Scrollbar(table, orient=tk.VERTICAL, command=self.tree.yview, bootstyle="round")
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.LEFT, fill=tk.Y)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._show_selection())
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.root.on_select(), add=True)
        self.tree.bind("<Delete>", lambda _e: self.root.on_remove_selected())
        self.tree.bind("<Double-1>", self._on_double_click)
        for key in ("<Menu>", "<Shift-F10>"):  # the Menu key, and the usual shortcut for it
            self.tree.bind(key, lambda _e: self._popup_menu_from_keyboard())
        self.tree.bind("<<Copy>>", lambda _e: self.root.on_copy())  # Ctrl+C, or Cmd+C on a Mac
        self.tree.bind("<Button-3>", self._popup_menu)
        if windowing_system(self.tree) == "aqua":
            self.tree.bind("<Button-2>", self._popup_menu)  # right click on some Mac mice; elsewhere the middle button
            self.tree.bind("<BackSpace>", lambda _e: self.root.on_remove_selected())  # the key labelled delete

        self.empty_label = ttk.Label(self.tree, style="Empty.TLabel", justify=tk.CENTER)
        self.empty_label.bind("<Button-1>", self._on_empty_click)
        self._update_empty_state()

    def _set_tab_order(self) -> None:
        """Tab in the order things appear, not the order they were created in."""
        for widget in (
            self.scan_btn, self.settings_btn, *self.source_buttons,
            self.bottom_bar, self.upload_btn, self.clear_btn, self.report_btn,
        ):
            widget.lift()

    def _keep_panes_visible(self) -> None:
        """Don't let the split hide either side: keep the headings, three table rows and three drawer lines."""
        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        table_min = 4 * _row_height(line)
        details_min = 3 * line + self._px(14)  # and the drawer's padding
        height = self.panes.winfo_height()
        if height <= 1:  # not laid out yet
            return
        position = self.panes.sashpos(0)
        kept = max(table_min, min(position, height - details_min))
        if kept != position:
            self.panes.sashpos(0, kept)

    def _build_details(self, parent: tk.Misc) -> None:
        height = round(self.bold_font.metrics("linespace") * 8.5)
        self.details = ScrolledFrame(parent, height=height, padding=self._px((14, 10, 14, 4)))
        self.panes.add(self.details.container, weight=0)  # the ScrolledFrame sits inside its container
        self.details.bind("<Configure>", self._on_details_resize)
        self.details.bind("<Configure>", lambda _e: self._show_details_scrollbar(), "+")
        self.details.container.bind("<Configure>", lambda _e: self._show_details_scrollbar(), "+")
        self.details.hide_scrollbars()
        self.show_details(None, 0)

    def _build_bottom_bar(self, parent: tk.Misc) -> None:
        bar = ttk.Frame(parent, padding=self._px((14, 8, 14, 10)))
        bar.pack(side=tk.BOTTOM, fill=tk.X)
        self.bottom_bar = bar
        self.progress = ttk.Progressbar(bar, length=self._px(150), mode="determinate", bootstyle="info")
        self.report_btn = ttk.Button(
            bar, text="Save report", icon="download", command=self.root.on_report, bootstyle="neutral-outline"
        )
        self.report_btn.pack(side=tk.RIGHT)
        self.upload_btn = ttk.Button(
            bar, text="Upload", icon="upload", command=self.root.on_upload, bootstyle="neutral-outline"
        )
        self.clear_btn = ttk.Button(
            bar, text="Clear list", icon="trash3", command=self.root.on_clear, bootstyle="neutral-outline"
        )
        self.clear_btn.pack(side=tk.RIGHT, padx=self._px((0, 8)))
        header = _quiet_link(bar, self.root.on_settings, textvariable=self.header_var)
        header.pack(side=tk.RIGHT, padx=self._px((10, 16)))
        # Packed last: it takes the space left and wraps there.
        self.status_label = ttk.Label(bar, textvariable=self.status_var, style="Muted.TLabel")
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.status_label.bind(
            "<Configure>", lambda e: self.status_label.configure(wraplength=max(e.width, self._px(100)))
        )

    # Tk hands a stretching column back what a drag takes, so the last column stretches mid-drag.
    def _on_tree_press(self, event: tk.Event) -> None:
        if self.tree.identify_region(event.x, event.y) == "separator":
            self._set_stretching(self.tree["columns"][-1])

    def _on_tree_release(self, _event: tk.Event) -> None:
        self.tree.after_idle(self._set_stretching, "item")

    def _set_stretching(self, stretching: str) -> None:
        for name in self.tree["columns"]:
            self.tree.column(name, stretch=name == stretching)

    # Tk can't colour selected or hovered rows by tag, so "-selected" and "-hover" tags do it.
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
        changed = selected ^ self._selected
        self._selected = selected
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
        """Open the row's page; not for a heading or the space below the rows."""
        if self.tree.identify_region(event.x, event.y) in ("cell", "tree") and self.tree.identify_row(event.y):
            self.root.on_open_link()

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
        if self.root.can_upload_selection():
            items.append(("Upload for analysis", self.root.on_upload))
        if not self.root.busy:  # rows can't be removed during a scan
            items += [None, ("Remove", self.root.on_remove_selected)]
        self.menu.show(items, x_root, y_root)

    # -- theme ---------------------------------------------------------------

    def _configure_layout(self) -> None:
        """Sizes and borders: set once, as theme switches keep them."""
        style = ttk.Style()
        style.configure("Treeview", rowheight=_row_height(tkfont.nametofont("TkDefaultFont").metrics("linespace")))
        style.configure("Treeview.Heading", relief=tk.RAISED, borderwidth=1)  # its edges are coloured below
        # ttkbootstrap's 2 px sash is too thin to grab.
        style.configure("Sash", sashthickness=self._px(6), gripcount=0)

    def _configure_styles(self) -> str:
        """Set the theme-dependent styles; returns the table's background."""
        style = ttk.Style()
        colors = style.colors
        muted = readable(mix(colors.fg, colors.bg, 0.4), colors.bg, colors.fg)
        field = style.lookup("Treeview", "background") or colors.inputbg
        style.configure("Muted.TLabel", foreground=muted)
        # Clickable text underlines on hover, muted (_quiet_link) or blue (link_button).
        style.configure("Hover.TLabel", font=self.underline_font)
        # Flat buttons of our own: ttkbootstrap's links turn a pale cyan on hover, hard to read on white.
        style.configure(
            "Flat.TButton", foreground=colors.fg, background=colors.bg, relief=tk.FLAT, focuscolor=colors.fg
        )
        # Icons take these colours too, but only from their own style, so the magnifier's repeats them.
        flat_colours = [
            ("disabled", style.lookup("TButton", "foreground", ["disabled"])),
            ("hover", "!disabled", colors.primary),
        ]
        style.map("Flat.TButton", foreground=flat_colours, background=[])
        style.configure("Hyperlink.Flat.TButton", foreground=colors.primary, focuscolor=colors.primary, padding=0)
        style.map("Hyperlink.Flat.TButton", font=[("hover", "!disabled", self.underline_font)])
        style.configure("Error.TLabel", foreground=readable(colors.danger, colors.bg, colors.fg))  # dim on dark
        style.configure("Placeholder.TLabel", foreground=muted, background=colors.inputbg)
        # The magnifier sits inside the search box: keep text clear of it.
        style.configure("Search.TEntry", padding=self._px((6, 6, 34, 6)))
        style.configure("Field.Flat.TButton", background=colors.inputbg, padding=self._px((6, 2)))
        style.map("Field.Flat.TButton", foreground=flat_colours)
        style.configure("Empty.TLabel", background=field, foreground=muted)
        # A faint line between headings marks the columns; the theme draws none.
        heading = style.lookup("Treeview.Heading", "background") or colors.bg
        line = mix(heading, colors.fg, 0.16)
        style.configure("Treeview.Heading", lightcolor=heading, darkcolor=line, bordercolor=heading)
        # A subtle grey: the theme's selection drowns coloured text, and blue reads as Not found.
        selected = mix(field, colors.fg, 0.16)
        # Rows show selection with tags (see _tags), so drop the table's own selection colours.
        for option in ("background", "foreground"):
            _replace_states(style, "Treeview", option, "selected")
        self._selection_colour = selected
        # The hovered item in the right-click menu looks like a selected table row.
        style.configure("PopupActive.TLabel", background=selected, foreground=colors.fg)
        return field

    def refresh_theme(self) -> None:
        """(Re)apply colours that come from the current light or dark theme."""
        field = self._configure_styles()
        style = ttk.Style()
        colors = style.colors
        dark = style.theme.mode == "dark"
        # Tints strong enough to keep their hue on white and grey.
        red = _MALICIOUS_RED_DARK if dark else _MALICIOUS_RED_LIGHT
        tints = {
            "danger": (red, 0.32 if dark else 0.38),
            "suspicious": (_SUSPICIOUS_TINT, 0.34 if dark else 0.32),
        }
        grey = mix(colors.fg, colors.bg, 0.4)
        # A quiet blue-grey; cyan was the loudest text in the table.
        not_found = mix(colors.info, grey, _NOT_FOUND_GREY)
        hover = mix(field, colors.fg, 0.06)
        selected = self._selection_colour
        # Readable on the hover grey, the darker of the two backgrounds.
        texts = {
            "clean": readable(colors.success, hover, colors.fg),
            "not-found": readable(not_found, hover, colors.fg),
            "error": readable(grey, hover, colors.fg),
        }
        self.tree.tag_configure("hover", background=hover)
        self.tree.tag_configure("selected", background=selected)
        for tag, (colour, strength) in tints.items():
            self.tree.tag_configure(tag, background=mix(field, colour, strength))
            self.tree.tag_configure(f"{tag}-hover", background=mix(field, colour, strength + 0.08))
            chosen = mix(field, colour, strength + (_SELECTED_TINT_DARK if dark else _SELECTED_TINT_LIGHT))
            text = colors.fg if contrast(colors.fg, chosen) >= READABLE else colors.bg
            self.tree.tag_configure(f"{tag}-selected", background=chosen, foreground=text)
        for tag, colour in texts.items():
            self.tree.tag_configure(tag, foreground=colour)
            self.tree.tag_configure(f"{tag}-hover", foreground=colour, background=hover)
            on_selected = readable(mix(colour, colors.fg, 0.35), selected, colors.fg)
            self.tree.tag_configure(f"{tag}-selected", foreground=on_selected, background=selected)
        # The filters in their verdict colours, readable on the window.
        filters = {
            ThreatLevel.MALICIOUS: red,
            ThreatLevel.SUSPICIOUS: _SUSPICIOUS_ORANGE,
            ThreatLevel.CLEAN: colors.success,
            ThreatLevel.NOT_FOUND: not_found,
            ThreatLevel.ERROR: grey,
        }
        outlines = {str(level): readable(colour, colors.bg, colors.fg) for level, colour in filters.items()}
        for value, colour in outlines.items():
            self._chips[value][0].configure(bootstyle=f"{colour}-outline-toolbutton")
        # All is in the text colour, filled light grey when chosen: Bootstrap's neutral looks disabled.
        all_style = self._chips[_ALL][0].cget("style")
        style.configure(all_style, foreground=colors.fg, bordercolor=colors.fg)
        fill = mix(colors.bg, colors.fg, 0.2 if dark else 0.14)
        chosen = {"background": fill, "lightcolor": fill, "darkcolor": fill, "bordercolor": colors.fg}
        for option, colour in chosen.items():
            _replace_states(style, all_style, option, "selected", ("selected", "!disabled", colour))
        # Hover: a faint wash of the filter's colour, short of All's chosen fill.
        washes = {value: (colour, 0.16 if dark else 0.1) for value, colour in outlines.items()}
        washes[_ALL] = (colors.fg, 0.07 if dark else 0.05)
        for value, (colour, strength) in washes.items():
            chip_style = self._chips[value][0].cget("style")
            wash = mix(colors.bg, colour, strength)
            for option in ("background", "lightcolor", "darkcolor"):
                _replace_states(style, chip_style, option, "hover", ("hover", "!selected", "!disabled", wash))
        # The sash, a shade off the window so it can be seen.
        style.configure("Vertical.TPanedwindow", background=mix(colors.bg, colors.fg, 0.14))

    # -- search --------------------------------------------------------------

    def _on_search_typed(self) -> None:
        if self.search_var.get():
            self.placeholder.place_forget()
        else:
            self.placeholder.place(x=self._px(6), rely=0.5, anchor=tk.W)
            if self._rows.query:  # cleared: show everything again without waiting for Enter
                self.search()

    def search(self) -> None:
        self._rows.query = self.search_var.get().strip().casefold()
        self._refilter()

    # -- table and filters ---------------------------------------------------

    def show_rows(self, rows: Iterable[Row]) -> None:
        """show_row for many rows, laying out a sorted table once at the end rather than per row."""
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
            self.tree.insert("", tk.END, iid=row.iid, values=values, tags=tags)
        self._rows.update(row.iid, level, sort_keys(row), search_text(row))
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
        if value == current and value != _ALL:  # the filter on already: a second click turns it off
            value = _ALL
            self.filter_var.set(value)
        self._rows.level = ThreatLevel(value) if value else None
        self._refilter()

    def _refilter(self) -> None:
        """Show the rows that the verdict filter and the search let through."""
        self._reorder()
        # Hidden rows leave selection() but Tk sends no <<TreeviewSelect>>, so update the drawer here.
        self.root.on_select()
        if (focus := self.tree.focus()) and focus not in self._hidden:
            self.tree.see(focus)

    def _on_sort(self, column: str) -> None:
        self._rows.toggle_sort(column)
        for name, heading in self._headings.items():
            arrow = ""
            if self._rows.sort is not None and self._rows.sort[0] == name:
                # ▼ on the first click (A to Z, most hits, worst verdict first), ▲ reversed.
                arrow = "  ▲" if self._rows.sort[1] else "  ▼"
            self.tree.heading(name, text=heading + arrow)
        self._reorder()
        if focus := self.tree.focus():
            self.tree.see(focus)

    def _reorder(self) -> None:
        """Lay out the rows on show again, after the filter or the sort changed."""
        self._set_hover(None)
        every, shown = self._rows.all(), self._rows.shown()
        if every:
            self.tree.detach(*every)
        for iid in shown:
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
        # Counted, not get_children(), and redrawn only on a change: this runs for every row added.
        if len(self._rows) > len(self._hidden):
            message = None
        elif len(self._rows):
            message = _NO_MATCH if self._rows.query else _EMPTY_FILTERED
        elif self._has_key:
            message = _EMPTY
        else:
            message = _NO_KEY
        if message == self._empty_message:
            return
        self._empty_message = message
        if message is None:
            self.empty_label.place_forget()
        else:
            self.empty_label.configure(text=message, cursor="hand2" if message == _NO_KEY else "")
            self.empty_label.place(relx=0.5, rely=0.45, anchor=tk.CENTER)

    def _on_empty_click(self, _event: tk.Event) -> None:
        if self._empty_message == _NO_KEY:
            self.root.on_setup()

    def set_has_key(self, has_key: bool) -> None:
        self._has_key = has_key
        self._update_empty_state()

    def selected_iids(self) -> list[str]:
        return list(self.tree.selection())

    def set_counts(self, counts: Counter[ThreatLevel]) -> None:
        for value, (chip, caption) in self._chips.items():
            count = counts.get(ThreatLevel(value), 0) if value else len(self._rows)
            chip.configure(text=f"{caption}  {count}")

    # -- details drawer ------------------------------------------------------

    def _on_details_resize(self, event: tk.Event) -> None:
        """Fit as many columns of fields as the width allows, and wrap their text to the column."""
        # The drawer's padding, then the left column and its gap; then each column's gap.
        room = event.width - self._px(28) - self._identity_width - self._px(24)
        columns = max(1, min(4, room // self._field_width))
        self._field_wrap = max(self._px(100), room // columns - self._px(20))
        if columns != self._field_columns:
            self._field_columns = columns
            self.show_details(*self._shown_details, force=True)
        else:
            for label in self._value_labels:
                label.configure(wraplength=self._field_wrap)

    def _show_details_scrollbar(self) -> None:
        """Show the scrollbar whenever the details overflow, not only on hover."""
        overflows = self.details.winfo_height() > self.details.container.winfo_height()
        if overflows != bool(self.details.vbar.winfo_manager()):
            if overflows:
                self.details.show_scrollbars()
            else:
                self.details.hide_scrollbars()

    def show_details(self, row: Row | None, selected: int, *, force: bool = False) -> None:
        """Show one row's details, or how many are selected; unchanged ones aren't rebuilt, keeping the scroll."""
        self._shown_details = (row, selected)
        shown = (row.iid, row.status, row.result) if row is not None else None
        content = (shown, selected)
        if content == self._details_content and not force:
            return
        self._details_content = content
        for child in self.details.winfo_children():
            child.destroy()
        self.details.yview_moveto(0)
        self._value_labels = []
        if row is None:
            text = f"{selected} items selected" if selected > 1 else "Select an item to see its details"
            ttk.Label(self.details, text=text, style="Muted.TLabel").pack(anchor=tk.W, pady=self._px((4, 0)))
        else:
            self._fill_details(row)
        # ScrolledFrame binds the wheel only to the widgets there when the pointer came in.
        self.details.enable_scrolling()

    def _fill_details(self, row: Row) -> None:
        body = ttk.Frame(self.details)
        body.pack(fill=tk.X)
        body.columnconfigure(0, minsize=self._identity_width)
        for column in range(1, self._field_columns + 1):
            body.columnconfigure(column, weight=1, uniform="fields")

        fields = self._fields(row)
        identity = ttk.Frame(body)
        rows = math.ceil(len(fields) / self._field_columns)  # fields always has the verdict
        identity.grid(row=0, column=0, rowspan=rows, sticky=tk.NW, padx=self._px((0, 24)))
        is_hash = row.kind is ScanTargetKind.HASH
        title = f"{hash_type(row.target.value)} hash" if is_hash else row.name
        ttk.Label(identity, text=title, font=self.title_font, wraplength=self._identity_width).pack(anchor=tk.W)
        if row.file_hash:
            ttk.Label(
                identity, text=row.file_hash, font=self.mono_font, style="Muted.TLabel", wraplength=self._identity_width
            ).pack(anchor=tk.W, pady=self._px((2, 0)))
        links = ttk.Frame(identity)
        links.pack(anchor=tk.W, pady=self._px((8, 0)))
        if row.link is not None:
            open_link = link_button(links, "Open in VirusTotal ↗", self.root.on_open_link)
            open_link.pack(side=tk.LEFT, padx=self._px((0, 14)))
        _quiet_link(links, self.root.on_copy, text=f"Copy {row.copy_what}").pack(side=tk.LEFT)

        for index, (caption, value) in enumerate(fields):
            cell = ttk.Frame(body)
            row_index, column = divmod(index, self._field_columns)
            cell.grid(row=row_index, column=column + 1, sticky=tk.NW, padx=self._px((0, 20)), pady=self._px((0, 8)))
            ttk.Label(cell, text=caption, font=self.bold_font, style="Muted.TLabel").pack(anchor=tk.W)
            value_label = ttk.Label(cell, text=value, wraplength=self._field_wrap)
            value_label.pack(anchor=tk.W)
            self._value_labels.append(value_label)

    @staticmethod
    def _fields(row: Row) -> list[tuple[str, str]]:
        fields = [("Verdict", row.status)]
        result = row.result
        if result is not None:
            if result.reason:
                fields.append(("Why", result.reason))
            if result.status is ResultStatus.OK:
                breakdown = (
                    f"{result.malicious} malicious · {result.suspicious} suspicious\n"
                    f"{result.harmless} harmless · {result.undetected} undetected"
                )
                fields.append(("Detections", breakdown))
            fields += [(detail_label(key), value) for key, value in result.details.items()]
            if result.status is ResultStatus.ERROR:
                fields.append(("Error", result.message))
        if row.kind is ScanTargetKind.FILE:
            fields.append(("Location", str(Path(row.target.value).parent)))
        return fields

    # -- bottom bar and busy state -------------------------------------------

    def set_progress(self, done: int, total: int) -> None:
        if total <= 0:
            self.progress.pack_forget()
            return
        if not self.progress.winfo_manager():
            self.progress.pack(side=tk.LEFT, padx=self._px((0, 10)), before=self.status_label)
        self.progress.configure(maximum=total, value=min(done, total))

    def set_busy(self, busy: bool) -> None:
        state = tk.DISABLED if busy else tk.NORMAL
        for widget in (*self.source_buttons, self.clear_btn, self.report_btn, self.settings_btn):  # search still works
            widget.configure(state=state)
        self.scan_btn.configure(text="Cancel" if busy else "Scan", state=tk.NORMAL)

    def set_cancelling(self) -> None:
        self.scan_btn.configure(state=tk.DISABLED)

    def set_upload_button(self, visible: bool, enabled: bool) -> None:
        if visible and not self.upload_btn.winfo_manager():
            self.upload_btn.pack(side=tk.RIGHT, padx=self._px((0, 8)), before=self.clear_btn)
        elif not visible:
            self.upload_btn.pack_forget()
        self.upload_btn.configure(state=tk.NORMAL if enabled else tk.DISABLED)
