"""The setup, Settings, and Add items dialogs."""

import tkinter as tk

import pytest

from common import TOOL_VERSION
from common.models import ScanTarget
from common.models import ScanTargetKind as K
from gui import dialogs
from gui.dialogs import AddItemsDialog, KeyField, SettingsDialog, SetupDialog, read_settings
from gui.model import Settings


@pytest.fixture
def dialog(tk_root):
    return lambda settings: SettingsDialog(tk_root, settings, lambda: "")


def test_parallel_lookups_follow_the_rate_while_at_the_default(dialog) -> None:
    box = dialog(Settings(requests_per_minute=4, workers=4))
    for typed, shown in (("", "4"), ("5", "5"), ("50", "50"), ("500", "500"), ("0", "4")):
        box._rpm.set(typed)
        assert box._workers.get() == shown


def test_parallel_lookups_set_by_hand_stay(dialog) -> None:
    box = dialog(Settings(requests_per_minute=4, workers=4))
    box._workers.set("10")
    box._rpm.set("500")
    assert box._workers.get() == "10"
    assert dialog(Settings(requests_per_minute=500, workers=20))._workers.get() == "20"


@pytest.fixture
def built(dialog):
    """The dialog with its window built (not shown), closed after the test."""
    boxes = []

    def build(settings):
        box = dialog(settings)
        box.build()
        boxes.append(box)
        return box

    yield build
    for box in boxes:
        box._toplevel.destroy()


def test_wait_for_results_only_matters_when_uploading(built) -> None:
    box = built(Settings(upload_mode="never"))
    assert all(widget.instate(["disabled"]) for widget in box._wait_row)
    for mode in ("manual", "auto"):
        box._upload_mode.set(mode)
        assert not any(widget.instate(["disabled"]) for widget in box._wait_row)
    box._upload_mode.set("never")
    assert all(widget.instate(["disabled"]) for widget in box._wait_row)


def test_error_line_takes_no_room_until_there_is_an_error(built) -> None:
    box = built(Settings())
    assert not box._error_label.grid_info()
    box._key.set("not a key")
    box._on_save()
    assert box._error_label.grid_info()
    assert "API key" in box._error.get()


# -- the Settings dialog's validation --------------------------------------------


def _read(current: Settings | None = None, **overrides) -> Settings:
    fields = {
        "api_key": "", "requests_per_minute": "4", "workers": "4", "upload_timeout_minutes": "20",
        "upload_mode": "never", "theme_label": "System",
    }
    return read_settings(current or Settings(), **{**fields, **overrides})


def test_read_settings() -> None:
    settings = _read(api_key=f" {'A' * 64} ", requests_per_minute="0", upload_mode="auto", theme_label="Dark")
    assert settings == Settings(api_key="A" * 64, requests_per_minute=0, upload_mode="auto", theme_mode="dark")
    assert _read().api_key is None
    # Saving keeps the answers Settings doesn't show.
    kept = _read(Settings(confirm_clear=False, open_report=True))
    assert kept.confirm_clear is False and kept.open_report is True


@pytest.mark.parametrize(("overrides", "message"), [
    ({"api_key": "short"}, "API key"),
    ({"requests_per_minute": "four"}, "Requests per minute must be a whole number"),
    ({"workers": "0"}, "Parallel lookups must be at least 1"),
    ({"upload_timeout_minutes": "-1"}, "Wait for results must be at least 0"),
])
def test_read_settings_rejects(overrides, message) -> None:
    with pytest.raises(ValueError, match=message):
        _read(upload_mode="manual", **overrides)


def test_a_grayed_out_wait_doesnt_block_saving() -> None:
    assert _read(upload_timeout_minutes="").upload_timeout_minutes == Settings().upload_timeout_minutes
    assert _read(upload_timeout_minutes="5").upload_timeout_minutes == 5


@pytest.fixture
def setup(tk_root):
    box = SetupDialog(tk_root)
    box.build()
    yield box
    box._toplevel.destroy()


def test_setup_starts_on_the_guide_and_moves_to_the_key(setup) -> None:
    assert setup._page == "guide" and not setup._key_page.winfo_manager()  # or Tab would go to it
    setup._primary.invoke()
    assert setup._page == "key" and not setup._guide.winfo_manager()
    setup._other.invoke()
    assert setup._page == "guide" and not setup._key_page.winfo_manager()


def test_setup_from_scan_starts_on_the_key(tk_root) -> None:
    box = SetupDialog(tk_root, key_page=True)
    box.build()
    try:
        assert box._page == "key"
        box._other.invoke()  # sign-up links one click away
        assert box._page == "guide"
    finally:
        box._toplevel.destroy()


@pytest.mark.parametrize(("typed", "message"), [("", "Paste your API key first."), ("nope", "doesn't look right")])
def test_setup_wants_a_real_key(setup, typed, message) -> None:
    setup._primary.invoke()
    setup._key.set(typed)
    setup._on_save()
    assert message in setup._error.get()
    assert setup.result is None


def test_setup_returns_the_key(setup) -> None:
    setup._primary.invoke()
    setup._key.set(" " + "c" * 64)
    setup._on_save()
    assert setup.result == "c" * 64


def test_setup_remembers_skip(setup) -> None:
    setup._on_skip()
    assert setup.skipped
    assert setup.result is None


def test_key_field_shows_the_key_only_when_asked(tk_root) -> None:
    field = KeyField(tk_root, tk.StringVar(value="a" * 64))
    try:
        assert field.entry.cget("show") == "•"
        field._reveal.set(True)
        field._toggle_reveal()
        assert field.entry.cget("show") == ""
        field._reveal.set(False)
        field._toggle_reveal()
        assert field.entry.cget("show") == "•"
    finally:
        field.destroy()


def test_settings_version_links_to_the_releases(built, mocker) -> None:
    browser = mocker.patch("webbrowser.open")
    box = built(Settings())
    buttons, stack = {}, [box._toplevel]
    while stack:
        widget = stack.pop()
        stack.extend(widget.winfo_children())
        if widget.winfo_class() == "TButton":
            buttons[str(widget.cget("text"))] = widget
    buttons[f"VirusProbe {TOOL_VERSION} ↗"].invoke()
    browser.assert_called_once_with("https://github.com/galactic1000/VirusProbe/releases/latest")


def _screen(mocker, height: int) -> None:
    mocker.patch.object(tk.Misc, "winfo_screenheight", return_value=height)


def test_settings_fit_a_normal_screen_without_a_scrollbar(built, mocker) -> None:
    _screen(mocker, 2000)
    box = built(Settings())
    assert not box._scroller.vbar.winfo_manager()
    assert box._scroller.master.winfo_reqheight() == box._body.winfo_reqheight()


def test_settings_scroll_on_a_short_screen(built, mocker) -> None:
    _screen(mocker, 500)
    box = built(Settings())
    assert box._scroller.vbar.winfo_manager() == "grid"
    assert box._scroller.master.winfo_reqheight() < box._body.winfo_reqheight()
    assert box._toplevel.winfo_reqheight() <= 500


def test_tab_scrolls_to_the_setting_it_reaches(built, mocker) -> None:
    _screen(mocker, 500)
    box = built(Settings())
    box._toplevel.deiconify()
    box._toplevel.update()
    canvas = box._scroller.master
    last = box._body.grid_content(column=1)[0]  # the bottom row: the cache
    box._scroll_to_focus(mocker.Mock(widget=last))
    box._toplevel.update()
    assert canvas.yview()[1] == 1.0
    box._scroll_to_focus(mocker.Mock(widget=box._key_entry))
    box._toplevel.update()
    assert canvas.yview()[0] == 0.0


def test_an_error_makes_room_for_itself(built, mocker) -> None:
    _screen(mocker, 2000)
    box = built(Settings())
    before = box._toplevel.winfo_reqheight()
    box._key.set("bad")
    box._on_save()
    assert box._toplevel.winfo_reqheight() > before
    assert box._scroller.master.winfo_reqheight() == box._body.winfo_reqheight()


@pytest.mark.parametrize(("bg", "fg", "darker"), [("#ffffff", "#212529", True), ("#212529", "#ffffff", False)])
def test_clear_button_yellow_is_darker_only_on_light_themes(monkeypatch, mocker, bg, fg, darker) -> None:
    colors = mocker.Mock(warning="#ffc107", bg=bg, fg=fg)
    monkeypatch.setattr(dialogs.ttk, "Style", lambda: mocker.Mock(colors=colors))
    button = mocker.Mock()
    dialogs._color_clear_button(button)
    bootstyle = button.configure.call_args.kwargs["bootstyle"]
    assert (bootstyle != "warning-outline") is darker


@pytest.fixture
def add_items(tk_root, mocker):
    box = AddItemsDialog(tk_root, mocker.Mock(side_effect=len))
    box.build()
    yield box
    if box._toplevel.winfo_exists():
        box._toplevel.destroy()


def test_tab_reaches_the_buttons_left_to_right(dialog, setup, add_items) -> None:
    settings = dialog(Settings())
    settings.build()
    for box, *expected in ((settings, "Cancel", "Save"), (setup, "Skip", "Next"), (add_items, "Cancel", "Add")):
        *_, left, right = box._toplevel.winfo_children()[-1].winfo_children()
        assert [left.cget("text"), right.cget("text")] == expected
    settings._toplevel.destroy()


def test_add_items_adds_every_line_and_closes(add_items) -> None:
    add_items._box.insert("end", "# feed\nevil[.]example[.]com\n\n8.8.8.8")
    add_items._on_add()
    add_items._add.assert_called_once_with([ScanTarget(K.DOMAIN, "evil.example.com"), ScanTarget(K.IP, "8.8.8.8")])
    assert not add_items._toplevel.winfo_exists()


def test_lines_that_are_not_recognized_stay_to_fix(add_items) -> None:
    add_items._box.insert("end", "8.8.8.8\nnonsense here\n10.0.0.0/8")
    add_items._on_add()
    add_items._add.assert_called_once_with([ScanTarget(K.IP, "8.8.8.8")])
    assert add_items._text() == "nonsense here\n10.0.0.0/8"
    message, hint = add_items._error.get().splitlines()
    assert message == "Added 1. What's left isn't a hash, URL, domain, or IP."
    assert "IP ranges" in hint
    add_items._box.delete("1.0", "end")
    add_items._box.insert("end", "nonsense")
    add_items._on_add()
    assert add_items._error.get() == "That isn't a hash, URL, domain, or IP."


def test_added_leaves_out_what_was_already_in_the_list(add_items) -> None:
    add_items._add.side_effect = lambda _targets: 0
    add_items._box.insert("end", "8.8.8.8\nnonsense")
    add_items._on_add()
    assert add_items._error.get().startswith("Added 0.")


def test_add_items_needs_something_to_add(add_items) -> None:
    add_items._box.insert("end", "  \n# just a comment")
    add_items._on_add()
    add_items._add.assert_not_called()
    assert add_items._error.get() == "Paste or type something to add first."


def test_a_list_file_is_added_after_what_was_typed(add_items, mocker, tmp_path) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("1.1.1.1\nexample.com\n", encoding="utf-8-sig")  # with a BOM
    mocker.patch.object(dialogs.Querybox, "get_open_filename", return_value=str(iocs))
    add_items._box.insert("end", "8.8.8.8")
    add_items._on_load_file()
    assert add_items._text() == "8.8.8.8\n1.1.1.1\nexample.com\n"


def test_a_list_file_that_is_not_utf8_is_reported(add_items, mocker, tmp_path) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("1.1.1.1\n", encoding="utf-16")
    mocker.patch.object(dialogs.Querybox, "get_open_filename", return_value=str(iocs))
    add_items._on_load_file()
    assert add_items._text() == ""
    assert "isn't UTF-8 text" in add_items._error.get()
