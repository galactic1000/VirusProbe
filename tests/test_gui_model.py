import tkinter as tk

import pytest

from common import TOOL_VERSION, env
from common.cache import ScanCache
from common.models import ScanTarget, ScanTargetKind, Stats
from gui import dialogs
from gui.dialogs import AddItemsDialog, KeyField, SettingsDialog, SetupDialog, read_settings
from gui.model import Scanners, Settings

K = ScanTargetKind


@pytest.fixture
def saved(mocker):
    """Stub the .env readers; tests set return values on the ones they care about."""
    names = ["get_api_key", "get_requests_per_minute", "get_workers", "get_upload_timeout_minutes"]
    stubs = {name: mocker.patch(f"gui.model.{name}", return_value=None) for name in names}
    stubs["get_upload_mode"] = mocker.patch("gui.model.get_upload_mode", return_value="never")
    stubs["get_theme_mode"] = mocker.patch("gui.model.get_theme_mode", return_value="auto")
    stubs["get_confirm_clear"] = mocker.patch("gui.model.get_confirm_clear", return_value=True)
    stubs["get_open_report"] = mocker.patch("gui.model.get_open_report", return_value=None)
    stubs["get_setup_done"] = mocker.patch("gui.model.get_setup_done", return_value=False)
    return stubs


def test_load_ignores_malformed_key(saved) -> None:
    saved["get_api_key"].return_value = "not-a-key"
    settings, bad_key = Settings.load()
    assert settings.api_key is None and bad_key


@pytest.mark.parametrize("rpm,workers,saved_workers", [
    (4, 4, None),  # the default: not saved, so it follows the rate
    (0, 4, None),  # no rate limit: the default is 4
    (500, 4, 4),  # chosen by hand
])
def test_save_leaves_out_a_default_worker_count(mocker, rpm, workers, saved_workers) -> None:
    for name in ["save_api_key_to_env", "remove_api_key_from_env", "save_requests_per_minute_to_env",
                 "save_upload_timeout_minutes_to_env", "save_upload_mode_to_env", "save_theme_mode_to_env",
                 "save_confirm_clear_to_env", "save_open_report_to_env", "save_setup_done_to_env"]:
        mocker.patch(f"gui.model.{name}")
    save_workers = mocker.patch("gui.model.save_workers_to_env")
    Settings(requests_per_minute=rpm, workers=workers).save()
    save_workers.assert_called_once_with(saved_workers)


@pytest.fixture
def dialog(tk_root):
    return lambda settings: SettingsDialog(tk_root, settings, None)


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


def test_scanner_config_follows_upload_mode() -> None:
    assert Settings(upload_mode="auto").scanner_config().upload_not_found
    assert not Settings(upload_mode="manual").scanner_config().upload_not_found


def test_scanners_reused_until_settings_change(tmp_path) -> None:
    scanners = Scanners(tmp_path / "cache.db")
    config = Settings().scanner_config()
    first = scanners.get("a" * 64, config)
    assert scanners.get("a" * 64, config) is first
    assert scanners.get("b" * 64, config) is not first
    assert scanners.get("b" * 64, Settings(workers=9).scanner_config()) is not first
    scanners.close()


def test_clear_cache(tmp_path) -> None:
    db = tmp_path / "cache.db"
    cache = ScanCache(db)
    cache.open()
    cache.put("domain:a.example.com", Stats(0, 0, 1, 0))
    cache.close()
    assert Scanners(db).clear_cache() == 1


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
    # Settings doesn't show the remembered answers, so saving it keeps them.
    kept = _read(Settings(confirm_clear=False, open_report=True))
    assert kept.confirm_clear is False and kept.open_report is True


@pytest.mark.parametrize("overrides,message", [
    ({"api_key": "short"}, "API key"),
    ({"requests_per_minute": "four"}, "Requests per minute must be a whole number"),
    ({"workers": "0"}, "Parallel lookups must be at least 1"),
    ({"upload_timeout_minutes": "-1"}, "Wait for results must be at least 0"),
])
def test_read_settings_rejects(overrides, message) -> None:
    with pytest.raises(ValueError, match=message):
        _read(upload_mode="manual", **overrides)


def test_a_greyed_out_wait_doesnt_block_saving() -> None:
    assert _read(upload_timeout_minutes="").upload_timeout_minutes == Settings().upload_timeout_minutes
    assert _read(upload_timeout_minutes="5").upload_timeout_minutes == 5


def test_settings_survive_a_restart_and_defaults_write_nothing() -> None:
    changed = Settings(
        api_key="a" * 64, requests_per_minute=0, workers=8, upload_timeout_minutes=5, upload_mode="auto",
        theme_mode="dark", confirm_clear=False, open_report=False, setup_done=True,
    )
    changed.save()
    env.use_env_file_only()  # as the next start does: only what's in the file
    assert Settings.load() == (changed, False)
    Settings().save()
    assert not env.DOTENV_PATH.exists()
    env.use_env_file_only()
    assert Settings.load() == (Settings(), False)


@pytest.fixture
def setup(tk_root):
    box = SetupDialog(tk_root)
    box.build()
    yield box
    box._toplevel.destroy()


def test_setup_starts_on_the_guide_and_moves_to_the_key(setup) -> None:
    assert setup._page == "guide"
    setup._on_next()
    assert setup._page == "key"
    setup._on_back()
    assert setup._page == "guide"


def test_setup_from_scan_starts_on_the_key(tk_root) -> None:
    box = SetupDialog(tk_root, key_page=True)
    box.build()
    try:
        assert box._page == "key"
        box._on_back()  # the sign-up links are one click away
        assert box._page == "guide"
    finally:
        box._toplevel.destroy()


@pytest.mark.parametrize(("typed", "message"), [("", "Paste your API key first."), ("nope", "doesn't look right")])
def test_setup_wants_a_real_key(setup, typed, message) -> None:
    setup._on_next()
    setup._key.set(typed)
    setup._on_save()
    assert message in setup._error.get()
    assert setup.result is None


def test_setup_returns_the_key(setup) -> None:
    setup._on_next()
    setup._key.set(" " + "c" * 64)
    setup._on_save()
    assert setup.result == "c" * 64


def test_setup_remembers_skip(setup) -> None:
    setup._on_skip()
    assert setup.skipped
    assert setup.result is None


def test_key_field_shows_the_key_only_when_asked(tk_root) -> None:
    field = KeyField(tk_root, tk.StringVar(value="a" * 64))
    assert field.entry.cget("show") == "•"
    field._reveal.set(True)
    field._toggle_reveal()
    assert field.entry.cget("show") == ""
    field._reveal.set(False)
    field._toggle_reveal()
    assert field.entry.cget("show") == "•"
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
    box = AddItemsDialog(tk_root, mocker.Mock())
    box.build()
    yield box
    if box._toplevel.winfo_exists():
        box._toplevel.destroy()


def test_add_items_adds_every_line_and_closes(add_items) -> None:
    add_items._box.insert("end", "# feed\nevil[.]example[.]com\n\n8.8.8.8")
    add_items._on_add()
    add_items._add.assert_called_once_with([ScanTarget(K.DOMAIN, "evil.example.com"), ScanTarget(K.IP, "8.8.8.8")])
    assert not add_items._toplevel.winfo_exists()


def test_lines_that_are_not_recognised_stay_to_fix(add_items) -> None:
    add_items._box.insert("end", "8.8.8.8\ninvoice.pdf\nnonsense here")
    add_items._on_add()
    add_items._add.assert_called_once_with([ScanTarget(K.IP, "8.8.8.8")])
    assert add_items._text() == "invoice.pdf\nnonsense here"
    assert add_items._error.get() == "Added 1. The rest aren't a hash, URL, domain, or IP."


def test_add_items_needs_something_to_add(add_items) -> None:
    add_items._box.insert("end", "  \n# just a comment")
    add_items._on_add()
    add_items._add.assert_not_called()
    assert add_items._error.get() == "Paste or type something to add first."


def test_a_list_file_is_added_after_what_was_typed(add_items, mocker, tmp_path) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("1.1.1.1\nexample.com\n", encoding="utf-8-sig")  # with a byte order mark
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
