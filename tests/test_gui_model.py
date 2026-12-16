import pytest

from common.cache import ScanCache
from common.models import Stats
from gui.dialogs import KeyField, SettingsDialog, SetupDialog, check_api_key, read_settings
from gui.model import Scanners, Settings


@pytest.fixture
def saved(mocker):
    """Stub the .env readers; tests set return values on the ones they care about."""
    names = ["get_api_key", "get_requests_per_minute", "get_workers", "get_upload_timeout_minutes"]
    stubs = {name: mocker.patch(f"gui.model.{name}", return_value=None) for name in names}
    stubs["get_upload_mode"] = mocker.patch("gui.model.get_upload_mode", return_value="never")
    stubs["get_theme_mode"] = mocker.patch("gui.model.get_theme_mode", return_value="auto")
    stubs["get_confirm_clear"] = mocker.patch("gui.model.get_confirm_clear", return_value=True)
    stubs["get_setup_skipped"] = mocker.patch("gui.model.get_setup_skipped", return_value=False)
    return stubs


def test_load_defaults(saved) -> None:
    settings, bad_key = Settings.load()
    assert settings == Settings()
    assert not bad_key


def test_load_saved_values(saved) -> None:
    saved["get_api_key"].return_value = "a" * 64
    saved["get_requests_per_minute"].return_value = 0
    saved["get_workers"].return_value = 8
    saved["get_theme_mode"].return_value = "dark"
    saved["get_confirm_clear"].return_value = False
    saved["get_setup_skipped"].return_value = True
    settings, _ = Settings.load()
    assert settings == Settings(
        api_key="a" * 64, requests_per_minute=0, workers=8, theme_mode="dark", confirm_clear=False, setup_skipped=True
    )


def test_load_ignores_malformed_key(saved) -> None:
    saved["get_api_key"].return_value = "not-a-key"
    settings, bad_key = Settings.load()
    assert settings.api_key is None and bad_key


@pytest.mark.parametrize("api_key,removed", [("a" * 64, False), (None, True)])
def test_save(mocker, api_key, removed) -> None:
    savers = {
        name: mocker.patch(f"gui.model.{name}")
        for name in [
            "save_api_key_to_env", "remove_api_key_from_env", "save_requests_per_minute_to_env",
            "save_workers_to_env", "save_upload_timeout_minutes_to_env", "save_upload_mode_to_env",
            "save_theme_mode_to_env", "save_confirm_clear_to_env", "save_setup_skipped_to_env",
        ]
    }
    Settings(api_key=api_key, workers=3, theme_mode="light", confirm_clear=False).save()
    assert savers["remove_api_key_from_env"].called is removed
    assert savers["save_api_key_to_env"].called is not removed
    savers["save_workers_to_env"].assert_called_once_with(3)
    savers["save_theme_mode_to_env"].assert_called_once_with("light")
    savers["save_confirm_clear_to_env"].assert_called_once_with(False)
    savers["save_setup_skipped_to_env"].assert_called_once_with(False)


@pytest.mark.parametrize("rpm,workers,saved", [
    (4, 4, None),  # the default: nothing saved, so it follows a later change of rate
    (0, 4, None),  # no rate limit: the default is 4
    (500, 4, 4),  # chosen by hand
])
def test_save_leaves_out_a_default_worker_count(mocker, rpm, workers, saved) -> None:
    for name in ["save_api_key_to_env", "remove_api_key_from_env", "save_requests_per_minute_to_env",
                 "save_upload_timeout_minutes_to_env", "save_upload_mode_to_env", "save_theme_mode_to_env",
                 "save_confirm_clear_to_env", "save_setup_skipped_to_env"]:
        mocker.patch(f"gui.model.{name}")
    save_workers = mocker.patch("gui.model.save_workers_to_env")
    Settings(requests_per_minute=rpm, workers=workers).save()
    save_workers.assert_called_once_with(saved)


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


def _read(**overrides) -> Settings:
    fields = {
        "api_key": "", "requests_per_minute": "4", "workers": "4", "upload_timeout_minutes": "20",
        "upload_mode": "never", "theme_label": "System", "confirm_clear": True,
    }
    return read_settings(Settings(), **{**fields, **overrides})


def test_read_settings() -> None:
    settings = _read(api_key=f" {'A' * 64} ", requests_per_minute="0", upload_mode="auto", theme_label="Dark")
    assert settings == Settings(api_key="A" * 64, requests_per_minute=0, upload_mode="auto", theme_mode="dark")
    assert _read().api_key is None
    assert _read(confirm_clear=False).confirm_clear is False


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


@pytest.mark.parametrize(("typed", "kept"), [("", ""), ("  " + "a" * 64 + " ", "a" * 64)])
def test_check_api_key_trims(typed, kept) -> None:
    assert check_api_key(typed) == kept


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
    import tkinter as tk

    field = KeyField(tk_root, tk.StringVar(value="a" * 64))
    assert field.entry.cget("show") == "•"
    field._reveal.set(True)
    field._toggle_reveal()
    assert field.entry.cget("show") == ""
    field._reveal.set(False)
    field._toggle_reveal()
    assert field.entry.cget("show") == "•"
    field.destroy()


def test_settings_show_the_version(built) -> None:
    from common import TOOL_VERSION

    box = built(Settings())
    labels, stack = [], [box._toplevel]
    while stack:
        widget = stack.pop()
        stack.extend(widget.winfo_children())
        if widget.winfo_class() == "TLabel":
            labels.append(str(widget.cget("text")))
    assert f"VirusProbe {TOOL_VERSION}" in labels


def _screen(mocker, height: int) -> None:
    import tkinter as tk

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
    last = box._body.grid_slaves(column=1)[0]  # the bottom row: the cache
    box._scroll_to_focus(type("Event", (), {"widget": last})())
    box._toplevel.update()
    assert canvas.yview()[1] == 1.0
    box._scroll_to_focus(type("Event", (), {"widget": box._key_entry})())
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
