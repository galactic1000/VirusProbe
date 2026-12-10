import pytest

from gui.popup import Toast
from gui.view import ASSETS


@pytest.fixture
def toast(tk_root):
    toast = Toast(tk_root, ASSETS / "icon.png")
    yield toast
    toast.close()


def test_shows_in_a_corner_and_closes_itself(toast, tk_root) -> None:
    toast.show("Scan complete", "2 malicious · 3 clean", duration_ms=50)
    window = toast._window
    window.update_idletasks()
    assert window.overrideredirect()
    assert window.winfo_x() + window.winfo_reqwidth() <= tk_root.winfo_screenwidth()
    assert window.winfo_y() + window.winfo_reqheight() <= tk_root.winfo_screenheight()
    tk_root.after(150)
    tk_root.update()
    assert toast._window is None and not window.winfo_exists()


def test_a_new_notice_replaces_the_old_one(toast) -> None:
    toast.show("Scan complete", "1 clean")
    first = toast._window
    toast.show("Upload complete", "1 malicious")
    assert not first.winfo_exists() and toast._window.winfo_exists()


def test_a_click_brings_the_app_forward(toast, tk_root, mocker) -> None:
    lift = mocker.patch.object(tk_root, "lift")
    deiconify = mocker.patch.object(tk_root, "deiconify")
    mocker.patch.object(tk_root, "focus_force")
    toast.show("Scan complete", "1 clean")
    toast._window.event_generate("<Button-1>")
    tk_root.update()
    assert toast._window is None
    deiconify.assert_called_once()
    lift.assert_called_once()


def test_the_icon_is_made_once_per_size(toast) -> None:
    assert toast._app_icon(32) is toast._app_icon(32)
    assert toast._app_icon(40).width() == 40
