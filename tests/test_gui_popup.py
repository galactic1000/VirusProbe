import pytest

from gui.popup import Toast
from gui.view import ASSETS


@pytest.fixture
def toast(tk_root):
    toast = Toast(tk_root, ASSETS / "icon.png")
    yield toast
    toast.close()


def test_shows_in_a_corner_and_fades_out(toast, tk_root) -> None:
    toast.show("Scan complete", "2 malicious · 3 clean", duration_ms=50)
    window = toast._notice.toplevel
    window.update_idletasks()
    system = tk_root.tk.call("tk", "windowingsystem")
    if system != "x11":  # X11 reports what a window manager confirmed, and none manages this window
        assert window.attributes("-topmost")
    if system != "aqua":  # a Mac gets a tooltip-style window instead
        assert window.overrideredirect()
    assert window.winfo_x() + window.winfo_reqwidth() <= tk_root.winfo_screenwidth()
    assert window.winfo_y() + window.winfo_reqheight() <= tk_root.winfo_screenheight()
    for _ in range(100):  # its time, then the fade
        if not window.winfo_exists():
            break
        tk_root.after(10)
        tk_root.update()
    assert toast._notice.toplevel is None and not window.winfo_exists()


@pytest.mark.parametrize("name", ["icon.png", "icon.ico"])  # the .ico on Windows
def test_makes_a_small_icon_from_either_file(tk_root, name) -> None:
    toast = Toast(tk_root, ASSETS / name)
    icon = toast._app_icon(40)
    assert (icon.width(), icon.height()) == (40, 40)


def test_shows_the_apps_icon(toast) -> None:
    toast.show("Scan complete", "1 clean")
    icon = toast._notice.container.grid_content(row=0, column=0)[0]  # where ttkbootstrap's glyph would be
    assert [str(image) for image in icon.cget("image")] == [str(toast._icon)]


def test_a_new_notice_replaces_the_old_one(toast) -> None:
    toast.show("Scan complete", "1 clean")
    first = toast._notice.toplevel
    toast.show("Upload complete", "1 malicious")
    assert not first.winfo_exists() and toast._notice.toplevel.winfo_exists()


def test_a_click_brings_the_app_forward(toast, tk_root, mocker) -> None:
    lift = mocker.patch.object(tk_root, "lift")
    deiconify = mocker.patch.object(tk_root, "deiconify")
    mocker.patch.object(tk_root, "focus_force")
    toast.show("Scan complete", "1 clean")
    window = toast._notice.toplevel
    message = toast._notice.container.grid_content(row=1, column=1)[0]
    message.event_generate("<Button-1>")  # anywhere on it, not only its edge
    tk_root.update()
    assert toast._notice is None and not window.winfo_exists()  # at once, not faded
    deiconify.assert_called_once()
    lift.assert_called_once()


def test_the_icon_is_made_once_per_size(toast) -> None:
    assert toast._app_icon(32) is toast._app_icon(32)
