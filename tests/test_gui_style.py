import threading
import tkinter as tk

import pytest
from jeepney.low_level import MessageType

from gui import style
from gui.style import light_or_dark, system_prefers_dark


@pytest.mark.parametrize(("mode", "system_dark", "expected"), [
    ("dark", False, "dark"),
    ("light", True, "light"),
    ("auto", True, "dark"),
    ("auto", False, "light"),
    ("auto", None, "dark"),  # can't be read
])
def test_light_or_dark(mocker, mode, system_dark, expected) -> None:
    mocker.patch("gui.style.system_prefers_dark", return_value=system_dark)
    assert light_or_dark(mode) == expected


def _session_bus(mocker, **connect):
    """A stand-in for jeepney's D-Bus connection."""
    bus = mocker.MagicMock()
    bus.__enter__.return_value = bus
    mocker.patch("gui.style.open_dbus_connection", return_value=bus, **connect)
    mocker.patch("gui.style.Proxy")  # subscribing to the portal's signals
    return bus


def _reply(mocker, kind, body):
    return mocker.Mock(header=mocker.Mock(message_type=kind), body=(body,))


@pytest.mark.parametrize(("reply", "expected"), [
    ((MessageType.method_return, ("v", ("u", 1))), True),
    ((MessageType.method_return, ("v", ("u", 2))), False),
    ((MessageType.method_return, ("v", ("u", 0))), False),  # no preference: GNOME's Light
    ((MessageType.error, "org.freedesktop.DBus.Error.ServiceUnknown"), None),  # no portal
])
def test_linux_asks_the_desktop_portal(monkeypatch, mocker, reply, expected) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "linux")
    _session_bus(mocker).send_and_get_reply.return_value = _reply(mocker, *reply)
    assert system_prefers_dark() is expected


@pytest.mark.parametrize("error", [KeyError("DBUS_SESSION_BUS_ADDRESS"), ConnectionRefusedError(), TimeoutError()])
def test_linux_without_a_session_bus_or_answer(monkeypatch, mocker, error) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "linux")
    _session_bus(mocker).send_and_get_reply.side_effect = error
    assert system_prefers_dark() is None
    _session_bus(mocker, side_effect=error)
    assert system_prefers_dark() is None


def test_nothing_to_ask_elsewhere(monkeypatch) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "sunos5")
    assert system_prefers_dark() is None


@pytest.mark.parametrize(("answers", "expected"), [
    ({"winfo": 1}, True),  # Tk 9.1
    ({"wm": 1}, True),  # Tk 9.0
    ({"wm": 0}, False),
    ({}, None),  # a Tk with neither
])
def test_mac_asks_tk(monkeypatch, mocker, answers, expected) -> None:
    def call(command, *_args):
        if command not in answers:
            raise tk.TclError(f'unknown "{command}" option')
        return answers[command]

    monkeypatch.setattr("gui.style.sys.platform", "darwin")
    root = mocker.Mock()
    root.tk.call.side_effect = call
    mocker.patch("gui.style.Style.get_instance", return_value=mocker.Mock(master=root))
    assert system_prefers_dark() is expected


def test_mac_cannot_tell_before_the_window_exists(monkeypatch, mocker) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "darwin")
    mocker.patch("gui.style.Style.get_instance", return_value=None)
    assert system_prefers_dark() is None


@pytest.mark.skipif(not style.sys.platform.startswith("win"), reason="reads the Windows registry")
@pytest.mark.parametrize(("value", "expected"), [(0, True), (1, False)])
def test_windows_registry(monkeypatch, mocker, value, expected) -> None:
    mocker.patch("winreg.OpenKey")
    mocker.patch("winreg.QueryValueEx", return_value=(value, 4))
    monkeypatch.setattr("gui.style.sys.platform", "win32")
    assert system_prefers_dark() is expected


@pytest.mark.skipif(not style.sys.platform.startswith("win"), reason="reads the Windows registry")
@pytest.mark.parametrize("missing", ["OpenKey", "QueryValueEx"])
def test_windows_registry_missing(mocker, missing) -> None:
    mocker.patch("winreg.OpenKey")
    mocker.patch("winreg.QueryValueEx")
    mocker.patch(f"winreg.{missing}", side_effect=OSError)
    assert system_prefers_dark() is False


@pytest.mark.parametrize(("platform", "follow"), [("win32", "_windows_theme"), ("linux", "_linux_theme")])
def test_watch_reports_each_switch_once_and_skips_failed_reads(monkeypatch, mocker, platform, follow) -> None:
    monkeypatch.setattr("gui.style.sys.platform", platform)
    mocker.patch(f"gui.style.{follow}", return_value=iter([False, None, False, True, None, True]))
    calls = []
    style.watch_system_theme(lambda: calls.append(1))
    for thread in threading.enumerate():
        if thread.name == "theme-watch":
            thread.join(2)
    assert calls == [1]


@pytest.mark.skipif(not style.sys.platform.startswith("win"), reason="watches the Windows registry")
def test_windows_theme_is_read_again_after_each_change(mocker) -> None:
    mocker.patch("winreg.OpenKey")
    mocker.patch("winreg.QueryValueEx", side_effect=[(1, 4), (0, 4), (0, 4)])
    notify = mocker.patch("gui.style.ctypes").windll.advapi32.RegNotifyChangeKeyValue
    notify.side_effect = [0, 0, 6]  # two changes, then the key is gone
    assert list(style._windows_theme()) == [False, True, True]
    assert notify.call_args.args[1:] == (False, 4, None, False)  # this key's values only, synchronously


def test_linux_theme_follows_the_portals_colour_scheme_signals(mocker) -> None:
    bus = _session_bus(mocker)
    bus.send_and_get_reply.return_value = _reply(mocker, MessageType.method_return, ("v", ("u", 0)))
    bus.recv_until_filtered.side_effect = [
        mocker.Mock(body=("org.freedesktop.appearance", "accent-color", ("(ddd)", (0, 0, 1)))),
        mocker.Mock(body=("org.freedesktop.appearance", "color-scheme", ("u", 1))),
        ConnectionResetError(),  # the session ended
    ]
    assert list(style._linux_theme()) == [False, True]
    rule = style.Proxy.return_value.AddMatch.call_args.args[0]
    assert "member='SettingChanged'" in rule.serialise()
    assert "arg0='org.freedesktop.appearance'" in rule.serialise()


def test_linux_theme_without_a_session_bus(mocker) -> None:
    _session_bus(mocker, side_effect=KeyError("DBUS_SESSION_BUS_ADDRESS"))
    assert list(style._linux_theme()) == []


def test_titlebar_is_left_alone_on_windows_without_one(monkeypatch, mocker) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "win32")
    window = mocker.Mock()
    window.wm_overrideredirect.return_value = True  # the right-click menu and notice
    style.apply_titlebar_theme(window, "dark")
    window.update_idletasks.assert_not_called()


@pytest.mark.parametrize("focused", [True, False])
def test_titlebar_is_redrawn_in_its_focus_state(monkeypatch, mocker, focused) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "win32")
    ctypes = mocker.patch("gui.style.ctypes")
    ctypes.windll.user32.GetParent.return_value = 7
    ctypes.windll.user32.GetForegroundWindow.return_value = 7 if focused else 8
    window = mocker.Mock()
    window.wm_overrideredirect.return_value = None
    style.apply_titlebar_theme(window, "dark")
    sent = ctypes.windll.user32.SendMessageW.call_args_list
    assert [call.args[1:] for call in sent] == [(0x86, not focused, 0), (0x86, focused, 0)]  # ends as it was


def test_titlebar_is_left_alone_on_linux(monkeypatch, mocker) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "linux")
    window = mocker.Mock()
    style.apply_titlebar_theme(window, "dark")
    window.update_idletasks.assert_not_called()
    window.wm_attributes.assert_not_called()


@pytest.mark.parametrize(("mode", "tk90"), [("light", "aqua"), ("dark", "darkaqua"), ("auto", "auto")])
@pytest.mark.parametrize("new_tk", [True, False])
def test_mac_titlebar_follows_the_setting(monkeypatch, mocker, mode, tk90, new_tk) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "darwin")
    window = mocker.Mock()
    window.wm_overrideredirect.return_value = None
    if not new_tk:  # Tk 9.0 doesn't know 9.1's names
        window.wm_attributes.side_effect = [tk.TclError("bad appearancename"), None]
    style.apply_titlebar_theme(window, mode)
    assert window.wm_attributes.call_args.args == ("-appearance", mode if new_tk else tk90)
