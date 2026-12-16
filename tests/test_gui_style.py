import subprocess

import pytest

from gui import style
from gui.style import light_or_dark, system_prefers_dark


@pytest.mark.parametrize("mode,system_dark,expected", [
    ("dark", False, "dark"),
    ("light", True, "light"),
    ("auto", True, "dark"),
    ("auto", False, "light"),
])
def test_light_or_dark(mocker, mode, system_dark, expected) -> None:
    mocker.patch("gui.style.system_prefers_dark", return_value=system_dark)
    assert light_or_dark(mode) == expected


@pytest.mark.parametrize("platform,stdout,expected", [
    ("darwin", "Dark\n", True),
    ("darwin", "", False),
    ("linux", "(<<uint32 1>>,)", True),
    ("linux", "(<<uint32 2>>,)", False),
    ("linux", "", False),
    ("sunos5", "Dark", False),
])
def test_system_prefers_dark(monkeypatch, mocker, platform, stdout, expected) -> None:
    monkeypatch.setattr("gui.style.sys.platform", platform)
    mocker.patch("gui.style._run", return_value=stdout)
    assert system_prefers_dark() is expected


@pytest.mark.parametrize("outcome", [
    {"side_effect": FileNotFoundError("gdbus")},
    {"side_effect": subprocess.TimeoutExpired("gdbus", 3)},
    {"return_value": subprocess.CompletedProcess([], 1, stdout="Dark")},
])
def test_run_returns_empty_when_the_command_is_missing_or_fails(mocker, outcome) -> None:
    mocker.patch("gui.style.subprocess.run", **outcome)
    assert style._run(["gdbus"]) == ""


@pytest.mark.skipif(not style.sys.platform.startswith("win"), reason="reads the Windows registry")
@pytest.mark.parametrize("value,expected", [(0, True), (1, False)])
def test_windows_registry(mocker, value, expected) -> None:
    mocker.patch("winreg.OpenKey")
    mocker.patch("winreg.QueryValueEx", return_value=(value, 4))
    assert style._windows_prefers_dark() is expected


@pytest.mark.skipif(not style.sys.platform.startswith("win"), reason="reads the Windows registry")
def test_windows_registry_missing(mocker) -> None:
    mocker.patch("winreg.OpenKey", side_effect=OSError)
    assert style._windows_prefers_dark() is False


def test_titlebar_is_left_alone_off_windows(monkeypatch, mocker) -> None:
    monkeypatch.setattr("gui.style.sys.platform", "linux")
    window = mocker.Mock()
    style.apply_titlebar_theme(window)
    window.update_idletasks.assert_not_called()
