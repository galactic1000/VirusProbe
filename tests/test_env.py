import os
import sys
from pathlib import Path

import pytest

from common import env
from common.env import (
    API_KEY_ENV_VAR, CONFIRM_CLEAR_ENV_VAR, OPEN_REPORT_ENV_VAR, RPM_ENV_VAR, SETUP_DONE_ENV_VAR, THEME_MODE_ENV_VAR,
    UPLOAD_MODE_ENV_VAR, UPLOAD_TIMEOUT_ENV_VAR, WORKERS_ENV_VAR, get_api_key, get_confirm_clear, get_open_report,
    get_requests_per_minute, get_setup_done, get_theme_mode, get_upload_mode, get_upload_timeout_minutes, get_workers,
    load_env_file, remove_api_key_from_env, save_api_key_to_env, save_confirm_clear_to_env, save_open_report_to_env,
    save_requests_per_minute_to_env, save_setup_done_to_env, save_theme_mode_to_env, save_upload_mode_to_env,
    save_upload_timeout_minutes_to_env, save_workers_to_env, use_env_file_only
)

_OLD_KEY, _NEW_KEY = "a" * 64, "b" * 64


@pytest.mark.parametrize(("getter", "var", "value", "expected"), [
    (get_requests_per_minute, RPM_ENV_VAR, "60", 60),
    (get_requests_per_minute, RPM_ENV_VAR, "0", 0),
    (get_requests_per_minute, RPM_ENV_VAR, "-5", None),
    (get_requests_per_minute, RPM_ENV_VAR, "abc", None),
    (get_workers, WORKERS_ENV_VAR, "4", 4),
    (get_workers, WORKERS_ENV_VAR, "0", None),
    (get_workers, WORKERS_ENV_VAR, "-1", None),
    (get_workers, WORKERS_ENV_VAR, "abc", None),
    (get_upload_timeout_minutes, UPLOAD_TIMEOUT_ENV_VAR, "20", 20),
    (get_upload_timeout_minutes, UPLOAD_TIMEOUT_ENV_VAR, "0", 0),
    (get_upload_timeout_minutes, UPLOAD_TIMEOUT_ENV_VAR, "-1", None),
    (get_upload_timeout_minutes, UPLOAD_TIMEOUT_ENV_VAR, "abc", None),
    (get_upload_mode, UPLOAD_MODE_ENV_VAR, "manual", "manual"),
    (get_upload_mode, UPLOAD_MODE_ENV_VAR, "auto", "auto"),
    (get_upload_mode, UPLOAD_MODE_ENV_VAR, "never", "never"),
    (get_upload_mode, UPLOAD_MODE_ENV_VAR, "invalid", "never"),
    (get_upload_mode, UPLOAD_MODE_ENV_VAR, "", "never"),
    (get_theme_mode, THEME_MODE_ENV_VAR, "dark", "dark"),
    (get_theme_mode, THEME_MODE_ENV_VAR, "light", "light"),
    (get_theme_mode, THEME_MODE_ENV_VAR, "auto", "auto"),
    (get_theme_mode, THEME_MODE_ENV_VAR, "invalid", "auto"),
    (get_theme_mode, THEME_MODE_ENV_VAR, "", "auto"),
])
def test_read_setting(monkeypatch, getter, var: str, value: str, expected) -> None:
    monkeypatch.setenv(var, value)
    assert getter() == expected


@pytest.mark.parametrize(("save", "var", "value", "expected"), [
    (save_requests_per_minute_to_env, RPM_ENV_VAR, 60, "60"),
    (save_requests_per_minute_to_env, RPM_ENV_VAR, 4, None),  # the default: left out
    (save_workers_to_env, WORKERS_ENV_VAR, 4, "4"),
    (save_upload_timeout_minutes_to_env, UPLOAD_TIMEOUT_ENV_VAR, 30, "30"),
    (save_upload_timeout_minutes_to_env, UPLOAD_TIMEOUT_ENV_VAR, 20, None),
    (save_upload_mode_to_env, UPLOAD_MODE_ENV_VAR, "never", None),
    (save_upload_mode_to_env, UPLOAD_MODE_ENV_VAR, "manual", "manual"),
    (save_upload_mode_to_env, UPLOAD_MODE_ENV_VAR, "auto", "auto"),
    (save_upload_mode_to_env, UPLOAD_MODE_ENV_VAR, "invalid", None),
    (save_theme_mode_to_env, THEME_MODE_ENV_VAR, "auto", None),
    (save_theme_mode_to_env, THEME_MODE_ENV_VAR, "dark", "dark"),
    (save_theme_mode_to_env, THEME_MODE_ENV_VAR, "light", "light"),
    (save_theme_mode_to_env, THEME_MODE_ENV_VAR, "invalid", None),
])
def test_save_setting(mocker, save, var: str, value, expected: str | None) -> None:
    mocker.patch("common.env.dotenv.set_key")
    save(value)
    assert os.environ.get(var) == expected


@pytest.fixture
def env_file(tmp_path):
    return tmp_path / ".env"


def test_remove_api_key_no_file(env_file) -> None:
    assert remove_api_key_from_env() is False


def test_remove_api_key_absent_from_file(env_file) -> None:
    env_file.write_text("VT_OTHER=value\n", encoding="utf-8")
    assert remove_api_key_from_env() is False


def test_remove_api_key_success(monkeypatch, env_file) -> None:
    env_file.write_text(f"{API_KEY_ENV_VAR}={_OLD_KEY}\nVT_OTHER=value\n", encoding="utf-8")
    monkeypatch.setenv(API_KEY_ENV_VAR, _OLD_KEY)
    assert remove_api_key_from_env() is True
    assert API_KEY_ENV_VAR not in os.environ


def test_remove_api_key_keeps_the_empty_file(monkeypatch, env_file) -> None:
    env_file.write_text(f"{API_KEY_ENV_VAR}={_OLD_KEY}\n", encoding="utf-8")
    monkeypatch.setenv(API_KEY_ENV_VAR, _OLD_KEY)
    remove_api_key_from_env()
    assert env_file.read_text(encoding="utf-8") == ""


# -- .env files saved by Windows tools ------------------------------------------


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])  # utf-8-sig: PowerShell's Set-Content -Encoding UTF8
def test_a_utf8_key_is_loaded(env_file, encoding) -> None:
    env_file.write_text(f"# note\nVT_API_KEY={_OLD_KEY}\n", encoding=encoding)
    load_env_file()
    assert get_api_key() == _OLD_KEY


def test_a_file_that_is_not_utf8_is_skipped_rather_than_crashing(env_file) -> None:
    env_file.write_text(f"VT_API_KEY={_OLD_KEY}\n", encoding="utf-16")  # PowerShell 5.1's `>`
    load_env_file()
    assert get_api_key() is None
    with pytest.raises(UnicodeDecodeError):  # the GUI reports it; nothing overwritten
        save_requests_per_minute_to_env(10)
    assert env_file.read_text(encoding="utf-16") == f"VT_API_KEY={_OLD_KEY}\n"


def test_clearing_the_key_removes_it_from_a_file_with_a_byte_order_mark(env_file) -> None:
    env_file.write_text(f"VT_API_KEY={_OLD_KEY}\nVT_WORKERS=3\n", encoding="utf-8-sig")
    save_api_key_to_env(_NEW_KEY)
    assert remove_api_key_from_env()
    text = env_file.read_text(encoding="utf-8")
    assert _OLD_KEY not in text and _NEW_KEY not in text
    assert "VT_WORKERS=3" in text


def test_saving_no_worker_count_removes_it(env_file) -> None:
    env_file.write_text("VT_REQUESTS_PER_MINUTE=500\nVT_WORKERS=4\n", encoding="utf-8")
    save_workers_to_env(None)
    assert env_file.read_text(encoding="utf-8") == "VT_REQUESTS_PER_MINUTE=500\n"
    assert WORKERS_ENV_VAR not in os.environ


# -- yes/no settings -------------------------------------------------------------


@pytest.mark.parametrize(("value", "confirm", "done", "open_report"), [
    ("", True, False, None),  # unset: the default, and for the report, ask
    ("0", False, False, False),
    ("1", True, True, True),
    ("false", False, False, False),
    ("Yes", True, True, True),
    ("maybe", True, False, None),
])
def test_flags_read(monkeypatch, value, confirm, done, open_report) -> None:
    for var in (CONFIRM_CLEAR_ENV_VAR, SETUP_DONE_ENV_VAR, OPEN_REPORT_ENV_VAR):
        monkeypatch.setenv(var, value)
    assert get_confirm_clear() is confirm
    assert get_setup_done() is done
    assert get_open_report() is open_report


def test_flags_are_written_only_away_from_the_default(env_file) -> None:
    env_file.write_text("VT_OTHER=value\n", encoding="utf-8")
    save_confirm_clear_to_env(False)
    save_setup_done_to_env(True)
    save_open_report_to_env(False)
    text = env_file.read_text(encoding="utf-8")
    assert f"{CONFIRM_CLEAR_ENV_VAR}=0" in text and f"{SETUP_DONE_ENV_VAR}=1" in text
    assert f"{OPEN_REPORT_ENV_VAR}=0" in text
    save_confirm_clear_to_env(True)
    save_setup_done_to_env(False)
    save_open_report_to_env(None)
    assert env_file.read_text(encoding="utf-8") == "VT_OTHER=value\n"
    assert get_confirm_clear() and not get_setup_done() and get_open_report() is None


def test_the_app_uses_only_what_env_file_says(monkeypatch, env_file) -> None:
    env_file.write_text(f"{THEME_MODE_ENV_VAR}=dark\n{RPM_ENV_VAR}=10\n", encoding="utf-8")
    monkeypatch.setenv(API_KEY_ENV_VAR, _OLD_KEY)
    monkeypatch.setenv(RPM_ENV_VAR, "500")
    monkeypatch.setenv("PATH_STAYS", "1")
    use_env_file_only()
    assert API_KEY_ENV_VAR not in os.environ
    assert get_requests_per_minute() == 10 and get_theme_mode() == "dark"
    assert os.environ["PATH_STAYS"] == "1"


@pytest.mark.parametrize(("platform", "parent"), [
    ("win32", "AppData/Local"), ("darwin", "Library/Application Support"), ("linux", ".config")
])
def test_built_programs_share_a_settings_folder(monkeypatch, platform, parent) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", platform)
    for var in ("LOCALAPPDATA", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(var, raising=False)
    assert env._find_base_dir() == Path.home() / parent / "VirusProbe"


@pytest.mark.parametrize("program", ["VirusProbe", "VirusProbe.app/Contents/MacOS/VirusProbe"])
def test_a_settings_file_beside_the_program_makes_it_portable(monkeypatch, tmp_path, program) -> None:
    (tmp_path / ".env").touch()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / program))
    assert env._find_base_dir() == tmp_path.resolve()
