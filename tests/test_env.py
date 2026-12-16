import os

import pytest

from common.env import (
    API_KEY_ENV_VAR,
    CONFIRM_CLEAR_ENV_VAR,
    RPM_ENV_VAR,
    SETUP_DONE_ENV_VAR,
    THEME_MODE_ENV_VAR,
    UPLOAD_MODE_ENV_VAR,
    UPLOAD_TIMEOUT_ENV_VAR,
    WORKERS_ENV_VAR,
    get_confirm_clear,
    get_requests_per_minute,
    get_setup_done,
    get_theme_mode,
    get_upload_mode,
    get_upload_timeout_minutes,
    get_workers,
    remove_api_key_from_env,
    save_confirm_clear_to_env,
    save_requests_per_minute_to_env,
    save_setup_done_to_env,
    save_theme_mode_to_env,
    save_upload_mode_to_env,
    save_upload_timeout_minutes_to_env,
    save_workers_to_env,
    use_env_file_only,
)

# -- get_requests_per_minute -----------------------------------------------------


@pytest.mark.parametrize("value,expected", [
    ("-5", None),
    ("0", 0),
    ("60", 60),
    ("abc", None),
])
def test_rpm(monkeypatch, value: str, expected: int | None) -> None:
    monkeypatch.setenv(RPM_ENV_VAR, value)
    assert get_requests_per_minute() == expected


# -- get_workers -----------------------------------------------------------------


@pytest.mark.parametrize("value,expected", [
    ("4", 4),
    ("0", None),
    ("-1", None),
    ("abc", None),
])
def test_workers(monkeypatch, value: str, expected: int | None) -> None:
    monkeypatch.setenv(WORKERS_ENV_VAR, value)
    assert get_workers() == expected


# -- get_upload_timeout_minutes --------------------------------------------------


@pytest.mark.parametrize("value,expected", [
    ("0", 0),
    ("20", 20),
    ("-1", None),
    ("abc", None),
])
def test_upload_timeout(monkeypatch, value: str, expected: int | None) -> None:
    monkeypatch.setenv(UPLOAD_TIMEOUT_ENV_VAR, value)
    assert get_upload_timeout_minutes() == expected


# -- get_upload_mode / get_theme_mode --------------------------------------------


@pytest.mark.parametrize("value,expected", [
    ("manual", "manual"),
    ("auto", "auto"),
    ("never", "never"),
    ("invalid", "never"),
    ("", "never"),
])
def test_get_upload_mode(monkeypatch, value: str, expected: str) -> None:
    monkeypatch.setenv(UPLOAD_MODE_ENV_VAR, value)
    assert get_upload_mode() == expected


@pytest.mark.parametrize("value,expected", [
    ("dark", "dark"),
    ("light", "light"),
    ("auto", "auto"),
    ("invalid", "auto"),
    ("", "auto"),
])
def test_get_theme_mode(monkeypatch, value: str, expected: str) -> None:
    monkeypatch.setenv(THEME_MODE_ENV_VAR, value)
    assert get_theme_mode() == expected


# -- save_* functions ------------------------------------------------------------


@pytest.mark.parametrize("fn,var,value,expected", [
    (save_requests_per_minute_to_env, RPM_ENV_VAR, 60, "60"),
    (save_requests_per_minute_to_env, RPM_ENV_VAR, 4, None),  # the default: left out
    (save_workers_to_env, WORKERS_ENV_VAR, 4, "4"),
    (save_upload_timeout_minutes_to_env, UPLOAD_TIMEOUT_ENV_VAR, 30, "30"),
    (save_upload_timeout_minutes_to_env, UPLOAD_TIMEOUT_ENV_VAR, 20, None),
])
def test_save_numeric_env(mocker, monkeypatch, fn, var: str, value: int, expected: str | None) -> None:
    mocker.patch("common.env.dotenv.set_key")
    monkeypatch.delenv(var, raising=False)
    fn(value)
    assert os.environ.get(var) == expected


@pytest.mark.parametrize("mode,expected", [
    ("never", None),  # the default: left out
    ("manual", "manual"),
    ("auto", "auto"),
    ("invalid", None),
])
def test_save_upload_mode(mocker, monkeypatch, mode: str, expected: str | None) -> None:
    mocker.patch("common.env.dotenv.set_key")
    monkeypatch.delenv(UPLOAD_MODE_ENV_VAR, raising=False)
    save_upload_mode_to_env(mode)
    assert os.environ.get(UPLOAD_MODE_ENV_VAR) == expected


@pytest.mark.parametrize("mode,expected", [
    ("auto", None),  # the default: left out
    ("dark", "dark"),
    ("light", "light"),
    ("invalid", None),
])
def test_save_theme_mode(mocker, monkeypatch, mode: str, expected: str | None) -> None:
    mocker.patch("common.env.dotenv.set_key")
    monkeypatch.delenv(THEME_MODE_ENV_VAR, raising=False)
    save_theme_mode_to_env(mode)
    assert os.environ.get(THEME_MODE_ENV_VAR) == expected


# -- remove_api_key_from_env -----------------------------------------------------


def test_remove_api_key_no_file(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr("common.env.DOTENV_PATH", tmp_path / ".env")
    monkeypatch.delenv(API_KEY_ENV_VAR, raising=False)
    assert remove_api_key_from_env() is False


def test_remove_api_key_absent_from_file(monkeypatch, tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("VT_OTHER=value\n", encoding="utf-8")
    monkeypatch.setattr("common.env.DOTENV_PATH", env_file)
    monkeypatch.delenv(API_KEY_ENV_VAR, raising=False)
    assert remove_api_key_from_env() is False


def test_remove_api_key_success(monkeypatch, tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(f"{API_KEY_ENV_VAR}={'a' * 64}\nVT_OTHER=value\n", encoding="utf-8")
    monkeypatch.setattr("common.env.DOTENV_PATH", env_file)
    monkeypatch.setenv(API_KEY_ENV_VAR, "a" * 64)
    assert remove_api_key_from_env() is True
    assert API_KEY_ENV_VAR not in os.environ


def test_remove_api_key_deletes_empty_file(monkeypatch, tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(f"{API_KEY_ENV_VAR}={'a' * 64}\n", encoding="utf-8")
    monkeypatch.setattr("common.env.DOTENV_PATH", env_file)
    monkeypatch.setenv(API_KEY_ENV_VAR, "a" * 64)
    remove_api_key_from_env()
    assert not env_file.exists()


# -- .env files saved by Windows tools ------------------------------------------

_OLD_KEY, _NEW_KEY = "a" * 64, "b" * 64


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    from common import env

    path = tmp_path / ".env"
    monkeypatch.setattr(env, "DOTENV_PATH", path)
    for var in (API_KEY_ENV_VAR, WORKERS_ENV_VAR, RPM_ENV_VAR):
        monkeypatch.setenv(var, "")  # so monkeypatch restores whatever loading the file sets
        monkeypatch.delenv(var)
    return path


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])  # utf-8-sig: PowerShell's Set-Content -Encoding UTF8
def test_a_utf8_key_is_loaded(env_file, encoding) -> None:
    from common import env

    env_file.write_text(f"# note\nVT_API_KEY={_OLD_KEY}\n", encoding=encoding)
    env.load_env_file()
    assert env.get_api_key() == _OLD_KEY


def test_a_file_that_is_not_utf8_is_skipped_rather_than_crashing(env_file) -> None:
    from common import env

    env_file.write_text(f"VT_API_KEY={_OLD_KEY}\n", encoding="utf-16")  # PowerShell 5.1's `>`
    env.load_env_file()
    assert env.get_api_key() is None
    with pytest.raises(UnicodeDecodeError):  # the GUI reports this; nothing is overwritten
        save_requests_per_minute_to_env(10)
    assert env_file.read_text(encoding="utf-16") == f"VT_API_KEY={_OLD_KEY}\n"


def test_clearing_the_key_removes_it_from_a_file_with_a_byte_order_mark(env_file) -> None:
    from common import env

    env_file.write_text(f"VT_API_KEY={_OLD_KEY}\nVT_WORKERS=3\n", encoding="utf-8-sig")
    env.save_api_key_to_env(_NEW_KEY)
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


@pytest.mark.parametrize(("value", "confirm", "done"), [
    ("", True, False),
    ("0", False, False),
    ("1", True, True),
    ("false", False, False),
    ("Yes", True, True),
    ("maybe", True, False),
])
def test_flags_read(monkeypatch, value, confirm, done) -> None:
    monkeypatch.setenv(CONFIRM_CLEAR_ENV_VAR, value)
    monkeypatch.setenv(SETUP_DONE_ENV_VAR, value)
    assert get_confirm_clear() is confirm
    assert get_setup_done() is done


def test_flags_are_written_only_away_from_the_default(monkeypatch, tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("VT_OTHER=value\n", encoding="utf-8")
    monkeypatch.setattr("common.env.DOTENV_PATH", env_file)
    monkeypatch.delenv(CONFIRM_CLEAR_ENV_VAR, raising=False)
    monkeypatch.delenv(SETUP_DONE_ENV_VAR, raising=False)
    save_confirm_clear_to_env(False)
    save_setup_done_to_env(True)
    text = env_file.read_text(encoding="utf-8")
    assert f"{CONFIRM_CLEAR_ENV_VAR}=0" in text and f"{SETUP_DONE_ENV_VAR}=1" in text
    save_confirm_clear_to_env(True)
    save_setup_done_to_env(False)
    assert env_file.read_text(encoding="utf-8") == "VT_OTHER=value\n"
    assert get_confirm_clear() and not get_setup_done()


def test_the_app_uses_only_what_env_file_says(monkeypatch, tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(f"{THEME_MODE_ENV_VAR}=dark\n{RPM_ENV_VAR}=10\n", encoding="utf-8")
    monkeypatch.setattr("common.env.DOTENV_PATH", env_file)
    monkeypatch.setenv(API_KEY_ENV_VAR, "a" * 64)
    monkeypatch.setenv(RPM_ENV_VAR, "500")
    monkeypatch.setenv("PATH_STAYS", "1")
    use_env_file_only()
    assert API_KEY_ENV_VAR not in os.environ
    assert get_requests_per_minute() == 10 and get_theme_mode() == "dark"
    assert os.environ["PATH_STAYS"] == "1"
