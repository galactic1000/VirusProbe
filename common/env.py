import string
import sys
lazy import codecs
lazy import io
lazy import os
lazy from pathlib import Path

lazy import dotenv

lazy from .defaults import DEFAULT_REQUESTS_PER_MINUTE, DEFAULT_UPLOAD_TIMEOUT_MINUTES

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parents[1]

DOTENV_PATH: Path = BASE_DIR / ".env"

API_KEY_ENV_VAR = "VT_API_KEY"
RPM_ENV_VAR = "VT_REQUESTS_PER_MINUTE"
WORKERS_ENV_VAR = "VT_WORKERS"
UPLOAD_TIMEOUT_ENV_VAR = "VT_UPLOAD_TIMEOUT"

UPLOAD_MODE_ENV_VAR = "VT_GUI_UPLOAD_MODE"
UPLOAD_NEVER = "never"
UPLOAD_MANUAL = "manual"
UPLOAD_AUTO = "auto"

THEME_MODE_ENV_VAR = "VT_GUI_THEME_MODE"
THEME_AUTO = "auto"
THEME_DARK = "dark"
THEME_LIGHT = "light"

CONFIRM_CLEAR_ENV_VAR = "VT_GUI_CONFIRM_CLEAR"
OPEN_REPORT_ENV_VAR = "VT_GUI_OPEN_REPORT"
SETUP_DONE_ENV_VAR = "VT_GUI_SETUP_DONE"


def _drop_byte_order_mark() -> None:
    """A byte-order mark, which some Windows editors add, would hide the first key from python-dotenv."""
    try:
        data = DOTENV_PATH.read_bytes()
    except FileNotFoundError:
        return
    if data.startswith(codecs.BOM_UTF8):
        DOTENV_PATH.write_bytes(data.removeprefix(codecs.BOM_UTF8))


def load_env_file() -> None:
    try:
        text = DOTENV_PATH.read_text(encoding="utf-8-sig")  # UTF-8, with or without a byte-order mark
    except (OSError, UnicodeDecodeError):
        return  # missing, unreadable or not UTF-8: run on what's in the environment
    dotenv.load_dotenv(stream=io.StringIO(text), override=False)


load_env_file()


def use_env_file_only() -> None:
    """For the desktop app: drop VT_ environment variables, so only .env decides its settings."""
    for var in [name for name in os.environ if name.upper().startswith("VT_")]:
        del os.environ[var]
    load_env_file()


_HEX = frozenset(string.hexdigits)
API_KEY_RULE = "64 characters, each 0-9 or a-f"  # for messages about a malformed key


def is_valid_api_key(key: str) -> bool:
    return len(key) == 64 and _HEX.issuperset(key)


def _get_int_env(var: str, minimum: int = 0) -> int | None:
    raw = os.environ.get(var, "").strip()
    if raw.isdecimal() and (n := int(raw)) >= minimum:
        return n
    return None


def _get_enum_env(var: str, valid: tuple[str, ...], default: str) -> str:
    raw = os.environ.get(var, "").strip().lower()
    return raw if raw in valid else default


def _read_flag(var: str) -> bool | None:
    raw = os.environ.get(var, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return None


def _get_flag_env(var: str, default: bool) -> bool:
    flag = _read_flag(var)
    return default if flag is None else flag


def _save_unless_default(var: str, value: str, default: str) -> None:
    """At the default, take the setting out rather than write it, so .env holds only what was changed."""
    if value == default:
        _remove_env(var)
    else:
        _save_env(var, value)


def _save_flag_env(var: str, value: bool, default: bool) -> None:
    _save_unless_default(var, "1" if value else "0", "1" if default else "0")


def _save_env(var: str, value: str, *, quote_mode: str = "never") -> None:
    _drop_byte_order_mark()
    dotenv.set_key(DOTENV_PATH, var, value, quote_mode=quote_mode)
    os.environ[var] = value


def get_api_key() -> str | None:
    value = os.environ.get(API_KEY_ENV_VAR, "").strip()
    return value or None


def save_api_key_to_env(api_key: str) -> None:
    _save_env(API_KEY_ENV_VAR, api_key, quote_mode="auto")


def get_requests_per_minute() -> int | None:
    return _get_int_env(RPM_ENV_VAR)


def save_requests_per_minute_to_env(rpm: int) -> None:
    _save_unless_default(RPM_ENV_VAR, str(rpm), str(DEFAULT_REQUESTS_PER_MINUTE))


def get_workers() -> int | None:
    return _get_int_env(WORKERS_ENV_VAR, minimum=1)


def save_workers_to_env(workers: int | None) -> None:
    """None removes the setting, so the number follows the requests per minute again."""
    if workers is None:
        _remove_env(WORKERS_ENV_VAR)
    else:
        _save_env(WORKERS_ENV_VAR, str(workers))


def get_upload_timeout_minutes() -> int | None:
    return _get_int_env(UPLOAD_TIMEOUT_ENV_VAR)


def save_upload_timeout_minutes_to_env(timeout_minutes: int) -> None:
    _save_unless_default(UPLOAD_TIMEOUT_ENV_VAR, str(timeout_minutes), str(DEFAULT_UPLOAD_TIMEOUT_MINUTES))


def get_upload_mode() -> str:
    return _get_enum_env(UPLOAD_MODE_ENV_VAR, (UPLOAD_MANUAL, UPLOAD_AUTO), UPLOAD_NEVER)


def save_upload_mode_to_env(mode: str) -> None:
    if mode not in (UPLOAD_NEVER, UPLOAD_MANUAL, UPLOAD_AUTO):
        mode = UPLOAD_NEVER
    _save_unless_default(UPLOAD_MODE_ENV_VAR, mode, UPLOAD_NEVER)


def get_theme_mode() -> str:
    return _get_enum_env(THEME_MODE_ENV_VAR, (THEME_DARK, THEME_LIGHT), THEME_AUTO)


def save_theme_mode_to_env(mode: str) -> None:
    if mode not in (THEME_AUTO, THEME_DARK, THEME_LIGHT):
        mode = THEME_AUTO
    _save_unless_default(THEME_MODE_ENV_VAR, mode, THEME_AUTO)


def get_confirm_clear() -> bool:
    return _get_flag_env(CONFIRM_CLEAR_ENV_VAR, default=True)


def save_confirm_clear_to_env(confirm: bool) -> None:
    _save_flag_env(CONFIRM_CLEAR_ENV_VAR, confirm, default=True)


def get_open_report() -> bool | None:
    """Whether to open a saved report without asking; None (no setting) asks."""
    return _read_flag(OPEN_REPORT_ENV_VAR)


def save_open_report_to_env(open_report: bool | None) -> None:
    if open_report is None:
        _remove_env(OPEN_REPORT_ENV_VAR)
    else:
        _save_env(OPEN_REPORT_ENV_VAR, "1" if open_report else "0")


def get_setup_done() -> bool:
    return _get_flag_env(SETUP_DONE_ENV_VAR, default=False)


def save_setup_done_to_env(done: bool) -> None:
    _save_flag_env(SETUP_DONE_ENV_VAR, done, default=False)


def remove_api_key_from_env() -> bool:
    return _remove_env(API_KEY_ENV_VAR)


def _remove_env(var: str) -> bool:
    """Take a setting out of .env (deleting the file once it's empty) and out of this process."""
    removed = False
    if DOTENV_PATH.exists():
        _drop_byte_order_mark()  # or a setting on the first line isn't found
        if var in dotenv.dotenv_values(DOTENV_PATH):
            removed, _ = dotenv.unset_key(DOTENV_PATH, var)
        if not DOTENV_PATH.read_text(encoding="utf-8").strip():
            DOTENV_PATH.unlink()
    os.environ.pop(var, None)
    return bool(removed)
