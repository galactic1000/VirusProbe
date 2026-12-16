"""GUI settings (stored in .env) and the scanner they configure."""

from dataclasses import dataclass
lazy from pathlib import Path

from common import (
    DEFAULT_REQUESTS_PER_MINUTE,
    DEFAULT_SCAN_WORKERS,
    DEFAULT_UPLOAD_TIMEOUT_MINUTES,
    THEME_AUTO,
    UPLOAD_NEVER,
)
lazy from common import (
    UPLOAD_AUTO,
    ScannerConfig,
    ScannerService,
    default_workers,
    get_api_key,
    get_confirm_clear,
    get_open_report,
    get_requests_per_minute,
    get_setup_done,
    get_theme_mode,
    get_upload_mode,
    get_upload_timeout_minutes,
    get_workers,
    is_valid_api_key,
    remove_api_key_from_env,
    save_api_key_to_env,
    save_confirm_clear_to_env,
    save_open_report_to_env,
    save_requests_per_minute_to_env,
    save_setup_done_to_env,
    save_theme_mode_to_env,
    save_upload_mode_to_env,
    save_upload_timeout_minutes_to_env,
    save_workers_to_env,
)
lazy from common.cache import ScanCache
lazy from common.defaults import or_default


@dataclass(frozen=True, slots=True)
class Settings:
    api_key: str | None = None
    requests_per_minute: int = DEFAULT_REQUESTS_PER_MINUTE
    workers: int = DEFAULT_SCAN_WORKERS
    upload_timeout_minutes: int = DEFAULT_UPLOAD_TIMEOUT_MINUTES
    upload_mode: str = UPLOAD_NEVER
    theme_mode: str = THEME_AUTO
    confirm_clear: bool = True  # ask before Clear list empties the list
    open_report: bool | None = None  # after saving a report: open it, don't, or ask (None)
    setup_done: bool = False  # the setup was saved or skipped, so it doesn't open at startup

    @classmethod
    def load(cls) -> tuple[Settings, bool]:
        """Read settings from the environment. The flag is set when a saved API key was malformed."""
        key = get_api_key()
        bad_key = bool(key) and not is_valid_api_key(key)
        rpm = or_default(get_requests_per_minute(), DEFAULT_REQUESTS_PER_MINUTE)
        settings = cls(
            api_key=None if bad_key else key,
            requests_per_minute=rpm,
            workers=or_default(get_workers(), default_workers(rpm)),
            upload_timeout_minutes=or_default(get_upload_timeout_minutes(), DEFAULT_UPLOAD_TIMEOUT_MINUTES),
            upload_mode=get_upload_mode(),
            theme_mode=get_theme_mode(),
            confirm_clear=get_confirm_clear(),
            open_report=get_open_report(),
            setup_done=get_setup_done(),
        )
        return settings, bad_key

    def save(self) -> None:
        if self.api_key:
            save_api_key_to_env(self.api_key)
        else:
            remove_api_key_from_env()
        save_requests_per_minute_to_env(self.requests_per_minute)
        # At the default, save nothing, so it keeps following requests per minute.
        save_workers_to_env(None if self.workers == default_workers(self.requests_per_minute) else self.workers)
        save_upload_timeout_minutes_to_env(self.upload_timeout_minutes)
        save_upload_mode_to_env(self.upload_mode)
        save_theme_mode_to_env(self.theme_mode)
        save_confirm_clear_to_env(self.confirm_clear)
        save_open_report_to_env(self.open_report)
        save_setup_done_to_env(self.setup_done)

    def scanner_config(self) -> ScannerConfig:
        return ScannerConfig(
            requests_per_minute=self.requests_per_minute,
            max_workers=self.workers,
            upload_timeout_minutes=self.upload_timeout_minutes,
            upload_not_found=self.upload_mode == UPLOAD_AUTO,
        )


class Scanners:
    """Hands out a ScannerService, reused while key and config stay the same, so the rate limit holds."""

    def __init__(self, cache_db: Path) -> None:
        self.cache_db = cache_db
        self._scanner: ScannerService | None = None
        self._identity: tuple[str, ScannerConfig] | None = None

    def get(self, api_key: str, config: ScannerConfig) -> ScannerService:
        if self._scanner is None or self._identity != (api_key, config):
            self.close()
            self._scanner = ScannerService(api_key, self.cache_db, config)
            self._identity = (api_key, config)
        return self._scanner

    def clear_cache(self) -> int:
        cache = ScanCache(self.cache_db)
        cache.open()
        try:
            return cache.clear()
        finally:
            cache.close()

    def close(self) -> None:
        if self._scanner is not None:
            self._scanner.close()
        self._scanner = None
        self._identity = None
