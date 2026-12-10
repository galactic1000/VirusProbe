"""Shared scanning backend for CLI and GUI."""

from .api_errors import describe_error
from .cache import CACHE_DB
from .defaults import DEFAULT_REQUESTS_PER_MINUTE, DEFAULT_SCAN_WORKERS, DEFAULT_UPLOAD_TIMEOUT_MINUTES, default_workers
from .env import (
    API_KEY_RULE,
    BASE_DIR,
    THEME_AUTO,
    THEME_DARK,
    THEME_LIGHT,
    UPLOAD_AUTO,
    UPLOAD_MANUAL,
    UPLOAD_NEVER,
    get_api_key,
    get_requests_per_minute,
    get_theme_mode,
    get_upload_mode,
    get_upload_timeout_minutes,
    get_workers,
    is_valid_api_key,
    remove_api_key_from_env,
    save_api_key_to_env,
    save_requests_per_minute_to_env,
    save_theme_mode_to_env,
    save_upload_mode_to_env,
    save_upload_timeout_minutes_to_env,
    save_workers_to_env,
)
from .models import ResultStatus, ScannerConfig, ScanResult, ScanTarget, ScanTargetKind, Stats, ThreatLevel
from .reporting import REPORT_FORMATS, build_summary, format_for_path, write_report
from .service import ScannerService
from .service_results import detail_label
from .targets import detect, indicator_lines, normalize, refang, unique

TOOL_NAME = "VirusProbe"
TOOL_VERSION = "1.2.3"  # release.yml checks that a release's tag matches this

__all__ = [
    "API_KEY_RULE",
    "BASE_DIR",
    "CACHE_DB",
    "DEFAULT_REQUESTS_PER_MINUTE",
    "DEFAULT_SCAN_WORKERS",
    "DEFAULT_UPLOAD_TIMEOUT_MINUTES",
    "REPORT_FORMATS",
    "THEME_AUTO",
    "THEME_DARK",
    "THEME_LIGHT",
    "TOOL_NAME",
    "TOOL_VERSION",
    "UPLOAD_AUTO",
    "UPLOAD_MANUAL",
    "UPLOAD_NEVER",
    "ResultStatus",
    "ScanResult",
    "ScanTarget",
    "ScanTargetKind",
    "ScannerConfig",
    "ScannerService",
    "Stats",
    "ThreatLevel",
    "build_summary",
    "default_workers",
    "describe_error",
    "detail_label",
    "detect",
    "format_for_path",
    "get_api_key",
    "get_requests_per_minute",
    "get_theme_mode",
    "get_upload_mode",
    "get_upload_timeout_minutes",
    "get_workers",
    "indicator_lines",
    "is_valid_api_key",
    "normalize",
    "refang",
    "remove_api_key_from_env",
    "save_api_key_to_env",
    "save_requests_per_minute_to_env",
    "save_theme_mode_to_env",
    "save_upload_mode_to_env",
    "save_upload_timeout_minutes_to_env",
    "save_workers_to_env",
    "unique",
    "write_report",
]
