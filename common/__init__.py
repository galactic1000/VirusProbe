lazy from .api_errors import describe_error
lazy from .cache import CACHE_DB
lazy from .defaults import (
    DEFAULT_REQUESTS_PER_MINUTE, DEFAULT_SCAN_WORKERS, DEFAULT_UPLOAD_TIMEOUT_MINUTES, default_workers
)
lazy from .env import (
    API_KEY_RULE, THEME_AUTO, THEME_DARK, THEME_LIGHT, UPLOAD_AUTO, UPLOAD_MANUAL, UPLOAD_NEVER, get_api_key,
    get_confirm_clear, get_open_report, get_requests_per_minute, get_setup_done, get_theme_mode, get_upload_mode,
    get_upload_timeout_minutes, get_workers, is_valid_api_key, remove_api_key_from_env, save_api_key_to_env,
    save_confirm_clear_to_env, save_open_report_to_env, save_requests_per_minute_to_env, save_setup_done_to_env,
    save_theme_mode_to_env, save_upload_mode_to_env, save_upload_timeout_minutes_to_env, save_workers_to_env,
    use_env_file_only
)
lazy from .models import ResultStatus, ScannerConfig, ScanResult, ScanTarget, ScanTargetKind, ThreatLevel
lazy from .reporting import REPORT_FORMATS, build_summary, format_for_path, write_report
lazy from .service import ScannerService
lazy from .service_results import detail_label
lazy from .targets import detect, indicator_lines, unique

TOOL_NAME = "VirusProbe"
TOOL_VERSION = "1.4.11"  # release.yml checks that a release's tag matches this

__all__ = [
    "API_KEY_RULE",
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
    "ThreatLevel",
    "build_summary",
    "default_workers",
    "describe_error",
    "detail_label",
    "detect",
    "format_for_path",
    "get_api_key",
    "get_confirm_clear",
    "get_open_report",
    "get_requests_per_minute",
    "get_setup_done",
    "get_theme_mode",
    "get_upload_mode",
    "get_upload_timeout_minutes",
    "get_workers",
    "indicator_lines",
    "is_valid_api_key",
    "remove_api_key_from_env",
    "save_api_key_to_env",
    "save_confirm_clear_to_env",
    "save_open_report_to_env",
    "save_requests_per_minute_to_env",
    "save_setup_done_to_env",
    "save_theme_mode_to_env",
    "save_upload_mode_to_env",
    "save_upload_timeout_minutes_to_env",
    "save_workers_to_env",
    "unique",
    "use_env_file_only",
    "write_report",
]
