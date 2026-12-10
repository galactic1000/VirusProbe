"""Shared default values for scanning services."""


DEFAULT_SCAN_WORKERS = 4
DEFAULT_REQUESTS_PER_MINUTE = 4
DEFAULT_UPLOAD_TIMEOUT_MINUTES = 20


def default_workers(requests_per_minute: int) -> int:
    """Workers when none are set: one per request a minute (more would only wait for a slot)."""
    return requests_per_minute or DEFAULT_SCAN_WORKERS
