"""Shared VirusTotal API error classification."""

import vt


NOT_FOUND_ERROR_CODE = "NotFoundError"
QUOTA_EXCEEDED_ERROR_CODE = "QuotaExceededError"

# Errors that will fail every remaining request too, so the whole batch stops.
BATCH_FATAL_API_ERROR_CODES = frozenset({
    QUOTA_EXCEEDED_ERROR_CODE,
    "WrongCredentialsError",  # the key is wrong
    "AuthenticationRequiredError",  # no key was sent
    "UserNotActiveError",  # the account behind the key is deactivated
    "ForbiddenError",
})


def is_batch_fatal_api_error(exc: BaseException) -> bool:
    return isinstance(exc, vt.APIError) and exc.code in BATCH_FATAL_API_ERROR_CODES


def describe_error(exc: BaseException) -> str:
    """Human-readable message; vt.APIError otherwise prints as a raw (code, message) tuple."""
    if isinstance(exc, vt.APIError):
        return f"{exc.message} ({exc.code})" if exc.message else exc.code
    return str(exc) or type(exc).__name__
