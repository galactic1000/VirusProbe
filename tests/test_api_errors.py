import pytest
import vt

from common import describe_error
from common.api_errors import is_batch_fatal_api_error


@pytest.mark.parametrize(("exc", "expected"), [
    (vt.APIError("WrongCredentialsError", "Wrong API key"), "Wrong API key (WrongCredentialsError)"),
    (vt.APIError("QuotaExceededError", ""), "QuotaExceededError"),
    (RuntimeError("network down"), "network down"),
    (TimeoutError(), "TimeoutError"),
])
def test_describe_error(exc, expected) -> None:
    assert describe_error(exc) == expected


@pytest.mark.parametrize(("code", "fatal"), [
    ("QuotaExceededError", True),
    ("WrongCredentialsError", True),
    ("NotFoundError", False),
    ("TransientError", False),
])
def test_batch_fatal_codes(code, fatal) -> None:
    assert is_batch_fatal_api_error(vt.APIError(code, "")) is fatal
    assert is_batch_fatal_api_error(RuntimeError(code)) is False
