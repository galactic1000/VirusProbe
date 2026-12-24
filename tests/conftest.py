import os
import queue
import tkinter as tk
from threading import Event
from unittest import mock

import pytest
import vt

from common import rate_limit
from common.models import ScannerConfig
from common.service import ScannerService
from gui.app import VirusProbeGUI
from gui.model import Settings
from gui.state import ItemList
from tests.helpers import FakeRateLimiter, FakeVT


@pytest.fixture(autouse=True)
def no_real_env_file(monkeypatch, tmp_path):
    """Saves go to a scratch .env, never the real one, and environment changes are undone."""
    monkeypatch.setattr("common.env.DOTENV_PATH", tmp_path / ".env")
    with mock.patch.dict(os.environ):
        for name in [name for name in os.environ if name.startswith("VT_")]:  # the real .env loads on import
            del os.environ[name]
        yield


@pytest.fixture(autouse=True)
def no_real_virustotal(monkeypatch) -> None:
    """Fail loudly if any test would talk to the real VirusTotal API."""

    class _Refuse:  # so isinstance(client, vt.Client) works
        def __init__(self, *_args, **_kwargs):
            raise AssertionError("test tried to create a real vt.Client; use the fake_vt fixture")

    monkeypatch.setattr(vt, "Client", _Refuse)


@pytest.fixture(autouse=True)
def no_quota_retry_wait(monkeypatch) -> None:
    """Retry a QuotaExceededError at once instead of after a minute."""
    monkeypatch.setattr(rate_limit, "QUOTA_RETRY_DELAY", 0.0)


@pytest.fixture(autouse=True)
def no_hidden_errors(monkeypatch):
    """Fail the test if a button, key, or timer callback crashes, which Tk only prints."""
    errors = []
    monkeypatch.setattr(tk.Tk, "report_callback_exception", lambda _root, _type, error, _trace: errors.append(error))
    yield
    if errors:
        raise errors[0]


@pytest.fixture
def terminal_width(monkeypatch) -> None:
    """Pin the CLI's width so output wraps the same everywhere.

    Opt in per module with `pytestmark = pytest.mark.usefixtures("terminal_width")`."""
    monkeypatch.setattr("cli.display._width", lambda: 100)


@pytest.fixture
def fake_vt() -> FakeVT:
    return FakeVT()


@pytest.fixture
def make_scanner(tmp_path, fake_vt):
    """Build a ScannerService wired to `fake_vt`, with no rate limit, closed after the test."""
    services = []

    def _make(**config) -> ScannerService:
        config.setdefault("requests_per_minute", 0)
        service = ScannerService(
            api_key="a" * 64,
            cache_db=tmp_path / "cache" / "vt_cache.db",
            config=ScannerConfig(**config),
            client_factory=lambda _key: fake_vt,
        )
        services.append(service)
        return service

    yield _make
    for service in services:
        service.close()


@pytest.fixture
def limiter(mocker) -> FakeRateLimiter:
    return FakeRateLimiter(mocker)


@pytest.fixture
def file_factory(tmp_path):
    def _make(name: str, contents: bytes = b"x"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
        return path

    return _make


@pytest.fixture
def app_stub(mocker):
    """A VirusProbeGUI with no window: a mock view and runner, real item list and settings."""
    app = object.__new__(VirusProbeGUI)
    app.settings = Settings(api_key="a" * 64)
    app.items = ItemList()
    app.view = mocker.MagicMock()
    app.view.selected_iids.return_value = []
    app.scanners = mocker.MagicMock()
    app.runner = mocker.MagicMock()
    app.cancel_event = Event()
    app.busy = None
    app.closing = False
    app._progress = [0, 0]
    app._stale = False
    app._inbox = queue.SimpleQueue()
    app._report_dir = "."
    return app


@pytest.fixture(scope="session")
def tk_root():
    """One Tk for the whole run, as in the app: on Windows a second one sometimes fails to start."""
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"needs a display: {exc}")
    root.withdraw()
    yield root
    root.destroy()
