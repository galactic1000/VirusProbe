"""Shared pytest fixtures for VirusProbe tests."""

import os
import queue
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
    """Anything a test saves goes to a scratch .env, never the real one with the user's key; and
    the settings it puts in this process's environment are undone afterwards."""
    monkeypatch.setattr("common.env.DOTENV_PATH", tmp_path / ".env")
    with mock.patch.dict(os.environ):
        yield


@pytest.fixture(autouse=True)
def no_real_virustotal(monkeypatch) -> None:
    """Fail loudly if any test would talk to the real VirusTotal API."""

    def _refuse(*_args, **_kwargs):
        raise AssertionError("test tried to create a real vt.Client; use the fake_vt fixture")

    monkeypatch.setattr(vt, "Client", _refuse)


@pytest.fixture(autouse=True)
def no_quota_retry_wait(monkeypatch) -> None:
    """Retry a QuotaExceededError at once instead of after a minute."""
    monkeypatch.setattr(rate_limit, "QUOTA_RETRY_DELAY", 0.0)


@pytest.fixture
def terminal_width(monkeypatch) -> None:
    """Pin the CLI's terminal width so wrapped output is the same on every machine.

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
    """Create a file under tmp_path and return its path."""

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
    app.view.entry_var.get.return_value = ""  # the input box starts empty
    app.scanners = mocker.MagicMock()
    app.runner = mocker.MagicMock()
    app.cancel_event = Event()
    app.busy = None
    app.closing = False
    app._progress = [0, 0]
    app._inbox = queue.SimpleQueue()
    app._report_dir = "."
    return app


@pytest.fixture(scope="session")
def tk_root():
    """One Tk for the whole run, as in the app. On Windows, a second Tcl interpreter in a process
    whose output pytest captures to files now and then fails to read Tcl's own scripts."""
    import tkinter as tk

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"needs a display: {exc}")
    root.withdraw()
    yield root
    root.destroy()
