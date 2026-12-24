import os
from unittest import mock

import pytest
import vt
from PySide6.QtWidgets import QApplication

from common import rate_limit
from common.models import ScannerConfig
from common.service import ScannerService
from gui import app as app_module
from gui.model import Settings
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


@pytest.fixture(scope="session")
def qapp():
    os.environ["QT_QPA_PLATFORM"] = "offscreen"  # no windows on screen, and no display needed
    app = QApplication([])
    app.setStyle("Fusion")
    return app


@pytest.fixture
def window(qapp, mocker):
    """The real window, with settings that save nowhere and scans that never start by themselves."""
    mocker.patch.object(Settings, "load", return_value=(Settings(api_key="a" * 64), False))
    mocker.patch.object(Settings, "save")
    mocker.patch.object(app_module, "Scanners")
    mocker.patch.object(app_module.asyncio, "create_task", side_effect=lambda batch: batch.close() or mocker.Mock())
    window = app_module.VirusProbeGUI()
    yield window
    window.busy = None
    window.close()
    window.deleteLater()
