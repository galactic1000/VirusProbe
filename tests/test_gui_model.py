"""Settings saved in .env, and the shared ScannerService."""

import pytest

from common import env
from common.cache import ScanCache
from common.models import Stats
from gui.model import Scanners, Settings


def test_load_ignores_malformed_key(monkeypatch) -> None:
    monkeypatch.setenv("VT_API_KEY", "not-a-key")
    settings, bad_key = Settings.load()
    assert settings.api_key is None and bad_key


@pytest.mark.parametrize(("rpm", "workers", "saved_workers"), [
    (4, 4, None),  # the default: not saved, so it follows the rate
    (0, 4, None),  # no rate limit: the default is 4
    (500, 4, 4),  # chosen by hand
])
def test_save_leaves_out_a_default_worker_count(mocker, rpm, workers, saved_workers) -> None:
    save_workers = mocker.patch("gui.model.save_workers_to_env")
    Settings(requests_per_minute=rpm, workers=workers).save()
    save_workers.assert_called_once_with(saved_workers)


def test_scanner_config_follows_upload_mode() -> None:
    assert Settings(upload_mode="auto").scanner_config().upload_not_found
    assert not Settings(upload_mode="manual").scanner_config().upload_not_found


def test_scanners_reused_until_settings_change(tmp_path) -> None:
    scanners = Scanners(tmp_path / "cache.db")
    config = Settings().scanner_config()
    first = scanners.get("a" * 64, config)
    assert scanners.get("a" * 64, config) is first
    assert scanners.get("b" * 64, config) is not first
    assert scanners.get("b" * 64, Settings(workers=9).scanner_config()) is not first
    scanners.close()


def test_clear_cache(tmp_path) -> None:
    db = tmp_path / "cache.db"
    cache = ScanCache(db)
    cache.open()
    cache.put("domain:a.example.com", Stats(0, 0, 1, 0))
    cache.close()
    assert Scanners(db).clear_cache() == 1


def test_settings_survive_a_restart_and_defaults_write_nothing() -> None:
    changed = Settings(
        api_key="a" * 64, requests_per_minute=0, workers=8, upload_timeout_minutes=5, upload_mode="auto",
        theme_mode="dark", confirm_clear=False, open_report=False, setup_done=True,
    )
    changed.save()
    env.use_env_file_only()  # as the next start does: only what's in the file
    assert Settings.load() == (changed, False)
    Settings().save()
    assert not env.DOTENV_PATH.exists()
    env.use_env_file_only()
    assert Settings.load() == (Settings(), False)
