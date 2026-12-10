import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from common.cache import ScanCache
from common.models import Stats

STATS = Stats(5, 1, 50, 10)


@pytest.fixture
def make_cache(tmp_path):
    caches = []

    def _make(**kwargs) -> ScanCache:
        cache = ScanCache(tmp_path / "vt_cache.db", **kwargs)
        cache.open()
        caches.append(cache)
        return cache

    yield _make
    for cache in caches:
        cache.close()


@pytest.fixture
def clock(monkeypatch):
    """Controllable time.time() for expiry tests."""
    now = [1_000_000.0]
    monkeypatch.setattr("common.cache.time.time", lambda: now[0])
    return now


def test_roundtrip(make_cache) -> None:
    cache = make_cache()
    cache.put("file:abc", STATS, {"threat_label": "trojan"})
    entry = cache.get("file:abc")
    assert entry.stats == STATS
    assert entry.details == {"threat_label": "trojan"}


def test_missing_key(make_cache) -> None:
    assert make_cache().get("file:nope") is None


def test_not_found_roundtrip(make_cache) -> None:
    cache = make_cache()
    cache.put("domain:example.com", None)
    entry = cache.get("domain:example.com")
    assert entry.stats is None and entry.details == {}


def test_put_overwrites(make_cache) -> None:
    cache = make_cache()
    cache.put("file:abc", None)
    cache.put("file:abc", STATS)
    assert cache.get("file:abc").stats == STATS


def test_persists_across_instances(make_cache) -> None:
    make_cache().put("ip:1.2.3.4", STATS)
    assert make_cache().get("ip:1.2.3.4").stats == STATS


def test_found_entries_expire(make_cache, clock) -> None:
    cache = make_cache(found_ttl=100)
    cache.put("file:abc", STATS)
    clock[0] += 99
    assert cache.get("file:abc") is not None
    clock[0] += 2
    assert cache.get("file:abc") is None


def test_not_found_entries_expire_sooner(make_cache, clock) -> None:
    cache = make_cache(found_ttl=1000, not_found_ttl=10)
    cache.put("file:found", STATS)
    cache.put("file:missing", None)
    clock[0] += 11
    assert cache.get("file:found") is not None
    assert cache.get("file:missing") is None


def test_open_prunes_expired_rows(make_cache, clock, tmp_path) -> None:
    make_cache(found_ttl=10).put("file:old", STATS)
    clock[0] += 11
    make_cache(found_ttl=10)
    with closing(sqlite3.connect(tmp_path / "vt_cache.db")) as conn:
        assert conn.execute("SELECT COUNT(*) FROM lookups").fetchone()[0] == 0


def test_row_cap_keeps_newest(make_cache, clock, tmp_path) -> None:
    cache = make_cache(max_rows=3)
    for i in range(5):
        clock[0] += 1
        cache.put(f"file:{i}", STATS)
    make_cache(max_rows=3)  # pruning happens on open and every 50 writes
    assert [cache.get(f"file:{i}") is not None for i in range(5)] == [False, False, True, True, True]


def test_delete(make_cache) -> None:
    cache = make_cache()
    cache.put("file:a", STATS)
    cache.put("file:b", STATS)
    cache.delete("file:a")
    cache.delete("file:missing")  # nothing to delete is fine
    assert cache.get("file:a") is None and cache.get("file:b") is not None


def test_clear(make_cache) -> None:
    cache = make_cache()
    cache.put("file:a", STATS)
    cache.put("file:b", None)
    assert cache.clear() == 2
    assert cache.get("file:a") is None


def test_replaces_old_schema(tmp_path) -> None:
    conn = sqlite3.connect(tmp_path / "vt_cache.db")
    conn.execute("CREATE TABLE scans (hash BLOB PRIMARY KEY, stats BLOB)")
    conn.commit()
    conn.close()
    cache = ScanCache(tmp_path / "vt_cache.db")
    cache.open()
    cache.put("file:abc", STATS)
    assert cache.get("file:abc").stats == STATS
    cache.close()


def test_use_before_open_is_an_error(tmp_path) -> None:
    with pytest.raises(RuntimeError, match="open"):
        ScanCache(tmp_path / "db").get("file:abc")


def test_a_corrupt_cache_file_is_rebuilt(tmp_path) -> None:
    path = tmp_path / "vt_cache.db"
    path.write_bytes(b"not a database" * 100)
    cache = ScanCache(path)
    cache.open()
    try:
        cache.put("file:abc", Stats(1, 0, 0, 0))
        assert cache.get("file:abc").stats == Stats(1, 0, 0, 0)
    finally:
        cache.close()


def test_threads_see_each_others_writes(make_cache) -> None:
    cache = make_cache()
    with ThreadPoolExecutor(1) as writer, ThreadPoolExecutor(1) as reader:
        writer.submit(cache.put, "file:abc", STATS).result()
        assert reader.submit(cache.get, "file:abc").result().stats == STATS


def test_many_threads_write_at_once(make_cache) -> None:
    cache = make_cache()
    keys = [f"file:{i}" for i in range(400)]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda key: cache.put(key, STATS), keys))  # .map re-raises any error
        found = list(pool.map(cache.get, keys))
    assert all(entry is not None and entry.stats == STATS for entry in found)


def test_a_read_does_not_wait_for_a_write_in_progress(make_cache, tmp_path) -> None:
    cache = make_cache()
    cache.put("file:abc", STATS)
    with closing(sqlite3.connect(tmp_path / "vt_cache.db")) as other:
        other.execute("BEGIN IMMEDIATE")  # another connection is part-way through a write
        other.execute("DELETE FROM lookups")
        started = time.monotonic()
        assert cache.get("file:abc").stats == STATS  # the last committed state, at once
        assert time.monotonic() - started < 1  # rather than waiting out the busy timeout
        other.rollback()


def test_close_reaches_every_threads_connection(make_cache) -> None:
    cache = make_cache()
    with ThreadPoolExecutor(1) as worker:  # one thread, reused, like the scanner's helper threads
        worker.submit(cache.put, "file:abc", STATS).result()
        connections = list(cache._connections)
        assert len(connections) == 2  # open()'s and the worker's
        cache.close()
        for conn in connections:
            with pytest.raises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        with pytest.raises(RuntimeError, match="open"):
            worker.submit(cache.get, "file:abc").result()
        cache.open()  # the worker makes a fresh connection rather than reusing its closed one
        assert worker.submit(cache.get, "file:abc").result().stats == STATS
