"""SQLite cache of VirusTotal lookups, so repeat scans don't spend API quota."""

import itertools
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import NamedTuple

from .env import BASE_DIR
from .models import Stats

CACHE_DB: Path = BASE_DIR / ".cache" / "vt_cache.db"

_DAY = 24 * 60 * 60
_SCHEMA_VERSION = 2  # version 1 was the hash-only "scans" table
_PRUNE_EVERY_WRITES = 50
_BUSY_TIMEOUT = 5.0  # seconds a write waits while another thread's write finishes


class CacheEntry(NamedTuple):
    stats: Stats | None  # None: VirusTotal had no record
    details: dict[str, str]


class ScanCache:
    """Maps a lookup key (e.g. "file:<sha256>", "domain:example.com") to its last result.

    Safe to use from several threads at once: the scanner calls it from worker threads via
    asyncio.to_thread. Each thread gets its own connection, made the first time it uses the cache,
    and in WAL mode a read never waits for another thread's write; two writes take turns, with
    SQLite waiting up to _BUSY_TIMEOUT for the other to finish.
    """

    def __init__(
        self,
        path: Path,
        *,
        found_ttl: int = 7 * _DAY,
        not_found_ttl: int = _DAY,  # unknown items may be submitted by someone else soon
        max_rows: int = 10_000,
    ) -> None:
        self.path = path
        self._found_ttl = found_ttl
        self._not_found_ttl = not_found_ttl
        self._max_rows = max_rows
        self._local = threading.local()  # this thread's (generation, connection)
        self._connections: list[sqlite3.Connection] = []  # every thread's, so close() can close them all
        # Only taken to open or close the cache and to add a thread's connection, never to read or write.
        self._connections_lock = threading.Lock()
        self._generation = 0  # bumped by close(), so threads stop using the connections it closed
        self._is_open = False
        self._writes = itertools.count(1)  # safe to share: each next() is a single step

    def open(self) -> None:
        with self._connections_lock:
            if self._is_open:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            try:
                conn = self._connect(set_up=True)
            except sqlite3.OperationalError:
                raise  # e.g. locked or read-only: the file itself is fine
            except sqlite3.DatabaseError:
                # Damaged (e.g. by a sync tool): it only holds a cache, so start afresh.
                self._delete_files()
                conn = self._connect(set_up=True)
            self._adopt(conn)
            self._is_open = True

    def _delete_files(self) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            self.path.with_name(self.path.name + suffix).unlink(missing_ok=True)

    def _connect(self, *, set_up: bool = False) -> sqlite3.Connection:
        """A new connection. The first, made by open(), also sets the file up."""
        # check_same_thread=False only so close() can close every thread's connection; each one is
        # otherwise only used by the thread that made it.
        conn = sqlite3.connect(self.path, timeout=_BUSY_TIMEOUT, check_same_thread=False)
        try:
            conn.execute("PRAGMA synchronous=NORMAL")  # per connection
            if set_up:
                conn.execute("PRAGMA journal_mode=WAL")  # kept in the file, so once is enough
                if conn.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION:
                    conn.executescript(
                        f"""
                        DROP TABLE IF EXISTS scans;
                        DROP TABLE IF EXISTS lookups;
                        CREATE TABLE lookups (
                            key TEXT PRIMARY KEY,
                            malicious INTEGER,
                            suspicious INTEGER,
                            harmless INTEGER,
                            undetected INTEGER,
                            details TEXT NOT NULL DEFAULT '{{}}',
                            saved_at INTEGER NOT NULL
                        ) WITHOUT ROWID;
                        CREATE INDEX lookups_saved_at ON lookups(saved_at);
                        PRAGMA user_version = {_SCHEMA_VERSION};
                        """
                    )
                self._prune(conn)
                conn.commit()
        except sqlite3.Error:
            conn.close()
            raise
        return conn

    def _adopt(self, conn: sqlite3.Connection) -> None:
        """Make `conn` this thread's connection. Called with _connections_lock held."""
        self._connections.append(conn)
        self._local.connection = (self._generation, conn)

    def close(self) -> None:
        """Close every thread's connection. Call it once no thread is using the cache."""
        with self._connections_lock:
            for conn in self._connections:
                conn.close()
            self._connections.clear()
            self._generation += 1
            self._is_open = False

    def get(self, key: str) -> CacheEntry | None:
        row = self._connection().execute(
            "SELECT malicious, suspicious, harmless, undetected, details, saved_at FROM lookups WHERE key = ?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        *counts, details, saved_at = row
        found = counts[0] is not None
        if time.time() - saved_at > (self._found_ttl if found else self._not_found_ttl):
            return None  # expired rows are removed by the next prune
        return CacheEntry(Stats(*counts) if found else None, json.loads(details))

    def put(self, key: str, stats: Stats | None, details: dict[str, str] | None = None) -> None:
        counts = tuple(stats) if stats is not None else (None, None, None, None)
        conn = self._connection()
        with conn:  # one transaction: committed at the end, or rolled back on an error
            conn.execute(
                "INSERT OR REPLACE INTO lookups VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key, *counts, json.dumps(details or {}), int(time.time())),
            )
            if next(self._writes) % _PRUNE_EVERY_WRITES == 0:
                self._prune(conn)

    def delete(self, key: str) -> None:
        conn = self._connection()
        with conn:
            conn.execute("DELETE FROM lookups WHERE key = ?", (key,))

    def clear(self) -> int:
        conn = self._connection()
        with conn:
            deleted = conn.execute("DELETE FROM lookups").rowcount
        # Shrink the WAL file too. If another thread is reading, SQLite does what it can and says so,
        # rather than failing.
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return deleted

    def _connection(self) -> sqlite3.Connection:
        """This thread's connection, made the first time the thread uses the cache."""
        mine = getattr(self._local, "connection", None)
        if mine is not None and mine[0] == self._generation:
            return mine[1]
        with self._connections_lock:
            if not self._is_open:
                raise RuntimeError("ScanCache.open() has not been called")
            conn = self._connect()
            self._adopt(conn)
        return conn

    def _prune(self, conn: sqlite3.Connection) -> None:
        now = int(time.time())
        conn.execute(
            "DELETE FROM lookups WHERE saved_at < CASE WHEN malicious IS NULL THEN ? ELSE ? END",
            (now - self._not_found_ttl, now - self._found_ttl),
        )
        conn.execute(
            "DELETE FROM lookups WHERE key IN (SELECT key FROM lookups ORDER BY saved_at DESC LIMIT -1 OFFSET ?)",
            (self._max_rows,),
        )
