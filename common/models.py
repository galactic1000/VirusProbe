from dataclasses import dataclass, field
from enum import StrEnum
from typing import NamedTuple
lazy from collections.abc import Callable
lazy from typing import Any

from .defaults import DEFAULT_REQUESTS_PER_MINUTE, DEFAULT_UPLOAD_TIMEOUT_MINUTES


class ScanTargetKind(StrEnum):
    FILE = "file"
    HASH = "hash"
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    DIRECTORY = "directory"

    @property
    def label(self) -> str:
        """How the CLI and GUI name it: "URL", "Folder"."""
        return _KIND_LABELS[self]


_KIND_LABELS = frozendict({
    ScanTargetKind.FILE: "File",
    ScanTargetKind.HASH: "Hash",
    ScanTargetKind.URL: "URL",
    ScanTargetKind.DOMAIN: "Domain",
    ScanTargetKind.IP: "IP",
    ScanTargetKind.DIRECTORY: "Folder",
})


class ResultStatus(StrEnum):
    OK = "ok"
    ERROR = "error"
    CANCELLED = "cancelled"
    NOT_FOUND = "not_found"  # VirusTotal has no record of it


class ThreatLevel(StrEnum):
    CLEAN = "Clean"
    MALICIOUS = "Malicious"
    SUSPICIOUS = "Suspicious"
    NOT_FOUND = "Not found"  # no record, so no verdict; not the engines' "undetected" count
    ERROR = "Error"
    CANCELLED = "Cancelled"


class Stats(NamedTuple):
    """Engine verdict counts from VirusTotal's last_analysis_stats."""

    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


@dataclass(frozen=True, slots=True)
class ScanTarget:
    kind: ScanTargetKind
    value: str
    recursive: bool = False  # directories only

    @classmethod
    def from_file_path(cls, path: str) -> ScanTarget:
        return cls(ScanTargetKind.FILE, path)

    @classmethod
    def from_hash(cls, value: str) -> ScanTarget:
        return cls(ScanTargetKind.HASH, value)

    @classmethod
    def from_directory(cls, path: str, recursive: bool = False) -> ScanTarget:
        return cls(ScanTargetKind.DIRECTORY, path, recursive)


@dataclass(frozen=True, slots=True)
class ScanResult:
    item: str  # file path, or the normalised hash / URL / domain / IP
    kind: ScanTargetKind
    file_hash: str = ""  # SHA-256 for files, the hash itself for hash lookups
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    threat_level: ThreatLevel = ThreatLevel.CLEAN
    status: ResultStatus = ResultStatus.OK
    message: str = ""
    reason: str = ""  # why it got its verdict, e.g. "3 of 92 engines flag it as malicious; ..."
    was_cached: bool = False
    was_uploaded: bool = False
    details: frozendict[str, str] = field(default_factory=frozendict, compare=False)

    @property
    def stats(self) -> Stats:
        return Stats(self.malicious, self.suspicious, self.harmless, self.undetected)

    @property
    def hits(self) -> str:
        """Like VirusTotal's own "x/y": engines calling it malicious, out of all that answered."""
        return f"{self.malicious}/{sum(self.stats)}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "item": self.item,
            "type": self.kind.value,
            "file_hash": self.file_hash,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "harmless": self.harmless,
            "undetected": self.undetected,
            "threat_level": self.threat_level,
            "status": self.status,
            "message": self.message,
            "reason": self.reason,
            "was_cached": self.was_cached,
            "was_uploaded": self.was_uploaded,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class ScannerConfig:
    requests_per_minute: int = DEFAULT_REQUESTS_PER_MINUTE
    max_workers: int | None = None  # None: match requests_per_minute
    upload_timeout_minutes: int = DEFAULT_UPLOAD_TIMEOUT_MINUTES
    # Upload unknown files / submit unknown URLs for analysis instead of reporting "Not found".
    upload_not_found: bool = False
    upload_filter: Callable[[str], bool] | None = field(default=None, compare=False)
