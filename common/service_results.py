"""Building ScanResults from VirusTotal objects. The verdict rule itself is in verdicts.py."""

from datetime import UTC, datetime
lazy from collections.abc import Mapping
lazy from datetime import timedelta
lazy from typing import Any

from .models import ScanTargetKind
lazy from .models import ResultStatus, ScanResult, Stats, ThreatLevel
lazy from .verdicts import judge

# Detail fields worth showing per lookup type: (VirusTotal attribute, our label).
_FILE_DETAILS = (
    ("popular_threat_classification", "threat_label"),
    ("type_description", "file_type"),
    ("meaningful_name", "name"),
    ("first_submission_date", "first_seen"),
)
_DETAIL_FIELDS: frozendict[ScanTargetKind, tuple[tuple[str, str], ...]] = frozendict({
    ScanTargetKind.FILE: _FILE_DETAILS,
    ScanTargetKind.HASH: _FILE_DETAILS,
    ScanTargetKind.URL: (
        ("title", "title"),
        ("last_final_url", "final_url"),
        ("categories", "categories"),
        ("reputation", "reputation"),
    ),
    ScanTargetKind.DOMAIN: (
        ("categories", "categories"),
        ("registrar", "registrar"),
        ("creation_date", "created"),
        ("reputation", "reputation"),
    ),
    ScanTargetKind.IP: (
        ("country", "country"),
        ("as_owner", "network_owner"),
        ("network", "network"),
        ("reputation", "reputation"),
    ),
})
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_DETAIL_LABELS = frozendict({"sha256": "SHA-256", "final_url": "Final URL"})


def detail_label(key: str) -> str:
    """How the CLI and GUI show a detail: "final_url" -> "Final URL", "network_owner" -> "Network owner"."""
    return _DETAIL_LABELS.get(key) or key.replace("_", " ").capitalize()


def _count(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0  # a missing or odd count mustn't take the whole scan down


def extract_stats(stats: Mapping[str, Any]) -> Stats:
    return Stats(*(_count(stats.get(name)) for name in Stats._fields))


def _categories(by_vendor: Mapping[Any, Any]) -> str:
    """{"Sophos": "reference", "alphaMountain.ai": "Education, Reference (alphaMountain.ai)"}
    -> "education, reference": one list, without vendor tags or case-only duplicates."""
    found = set()
    for vendor, text in by_vendor.items():
        for category in str(text).removesuffix(f" ({vendor})").split(","):
            if category := category.strip().lower():
                found.add(category)
    return ", ".join(sorted(found))


def _most_common(entries: Any) -> str:
    """[{"count": 5, "value": "trojan"}, {"count": 2, "value": "dropper"}] -> "trojan"."""
    if not isinstance(entries, list):
        return ""
    ranked = [entry for entry in entries if isinstance(entry, Mapping) and entry.get("value")]
    if not ranked:
        return ""
    top = max(ranked, key=lambda entry: _count(entry.get("count")))
    return str(top["value"])


def _threat_label(classification: Mapping[str, Any]) -> str:
    """VirusTotal's suggested label (e.g. "trojan.emotet/tiggre"), else category.name."""
    if label := classification.get("suggested_threat_label"):
        return str(label)
    parts = (_most_common(classification.get(field)) for field in ("popular_threat_category", "popular_threat_name"))
    return ".".join(part for part in parts if part)


def _date(timestamp: Any) -> str:
    if isinstance(timestamp, datetime):
        return timestamp.date().isoformat()
    # Not datetime.fromtimestamp: on Windows it rejects dates before 1970 (old WHOIS records).
    return (_EPOCH + timedelta(seconds=timestamp)).date().isoformat()


def _detail_text(attribute: str, value: Any) -> str:
    if attribute.endswith("_date"):
        return _date(value)
    if attribute == "popular_threat_classification" and isinstance(value, Mapping):
        return _threat_label(value)
    if isinstance(value, Mapping):  # vendor -> category; vt-py returns it as a UserDict, not a dict
        return _categories(value)
    return str(value)


def extract_details(kind: ScanTargetKind, obj: Any) -> dict[str, str]:
    details = {}
    for attribute, label in _DETAIL_FIELDS.get(kind, ()):
        value = obj.get(attribute)
        if value in (None, "", {}, []):
            continue
        try:
            text = _detail_text(attribute, value)
        except (TypeError, ValueError, OverflowError):
            continue  # one unreadable field is just left out
        if text:
            details[label] = text
    return details


def found_result(
    kind: ScanTargetKind,
    item: str,
    stats: Stats,
    *,
    file_hash: str = "",
    details: Mapping[str, str] | None = None,
    cached: bool = False,
    uploaded: bool = False,
) -> ScanResult:
    if uploaded:
        action = "Submitted" if kind is ScanTargetKind.URL else "Uploaded"
        message = f"{action} to VirusTotal and scanned"
    elif cached:
        message = "Using cached result"
    else:
        message = "Queried VirusTotal API"
    verdict = judge(kind, stats)
    return ScanResult(
        item=item,
        kind=kind,
        file_hash=file_hash,
        malicious=stats.malicious,
        suspicious=stats.suspicious,
        harmless=stats.harmless,
        undetected=stats.undetected,
        threat_level=verdict.level,
        message=message,
        reason=verdict.reason,
        was_cached=cached,
        was_uploaded=uploaded,
        details=frozendict(details or {}),
    )


def not_found_result(kind: ScanTargetKind, item: str, *, cached: bool = False) -> ScanResult:
    return ScanResult(
        item=item,
        kind=kind,
        threat_level=ThreatLevel.NOT_FOUND,
        status=ResultStatus.NOT_FOUND,
        message="No VirusTotal record found",
        was_cached=cached,
    )


def error_result(kind: ScanTargetKind, item: str, message: str) -> ScanResult:
    return ScanResult(
        item=item, kind=kind,
        threat_level=ThreatLevel.ERROR, status=ResultStatus.ERROR, message=message,
    )


def cancelled_result(kind: ScanTargetKind, item: str) -> ScanResult:
    return ScanResult(
        item=item, kind=kind,
        threat_level=ThreatLevel.CANCELLED, status=ResultStatus.CANCELLED, message="Cancelled by user",
    )
