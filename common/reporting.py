"""Writing scan reports as JSON, CSV, Markdown or plain text."""

import csv
import errno
import io
import json
import tempfile
import time
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from .models import ScanResult, ThreatLevel

_RULE_WIDTH = 72  # the ==== and ---- lines in a text report

_SUMMARY_KEYS = {
    ThreatLevel.CLEAN: "clean",
    ThreatLevel.SUSPICIOUS: "suspicious",
    ThreatLevel.MALICIOUS: "malicious",
    ThreatLevel.UNDETECTED: "undetected",
    ThreatLevel.ERROR: "errors",
    ThreatLevel.CANCELLED: "cancelled",
}
_CSV_COLUMNS = [
    "item", "type", "file_hash", "malicious", "suspicious", "harmless", "undetected",
    "threat_level", "reason", "status", "message", "details",
]
# Spreadsheet apps treat cells starting with these as formulas. Scanned file
# names are attacker-controlled, so neutralise them (OWASP CSV injection).
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def build_summary(results: Sequence[ScanResult]) -> dict[str, int]:
    summary = {"total": len(results), **dict.fromkeys(_SUMMARY_KEYS.values(), 0)}
    for result in results:
        summary[_SUMMARY_KEYS[result.threat_level]] += 1
    return summary


def _details_text(result: ScanResult) -> str:
    return "; ".join(f"{key}: {value}" for key, value in result.details.items())


def _csv_cell(value: object) -> object:
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def _md_cell(value: object) -> str:
    """Item names and page titles come from outside, so they mustn't be able to end a cell or
    a row: escape backslashes before pipes (else "\\|" ends the cell) and flatten every line break."""
    text = str(value).replace("\\", "\\\\").replace("|", "\\|")
    return " ".join(text.splitlines())


def _summary_lines(summary: dict[str, int], prefix: str) -> list[str]:
    order = ("total", "clean", "suspicious", "malicious", "undetected", "cancelled", "errors")
    return [f"{prefix}{key.capitalize()}: {summary[key]}" for key in order]


def _render_json(results: Sequence[ScanResult], generated_at: str) -> str:
    report = {
        "generated_at": generated_at,
        "summary": build_summary(results),
        "results": [result.to_dict() for result in results],
    }
    return json.dumps(report, indent=2)


def _render_csv(results: Sequence[ScanResult], _generated_at: str) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=_CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for result in results:
        row = {**result.to_dict(), "details": _details_text(result)}
        writer.writerow({key: _csv_cell(value) for key, value in row.items()})
    return buffer.getvalue()


def _render_md(results: Sequence[ScanResult], generated_at: str) -> str:
    lines = [
        "# VirusProbe Report",
        "",
        f"- Generated: {generated_at}",
        *_summary_lines(build_summary(results), "- "),
        "",
        "## Results",
        "",
        "| Item | Type | Malicious | Suspicious | Harmless | Undetected | Verdict | Why | Status | Details |",
        "|---|---|---:|---:|---:|---:|---|---|---|---|",
    ]
    lines.extend(
        f"| {_md_cell(r.item)} | {r.kind} | {r.malicious} | {r.suspicious} | {r.harmless} | {r.undetected} "
        f"| {r.threat_level} | {_md_cell(r.reason)} | {r.status} | {_md_cell(_details_text(r))} |"
        for r in results
    )
    return "\n".join(lines) + "\n"


def _render_txt(results: Sequence[ScanResult], generated_at: str) -> str:
    lines = [
        "VIRUSPROBE REPORT",
        "=" * _RULE_WIDTH,
        f"Generated: {generated_at}",
        *_summary_lines(build_summary(results), ""),
        "",
        "Results:",
        "-" * _RULE_WIDTH,
    ]
    for r in results:
        line = (
            f"{r.item} [{r.kind}] - M:{r.malicious} S:{r.suspicious} H:{r.harmless} U:{r.undetected}"
            f" => {r.threat_level} ({r.status})"
        )
        if r.reason:
            line += f" - {r.reason}"
        lines.append(f"{line} | {_details_text(r)}" if r.details else line)
    return "\n".join(lines) + "\n"


_RENDERERS = {"json": _render_json, "csv": _render_csv, "txt": _render_txt, "md": _render_md}
REPORT_FORMATS = tuple(_RENDERERS)


def format_for_path(path: str) -> str | None:
    """The report format a file name asks for (results.csv -> "csv"), or None if it names none."""
    extension = Path(path).suffix.lower().lstrip(".")
    return extension if extension in _RENDERERS else None


def write_report(results: Sequence[ScanResult], output_path: str, report_format: str) -> None:
    """Write a report atomically, so a failure never leaves a half-written file behind."""
    if report_format not in _RENDERERS:
        raise ValueError(f"Unsupported report format: {report_format}")
    text = _RENDERERS[report_format](results, datetime.now().isoformat(timespec="seconds"))
    output = check_report_path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    # A unique temporary name, so two writers to one path can't trip over each other's file.
    fd, temp_name = tempfile.mkstemp(dir=output.parent, prefix=f".{output.name}.", suffix=".tmp")
    temp = Path(temp_name)
    # CSV gets a byte-order mark: without one, Excel (opened by double-click) reads the file
    # in the Windows code page and shows café.exe as cafÃ©.exe. Spreadsheets are what CSV is for;
    # scripts should read the JSON report (or open the CSV with encoding="utf-8-sig").
    encoding = "utf-8-sig" if report_format == "csv" else "utf-8"
    try:
        with open(fd, "w", encoding=encoding, newline="") as f:
            f.write(text)
        _replace(temp, output)
    finally:
        temp.unlink(missing_ok=True)


def _replace(source: Path, target: Path, attempts: int = 4) -> None:
    """Path.replace, retried for a moment: on Windows it is refused while anything has the target
    open, and antivirus or OneDrive syncing hold a new file briefly. (A file open in Excel stays
    locked, so this gives up within about half a second.)"""
    for attempt in range(attempts):
        try:
            source.replace(target)
            return
        except PermissionError:
            if attempt == attempts - 1 or target.is_dir():
                raise
            time.sleep(0.1 * (attempt + 1))


def check_report_path(output_path: str) -> Path:
    """The report's path, or OSError if it can't be a file (e.g. an existing folder), so the
    CLI can refuse it before a long scan rather than fail after it."""
    output = Path(output_path)
    if not output.name or output.is_dir():
        raise IsADirectoryError(errno.EISDIR, "That is a folder, not a file name", output_path)
    return output
