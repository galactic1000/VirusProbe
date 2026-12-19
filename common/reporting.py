"""Writing scan reports as JSON, CSV, Markdown, or plain text."""

import errno
import os
import time
lazy import csv
lazy import io
lazy import json
lazy import tempfile
lazy from collections.abc import Sequence
lazy from datetime import datetime
lazy from pathlib import Path

from .models import ThreatLevel
lazy from .models import ScanResult

_RULE_WIDTH = 72  # the ==== and ---- lines in a text report

_SUMMARY_KEYS = frozendict({
    ThreatLevel.CLEAN: "clean",
    ThreatLevel.SUSPICIOUS: "suspicious",
    ThreatLevel.MALICIOUS: "malicious",
    ThreatLevel.NOT_FOUND: "not_found",
    ThreatLevel.ERROR: "errors",
    ThreatLevel.CANCELED: "canceled",
})
_CSV_COLUMNS = (
    "item", "type", "file_hash", "malicious", "suspicious", "harmless", "undetected",
    "threat_level", "reason", "status", "message", "details",
)
# Spreadsheets run cells starting with these as formulas, and file names come from outside.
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


def _one_line(value: object) -> str:
    """Outside text can't start a new row."""
    return " ".join(str(value).splitlines())


def _md_cell(value: object) -> str:
    """Escape pipes (backslashes first), so outside text can't end a cell."""
    return _one_line(str(value).replace("\\", "\\\\").replace("|", "\\|"))


def _summary_lines(summary: dict[str, int], prefix: str) -> list[str]:
    order = ("total", "clean", "suspicious", "malicious", "not_found", "canceled", "errors")
    return [f"{prefix}{key.replace('_', ' ').capitalize()}: {summary[key]}" for key in order]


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
        f"| {r.threat_level} | {_md_cell(r.reason or r.message)} | {r.status} | {_md_cell(_details_text(r))} |"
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
            f"{_one_line(r.item)} [{r.kind}] - M:{r.malicious} S:{r.suspicious} H:{r.harmless} U:{r.undetected}"
            f" => {r.threat_level} ({r.status})"
        )
        if r.reason or r.message:
            line += f" - {_one_line(r.reason or r.message)}"
        if r.details:
            line += f" | {_one_line(_details_text(r))}"
        lines.append(line)
    return "\n".join(lines) + "\n"


_RENDERERS = frozendict({"json": _render_json, "csv": _render_csv, "txt": _render_txt, "md": _render_md})
REPORT_FORMATS = tuple(_RENDERERS)


def format_for_path(path: str) -> str | None:
    """The report format a file name asks for (results.csv -> "csv"), or None if it names none."""
    extension = Path(path).suffix.lower().lstrip(".")
    return extension if extension in _RENDERERS else None


def write_report(results: Sequence[ScanResult], output_path: str, report_format: str) -> None:
    """Atomic: a failure never leaves a half-written file behind."""
    if report_format not in _RENDERERS:
        raise ValueError(f"Unsupported report format: {report_format}")
    text = _RENDERERS[report_format](results, datetime.now().isoformat(timespec="seconds"))
    output = check_report_path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    # A BOM, or Excel misreads UTF-8.
    encoding = "utf-8-sig" if report_format == "csv" else "utf-8"
    with tempfile.NamedTemporaryFile(
        "w", encoding=encoding, newline="", dir=output.parent, prefix=f".{output.name}.", suffix=".tmp",
        delete_on_close=False,  # deleted at the end unless renamed
    ) as temp:
        temp.write(text)
        temp.close()
        _replace(Path(temp.name), output)


def _replace(source: Path, target: Path, attempts: int = 4) -> None:
    """Path.replace, retried briefly: on Windows, antivirus or OneDrive can hold a new file open."""
    for attempt in range(attempts):
        try:
            source.replace(target)
            return
        except PermissionError:
            if attempt == attempts - 1 or target.is_dir():
                raise
            time.sleep(0.1 * (attempt + 1))


def check_report_path(output_path: str) -> Path:
    """The report's Path; OSError if it can't be a file (e.g., a folder)."""
    output = Path(output_path)
    if not output.name or output.is_dir() or output_path.endswith(("/", os.sep)):
        raise IsADirectoryError(errno.EISDIR, "That is a folder, not a file name", output_path)
    return output
