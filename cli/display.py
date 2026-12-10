"""Terminal output for the VirusProbe CLI: one compact block per item, verdict first.

    [2/4] IP      1.1.1.1  (cached)
          Clean   1/92  Only 1 of 92 engines flags it as malicious; ...
                  Network owner: Cloudflare, Inc. · Network: 1.1.1.0/24
"""

import re
import shutil
import textwrap

from colorama import Fore, Style

from common import ResultStatus, ScanResult, ScanTargetKind, ThreatLevel, build_summary, detail_label
from common.targets import hash_type, normalize_hash

TOOL_NAME = "VirusProbe"
TOOL_VERSION = "1.1.0"

_COLOR = {
    ThreatLevel.MALICIOUS: Fore.RED,
    ThreatLevel.SUSPICIOUS: Fore.YELLOW,
    ThreatLevel.CLEAN: Fore.GREEN,
    ThreatLevel.UNDETECTED: Fore.CYAN,
    ThreatLevel.ERROR: Fore.RED,
    ThreatLevel.CANCELLED: Fore.MAGENTA,
}
# Order of the "needs attention" list under the summary. Cancelled items aren't listed: after
# Ctrl+C on a big folder that would be every file not reached; the counts line has their number.
_ATTENTION = (ThreatLevel.MALICIOUS, ThreatLevel.SUSPICIOUS, ThreatLevel.UNDETECTED, ThreatLevel.ERROR)
# Control characters (escape sequences could move the cursor and overwrite a verdict) and
# bidi overrides (which can show "exe.txt" as "txt.exe"). Page titles and names come from outside.
_UNSAFE_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_INDENT = " " * 6  # lines under an item start below its kind
_VERDICT_WIDTH = max(map(len, ThreatLevel))
_DETAIL_INDENT = _INDENT + " " * (_VERDICT_WIDTH + 2)


def format_colored(text: str, color: str) -> str:
    return f"{color}{text}{Style.RESET_ALL}"


def _safe(text: object) -> str:
    return _UNSAFE_CHARS.sub("?", str(text))


def _dim(text: str) -> str:
    return format_colored(text, Style.DIM)


def _width() -> int:
    return max(60, min(120, shutil.get_terminal_size((100, 24)).columns))


def _wrap(text: str, indent: str, *, highlight: str = "", color: str = "") -> str:
    """Wrap plain text to the terminal (continuation lines start at `indent`), then colour the
    first occurrence of `highlight`. Colouring after wrapping keeps escape codes out of the widths."""
    wrapped = textwrap.fill(
        text, _width() - 1, subsequent_indent=indent, break_long_words=False, break_on_hyphens=False
    )
    return wrapped.replace(highlight, format_colored(highlight, color), 1) if highlight else wrapped


def _join_lines(parts: list[str], indent: str, separator: str = " · ") -> str:
    """Join parts on as few lines as fit, breaking only between parts (a part longer than a
    line gets one to itself)."""
    lines, line = [], ""
    for part in parts:
        if line and len(indent + line + separator + part) >= _width():
            lines.append(line)
            line = part
        else:
            line = f"{line}{separator}{part}" if line else part
    lines.append(line)
    return "\n".join(indent + text for text in lines)


def item_label(result: ScanResult) -> str:
    if result.kind is ScanTargetKind.HASH:
        value = result.file_hash or result.item
        if normalize_hash(value) is not None:  # an invalid entry isn't a "SHA-256"
            return f"{hash_type(value)} {value}"
        return _safe(value)
    return _safe(result.item)


def _source(result: ScanResult) -> str:
    if result.was_uploaded:
        return "submitted" if result.kind is ScanTargetKind.URL else "uploaded"
    return "cached" if result.was_cached else ""


def print_banner() -> None:
    print(format_colored(f"{TOOL_NAME} {TOOL_VERSION}", Style.BRIGHT + Fore.CYAN) + _dim(" · VirusTotal scanner"))
    print()


def print_input_warnings(warnings: list[str]) -> None:
    for warning in warnings:
        print(format_colored(f"! {warning}", Fore.YELLOW))
    if warnings:
        print()


def print_result(result: ScanResult, index: int | None = None, total: int | None = None) -> None:
    counter = "" if index is None else f"[{index}/{total}]" if total else f"[{index}]"
    source = _source(result)
    print(
        f"{counter:<{len(_INDENT) - 1}} {result.kind.label:<7} {item_label(result)}"
        + (_dim(f"  ({source})") if source else "")
    )

    level = result.threat_level
    match result.status:
        case ResultStatus.OK:
            explanation = f"{result.hits}  {result.reason}" if result.reason else result.hits
        case ResultStatus.UNDETECTED:
            explanation = "No VirusTotal record found"
        case _:
            explanation = _safe(result.message or "Unexpected error")
    # Highlight the bare word: a wrap straight after the verdict would drop its padding.
    line = f"{_INDENT}{level:<{_VERDICT_WIDTH}}  {explanation}"
    print(_wrap(line, _DETAIL_INDENT, highlight=str(level), color=Style.BRIGHT + _COLOR[level]))

    details = dict(result.details)
    if result.kind is ScanTargetKind.FILE and result.file_hash:
        details = {"sha256": result.file_hash, **details}
    if details:
        lines = [f"{detail_label(key)}: {_safe(value)}" for key, value in details.items()]
        print(_dim(_join_lines(lines, _DETAIL_INDENT)))
    print()


def print_scan_summary(results: list[ScanResult]) -> None:
    if not results:
        return
    summary = build_summary(results)
    counts = [
        (summary["malicious"], "malicious", Fore.RED),
        (summary["suspicious"], "suspicious", Fore.YELLOW),
        (summary["clean"], "clean", Fore.GREEN),
        (summary["undetected"], "undetected", Fore.CYAN),
    ]
    if summary["errors"]:
        counts.append((summary["errors"], "failed", Fore.RED))
    if summary["cancelled"]:
        counts.append((summary["cancelled"], "cancelled", Fore.MAGENTA))
    total = summary["total"]
    parts = [format_colored(f"{total} item{'' if total == 1 else 's'}", Style.BRIGHT)]
    parts += [
        format_colored(f"{count} {label}", color) if count else _dim(f"0 {label}") for count, label, color in counts
    ]
    print(" · ".join(parts))

    flagged = sorted(
        (r for r in results if r.threat_level in _ATTENTION), key=lambda r: _ATTENTION.index(r.threat_level)
    )
    for result in flagged:
        level = result.threat_level
        note = result.hits if result.status is ResultStatus.OK else _safe(result.message)
        print(
            _wrap(
                f"  {level:<{_VERDICT_WIDTH}}  {result.kind.label} {item_label(result)}  {note}",
                " " * (_VERDICT_WIDTH + 4),
                highlight=str(level),
                color=_COLOR[level],
            )
        )
