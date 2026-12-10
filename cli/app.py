"""Command-line interface for VirusProbe."""

import argparse
import asyncio
import fnmatch
import io
import os
import signal
import sys
import tempfile
import threading
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import vt
from colorama import Fore, init

from common import (
    API_KEY_RULE,
    CACHE_DB,
    DEFAULT_REQUESTS_PER_MINUTE,
    DEFAULT_SCAN_WORKERS,
    DEFAULT_UPLOAD_TIMEOUT_MINUTES,
    REPORT_FORMATS,
    ResultStatus,
    ScannerConfig,
    ScannerService,
    ScanResult,
    ScanTarget,
    ScanTargetKind,
    ThreatLevel,
    default_workers,
    describe_error,
    detect,
    format_for_path,
    get_api_key,
    get_requests_per_minute,
    get_upload_timeout_minutes,
    get_workers,
    indicator_lines,
    is_valid_api_key,
    remove_api_key_from_env,
    save_api_key_to_env,
    unique,
    write_report,
)
from common.reporting import check_report_path
from common.targets import unrecognised_hint

from .display import (
    TOOL_VERSION,
    format_colored,
    print_banner,
    print_input_warnings,
    print_result,
    print_scan_summary,
)

init(autoreset=True)

_OUTPUT_AUTO = "__AUTO_OUTPUT__"
_EXIT_ERROR = 1
_EXIT_NOTHING_TO_SCAN = 2  # same code argparse uses for bad arguments
_EXIT_THREAT_FOUND = 3
_EXIT_CANCELLED = 130
_FAIL_ON_LEVELS = {
    "malicious": {ThreatLevel.MALICIOUS},
    "suspicious": {ThreatLevel.MALICIOUS, ThreatLevel.SUSPICIOUS},
}


def _build_parser() -> argparse.ArgumentParser:
    # How to run it, for the usage line and the examples: the built program by its own name
    # (VirusProbe-CLI, VirusProbe-CLI-linux), without .exe, which Windows adds by itself.
    prog = Path(sys.executable).stem if getattr(sys, "frozen", False) else "python cli.py"
    parser = argparse.ArgumentParser(
        prog=prog,
        suggest_on_error=True,  # "--fail-on suspicous" -> "maybe you meant 'suspicious'?"
        description="VirusProbe - check files, hashes, URLs, domains and IPs against VirusTotal",
        # Keeps the examples' line breaks; the options' help is wrapped to the terminal as usual.
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            f"  {prog} -f sample.exe\n"
            f"  {prog} -d ./samples -r --upload --upload-filter \"*.exe\" \"*.dll\"\n"
            f"  {prog} -s <md5|sha1|sha256> --url https://example.com/login\n"
            f"  {prog} -t \"evil[.]example[.]com\" 203.0.113.7 --fail-on suspicious\n"
            f"  {prog} -i iocs.txt -o --format md"
        ),
    )
    targets = parser.add_argument_group("Scan Targets")
    targets.add_argument(
        "-f", "--file", "--files",
        dest="files",
        nargs="+", action="extend",
        metavar="FILE",
        help="One or more file paths to scan",
    )
    targets.add_argument("-d", "--directory", "--dir", metavar="DIR", help="Scan all files in a directory")
    targets.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="When using --directory, scan subdirectories recursively",
    )
    targets.add_argument(
        "-s", "--hash", "--hashes",
        dest="hashes",
        nargs="+", action="extend",
        metavar="HASH",
        help="MD5, SHA-1, or SHA-256 hashes",
    )
    targets.add_argument(
        "--url", "--urls",
        dest="urls",
        nargs="+", action="extend",
        metavar="URL",
        help="URLs (defanged hxxp://evil[.]com is fine)",
    )
    targets.add_argument(
        "--domain", "--domains",
        dest="domains",
        nargs="+", action="extend",
        metavar="DOMAIN",
        help="Domain names",
    )
    targets.add_argument(
        "--ip", "--ips",
        dest="ips",
        nargs="+", action="extend",
        metavar="IP",
        help="IPv4 or IPv6 addresses",
    )
    targets.add_argument(
        "-t", "--target", "--targets",
        dest="targets",
        nargs="+", action="extend",
        metavar="ITEM",
        help="Hashes, URLs, domains or IPs; the type is detected",
    )
    targets.add_argument(
        "-i", "--input",
        metavar="LIST",
        help="Text file of hashes/URLs/domains/IPs, one per line (# for comments)",
    )

    upload = parser.add_argument_group("Upload Options")
    upload.add_argument(
        "-u", "--upload",
        action="store_true",
        help="Upload unknown files and submit unknown URLs, then wait for the verdict (uses extra API quota)",
    )
    upload.add_argument(
        "--upload-filter",
        nargs="+", action="extend",
        metavar="GLOB",
        help="Only upload files matching these globs (filename: *.exe; path: */src/*.dll). Requires --upload.",
    )
    upload.add_argument(
        "--upload-timeout",
        type=int,
        metavar="MINUTES",
        help=(
            f"Max minutes to wait for an uploaded item's analysis "
            f"(default: VT_UPLOAD_TIMEOUT, else {DEFAULT_UPLOAD_TIMEOUT_MINUTES}; 0 = no limit)"
        ),
    )

    output = parser.add_argument_group("Output")
    output.add_argument(
        "-o", "--output",
        nargs="?",
        const=_OUTPUT_AUTO,
        metavar="OUTPUT",
        help="Write a report (default name: scan_report_YYYYMMDD_HHMMSS.<format>)",
    )
    output.add_argument(
        "--format",
        choices=REPORT_FORMATS,
        help="Report format (default: from the -o file extension, else json)",
    )
    output.add_argument(
        "--fail-on",
        choices=sorted(_FAIL_ON_LEVELS),
        help=f"Exit with code {_EXIT_THREAT_FOUND} if any item is at least this severe (for scripts and CI)",
    )

    perf = parser.add_argument_group("Performance")
    perf.add_argument(
        "-w", "--workers",
        type=int,
        metavar="WORKERS",
        help=(
            "Lookups at once (default: VT_WORKERS, else one per request a minute, "
            f"or {DEFAULT_SCAN_WORKERS} with no rate limit)"
        ),
    )
    perf.add_argument(
        "--rpm", "--requests-per-minute",
        dest="requests_per_minute",
        type=int,
        metavar="N",
        help=(
            "Max VirusTotal API requests per minute "
            f"(default: VT_REQUESTS_PER_MINUTE, else {DEFAULT_REQUESTS_PER_MINUTE}; 0 = unlimited)"
        ),
    )

    admin = parser.add_argument_group("API Key / Cache")
    admin.add_argument("--api-key", metavar="KEY", help="VirusTotal API key (overrides env/.env)")
    admin.add_argument("--save-api-key", action="store_true", help="Save --api-key into .env for future runs")
    admin.add_argument("--clear-api-key", action="store_true", help="Remove saved API key from .env")
    admin.add_argument("--clear-cache", action="store_true", help="Clear local SQLite scan cache")
    admin.add_argument("--version", action="version", version=f"VirusProbe {TOOL_VERSION}")
    return parser


def _validate_and_fill_defaults(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.requests_per_minute is None:
        args.requests_per_minute = v if (v := get_requests_per_minute()) is not None else DEFAULT_REQUESTS_PER_MINUTE
    if args.requests_per_minute < 0:
        parser.error("--requests-per-minute must be >= 0")
    if args.upload_timeout is not None and not args.upload:
        parser.error("--upload-timeout requires --upload")
    if args.upload_timeout is None:
        args.upload_timeout = v if (v := get_upload_timeout_minutes()) is not None else DEFAULT_UPLOAD_TIMEOUT_MINUTES
    if args.upload_timeout < 0:
        parser.error("--upload-timeout must be >= 0")
    if args.workers is None:
        args.workers = v if (v := get_workers()) is not None else default_workers(args.requests_per_minute)
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.recursive and not args.directory:
        parser.error("--recursive can only be used with --directory")
    if args.upload_filter and not args.upload:
        parser.error("--upload-filter requires --upload")
    if args.output is not None and not args.output.strip():  # e.g. -o "$REPORT" with $REPORT empty
        parser.error("--output needs a file name")
    if args.format and not args.output:
        parser.error("--format requires --output")


def _handle_admin_actions(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    explicit_api_key: str,
    service: ScannerService,
) -> bool:
    if args.save_api_key and args.clear_api_key:
        parser.error("Use only one of --save-api-key or --clear-api-key")
    if args.save_api_key and not explicit_api_key:
        parser.error("--save-api-key requires --api-key")
    if args.save_api_key and not is_valid_api_key(explicit_api_key):
        parser.error(f"VirusTotal API key must be {API_KEY_RULE}.")

    try:
        if args.save_api_key:
            save_api_key_to_env(explicit_api_key)
            print("Saved API key to .env")
        if args.clear_api_key:
            removed = remove_api_key_from_env()
            print("Removed saved API key from .env" if removed else "No saved API key found")
    except (OSError, UnicodeDecodeError) as exc:  # e.g. installed in a read-only folder
        reason = "it isn't UTF-8 text" if isinstance(exc, UnicodeDecodeError) else exc.strerror or exc
        print(format_colored(f"Couldn't update .env: {reason}", Fore.RED), file=sys.stderr)
        sys.exit(_EXIT_ERROR)
    if args.clear_cache:
        service.init_cache()
        deleted = service.clear_cache()
        print(f"Cleared SQLite cache ({deleted} entr{'y' if deleted == 1 else 'ies'}).")
    return bool(args.save_api_key or args.clear_api_key or args.clear_cache)


def _build_upload_filter(patterns: list[str]) -> Callable[[str], bool]:
    """Patterns without a slash match the file name; patterns with one match the absolute path."""
    name_patterns = [p for p in patterns if "/" not in p and "\\" not in p]
    path_patterns = [p.replace("\\", "/") for p in patterns if "/" in p or "\\" in p]

    def _matches(file_path: str) -> bool:
        path = Path(file_path).resolve()
        absolute = str(path).replace("\\", "/")
        return any(fnmatch.fnmatch(path.name, p) for p in name_patterns) or any(
            fnmatch.fnmatch(absolute, p) for p in path_patterns
        )

    return _matches


def _filter_existing_files(files: list[str]) -> tuple[list[str], list[str]]:
    valid, warnings = [], []
    for file_path in files:
        path = Path(file_path)
        if not path.exists():
            warnings.append(f"Skipping missing file: {file_path}")
        elif not path.is_file():
            warnings.append(f"Skipping non-file path: {file_path}")
        else:
            valid.append(file_path)
    return valid, warnings


def _collect_targets(args: argparse.Namespace) -> tuple[list[ScanTarget], list[str]]:
    """Turn the command line into scan targets, plus warnings for inputs that were skipped."""
    files, warnings = _filter_existing_files(args.files or [])
    targets = [ScanTarget.from_file_path(path) for path in files]
    for kind, values in (
        (ScanTargetKind.HASH, args.hashes),
        (ScanTargetKind.URL, args.urls),
        (ScanTargetKind.DOMAIN, args.domains),
        (ScanTargetKind.IP, args.ips),
    ):
        targets += [ScanTarget(kind, value) for value in values or []]

    detected = list(args.targets or [])
    if args.input and Path(args.input).is_dir():
        warnings.append(f"Could not read {args.input}: it's a folder. To scan a folder, use -d.")
    elif args.input:
        try:
            detected += indicator_lines(Path(args.input).read_text(encoding="utf-8-sig"))
        except OSError as exc:
            warnings.append(f"Could not read {args.input}: {exc.strerror or exc}")
        except UnicodeDecodeError:
            warnings.append(f"Could not read {args.input}: not UTF-8 text. Save it as UTF-8 and try again.")
    for text in detected:
        if (target := detect(text)) is not None:
            targets.append(target)
        else:
            hint = unrecognised_hint(text, "to scan a file, use -f")
            warnings.append(f"Skipping unrecognised item: {text}" + (f" ({hint})" if hint else ""))

    if args.directory:
        if Path(args.directory).is_dir():
            targets.append(ScanTarget.from_directory(args.directory, recursive=args.recursive))
        else:  # skipped like a missing --file, so nothing left means exit code 2
            warnings.append(f"Skipping missing folder: {args.directory}")
    return unique(targets), warnings


def _run_scan(
    service: ScannerService,
    targets: list[ScanTarget],
    on_result: Callable[[ScanResult], None],
) -> tuple[bool, Exception | None]:
    """Run the scan with Ctrl+C handling. Returns (cancelled, error that stopped the scan)."""
    cancel_event = threading.Event()
    original_sigint = signal.getsignal(signal.SIGINT)

    def _on_sigint(*_: object) -> None:
        if cancel_event.is_set():  # second Ctrl+C: stop immediately
            signal.signal(signal.SIGINT, original_sigint)
            raise KeyboardInterrupt
        cancel_event.set()
        print(format_colored("\nCancellation requested. Finishing in-flight work...", Fore.YELLOW))

    async def _scan() -> None:
        async with service:
            await service.scan_targets(targets, on_result=on_result, cancel_event=cancel_event)

    signal.signal(signal.SIGINT, _on_sigint)
    try:
        asyncio.run(_scan())
    except KeyboardInterrupt:
        return True, None
    except Exception as exc:
        return cancel_event.is_set(), exc
    finally:
        signal.signal(signal.SIGINT, original_sigint)
    return cancel_event.is_set(), None


def _tolerate_unprintable_text() -> None:
    """Website titles can contain characters the console's code page can't show. Print a
    replacement character instead of crashing. Output piped or redirected to a file is UTF-8, as
    other tools expect (Python's default there on Windows is the ANSI code page, which turns · into
    ?). colorama wraps sys.stdout, so change the real streams underneath."""
    for stream in (sys.__stdout__, sys.__stderr__):
        if isinstance(stream, io.TextIOWrapper):
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")


def _check_output_path(parser: argparse.ArgumentParser, output: str) -> None:
    """Refuse a report path that can't be written before scanning, not after a long scan."""
    try:
        path = check_report_path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, probe = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
        os.close(fd)
        Path(probe).unlink()
        if path.exists():  # a report from an earlier run: read-only, or open in Excel (which locks it)?
            with path.open("ab"):  # changes nothing
                pass
    except OSError as exc:
        parser.error(f"Can't write a report to {output}: {exc.strerror or exc}")


def _save_report(results: list[ScanResult], output: str, report_format: str) -> bool:
    try:
        write_report(results, output, report_format)
    except OSError as exc:
        print(format_colored(f"Couldn't save the report to {output}: {exc.strerror or exc}", Fore.RED), file=sys.stderr)
        return False
    return True


def main() -> None:
    try:
        _main()
    except KeyboardInterrupt:  # Ctrl+C outside the scan itself, e.g. while a long --input list is read
        print(format_colored("\nCancelled.", Fore.YELLOW), file=sys.stderr)
        sys.exit(_EXIT_CANCELLED)
    except BrokenPipeError:
        # Piped into a program that stopped reading (e.g. `| head`): stop quietly, and keep
        # Python from reporting the same error again when it flushes stdout on exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.__stdout__.fileno())
        sys.exit(_EXIT_ERROR)


def _main() -> None:
    _tolerate_unprintable_text()
    parser = _build_parser()
    args = parser.parse_args()
    _validate_and_fill_defaults(parser, args)
    # -o results.csv means a CSV report; anything without a known extension gets JSON.
    report_format = args.format or format_for_path(args.output or "") or "json"
    if args.output == _OUTPUT_AUTO:
        args.output = f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{report_format}"

    explicit_api_key = (args.api_key or "").strip()
    api_key = explicit_api_key or get_api_key() or ""
    has_scan_input = any(
        (args.files, args.directory, args.hashes, args.urls, args.domains, args.ips, args.targets, args.input)
    )
    if args.clear_api_key and has_scan_input and not explicit_api_key:  # the scan would use the key being removed
        parser.error("--clear-api-key can't be combined with a scan (use --api-key to scan with another key)")
    service = ScannerService(
        api_key=api_key,
        cache_db=CACHE_DB,
        config=ScannerConfig(
            max_workers=args.workers,
            requests_per_minute=args.requests_per_minute,
            upload_timeout_minutes=args.upload_timeout,
            upload_undetected=args.upload,
            upload_filter=_build_upload_filter(args.upload_filter) if args.upload_filter else None,
        ),
    )
    try:
        if _handle_admin_actions(parser, args, explicit_api_key, service) and not has_scan_input:
            return
        if not has_scan_input:
            parser.error(
                "Provide something to scan: --file, --directory, --hash, --url, --domain, --ip, --target or --input."
            )
        if not api_key:
            parser.error("VirusTotal API key is required. Set VT_API_KEY in environment or .env file.")
        if not is_valid_api_key(api_key):
            parser.error(f"VirusTotal API key must be {API_KEY_RULE}.")
        if args.output:
            _check_output_path(parser, args.output)
        _scan_and_report(args, service, report_format)
    finally:
        service.close()


def _scan_and_report(args: argparse.Namespace, service: ScannerService, report_format: str) -> None:
    print_banner()
    idle_workers = args.workers > args.requests_per_minute > 0
    if idle_workers:
        print(format_colored(
            f"Note: {args.workers} workers but only {args.requests_per_minute} requests/min -- "
            f"extra workers will idle waiting for API slots. Consider --workers {args.requests_per_minute}.",
            Fore.YELLOW,
        ))
    if args.output:
        print(format_colored(f"Report: {args.output} ({report_format})", Fore.CYAN))
    if args.upload:
        patterns = ", ".join(args.upload_filter or [])
        what = f"undetected files matching {patterns}" if patterns else "undetected files"
        print(format_colored(f"Upload mode: {what} and unknown URLs will be submitted to VirusTotal.", Fore.YELLOW))
    if args.output or args.upload or idle_workers:
        print()

    targets, warnings = _collect_targets(args)
    print_input_warnings(warnings)
    if not targets:
        print(format_colored("Nothing to scan: every item was skipped.", Fore.RED), file=sys.stderr)
        sys.exit(_EXIT_NOTHING_TO_SCAN)
    # A folder's size isn't known until it's listed, so only show "n of total" without one.
    total = None if args.directory else len(targets)
    results: list[ScanResult] = []
    shown = 0

    def on_result(result: ScanResult) -> None:
        nonlocal shown
        results.append(result)
        if result.status is ResultStatus.CANCELLED:
            return  # after Ctrl+C every unscanned item reports in; the summary counts them instead
        shown += 1
        print_result(result, index=shown, total=total)

    cancelled, run_error = _run_scan(service, targets, on_result)

    if run_error is not None and not results and not isinstance(run_error, vt.APIError):
        raise run_error  # unexpected failure with nothing to show: keep the traceback
    if run_error is not None:
        print(format_colored(f"Scan aborted: {describe_error(run_error)}", Fore.RED))
    if not results and not cancelled and run_error is None:
        print(format_colored("Nothing to scan: no files were found in the folder.", Fore.RED), file=sys.stderr)
        sys.exit(_EXIT_NOTHING_TO_SCAN)
    # Save before printing the summary, so a Ctrl+C while it prints can't lose the report.
    report_saved = _save_report(results, args.output, report_format) if args.output and results else None
    print_scan_summary(results)
    if report_saved:
        print(format_colored(f"Report saved to {args.output}", Fore.CYAN))

    if cancelled:
        sys.exit(_EXIT_CANCELLED)
    if run_error is not None:
        sys.exit(_EXIT_ERROR)
    if args.fail_on and any(r.threat_level in _FAIL_ON_LEVELS[args.fail_on] for r in results):
        sys.exit(_EXIT_THREAT_FOUND)
    if report_saved is False or any(r.status is ResultStatus.ERROR for r in results):
        sys.exit(_EXIT_ERROR)
