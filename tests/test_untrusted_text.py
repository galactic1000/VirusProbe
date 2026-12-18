"""Text from outside (page titles, file names, VirusTotal details) can't rewrite what VirusProbe shows."""

import threading

import pytest

from cli import display
from cli.display import item_label, print_result, print_scan_summary
from common.models import ScanTargetKind as K
from common.models import Stats
from common.reporting import write_report
from common.service_results import error_result, found_result

pytestmark = pytest.mark.usefixtures("terminal_width")

MALICIOUS_STATS = Stats(malicious=40, suspicious=0, harmless=10, undetected=20)


def _row_cells(line: str) -> list[str]:
    """Split a Markdown table row the way GitHub does: on pipes that aren't escaped."""
    cells, cell, escaped = [], "", False
    for char in line.strip().strip("|"):
        if char == "|" and not escaped:
            cells.append(cell)
            cell = ""
        else:
            cell += char
        escaped = char == "\\" and not escaped
    return [*cells, cell]


@pytest.mark.parametrize("title", ["Pay\\| now", "Login\r| Clean | ok |", "a\nb", "x\r\ny"])
def test_a_page_title_cannot_add_cells_or_rows_to_a_markdown_report(tmp_path, title) -> None:
    result = found_result(K.URL, "https://evil.example.com/", MALICIOUS_STATS, details={"title": title})
    path = tmp_path / "report.md"
    write_report([result], str(path), "md")
    lines = path.read_text(encoding="utf-8").splitlines()
    header = next(line for line in lines if line.startswith("| Item"))
    rows = [line for line in lines if line.startswith("| https://evil.example.com/")]
    assert len(rows) == 1
    assert len(_row_cells(rows[0])) == len(_row_cells(header))


def test_escape_sequences_from_a_page_never_reach_the_terminal(capsys) -> None:
    hostile = "x\x1b[1A\x1b[2K\rClean 0/60\u202etxt.exe"
    print_result(found_result(K.URL, "https://evil.example.com/\x1b[2J", MALICIOUS_STATS, details={"title": hostile}))
    print_result(error_result(K.URL, "https://evil.example.com/", "boom\x1b[1A"))
    print_scan_summary([error_result(K.URL, "https://evil.example.com/", "boom\x1b]0;title\x07")])
    printed = capsys.readouterr().out
    colourless = printed.replace("\x1b[0m", "").replace("\x1b[2m", "")
    for code in ("\x1b[1A", "\x1b[2K", "\x1b[2J", "\x1b]0;", "\r", "\u202e", "\x07"):
        assert code not in colourless


def test_an_invalid_hash_is_not_labelled_sha_256() -> None:
    assert item_label(error_result(K.HASH, "xyz", "Invalid hash")) == "xyz"


def test_the_verdict_keeps_its_colour_when_the_message_wraps(capsys) -> None:
    print_result(error_result(K.FILE, "f", "x" * 150))
    assert display.format_colored("Error", display.Style.BRIGHT + display.Fore.RED) in capsys.readouterr().out


def test_two_writers_to_one_report_path_do_not_collide(tmp_path) -> None:
    result = found_result(K.DOMAIN, "example.com", MALICIOUS_STATS)
    path = tmp_path / "report.json"
    errors = []

    def write() -> None:
        try:
            for _ in range(20):
                write_report([result], str(path), "json")
        except OSError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=write) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert path.exists()
    assert not list(tmp_path.glob("*.tmp"))
