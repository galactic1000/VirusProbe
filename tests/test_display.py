import re

import pytest

from cli import display
from cli.display import item_label, print_banner, print_input_warnings, print_result, print_scan_summary
from common import TOOL_VERSION
from common.models import ScanTargetKind as K
from common.models import Stats
from common.service_results import canceled_result, error_result, found_result, not_found_result

pytestmark = pytest.mark.usefixtures("terminal_width")

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


@pytest.fixture
def out(capsys):
    """Everything printed so far, without color codes."""
    return lambda: plain(capsys.readouterr().out)


def test_banner_is_one_line(out) -> None:
    print_banner()
    assert out() == f"VirusProbe {TOOL_VERSION} · A VirusTotal scanner\n\n"


def test_input_warnings(out) -> None:
    print_input_warnings([])
    assert out() == ""
    print_input_warnings(["Skipping missing file: a.exe", "Skipping unrecognized item: x"])
    assert out() == "! Skipping missing file: a.exe\n! Skipping unrecognized item: x\n\n"
    print_input_warnings(["Skipping unrecognized item: \x1b[2J\u202ex"])
    assert out() == "! Skipping unrecognized item: ?[2J?x\n\n"


@pytest.mark.parametrize(
    ("kind", "value", "label"),
    [
        (K.HASH, "b" * 32, "MD5 " + "b" * 32),
        (K.HASH, "b" * 64, "SHA-256 " + "b" * 64),
        (K.URL, "https://a.example.com/", "https://a.example.com/"),
        (K.IP, "203.0.113.7", "203.0.113.7"),
    ],
)
def test_item_label(kind, value, label) -> None:
    assert item_label(found_result(kind, value, Stats())) == label


def test_result_block_puts_verdict_first(out) -> None:
    result = found_result(
        K.HASH, EICAR, Stats(66, 0, 0, 2), file_hash=EICAR, details={"threat_label": "virus.eicar/test"}, cached=True
    )
    print_result(result, index=2, total=4)
    assert out().splitlines() == [
        f"[2/4] Hash    SHA-256 {EICAR}  (cached)",
        "      Malicious   66/68  66 of 68 engines flag it as malicious; the bar for files is 7",
        "                  Threat label: virus.eicar/test",
        "",
    ]


def test_counter_without_a_known_total(out) -> None:
    print_result(found_result(K.IP, "1.1.1.1", Stats(0, 0, 50, 0)), index=3)
    assert out().startswith("[3]   IP      1.1.1.1\n")


def test_file_shows_its_hash_as_a_detail(out) -> None:
    print_result(found_result(K.FILE, "C:/x.bin", Stats(0, 0, 0, 70), file_hash="c" * 64, uploaded=True))
    lines = out().splitlines()
    assert lines[0].endswith("File    C:/x.bin  (uploaded)")
    assert lines[2].strip() == "SHA-256: " + "c" * 64


def test_submitted_url_and_detail_labels(out) -> None:
    print_result(
        found_result(
            K.URL,
            "https://a.example.com/",
            Stats(0, 0, 60, 30),
            details={"final_url": "https://b.example.com/"},
            uploaded=True,
        )
    )
    text = out()
    assert "(submitted)" in text and "Final URL: https://b.example.com/" in text


def test_long_reason_wraps_under_the_counts(out, monkeypatch) -> None:
    monkeypatch.setattr(display, "_width", lambda: 60)
    print_result(found_result(K.IP, "1.1.1.1", Stats(1, 0, 57, 34)))
    lines = out().splitlines()
    assert lines[1].startswith("      Clean       1/92  Only 1 of 92")
    assert all(len(line) < 60 for line in lines)
    assert lines[2].startswith(" " * 18) and lines[2].strip()


def test_details_break_only_between_items(out, monkeypatch) -> None:
    monkeypatch.setattr(display, "_width", lambda: 80)
    details = {"network_owner": "Cloudflare, Inc.", "network": "1.1.1.0/24", "reputation": "120", "country": "AU"}
    print_result(found_result(K.IP, "1.1.1.1", Stats(0, 0, 90, 0), details=details))
    detail_lines = [line.strip() for line in out().splitlines()[2:] if line]
    assert detail_lines == ["Network owner: Cloudflare, Inc. · Network: 1.1.1.0/24", "Reputation: 120 · Country: AU"]


@pytest.mark.parametrize(
    ("result", "line"),
    [
        (not_found_result(K.HASH, "a" * 64), "Not found   No VirusTotal record found"),
        (error_result(K.URL, "https://a.example.com/", "Rate limit hit"), "Error       Rate limit hit"),
        (canceled_result(K.IP, "1.1.1.1"), "Canceled    Canceled by user"),
    ],
)
def test_results_without_counts(out, result, line) -> None:
    print_result(result)
    assert out().splitlines()[1].strip() == line


def test_summary_counts_and_lists_what_needs_attention(out, monkeypatch) -> None:
    monkeypatch.setattr(display, "_width", lambda: 120)
    results = [
        found_result(K.IP, "1.1.1.1", Stats(1, 0, 57, 34)),
        found_result(K.HASH, EICAR, Stats(66, 0, 0, 2), file_hash=EICAR),
        error_result(K.DOMAIN, "a.example.com", "Rate limit hit"),
        found_result(K.DOMAIN, "b.example.com", Stats(2, 0, 60, 30)),
        not_found_result(K.HASH, "a" * 64),
    ]
    print_scan_summary(results)
    assert out().splitlines() == [
        "5 items · 1 malicious · 1 suspicious · 1 clean · 1 not found · 1 failed",
        f"  Malicious   Hash SHA-256 {EICAR}  66/68",
        "  Suspicious  Domain b.example.com  2/92",
        f"  Not found   Hash SHA-256 {'a' * 64}  No VirusTotal record found",
        "  Error       Domain a.example.com  Rate limit hit",
    ]


def test_summary_of_one_clean_item(out) -> None:
    print_scan_summary([found_result(K.URL, "https://a.example.com/", Stats(0, 0, 60, 30))])
    assert out() == "1 item · 0 malicious · 0 suspicious · 1 clean · 0 not found\n"


def test_empty_summary_prints_nothing(out) -> None:
    print_scan_summary([])
    assert out() == ""
