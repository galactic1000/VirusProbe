import csv
import json

import pytest

from common.models import ResultStatus, ScanResult, ThreatLevel
from common.models import ScanTargetKind as K
from common.reporting import check_report_path, write_report


@pytest.mark.parametrize(("name", "expected"), [
    *[(name, "'" + name) for name in ("=HYPERLINK(\"x\")", "+1", "-2", "@SUM(A1)", "\tcmd", "\rcmd")],
    ("C:/samples/a.exe", "C:/samples/a.exe"),
])
def test_csv_escapes_only_formula_like_cells(tmp_path, name, expected) -> None:
    output = tmp_path / "report.csv"
    result = ScanResult(item=name, kind=K.FILE, file_hash="a" * 64)
    write_report([result], str(output), "csv")
    with output.open(newline="", encoding="utf-8-sig") as f:
        row = next(csv.DictReader(f))
    assert row["item"] == expected
    assert row["malicious"] == "0"


SAMPLE_RESULTS = [
    ScanResult(
        item="SHA-256 hash: " + "a" * 64,
        kind=K.HASH,
        file_hash="a" * 64,
        malicious=12,
        suspicious=1,
        harmless=0,
        undetected=0,
        threat_level=ThreatLevel.MALICIOUS,
        status=ResultStatus.OK,
        message="Queried VirusTotal API",
    ),
    ScanResult(
        item="SHA-256 hash: " + "b" * 64,
        kind=K.HASH,
        file_hash="b" * 64,
        malicious=0,
        suspicious=0,
        harmless=0,
        undetected=0,
        threat_level=ThreatLevel.NOT_FOUND,
        status=ResultStatus.NOT_FOUND,
        message="No VirusTotal record found",
    ),
]


def test_write_report_json(tmp_path) -> None:
    out = tmp_path / "out" / "report.json"
    write_report(SAMPLE_RESULTS, str(out), "json")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["total"] == 2
    assert data["summary"]["malicious"] == 1


def test_write_report_csv(tmp_path) -> None:
    out = tmp_path / "report.csv"
    write_report(SAMPLE_RESULTS, str(out), "csv")
    with out.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    assert rows[0]["threat_level"] == "Malicious"


@pytest.mark.parametrize(("fmt", "expected"), [
    ("txt", ["VIRUSPROBE REPORT", "Total: 2", "Not found: 1"]),
    ("md", ["# VirusProbe Report", "| Item | Type |", "- Not found: 1"]),
])
def test_write_report_text_formats(tmp_path, fmt: str, expected: list[str]) -> None:
    out = tmp_path / f"report.{fmt}"
    write_report(SAMPLE_RESULTS, str(out), fmt)
    text = out.read_text(encoding="utf-8")
    for s in expected:
        assert s in text



_ERROR_RESULT = ScanResult(
    item="bad.exe",
    kind=K.FILE,
    threat_level=ThreatLevel.ERROR,
    status=ResultStatus.ERROR,
    message="File not found",
)


@pytest.mark.parametrize("fmt", ["md", "txt"])
def test_write_report_includes_errors_and_why(tmp_path, fmt) -> None:
    out = tmp_path / f"report.{fmt}"
    write_report([_ERROR_RESULT], str(out), fmt)
    text = out.read_text(encoding="utf-8")
    assert "Errors: 1" in text
    assert "File not found" in text


def test_write_report_md_escapes_markup(tmp_path) -> None:
    result = ScanResult(item="a|b ![x](http://t.example) <img>", kind=K.FILE)
    out = tmp_path / "report.md"
    write_report([result], str(out), "md")
    assert r"a\|b !\[x](http://t.example) \<img>" in out.read_text(encoding="utf-8")


def test_write_report_rejects_unknown_format(tmp_path) -> None:
    out = tmp_path / "report.bad"
    with pytest.raises(ValueError, match="Unsupported report format"):
        write_report(SAMPLE_RESULTS, str(out), "bad")


@pytest.mark.parametrize("name", [".", "", "reports/"])
def test_a_report_path_must_name_a_file(name) -> None:
    with pytest.raises(OSError):
        check_report_path(name)


def test_a_report_path_that_is_a_folder_is_refused(tmp_path) -> None:
    with pytest.raises(OSError):
        write_report([], str(tmp_path), "json")


@pytest.mark.parametrize("fmt", ["csv", "md", "txt"])
def test_details_are_included(tmp_path, fmt) -> None:
    result = ScanResult(item="8.8.8.8", kind=K.IP, details={"country": "US", "network_owner": "GOOGLE"})
    out = tmp_path / f"report.{fmt}"
    write_report([result], str(out), fmt)
    assert "country: US; network_owner: GOOGLE" in out.read_text(encoding="utf-8")


def test_failed_write_leaves_no_partial_file(tmp_path, mocker) -> None:
    out = tmp_path / "report.json"
    out.write_text("previous report", encoding="utf-8")
    mocker.patch("pathlib.Path.replace", side_effect=OSError("disk full"))
    with pytest.raises(OSError):
        write_report(SAMPLE_RESULTS, str(out), "json")
    assert out.read_text(encoding="utf-8") == "previous report"
    assert list(tmp_path.iterdir()) == [out]


def test_csv_starts_with_a_byte_order_mark_for_excel(tmp_path) -> None:
    out = tmp_path / "report.csv"
    write_report([ScanResult(item="caf\u00e9.exe", kind=K.FILE)], str(out), "csv")
    data = out.read_bytes()
    assert data.startswith(b"\xef\xbb\xbfitem,")
    assert "caf\u00e9.exe".encode() in data


@pytest.mark.parametrize("report_format", ["json", "md", "txt"])
def test_other_formats_have_no_byte_order_mark(tmp_path, report_format) -> None:
    out = tmp_path / f"report.{report_format}"
    write_report(SAMPLE_RESULTS, str(out), report_format)
    assert not out.read_bytes().startswith(b"\xef\xbb\xbf")
