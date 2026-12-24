import csv

import pytest

from cli.display import print_result
from common.models import ScanTargetKind as K
from common.models import Stats, ThreatLevel
from common.reporting import write_report
from common.service_results import found_result
from common.verdicts import judge

CLEAN, SUSPICIOUS, MALICIOUS = ThreatLevel.CLEAN, ThreatLevel.SUSPICIOUS, ThreatLevel.MALICIOUS


@pytest.mark.parametrize(
    ("kind", "stats", "level"),
    [
        # Files: one detection is worth a look; 10% of engines (at least 5) is Malicious.
        (K.FILE, Stats(0, 0, 0, 70), CLEAN),
        (K.FILE, Stats(1, 0, 0, 69), SUSPICIOUS),
        (K.HASH, Stats(6, 0, 0, 64), SUSPICIOUS),
        (K.HASH, Stats(7, 0, 0, 63), MALICIOUS),
        (K.HASH, Stats(66, 0, 0, 2), MALICIOUS),  # EICAR, as seen live
        (K.FILE, Stats(4, 0, 0, 26), SUSPICIOUS),  # few engines: the floor of 5 applies
        (K.FILE, Stats(5, 0, 0, 25), MALICIOUS),
        # URLs, domains, and IPs: one blocklist entry is noise; 5% (at least 5) is Malicious.
        (K.IP, Stats(1, 0, 57, 34), CLEAN),  # 1.1.1.1 and 8.8.8.8, as seen live
        (K.DOMAIN, Stats(2, 0, 60, 30), SUSPICIOUS),
        (K.URL, Stats(4, 0, 60, 29), SUSPICIOUS),
        (K.URL, Stats(5, 0, 60, 28), MALICIOUS),
        (K.URL, Stats(9, 0, 100, 91), SUSPICIOUS),  # 200 engines: the bar rises to 10
        (K.URL, Stats(10, 0, 100, 90), MALICIOUS),
        # "Suspicious" flags count the same for every kind.
        (K.URL, Stats(0, 2, 60, 30), CLEAN),
        (K.URL, Stats(0, 3, 60, 30), SUSPICIOUS),
        (K.FILE, Stats(0, 3, 0, 67), SUSPICIOUS),
        (K.URL, Stats(0, 0, 0, 0), ThreatLevel.NOT_FOUND),
    ],
)
def test_verdict_levels(kind, stats, level) -> None:
    assert judge(kind, stats).level is level


@pytest.mark.parametrize(
    ("kind", "stats", "reason"),
    [
        (K.HASH, Stats(7, 0, 0, 63), "7 of 70 engines flag it as malicious; for files, 7 is enough"),
        (K.DOMAIN, Stats(2, 0, 60, 30), "2 of 92 engines flag it as malicious; 5 would make it Malicious"),
        (
            K.IP,
            Stats(1, 0, 57, 34),
            "Only 1 of 92 engines flags it as malicious; one listing alone is common for well-known sites",
        ),
        (K.URL, Stats(0, 3, 60, 30), "3 engines call it suspicious"),
        (K.URL, Stats(0, 2, 60, 30), "No engine flags it as malicious; 2 call it suspicious"),
        (K.IP, Stats(0, 1, 60, 30), "No engine flags it as malicious; 1 calls it suspicious"),
        (K.FILE, Stats(0, 0, 0, 70), "None of 70 engines flag it"),
        (K.URL, Stats(0, 0, 0, 0), "No engine has reported on it yet"),
    ],
)
def test_verdict_reasons(kind, stats, reason) -> None:
    assert judge(kind, stats).reason == reason


def test_reason_reaches_results_display_and_reports(tmp_path, capsys) -> None:
    result = found_result(K.IP, "1.1.1.1", Stats(1, 0, 57, 34))
    assert result.reason.startswith("Only 1 of 92")  # not empty, which "in" would accept
    assert (result.threat_level, result.to_dict()["reason"]) == (CLEAN, result.reason)

    print_result(result)
    assert result.reason in " ".join(capsys.readouterr().out.split())  # it may wrap

    write_report([result], str(tmp_path / "r.csv"), "csv")
    with (tmp_path / "r.csv").open(newline="", encoding="utf-8-sig") as f:
        assert next(csv.DictReader(f))["reason"] == result.reason
    for fmt in ("md", "txt"):
        write_report([result], str(tmp_path / f"r.{fmt}"), fmt)
        assert result.reason in (tmp_path / f"r.{fmt}").read_text(encoding="utf-8")
