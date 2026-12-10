import json
import sys

import pytest
import vt

import cli.app as cli_app
from cli.app import _build_parser
from common.models import ResultStatus, ScanResult, ScanTargetKind, Stats, ThreatLevel
from common.service_results import cancelled_result, found_result

API_KEY = "a" * 64  # well-formed: 64 hex characters
SHA256 = "a" * 64
CLEAN_STATS = Stats(0, 0, 60, 10)
MALICIOUS_STATS = Stats(40, 0, 10, 20)


def _clean_results(targets) -> list[ScanResult]:
    """One Clean result per item, as the real service would report (a folder: one file)."""
    return [
        found_result(ScanTargetKind.FILE if t.kind is ScanTargetKind.DIRECTORY else t.kind, t.value, CLEAN_STATS)
        for t in targets
    ]


def _hash_result(threat_level: ThreatLevel, **fields) -> ScanResult:
    """A hash lookup's result, with the item as production reports it: the hash itself."""
    return ScanResult(item=SHA256, kind=ScanTargetKind.HASH, file_hash=SHA256, threat_level=threat_level, **fields)


class FakeService:
    """Stands in for ScannerService: no cache, no network, and every item comes back Clean."""

    def __init__(self, *args, **kwargs) -> None:
        pass

    def init_cache(self) -> None:
        pass

    def clear_cache(self) -> int:
        return 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        pass

    async def scan_targets(self, targets, on_result=None, cancel_event=None):
        results = _clean_results(targets)
        for result in results:
            if on_result is not None:
                on_result(result)
        return results

    def close(self) -> None:
        pass


@pytest.fixture(autouse=True)
def in_temp_folder(tmp_path, monkeypatch) -> None:
    """Reports the tests write (e.g. -o with no name) land here, not in the project."""
    monkeypatch.chdir(tmp_path)


def _patch_valid_key(mocker) -> None:
    mocker.patch.object(cli_app, "get_api_key", return_value=API_KEY)


@pytest.fixture
def valid_key(mocker) -> None:
    """A well-formed API key is saved, so the CLI gets past its key checks."""
    _patch_valid_key(mocker)


@pytest.fixture
def quiet_cli(mocker, valid_key) -> None:
    """valid_key, and no banner, per-item results or summary on screen."""
    for name in ("print_banner", "print_result", "print_scan_summary"):
        mocker.patch.object(cli_app, name)


@pytest.fixture
def fake_service(mocker):
    """Swap in FakeService. The returned mock records how the CLI built it, e.g. its config."""
    return mocker.patch.object(cli_app, "ScannerService", wraps=FakeService)


def _config(service_class):
    return service_class.call_args.kwargs["config"]


def _service_reporting(mocker, make_results, then_raise: BaseException | type[BaseException] | None = None) -> None:
    """Patch in a service whose scan reports make_results(targets, cancel_event), then raises then_raise if given."""

    class _Service(FakeService):
        async def scan_targets(self, targets, on_result=None, cancel_event=None):
            results = make_results(list(targets), cancel_event)
            for result in results:
                on_result(result)
            if then_raise is not None:
                raise then_raise
            return results

    mocker.patch.object(cli_app, "ScannerService", _Service)


def _capture_targets(mocker) -> list:
    """Patch in a valid key and a service that records the targets it was asked to scan."""
    captured: list = []

    def make(targets, _cancel_event):
        captured.extend(targets)
        return _clean_results(targets)

    _service_reporting(mocker, make)
    _patch_valid_key(mocker)
    mocker.patch.object(cli_app, "print_banner")
    return captured


def _run_main(monkeypatch, argv: list[str]) -> None:
    monkeypatch.setattr(sys, "argv", argv)
    cli_app.main()


def _exit_code(monkeypatch, argv):
    """main()'s SystemExit code, or None if it returned without calling sys.exit."""
    try:
        _run_main(monkeypatch, argv)
    except SystemExit as exc:
        return exc.code
    return None


def test_s_flag_maps_to_hashes() -> None:
    parser = _build_parser()
    args = parser.parse_args(["-s", SHA256])
    assert args.hashes == [SHA256]


@pytest.mark.parametrize("argv,expected", [
    (["-o"], "__AUTO_OUTPUT__"),
    (["-o", "my_report.json"], "my_report.json"),
])
def test_output_flag_parsing(argv, expected) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)
    assert args.output == expected


@pytest.mark.parametrize("rpm_flags,expected", [
    ([], None),
    (["--requests-per-minute", "0"], 0),
    (["--requests-per-minute", "60"], 60),
])
def test_requests_per_minute_parsing(rpm_flags, expected) -> None:
    parser = _build_parser()
    args = parser.parse_args(["-s", SHA256, *rpm_flags])
    assert args.requests_per_minute == expected


def test_upload_timeout_parsing() -> None:
    parser = _build_parser()
    args = parser.parse_args(["-s", SHA256, "--upload-timeout", "30"])
    assert args.upload_timeout == 30


@pytest.mark.usefixtures("valid_key")
@pytest.mark.parametrize("argv", [
    pytest.param(["-r", "-s", SHA256], id="recursive-without-directory"),
    pytest.param(["-s", SHA256, "--upload-timeout", "10"], id="upload-timeout-without-upload"),
    pytest.param(["--api-key", "abc", "--save-api-key", "--clear-api-key"], id="save-and-clear-api-key"),
    pytest.param(["--save-api-key"], id="save-api-key-without-api-key"),
    pytest.param(["-s", SHA256, "--rpm", "-1"], id="negative-rpm"),
    pytest.param(["-s", SHA256, "--upload", "--upload-timeout", "-1"], id="negative-upload-timeout"),
    pytest.param(["-s", SHA256, "--workers", "0"], id="zero-workers"),
    pytest.param([], id="nothing-to-scan"),
    pytest.param(["-t", "1.1.1.1", "--format", "csv"], id="format-without-output"),
    pytest.param(["--clear-api-key", "-s", SHA256], id="clear-api-key-with-a-scan"),
    pytest.param(["-t", "1.1.1.1", "-o", ""], id="empty-output"),
    pytest.param(["-t", "1.1.1.1", "-o", "  "], id="blank-output"),
])
def test_bad_arguments_exit_2(monkeypatch, argv) -> None:
    assert _exit_code(monkeypatch, ["cli.py", *argv]) == 2


def test_clear_api_key_with_a_scan_removes_nothing(monkeypatch, mocker) -> None:
    remove = mocker.patch.object(cli_app, "remove_api_key_from_env")
    assert _exit_code(monkeypatch, ["cli.py", "--clear-api-key", "-s", SHA256]) == 2
    remove.assert_not_called()


@pytest.mark.usefixtures("quiet_cli")
def test_clear_api_key_with_a_scan_using_another_key(monkeypatch, mocker) -> None:
    remove = mocker.patch.object(cli_app, "remove_api_key_from_env", return_value=True)
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "--clear-api-key", "--api-key", "b" * 64, "-s", SHA256])
    remove.assert_called_once()
    assert captured  # the scan ran, with the key given


@pytest.mark.parametrize("saved_key", [None, "short-key"], ids=["missing", "malformed"])
def test_an_unusable_api_key_exits_2(mocker, monkeypatch, saved_key) -> None:
    mocker.patch.object(cli_app, "get_api_key", return_value=saved_key)
    assert _exit_code(monkeypatch, ["cli.py", "-s", SHA256]) == 2


def test_directory_and_files_can_be_mixed(mocker, monkeypatch, tmp_path) -> None:
    sample = tmp_path / "a.bin"
    sample.write_bytes(b"a")
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "-d", str(tmp_path), "-f", str(sample)])
    assert [t.kind for t in captured] == [ScanTargetKind.FILE, ScanTargetKind.DIRECTORY]


@pytest.mark.usefixtures("valid_key")
def test_save_api_key_action_only(mocker, monkeypatch) -> None:
    mock_save = mocker.patch.object(cli_app, "save_api_key_to_env")
    mocker.patch.object(cli_app, "remove_api_key_from_env", return_value=False)

    new_key = "b" * 64
    _run_main(monkeypatch, ["cli.py", "--api-key", new_key, "--save-api-key"])
    mock_save.assert_called_once_with(new_key)


@pytest.mark.usefixtures("valid_key")
def test_save_api_key_rejects_invalid_key(mocker, monkeypatch) -> None:
    mock_save = mocker.patch.object(cli_app, "save_api_key_to_env")
    mocker.patch.object(cli_app, "remove_api_key_from_env", return_value=False)

    assert _exit_code(monkeypatch, ["cli.py", "--api-key", "abc", "--save-api-key"]) == 2
    mock_save.assert_not_called()


@pytest.mark.usefixtures("valid_key", "fake_service")
def test_clear_cache_action_only(mocker, monkeypatch) -> None:
    init_cache = mocker.patch.object(FakeService, "init_cache")
    clear_cache = mocker.patch.object(FakeService, "clear_cache", return_value=3)

    _run_main(monkeypatch, ["cli.py", "--clear-cache"])
    init_cache.assert_called_once_with()
    clear_cache.assert_called_once_with()


@pytest.mark.usefixtures("valid_key")
def test_invalid_recursive_skips_admin_actions(mocker, monkeypatch) -> None:
    mock_save = mocker.patch.object(cli_app, "save_api_key_to_env")

    assert _exit_code(monkeypatch, ["cli.py", "--api-key", "abc", "--save-api-key", "-r", "-s", SHA256]) == 2
    mock_save.assert_not_called()


@pytest.mark.usefixtures("valid_key", "fake_service")
def test_invalid_upload_filter_skips_clear_cache(mocker, monkeypatch) -> None:
    clear_cache = mocker.patch.object(FakeService, "clear_cache", return_value=3)

    assert _exit_code(monkeypatch, ["cli.py", "--clear-cache", "--upload-filter", "*.exe", "-s", SHA256]) == 2
    clear_cache.assert_not_called()


def test_filter_existing_files(tmp_path) -> None:
    good = tmp_path / "good.bin"
    good.write_bytes(b"x")
    missing = tmp_path / "missing.bin"
    folder = tmp_path / "folder"
    folder.mkdir()

    valid, warnings = cli_app._filter_existing_files([str(good), str(missing), str(folder)])
    assert valid == [str(good)]
    assert warnings == [
        f"Skipping missing file: {missing}",
        f"Skipping non-file path: {folder}",
    ]


def test_upload_filter_glob_matches_resolved_path(tmp_path, monkeypatch) -> None:
    root = tmp_path / "root"
    target_dir = root / "samples"
    target_dir.mkdir(parents=True)
    file_path = target_dir / "x.dll"
    file_path.write_bytes(b"x")
    monkeypatch.chdir(root)

    matcher = cli_app._build_upload_filter(["*/samples/*.dll"])
    assert matcher(str(file_path)) is True


def test_upload_filter_absolute_glob(tmp_path) -> None:
    target_dir = tmp_path / "absdir"
    target_dir.mkdir(parents=True)
    file_path = target_dir / "y.dll"
    file_path.write_bytes(b"x")

    pattern = str(target_dir).replace("\\", "/") + "/*.dll"
    matcher = cli_app._build_upload_filter([pattern])
    assert matcher(str(file_path)) is True


@pytest.mark.usefixtures("quiet_cli")
def test_exits_1_on_errors(mocker, monkeypatch) -> None:
    error = _hash_result(ThreatLevel.ERROR, status=ResultStatus.ERROR, message="API failure")
    _service_reporting(mocker, lambda targets, _: [error])
    assert _exit_code(monkeypatch, ["cli.py", "-s", SHA256]) == 1


@pytest.mark.usefixtures("valid_key", "fake_service")
def test_output_toggle_auto_generates_report_name(mocker, monkeypatch, tmp_path) -> None:
    fake_datetime = mocker.patch.object(cli_app, "datetime")
    fake_datetime.now.return_value.strftime.return_value = "20260225_120000"

    _run_main(monkeypatch, ["cli.py", "-s", SHA256, "-o", "--format", "md"])
    assert (tmp_path / "scan_report_20260225_120000.md").is_file()


@pytest.mark.usefixtures("valid_key", "fake_service")
@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["-o", "out.csv"], "csv"),
        (["-o", "OUT.MD"], "md"),
        (["-o", "out.csv", "--format", "txt"], "txt"),  # an explicit --format wins
        (["-o", "out.report"], "json"),
        (["-o"], "json"),
    ],
)
def test_report_format_follows_the_file_extension(monkeypatch, capsys, argv, expected) -> None:
    _run_main(monkeypatch, ["cli.py", "-s", SHA256, *argv])
    assert f"({expected})" in capsys.readouterr().out.splitlines()[2]  # "Report: <name> (<format>)"


@pytest.mark.usefixtures("quiet_cli")
@pytest.mark.parametrize("env_timeout", [30, 0])
def test_env_upload_timeout_fallback(mocker, monkeypatch, fake_service, env_timeout) -> None:
    mocker.patch.object(cli_app, "get_upload_timeout_minutes", return_value=env_timeout)

    _run_main(monkeypatch, ["cli.py", "-s", SHA256])
    assert _config(fake_service).upload_timeout_minutes == env_timeout


@pytest.mark.usefixtures("quiet_cli")
def test_accepts_zero_upload_timeout(monkeypatch, fake_service) -> None:
    _run_main(monkeypatch, ["cli.py", "-s", SHA256, "--upload", "--upload-timeout", "0"])
    assert _config(fake_service).upload_timeout_minutes == 0


@pytest.mark.usefixtures("quiet_cli")
def test_env_rpm_and_workers_fallback(mocker, monkeypatch, fake_service) -> None:
    mocker.patch.object(cli_app, "get_requests_per_minute", return_value=0)
    mocker.patch.object(cli_app, "get_workers", return_value=7)
    mocker.patch.object(cli_app, "get_upload_timeout_minutes", return_value=20)

    _run_main(monkeypatch, ["cli.py", "-s", SHA256])
    assert _config(fake_service).requests_per_minute == 0
    assert _config(fake_service).max_workers == 7


@pytest.mark.usefixtures("quiet_cli")
def test_writes_report_from_scan(monkeypatch, tmp_path, mocker) -> None:
    output_path = tmp_path / "report.json"
    result = _hash_result(
        ThreatLevel.MALICIOUS,
        malicious=10,
        suspicious=0,
        harmless=1,
        undetected=0,
        status=ResultStatus.OK,
        message="Queried VirusTotal API",
    )
    _service_reporting(mocker, lambda targets, _: [result])

    _run_main(monkeypatch, ["cli.py", "-s", SHA256, "-o", str(output_path), "--format", "json"])

    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert data["summary"]["total"] == 1
    assert data["summary"]["malicious"] == 1
    assert data["results"][0]["file_hash"] == SHA256


# ---------------------------------------------------------------------------
# _handle_admin_actions edge cases
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("valid_key")
def test_clear_api_key_action(monkeypatch, mocker) -> None:
    mock_remove = mocker.patch.object(cli_app, "remove_api_key_from_env", return_value=True)
    _run_main(monkeypatch, ["cli.py", "--clear-api-key"])
    mock_remove.assert_called_once()


@pytest.mark.usefixtures("valid_key")
def test_clear_api_key_not_found(monkeypatch, mocker, capsys) -> None:
    mocker.patch.object(cli_app, "remove_api_key_from_env", return_value=False)
    _run_main(monkeypatch, ["cli.py", "--clear-api-key"])
    assert "No saved API key found" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Runtime display paths
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("quiet_cli", "fake_service")
def test_workers_greater_than_rpm_prints_warning(monkeypatch, capsys) -> None:
    _run_main(monkeypatch, ["cli.py", "-s", SHA256, "--rpm", "1", "--workers", "8"])
    assert "workers" in capsys.readouterr().out.lower()


@pytest.mark.usefixtures("quiet_cli", "fake_service")
@pytest.mark.parametrize("filter_flags,expected", [
    pytest.param([], "undetected files and unknown URLs will be submitted", id="no-filter"),
    pytest.param(["--upload-filter", "*.exe"], "*.exe", id="with-filter"),
])
def test_upload_mode_message(monkeypatch, capsys, filter_flags, expected) -> None:
    _run_main(monkeypatch, ["cli.py", "-s", SHA256, "--upload", *filter_flags])
    assert expected in capsys.readouterr().out


@pytest.mark.usefixtures("quiet_cli", "fake_service")
def test_file_input_warnings_printed(monkeypatch, tmp_path, capsys) -> None:
    good = tmp_path / "good.bin"
    good.write_bytes(b"x")
    _run_main(monkeypatch, ["cli.py", "-f", str(good), "/no/such/file.bin"])
    assert "Skipping missing file" in capsys.readouterr().out


@pytest.mark.usefixtures("valid_key")
def test_exits_130_on_keyboard_interrupt(monkeypatch, mocker) -> None:
    _service_reporting(mocker, lambda targets, _: [], then_raise=KeyboardInterrupt)
    assert _exit_code(monkeypatch, ["cli.py", "-s", SHA256]) == 130


@pytest.mark.usefixtures("valid_key")
def test_raises_on_unexpected_exception_no_results(monkeypatch, mocker) -> None:
    _service_reporting(mocker, lambda targets, _: [], then_raise=RuntimeError("network down"))
    with pytest.raises(RuntimeError, match="network down"):
        _run_main(monkeypatch, ["cli.py", "-s", SHA256])


@pytest.mark.usefixtures("quiet_cli")
def test_prints_run_error_when_results_exist(monkeypatch, mocker, capsys) -> None:
    clean = _hash_result(ThreatLevel.CLEAN, status=ResultStatus.OK)
    _service_reporting(mocker, lambda targets, _: [clean], then_raise=RuntimeError("partial failure"))
    assert _exit_code(monkeypatch, ["cli.py", "-s", SHA256]) == 1
    assert "partial failure" in capsys.readouterr().out


@pytest.mark.usefixtures("valid_key")
def test_api_error_without_results_prints_message_not_traceback(monkeypatch, mocker, capsys) -> None:
    rejected = vt.APIError("WrongCredentialsError", "Wrong API key")
    _service_reporting(mocker, lambda targets, _: [], then_raise=rejected)
    assert _exit_code(monkeypatch, ["cli.py", "-s", SHA256]) == 1
    assert "Scan aborted: Wrong API key (WrongCredentialsError)" in capsys.readouterr().out


@pytest.mark.usefixtures("quiet_cli")
@pytest.mark.parametrize("fail_on,threat_level,expected_code", [
    pytest.param(None, ThreatLevel.MALICIOUS, None, id="no-flag-malicious-exits-0"),
    pytest.param("malicious", ThreatLevel.MALICIOUS, 3, id="malicious-on-malicious"),
    pytest.param("malicious", ThreatLevel.SUSPICIOUS, None, id="malicious-on-suspicious"),
    pytest.param("suspicious", ThreatLevel.SUSPICIOUS, 3, id="suspicious-on-suspicious"),
    pytest.param("suspicious", ThreatLevel.MALICIOUS, 3, id="suspicious-on-malicious"),
    pytest.param("suspicious", ThreatLevel.CLEAN, None, id="suspicious-on-clean"),
])
def test_fail_on_exit_code(monkeypatch, mocker, fail_on, threat_level, expected_code) -> None:
    """expected_code None: main() returns without calling sys.exit, i.e. exit code 0."""
    result = _hash_result(threat_level)
    _service_reporting(mocker, lambda targets, _: [result])
    fail_on_flags = ["--fail-on", fail_on] if fail_on else []
    assert _exit_code(monkeypatch, ["cli.py", "-s", SHA256, *fail_on_flags]) == expected_code


def test_duplicate_hashes_do_not_inflate_total(monkeypatch, mocker) -> None:
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "-s", SHA256, "A" * 64, " " + SHA256, "b" * 64])
    assert [t.value for t in captured] == [SHA256, "b" * 64]


def test_new_target_flags(mocker, monkeypatch) -> None:
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, [
        "cli.py", "--url", "https://a.example.com/x", "--domain", "a.example.com", "--ip", "203.0.113.7",
        "-t", "b" * 64, "hxxp://evil[.]example[.]com/y", "c.example.com",
    ])
    assert [(t.kind.value, t.value) for t in captured] == [
        ("url", "https://a.example.com/x"),
        ("domain", "a.example.com"),
        ("ip", "203.0.113.7"),
        ("hash", "b" * 64),
        ("url", "http://evil.example.com/y"),
        ("domain", "c.example.com"),
    ]


def test_input_list_file(mocker, monkeypatch, tmp_path, capsys) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text(
        "# feed export\n" + SHA256 + "\n\n  evil[.]example[.]com  \nnot an indicator\n8.8.8.8\n", encoding="utf-8"
    )
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "-i", str(iocs)])
    assert [t.kind.value for t in captured] == ["hash", "domain", "ip"]
    assert "Skipping unrecognised item: not an indicator" in capsys.readouterr().out


def test_mistyped_choice_gets_a_suggestion(monkeypatch, capsys) -> None:
    with pytest.raises(SystemExit):
        _run_main(monkeypatch, ["cli.py", "-t", "1.1.1.1", "--fail-on", "suspicous"])
    assert "maybe you meant 'suspicious'?" in capsys.readouterr().err


def test_nothing_left_to_scan_exits_2(mocker, monkeypatch, capsys) -> None:
    captured = _capture_targets(mocker)
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, ["cli.py", "-t", "not an indicator", "-f", "missing.exe"])
    assert (exc.value.code, captured) == (2, [])
    assert "Nothing to scan" in capsys.readouterr().err


def test_missing_input_list_is_a_warning(mocker, monkeypatch, tmp_path, capsys) -> None:
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "-i", str(tmp_path / "missing.txt"), "--domain", "a.example.com"])
    assert len(captured) == 1
    assert "Could not read" in capsys.readouterr().out


def test_duplicate_network_targets_are_merged(mocker, monkeypatch) -> None:
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "--domain", "A.example.com", "a.example.com.", "-t", "a[.]example[.]com"])
    assert len(captured) == 1


# -- found in the full-codebase review ------------------------------------------------


def test_an_input_list_with_a_byte_order_mark_is_read(mocker, monkeypatch, tmp_path) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("1.1.1.1\n# café\nexample.com\n", encoding="utf-8-sig")  # Set-Content -Encoding UTF8
    captured = _capture_targets(mocker)
    _run_main(monkeypatch, ["cli.py", "-i", str(iocs)])
    assert [t.value for t in captured] == ["1.1.1.1", "example.com"]


def test_an_input_list_that_is_not_utf8_is_reported(mocker, monkeypatch, tmp_path, capsys) -> None:
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("1.1.1.1\n", encoding="utf-16")  # PowerShell 5.1's `>`
    captured = _capture_targets(mocker)
    assert _exit_code(monkeypatch, ["cli.py", "-i", str(iocs)]) == 2
    assert captured == []
    assert "not UTF-8 text" in capsys.readouterr().out  # with the other input warnings


@pytest.mark.parametrize("output", [".", "{folder}"])
def test_an_unusable_report_path_is_refused_before_scanning(mocker, monkeypatch, tmp_path, capsys, output) -> None:
    captured = _capture_targets(mocker)
    assert _exit_code(monkeypatch, ["cli.py", "-t", "1.1.1.1", "-o", output.format(folder=tmp_path)]) == 2
    assert captured == []
    assert "Can't write a report" in capsys.readouterr().err


@pytest.mark.usefixtures("valid_key")
def test_a_report_that_cannot_be_saved_keeps_the_fail_on_exit_code(mocker, monkeypatch, capsys) -> None:
    _service_reporting(mocker, lambda targets, _: [found_result(ScanTargetKind.IP, "1.1.1.1", MALICIOUS_STATS)])
    mocker.patch.object(cli_app, "write_report", side_effect=PermissionError(13, "Access is denied"))
    assert _exit_code(monkeypatch, ["cli.py", "-t", "1.1.1.1", "-o", "out.json", "--fail-on", "malicious"]) == 3
    assert "Couldn't save the report to out.json: Access is denied" in capsys.readouterr().err


@pytest.mark.usefixtures("valid_key")
def test_a_report_that_cannot_be_saved_is_an_error(mocker, monkeypatch) -> None:
    _service_reporting(mocker, lambda targets, _: [found_result(ScanTargetKind.IP, "1.1.1.1", CLEAN_STATS)])
    mocker.patch.object(cli_app, "write_report", side_effect=OSError(28, "No space left on device"))
    assert _exit_code(monkeypatch, ["cli.py", "-t", "1.1.1.1", "-o", "out.json"]) == 1


@pytest.mark.usefixtures("valid_key")
def test_ctrl_c_does_not_print_every_unscanned_item(mocker, monkeypatch, capsys) -> None:
    def make(targets, cancel_event):
        cancel_event.set()
        done = [found_result(ScanTargetKind.IP, f"10.0.0.{n}", CLEAN_STATS) for n in (1, 2)]
        return done + [cancelled_result(ScanTargetKind.FILE, f"file{n}.bin") for n in range(298)]

    _service_reporting(mocker, make)
    assert _exit_code(monkeypatch, ["cli.py", "-t", "10.0.0.1"]) == 130
    out = capsys.readouterr().out
    assert "file5.bin" not in out
    assert "298 cancelled" in out
    assert len(out.splitlines()) < 30


@pytest.mark.usefixtures("valid_key")
def test_ctrl_c_while_the_summary_prints_keeps_the_report(mocker, monkeypatch, tmp_path) -> None:
    _service_reporting(mocker, lambda targets, _: [found_result(ScanTargetKind.IP, "1.1.1.1", CLEAN_STATS)])
    mocker.patch.object(cli_app, "print_scan_summary", side_effect=KeyboardInterrupt)
    assert _exit_code(monkeypatch, ["cli.py", "-t", "1.1.1.1", "-o", "out.json"]) == 130
    assert (tmp_path / "out.json").exists()


@pytest.mark.usefixtures("valid_key")
def test_ctrl_c_before_the_scan_exits_130(mocker, monkeypatch, capsys) -> None:
    mocker.patch.object(cli_app, "_collect_targets", side_effect=KeyboardInterrupt)
    assert _exit_code(monkeypatch, ["cli.py", "-t", "1.1.1.1"]) == 130
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.usefixtures("valid_key")
def test_an_empty_folder_is_nothing_to_scan(mocker, monkeypatch, tmp_path, capsys) -> None:
    _service_reporting(mocker, lambda targets, _: [])
    (tmp_path / "empty").mkdir()
    assert _exit_code(monkeypatch, ["cli.py", "-d", str(tmp_path / "empty"), "-o", "out.json"]) == 2
    assert "no files were found" in capsys.readouterr().err


def test_a_missing_folder_is_skipped_like_a_missing_file(mocker, monkeypatch, capsys) -> None:
    captured = _capture_targets(mocker)
    assert _exit_code(monkeypatch, ["cli.py", "-d", "no_such_folder"]) == 2
    assert captured == []
    assert "Skipping missing folder: no_such_folder" in capsys.readouterr().out


def test_a_closed_pipe_stops_quietly(mocker, monkeypatch) -> None:
    mocker.patch.object(cli_app, "_main", side_effect=BrokenPipeError)
    dup2 = mocker.patch.object(cli_app.os, "dup2")
    mocker.patch.object(cli_app.os, "open", return_value=99)
    with pytest.raises(SystemExit) as exc:
        cli_app.main()
    assert exc.value.code == 1
    dup2.assert_called_once()


def test_a_file_name_given_as_an_item_gets_a_hint(mocker, monkeypatch, capsys) -> None:
    _capture_targets(mocker)
    assert _exit_code(monkeypatch, ["cli.py", "-t", "invoice.pdf"]) == 2
    assert "Skipping unrecognised item: invoice.pdf (to scan a file, use -f)" in capsys.readouterr().out


@pytest.mark.parametrize("item", ["a@example.com", "mailto:a@example.com"])
def test_an_email_address_points_to_its_domain(mocker, monkeypatch, capsys, item) -> None:
    _capture_targets(mocker)
    assert _exit_code(monkeypatch, ["cli.py", "-t", item]) == 2
    out = capsys.readouterr().out
    assert f"Skipping unrecognised item: {item} (VirusTotal can't check email addresses; " in out
    assert "to check the domain, use example.com)" in out
    assert "use -f" not in out


@pytest.mark.parametrize(
    "flag,dest",
    [("-t", "targets"), ("-f", "files"), ("-s", "hashes"), ("--url", "urls"), ("--domain", "domains"), ("--ip", "ips")],
)
def test_a_repeated_option_adds_to_the_list(flag, dest) -> None:
    args = _build_parser().parse_args([flag, "a", "b", flag, "c"])
    assert getattr(args, dest) == ["a", "b", "c"]  # not just ["c"]


# -- found in the pre-release review ------------------------------------------------------


@pytest.mark.usefixtures("valid_key")
@pytest.mark.parametrize("argv", [["--api-key", "b" * 64, "--save-api-key"], ["--clear-api-key"]])
def test_a_read_only_env_file_is_reported_not_a_traceback(mocker, monkeypatch, capsys, argv) -> None:
    denied = PermissionError(13, "Access is denied")
    mocker.patch.object(cli_app, "save_api_key_to_env", side_effect=denied)
    mocker.patch.object(cli_app, "remove_api_key_from_env", side_effect=denied)
    assert _exit_code(monkeypatch, ["cli.py", *argv]) == 1
    assert "Couldn't update .env: Access is denied" in capsys.readouterr().err


def test_an_existing_report_that_cannot_be_overwritten_is_refused_before_scanning(
    mocker, monkeypatch, tmp_path, capsys
) -> None:
    report = tmp_path / "results.csv"
    report.write_text("old")
    report.chmod(0o444)  # read-only, as a report open in Excel is locked
    try:
        captured = _capture_targets(mocker)
        assert _exit_code(monkeypatch, ["cli.py", "-t", "1.1.1.1", "-o", str(report)]) == 2
        assert captured == []
        assert "Can't write a report" in capsys.readouterr().err
        assert report.read_text() == "old"
    finally:
        report.chmod(0o644)


def test_an_input_list_that_is_a_folder_is_reported(mocker, monkeypatch, tmp_path, capsys) -> None:
    _capture_targets(mocker)
    assert _exit_code(monkeypatch, ["cli.py", "-i", str(tmp_path)]) == 2
    assert "it's a folder. To scan a folder, use -d." in capsys.readouterr().out
