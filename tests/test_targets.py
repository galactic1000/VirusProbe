import pytest

from common.models import ScanTarget, ScanTargetKind
from common.targets import detect, normalize, refang, unique

H, U, D, IP = ScanTargetKind.HASH, ScanTargetKind.URL, ScanTargetKind.DOMAIN, ScanTargetKind.IP


@pytest.mark.parametrize("text,kind,value", [
    ("A" * 64, H, "a" * 64),
    (" " + "b" * 40 + " ", H, "b" * 40),
    ("c" * 32, H, "c" * 32),
    ("8.8.8.8", IP, "8.8.8.8"),
    ("2001:DB8::1", IP, "2001:db8::1"),
    ("1.2.3[.]4", IP, "1.2.3.4"),
    ("Example.COM", D, "example.com"),
    ("sub.example.co.uk.", D, "sub.example.co.uk"),
    ("evil[.]example[.]com", D, "evil.example.com"),
    ("bücher.example.com", D, "xn--bcher-kva.example.com"),
    ("https://example.com/login?x=1", U, "https://example.com/login?x=1"),
    ("hxxps://evil[.]example[.]com/a", U, "https://evil.example.com/a"),
    ("example.com/path", U, "http://example.com/path"),
    ("http://203.0.113.7:8080/x", U, "http://203.0.113.7:8080/x"),
])
def test_detect(text, kind, value) -> None:
    assert detect(text) == ScanTarget(kind, value)


@pytest.mark.parametrize("text", ["", "   ", "hello", "not a domain", "a" * 63, "ftp://example.com", "localhost"])
def test_detect_rejects(text) -> None:
    assert detect(text) is None


@pytest.mark.parametrize("kind,text,expected", [
    (H, "zz" * 32, None),
    (IP, "999.1.1.1", None),
    (IP, "[2001:db8::1]", "2001:db8::1"),
    (D, "-bad.example.com", None),
    (D, "a" * 64 + ".example.com", None),
    (U, "javascript:alert(1)", None),
    (U, "https://", None),
    (U, "example.com", "http://example.com/"),
])
def test_normalize(kind, text, expected) -> None:
    assert normalize(kind, text) == expected


def test_refang() -> None:
    assert refang(" hXXp://evil(.)example{.}com[:]8080/x ") == "http://evil.example.com:8080/x"


def test_unique_compares_canonical_forms_and_keeps_order() -> None:
    targets = [
        ScanTarget(D, "B.example.com"),
        ScanTarget(H, "A" * 64),
        ScanTarget(D, "b.example.com."),
        ScanTarget(H, "a" * 64),
        ScanTarget(ScanTargetKind.FILE, "C:/x.bin"),
        ScanTarget(ScanTargetKind.FILE, "C:/x.bin"),
        ScanTarget(H, "junk"),
        ScanTarget(H, " junk "),
    ]
    assert unique(targets) == [targets[0], targets[1], targets[4], targets[6]]


# -- found in the full-codebase review ------------------------------------------------


@pytest.mark.parametrize(("text", "expected"), [
    ("fa\u00df.de", "xn--fa-hia.de"),  # IDNA 2008: not fass.de, which is someone else's domain
    ("\u03c2.gr", "xn--3xa.gr"),  # final sigma is its own letter
    ("B\u00fccher.de", "xn--bcher-kva.de"),
    ("a\u200db.com", None),  # a hidden joiner is refused, not silently dropped
])
def test_international_domains(text, expected) -> None:
    assert normalize(ScanTargetKind.DOMAIN, text) == expected


def test_an_ipv4_mapped_address_is_the_ipv4_address() -> None:
    assert normalize(ScanTargetKind.IP, "::ffff:203.0.113.5") == "203.0.113.5"


def test_one_lookup_per_url_however_it_is_spelled() -> None:
    spellings = ["http://example.com", "http://example.com/", "HTTP://Example.com/", "http://example.com./", "http://example.com:80/"]
    assert [t.value for t in unique([detect(s) for s in spellings])] == ["http://example.com/"]
    assert normalize(ScanTargetKind.URL, "https://u:p@Example.com:8443/a?b#c") == "https://u:p@example.com:8443/a?b#c"
    assert normalize(ScanTargetKind.URL, "http://[2001:DB8::1]/x") == "http://[2001:db8::1]/x"


def test_refanging_leaves_a_real_path_alone() -> None:
    assert detect("https://example.com/search?q=(.)").value == "https://example.com/search?q=(.)"
    assert detect("hxxps[://]evil[.]com/payload[.]exe").value == "https://evil.com/payload.exe"
    assert detect("hxxps[:]//evil(.)com").value == "https://evil.com/"


def test_one_entry_per_file_however_its_path_is_spelled(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    spellings = ["a.bin", str(tmp_path / "a.bin"), "./a.bin"]
    if __import__("sys").platform == "win32":
        spellings.append(r".\A.BIN")
    assert len(unique([ScanTarget.from_file_path(s) for s in spellings])) == 1


@pytest.mark.parametrize(
    "text", ["invoice.pdf", "malware.exe", "notes.txt", "http://invoice.pdf/x", "a.example", "server.local"]
)
def test_names_without_a_real_top_level_domain_are_not_domains(text) -> None:
    assert detect(text) is None


@pytest.mark.parametrize(("text", "value"), [
    ("archive.zip", "archive.zip"),  # real top-level domains that look like file extensions
    ("readme.md", "readme.md"),
    ("clip.mov", "clip.mov"),
    ("EXAMPLE.COM", "example.com"),
    ("\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444", "xn--e1afmkfd.xn--p1ai"),  # пример.рф
])
def test_real_top_level_domains_are_kept(text, value) -> None:
    assert detect(text).value == value


def test_the_top_level_domain_list_is_complete_enough() -> None:
    from common.tlds import TLDS

    assert len(TLDS) > 1000
    assert {"com", "org", "uk", "de", "zip", "app", "xn--p1ai"} <= TLDS
    assert not {"pdf", "exe", "txt", "example", "local"} & TLDS


def test_a_missing_domain_list_stops_the_app_with_a_clear_message(tmp_path) -> None:
    from common.tlds import load_tlds

    with pytest.raises(RuntimeError, match="common/data:common/data"):
        load_tlds(tmp_path / "tlds.txt")


def test_a_damaged_domain_list_is_refused(tmp_path) -> None:
    from common.tlds import load_tlds

    damaged = tmp_path / "tlds.txt"
    damaged.write_text("# Version 1\nCOM\nNET\n", encoding="ascii")
    with pytest.raises(RuntimeError, match="only 2 top-level domains"):
        load_tlds(damaged)


def test_the_updater_only_accepts_ianas_list() -> None:
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "update_tlds", Path(__file__).parents[1] / "scripts" / "update_tlds.py"
    )
    updater = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(updater)
    good = (Path(__file__).parents[1] / "common" / "data" / "tlds.txt").read_text(encoding="ascii")
    updater.check(good)  # no error
    for bad in ("<html>Service unavailable</html>", "# Version 1\nCOM\n", good.replace("\nZIP\n", "\nZ!P\n")):
        with pytest.raises(ValueError):
            updater.check(bad)


@pytest.mark.parametrize("text", ["a@example.com", "mailto:a@example.com", "javascript:alert(1)", "data:text/html,hi"])
def test_email_addresses_and_other_schemes_are_not_urls(text) -> None:
    assert detect(text) is None


@pytest.mark.parametrize(("text", "value"), [
    ("medium.com/@name/post", "http://medium.com/@name/post"),  # an @ in the path is fine
    ("example.com/path?next=a@b.com", "http://example.com/path?next=a@b.com"),
    ("https://user:pw@example.com/", "https://user:pw@example.com/"),  # a login, with a scheme to show it
    ("hxxps://a@evil[.]com/x", "https://a@evil.com/x"),
])
def test_an_at_sign_is_kept_where_it_belongs(text, value) -> None:
    assert detect(text).value == value


@pytest.mark.parametrize(("text", "value"), [
    ("user:pw@example.com", "http://user:pw@example.com/"),  # a password: email addresses have none
    ("user@example.com/x", "http://user@example.com/x"),  # a path
    ("user@example.com:8080", "http://user@example.com:8080/"),  # a port
    ("paypal.com@evil.com/login", "http://paypal.com@evil.com/login"),  # the decoy-login trick: judged by evil.com
    ("paypal[.]com@evil[.]com/login", "http://paypal.com@evil.com/login"),
])
def test_a_login_without_a_scheme_is_a_url(text, value) -> None:
    assert detect(text).value == value


@pytest.mark.parametrize("text", ["a@example.com", "MAILTO:a@example.com/x", "mailto:a@example.com?subject=hi"])
def test_email_addresses_stay_rejected(text) -> None:
    assert detect(text) is None


@pytest.mark.parametrize(("text", "domain"), [
    ("a@example.com", "example.com"),
    ("mailto:a@example.com", "example.com"),
    ("MAILTO:a@Example.COM?subject=hi", "example.com"),
    ("a@evil[.]com", "evil.com"),
    ("a@invoice.pdf", None),  # not a real domain
    ("mailto:a@x.com,b@y.com", None),  # several addresses: no single domain to suggest
    ("paypal.com@evil.com/login", None),  # a URL with a login, not an address
    ("invoice.pdf", None),
])
def test_email_domain(text, domain) -> None:
    from common.targets import email_domain

    assert email_domain(text) == domain


@pytest.mark.parametrize(("text", "kind", "value"), [
    ("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion", ScanTargetKind.DOMAIN,
     "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"),
    ("hxxp://abc[.]onion/login", ScanTargetKind.URL, "http://abc.onion/login"),
    ("example.bit", ScanTargetKind.DOMAIN, "example.bit"),
])
def test_tor_and_namecoin_addresses_are_recognised(text, kind, value) -> None:
    assert detect(text) == ScanTarget(kind, value)


@pytest.mark.parametrize(("line", "expected"), [
    ("# a whole-line comment", []),
    ("evil.com  # seen in May", ["evil.com"]),
    ("1.2.3.4\t# tab before the comment", ["1.2.3.4"]),
    ("http://example.com/page#section", ["http://example.com/page#section"]),  # a URL's own #fragment stays
    ("http://example.com/page#section # and a comment", ["http://example.com/page#section"]),
])
def test_comments_after_an_item_are_dropped(line, expected) -> None:
    from common.targets import indicator_lines

    assert indicator_lines(line) == expected
