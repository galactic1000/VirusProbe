"""Recognising and normalising scan inputs (hashes, URLs, domains, IPs)."""

import ipaddress
import os
import re
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

import idna

from .models import ScanTarget, ScanTargetKind
from .tlds import TLDS

_HEX = frozenset("0123456789abcdef")
_HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)
# Threat-intel feeds "defang" indicators so they can't be clicked: hxxp://evil[.]com
_DEFANGS = (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"))
_SCHEME_RE = re.compile(r"^(?:hxxp(s?)|([a-z][a-z0-9+.-]*))(?:\[://\]|\[:\]//|://)", re.IGNORECASE)
_HOST_PART_RE = re.compile(r"[^/?#]*")
_PORT_RE = re.compile(r":\d+$")
_EMAIL_LOCAL_RE = re.compile(r"^[^@\s/:,;<>]+$")  # one address, not "a@x.com,b" or a login
_DEFAULT_PORTS = {"http": 80, "https": 443}
_FILE_NAME_RE = re.compile(r"^[^/\\:*?\"<>|\s][^/\\:*?\"<>|]*\.[a-z0-9]{1,5}$", re.IGNORECASE)


def refang(text: str) -> str:
    """Undo defanging. After the host, only the bracketed forms are undone: brackets can't
    appear unencoded in a real path or query, but "(.)" can (e.g. ?q=(.))."""
    text = text.strip()
    prefix = ""
    if match := _SCHEME_RE.match(text):
        scheme = match[2] if match[2] is not None else f"http{match[1]}"
        prefix, text = f"{scheme}://", text[match.end():]
    host_end = _HOST_PART_RE.match(text).end()
    host, rest = text[:host_end], text[host_end:]
    for old, new in _DEFANGS:
        host = host.replace(old, new)
        if old != "(.)":
            rest = rest.replace(old, new)
    return prefix + host + rest


def hash_type(value: str) -> str:
    return _HASH_LENGTHS.get(len(value), "SHA-256")


def normalize_hash(text: str) -> str | None:
    value = text.strip().lower()
    return value if len(value) in _HASH_LENGTHS and _HEX.issuperset(value) else None


def normalize_ip(text: str) -> str | None:
    try:
        ip = ipaddress.ip_address(refang(text).strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)  # ::ffff:1.2.3.4 (as dual-stack logs write it) is 1.2.3.4 to VirusTotal
    return str(ip)


def normalize_domain(text: str) -> str | None:
    value = refang(text).rstrip(".")
    if value.isascii():
        value = value.lower()
    else:
        # IDNA 2008, as browsers and registries use. Python's own "idna" codec is the 2003
        # version, which turns faß.de into fass.de: a different domain.
        try:
            value = idna.encode(value, uts46=True, transitional=False).decode("ascii")
        except UnicodeError:  # idna.IDNAError included
            return None
    if not _DOMAIN_RE.match(value) or value.rpartition(".")[2] not in TLDS:
        return None  # e.g. invoice.pdf: no such top-level domain (but archive.zip is real)
    return value


def email_domain(text: str) -> str | None:
    """For a hint when an entry isn't recognised: a@example.com or mailto:a@example.com gives example.com.

    VirusTotal can't look up an email address, but it can look up the domain it belongs to.
    """
    value = refang(text)
    if value[:7].lower() == "mailto:":
        value = value[7:].removeprefix("//").partition("?")[0]
    elif not _is_email_address(value):
        return None
    local, _, domain = value.rpartition("@")
    return normalize_domain(domain) if _EMAIL_LOCAL_RE.match(local) else None


def looks_like_file_name(text: str) -> bool:
    """For a hint when an entry isn't recognised: "invoice.pdf" was probably meant as a file."""
    return bool(_FILE_NAME_RE.match(text.strip()))


def unrecognised_hint(text: str, file_advice: str) -> str:
    """What an entry that isn't a hash, URL, domain or IP was probably meant as, or "".

    `file_advice` says how to scan a file in the CLI or GUI, for entries like invoice.pdf.
    """
    if domain := email_domain(text):
        return f"VirusTotal can't check email addresses; to check the domain, use {domain}"
    return file_advice if looks_like_file_name(text) else ""


def _is_email_address(value: str) -> bool:
    """Tell a@example.com (no lookup possible) from user:pw@example.com/x (a URL with a login).

    Only asked of text without a scheme, where "http://" in front would turn an email address
    into a login. An email address has no password, path or port, so any of those means a URL;
    so does an "@" after the host (example.com/@user).
    """
    host_part = _HOST_PART_RE.match(value)[0]
    if "@" not in host_part:
        return False
    if value[:7].lower() == "mailto:":
        return True
    userinfo, _, host = host_part.rpartition("@")
    has_password, has_port, has_path = ":" in userinfo, _PORT_RE.search(host), len(value) > len(host_part)
    return not (has_password or has_port or has_path)


def normalize_url(text: str) -> str | None:
    """One spelling per URL, so HTTP://Example.com and http://example.com/ are one lookup."""
    value = refang(text)
    if "://" not in value:
        if _is_email_address(value):
            return None
        value = "http://" + value  # what VirusTotal itself assumes for a URL without a scheme
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    if (host := normalize_domain(parts.hostname)) is None:
        if (ip := normalize_ip(parts.hostname)) is None:
            return None
        host = f"[{ip}]" if ":" in ip else ip
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = f"{userinfo}@{host}" if userinfo else host
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, parts.fragment))


_NORMALIZERS = {
    ScanTargetKind.HASH: normalize_hash,
    ScanTargetKind.URL: normalize_url,
    ScanTargetKind.DOMAIN: normalize_domain,
    ScanTargetKind.IP: normalize_ip,
}


def normalize(kind: ScanTargetKind, text: str) -> str | None:
    """Canonical form of a lookup value, or None if it isn't valid for that kind."""
    return _NORMALIZERS[kind](text)


def unique(targets: Iterable[ScanTarget]) -> list[ScanTarget]:
    """Drop repeats, comparing hashes/URLs/domains/IPs in canonical form."""
    seen: set[tuple[ScanTargetKind, str]] = set()
    kept = []
    for target in targets:
        if target.kind in _NORMALIZERS:
            key = normalize(target.kind, target.value) or target.value.strip()
        else:  # files and folders: one entry however the path is spelled (a.bin, .\A.BIN)
            key = os.path.normcase(os.path.abspath(target.value))
        if (target.kind, key) not in seen:
            seen.add((target.kind, key))
            kept.append(target)
    return kept


def detect(text: str) -> ScanTarget | None:
    """Guess what a pasted line is. Bare host names are domains; anything with a path is a URL."""
    text = text.strip()
    if not text:
        return None
    if value := normalize_hash(text):
        return ScanTarget(ScanTargetKind.HASH, value)
    if value := normalize_ip(text):
        return ScanTarget(ScanTargetKind.IP, value)
    candidate = refang(text)
    if "://" not in candidate and "/" not in candidate and (value := normalize_domain(candidate)):
        return ScanTarget(ScanTargetKind.DOMAIN, value)
    if value := normalize_url(candidate):
        return ScanTarget(ScanTargetKind.URL, value)
    return None


# A comment: # at the start of a line, or after a space ("evil.com  # seen in May"). Not a URL's
# own #fragment, which never follows a space.
_COMMENT_RE = re.compile(r"(?:^|\s)#.*")


def indicator_lines(text: str) -> list[str]:
    """Split a pasted block or list file into entries, skipping blank lines and # comments."""
    return [s for line in text.splitlines() if (s := _COMMENT_RE.sub("", line, count=1).strip())]
