"""Top-level domains IANA lists, so "invoice.pdf" isn't taken for a domain.

The list is data/tlds.txt, IANA's file exactly as published; scripts/update_tlds.py
refreshes it. It's read through importlib.resources, which finds it both in the source
tree and in a PyInstaller build (given --add-data "common/data:common/data").
"""

from importlib import resources
from importlib.resources.abc import Traversable

_MIN_ENTRIES = 1000  # IANA lists ~1,400; far fewer means a damaged file
# Not in IANA's root zone, but common in threat intel: Tor (RFC 7686) and Namecoin addresses.
_ALTERNATIVE_ROOTS = frozenset({"onion", "bit"})


def parse_tlds(text: str) -> frozenset[str]:
    """IANA's format: a "# Version ..." line, then one upper-case name per line."""
    names = frozenset(line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith("#"))
    if len(names) < _MIN_ENTRIES or "com" not in names:
        raise ValueError(f"only {len(names)} top-level domains, expected over {_MIN_ENTRIES}")
    return names


def load_tlds(source: Traversable | None = None) -> frozenset[str]:
    """Fail loudly: with no list, every domain would quietly be rejected as unrecognised."""
    source = source or resources.files(__package__) / "data" / "tlds.txt"
    try:
        return parse_tlds(source.read_text(encoding="ascii")) | _ALTERNATIVE_ROOTS
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"VirusProbe's list of top-level domains ({source}) is missing or damaged: {exc}. "
            'A PyInstaller build needs --add-data "common/data:common/data".'
        ) from exc


TLDS: frozenset[str] = load_tlds()
