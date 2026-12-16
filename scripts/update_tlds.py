"""Refresh common/data/tlds.txt, IANA's list of top-level domains.

    python scripts/update_tlds.py                # download the current list
    python scripts/update_tlds.py --from FILE    # use a copy already downloaded
"""

import re
import sys
from pathlib import Path
lazy import argparse
lazy import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

lazy from common.tlds import parse_tlds

IANA_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
OUTPUT = ROOT / "common" / "data" / "tlds.txt"
_NAME = re.compile(r"^[A-Z0-9-]{2,63}$")  # letters, or XN--... for international names


def check(text: str) -> None:
    """ValueError unless the text is IANA's list: never replace a good list with junk."""
    lines = text.splitlines()
    if not lines or not lines[0].startswith("# Version"):
        raise ValueError("doesn't start with IANA's '# Version' line")
    names = [line.strip() for line in lines[1:] if line.strip()]
    bad = [name for name in names if not _NAME.prefixmatch(name)]
    if bad:
        raise ValueError(f"unexpected entries: {bad[:5]}")
    parse_tlds(text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--from", dest="source", metavar="FILE", help="Read the list from a file instead of IANA")
    args = parser.parse_args()
    try:
        if args.source:
            text = Path(args.source).read_text(encoding="ascii")
        else:
            with urllib.request.urlopen(IANA_URL, timeout=30) as response:
                text = response.read().decode("ascii")
        check(text)
    except (OSError, ValueError) as exc:  # URLError is an OSError; UnicodeDecodeError a ValueError
        sys.exit(f"Not updating {OUTPUT.name}: {exc}")
    OUTPUT.write_text(text, encoding="ascii", newline="\n")
    print(f"{OUTPUT.relative_to(ROOT)}: {text.splitlines()[0].removeprefix('# ')}")


if __name__ == "__main__":
    main()
