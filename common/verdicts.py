"""How VirusTotal's engine counts become a verdict, and the reason given for it.

What a count means depends on what was checked and how many engines looked at it:

- Files and hashes are judged by antivirus engines, which rarely flag a whole file by mistake.
  One detection is worth a look; 10% of the engines (at least 5) is a confident call.
- URLs, domains and IPs are judged mostly by blocklists, and well-known sites (public DNS
  resolvers, big CDNs) routinely sit on one of them. A lone listing is treated as noise, two
  are worth a look, and 5% of the engines (at least 5) is a confident call.
- "Suspicious" flags are weaker than "malicious" ones: it takes 3 of them to make an item
  Suspicious, whatever its kind.

Bars are a share of the engines that answered, so they stay fair as VirusTotal adds or drops
engines, or when only some engines analysed a fresh upload.

VirusTotal's community reputation is deliberately left out: it swings with user votes
(python.org scored -21 when this was written), so it isn't a reliable signal either way.
"""

import math
from dataclasses import dataclass
from typing import NamedTuple

from .models import ScanTargetKind, Stats, ThreatLevel

SUSPICIOUS_FLAGS_NEEDED = 3


@dataclass(frozen=True)
class Rule:
    noun: str  # used in reasons: "the bar for <noun> is ..."
    suspicious_at: int  # malicious flags that make an item Suspicious
    malicious_share: float  # share of engines that makes it Malicious...
    malicious_floor: int  # ...but never fewer than this many

    def malicious_at(self, engines: int) -> int:
        return max(self.malicious_floor, math.ceil(self.malicious_share * engines))


FILE_RULE = Rule("files", suspicious_at=1, malicious_share=0.10, malicious_floor=5)
NETWORK_RULE = Rule("URLs, domains and IPs", suspicious_at=2, malicious_share=0.05, malicious_floor=5)
RULES = {
    ScanTargetKind.FILE: FILE_RULE,
    ScanTargetKind.HASH: FILE_RULE,
    ScanTargetKind.URL: NETWORK_RULE,
    ScanTargetKind.DOMAIN: NETWORK_RULE,
    ScanTargetKind.IP: NETWORK_RULE,
}


class Verdict(NamedTuple):
    level: ThreatLevel
    reason: str


def judge(kind: ScanTargetKind, stats: Stats) -> Verdict:
    rule = RULES.get(kind, FILE_RULE)
    engines = sum(stats)
    flagged, suspicious = stats.malicious, stats.suspicious
    malicious_at = rule.malicious_at(engines)
    out_of = f"{flagged} of {engines} engines flag{'s' if flagged == 1 else ''} it as malicious"

    if flagged >= malicious_at:
        return Verdict(ThreatLevel.MALICIOUS, f"{out_of}; the bar for {rule.noun} is {malicious_at}")
    if flagged >= rule.suspicious_at:
        return Verdict(ThreatLevel.SUSPICIOUS, f"{out_of}; {malicious_at} would make it Malicious")
    if suspicious >= SUSPICIOUS_FLAGS_NEEDED:
        return Verdict(ThreatLevel.SUSPICIOUS, f"{suspicious} engines call it suspicious")
    if flagged:  # below the bar: a single blocklist entry on a URL, domain or IP
        return Verdict(ThreatLevel.CLEAN, f"Only {out_of}; one listing alone is common for well-known sites")
    if suspicious:
        return Verdict(
            ThreatLevel.CLEAN,
            f"No engine flags it as malicious; {suspicious} call{'s' if suspicious == 1 else ''} it suspicious",
        )
    if engines == 0:
        return Verdict(ThreatLevel.CLEAN, "No engine has reported on it yet")
    return Verdict(ThreatLevel.CLEAN, f"None of {engines} engines flag it")
