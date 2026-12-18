"""How VirusTotal's engine counts become a verdict, and the reason given for it.

Antivirus engines rarely flag a file by mistake, but blocklists often list well-known sites, so a
URL, domain, or IP needs two flags to be Suspicious where a file needs one. Malicious takes a share
of the engines that answered (at least 5). Community reputation is left out: it swings with votes.
"""

from dataclasses import dataclass
from typing import NamedTuple
lazy import math

from .models import ScanTargetKind
lazy from .models import Stats, ThreatLevel

SUSPICIOUS_FLAGS_NEEDED = 3


@dataclass(frozen=True, slots=True)
class Rule:
    noun: str  # used in reasons: "the bar for <noun> is ..."
    suspicious_at: int  # malicious flags that make an item Suspicious
    malicious_share: float  # share of engines that makes it Malicious...
    malicious_floor: int  # ...but never fewer than this many

    def malicious_at(self, engines: int) -> int:
        return max(self.malicious_floor, math.ceil(self.malicious_share * engines))


FILE_RULE = Rule("files", suspicious_at=1, malicious_share=0.10, malicious_floor=5)
NETWORK_RULE = Rule("URLs, domains, and IPs", suspicious_at=2, malicious_share=0.05, malicious_floor=5)
RULES = frozendict({
    ScanTargetKind.FILE: FILE_RULE,
    ScanTargetKind.HASH: FILE_RULE,
    ScanTargetKind.URL: NETWORK_RULE,
    ScanTargetKind.DOMAIN: NETWORK_RULE,
    ScanTargetKind.IP: NETWORK_RULE,
})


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
    if flagged:  # below the bar: a single blocklist entry on a URL, domain, or IP
        return Verdict(ThreatLevel.CLEAN, f"Only {out_of}; one listing alone is common for well-known sites")
    if suspicious:
        return Verdict(
            ThreatLevel.CLEAN,
            f"No engine flags it as malicious; {suspicious} call{'s' if suspicious == 1 else ''} it suspicious",
        )
    if engines == 0:
        return Verdict(ThreatLevel.CLEAN, "No engine has reported on it yet")
    return Verdict(ThreatLevel.CLEAN, f"None of {engines} engines flag it")
