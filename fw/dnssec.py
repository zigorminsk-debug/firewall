"""DNS Security: DGA, DNS-tunnel and newly-registered-domain (NRD) checks.

Pure functions used by the DNS content filter (fw/content.py) before a
query is forwarded upstream:

- DGA: registrable label that looks machine-generated (length, Shannon
  entropy, vowel/digit ratio);
- tunnel: over-long labels / names, too many labels, several
  high-entropy sublabels (classic data-exfiltration patterns);
- NRD: domain present in an optional plain-text feed (one domain per
  line, `#` comments) fetched from a configurable URL — empty URL
  disables the check (no feed bundled: freshness comes from the feed).

All checks return `None` (clean) or a human-readable reason string.
"""
from __future__ import annotations

import math
import threading
import time
import urllib.request
from typing import Callable, Optional

# two-part public suffixes worth treating as part of the registrable name
_2ND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "or.jp", "ne.jp", "com.br", "com.tr", "com.cn", "com.ua",
    "co.kr", "com.hk", "com.sg", "co.in", "com.mx", "com.ar",
}


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character of `s` (lowercase)."""
    if not s:
        return 0.0
    s = s.lower()
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def registrable_label(qname: str) -> str:
    """Best-effort SLD: label before the (possibly two-part) TLD."""
    labels = [l for l in qname.lower().strip(".").split(".") if l]
    if len(labels) < 2:
        return labels[0] if labels else ""
    if len(labels) >= 3 and ".".join(labels[-2:]) in _2ND_LEVEL_TLDS:
        return labels[-3]
    return labels[-2]


def vowel_ratio(s: str) -> float:
    letters = [c for c in s.lower() if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if c in "aeiouy") / len(letters)


def digit_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for c in s if c.isdigit()) / len(s)


def check_dga(qname: str) -> Optional[str]:
    """Flag machine-generated-looking registrable labels."""
    label = registrable_label(qname)
    if len(label) < 8:
        return None
    ent = shannon_entropy(label)
    vr = vowel_ratio(label)
    dr = digit_ratio(label)
    # random-looking: high entropy + almost no vowels, or many digits mixed
    if ent >= 3.5 and vr < 0.22:
        return f"DGA: похоже на сгенерированное имя (энтропия {ent:.1f}, гласные {vr:.0%})"
    if ent >= 3.2 and dr >= 0.30:
        return f"DGA: смешанные буквы/цифры (энтропия {ent:.1f}, цифры {dr:.0%})"
    return None


def check_tunnel(qname: str, qtype: int = 1) -> Optional[str]:
    """Flag DNS-tunnelling patterns in the query name."""
    name = qname.lower().strip(".")
    labels = [l for l in name.split(".") if l]
    if not labels:
        return None
    if any(len(l) > 55 for l in labels):
        return "TUNNEL: метка длиннее 55 символов"
    if len(name) > 150:
        return "TUNNEL: имя длиннее 150 символов"
    if len(labels) > 8:
        return f"TUNNEL: слишком много меток ({len(labels)})"
    # two or more long high-entropy sublabels = base64/hex payload chunks
    sus = [l for l in labels[:-1]
           if len(l) >= 20 and shannon_entropy(l) >= 3.5]
    if len(sus) >= 2:
        return "TUNNEL: поддомены с высокой энтропией"
    # TXT queries with long names are the classic tunnel channel
    if qtype == 16 and len(name) > 60:
        return "TUNNEL: длинное имя при TXT-запросе"
    return None


class NrdCache:
    """Set of freshly-registered domains loaded from a text feed."""

    REFRESH_SEC = 6 * 3600

    def __init__(self, fetcher: Optional[Callable[[str], str]] = None) -> None:
        self._fetch = fetcher or self._default_fetch
        self._domains: set[str] = set()
        self._loaded_url: str = ""
        self._loaded_at: float = 0.0
        self._lock = threading.Lock()
        self.last_error: str = ""
        self.count = 0

    @staticmethod
    def _default_fetch(url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "FWGate/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read().decode("utf-8", errors="replace")

    def refresh(self, url: str, force: bool = False) -> bool:
        """(Re)load the feed; empty url clears the cache."""
        url = (url or "").strip()
        if not url:
            with self._lock:
                self._domains = set()
                self._loaded_url = ""
                self.count = 0
            return True
        with self._lock:
            if (not force and url == self._loaded_url
                    and time.time() - self._loaded_at < self.REFRESH_SEC
                    and self._domains):
                return True
        try:
            text = self._fetch(url)
            doms = set()
            for line in text.splitlines():
                line = line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                # feed lines may be "domain" or "domain,confidence"
                dom = line.split(",")[0].split()[0].strip(".")
                if "." in dom and " " not in dom:
                    doms.add(dom)
            with self._lock:
                self._domains = doms
                self._loaded_url = url
                self._loaded_at = time.time()
                self.count = len(doms)
                self.last_error = ""
            return True
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            return False

    def check(self, qname: str) -> Optional[str]:
        """Reason if qname's registrable domain is in the feed."""
        with self._lock:
            doms = self._domains
            url = self._loaded_url
        if not url or not doms:
            return None
        name = qname.lower().strip(".")
        labels = [l for l in name.split(".") if l]
        if len(labels) < 2:
            return None
        if len(labels) >= 3 and ".".join(labels[-2:]) in _2ND_LEVEL_TLDS:
            reg = ".".join(labels[-3:])
        else:
            reg = ".".join(labels[-2:])
        if reg in doms:
            return f"NRD: недавно зарегистрированный домен ({reg})"
        return None
