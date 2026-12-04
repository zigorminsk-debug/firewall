"""GeoIP country lists: allow (WL) or block (BL) whole countries.

Downloads per-country CIDR zone files and feeds them into nftables sets
(`geoip4` / `geoip6`). Two modes:
  - "block": traffic from/to selected countries is dropped (BL);
  - "allow": only traffic from/to selected countries passes (WL).

Sources:
  - "github": ipverse/country-ip-blocks via api.github.com (raw Accept)
    — works from any host, no third-party dependency besides GitHub;
  - "ipdeny": www.ipdeny.com aggregated zone files.

Files are cached under DATA_DIR/geoip/{cc}.{v4,v6}.txt and only re-downloaded
on explicit "update". nft elements are collapsed (overlaps merged).
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from . import config

_CC_RE = re.compile(r"^[a-z]{2}$")

GITHUB_V4 = ("https://api.github.com/repos/ipverse/country-ip-blocks/"
             "contents/country/{cc}/ipv4-aggregated.txt")
GITHUB_V6 = ("https://api.github.com/repos/ipverse/country-ip-blocks/"
             "contents/country/{cc}/ipv6-aggregated.txt")
IPDENY_V4 = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"
IPDENY_V6 = "https://www.ipdeny.com/ipv6/ipaddresses/blocks/{cc}.zone"

# ISO 3166-1 subset with Russian names (for the GUI picker)
COUNTRIES: dict[str, str] = {
    "ad": "Андорра", "ae": "ОАЭ", "af": "Афганистан", "al": "Албания",
    "am": "Армения", "ao": "Ангола", "ar": "Аргентина", "at": "Австрия",
    "au": "Австралия", "az": "Азербайджан", "ba": "Босния и Герцеговина",
    "bd": "Бангладеш", "be": "Бельгия", "bg": "Болгария", "bh": "Бахрейн",
    "bj": "Бенин", "bo": "Боливия", "br": "Бразилия", "bn": "Бруней",
    "by": "Беларусь", "ca": "Канада", "cd": "ДР Конго", "cf": "ЦАР",
    "cg": "Конго", "ch": "Швейцария", "ci": "Кот-д'Ивуар", "cl": "Чили",
    "cm": "Камерун", "cn": "Китай", "co": "Колумбия", "cr": "Коста-Рика",
    "cu": "Куба", "cy": "Кипр", "cz": "Чехия", "de": "Германия",
    "dk": "Дания", "do": "Доминикана", "dz": "Алжир", "ec": "Эквадор",
    "ee": "Эстония", "eg": "Египет", "es": "Испания", "et": "Эфиопия",
    "fi": "Финляндия", "fr": "Франция", "ga": "Габон", "gb": "Великобритания",
    "ge": "Грузия", "gh": "Гана", "gr": "Греция", "gt": "Гватемала",
    "hk": "Гонконг", "hn": "Гондурас", "hr": "Хорватия", "hu": "Венгрия",
    "id": "Индонезия", "ie": "Ирландия", "il": "Израиль", "in": "Индия",
    "iq": "Ирак", "ir": "Иран", "is": "Исландия", "it": "Италия",
    "jm": "Ямайка", "jo": "Иордания", "jp": "Япония", "ke": "Кения",
    "kg": "Кыргызстан", "kh": "Камбоджа", "kr": "Республика Корея",
    "kz": "Казахстан", "la": "Лаос", "lb": "Ливан", "lk": "Шри-Ланка",
    "lt": "Литва", "lu": "Люксембург", "lv": "Латвия", "ly": "Ливия",
    "ma": "Марокко", "md": "Молдова", "me": "Черногория", "mg": "Мадагаскар",
    "mk": "Северная Македония", "mm": "Мьянма", "mn": "Монголия",
    "mt": "Мальта", "mx": "Мексика", "my": "Малайзия", "ng": "Нигерия",
    "ni": "Никарагуа", "nl": "Нидерланды", "no": "Норвегия", "np": "Непал",
    "nz": "Новая Зеландия", "om": "Оман", "pa": "Панама", "pe": "Перу",
    "ph": "Филиппины", "pk": "Пакистан", "pl": "Польша", "pt": "Португалия",
    "py": "Парагвай", "qa": "Катар", "ro": "Румыния", "rs": "Сербия",
    "ru": "Россия", "sa": "Саудовская Аравия", "se": "Швеция",
    "sg": "Сингапур", "si": "Словения", "sk": "Словакия", "sv": "Сальвадор",
    "sy": "Сирия", "th": "Таиланд", "tj": "Таджикистан", "tn": "Тунис",
    "tr": "Турция", "tw": "Тайвань", "tz": "Танзания", "ua": "Украина",
    "us": "США", "uy": "Уругвай", "uz": "Узбекистан", "ve": "Венесуэла",
    "vn": "Вьетнам", "ye": "Йемен", "za": "ЮАР", "zw": "Зимбабве",
}


def fetch_url(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={
        "User-Agent": "FWGate/geoip",
        "Accept": "application/vnd.github.raw" if "api.github.com" in url
        else "*/*",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def parse_zone(text: bytes) -> list[str]:
    """Parse a zone file -> collapsed sorted list of CIDR strings."""
    nets = []
    for line in text.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if "/" not in line:  # bare IP -> /32
                line += "/32" if "." in line else "/128"
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            continue
    collapsed = ipaddress.collapse_addresses(nets)
    return [str(n) for n in collapsed]


class GeoIpManager:
    def __init__(self, store, fetcher: Optional[Callable[[str], bytes]] = None) -> None:
        self.store = store
        self._fetch = fetcher or fetch_url
        self._lock = threading.Lock()
        self.last_error = ""
        self.dir = config.DATA_DIR / "geoip"

    # ---------- config ----------
    def cfg(self) -> dict:
        return self.store.get_setting("geoip") or {}

    def _save_cfg(self, patch: dict) -> dict:
        cur = self.cfg()
        cur.update(patch)
        self.store.set_setting("geoip", cur)
        return cur

    def _zone_path(self, cc: str, v6: bool) -> Path:
        return self.dir / f"{cc}.{'v6' if v6 else 'v4'}.txt"

    # ---------- download ----------
    def update(self, countries: Optional[list[str]] = None) -> dict:
        """(Re)download zone files for the given (or configured) countries."""
        cfg = self.cfg()
        countries = [c.lower() for c in (countries if countries is not None
                                         else cfg.get("countries") or [])]
        bad = [c for c in countries if not _CC_RE.match(c)]
        if bad:
            return {"ok": False, "error": "некорректный код страны: " + ", ".join(bad)}
        source = cfg.get("source") or "github"
        self.dir.mkdir(parents=True, exist_ok=True)
        downloaded, errors = [], []
        with self._lock:
            for cc in countries:
                families = [False] + ([True] if cfg.get("v6", True) else [])
                for is_v6 in families:
                    tmpl = (GITHUB_V6 if is_v6 else GITHUB_V4) if source == "github" \
                        else (IPDENY_V6 if is_v6 else IPDENY_V4)
                    url = tmpl.format(cc=cc)
                    try:
                        raw = self._fetch(url)
                        cidrs = parse_zone(raw)
                        if not cidrs:
                            raise ValueError("пустой файл")
                        self._zone_path(cc, is_v6).write_text("\n".join(cidrs) + "\n")
                        downloaded.append({"cc": cc, "v6": is_v6,
                                           "ranges": len(cidrs)})
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"{cc}{'-v6' if is_v6 else ''}: {exc}")
        self.last_error = "; ".join(errors)[:300]
        if not errors:
            self._save_cfg({"countries": sorted(set(countries)),
                            "last_update": int(time.time())})
            if countries:
                self.store.event("system",
                                 f"GeoIP: обновлены диапазоны {', '.join(sorted(set(countries)))}")
        return {"ok": not errors, "downloaded": downloaded,
                "error": self.last_error}

    # ---------- data for nft ----------
    def _load_file(self, path: Path) -> list[str]:
        if not path.is_file():
            return []
        out = []
        for line in path.read_text().splitlines():
            line = line.strip()
            if line:
                out.append(line)
        return out

    def elements(self) -> dict:
        """{'v4': [...], 'v6': [...]} for the currently selected countries."""
        cfg = self.cfg()
        v4: list[str] = []
        v6: list[str] = []
        for cc in cfg.get("countries") or []:
            if not _CC_RE.match(str(cc)):
                continue
            v4.extend(self._load_file(self._zone_path(cc, False)))
            if cfg.get("v6", True):
                v6.extend(self._load_file(self._zone_path(cc, True)))
        return {"v4": sorted(set(v4)), "v6": sorted(set(v6))}

    def status(self) -> dict:
        cfg = self.cfg()
        els = self.elements()
        per_country = []
        for cc in sorted(cfg.get("countries") or []):
            if not _CC_RE.match(str(cc)):
                continue
            n4 = len(self._load_file(self._zone_path(cc, False)))
            n6 = len(self._load_file(self._zone_path(cc, True)))
            per_country.append({"cc": cc, "name": COUNTRIES.get(cc, cc.upper()),
                                "v4": n4, "v6": n6,
                                "ok": bool(n4 or n6)})
        return {
            "enabled": bool(cfg.get("enabled")),
            "mode": cfg.get("mode") or "block",
            "countries": cfg.get("countries") or [],
            "v6": bool(cfg.get("v6", True)),
            "source": cfg.get("source") or "github",
            "last_update": cfg.get("last_update") or 0,
            "ranges_v4": len(els["v4"]),
            "ranges_v6": len(els["v6"]),
            "per_country": per_country,
            "catalog": COUNTRIES,
            "last_error": self.last_error,
        }
