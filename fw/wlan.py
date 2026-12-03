"""WLAN access points — multiple APs via hostapd (many adapters, many SSIDs).

Live mode: writes /etc/hostapd/fwgate-<id>.conf and manages hostapd
processes. Sim mode: generates configs under data/hostapd/ for inspection.
Enabled AP interfaces are automatically joined to the selected firewall
zone (default: lan) so policies apply to Wi-Fi clients.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from typing import Callable, Optional

from . import config
from .store import Store


def wlan_available() -> bool:
    return (shutil.which("hostapd") is not None and shutil.which("iw") is not None
            and os.geteuid() == 0)


class WlanManager:
    def __init__(self, store: Store, on_change: Optional[Callable[[], None]] = None) -> None:
        self.store = store
        self.on_change = on_change
        self.mode = "live" if wlan_available() else "sim"
        self.last_error = ""

    # ---------- settings ----------
    def _cfg(self) -> dict:
        return self.store.get_setting("wlan") or {"aps": []}

    def _save(self, cfg: dict) -> None:
        self.store.set_setting("wlan", cfg)

    @staticmethod
    def validate(ap: dict) -> None:
        iface = str(ap.get("iface", "")).strip()
        ssid = str(ap.get("ssid", "")).strip()
        pwd = str(ap.get("pass", ""))
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", iface):
            raise ValueError("Имя интерфейса: 1–15 симв., латиница/цифры/_.:-")
        if not (1 <= len(ssid) <= 32):
            raise ValueError("SSID: 1–32 символов")
        if pwd and not (8 <= len(pwd) <= 63):
            raise ValueError("Пароль WPA: 8–63 символов (пусто = открытая сеть)")
        ch = int(ap.get("channel", 6))
        if not (1 <= ch <= 196):
            raise ValueError("Канал: 1–196")

    def _next_id(self, cfg: dict) -> int:
        return max((a["id"] for a in cfg["aps"]), default=0) + 1

    # ---------- zone membership ----------
    def _zone_add(self, iface: str, zone: str) -> None:
        zones = self.store.get_setting("zones") or {}
        lst = list(zones.get(zone, []) or [])
        if iface not in lst:
            lst.append(iface)
            zones[zone] = lst
            self.store.set_setting("zones", zones)

    def _zone_del(self, iface: str) -> None:
        zones = self.store.get_setting("zones") or {}
        changed = False
        for z, lst in list(zones.items()):
            if iface in lst:
                zones[z] = [x for x in lst if x != iface]
                changed = True
        if changed:
            self.store.set_setting("zones", zones)

    # ---------- CRUD ----------
    def list_aps(self) -> list[dict]:
        return list(self._cfg()["aps"])

    def add_ap(self, data: dict) -> dict:
        self.validate(data)
        cfg = self._cfg()
        iface = data["iface"].strip()
        if any(a["iface"] == iface for a in cfg["aps"]):
            raise ValueError(f"Интерфейс {iface} уже используется другим AP")
        ap = {
            "id": self._next_id(cfg),
            "iface": iface,
            "ssid": data["ssid"].strip(),
            "pass": str(data.get("pass", "")),
            "channel": int(data.get("channel", 6)),
            "band": "a" if int(data.get("channel", 6)) > 14 else "g",
            "zone": data.get("zone") or "lan",
            "country": str(data.get("country", "")).upper()[:2],
            "enabled": 1 if data.get("enabled", True) else 0,
        }
        cfg["aps"].append(ap)
        self._save(cfg)
        if ap["enabled"]:
            self._zone_add(ap["iface"], ap["zone"])
        self.store.event("wlan", f"AP created: {ap['ssid']} on {ap['iface']} (ch {ap['channel']})")
        if self.on_change:
            self.on_change()
        return ap

    def update_ap(self, ap_id: int, data: dict) -> dict:
        cfg = self._cfg()
        ap = next((a for a in cfg["aps"] if a["id"] == ap_id), None)
        if ap is None:
            raise ValueError("AP не найден")
        merged = {**ap, **{k: v for k, v in data.items() if k in ap}}
        self.validate(merged)
        new_iface = merged["iface"].strip()
        if any(a["iface"] == new_iface and a["id"] != ap_id for a in cfg["aps"]):
            raise ValueError(f"Интерфейс {new_iface} уже используется другим AP")
        old_iface, old_zone = ap["iface"], ap["zone"]
        if old_iface != new_iface or old_zone != merged["zone"]:
            self._zone_del(old_iface)
        ap.update(merged)
        ap["iface"] = new_iface
        ap["band"] = "a" if int(ap["channel"]) > 14 else "g"
        self._save(cfg)
        if ap["enabled"]:
            self._zone_add(ap["iface"], ap["zone"])
        self.store.event("wlan", f"AP updated: {ap['ssid']} ({ap['iface']})")
        if self.on_change:
            self.on_change()
        return ap

    def set_enabled(self, ap_id: int, enabled: bool) -> dict:
        cfg = self._cfg()
        ap = next((a for a in cfg["aps"] if a["id"] == ap_id), None)
        if ap is None:
            raise ValueError("AP не найден")
        ap["enabled"] = 1 if enabled else 0
        self._save(cfg)
        if enabled:
            self._zone_add(ap["iface"], ap["zone"])
        else:
            self._zone_del(ap["iface"])
            self._stop_ap(ap)
        self.store.event("wlan", f"AP {'enabled' if enabled else 'disabled'}: {ap['ssid']}")
        if self.on_change:
            self.on_change()
        return ap

    def remove_ap(self, ap_id: int) -> None:
        cfg = self._cfg()
        ap = next((a for a in cfg["aps"] if a["id"] == ap_id), None)
        if ap is None:
            raise ValueError("AP не найден")
        self._stop_ap(ap)
        self._zone_del(ap["iface"])
        cfg["aps"] = [a for a in cfg["aps"] if a["id"] != ap_id]
        self._save(cfg)
        self.store.event("wlan", f"AP removed: {ap['ssid']} ({ap['iface']})")
        if self.on_change:
            self.on_change()

    # ---------- hostapd ----------
    @staticmethod
    def conf_for(ap: dict) -> str:
        hw = "a" if ap["band"] == "a" else "g"
        lines = [
            f"# Generated by FWGate — AP id={ap['id']}",
            f"interface={ap['iface']}",
            "driver=nl80211",
            f"ssid={ap['ssid']}",
            f"hw_mode={hw}",
            f"channel={ap['channel']}",
            "wmm_enabled=1",
            "auth_algs=1",
            "ieee80211n=1",
        ]
        if ap.get("country"):
            lines.append(f"country_code={ap['country']}")
            lines.append("ieee80211d=1")
        if ap.get("pass"):
            lines += [
                "wpa=2",
                f"wpa_passphrase={ap['pass']}",
                "wpa_key_mgmt=WPA-PSK",
                "rsn_pairwise=CCMP",
                "wpa_group_rekey=86400",
            ]
        else:
            lines.append("wpa=0")
        return "\n".join(lines) + "\n"

    def _conf_path(self, ap: dict):
        if self.mode == "live":
            config.HOSTAPD_DIR.mkdir(parents=True, exist_ok=True)
            return config.HOSTAPD_DIR / f"fwgate-{ap['id']}.conf"
        d = config.DATA_DIR / "hostapd"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"fwgate-{ap['id']}.conf"

    def _pidfile(self, ap: dict):
        return (pathlib_run_dir() if self.mode == "live" else config.DATA_DIR) / \
               f"fwgate-hostapd-{ap['id']}.pid"

    def _start_ap(self, ap: dict) -> tuple[bool, str]:
        path = self._conf_path(ap)
        path.write_text(self.conf_for(ap))
        try:
            path.chmod(0o600)
        except OSError:
            pass
        if self.mode == "sim":
            return True, f"sim: config written to {path}"
        pidfile = self._pidfile(ap)
        self._stop_ap(ap)
        try:
            res = subprocess.run(
                ["hostapd", "-B", "-P", str(pidfile), str(path)],
                capture_output=True, text=True, timeout=15)
            if res.returncode != 0:
                self.last_error = res.stderr.strip()
                self.store.event("wlan", f"hostapd start failed ({ap['ssid']}): {self.last_error}")
                return False, self.last_error
            return True, "started"
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            return False, str(e)

    def _stop_ap(self, ap: dict) -> None:
        pidfile = self._pidfile(ap)
        try:
            if pidfile.exists():
                pid = int(pidfile.read_text().strip() or 0)
                if pid > 0:
                    os.kill(pid, 15)
                    time.sleep(0.2)
                pidfile.unlink(missing_ok=True)
        except (OSError, ValueError, ProcessLookupError):
            pass
        if self.mode == "live":
            # fallback: kill by config path
            try:
                subprocess.run(["pkill", "-f", f"fwgate-{ap['id']}.conf"],
                               capture_output=True, timeout=5)
            except Exception:  # noqa: BLE001
                pass

    def apply(self) -> tuple[bool, str]:
        """(Re)start all enabled APs, stop disabled ones."""
        errors = []
        started = 0
        for ap in self.list_aps():
            if ap["enabled"]:
                ok, msg = self._start_ap(ap)
                if ok:
                    started += 1
                else:
                    errors.append(f"{ap['ssid']}: {msg}")
            else:
                self._stop_ap(ap)
        if errors:
            self.last_error = "; ".join(errors)
            return False, self.last_error
        self.store.event("wlan", f"APs applied ({started} started, {self.mode})")
        return True, f"{self.mode}: {started} APs"

    def status(self) -> dict:
        aps = []
        for ap in self.list_aps():
            running = False
            clients = None
            pidfile = self._pidfile(ap)
            if self.mode == "live":
                if pidfile.exists():
                    try:
                        pid = int(pidfile.read_text().strip() or 0)
                        os.kill(pid, 0)
                        running = True
                    except (OSError, ValueError, ProcessLookupError):
                        running = False
                if running and shutil.which("iw"):
                    try:
                        res = subprocess.run(["iw", "dev", ap["iface"], "station", "dump"],
                                             capture_output=True, text=True, timeout=5)
                        clients = len(re.findall(r"^Station ", res.stdout, re.M))
                    except Exception:  # noqa: BLE001
                        clients = None
            else:
                running = bool(ap["enabled"])  # sim: show intent
            aps.append({**ap, "running": running, "clients": clients,
                        "pass_set": bool(ap.get("pass"))})
        return {"mode": self.mode, "aps": aps,
                "hostapd": shutil.which("hostapd") is not None,
                "last_error": self.last_error}


def pathlib_run_dir():
    import pathlib
    return pathlib.Path("/run")
