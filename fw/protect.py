"""Brute-force protection: log watching, auto white/blacklists, auto-ban."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import threading
import time
from typing import Callable, Optional

from .store import Store

# Patterns that indicate a brute-force attempt in system logs.
LOG_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"authentication failure; logname=\S+ uid=\d+ user=\S+ rhost=(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"IP=\{?(\d+\.\d+\.\d+\.\d+)\}? .* failed (?:login|password|authentication)"),
    re.compile(r"(\d+\.\d+\.\d+\.\d+).*(401|403|429).*(POST|GET|login|auth)"),
    re.compile(r"Brute-force|Ban|block(?:ed)? .*?(\d+\.\d+\.\d+\.\d+)"),
]

LOG_FILES = ["/var/log/auth.log", "/var/log/secure", "/var/log/nginx/access.log",
             "/var/log/vsftpd.log", "/var/log/mail.log"]


def is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


class ProtectManager:
    """Tracks failures per IP; bans on threshold; maintains white/black lists."""

    def __init__(self, store: Store, on_ban: Optional[Callable[[str], None]] = None,
                 on_unban: Optional[Callable[[str], None]] = None) -> None:
        self.store = store
        self.on_ban = on_ban
        self.on_unban = on_unban
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._watched: dict[str, int] = {}  # file -> offset
        self.last_error = ""

    # ---------- settings ----------
    @property
    def enabled(self) -> bool:
        return bool((self.store.get_setting("protection") or {}).get("enabled", True))

    # ---------- core ----------
    def _whitelisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        for w in self.store.list_whitelist():
            try:
                if addr in ipaddress.ip_network(w["ip"], strict=False):
                    return True
            except ValueError:
                if w["ip"] == ip:
                    return True
        # always protect loopback/management? no — whitelist is explicit
        return False

    def register_failure(self, ip: str, source: str = "log", reason: str = "") -> dict:
        """Register a failed auth attempt. Auto-bans when threshold reached."""
        if not is_ip(ip) or not self.enabled:
            return {"banned": False}
        if self._whitelisted(ip):
            return {"banned": False, "whitelisted": True}
        prot = self.store.get_setting("protection") or {}
        window = int(prot.get("gui_window", 300)) if source == "gui" else int(prot.get("ssh_window", 600))
        threshold = int(prot.get("gui_fail", 5)) if source == "gui" else int(prot.get("ssh_fail", 5))
        now = time.time()
        with self._lock:
            arr = [t for t in self._failures.get(ip, []) if now - t < window]
            arr.append(now)
            self._failures[ip] = arr
            count = len(arr)
        if count >= threshold and prot.get("auto_ban", True):
            ttl = int(prot.get("ban_minutes", 60)) * 60
            already = any(b["ip"] == ip for b in self.store.list_bans())
            self.store.add_ban(ip, source=source, reason=reason or f"{count} failed attempts",
                               ttl_seconds=ttl)
            if not already:
                self.store.event("ban", f"Auto-banned {ip} ({source}): "
                                        f"{reason or 'threshold reached'}", src_ip=ip)
                if self.on_ban:
                    try:
                        self.on_ban(ip)
                    except Exception:  # noqa: BLE001
                        pass
            with self._lock:
                self._failures.pop(ip, None)
            return {"banned": True, "count": count}
        return {"banned": False, "count": count, "threshold": threshold}

    def ban(self, ip: str, reason: str = "manual", source: str = "manual",
            ttl_seconds: int = 0) -> None:
        if not is_ip(ip):
            raise ValueError("invalid ip")
        self.store.add_ban(ip, source=source, reason=reason, ttl_seconds=ttl_seconds)
        self.store.event("ban", f"Manual ban {ip}: {reason}", src_ip=ip)
        if self.on_ban:
            self.on_ban(ip)

    def unban(self, ip: str) -> None:
        self.store.remove_ban(ip)
        self.store.event("unban", f"Unbanned {ip}", src_ip=ip)
        with self._lock:
            self._failures.pop(ip, None)
        if self.on_unban:
            self.on_unban(ip)

    def add_whitelist(self, ip: str, comment: str = "") -> None:
        # accepts IP or CIDR
        ipaddress.ip_network(ip, strict=False)
        self.store.add_whitelist(ip, comment)
        self.store.event("system", f"Whitelist + {ip} {comment}")
        # never banned
        self.store.remove_ban(ip)
        if self.on_unban:
            self.on_unban(ip)

    def remove_whitelist(self, ip: str) -> None:
        self.store.remove_whitelist(ip)
        self.store.event("system", f"Whitelist - {ip}")

    def expire_loop(self) -> None:
        """Background: expire auto-bans, prune failure counters."""
        while not self._stop.wait(15):
            try:
                for ip in self.store.expire_bans():
                    self.store.event("unban", f"Auto-unban (TTL) {ip}", src_ip=ip)
                    if self.on_unban:
                        try:
                            self.on_unban(ip)
                        except Exception:  # noqa: BLE001
                            pass
                now = time.time()
                with self._lock:
                    for ip in list(self._failures):
                        self._failures[ip] = [t for t in self._failures[ip] if now - t < 3600]
                        if not self._failures[ip]:
                            del self._failures[ip]
            except Exception as e:  # noqa: BLE001
                self.last_error = str(e)

    # ---------- log watching ----------
    def _handle_line(self, line: str) -> None:
        for pat in LOG_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            ip = next((g for g in m.groups() if g and is_ip(g)), None)
            if ip:
                self.register_failure(ip, source="log", reason=line.strip()[:180])
                return

    def _watch_logs(self) -> None:
        while not self._stop.is_set():
            files = [f for f in LOG_FILES if os.path.exists(f)]
            # also try journalctl for sshd
            if not files and shutil.which("journalctl"):
                try:
                    res = subprocess.run(
                        ["journalctl", "-n", "50", "--no-pager", "-o", "short-iso",
                         "_SYSTEMD_UNIT=ssh.service"],
                        capture_output=True, text=True, timeout=10)
                    for line in res.stdout.splitlines():
                        self._handle_line(line)
                except Exception:  # noqa: BLE001
                    pass
            for path in files:
                try:
                    pos = self._watched.get(path, None)
                    with open(path, "r", errors="replace") as f:
                        if pos is None:
                            f.seek(0, 2)
                        else:
                            f.seek(pos)
                        data = f.read()
                        self._watched[path] = f.tell()
                    for line in data.splitlines()[-200:]:
                        self._handle_line(line)
                except OSError:
                    continue
            self._stop.wait(5)

    def start(self) -> None:
        if self._thread:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self.expire_loop, daemon=True,
                                        name="fwgate-protect-expire")
        self._thread.start()
        t2 = threading.Thread(target=self._watch_logs, daemon=True, name="fwgate-protect-logs")
        t2.start()

    def stop(self) -> None:
        self._stop.set()

    def stats(self) -> dict:
        prot = self.store.get_setting("protection") or {}
        bans = self.store.list_bans()
        with self._lock:
            failures = {ip: len(v) for ip, v in self._failures.items()}
        return {
            "enabled": self.enabled,
            "settings": prot,
            "active_bans": len(bans),
            "tracked_ips": len(failures),
            "failures": failures,
            "mode": "live" if shutil.which("journalctl") else "sim",
        }
