"""DNS-based content filtering: block site categories (groups of domains).

Runs a small DNS forwarder (UDP+TCP) on a local port (default 5354).
LAN clients get redirected there by an nftables `redirect` rule, or the
firewall can be handed out as the DHCP DNS server directly.

Every query is matched against enabled content groups (fw.store content_
groups/domains). Blocked domains sinkhole to 0.0.0.0 / :: (A/AAAA) or
NXDOMAIN (other types); everything else is forwarded to upstream resolvers.

Sim mode: the DNS server itself runs fine without root (high port), only
the nft redirect rule is recorded as an event instead of applied.
"""
from __future__ import annotations

import socket
import struct
import threading
import time
from collections import deque
from typing import Optional

from . import dnssec

# Builtin category packs (seed lists — users extend them in the GUI)
PRESETS: dict[str, dict] = {
    "ads": {"name": "Реклама", "domains": [
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "googletagmanager.com", "google-analytics.com", "advertising.com",
        "adnxs.com", "criteo.com", "taboola.com", "outbrain.com",
        "yandex.ru/an", "mc.yandex.ru", "adservice.google.com"]},
    "social": {"name": "Соцсети", "domains": [
        "facebook.com", "instagram.com", "twitter.com", "x.com",
        "tiktok.com", "snapchat.com", "reddit.com", "pinterest.com",
        "linkedin.com", "t.me", "telegram.org", "vk.com", "ok.ru"]},
    "streaming": {"name": "Видео/стриминг", "domains": [
        "youtube.com", "youtu.be", "netflix.com", "twitch.tv",
        "tiktok.com", "dailymotion.com", "vimeo.com", "rutube.ru"]},
    "gambling": {"name": "Игры и ставки", "domains": [
        "casino.com", "pokerstars.com", "bet365.com", "williamhill.com",
        "888casino.com", "steamcommunity.com", "g2a.com", "kinguin.net"]},
    "adult": {"name": "Взрослые 18+", "domains": [
        "pornhub.com", "xvideos.com", "xnxx.com", "onlyfans.com",
        "xhamster.com", "brazzers.com"]},
    "messengers_web": {"name": "Веб-мессенджеры", "domains": [
        "web.telegram.org", "web.whatsapp.com", "web.skype.com",
        "web.facebook.com", "messenger.com"]},
}


# ---------------------------------------------------------------------------
# DNS wire format helpers
# ---------------------------------------------------------------------------

def parse_query(data: bytes) -> Optional[dict]:
    """Parse a DNS query: returns {id, flags, qname, qtype, qclass, question}
    or None if malformed."""
    if len(data) < 12:
        return None
    qid, flags, qd, _an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if qd < 1:
        return None
    labels = []
    i = 12
    while i < len(data):
        ln = data[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:  # compression in question — rare, bail out
            return None
        if ln & 0xC0 or i + 1 + ln > len(data):
            return None
        try:
            labels.append(data[i + 1:i + 1 + ln].decode("idna"))
        except (UnicodeDecodeError, ValueError):
            try:
                labels.append(data[i + 1:i + 1 + ln].decode("latin-1"))
            except UnicodeDecodeError:
                return None
        i += 1 + ln
    if i + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    return {"id": qid, "flags": flags, "qname": ".".join(labels).lower(),
            "qtype": qtype, "qclass": qclass, "question": data[12:i + 4]}


def build_sinkhole(query: dict) -> bytes:
    """A/AAAA -> 0.0.0.0 / :: sinkhole; other types -> NXDOMAIN."""
    qtype = query["qtype"]
    rd = query["flags"] & 0x0100  # copy RD
    if qtype == 1:      # A
        rcode, ancount, rdata = 0, 1, socket.inet_aton("0.0.0.0")
        atype = 1
    elif qtype == 28:   # AAAA
        rcode, ancount, rdata = 0, 1, socket.inet_pton(socket.AF_INET6, "::")
        atype = 28
    else:
        rcode, ancount, rdata, atype = 3, 0, b"", 0
    flags = 0x8000 | rd | 0x0100 | 0x0080 | rcode  # QR|RD|RA|rcode
    header = struct.pack("!HHHHHH", query["id"], flags, 1, ancount, 0, 0)
    out = header + query["question"]
    if ancount:
        out += struct.pack("!HHHIH", 0xC00C, atype, 1, 60, len(rdata)) + rdata
    return out


def match_domain(domain: str, patterns: list[str]) -> Optional[str]:
    """Return the first matching pattern for domain (suffix semantics:
    'example.com' matches example.com and any subdomain)."""
    domain = domain.lower().rstrip(".")
    if not domain:
        return None
    for raw in patterns:
        p = raw.lower().strip().lstrip("*.").rstrip(".")
        if not p:
            continue
        if domain == p or domain.endswith("." + p):
            return raw
    return None


# ---------------------------------------------------------------------------
# Content filter DNS server
# ---------------------------------------------------------------------------

class ContentFilter:
    RECENT_MAX = 50

    def __init__(self, store) -> None:
        self.store = store
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._udp: Optional[socket.socket] = None
        self._tcp: Optional[socket.socket] = None
        self._lock = threading.Lock()
        self.running = False
        self.port = 0
        self.stats = {"queries": 0, "blocked": 0, "forwarded": 0,
                      "errors": 0, "by_group": {},
                      "sec_blocked": 0, "sec_by_kind": {}}
        self.recent: deque[dict] = deque(maxlen=self.RECENT_MAX)
        self._pat_cache: list[tuple[str, str]] = []  # (pattern, group_name)
        self._pat_ts = 0.0
        self._blocked_seen: set[tuple[str, str]] = set()
        self.nrd = dnssec.NrdCache()
        self._nrd_url_loaded = ""

    # ---------- config ----------
    def cfg(self) -> dict:
        return self.store.get_setting("content") or {}

    def _load_patterns(self, force: bool = False) -> list[tuple[str, str]]:
        now = time.time()
        with self._lock:
            if not force and now - self._pat_ts < 3 and self._pat_cache:
                return self._pat_cache
        pairs: list[tuple[str, str]] = []
        for g in self.store.list_content_groups():
            if not g["enabled"]:
                continue
            for d in g["domains"]:
                pairs.append((d, g["name"]))
        with self._lock:
            self._pat_cache = pairs
            self._pat_ts = now
        return pairs

    # ---------- lifecycle ----------
    def start(self) -> tuple[bool, str]:
        if self.running:
            return True, "уже запущен"
        cfg = self.cfg()
        if not cfg.get("enabled"):
            return False, "фильтр выключен в настройках"
        port = int(cfg.get("port") or 5354)
        try:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.bind(("0.0.0.0", port))
            udp.settimeout(1.0)
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind(("0.0.0.0", port))
            tcp.listen(32)
            tcp.settimeout(1.0)
        except OSError as exc:
            return False, "порт %d недоступен: %s" % (port, exc)
        self._udp, self._tcp = udp, tcp
        self.port = port
        self._stop.clear()
        self._threads = [
            threading.Thread(target=self._udp_loop, daemon=True,
                             name="content-udp"),
            threading.Thread(target=self._tcp_loop, daemon=True,
                             name="content-tcp"),
        ]
        for t in self._threads:
            t.start()
        self.running = True
        self._load_patterns(force=True)
        return True, "DNS-фильтр запущен на :%d" % port

    def stop(self) -> tuple[bool, str]:
        if not self.running:
            return True, "не запущен"
        self._stop.set()
        for s in (self._udp, self._tcp):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self._udp = self._tcp = None
        for t in self._threads:
            t.join(timeout=3)
        self._threads = []
        self.running = False
        return True, "DNS-фильтр остановлен"

    def restart(self) -> tuple[bool, str]:
        self.stop()
        return self.start()

    # ---------- query handling ----------
    def _lookup(self, qname: str) -> Optional[str]:
        """Return group name if qname must be blocked."""
        for pattern, group in self._load_patterns():
            p = pattern.lower().strip().lstrip("*.").rstrip(".")
            if p and (qname == p or qname.endswith("." + p)):
                return group
        return None

    def handle(self, data: bytes) -> Optional[bytes]:
        q = parse_query(data)
        if q is None:
            return None
        with self._lock:
            self.stats["queries"] += 1
        group = self._lookup(q["qname"])
        if group:
            with self._lock:
                self.stats["blocked"] += 1
                self.stats["by_group"][group] = self.stats["by_group"].get(group, 0) + 1
                self.recent.appendleft({
                    "ts": int(time.time()), "domain": q["qname"], "group": group})
                key = (q["qname"], group)
                first = key not in self._blocked_seen
                if first:
                    self._blocked_seen.add(key)
            if first:
                try:
                    self.store.event("content",
                                     "заблокировано [%s]: %s" % (group, q["qname"]))
                except Exception:
                    pass
            return build_sinkhole(q)
        # --- DNS Security: DGA / tunnel / NRD ---
        sec_reason = self._sec_check(q)
        if sec_reason:
            kind = sec_reason.split(":", 1)[0]
            with self._lock:
                self.stats["sec_blocked"] += 1
                self.stats["sec_by_kind"][kind] = \
                    self.stats["sec_by_kind"].get(kind, 0) + 1
                self.recent.appendleft({
                    "ts": int(time.time()), "domain": q["qname"],
                    "group": kind})
                key = (q["qname"], kind)
                first = key not in self._blocked_seen
                if first:
                    self._blocked_seen.add(key)
            if first:
                try:
                    self.store.event("content", sec_reason + ": " + q["qname"])
                except Exception:
                    pass
            if (self.cfg().get("security") or {}).get("action",
                                                       "block") == "block":
                return build_sinkhole(q)
            # action=log — fall through to upstream
        resp = self._forward(data)
        if resp is None:
            with self._lock:
                self.stats["errors"] += 1
            # SERVFAIL
            flags = 0x8000 | (q["flags"] & 0x0100) | 0x0180 | 2
            return struct.pack("!HHHHHH", q["id"], flags, 1, 0, 0, 0) + q["question"]
        with self._lock:
            self.stats["forwarded"] += 1
        return resp

    def _sec_check(self, q: dict) -> Optional[str]:
        """Run enabled DNS Security checks; return reason or None."""
        sec = self.cfg().get("security") or {}
        if not sec.get("enabled"):
            return None
        qname = q["qname"]
        if sec.get("dga", True):
            r = dnssec.check_dga(qname)
            if r:
                return r
        if sec.get("tunnel", True):
            r = dnssec.check_tunnel(qname, q.get("qtype", 1))
            if r:
                return r
        if sec.get("nrd"):
            feed = str(sec.get("nrd_feed") or "").strip()
            if feed != self._nrd_url_loaded:
                self.nrd.refresh(feed, force=True)
                self._nrd_url_loaded = feed
            elif feed and time.time() - self.nrd._loaded_at > \
                    dnssec.NrdCache.REFRESH_SEC:
                self.nrd.refresh(feed)
            r = self.nrd.check(qname)
            if r:
                return r
        return None

    def _forward(self, data: bytes) -> Optional[bytes]:
        upstreams = self.cfg().get("upstream") or ["1.1.1.1", "8.8.8.8"]
        for up in upstreams:
            host, _, port = str(up).partition(":")
            try:
                port_n = int(port or 53)
            except ValueError:
                port_n = 53
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2.0)
                    s.sendto(data, (host, port_n))
                    resp, _ = s.recvfrom(4096)
                    if resp and struct.unpack("!H", resp[:2])[0] == \
                            struct.unpack("!H", data[:2])[0]:
                        return resp
            except (OSError, struct.error):
                continue
        return None

    def _udp_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                resp = self.handle(data)
                if resp:
                    self._udp.sendto(resp, addr)
            except Exception:
                pass

    def _tcp_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._tcp_client, args=(conn,),
                             daemon=True).start()

    def _tcp_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5)
            hdr = self._recv_exact(conn, 2)
            if not hdr:
                return
            ln = struct.unpack("!H", hdr)[0]
            data = self._recv_exact(conn, ln)
            if not data:
                return
            resp = self.handle(data)
            if resp:
                conn.sendall(struct.pack("!H", len(resp)) + resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return b""
            buf += chunk
        return buf

    # ---------- status ----------
    def status(self) -> dict:
        with self._lock:
            return {
                "running": self.running,
                "port": self.port,
                "stats": dict(self.stats),
                "by_group": dict(self.stats["by_group"]),
                "recent": list(self.recent),
                "nrd": {"count": self.nrd.count,
                        "error": self.nrd.last_error},
            }
