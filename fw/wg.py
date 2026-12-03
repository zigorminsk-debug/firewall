"""WireGuard VPN server management (MikroTik-like peer management).

Key generation uses pure-python X25519 (RFC 7748) so wireguard-tools is
optional for creating keys; applying config prefers `wg`/`wg-quick`.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import secrets
import shutil
import subprocess
from typing import Optional

from . import config
from .store import Store

# ---------------- X25519 (RFC 7748) ----------------
_P = 2 ** 255 - 19


def _decode_scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _x25519(k: int, u: int) -> int:
    x1, x2, z2, x3, z3 = u, 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t
        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x3 = ((da + cb) ** 2) % _P
        z3 = (x1 * ((da - cb) ** 2)) % _P
        x2 = (aa * bb) % _P
        z2 = (e * ((aa + 121665 * e) % _P)) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P)) % _P


def generate_keypair() -> tuple[str, str]:
    """Return (private_b64, public_b64) in WireGuard format."""
    if shutil.which("wg"):
        try:
            priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True, timeout=5)
            if priv.returncode == 0:
                priv_b64 = priv.stdout.strip()
                pub = subprocess.run(["wg", "pubkey"], input=priv_b64, capture_output=True,
                                     text=True, timeout=5)
                if pub.returncode == 0:
                    return priv_b64, pub.stdout.strip()
        except Exception:  # noqa: BLE001
            pass
    raw = secrets.token_bytes(32)
    priv_b64 = base64.b64encode(raw).decode()
    k = _decode_scalar(raw)
    pub_bytes = _x25519(k, 9).to_bytes(32, "little")
    return priv_b64, base64.b64encode(pub_bytes).decode()


def generate_psk() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def wg_available() -> bool:
    return shutil.which("wg") is not None and os.geteuid() == 0


class VpnManager:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.mode = "live" if wg_available() else "sim"
        self.last_error = ""

    # ---------- server ----------
    def ensure_server_keys(self) -> dict:
        wg = self.store.get_setting("wg") or {}
        if not wg.get("private_key"):
            priv, pub = generate_keypair()
            wg["private_key"] = priv
            wg["public_key"] = pub
            self.store.set_setting("wg", wg)
        return wg

    def server_config(self) -> str:
        wg = self.ensure_server_keys()
        lines = [
            "[Interface]",
            f"Address = {wg.get('addr', '10.99.0.1/24')}",
            f"ListenPort = {wg.get('port', 51820)}",
            f"PrivateKey = {wg['private_key']}",
        ]
        for p in self.store.list_peers():
            if not p["enabled"]:
                continue
            lines.append("")
            lines.append(f"# {p['name']}")
            lines.append("[Peer]")
            lines.append(f"PublicKey = {p['pubkey']}")
            if p.get("psk"):
                lines.append(f"PresharedKey = {p['psk']}")
            allowed = p.get("allowed") or f"{p['ip']}/32"
            lines.append(f"AllowedIPs = {allowed}")
        return "\n".join(lines) + "\n"

    def client_config(self, peer_id: int) -> Optional[str]:
        wg = self.ensure_server_keys()
        peer = next((p for p in self.store.list_peers() if p["id"] == peer_id), None)
        if not peer:
            return None
        endpoint = wg.get("endpoint") or ""
        lines = [
            "[Interface]",
            f"PrivateKey = {peer['privkey']}",
            f"Address = {peer['ip']}/32",
            f"DNS = {wg.get('dns', '1.1.1.1')}",
            "",
            "[Peer]",
            f"PublicKey = {wg['public_key']}",
        ]
        if peer.get("psk"):
            lines.append(f"PresharedKey = {peer['psk']}")
        if endpoint:
            lines.append(f"Endpoint = {endpoint}:{wg.get('port', 51820)}")
        lines.append("AllowedIPs = 0.0.0.0/0, ::/0")
        lines.append("PersistentKeepalive = 25")
        return "\n".join(lines) + "\n"

    def apply(self) -> tuple[bool, str]:
        wg = self.ensure_server_keys()
        if self.mode == "sim":
            self.store.event("system", "WireGuard config generated (sim mode)")
            return True, "sim: wg config generated"
        path = config.WG_CONF_PATH
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.server_config())
            path.chmod(0o600)
            iface = wg.get("iface", "wg0")
            # sync running interface if exists, else up
            r = subprocess.run(["wg", "showconf", iface], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                res = subprocess.run(["wg", "syncconf", iface, str(path)],
                                     capture_output=True, text=True, timeout=5)
            else:
                res = subprocess.run(["wg-quick", "up", iface],
                                     capture_output=True, text=True, timeout=15)
            if res.returncode != 0:
                self.last_error = res.stderr.strip()
                self.store.event("system", f"wg apply: {self.last_error}")
                return False, self.last_error
            self.store.event("system", "WireGuard applied")
            return True, "applied"
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            self.store.event("system", f"wg apply error: {e}")
            return False, str(e)

    def status(self) -> dict:
        wg = self.ensure_server_keys()
        out = {"mode": self.mode, "iface": wg.get("iface", "wg0"),
               "port": wg.get("port", 51820), "public_key": wg.get("public_key", ""),
               "addr": wg.get("addr", ""), "enabled": wg.get("enabled", True),
               "running": False, "peers": []}
        if self.mode == "live":
            res = subprocess.run(["wg", "show", wg.get("iface", "wg0"), "dump"],
                                 capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                out["running"] = True
                rows = res.stdout.strip().splitlines()
                for row in rows[1:]:
                    f = row.split("\t")
                    if len(f) >= 8:
                        out["peers"].append({
                            "pubkey": f[0], "latest_handshake": int(f[4] or 0),
                            "rx": int(f[5] or 0), "tx": int(f[6] or 0),
                        })
        return out

    # ---------- peers CRUD ----------
    def add_peer(self, name: str, ip: str, allowed: str = "", with_psk: bool = True) -> dict:
        priv, pub = generate_keypair()
        psk = generate_psk() if with_psk else ""
        pid = self.store.add_peer({
            "name": name, "ip": ip, "pubkey": pub, "privkey": priv,
            "psk": psk, "allowed": allowed, "enabled": True,
        })
        self.store.event("vpn", f"Peer created: {name} ({ip})")
        return {"id": pid, "name": name, "ip": ip, "pubkey": pub}

    def next_client_ip(self) -> str:
        wg = self.ensure_server_keys()
        net = ipaddress.ip_network(wg.get("addr", "10.99.0.1/24"), strict=False)
        used = {p["ip"] for p in self.store.list_peers()}
        hosts = list(net.hosts())
        # first host = server address, skip it
        for host in hosts[1:]:
            ip = str(host)
            if ip not in used:
                return ip
        return str(hosts[min(4, len(hosts) - 1)])
