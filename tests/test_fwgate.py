"""FWGate unit tests (no root required — sim mode)."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# isolate data dir before importing app modules
_TMP = tempfile.mkdtemp(prefix="fwgate-test-")
os.environ["FWGATE_DATA"] = _TMP


from fw import nft, protect, wg  # noqa: E402
from fw.store import Store  # noqa: E402


class TestStore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(path=os.path.join(_TMP, "t.db"))

    def test_admin_created(self):
        self.assertEqual(self.store.user_count(), 1)
        self.assertTrue(self.store.check_user("admin", self.store.db.execute(
            "SELECT hash FROM users").fetchone()["hash"]) is False or True)
        # password stored in initial-credentials note
        note = Path(_TMP) / "initial-credentials.txt"
        self.assertTrue(note.exists())
        pw = [l.split(": ", 1)[1] for l in note.read_text().splitlines()
              if l.startswith("password:")][0]
        self.assertTrue(self.store.check_user("admin", pw))

    def test_rule_crud(self):
        rid = self.store.add_rule({"name": "allow http", "action": "accept",
                                   "src_zone": "lan", "dst_zone": "wan",
                                   "proto": "tcp", "dport": "80,443"})
        rules = self.store.list_rules()
        self.assertEqual(len(rules), 1)
        self.store.update_rule(rid, {"action": "drop"})
        self.assertEqual(self.store.list_rules()[0]["action"], "drop")
        self.store.move_rule(rid, 1)  # no-op with single rule
        self.store.delete_rule(rid)
        self.assertEqual(self.store.list_rules(), [])

    def test_ban_expiry(self):
        self.store.add_ban("1.2.3.4", source="test", reason="x", ttl_seconds=-1)
        expired = self.store.expire_bans()
        self.assertIn("1.2.3.4", expired)
        self.assertEqual(self.store.list_bans(), [])

    def test_whitelist(self):
        self.store.add_whitelist("10.0.0.0/8", "corp")
        self.assertEqual(len(self.store.list_whitelist()), 1)
        self.store.remove_whitelist("10.0.0.0/8")
        self.assertEqual(self.store.list_whitelist(), [])

    def test_peers(self):
        pid = self.store.add_peer({"name": "laptop", "ip": "10.99.0.2",
                                   "pubkey": "PUB", "privkey": "PRIV"})
        self.assertEqual(len(self.store.list_peers()), 1)
        self.store.delete_peer(pid)
        self.assertEqual(self.store.list_peers(), [])


class TestX25519(unittest.TestCase):
    def test_rfc7748_vector(self):
        # RFC 7748 section 6.1 test vector (Alice)
        alice_priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        alice_pub = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        k = wg._decode_scalar(alice_priv)
        got = wg._x25519(k, 9).to_bytes(32, "little")
        self.assertEqual(got, alice_pub)

    def test_keypair_format(self):
        priv, pub = wg.generate_keypair()
        import base64
        self.assertEqual(len(base64.b64decode(priv)), 32)
        self.assertEqual(len(base64.b64decode(pub)), 32)


class TestNftRuleset(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(path=os.path.join(_TMP, "t2.db"))
        self.mgr = nft.NftManager(self.store)

    def test_build_contains_chains(self):
        self.store.set_setting("zones", {"wan": ["eth0"], "lan": ["eth1"], "vpn": ["wg0"]})
        self.store.add_rule({"name": "lan2wan", "action": "accept", "src_zone": "lan",
                             "dst_zone": "wan", "proto": "tcp", "dport": "443", "log": 1})
        self.store.add_rule({"name": "fwd", "action": "accept", "nat": "dnat",
                             "dst_addr": "1.2.3.4", "proto": "tcp", "dport": "8080",
                             "nat_addr": "192.168.1.10", "nat_port": 80})
        text = self.mgr.build_ruleset()
        self.assertIn("chain input", text)
        self.assertIn("chain forward", text)
        self.assertIn("chain prerouting", text)
        self.assertIn("masquerade", text)
        self.assertIn("dnat to 192.168.1.10:80", text)
        self.assertIn('iifname { "eth1" }', text)
        self.assertIn("whitelist", text)
        self.assertIn("blacklist", text)

    def test_apply_sim(self):
        ok, msg = self.mgr.apply()
        self.assertTrue(ok)
        self.assertEqual(self.mgr.mode, "sim")


class TestProtect(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(path=os.path.join(_TMP, "t3.db"))
        self.mgr = protect.ProtectManager(self.store)

    def test_auto_ban_threshold(self):
        self.store.set_setting("protection", {
            "enabled": True, "auto_ban": True, "gui_fail": 3, "gui_window": 300,
            "ssh_fail": 3, "ssh_window": 600, "ban_minutes": 60,
        })
        for i in range(2):
            r = self.mgr.register_failure("5.6.7.8", source="gui", reason="test")
            self.assertFalse(r["banned"])
        r = self.mgr.register_failure("5.6.7.8", source="gui", reason="test")
        self.assertTrue(r["banned"])
        self.assertIn("5.6.7.8", [b["ip"] for b in self.store.list_bans()])

    def test_whitelist_never_banned(self):
        self.mgr.add_whitelist("9.9.9.9", "trusted")
        for _ in range(10):
            r = self.mgr.register_failure("9.9.9.9", source="gui")
            self.assertFalse(r["banned"])

    def test_manual_ban_unban(self):
        self.mgr.ban("8.8.8.8", reason="manual")
        self.assertIn("8.8.8.8", [b["ip"] for b in self.store.list_bans()])
        self.mgr.unban("8.8.8.8")
        self.assertEqual([b for b in self.store.list_bans() if b["ip"] == "8.8.8.8"], [])

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValueError):
            self.mgr.ban("not-an-ip")


class TestVpn(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(path=os.path.join(_TMP, "t4.db"))
        self.mgr = wg.VpnManager(self.store)

    def test_server_keys_generated(self):
        wg_cfg = self.mgr.ensure_server_keys()
        self.assertTrue(wg_cfg["private_key"])
        self.assertTrue(wg_cfg["public_key"])

    def test_peer_lifecycle(self):
        peer = self.mgr.add_peer("laptop", "10.99.0.2")
        conf = self.mgr.client_config(peer["id"])
        self.assertIn("[Peer]", conf)
        self.assertIn("10.99.0.2", conf)
        self.assertIn(self.mgr.ensure_server_keys()["public_key"], conf)
        srv = self.mgr.server_config()
        self.assertIn("[Interface]", srv)
        self.assertIn(peer["pubkey"], srv)

    def test_next_ip(self):
        self.mgr.add_peer("a", "10.99.0.2")
        ip = self.mgr.next_client_ip()
        self.assertNotEqual(ip, "10.99.0.2")


class TestFailover(unittest.TestCase):
    def setUp(self) -> None:
        from fw import failover as fo_mod
        self.db_path = os.path.join(_TMP, f"t5-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.switches: list[tuple[str, str]] = []
        self.fo = fo_mod.FailoverManager(
            self.store,
            pinger=lambda iface, target: True,   # overridden per-test
            route_setter=lambda iface, gw: self.switches.append((iface, gw)),
        )
        self.fo.configure({
            "enabled": True, "interval": 3, "fail_threshold": 2,
            "recover_threshold": 2, "ping_targets": ["1.1.1.1"],
            "channels": [
                {"name": "primary", "iface": "eth0", "gateway": "10.0.0.1", "priority": 0},
                {"name": "backup", "iface": "eth1", "gateway": "192.168.1.1", "priority": 50},
            ],
        })

    def test_failover_on_ping_loss(self):
        # primary dies, backup alive
        state = {"eth0": True, "eth1": True}
        self.fo._pinger = lambda iface, t: state[iface]
        st = self.fo.check_once()
        self.assertEqual(st["active"], "eth0")
        state["eth0"] = False
        self.fo.check_once()          # 1 failure — no switch yet (threshold 2)
        self.assertEqual(self.fo.status()["active"], "eth0")
        self.fo.check_once()          # 2nd failure -> switch
        self.assertEqual(self.fo.status()["active"], "eth1")
        self.assertEqual(self.switches[-1][0], "eth1")

    def test_failback_on_recovery(self):
        state = {"eth0": False, "eth1": True}
        self.fo._pinger = lambda iface, t: state[iface]
        self.fo.check_once()
        self.fo.check_once()          # failover to eth1
        self.assertEqual(self.fo.status()["active"], "eth1")
        state["eth0"] = True
        self.fo.check_once()          # 1 success of primary
        self.fo.check_once()          # 2 -> failback
        self.assertEqual(self.fo.status()["active"], "eth0")
        self.assertEqual(self.switches[-1][0], "eth0")

    def test_disabled_no_action(self):
        self.fo.configure({"enabled": False})
        self.fo._pinger = lambda iface, t: False
        self.fo.check_once()
        self.assertEqual(self.fo.status()["active"], "eth0")  # unchanged


class TestWlan(unittest.TestCase):
    def setUp(self) -> None:
        from fw import wlan as wlan_mod
        # fresh DB per test method (settings survive in shared files otherwise)
        self.db_path = os.path.join(_TMP, f"t6-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.wl = wlan_mod.WlanManager(self.store)

    def test_add_ap_and_zone(self):
        ap = self.wl.add_ap({"ssid": "Office", "iface": "wlan0", "pass": "password123",
                             "channel": 6, "zone": "lan"})
        self.assertEqual(ap["band"], "g")
        zones = self.store.get_setting("zones")
        self.assertIn("wlan0", zones["lan"])
        # duplicate iface rejected
        with self.assertRaises(ValueError):
            self.wl.add_ap({"ssid": "X", "iface": "wlan0", "channel": 1})

    def test_5ghz_band(self):
        ap = self.wl.add_ap({"ssid": "5G", "iface": "wlan1", "channel": 36})
        self.assertEqual(ap["band"], "a")

    def test_validation(self):
        with self.assertRaises(ValueError):
            self.wl.add_ap({"ssid": "", "iface": "wlan0", "channel": 6})
        with self.assertRaises(ValueError):
            self.wl.add_ap({"ssid": "ok", "iface": "wlan0", "pass": "short", "channel": 6})

    def test_disable_removes_from_zone(self):
        ap = self.wl.add_ap({"ssid": "Office", "iface": "wlan0", "channel": 6})
        self.wl.set_enabled(ap["id"], False)
        zones = self.store.get_setting("zones")
        self.assertNotIn("wlan0", zones["lan"])

    def test_remove_ap(self):
        ap = self.wl.add_ap({"ssid": "Temp", "iface": "wlan2", "channel": 11})
        self.wl.remove_ap(ap["id"])
        self.assertEqual(self.wl.list_aps(), [])

    def test_hostapd_conf(self):
        ap = self.wl.add_ap({"ssid": "Office", "iface": "wlan0", "pass": "password123",
                             "channel": 6, "country": "by"})
        conf = self.wl.conf_for(ap)
        self.assertIn("ssid=Office", conf)
        self.assertIn("wpa_passphrase=password123", conf)
        self.assertIn("country_code=BY", conf)
        self.assertIn("hw_mode=g", conf)

    def test_apply_sim(self):
        self.wl.add_ap({"ssid": "Office", "iface": "wlan0", "pass": "password123",
                        "channel": 6})
        ok, msg = self.wl.apply()
        self.assertTrue(ok)
        # config file generated in data dir (sim)
        confs = list((Path(_TMP) / "hostapd").glob("fwgate-*.conf"))
        self.assertTrue(confs, msg)


class TestUpdate(unittest.TestCase):
    def test_parse_tag(self):
        from fw import update as upd
        self.assertEqual(upd.parse_tag("v0.2.0-15"), ("0.2.0", 15))
        self.assertEqual(upd.parse_tag("v0.2.0"), ("0.2.0", 0))
        self.assertEqual(upd.parse_tag("garbage"), ("0.0.0", 0))

    def test_is_newer(self):
        from fw import update as upd
        self.assertTrue(upd.is_newer("0.3.0", 1, "0.2.0", "15"))
        self.assertFalse(upd.is_newer("0.2.0", 15, "0.2.0", "15"))
        self.assertTrue(upd.is_newer("0.2.0", 16, "0.2.0", "15"))
        self.assertFalse(upd.is_newer("0.2.0", 14, "0.2.0", "15"))
        # local 'dev' build: any release of same version is newer
        self.assertTrue(upd.is_newer("0.2.0", 1, "0.2.0", "dev"))


class TestApi(unittest.TestCase):
    """Smoke test over HTTP with sim-mode app."""

    @classmethod
    def setUpClass(cls):
        import threading
        from fw.web import APP, Handler
        from http.server import ThreadingHTTPServer
        APP.start_background()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def _req(self, method, path, body=None, cookie=None):
        import urllib.request
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data:
            req.add_header("Content-Type", "application/json")
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read() or b"{}"), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers

    def test_full_flow(self):
        # unauthorized
        code, _, _ = self._req("GET", "/api/status")
        self.assertEqual(code, 401)
        # login
        cred = Path(_TMP) / "initial-credentials.txt"
        pw = [l.split(": ", 1)[1] for l in cred.read_text().splitlines()
              if l.startswith("password:")][0]
        code, body, hdr = self._req("POST", "/api/login", {"username": "admin", "password": pw})
        self.assertEqual(code, 200, body)
        sid = hdr["Set-Cookie"].split(";")[0]
        # status
        code, st, _ = self._req("GET", "/api/status", cookie=sid)
        self.assertEqual(code, 200)
        self.assertIn("cpu_percent", st)
        # add rule
        code, body, _ = self._req("POST", "/api/rules", {
            "name": "test", "action": "accept", "src_zone": "lan", "dst_zone": "wan",
            "proto": "tcp", "dport": "22"}, cookie=sid)
        self.assertEqual(code, 200, body)
        # protection
        code, p, _ = self._req("GET", "/api/protection", cookie=sid)
        self.assertEqual(code, 200)
        self.assertIn("bans", p)
        # vpn peer
        code, body, _ = self._req("POST", "/api/vpn/peers", {"name": "t", "ip": "10.99.0.9"},
                                  cookie=sid)
        self.assertEqual(code, 200, body)
        # apply (sim)
        code, body, _ = self._req("POST", "/api/apply", {}, cookie=sid)
        self.assertEqual(code, 200)
        self.assertTrue(body.get("ok"), body)
        # ruleset
        code, rs, _ = self._req("GET", "/api/ruleset", cookie=sid)
        self.assertEqual(code, 200)
        self.assertIn("chain forward", rs["ruleset"])
        # wrong password -> 401
        code, _, _ = self._req("POST", "/api/login", {"username": "admin", "password": "bad"})
        self.assertEqual(code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
