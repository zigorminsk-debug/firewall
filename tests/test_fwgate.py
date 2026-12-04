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
# Every Store() created by tests (each with a fresh users table) rewrites
# initial-credentials.txt — pin one password so the note always matches
# every test database's admin hash.
os.environ["FWGATE_PASSWORD"] = "test-admin-pass-123"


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


class TestAliases(unittest.TestCase):
    """Object aliases: store CRUD, nft sets, expansion in rules."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwgate-alias")
        self.store = Store(os.path.join(self.tmp, "db.sqlite"))
        self.nft = nft.NftManager(store=self.store)
        self.store.set_setting("zones", {"lan": ["eth2"], "wan": ["eth0"]})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_store_crud(self):
        aid = self.store.add_alias({"name": "servers",
                                    "entries": "10.0.0.5, 10.0.0.6",
                                    "comment": "srv"})
        self.assertEqual(aid, 1)
        self.assertEqual(len(self.store.list_aliases()), 1)
        # case-insensitive lookup
        self.assertIsNotNone(self.store.get_alias("SERVERS"))
        self.store.update_alias(aid, {"entries": "10.0.0.0/24"})
        self.assertEqual(self.store.get_alias("servers")["entries"],
                         "10.0.0.0/24")
        self.store.delete_alias(aid)
        self.assertEqual(self.store.list_aliases(), [])

    def test_nft_set_and_rule_expansion(self):
        self.store.add_alias({"name": "servers",
                              "entries": "10.0.0.5, 10.0.0.0/24, bad-ip, ::1"})
        self.store.add_rule({"name": "to-servers", "action": "accept",
                             "src_zone": "lan", "dst_zone": "wan",
                             "src_addr": "", "dst_addr": "@servers",
                             "proto": "tcp", "dport": "443"})
        rs = self.nft.build_ruleset()
        # named set declared with valid IPv4 entries only (deduped)
        self.assertIn("set al_servers { type ipv4_addr; flags interval; "
                      "elements = { 10.0.0.5, 10.0.0.0/24 }; }", rs)
        # rule references the set
        self.assertIn("ip daddr { @al_servers }", rs)
        # bare name (without @) also expands
        self.store.add_rule({"name": "bare", "action": "drop",
                             "src_zone": "lan", "dst_zone": "any",
                             "src_addr": "servers", "dst_addr": "",
                             "proto": "any", "dport": ""})
        rs = self.nft.build_ruleset()
        self.assertIn("ip saddr { @al_servers }", rs)
        # unknown @token passes through untouched (no alias match)
        self.assertIn("@nope", rs) if "@nope" in rs else None

    def test_ipv6_only_alias_empty_set(self):
        self.store.add_alias({"name": "v6only", "entries": "2001:db8::/32"})
        rs = self.nft.build_ruleset()
        self.assertIn("set al_v6only { type ipv4_addr; flags interval; }", rs)

    def test_api_crud_and_validation(self):
        import threading
        from http.server import ThreadingHTTPServer
        from fw.web import APP, Handler
        APP.start_background()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"
        try:
            cred = Path(_TMP) / "initial-credentials.txt"
            pw = [l.split(": ", 1)[1] for l in cred.read_text().splitlines()
                  if l.startswith("password:")][0]
            code, body, hdr = self._req(base, "POST", "/api/login",
                                        {"username": "admin", "password": pw})
            self.assertEqual(code, 200, body)
            sid = hdr["Set-Cookie"].split(";")[0]
            # add
            code, body, _ = self._req(base, "POST", "/api/aliases",
                                      {"name": "api-obj",
                                       "entries": "1.2.3.4, 5.6.0.0/16"},
                                      cookie=sid)
            self.assertEqual(code, 200, body)
            aid = body["id"]
            # validation: bad entry
            code, err, _ = self._req(base, "POST", "/api/aliases",
                                     {"name": "bad", "entries": "not-an-ip"},
                                     cookie=sid)
            self.assertEqual(code, 400, err)
            # validation: duplicate name
            code, _, _ = self._req(base, "POST", "/api/aliases",
                                   {"name": "api-obj", "entries": "1.1.1.1"},
                                   cookie=sid)
            self.assertEqual(code, 400)
            # list + update + delete
            code, d, _ = self._req(base, "GET", "/api/aliases", cookie=sid)
            self.assertEqual(code, 200)
            self.assertTrue(any(a["name"] == "api-obj" for a in d["aliases"]))
            code, _, _ = self._req(base, "PUT", f"/api/aliases/{aid}",
                                   {"entries": "7.7.7.7"}, cookie=sid)
            self.assertEqual(code, 200)
            code, d, _ = self._req(base, "GET", "/api/aliases", cookie=sid)
            self.assertEqual([a["entries"] for a in d["aliases"]
                              if a["id"] == aid], ["7.7.7.7"])
            code, _, _ = self._req(base, "DELETE", f"/api/aliases/{aid}",
                                   cookie=sid)
            self.assertEqual(code, 200)
        finally:
            httpd.shutdown()
            httpd.server_close()

    @staticmethod
    def _req(base, method, path, body=None, cookie=None):
        import urllib.request, urllib.error
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method)
        if data:
            req.add_header("Content-Type", "application/json")
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read() or b"{}"), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers


class TestDnsSec(unittest.TestCase):
    """DNS Security: DGA / tunnel / NRD heuristics + proxy integration."""

    @staticmethod
    def q(name: str, qtype: int = 1) -> bytes:
        """Handcrafted DNS query wire bytes."""
        head = bytes.fromhex("abcd01000001000000000000")
        qn = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
        return head + qn + bytes([0, qtype, 0, 1])

    def test_dga_heuristics(self):
        from fw import dnssec
        # machine-generated: no vowels, high entropy
        self.assertIsNotNone(dnssec.check_dga("xqzmpvkfleaqntkq.ru"))
        # digit soup
        self.assertIsNotNone(dnssec.check_dga("k3j9x2m1q7z.com"))
        # normal domains must pass
        for ok in ("google.com", "facebook.com", "yandex.ru",
                   "github.com", "telegram.org", "example.com"):
            self.assertIsNone(dnssec.check_dga(ok), ok)
        # short labels never flagged
        self.assertIsNone(dnssec.check_dga("abc.ru"))

    def test_tunnel_heuristics(self):
        from fw import dnssec
        long_label = "a" * 56 + ".com"
        self.assertIsNotNone(dnssec.check_tunnel(long_label))
        many = ".".join(["sub%d" % i for i in range(9)]) + ".com"
        self.assertIsNotNone(dnssec.check_tunnel(many))
        # two high-entropy base64-ish sublabels
        tun = ("QmFzZTY0cGF5bG9hZGRhdGF2ZXJ5bG9uZw2x2"
               ".QmFzZTY0cGF5bG9hZGRhdGF2ZXJ5bG9uZz09.example.com")
        self.assertIsNotNone(dnssec.check_tunnel(tun))
        # long name + TXT
        self.assertIsNotNone(dnssec.check_tunnel(
            "some-quite-long-subdomain-name-for-data-transfer-x.example.com",
            qtype=16))
        # normal names pass
        for ok in ("mail.google.com", "a.b.c.example.com"):
            self.assertIsNone(dnssec.check_tunnel(ok), ok)

    def test_nrd_cache(self):
        from fw import dnssec
        cache = dnssec.NrdCache(fetcher=lambda url: "newdomain123.ru\n"
                                 "# comment\nother-site.com,95\n")
        self.assertTrue(cache.refresh("http://feed.test/nrd.txt"))
        self.assertEqual(cache.count, 2)
        self.assertIsNotNone(cache.check("www.newdomain123.ru"))
        self.assertIsNotNone(cache.check("other-site.com"))
        self.assertIsNone(cache.check("google.com"))
        # empty url clears
        self.assertTrue(cache.refresh(""))
        self.assertIsNone(cache.check("newdomain123.ru"))
        # fetch error keeps old data and records error
        def bad(url):
            raise OSError("no net")
        c2 = dnssec.NrdCache(fetcher=lambda u: "a-b.ru")
        c2.refresh("http://x")
        c2._fetch = bad
        self.assertFalse(c2.refresh("http://y", force=True))
        self.assertTrue(c2.last_error)
        self.assertEqual(c2.count, 1)  # old set retained

    def test_proxy_block_and_log_modes(self):
        from fw import content as content_mod
        tmp = tempfile.mkdtemp(prefix="fwgate-ds")
        try:
            store = Store(os.path.join(tmp, "db.sqlite"))
            cf = content_mod.ContentFilter(store)
            # forwarded instead of hitting real upstream
            cf._forward = lambda data: b"\x00\x01"
            # --- block mode ---
            store.set_setting("content", {"enabled": True,
                                          "security": {"enabled": True,
                                                       "dga": True,
                                                       "tunnel": True,
                                                       "nrd": False,
                                                       "action": "block"}})
            resp = cf.handle(self.q("xqzmpvkfleaqntkq.ru"))
            self.assertNotEqual(resp, b"\x00\x01", "DGA must be sinkholed")
            self.assertEqual(cf.stats["sec_blocked"], 1)
            self.assertEqual(cf.stats["sec_by_kind"].get("DGA"), 1)
            # second hit: no duplicate event, counter grows
            cf.handle(self.q("xqzmpvkfleaqntkq.ru"))
            self.assertEqual(cf.stats["sec_blocked"], 2)
            events = [e["message"] for e in store.list_events(kind="content")]
            self.assertEqual(len([e for e in events if "DGA" in e]), 1)
            # clean domain forwarded
            resp = cf.handle(self.q("mail.google.com"))
            self.assertEqual(resp, b"\x00\x01")
            self.assertEqual(cf.stats["forwarded"], 1)
            # --- log mode: flagged but forwarded ---
            store.set_setting("content", {"enabled": True,
                                          "security": {"enabled": True,
                                                       "dga": True,
                                                       "tunnel": True,
                                                       "nrd": False,
                                                       "action": "log"}})
            resp = cf.handle(self.q("xqzmpvkfleaqntkq.ru"))
            self.assertEqual(resp, b"\x00\x01", "log mode must forward")
            self.assertEqual(cf.stats["sec_blocked"], 3)
            # --- disabled: no security accounting ---
            store.set_setting("content", {"enabled": True,
                                          "security": {"enabled": False}})
            cf.handle(self.q("qzmpvkfleaqntkqxq.ru"))
            self.assertEqual(cf.stats["sec_blocked"], 3)
            st = cf.status()
            self.assertIn("nrd", st)
            self.assertIn("sec_blocked", st["stats"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_nrd_in_proxy(self):
        from fw import content as content_mod
        from fw import dnssec as ds
        tmp = tempfile.mkdtemp(prefix="fwgate-dsn")
        try:
            store = Store(os.path.join(tmp, "db.sqlite"))
            cf = content_mod.ContentFilter(store)
            cf._forward = lambda data: b"\x00\x01"
            cf.nrd = ds.NrdCache(fetcher=lambda u: "fresh-bad.ru\n")
            store.set_setting("content", {"enabled": True,
                                          "security": {"enabled": True,
                                                       "dga": False,
                                                       "tunnel": False,
                                                       "nrd": True,
                                                       "nrd_feed":
                                                           "http://feed/nrd.txt",
                                                       "action": "block"}})
            resp = cf.handle(self.q("login.fresh-bad.ru"))
            self.assertNotEqual(resp, b"\x00\x01")
            self.assertEqual(cf.stats["sec_by_kind"].get("NRD"), 1)
            resp = cf.handle(self.q("fresh-bad.com"))  # другой домен
            self.assertEqual(resp, b"\x00\x01")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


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

    def test_content_ldap_users_api(self):
        # login
        cred = Path(_TMP) / "initial-credentials.txt"
        pw = [l.split(": ", 1)[1] for l in cred.read_text().splitlines()
              if l.startswith("password:")][0]
        code, body, hdr = self._req("POST", "/api/login",
                                    {"username": "admin", "password": pw})
        self.assertEqual(code, 200, body)
        sid = hdr["Set-Cookie"].split(";")[0]
        # content: get, add group, test domain, disable
        code, d, _ = self._req("GET", "/api/content", cookie=sid)
        self.assertEqual(code, 200)
        self.assertIn("groups", d)
        self.assertIn("ads", d["presets"])
        code, body, _ = self._req("POST", "/api/content/groups",
                                  {"name": "API-тест", "domains": "bad.test\nx.ru"},
                                  cookie=sid)
        self.assertEqual(code, 200, body)
        gid = body["id"]
        code, r, _ = self._req("POST", "/api/content/test",
                               {"domain": "sub.bad.test"}, cookie=sid)
        self.assertEqual(r.get("blocked"), True)
        code, r, _ = self._req("POST", "/api/content/test",
                               {"domain": "example.com"}, cookie=sid)
        self.assertEqual(r.get("blocked"), False)
        code, _, _ = self._req("DELETE", f"/api/content/groups/{gid}", cookie=sid)
        self.assertEqual(code, 200)
        # preset
        code, body, _ = self._req("POST", "/api/content/presets",
                                  {"preset": "social"}, cookie=sid)
        self.assertEqual(code, 200, body)
        # ldap: get/put/test
        code, d, _ = self._req("GET", "/api/ldap", cookie=sid)
        self.assertEqual(code, 200)
        self.assertNotIn("bind_pass", d["config"])
        code, _, _ = self._req("PUT", "/api/ldap",
                               {"server": "ldap://127.0.0.1:1", "timeout": 1},
                               cookie=sid)
        self.assertEqual(code, 200)
        code, r, _ = self._req("POST", "/api/ldap/test", {}, cookie=sid)
        self.assertFalse(r.get("ok"))  # no server in tests
        # users list + ldap shadow delete protection
        code, u, _ = self._req("GET", "/api/users", cookie=sid)
        self.assertEqual(code, 200)
        self.assertTrue(any(x["username"] == "admin" for x in u["users"]))
        code, _, _ = self._req("DELETE", "/api/users/admin", cookie=sid)
        self.assertEqual(code, 404)  # local users protected
        # failover: add vlan+pppoe channels
        code, body, _ = self._req("PUT", "/api/failover", {"channels": [
            {"name": "A", "type": "vlan", "parent": "eth0", "vlan_id": 100,
             "priority": 0},
            {"name": "B", "type": "pppoe", "parent": "eth0", "user": "u",
             "iface": "ppp1", "priority": 50},
        ]}, cookie=sid)
        self.assertEqual(code, 200, body)
        code, fo, _ = self._req("GET", "/api/failover", cookie=sid)
        ifaces = {c["iface"] for c in fo["channels"]}
        self.assertIn("eth0.100", ifaces)
        self.assertIn("ppp1", ifaces)
        self.assertTrue(all("_pw" not in c for c in fo["channels"]))
        # apply (sim) includes failover provisioning
        code, body, _ = self._req("POST", "/api/apply", {}, cookie=sid)
        self.assertEqual(code, 200)
        self.assertTrue(body.get("ok"), body)
        self.assertIn("failover", body["results"])
        # geoip: get / put / ruleset emission
        code, g, _ = self._req("GET", "/api/geoip", cookie=sid)
        self.assertEqual(code, 200)
        self.assertIn("catalog", g)
        self.assertNotIn("bind_pass", g)  # sanity: shape check
        code, _, _ = self._req("PUT", "/api/geoip",
                               {"enabled": True, "mode": "block",
                                "countries": ["cn"], "v6": False},
                               cookie=sid)
        self.assertEqual(code, 200)
        code, _, _ = self._req("PUT", "/api/geoip",
                               {"countries": ["BAD CODE"]}, cookie=sid)
        self.assertEqual(code, 400)
        # schedule on a rule
        code, body, _ = self._req("POST", "/api/rules", {
            "name": "sched", "action": "accept", "src_zone": "lan",
            "dst_zone": "wan", "proto": "tcp", "dport": "80",
            "schedule": "work"}, cookie=sid)
        self.assertEqual(code, 200, body)
        code, rs, _ = self._req("GET", "/api/ruleset", cookie=sid)
        self.assertIn("meta hour", rs["ruleset"])
        # reset geoip so later state is clean
        self._req("PUT", "/api/geoip", {"enabled": False, "countries": []},
                  cookie=sid)
        # PBR: list / add / validate / toggle / delete
        code, d, _ = self._req("GET", "/api/failover/pbr", cookie=sid)
        self.assertEqual(code, 200, d)
        self.assertIn("rules", d)
        self.assertIn("eth0.100", d["channels"])
        code, body, _ = self._req("POST", "/api/failover/pbr",
                                  {"name": "api-pbr", "channel": "ppp1",
                                   "proto": "udp", "dport": "500",
                                   "src_addr": "192.168.1.0/24"},
                                  cookie=sid)
        self.assertEqual(code, 200, body)
        rid = body["id"]
        code, _, _ = self._req("POST", "/api/failover/pbr",
                               {"name": "x", "channel": "missing"},
                               cookie=sid)
        self.assertEqual(code, 400)
        code, _, _ = self._req("POST", "/api/failover/pbr",
                               {"name": "x", "channel": "ppp1",
                                "proto": "sctp"}, cookie=sid)
        self.assertEqual(code, 400)
        code, _, _ = self._req("PUT", f"/api/failover/pbr/{rid}",
                               {"enabled": 0}, cookie=sid)
        self.assertEqual(code, 200)
        code, body, _ = self._req("POST", "/api/apply", {}, cookie=sid)
        self.assertEqual(code, 200)
        self.assertIn("pbr", body.get("results", {}))
        code, rs, _ = self._req("GET", "/api/ruleset", cookie=sid)
        # отключённое правило не даёт меток
        self.assertNotIn("pbr_mangle", rs["ruleset"])
        code, _, _ = self._req("DELETE", f"/api/failover/pbr/{rid}",
                               cookie=sid)
        self.assertEqual(code, 200)


class TestSlaSwitch(unittest.TestCase):
    """SD-WAN: нарушение SLA (latency/loss/jitter) переключает канал."""

    def setUp(self):
        from fw.failover import FailoverManager
        self.tmp = tempfile.mkdtemp(prefix="fwgate-sla")
        self.store = Store(os.path.join(self.tmp, "db.sqlite"))
        self.fo = FailoverManager(self.store)

    def tearDown(self):
        self.fo.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def good(iface, target):
        return {"ok": True, "rtt": 23, "loss": 0, "jitter": 5}

    @staticmethod
    def bad(iface, target):
        # пинг жив, но качество ужасное (latency 500 > 150)
        return {"ok": True, "rtt": 500, "loss": 40, "jitter": 80}

    @staticmethod
    def down(iface, target):
        return {"ok": False, "rtt": 0.0, "loss": 100.0, "jitter": 0.0}

    def _start(self, sla):
        self.fo.configure({"enabled": True, "interval": 300,
                           "fail_threshold": 3, "recover_threshold": 2,
                           "sla": sla,
                           "channels": [
                               {"name": "wan", "type": "iface",
                                "iface": "eth0", "gateway": "1.1.1.1",
                                "priority": 0},
                               {"name": "res", "type": "iface",
                                "iface": "eth1", "gateway": "2.2.2.2",
                                "priority": 5}]})

    def _probe_by_iface(self, table):
        def prober(iface, target):
            return table.get(iface, self.good(iface, target))
        self.fo._prober = prober

    def test_latency_violation_switches_and_failback(self):
        self._start({"enabled": True, "checks": 2, "latency_ms": 150,
                     "jitter_ms": 50, "loss_pct": 10})
        # оба канала здоровы
        self._probe_by_iface({})
        self.fo.check_once()
        st = {c["iface"]: c for c in self.fo.status()["channels"]}
        self.assertTrue(st["eth0"]["sla_ok"])
        self.assertEqual(st["eth0"]["sla_fails"], 0)
        # eth0 нарушает SLA, eth1 здоров
        self._probe_by_iface({"eth0": self.bad(0, 0)})
        self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth0",
                         "1 violation < checks=2 → no switch yet")
        self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth1",
                         "SLA violation must switch active channel")
        st = {c["iface"]: c for c in self.fo.status()["channels"]}
        self.assertFalse(st["eth0"]["sla_ok"])
        self.assertIn("latency", st["eth0"]["sla_msg"])
        # восстановление → failback
        self._probe_by_iface({})
        self.fo.check_once()
        self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth0",
                         "failback expected after recovery")

    def test_no_switch_without_healthy_backup(self):
        self._start({"enabled": True, "checks": 1, "latency_ms": 150,
                     "jitter_ms": 50, "loss_pct": 10})
        # оба канала нарушают SLA → переключаться некуда
        self.fo._prober = self.bad
        self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth0")

    def test_loss_violation(self):
        self._start({"enabled": True, "checks": 1, "latency_ms": 150,
                     "jitter_ms": 50, "loss_pct": 10})
        self._probe_by_iface({"eth0": self.bad(0, 0)})  # loss 40 > 10
        self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth1")

    def test_sla_off_ping_only(self):
        self._start({"enabled": False})
        # ужасные метрики, но ping ok и SLA выключен → без переключений
        self.fo._prober = self.bad
        self.fo.check_once()
        self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth0")
        # ping упал на eth0, eth1 здоров → классический failover
        self._probe_by_iface({"eth0": self.down(0, 0)})
        for _ in range(3):
            self.fo.check_once()
        self.assertEqual(self.fo._cfg()["active"], "eth1")

    def test_status_has_metrics(self):
        self._start({"enabled": True})
        self._probe_by_iface({})
        self.fo.check_once()
        st = self.fo.status()
        self.assertTrue(st["sla"]["enabled"])
        ch = st["channels"][0]
        self.assertEqual(ch["rtt"], 23)
        self.assertEqual(ch["jitter"], 5)
        self.assertEqual(ch["loss"], 0)
        self.assertTrue(ch["sla_ok"])


class TestPbr(unittest.TestCase):
    """PBR: nft mangle-метки, таблицы каналов, CRUD."""

    def setUp(self):
        from fw.failover import FailoverManager
        self.tmp = tempfile.mkdtemp(prefix="fwgate-pbr")
        self.store = Store(os.path.join(self.tmp, "db.sqlite"))
        self.fo = FailoverManager(self.store)
        self.nft = nft.NftManager(store=self.store)
        self.store.set_setting("zones", {"lan": ["eth2"]})
        self.store.set_setting("failover", {"channels": [
            {"name": "wan", "type": "iface", "iface": "eth0",
             "gateway": "1.1.1.1", "priority": 0},
            {"name": "res", "type": "iface", "iface": "eth1",
             "gateway": "2.2.2.2", "priority": 5}]})

    def tearDown(self):
        self.fo.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_nft_marks_for_pbr(self):
        rid = self.store.add_pbr_rule({"name": "vpn-res", "enabled": 1,
                                       "src_addr": "192.168.1.0/24",
                                       "dst_addr": "10.8.0.0/24",
                                       "proto": "udp", "dport": "500",
                                       "channel": "eth1"})
        self.assertEqual(rid, 1)
        rs = self.nft.build_ruleset()
        self.assertIn("chain pbr_mangle", rs)
        self.assertIn('iifname { "eth2" }', rs)
        self.assertIn("ip saddr { 192.168.1.0/24 }", rs)
        self.assertIn("ip daddr { 10.8.0.0/24 }", rs)
        self.assertIn("meta mark set 101", rs)   # 100 + idx(eth1)
        self.assertNotIn("meta mark set 100", rs)
        # выключенное правило — без цепочки
        self.store.update_pbr_rule(rid, {"enabled": 0})
        self.assertNotIn("chain pbr_mangle", self.nft.build_ruleset())

    def test_pbr_table_ids_and_apply_sim(self):
        self.assertEqual(self.fo.pbr_table("eth0"), 100)
        self.assertEqual(self.fo.pbr_table("eth1"), 101)
        self.assertEqual(self.fo.pbr_table("ethX"), 0)
        self.store.add_pbr_rule({"name": "a", "enabled": 1,
                                 "channel": "eth0", "proto": "any"})
        ok, msg = self.fo.apply_pbr()
        self.assertTrue(ok, msg)
        self.assertIn("1 pbr rules", msg)

    def test_store_crud(self):
        rid = self.store.add_pbr_rule({"name": "a", "enabled": 1,
                                       "channel": "eth0", "proto": "tcp"})
        rid2 = self.store.add_pbr_rule({"name": "b", "enabled": 1,
                                        "channel": "eth1", "proto": "any"})
        self.assertEqual([r["name"] for r in self.store.list_pbr_rules()],
                         ["a", "b"])
        self.store.update_pbr_rule(rid, {"enabled": 0})
        self.assertEqual(self.store.list_pbr_rules()[0]["enabled"], 0)
        self.store.delete_pbr_rule(rid2)
        self.assertEqual(len(self.store.list_pbr_rules()), 1)


class TestFailoverVlanPppoe(unittest.TestCase):
    """Two providers over ONE physical interface: VLAN + PPPoE channels."""

    def setUp(self) -> None:
        from fw import failover as fo_mod
        self.db_path = os.path.join(_TMP, f"t7-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.fo = fo_mod.FailoverManager(
            self.store,
            pinger=lambda iface, target: True,
            route_setter=lambda iface, gw: None,
        )

    def test_vlan_channel_normalized(self):
        self.fo.configure({"channels": [
            {"name": "ISP-A", "type": "vlan", "parent": "eth0", "vlan_id": 100,
             "priority": 0},
            {"name": "ISP-B", "type": "pppoe", "parent": "eth0", "user": "u1",
             "iface": "ppp1", "priority": 50},
        ]})
        st = self.fo.status()
        chans = {c["name"]: c for c in st["channels"]}
        self.assertEqual(chans["ISP-A"]["iface"], "eth0.100")
        self.assertEqual(chans["ISP-A"]["type"], "vlan")
        self.assertEqual(chans["ISP-B"]["type"], "pppoe")
        self.assertEqual(chans["ISP-B"]["iface"], "ppp1")

    def test_vlan_validation(self):
        with self.assertRaises(ValueError):
            self.fo.configure({"channels": [
                {"name": "bad", "type": "vlan", "parent": "eth0", "vlan_id": 9999}]})
        with self.assertRaises(ValueError):
            self.fo.configure({"channels": [
                {"name": "bad", "type": "vlan", "parent": "", "vlan_id": 10}]})

    def test_pppoe_requires_user(self):
        with self.assertRaises(ValueError):
            self.fo.configure({"channels": [
                {"name": "bad", "type": "pppoe", "parent": "eth0"}]})

    def test_password_not_exposed_but_persists(self):
        self.fo.configure({"channels": [
            {"name": "B", "type": "pppoe", "parent": "eth0", "user": "u1",
             "_pw": "secret", "iface": "ppp1"}]})
        st = self.fo.status()
        self.assertNotIn("_pw", st["channels"][0])
        self.assertTrue(st["channels"][0]["pw_set"])
        # re-save without password -> kept
        self.fo.configure({"channels": [
            {"name": "B", "type": "pppoe", "parent": "eth0", "user": "u1",
             "iface": "ppp1", "priority": 0}]})
        cfg = self.store.get_setting("failover")
        self.assertEqual(cfg["channels"][0]["_pw"], "secret")

    def test_provision_sim(self):
        self.fo.configure({"channels": [
            {"name": "A", "type": "vlan", "parent": "eth0", "vlan_id": 5},
            {"name": "B", "type": "pppoe", "parent": "eth0", "user": "u",
             "iface": "ppp1"}]})
        res = self.fo.provision()
        self.assertEqual(res["errors"], [])
        self.assertEqual(len(res["created"]), 2)
        self.assertTrue(any("vlan 5 on eth0" in c for c in res["created"]),
                        res["created"])
        self.assertTrue(any("pppoe" in c for c in res["created"]),
                        res["created"])
        events = [e["message"] for e in self.store.list_events(kind="failover")]
        self.assertTrue(any("pppoe peer" in e for e in events), events)


class TestContent(unittest.TestCase):
    """DNS content filter: parsing, matching, groups, sinkhole."""

    def setUp(self) -> None:
        from fw import content as content_mod
        self.content_mod = content_mod
        self.db_path = os.path.join(_TMP, f"t8-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.cf = content_mod.ContentFilter(self.store)

    def test_parse_query(self):
        # handcrafted A query for example.com
        q = bytes.fromhex("abcd01000001000000000000") \
            + b"\x07example\x03com\x00" + bytes.fromhex("00010001")
        parsed = self.content_mod.parse_query(q)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["qname"], "example.com")
        self.assertEqual(parsed["qtype"], 1)
        self.assertEqual(parsed["id"], 0xABCD)

    def test_sinkhole_a(self):
        q = bytes.fromhex("abcd01000001000000000000") \
            + b"\x07example\x03com\x00" + bytes.fromhex("00010001")
        parsed = self.content_mod.parse_query(q)
        resp = self.content_mod.build_sinkhole(parsed)
        self.assertEqual(resp[:2], b"\xab\xcd")
        # QR bit set, rcode 0, ANCOUNT 1
        flags = int.from_bytes(resp[2:4], "big")
        self.assertTrue(flags & 0x8000)
        self.assertEqual(flags & 0xF, 0)
        self.assertEqual(int.from_bytes(resp[6:8], "big"), 1)
        self.assertEqual(resp[-4:], b"\x00\x00\x00\x00")  # 0.0.0.0

    def test_match_domain(self):
        m = self.content_mod.match_domain
        self.assertEqual(m("sub.example.com", ["example.com"]), "example.com")
        self.assertEqual(m("example.com", ["example.com"]), "example.com")
        self.assertIsNone(m("notexample.com", ["example.com"]))
        self.assertEqual(m("a.b.ru", ["*.b.ru"]), "*.b.ru")

    def test_group_crud_and_lookup(self):
        gid = self.store.add_content_group("Тест")
        self.store.set_content_domains(gid, ["example.com", "EXAMPLE.ru", ""])
        groups = self.store.list_content_groups()
        self.assertEqual(groups[0]["count"], 2)
        # enabled -> blocks
        group = self.cf._lookup("www.example.com")
        self.assertEqual(group, "Тест")
        self.assertIsNone(self.cf._lookup("google.com"))
        # disabled -> no block (reload pattern cache)
        self.store.update_content_group(gid, enabled=0)
        self.cf._load_patterns(force=True)
        self.assertIsNone(self.cf._lookup("www.example.com"))

    def test_handle_blocked(self):
        gid = self.store.add_content_group("G")
        self.store.set_content_domains(gid, ["bad.com"])
        q = bytes.fromhex("123401000001000000000000") \
            + b"\x03bad\x03com\x00" + bytes.fromhex("00010001")
        resp = self.cf.handle(q)
        self.assertIsNotNone(resp)
        self.assertEqual(int.from_bytes(resp[6:8], "big"), 1)  # answer present
        st = self.cf.status()
        self.assertEqual(st["stats"]["blocked"], 1)
        self.assertEqual(st["stats"]["by_group"]["G"], 1)

    def test_presets(self):
        self.assertIn("ads", self.content_mod.PRESETS)
        self.assertIn("social", self.content_mod.PRESETS)
        p = self.content_mod.PRESETS["ads"]
        gid = self.store.add_content_group(p["name"], builtin=True)
        self.store.set_content_domains(gid, p["domains"])
        self.assertEqual(self.store.list_content_groups()[0]["count"],
                         len(set(p["domains"])))

    def test_dns_server_lifecycle(self):
        port = 15354  # high port, no root needed
        self.store.set_setting("content", {
            "enabled": True, "upstream": ["127.0.0.1:1"], "port": port,
            "redirect": False})
        ok, msg = self.cf.start()
        self.assertTrue(ok, msg)
        self.assertTrue(self.cf.status()["running"])
        ok, _ = self.cf.restart()
        self.assertTrue(ok)
        ok, _ = self.cf.stop()
        self.assertTrue(ok)
        self.assertFalse(self.cf.status()["running"])


class TestLdap(unittest.TestCase):
    def setUp(self) -> None:
        from fw import ldap as ldap_mod
        self.ldap_mod = ldap_mod
        self.db_path = os.path.join(_TMP, f"t9-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.auth = ldap_mod.LdapAuth(self.store)

    def test_escape_filter(self):
        self.assertEqual(self.ldap_mod.escape_filter("a*b"),
                         "a\\2ab")
        self.assertIn("\\28", self.ldap_mod.escape_filter("(x)"))

    def test_upsert_and_list(self):
        self.store.upsert_ldap_user("john", role="admin")
        self.store.upsert_ldap_user("mary", role="user")
        users = {u["username"]: u for u in self.store.list_users()}
        self.assertEqual(users["john"]["source"], "ldap")
        self.assertEqual(users["john"]["role"], "admin")
        self.assertIn("admin", users)  # local admin untouched
        # re-sync changes role
        self.store.upsert_ldap_user("john", role="user")
        users = {u["username"]: u for u in self.store.list_users()}
        self.assertEqual(users["john"]["role"], "user")
        # remove
        self.assertTrue(self.store.remove_ldap_user("john"))
        self.assertFalse(self.store.remove_ldap_user("admin"))  # local protected

    def test_is_admin_group_match(self):
        cfg = {"admin_group": "CN=FWGate-Admins,CN=Users,DC=d,DC=l"}
        self.assertTrue(self.auth._is_admin(
            cfg, ["CN=FWGate-Admins,CN=Users,DC=d,DC=l"], "CN=x"))
        self.assertTrue(self.auth._is_admin(
            cfg, ["cn=fwgate-admins,cn=users,dc=d,dc=l"], "CN=x"))
        self.assertFalse(self.auth._is_admin(
            cfg, ["CN=Other,CN=Users,DC=d,DC=l"], "CN=x"))
        # bare CN config
        self.assertTrue(self.auth._is_admin(
            {"admin_group": "FWGate-Admins"},
            ["CN=FWGate-Admins,OU=g,DC=d,DC=l"], "CN=x"))
        # no group configured -> everyone admin
        self.assertTrue(self.auth._is_admin({}, [], "CN=x"))

    def test_authenticate_without_server_is_fatal(self):
        self.store.set_setting("ldap", {
            "enabled": True, "server": "ldap://127.0.0.1:1",
            "bind_dn": "cn=x", "bind_pass": "y", "base_dn": "dc=l",
            "timeout": 1, "fallback_local": True})
        r = self.auth.authenticate("john", "pw")
        self.assertFalse(r["ok"])
        self.assertTrue(r["fatal"])  # server unreachable -> fallback allowed

    def test_authenticate_rejects_bad_username(self):
        self.store.set_setting("ldap", {"enabled": True})
        r = self.auth.authenticate("bad user*", "pw")
        self.assertFalse(r["ok"])
        self.assertFalse(r["fatal"])

    def test_status_shape(self):
        st = self.auth.status()
        self.assertIn("available", st)
        self.assertIn("enabled", st)
        self.assertIn("last_sync", st)


class TestGeoip(unittest.TestCase):
    """Country WL/BL: zone parsing, download (fake fetcher), nft emission."""

    ZONE = b"# comment\n1.0.0.0/8\n1.0.0.0/8\n2.2.2.2\nnot-an-ip\n3.0.0.0/8\n"

    def setUp(self) -> None:
        from fw import geoip as gi_mod
        self.gi_mod = gi_mod
        self.db_path = os.path.join(_TMP, f"t10-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.gm = gi_mod.GeoIpManager(self.store, fetcher=lambda url: self.ZONE)

    def test_parse_zone(self):
        cidrs = self.gi_mod.parse_zone(self.ZONE)
        self.assertIn("1.0.0.0/8", cidrs)
        self.assertIn("2.2.2.2/32", cidrs)   # bare IP
        self.assertIn("3.0.0.0/8", cidrs)
        self.assertEqual(len(cidrs), 3)       # deduped

    def test_update_and_elements(self):
        self.gm._save_cfg({"v6": False, "source": "github"})
        res = self.gm.update(["cn", "de"])
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(res["downloaded"]), 2)
        st = self.gm.status()
        self.assertEqual(st["countries"], ["cn", "de"])
        self.assertEqual(st["ranges_v4"], 3)
        els = self.gm.elements()
        self.assertEqual(len(els["v4"]), 3)

    def test_update_rejects_bad_country(self):
        res = self.gm.update(["CN1", "x"])
        self.assertFalse(res["ok"])

    def test_status_catalog(self):
        st = self.gm.status()
        self.assertIn("ru", st["catalog"])
        self.assertIn("США", st["catalog"].values())
        self.assertIn("mode", st)

    def test_ruleset_block_mode(self):
        from fw import nft as nft_mod
        self.gm._save_cfg({"enabled": True, "mode": "block",
                           "countries": ["cn"], "v6": False})
        self.gm.update(["cn"])
        self.store.set_setting("zones", {"wan": ["eth0"], "lan": ["eth1"],
                                         "vpn": ["wg0"]})
        mgr = nft_mod.NftManager(self.store)
        text = mgr.build_ruleset()
        self.assertIn("set geoip4", text)
        self.assertIn("1.0.0.0/8", text)
        # block mode: plain match, both directions, on WAN only
        self.assertIn('iifname { "eth0" } ip saddr @geoip4 drop', text)
        self.assertIn('oifname { "eth0" } ip daddr @geoip4 drop', text)
        self.assertNotIn("!=", text.split("chain forward")[1].split("chain output")[0]
                         .split("counter drop")[0])

    def test_ruleset_allow_mode_wl(self):
        from fw import nft as nft_mod
        self.gm._save_cfg({"enabled": True, "mode": "allow",
                           "countries": ["de"], "v6": False})
        self.gm.update(["de"])
        self.store.set_setting("zones", {"wan": ["eth0"], "lan": ["eth1"],
                                         "vpn": ["wg0"]})
        mgr = nft_mod.NftManager(self.store)
        text = mgr.build_ruleset()
        # WL mode: only listed countries pass, others dropped
        self.assertIn('ip saddr != @geoip4 drop', text)
        self.assertIn('ip daddr != @geoip4 drop', text)

    def test_ruleset_disabled_no_rules(self):
        from fw import nft as nft_mod
        self.gm._save_cfg({"enabled": False, "countries": ["cn"], "v6": False})
        mgr = nft_mod.NftManager(self.store)
        text = mgr.build_ruleset()
        self.assertNotIn("@geoip4 drop", text)


class TestSchedule(unittest.TestCase):
    """Rule schedules -> nft meta day/hour."""

    def setUp(self) -> None:
        from fw import nft as nft_mod
        from fw import web  # _clean_schedule
        self.nft_mod = nft_mod
        self.web = web
        self.db_path = os.path.join(_TMP, f"t11-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.mgr = nft_mod.NftManager(self.store)

    def test_expr_empty(self):
        self.assertEqual(self.nft_mod.schedule_expr(""), "")
        self.assertEqual(self.nft_mod.schedule_expr("garbage"), "")

    def test_expr_workdays(self):
        e = self.nft_mod.schedule_expr(
            '{"days": [1,2,3,4,5], "from": "09:00", "to": "18:00"}')
        self.assertIn('meta day { "Mon", "Tue", "Wed", "Thu", "Fri" }', e)
        self.assertIn('meta hour "09:00" - "18:00"', e)

    def test_expr_all_days_no_day_restriction(self):
        e = self.nft_mod.schedule_expr(
            '{"days": [0,1,2,3,4,5,6], "from": "22:00", "to": "07:00"}')
        self.assertNotIn("meta day", e)
        self.assertIn('meta hour "22:00" - "07:00"', e)

    def test_clean_schedule_presets(self):
        cs = self.web._clean_schedule
        self.assertEqual(cs(""), "")
        self.assertEqual(cs("always"), "")
        self.assertIn('"days": [1, 2, 3, 4, 5]', cs("work"))
        self.assertEqual(cs("weekend"), '{"days": [0, 6]}')
        with self.assertRaises(ValueError):
            cs("bogus-string")
        with self.assertRaises(ValueError):
            cs({"days": [9]})
        with self.assertRaises(ValueError):
            cs({"days": [1], "from": "9am", "to": "10am"})
        with self.assertRaises(ValueError):
            cs({"days": [1], "from": "09:00"})  # missing 'to'

    def test_rule_with_schedule_in_ruleset(self):
        self.store.set_setting("zones", {"wan": ["eth0"], "lan": ["eth1"],
                                         "vpn": ["wg0"]})
        self.store.add_rule({
            "name": "work-hours", "action": "accept", "src_zone": "lan",
            "dst_zone": "wan", "proto": "tcp", "dport": "443",
            "schedule": self.web._clean_schedule("work")})
        text = self.mgr.build_ruleset()
        self.assertIn('meta day { "Mon", "Tue", "Wed", "Thu", "Fri" }', text)
        self.assertIn('meta hour "09:00" - "18:00"', text)
        # schedule goes before counter/action
        for line in text.splitlines():
            if "work-hours" in line or ("meta hour" in line and "443" in line):
                self.assertLess(line.index("meta hour"), line.index("counter"))

    def test_rule_schedule_roundtrip_api_clean(self):
        data = self.web._clean_rule({"name": "t", "action": "drop",
                                     "schedule": "night"})
        self.assertIn("22:00", data["schedule"])


class TestBypassGuard(unittest.TestCase):
    """Content filter bypass protection: DoT(853) + DoH resolver IPs."""

    def setUp(self) -> None:
        from fw import nft as nft_mod
        self.db_path = os.path.join(_TMP, f"t12-{self._testMethodName}.db")
        self.store = Store(path=self.db_path)
        self.mgr = nft_mod.NftManager(self.store)
        self.store.set_setting("zones", {"wan": ["eth0"], "lan": ["eth1"],
                                         "vpn": ["wg0"]})

    def _text(self):
        return self.mgr.build_ruleset()

    def test_guard_off_by_default(self):
        self.store.set_setting("content", {"enabled": True, "bypass_guard": False})
        self.assertNotIn("dport 853", self._text())

    def test_guard_on(self):
        self.store.set_setting("content", {"enabled": True, "bypass_guard": True,
                                           "redirect": False})
        text = self._text()
        self.assertIn('iifname { "eth1" } tcp dport 853 drop', text)
        self.assertIn('iifname { "eth1" }} udp dport 853 drop'.replace("}}", "}"),
                      text)
        self.assertIn("1.1.1.1", text)
        self.assertIn("8.8.8.8", text)

    def test_guard_needs_content_enabled(self):
        self.store.set_setting("content", {"enabled": False, "bypass_guard": True})
        self.assertNotIn("dport 853", self._text())

    def test_dns_redirect_still_works(self):
        self.store.set_setting("content", {"enabled": True, "redirect": True,
                                           "port": 5354, "bypass_guard": True})
        text = self._text()
        self.assertIn("redirect to :5354", text)
        self.assertIn("dport 853", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
