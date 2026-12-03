"""FWGate HTTP API + static GUI server (stdlib only)."""
from __future__ import annotations

import json
import mimetypes
import re
import secrets
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional

from . import config, failover, nft, pppoe, protect, system, traffic, update, wg, wlan
from .store import Store

STATIC_DIR = Path(__file__).parent / "static"


def os_service_installed() -> bool:
    """True when FWGate runs as the systemd service (production install)."""
    import os
    import shutil
    if os.environ.get("FWGATE_NO_AUTORESTART"):
        return False
    return (os.geteuid() == 0 and shutil.which("systemctl") is not None
            and Path("/etc/systemd/system/fwgate.service").exists())

SESSIONS: dict[str, dict] = {}  # token -> {user, ts}
_sess_lock = threading.Lock()


def _valid_session(token: str) -> bool:
    with _sess_lock:
        s = SESSIONS.get(token)
        if not s:
            return False
        if time.time() - s["ts"] > config.SESSION_TTL:
            del SESSIONS[token]
            return False
        s["ts"] = time.time()
        return True


class App:
    def __init__(self) -> None:
        config.ensure_dirs()
        self.store = Store()
        self.nft = nft.NftManager(self.store)
        self.tc = traffic.TrafficManager(self.store)
        self.vpnm = wg.VpnManager(self.store)
        self.isp = pppoe.PppoeManager(self.store)
        self.protect = protect.ProtectManager(
            self.store,
            on_ban=lambda ip: self.nft.ban_ip(ip),
            on_unban=lambda ip: self.nft.unban_ip(ip),
        )
        self.wlan = wlan.WlanManager(self.store, on_change=self.mark_dirty)
        self.fo = failover.FailoverManager(self.store)
        self.update_info: dict = {}   # cached GitHub release check
        self.dirty = False  # config changed since last apply
        self._lock = threading.Lock()

    # ---------- lifecycle ----------
    def start_background(self) -> None:
        self.protect.start()
        self.fo.start()
        t = threading.Thread(target=self._poll_loop, daemon=True, name="fwgate-poll")
        t.start()
        t2 = threading.Thread(target=self._update_loop, daemon=True, name="fwgate-update")
        t2.start()

    def _poll_loop(self) -> None:
        while True:
            try:
                # expire bans -> update nft
                for ip in self.store.expire_bans():
                    self.nft.unban_ip(ip)
                    self.store.event("unban", f"Auto-unban (TTL) {ip}", src_ip=ip)
            except Exception:  # noqa: BLE001
                pass
            time.sleep(15)

    def mark_dirty(self) -> None:
        with self._lock:
            self.dirty = True

    def apply_all(self) -> dict:
        results = {}
        results["nft"] = self.nft.apply()
        results["tc"] = self.tc.apply()
        results["wg"] = self.vpnm.apply()
        results["wlan"] = self.wlan.apply()
        with self._lock:
            self.dirty = False
        return results

    # ---------- self-update ----------
    def _update_loop(self) -> None:
        """Periodically check GitHub for a newer release (auto-update)."""
        while True:
            try:
                cfg = self.store.get_setting("update") or {}
                if cfg.get("auto", True):
                    info = update.check_latest()
                    had = bool(self.update_info.get("update"))
                    self.update_info = info
                    if info.get("update") and not had:
                        self.store.event(
                            "update",
                            f"Доступна версия {info['version']} (build {info['build']}) — "
                            f"текущая {info['local_version']}-{info['local_build']}")
                        # auto-apply in live (installed) mode
                        if os_service_installed():
                            res = update.update()
                            if res.get("ok"):
                                self.store.event("update",
                                                 f"Авто-обновление до {res.get('tag')} выполнено"
                                                 + (" (сервис перезапущен)" if res.get("restarted")
                                                    else " (перезапустите сервис)"))
            except Exception as e:  # noqa: BLE001
                self.update_info = {"error": str(e)}
            hours = max(1, int((self.store.get_setting("update") or {}).get("check_hours", 6)))
            time.sleep(hours * 3600)


APP = App()


class Handler(BaseHTTPRequestHandler):
    server_version = "FWGate/0.1"
    protocol_version = "HTTP/1.1"

    # ---------- helpers ----------
    def log_message(self, fmt: str, *args: Any) -> None:  # quiet default logs
        pass

    def _json(self, obj: Any, code: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _err(self, msg: str, code: int = 400) -> None:
        self._json({"error": msg}, code)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return {}

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _authed(self) -> bool:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        tok = cookie.get("fwgate_sid")
        return bool(tok and _valid_session(tok.value))

    def _route(self, method: str) -> Optional[tuple[re.Pattern, Callable]]:
        return ROUTES.get(method)

    # ---------- dispatch ----------
    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        # static files (no auth for /static assets and login)
        if method == "GET" and (path == "/" or path.startswith("/static/")):
            return self._serve_static(path)

        entry = ROUTES.get(method, [])
        for pattern, func in entry:
            m = pattern.match(path)
            if m:
                # auth check for API except login
                if path != "/api/login" and not self._authed():
                    return self._err("unauthorized", 401)
                try:
                    return func(self, m, query)
                except ValueError as e:
                    return self._err(str(e))
                except Exception as e:  # noqa: BLE001
                    return self._err(f"internal: {e}", 500)
        self._err("not found", 404)

    def _serve_static(self, path: str) -> None:
        rel = "index.html" if path == "/" else path[len("/static/"):]
        # prevent traversal
        target = (STATIC_DIR / rel).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(404)
            return
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)


# ================= routes =================
ROUTES: dict[str, list[tuple[re.Pattern, Callable]]] = {"GET": [], "POST": [], "PUT": [], "DELETE": []}


def route(method: str, pattern: str) -> Callable:
    def deco(fn: Callable) -> Callable:
        ROUTES[method].append((re.compile("^" + pattern + "$"), fn))
        return fn
    return deco


# ----- auth -----
@route("POST", r"/api/login")
def api_login(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    user = str(body.get("username", ""))
    pw = str(body.get("password", ""))
    ip = h._client_ip()
    if not user or not pw:
        return h._err("Введите логин и пароль")
    # brute-force protection on the GUI itself
    res = APP.protect.register_failure(ip, source="gui", reason="failed GUI login") \
        if not APP.store.check_user(user, pw) else {"banned": False}
    if res.get("banned"):
        return h._err("Слишком много попыток входа — ваш IP временно заблокирован", 429)
    if not APP.store.check_user(user, pw):
        APP.store.event("login", f"Failed login for '{user}'", src_ip=ip)
        return h._err("Неверный логин или пароль", 401)
    token = secrets.token_urlsafe(32)
    with _sess_lock:
        SESSIONS[token] = {"user": user, "ts": time.time()}
    APP.store.clear_attempts(ip)
    APP.store.event("login", f"User '{user}' logged in", src_ip=ip)
    resp = json.dumps({"ok": True, "user": user}).encode()
    h.send_response(200)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(resp)))
    h.send_header("Set-Cookie", f"fwgate_sid={token}; HttpOnly; SameSite=Strict; Path=/")
    h.end_headers()
    h.wfile.write(resp)


@route("POST", r"/api/logout")
def api_logout(h: Handler, m: re.Match, q: dict) -> None:
    cookie = SimpleCookie(h.headers.get("Cookie", ""))
    tok = cookie.get("fwgate_sid")
    if tok:
        with _sess_lock:
            SESSIONS.pop(tok.value, None)
    h.send_response(200)
    h.send_header("Content-Length", "2")
    h.end_headers()
    h.wfile.write(b"{}")


@route("POST", r"/api/password")
def api_password(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    old, new = str(body.get("old", "")), str(body.get("new", ""))
    cookie = SimpleCookie(h.headers.get("Cookie", ""))
    tok = cookie.get("fwgate_sid")
    user = SESSIONS.get(tok.value, {}).get("user", "") if tok else ""
    if not user or not APP.store.check_user(user, old):
        return h._err("Текущий пароль неверен", 403)
    if len(new) < 6:
        return h._err("Новый пароль — минимум 6 символов")
    APP.store.set_password(user, new)
    APP.store.event("system", f"Password changed for '{user}'")
    h._json({"ok": True})


# ----- status -----
@route("GET", r"/api/status")
def api_status(h: Handler, m: re.Match, q: dict) -> None:
    st = system.full_status(nft_mode=APP.nft.mode, wg_status=APP.vpnm.status())
    st["dirty"] = APP.dirty
    st["isp"] = APP.isp.status()
    st["protect"] = APP.protect.stats()
    st["version"] = config.APP_VERSION
    st["build"] = config.BUILD
    st["update"] = ({k: APP.update_info.get(k) for k in
                     ("update", "version", "build", "tag", "notes")}
                    if APP.update_info else {})
    h._json(st)


@route("GET", r"/api/ruleset")
def api_ruleset(h: Handler, m: re.Match, q: dict) -> None:
    h._json({"mode": APP.nft.mode, "ruleset": APP.nft.build_ruleset(),
             "apply_count": APP.nft.apply_count, "error": APP.nft.last_error})


@route("POST", r"/api/apply")
def api_apply(h: Handler, m: re.Match, q: dict) -> None:
    res = APP.apply_all()
    ok = all(v[0] for v in res.values())
    h._json({"ok": ok, "results": {k: {"ok": v[0], "msg": v[1]} for k, v in res.items()}})


# ----- settings / zones -----
@route("GET", r"/api/settings")
def api_settings(h: Handler, m: re.Match, q: dict) -> None:
    h._json({
        "zones": APP.store.get_setting("zones"),
        "mgmt": APP.store.get_setting("mgmt"),
        "wan": APP.store.get_setting("wan"),
        "protection": APP.store.get_setting("protection"),
        "wg": {k: v for k, v in (APP.store.get_setting("wg") or {}).items()
               if k not in ("private_key",)},
        "pppoe": {k: v for k, v in (APP.store.get_setting("pppoe") or {}).items()
                  if k != "pass"},
        "nft_mode": APP.nft.mode,
    })


@route("PUT", r"/api/settings")
def api_settings_put(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    changed = False
    for key in ("zones", "mgmt", "wan", "protection", "wg", "pppoe"):
        if key in body:
            val = body[key]
            if key == "wg" and isinstance(val, dict):
                val.pop("private_key", None)
                old = APP.store.get_setting("wg") or {}
                val.setdefault("private_key", old.get("private_key", ""))
                val.setdefault("public_key", old.get("public_key", ""))
            if key == "pppoe" and isinstance(val, dict) and not val.get("pass"):
                val["pass"] = (APP.store.get_setting("pppoe") or {}).get("pass", "")
            APP.store.set_setting(key, val)
            changed = True
    if changed:
        APP.mark_dirty()
        APP.store.event("system", "Settings updated")
    h._json({"ok": True, "dirty": APP.dirty})


# ----- firewall rules -----
RULE_FIELDS = ("name", "enabled", "src_zone", "dst_zone", "src_addr", "dst_addr",
               "proto", "dport", "action", "log", "nat", "nat_addr", "nat_port")


def _clean_rule(body: dict) -> dict:
    out = {}
    for k in RULE_FIELDS:
        if k in body:
            v = body[k]
            if k == "enabled" or k == "log":
                out[k] = 1 if v in (1, True, "1", "true") else 0
            elif k == "nat_port":
                out[k] = int(v or 0)
            else:
                out[k] = str(v)
    if "name" in out and not out["name"].strip():
        raise ValueError("Имя правила обязательно")
    if out.get("nat") not in (None, "none", "masquerade", "snat", "dnat"):
        raise ValueError("Недопустимый NAT-тип")
    if out.get("action") not in (None, "accept", "drop"):
        raise ValueError("Действие: accept|drop")
    return out


@route("GET", r"/api/rules")
def api_rules(h: Handler, m: re.Match, q: dict) -> None:
    h._json({"rules": APP.store.list_rules(),
             "zones": APP.store.get_setting("zones")})


@route("POST", r"/api/rules")
def api_rules_add(h: Handler, m: re.Match, q: dict) -> None:
    data = _clean_rule(h._body())
    rid = APP.store.add_rule(data)
    APP.mark_dirty()
    APP.store.event("system", f"Rule added: {data.get('name')}")
    h._json({"ok": True, "id": rid, "dirty": APP.dirty})


@route("PUT", r"/api/rules/(?P<rid>\d+)")
def api_rules_upd(h: Handler, m: re.Match, q: dict) -> None:
    data = _clean_rule(h._body())
    APP.store.update_rule(int(m.group("rid")), data)
    APP.mark_dirty()
    h._json({"ok": True, "dirty": APP.dirty})


@route("DELETE", r"/api/rules/(?P<rid>\d+)")
def api_rules_del(h: Handler, m: re.Match, q: dict) -> None:
    APP.store.delete_rule(int(m.group("rid")))
    APP.mark_dirty()
    h._json({"ok": True, "dirty": APP.dirty})


@route("POST", r"/api/rules/(?P<rid>\d+)/move")
def api_rules_move(h: Handler, m: re.Match, q: dict) -> None:
    delta = int(h._body().get("delta", 0))
    APP.store.move_rule(int(m.group("rid")), delta)
    APP.mark_dirty()
    h._json({"ok": True})


# ----- qos -----
@route("GET", r"/api/qos")
def api_qos(h: Handler, m: re.Match, q: dict) -> None:
    h._json({"queues": APP.store.list_qos(), "mode": APP.tc.mode})


@route("POST", r"/api/qos")
def api_qos_add(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    for f in ("name", "iface"):
        if not str(body.get(f, "")).strip():
            raise ValueError(f"Поле {f} обязательно")
    qid = APP.store.add_qos(body)
    APP.mark_dirty()
    h._json({"ok": True, "id": qid})


@route("PUT", r"/api/qos/(?P<qid>\d+)")
def api_qos_upd(h: Handler, m: re.Match, q: dict) -> None:
    APP.store.update_qos(int(m.group("qid")), h._body())
    APP.mark_dirty()
    h._json({"ok": True})


@route("DELETE", r"/api/qos/(?P<qid>\d+)")
def api_qos_del(h: Handler, m: re.Match, q: dict) -> None:
    APP.store.delete_qos(int(m.group("qid")))
    APP.mark_dirty()
    h._json({"ok": True})


# ----- protection -----
@route("GET", r"/api/protection")
def api_protect_get(h: Handler, m: re.Match, q: dict) -> None:
    h._json({
        "stats": APP.protect.stats(),
        "bans": APP.store.list_bans(),
        "whitelist": APP.store.list_whitelist(),
    })


@route("POST", r"/api/protection/ban")
def api_protect_ban(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    ip = str(body.get("ip", "")).strip()
    ttl = int(body.get("ttl_minutes", 60)) * 60
    APP.protect.ban(ip, reason=str(body.get("reason", "manual")), ttl_seconds=ttl)
    h._json({"ok": True})


@route("POST", r"/api/protection/unban")
def api_protect_unban2(h: Handler, m: re.Match, q: dict) -> None:
    ip = str(h._body().get("ip", "")).strip()
    APP.protect.unban(ip)
    h._json({"ok": True})


@route("POST", r"/api/protection/whitelist")
def api_protect_wl_add(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    ip = str(body.get("ip", "")).strip()
    comment = str(body.get("comment", ""))
    try:
        APP.protect.add_whitelist(ip, comment)
    except ValueError:
        return h._err("Некорректный IP/CIDR")
    APP.mark_dirty()
    h._json({"ok": True})


@route("DELETE", r"/api/protection/whitelist")
def api_protect_wl_del(h: Handler, m: re.Match, q: dict) -> None:
    ip = str(q.get("ip", "")).strip()
    if not ip:
        body = h._body()
        ip = str(body.get("ip", "")).strip()
    APP.protect.remove_whitelist(ip)
    APP.mark_dirty()
    h._json({"ok": True})


# ----- vpn -----
@route("GET", r"/api/vpn")
def api_vpn(h: Handler, m: re.Match, q: dict) -> None:
    peers = [{k: v for k, v in p.items() if k != "privkey"} for p in APP.store.list_peers()]
    h._json({"server": APP.vpnm.status(), "peers": peers,
             "client_config_url": "/api/vpn/peer/%s/config"})


@route("POST", r"/api/vpn/peers")
def api_vpn_add(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    name = str(body.get("name", "")).strip()
    if not name:
        raise ValueError("Имя пира обязательно")
    ip = str(body.get("ip", "")).strip() or APP.vpnm.next_client_ip()
    allowed = str(body.get("allowed", "")).strip()
    peer = APP.vpnm.add_peer(name, ip, allowed)
    APP.mark_dirty()
    h._json({"ok": True, "peer": peer})


@route("PUT", r"/api/vpn/peers/(?P<pid>\d+)")
def api_vpn_upd(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    data = {}
    for k in ("name", "ip", "allowed"):
        if k in body:
            data[k] = str(body[k])
    if "enabled" in body:
        data["enabled"] = 1 if body["enabled"] in (1, True, "1") else 0
    APP.store.update_peer(int(m.group("pid")), data)
    APP.mark_dirty()
    h._json({"ok": True})


@route("DELETE", r"/api/vpn/peers/(?P<pid>\d+)")
def api_vpn_del(h: Handler, m: re.Match, q: dict) -> None:
    APP.store.delete_peer(int(m.group("pid")))
    APP.mark_dirty()
    h._json({"ok": True})


@route("GET", r"/api/vpn/peer/(?P<pid>\d+)/config")
def api_vpn_conf(h: Handler, m: re.Match, q: dict) -> None:
    conf = APP.vpnm.client_config(int(m.group("pid")))
    if conf is None:
        return h._err("peer not found", 404)
    if q.get("format") == "text":
        data = conf.encode()
        h.send_response(200)
        h.send_header("Content-Type", "text/plain; charset=utf-8")
        h.send_header("Content-Length", str(len(data)))
        h.send_header("Content-Disposition", 'attachment; filename="wg-client.conf"')
        h.end_headers()
        h.wfile.write(data)
        return
    h._json({"config": conf})


@route("POST", r"/api/vpn/apply")
def api_vpn_apply(h: Handler, m: re.Match, q: dict) -> None:
    ok, msg = APP.vpnm.apply()
    h._json({"ok": ok, "msg": msg})


# ----- isp / pppoe -----
@route("GET", r"/api/isp")
def api_isp(h: Handler, m: re.Match, q: dict) -> None:
    h._json(APP.isp.status())


@route("POST", r"/api/isp/connect")
def api_isp_connect(h: Handler, m: re.Match, q: dict) -> None:
    ok, msg = APP.isp.connect()
    h._json({"ok": ok, "msg": msg}, 200 if ok else 500)


@route("POST", r"/api/isp/disconnect")
def api_isp_disconnect(h: Handler, m: re.Match, q: dict) -> None:
    ok, msg = APP.isp.disconnect()
    h._json({"ok": ok, "msg": msg})


# ----- events / logs -----
@route("GET", r"/api/events")
def api_events(h: Handler, m: re.Match, q: dict) -> None:
    limit = min(int(q.get("limit", 100)), 500)
    kind = q.get("kind", "")
    h._json({"events": APP.store.list_events(limit=limit, kind=kind)})


# ----- wlan (multiple APs) -----
@route("GET", r"/api/wlan")
def api_wlan(h: Handler, m: re.Match, q: dict) -> None:
    st = APP.wlan.status()
    # available wireless adapters
    import os as _os
    phys = []
    sysnet = "/sys/class/net"
    if _os.path.isdir(sysnet):
        for name in sorted(_os.listdir(sysnet)):
            if _os.path.exists(f"{sysnet}/{name}/wireless"):
                phys.append(name)
    st["adapters"] = phys
    h._json(st)


@route("POST", r"/api/wlan/aps")
def api_wlan_add(h: Handler, m: re.Match, q: dict) -> None:
    try:
        ap = APP.wlan.add_ap(h._body())
    except ValueError as e:
        return h._err(str(e))
    h._json({"ok": True, "ap": ap, "dirty": APP.dirty})


@route("PUT", r"/api/wlan/aps/(?P<aid>\d+)")
def api_wlan_upd(h: Handler, m: re.Match, q: dict) -> None:
    try:
        ap = APP.wlan.update_ap(int(m.group("aid")), h._body())
    except ValueError as e:
        return h._err(str(e))
    h._json({"ok": True, "ap": ap, "dirty": APP.dirty})


@route("POST", r"/api/wlan/aps/(?P<aid>\d+)/toggle")
def api_wlan_toggle(h: Handler, m: re.Match, q: dict) -> None:
    on = bool(h._body().get("enabled", True))
    try:
        ap = APP.wlan.set_enabled(int(m.group("aid")), on)
    except ValueError as e:
        return h._err(str(e))
    h._json({"ok": True, "ap": ap, "dirty": APP.dirty})


@route("DELETE", r"/api/wlan/aps/(?P<aid>\d+)")
def api_wlan_del(h: Handler, m: re.Match, q: dict) -> None:
    try:
        APP.wlan.remove_ap(int(m.group("aid")))
    except ValueError as e:
        return h._err(str(e))
    h._json({"ok": True, "dirty": APP.dirty})


# ----- failover (provider redundancy) -----
@route("GET", r"/api/failover")
def api_failover(h: Handler, m: re.Match, q: dict) -> None:
    h._json(APP.fo.status())


@route("PUT", r"/api/failover")
def api_failover_put(h: Handler, m: re.Match, q: dict) -> None:
    cfg = APP.fo.configure(h._body())
    h._json({"ok": True, "config": cfg})


@route("POST", r"/api/failover/check")
def api_failover_check(h: Handler, m: re.Match, q: dict) -> None:
    h._json(APP.fo.check_once())


@route("POST", r"/api/failover/switch")
def api_failover_switch(h: Handler, m: re.Match, q: dict) -> None:
    iface = str(h._body().get("iface", "")).strip()
    try:
        APP.fo.force_switch(iface)
    except ValueError as e:
        return h._err(str(e))
    except Exception as e:  # noqa: BLE001
        return h._err(f"route error: {e}", 500)
    h._json(APP.fo.status())


# ----- self-update -----
@route("GET", r"/api/update")
def api_update(h: Handler, m: re.Match, q: dict) -> None:
    # manual check is always fresh; fall back to cache only on error
    info = update.check_latest()
    if info.get("error") and APP.update_info and not APP.update_info.get("error"):
        info = APP.update_info
    else:
        APP.update_info = info
    h._json({
        **info,
        "local_version": config.APP_VERSION,
        "local_build": config.BUILD,
        "auto": bool((APP.store.get_setting("update") or {}).get("auto", True)),
        "service": os_service_installed(),
    })


@route("POST", r"/api/update/run")
def api_update_run(h: Handler, m: re.Match, q: dict) -> None:
    res = update.update()
    APP.store.event("update", f"Manual update: {res.get('tag', '?')} "
                              f"{'ok' if res.get('ok') else 'failed: ' + str(res.get('error', ''))}")
    h._json(res, 200 if res.get("ok") else 500)


@route("PUT", r"/api/update/settings")
def api_update_settings(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    patch = {}
    if "auto" in body:
        patch["auto"] = bool(body["auto"])
    if "check_hours" in body:
        patch["check_hours"] = max(1, int(body["check_hours"]))
    APP.store.set_setting("update", {**(APP.store.get_setting("update") or {}), **patch})
    h._json({"ok": True})


def serve(host: str = config.HTTP_HOST, port: int = config.HTTP_PORT) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd
