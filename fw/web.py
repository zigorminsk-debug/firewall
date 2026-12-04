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

from . import (config, content, failover, geoip, ldap, nft, pppoe, protect,
               system, traffic, update, wg, wlan)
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
        self.ldap = ldap.LdapAuth(self.store)
        self.content = content.ContentFilter(self.store)
        self.geoip = geoip.GeoIpManager(self.store)
        self.update_info: dict = {}   # cached GitHub release check
        self.dirty = False  # config changed since last apply
        self._lock = threading.Lock()

    # ---------- lifecycle ----------
    def start_background(self) -> None:
        self.protect.start()
        self.fo.start()
        if (self.store.get_setting("content") or {}).get("enabled"):
            ok, msg = self.content.start()
            if not ok:
                self.store.event("content", f"не удалось запустить: {msg}")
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
        prov = self.fo.provision()
        results["failover"] = (not prov["errors"],
                               ", ".join(prov["created"]) if prov["created"]
                               else ("ок" if not prov["errors"]
                                     else "; ".join(prov["errors"])[:200]))
        results["pbr"] = self.fo.apply_pbr()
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
    # auth order: LDAP (if enabled) -> local fallback
    auth_src = ""
    if APP.ldap.enabled():
        r = APP.ldap.authenticate(user, pw)
        if r["ok"]:
            auth_src = "ldap"
            APP.store.upsert_ldap_user(user, role="admin" if r["admin"] else "user")
        else:
            fallback = bool(APP.ldap.cfg().get("fallback_local", True))
            local_ok = APP.store.check_user(user, pw) if fallback else False
            if not local_ok:
                res = APP.protect.register_failure(ip, source="gui",
                                                   reason="failed GUI login")
                if res.get("banned"):
                    return h._err("Слишком много попыток входа — ваш IP временно заблокирован", 429)
                APP.store.event("login",
                                f"Failed login for '{user}'"
                                + (" (ldap unreachable)" if r.get("fatal") else " (ldap)"),
                                src_ip=ip)
                return h._err(r.get("reason") or "Неверный логин или пароль", 401)
            auth_src = "local"
    if not auth_src:
        if not APP.store.check_user(user, pw):
            res = APP.protect.register_failure(ip, source="gui",
                                               reason="failed GUI login")
            if res.get("banned"):
                return h._err("Слишком много попыток входа — ваш IP временно заблокирован", 429)
            APP.store.event("login", f"Failed login for '{user}'", src_ip=ip)
            return h._err("Неверный логин или пароль", 401)
        auth_src = "local"
    token = secrets.token_urlsafe(32)
    with _sess_lock:
        SESSIONS[token] = {"user": user, "ts": time.time()}
    APP.store.clear_attempts(ip)
    APP.store.event("login", f"User '{user}' logged in ({auth_src})", src_ip=ip)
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
               "proto", "dport", "action", "log", "nat", "nat_addr", "nat_port",
               "schedule")

_SCHEDULE_PRESETS = {
    "work": {"days": [1, 2, 3, 4, 5], "from": "09:00", "to": "18:00"},
    "night": {"days": [0, 1, 2, 3, 4, 5, 6], "from": "22:00", "to": "07:00"},
    "weekend": {"days": [0, 6]},
}


def _clean_schedule(v) -> str:
    """'' | preset name | dict/JSON -> canonical JSON ('' = always)."""
    if v in (None, "", "always"):
        return ""
    if isinstance(v, str) and v in _SCHEDULE_PRESETS:
        return json.dumps(_SCHEDULE_PRESETS[v])
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except json.JSONDecodeError:
            raise ValueError("Расписание: неверный формат") from None
    if not isinstance(v, dict):
        raise ValueError("Расписание: пусто или объект {days, from, to}")
    days = v.get("days") or []
    if not isinstance(days, list) or any(
            not isinstance(d, int) or not 0 <= d <= 6 for d in days):
        raise ValueError("Расписание: days — числа 0..6 (0 = вс)")
    hm = re.compile(r"^\d{1,2}:\d{2}$")
    fr, to = str(v.get("from") or ""), str(v.get("to") or "")
    for t in (fr, to):
        if t and not hm.match(t):
            raise ValueError("Расписание: время в формате HH:MM")
    if bool(fr) != bool(to):
        raise ValueError("Расписание: укажите и начало, и конец")
    return json.dumps({"days": sorted(set(days)), "from": fr, "to": to})


def _clean_rule(body: dict) -> dict:
    out = {}
    for k in RULE_FIELDS:
        if k in body:
            v = body[k]
            if k == "enabled" or k == "log":
                out[k] = 1 if v in (1, True, "1", "true") else 0
            elif k == "nat_port":
                out[k] = int(v or 0)
            elif k == "schedule":
                out[k] = _clean_schedule(v)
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


# ----- object aliases (groups of IPs/CIDRs used in rules) -----
def _clean_alias(body: dict, require_name: bool = True) -> dict:
    import ipaddress
    out = {}
    if "name" in body or require_name:
        name = str(body.get("name", "")).strip()
        if require_name and not name:
            raise ValueError("Имя обязательно")
        if name:
            if len(name) > 48:
                raise ValueError("Имя ≤ 48 символов")
            if any(c in name for c in "@,{}; \t"):
                raise ValueError("Имя без пробелов, @, запятых и скобок")
            out["name"] = name
    if "entries" in body or require_name:
        entries = str(body.get("entries", "")).strip()
        tokens = [t for t in re.split(r"[,\s;\n]+", entries) if t]
        for t in tokens:
            try:
                ipaddress.ip_network(t, strict=False)
            except ValueError:
                raise ValueError(f"Некорректный адрес: {t}") from None
        out["entries"] = entries
    if "comment" in body:
        out["comment"] = str(body.get("comment", "")).strip()[:120]
    return out


@route("GET", r"/api/aliases")
def api_aliases(h: Handler, m: re.Match, q: dict) -> None:
    h._json({"aliases": APP.store.list_aliases()})


@route("POST", r"/api/aliases")
def api_alias_add(h: Handler, m: re.Match, q: dict) -> None:
    try:
        data = _clean_alias(h._body())
    except ValueError as e:
        return h._err(str(e))
    if APP.store.get_alias(data["name"]):
        return h._err("Алиас с таким именем уже есть")
    aid = APP.store.add_alias(data)
    APP.mark_dirty()
    APP.store.event("system", f"Alias added: {data['name']}")
    h._json({"ok": True, "id": aid, "dirty": APP.dirty})


@route("PUT", r"/api/aliases/(?P<aid>\d+)")
def api_alias_upd(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    try:
        data = _clean_alias(body, require_name=False)
    except ValueError as e:
        return h._err(str(e))
    if not data:
        return h._err("Нет данных для обновления")
    if "name" in data:
        if not data["name"]:
            return h._err("Имя обязательно")
        existing = APP.store.get_alias(data["name"])
        if existing and existing["id"] != int(m.group("aid")):
            return h._err("Алиас с таким именем уже есть")
    APP.store.update_alias(int(m.group("aid")), data)
    APP.mark_dirty()
    h._json({"ok": True})


@route("DELETE", r"/api/aliases/(?P<aid>\d+)")
def api_alias_del(h: Handler, m: re.Match, q: dict) -> None:
    APP.store.delete_alias(int(m.group("aid")))
    APP.mark_dirty()
    APP.store.event("system", "Alias deleted")
    h._json({"ok": True})


# ----- PBR (SD-WAN policy routing) -----
_PBR_FIELDS = ("name", "enabled", "src_addr", "dst_addr", "proto", "dport",
               "channel")


def _clean_pbr(body: dict, require_name: bool = True) -> dict:
    out = {}
    for k in _PBR_FIELDS:
        if k in body:
            v = body[k]
            if k == "enabled":
                out[k] = 1 if v in (1, True, "1", "true") else 0
            else:
                out[k] = str(v).strip()
    if require_name and not out.get("name"):
        raise ValueError("Имя обязательно")
    if out.get("proto", "any") not in ("any", "tcp", "udp", "icmp"):
        raise ValueError("Протокол: any|tcp|udp|icmp")
    dp = out.get("dport", "")
    if dp and not re.match(r"^[\d,\-\s:]+$", dp):
        raise ValueError("Порты: цифры, дефисы, запятые")
    chans = {c["iface"] for c in
             (APP.store.get_setting("failover") or {}).get("channels") or []}
    if out.get("channel") and out["channel"] not in chans:
        raise ValueError("Канал не найден в резервировании")
    return out


@route("GET", r"/api/failover/pbr")
def api_pbr_list(h: Handler, m: re.Match, q: dict) -> None:
    h._json({"rules": APP.store.list_pbr_rules(),
             "channels": [c["iface"] for c in
                          (APP.store.get_setting("failover") or {})
                          .get("channels") or []]})


@route("POST", r"/api/failover/pbr")
def api_pbr_add(h: Handler, m: re.Match, q: dict) -> None:
    try:
        data = _clean_pbr(h._body())
    except ValueError as e:
        return h._err(str(e))
    rid = APP.store.add_pbr_rule(data)
    APP.mark_dirty()
    APP.store.event("system", f"PBR rule added: {data['name']}")
    h._json({"ok": True, "id": rid, "dirty": APP.dirty})


@route("PUT", r"/api/failover/pbr/(?P<rid>\d+)")
def api_pbr_upd(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    try:
        data = _clean_pbr(body, require_name=bool(body.get("name")))
    except ValueError as e:
        return h._err(str(e))
    if not data:
        return h._err("Нет данных для обновления")
    APP.store.update_pbr_rule(int(m.group("rid")), data)
    APP.mark_dirty()
    h._json({"ok": True})


@route("DELETE", r"/api/failover/pbr/(?P<rid>\d+)")
def api_pbr_del(h: Handler, m: re.Match, q: dict) -> None:
    APP.store.delete_pbr_rule(int(m.group("rid")))
    APP.mark_dirty()
    APP.store.event("system", "PBR rule deleted")
    h._json({"ok": True})


# ----- GeoIP (country WL/BL) -----
@route("GET", r"/api/geoip")
def api_geoip_get(h: Handler, m: re.Match, q: dict) -> None:
    h._json(APP.geoip.status())


@route("PUT", r"/api/geoip")
def api_geoip_put(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    old = APP.geoip.cfg()
    cfg = dict(old)
    if "enabled" in body:
        cfg["enabled"] = bool(body["enabled"])
    if "mode" in body:
        mode = str(body["mode"])
        if mode not in ("block", "allow"):
            return h._err("Режим: block (BL) или allow (WL)")
        cfg["mode"] = mode
    if "v6" in body:
        cfg["v6"] = bool(body["v6"])
    if "source" in body:
        src = str(body["source"])
        if src not in ("github", "ipdeny"):
            return h._err("Источник: github или ipdeny")
        cfg["source"] = src
    if "countries" in body:
        raw = body["countries"]
        if isinstance(raw, str):
            raw = re.split(r"[\s,;]+", raw)
        countries = sorted({str(c).strip().lower() for c in raw
                            if str(c).strip()})
        bad = [c for c in countries if not re.match(r"^[a-z]{2}$", c)]
        if bad:
            return h._err("Коды стран: ISO-2, напр. cn, de — " + ", ".join(bad))
        cfg["countries"] = countries
    APP.geoip._save_cfg(cfg)
    changed = any(k in body for k in ("enabled", "mode", "countries", "v6"))
    if changed:
        APP.mark_dirty()
        APP.store.event("system",
                        f"GeoIP: режим {cfg.get('mode')}, "
                        f"страны [{', '.join(cfg.get('countries') or []) or '—'}]"
                        + (" включён" if cfg.get("enabled") else " выключен"))
    h._json({"ok": True, "status": APP.geoip.status()})


@route("POST", r"/api/geoip/update")
def api_geoip_update(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    countries = body.get("countries")
    if isinstance(countries, str):
        countries = re.split(r"[\s,;]+", countries)
    res = APP.geoip.update([str(c) for c in countries] if countries else None)
    if res.get("ok"):
        APP.mark_dirty()
    h._json(res, 200 if res.get("ok") else 502)


# ----- users (local + LDAP shadow) -----
@route("GET", r"/api/users")
def api_users(h: Handler, m: re.Match, q: dict) -> None:
    h._json({"users": APP.store.list_users()})


@route("DELETE", r"/api/users/(?P<username>[^/]+)")
def api_users_del(h: Handler, m: re.Match, q: dict) -> None:
    username = urllib.parse.unquote(m.group("username"))
    if APP.store.remove_ldap_user(username):
        APP.store.event("ldap", f"Пользователь '{username}' удалён из локальной базы")
        h._json({"ok": True})
    else:
        h._err("Не найден LDAP-пользователь или это локальный аккаунт", 404)


# ----- LDAP / Active Directory -----
_LDAP_FIELDS = ("enabled", "server", "bind_dn", "bind_pass", "base_dn",
                "user_filter", "upn_suffix", "admin_group", "sync_filter",
                "sync_limit", "timeout", "fallback_local")


@route("GET", r"/api/ldap")
def api_ldap_get(h: Handler, m: re.Match, q: dict) -> None:
    cfg = dict(APP.store.get_setting("ldap") or {})
    cfg["bind_pass_set"] = bool(cfg.pop("bind_pass", None))  # never expose
    h._json({"config": cfg, "status": APP.ldap.status()})


@route("PUT", r"/api/ldap")
def api_ldap_put(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    old = APP.store.get_setting("ldap") or {}
    patch = {}
    for k in _LDAP_FIELDS:
        if k not in body:
            continue
        v = body[k]
        if k in ("sync_limit", "timeout"):
            patch[k] = max(1, int(v))
        elif k in ("enabled", "fallback_local"):
            patch[k] = bool(v)
        else:
            patch[k] = str(v)
    if "bind_pass" in body and not str(body.get("bind_pass") or ""):
        patch["bind_pass"] = old.get("bind_pass", "")  # blank = keep
    cfg = {**old, **patch}
    APP.store.set_setting("ldap", cfg)
    APP.store.event("system", "LDAP settings updated"
                    + (" (enabled)" if cfg.get("enabled") else " (disabled)"))
    h._json({"ok": True})


@route("POST", r"/api/ldap/test")
def api_ldap_test(h: Handler, m: re.Match, q: dict) -> None:
    h._json(APP.ldap.test())


@route("POST", r"/api/ldap/sync")
def api_ldap_sync(h: Handler, m: re.Match, q: dict) -> None:
    res = APP.ldap.sync()
    if res.get("ok"):
        APP.store.event("ldap", f"Синхронизация AD: {res['synced']} польз., "
                                f"{res.get('admins', 0)} админов"
                        + (f", удалено {res['removed']}" if res.get("removed") else ""))
    else:
        APP.store.event("ldap", f"Синхронизация не удалась: {res.get('error', '')[:120]}")
    h._json(res, 200 if res.get("ok") else 502)


# ----- content filter (site categories) -----
def _split_domains(raw) -> list[str]:
    """Accept a list or a string with newlines/commas as separators."""
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = re.split(r"[\n,;]+", raw)
    return [str(d).strip() for d in raw if str(d).strip()]


@route("GET", r"/api/content")
def api_content_get(h: Handler, m: re.Match, q: dict) -> None:
    h._json({
        "config": APP.store.get_setting("content"),
        "groups": APP.store.list_content_groups(),
        "status": APP.content.status(),
        "presets": sorted(content.PRESETS.keys()),
    })


@route("PUT", r"/api/content")
def api_content_put(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    old = APP.store.get_setting("content") or {}
    cfg = dict(old)
    if "enabled" in body:
        cfg["enabled"] = bool(body["enabled"])
    if "redirect" in body:
        cfg["redirect"] = bool(body["redirect"])
    if "bypass_guard" in body:
        cfg["bypass_guard"] = bool(body["bypass_guard"])
    if "port" in body:
        port = int(body["port"])
        if not (1024 <= port <= 65535):
            return h._err("Порт должен быть 1024–65535")
        cfg["port"] = port
    if "upstream" in body:
        ups = [x.strip() for x in (body["upstream"]
                                   if isinstance(body["upstream"], list)
                                   else str(body["upstream"]).split(","))]
        cfg["upstream"] = [u for u in ups if u] or ["1.1.1.1"]
    if "security" in body:
        sb = body["security"]
        if not isinstance(sb, dict):
            return h._err("security: ожидается объект")
        sec = dict(old.get("security") or {})
        for k in ("enabled", "dga", "tunnel", "nrd"):
            if k in sb:
                sec[k] = bool(sb[k])
        if "action" in sb:
            if sb["action"] not in ("block", "log"):
                return h._err("action: block|log")
            sec["action"] = sb["action"]
        if "nrd_feed" in sb:
            feed = str(sb["nrd_feed"]).strip()
            if feed and not feed.startswith(("http://", "https://")):
                return h._err("nrd_feed: нужен http(s)-URL")
            sec["nrd_feed"] = feed[:500]
        cfg["security"] = sec
    APP.store.set_setting("content", cfg)
    # (re)start or stop the DNS listener
    if cfg.get("enabled"):
        ok, msg = APP.content.restart()
        if not ok:
            APP.store.event("content", f"запуск не удался: {msg}")
            return h._err(msg, 500)
    else:
        APP.content.stop()
    if cfg.get("redirect") or cfg.get("bypass_guard"):
        APP.mark_dirty()  # nft prerouting redirect / bypass-guard rules
    APP.store.event("system", "Content filter updated"
                    + (" (enabled)" if cfg.get("enabled") else " (disabled)"))
    h._json({"ok": True, "status": APP.content.status()})


@route("POST", r"/api/content/groups")
def api_content_group_add(h: Handler, m: re.Match, q: dict) -> None:
    body = h._body()
    name = str(body.get("name") or "").strip()
    if not name:
        return h._err("Укажите название группы")
    try:
        gid = APP.store.add_content_group(name)
        APP.store.set_content_domains(gid, _split_domains(body.get("domains")))
    except Exception as e:  # noqa: BLE001
        return h._err(str(e))
    APP.content._load_patterns(force=True)
    APP.store.event("system", f"Группа контента '{name}' создана")
    h._json({"ok": True, "id": gid})


@route("PUT", r"/api/content/groups/(?P<gid>\d+)")
def api_content_group_upd(h: Handler, m: re.Match, q: dict) -> None:
    gid = int(m.group("gid"))
    body = h._body()
    try:
        if "name" in body:
            APP.store.update_content_group(gid, name=str(body["name"]).strip())
        if "enabled" in body:
            APP.store.update_content_group(gid, enabled=1 if body["enabled"] else 0)
        if "domains" in body:
            APP.store.set_content_domains(gid, _split_domains(body["domains"]))
    except Exception as e:  # noqa: BLE001
        return h._err(str(e))
    APP.content._load_patterns(force=True)
    h._json({"ok": True})


@route("DELETE", r"/api/content/groups/(?P<gid>\d+)")
def api_content_group_del(h: Handler, m: re.Match, q: dict) -> None:
    gid = int(m.group("gid"))
    APP.store.delete_content_group(gid)
    APP.content._load_patterns(force=True)
    APP.store.event("system", "Группа контента удалена")
    h._json({"ok": True})


@route("POST", r"/api/content/presets")
def api_content_preset(h: Handler, m: re.Match, q: dict) -> None:
    """Add a builtin category pack (ads/social/gambling/...) as a group."""
    key = str(h._body().get("preset") or "")
    preset = content.PRESETS.get(key)
    if not preset:
        return h._err("Неизвестный набор: " + key)
    try:
        gid = APP.store.add_content_group(preset["name"], builtin=True)
        APP.store.set_content_domains(gid, preset["domains"])
    except Exception as e:  # noqa: BLE001
        return h._err(str(e))  # already exists
    APP.content._load_patterns(force=True)
    APP.store.event("system", f"Добавлен набор '{preset['name']}' "
                              f"({len(preset['domains'])} доменов)")
    h._json({"ok": True, "id": gid})


@route("POST", r"/api/content/test")
def api_content_test(h: Handler, m: re.Match, q: dict) -> None:
    """Check which group (if any) blocks the given domain."""
    domain = str(h._body().get("domain") or "").strip().lower().rstrip(".")
    if not domain:
        return h._err("Укажите домен")
    for pattern, group in APP.content._load_patterns(force=True):
        p = pattern.lower().strip().lstrip("*.").rstrip(".")
        if p and (domain == p or domain.endswith("." + p)):
            h._json({"blocked": True, "group": group, "pattern": pattern})
            return
    h._json({"blocked": False})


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
