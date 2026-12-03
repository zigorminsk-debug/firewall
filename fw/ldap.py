"""LDAP / Active Directory authentication and user sync (Windows Server).

Uses the optional `ldap3` pure-python package (`apt install python3-ldap3`
or `pip install ldap3`). Works against AD LDS / AD DS with simple bind:
either direct UPN bind (`user@domain`) or service-account search + user bind.

Group membership (memberOf) decides the admin role. A background-free sync
pulls users from the configured filter and refreshes shadow local accounts
(`source='ldap'`) so the GUI user list shows them; passwords stay in AD.
"""
from __future__ import annotations

import re
import threading
import time
from typing import Any, Optional

try:  # optional dependency
    from ldap3 import Server, Connection, SUBTREE, ALL
    from ldap3.core.exceptions import LDAPException
    HAVE_LDAP3 = True
except ImportError:  # pragma: no cover - exercised when ldap3 absent
    HAVE_LDAP3 = False

    class LDAPException(Exception):  # type: ignore[no-redef]
        pass


_SAFE_USER = re.compile(r"^[A-Za-z0-9_.@\\-]{1,64}$")


def escape_filter(value: str) -> str:
    """RFC 4515 filter escaping."""
    out = []
    for ch in value:
        if ch in "\\*()":
            out.append("\\%02x" % ord(ch))
        elif ord(ch) < 0x20:
            out.append("\\%02x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


class LdapAuth:
    def __init__(self, store) -> None:
        self.store = store
        self._lock = threading.Lock()
        self.last_sync: Optional[dict] = None
        self.last_error: str = ""

    # ---------- config ----------
    def cfg(self) -> dict:
        return self.store.get_setting("ldap") or {}

    def enabled(self) -> bool:
        return bool(self.cfg().get("enabled")) and HAVE_LDAP3

    # ---------- connection helpers ----------
    def _server(self, cfg: dict):
        url = (cfg.get("server") or "").strip()
        use_ssl = url.lower().startswith("ldaps://")
        hostport = re.sub(r"^ldaps?://", "", url, flags=re.I)
        host, _, port = hostport.partition(":")
        host = host.strip() or "localhost"
        try:
            port_n = int(port) if port else (636 if use_ssl else 389)
        except ValueError:
            port_n = 636 if use_ssl else 389
        return Server(host, port=port_n, use_ssl=use_ssl, get_info=ALL)

    def _connect(self, cfg: dict, user: str, password: str) -> Connection:
        return Connection(
            self._server(cfg), user=user, password=password,
            receive_timeout=int(cfg.get("timeout") or 5),
            auto_bind=True, raise_exceptions=True)

    def _service_conn(self, cfg: dict) -> Connection:
        return self._connect(cfg, cfg.get("bind_dn", ""), cfg.get("bind_pass", ""))

    # ---------- auth ----------
    def authenticate(self, username: str, password: str) -> dict:
        """Verify credentials against AD.

        Returns {"ok": bool, "admin": bool, "reason": str, "fatal": bool}.
        fatal=True means the LDAP server itself was unreachable (vs bad creds).
        """
        if not HAVE_LDAP3:
            return {"ok": False, "admin": False,
                    "reason": "ldap3 не установлен (apt install python3-ldap3)",
                    "fatal": True}
        if not _SAFE_USER.match(username or ""):
            return {"ok": False, "admin": False, "reason": "недопустимый логин", "fatal": False}
        cfg = self.cfg()
        if not password:
            return {"ok": False, "admin": False, "reason": "пустой пароль", "fatal": False}
        try:
            upn = (cfg.get("upn_suffix") or "").strip()
            if upn:
                # direct bind: user@domain verifies the password
                self._connect(cfg, f"{username}@{upn}", password)
                admin = self._check_group_via_upn(cfg, username)
                if admin is None:
                    # group lookup failed: creds OK, role defaults below
                    admin = not (cfg.get("admin_group") or "").strip()
                return {"ok": True, "admin": admin, "reason": "", "fatal": False}

            svc = self._service_conn(cfg)
            filt = (cfg.get("user_filter") or "(sAMAccountName={user})").format(
                user=escape_filter(username))
            svc.search(cfg.get("base_dn") or "", filt, search_scope=SUBTREE,
                       attributes=["distinguishedName", "memberOf", "sAMAccountName"],
                       size_limit=2)
            if not svc.entries:
                return {"ok": False, "admin": False, "reason": "пользователь не найден в AD",
                        "fatal": False}
            entry = svc.entries[0]
            user_dn = str(entry.entry_dn)
            member_of = [str(m) for m in (entry.memberOf.values if "memberOf" in entry
                                          else [])]
            # verify password with a bind as the user
            self._connect(cfg, user_dn, password)
            admin = self._is_admin(cfg, member_of, user_dn)
            return {"ok": True, "admin": admin, "reason": "", "fatal": False}
        except LDAPException as exc:
            msg = str(exc)
            fatal = not _looks_like_bad_credentials(msg)
            return {"ok": False, "admin": False,
                    "reason": "ошибка LDAP: %s" % msg[:200], "fatal": fatal}

    def _check_group_via_upn(self, cfg: dict, username: str) -> Optional[bool]:
        """After a successful UPN bind: look up memberOf with a service conn."""
        try:
            svc = self._service_conn(cfg)
            filt = (cfg.get("user_filter") or "(sAMAccountName={user})").format(
                user=escape_filter(username))
            svc.search(cfg.get("base_dn") or "", filt, search_scope=SUBTREE,
                       attributes=["memberOf", "distinguishedName"], size_limit=2)
            if svc.entries:
                e = svc.entries[0]
                member_of = [str(m) for m in (e.memberOf.values if "memberOf" in e else [])]
                return self._is_admin(cfg, member_of, str(e.entry_dn))
        except LDAPException:
            return None
        return None

    def _is_admin(self, cfg: dict, member_of: list[str], user_dn: str) -> bool:
        group = (cfg.get("admin_group") or "").strip()
        if not group:
            return True  # no group configured: any synced user is admin
        g = group.lower()
        for m in member_of:
            if m.lower() == g:
                return True
            # allow bare CN match: admin_group="FWGate-Admins"
            cm = re.search(r"(?:^|,)cn=([^,]+)", m, re.I)
            if cm and cm.group(1).lower() == g.lstrip("cn=").lower():
                return True
            if re.match(r"^[^,]+$", g) and cm and cm.group(1).lower() == g:
                return True
        return False

    # ---------- sync ----------
    def sync(self) -> dict:
        """Pull users from AD into shadow local accounts."""
        if not HAVE_LDAP3:
            return {"ok": False, "synced": 0, "error": "ldap3 не установлен"}
        with self._lock:
            cfg = self.cfg()
            try:
                svc = self._service_conn(cfg)
                filt = (cfg.get("sync_filter") or "(objectClass=user)")
                svc.search(cfg.get("base_dn") or "", filt, search_scope=SUBTREE,
                           attributes=["sAMAccountName", "cn", "memberOf",
                                       "userAccountControl", "distinguishedName"],
                           paged_size=200,
                           size_limit=int(cfg.get("sync_limit") or 500))
                seen: set[str] = set()
                admins = 0
                for entry in svc.entries:
                    login = ""
                    if "sAMAccountName" in entry and entry.sAMAccountName.value:
                        login = str(entry.sAMAccountName.value)
                    elif "cn" in entry and entry.cn.value:
                        login = str(entry.cn.value)
                    if not login or not _SAFE_USER.match(login):
                        continue
                    member_of = [str(m) for m in
                                 (entry.memberOf.values if "memberOf" in entry else [])]
                    dn = str(entry.entry_dn)
                    admin = self._is_admin(cfg, member_of, dn)
                    # skip disabled accounts (ACCOUNTDISABLE = 0x2)
                    uac = 0
                    if "userAccountControl" in entry and entry.userAccountControl.value:
                        try:
                            uac = int(entry.userAccountControl.value)
                        except (TypeError, ValueError):
                            uac = 0
                    if uac & 0x2:
                        continue
                    self.store.upsert_ldap_user(login, role="admin" if admin else "user")
                    seen.add(login)
                    admins += 1 if admin else 0
                # remove shadow users that disappeared from AD
                removed = 0
                for u in self.store.list_users():
                    if u["source"] == "ldap" and u["username"] not in seen:
                        if self.store.remove_ldap_user(u["username"]):
                            removed += 1
                result = {"ok": True, "synced": len(seen), "admins": admins,
                          "removed": removed, "error": ""}
                self.last_sync = {**result, "ts": int(time.time())}
                self.last_error = ""
                return result
            except LDAPException as exc:
                self.last_error = str(exc)[:300]
                return {"ok": False, "synced": 0, "error": self.last_error}

    def test(self) -> dict:
        """Bind with the service account to validate server/credentials."""
        if not HAVE_LDAP3:
            return {"ok": False, "error": "ldap3 не установлен "
                    "(apt install python3-ldap3 / pip install ldap3)"}
        cfg = self.cfg()
        try:
            conn = self._service_conn(cfg)
            n = 0
            if cfg.get("base_dn"):
                conn.search(cfg.get("base_dn"), "(objectClass=*)",
                            search_scope=SUBTREE, attributes=["cn"], size_limit=1)
                n = len(conn.entries)
            return {"ok": True, "error": "",
                    "info": "привязка успешна, base_dn доступен" if n
                    else "привязка успешна"}
        except LDAPException as exc:
            return {"ok": False, "error": str(exc)[:300]}

    def status(self) -> dict:
        return {
            "available": HAVE_LDAP3,
            "enabled": bool(self.cfg().get("enabled")),
            "last_sync": self.last_sync,
            "last_error": self.last_error,
        }


def _looks_like_bad_credentials(msg: str) -> bool:
    m = msg.lower()
    return any(s in m for s in (
        "invalidcredentials", "invalid credentials", "52e",  # AD data 2 error
        "inappropriateauthentication", "auth", "password"))
