"""SQLite persistence layer (config, rules, peers, bans, events, users)."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Optional

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  salt TEXT NOT NULL,
  hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  created INTEGER NOT NULL,
  source TEXT NOT NULL DEFAULT 'local'
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  pos INTEGER NOT NULL DEFAULT 0,
  src_zone TEXT NOT NULL DEFAULT 'any',
  dst_zone TEXT NOT NULL DEFAULT 'any',
  src_addr TEXT NOT NULL DEFAULT '',
  dst_addr TEXT NOT NULL DEFAULT '',
  proto TEXT NOT NULL DEFAULT 'any',
  dport TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'accept',
  log INTEGER NOT NULL DEFAULT 0,
  nat TEXT NOT NULL DEFAULT 'none',
  nat_addr TEXT NOT NULL DEFAULT '',
  nat_port INTEGER NOT NULL DEFAULT 0,
  schedule TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS qos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  iface TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  rate_kbps INTEGER NOT NULL DEFAULT 1000,
  ceil_kbps INTEGER NOT NULL DEFAULT 1000,
  prio INTEGER NOT NULL DEFAULT 3,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS bans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT UNIQUE NOT NULL,
  source TEXT NOT NULL DEFAULT 'auto',
  reason TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  until INTEGER NOT NULL DEFAULT 0   -- 0 = permanent
);
CREATE TABLE IF NOT EXISTS whitelist (
  ip TEXT PRIMARY KEY,
  comment TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS peers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  ip TEXT NOT NULL,
  pubkey TEXT NOT NULL,
  privkey TEXT NOT NULL,
  psk TEXT NOT NULL DEFAULT '',
  allowed TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  kind TEXT NOT NULL,
  src_ip TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
  ip TEXT NOT NULL,
  ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_attempts_ip ON attempts(ip, ts);
CREATE TABLE IF NOT EXISTS content_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  builtin INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS content_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id INTEGER NOT NULL,
  pattern TEXT NOT NULL,
  UNIQUE(group_id, pattern)
);
CREATE INDEX IF NOT EXISTS idx_content_domains_group ON content_domains(group_id);
CREATE TABLE IF NOT EXISTS pbr_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  src_addr TEXT NOT NULL DEFAULT '',
  dst_addr TEXT NOT NULL DEFAULT '',
  proto TEXT NOT NULL DEFAULT 'any',
  dport TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT '',
  pos INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS aliases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  entries TEXT NOT NULL DEFAULT '',
  comment TEXT NOT NULL DEFAULT ''
);
"""


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()


class Store:
    def __init__(self, path: Optional[str] = None) -> None:
        config.ensure_dirs()
        self.path = path or str(config.DATA_DIR / "fwgate.db")
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self._migrate()
        self._init_settings()
        self._init_admin()

    def _migrate(self) -> None:
        cols = [r["name"] for r in self.db.execute("PRAGMA table_info(users)").fetchall()]
        if "source" not in cols:
            self.db.execute("ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local'")
        rcols = [r["name"] for r in self.db.execute("PRAGMA table_info(rules)").fetchall()]
        if "schedule" not in rcols:
            self.db.execute("ALTER TABLE rules ADD COLUMN schedule TEXT NOT NULL DEFAULT ''")
        self.db.commit()

    # ---------- generic ----------
    def _init_settings(self) -> None:
        for key, val in config.DEFAULT_SETTINGS.items():
            cur = self.db.execute("SELECT value FROM settings WHERE key=?", (key,))
            if cur.fetchone() is None:
                self.db.execute("INSERT INTO settings(key,value) VALUES(?,?)", (key, json.dumps(val)))
        self.db.commit()

    def _init_admin(self) -> None:
        if self.db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0:
            salt = secrets.token_hex(16)
            pw = os.environ.get("FWGATE_PASSWORD") or secrets.token_urlsafe(10)
            self.db.execute(
                "INSERT INTO users(username,salt,hash,role,created) VALUES(?,?,?,?,?)",
                ("admin", salt, hash_password(pw, salt), "admin", int(time.time())),
            )
            self.db.commit()
            note = config.DATA_DIR / "initial-credentials.txt"
            note.write_text(f"login: admin\npassword: {pw}\n\nСмените пароль после первого входа!\n")
            try:
                note.chmod(0o600)
            except OSError:
                pass

    def get_setting(self, key: str) -> Any:
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        if row is None:
            return config.DEFAULT_SETTINGS.get(key)
        return json.loads(row["value"])

    def set_setting(self, key: str, value: Any) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value)),
            )
            self.db.commit()

    def merge_setting(self, key: str, patch: dict) -> Any:
        cur = self.get_setting(key) or {}
        cur.update(patch)
        self.set_setting(key, cur)
        return cur

    # ---------- users / auth ----------
    def check_user(self, username: str, password: str) -> bool:
        row = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not row:
            return False
        return secrets.compare_digest(row["hash"], hash_password(password, row["salt"]))

    def set_password(self, username: str, new_password: str) -> None:
        with self._lock:
            salt = secrets.token_hex(16)
            self.db.execute(
                "UPDATE users SET salt=?, hash=? WHERE username=?",
                (salt, hash_password(new_password, salt), username),
            )
            self.db.commit()

    def user_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]

    # ---------- rules ----------
    RULE_COLS = ("name", "enabled", "pos", "src_zone", "dst_zone", "src_addr", "dst_addr",
                 "proto", "dport", "action", "log", "nat", "nat_addr", "nat_port",
                 "schedule")

    def list_rules(self) -> list[dict]:
        rows = self.db.execute("SELECT * FROM rules ORDER BY pos, id").fetchall()
        return [dict(r) for r in rows]

    def add_rule(self, data: dict) -> int:
        with self._lock:
            pos = data.get("pos") or (self.db.execute("SELECT COALESCE(MAX(pos),0)+1 p FROM rules").fetchone()["p"])
            cols = [c for c in self.RULE_COLS if c in data]
            vals = [data[c] for c in cols]
            cur = self.db.execute(
                f"INSERT INTO rules({','.join(cols)}) VALUES({','.join('?' * len(cols))})", vals)
            self.db.commit()
            return int(cur.lastrowid)

    def update_rule(self, rid: int, data: dict) -> None:
        cols = [c for c in self.RULE_COLS if c in data]
        if not cols:
            return
        with self._lock:
            self.db.execute(
                f"UPDATE rules SET {','.join(c + '=?' for c in cols)} WHERE id=?",
                [data[c] for c in cols] + [rid],
            )
            self.db.commit()

    def delete_rule(self, rid: int) -> None:
        with self._lock:
            self.db.execute("DELETE FROM rules WHERE id=?", (rid,))
            self.db.commit()

    def move_rule(self, rid: int, delta: int) -> None:
        rules = self.list_rules()
        idx = next((i for i, r in enumerate(rules) if r["id"] == rid), None)
        if idx is None:
            return
        j = idx + delta
        if j < 0 or j >= len(rules):
            return
        rules[idx], rules[j] = rules[j], rules[idx]
        with self._lock:
            for pos, r in enumerate(rules):
                self.db.execute("UPDATE rules SET pos=? WHERE id=?", (pos, r["id"]))
            self.db.commit()

    # ---------- qos ----------
    def list_qos(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM qos ORDER BY id").fetchall()]

    def add_qos(self, data: dict) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO qos(name,iface,target,rate_kbps,ceil_kbps,prio,enabled) VALUES(?,?,?,?,?,?,?)",
                (data.get("name", "queue"), data.get("iface", ""), data.get("target", ""),
                 int(data.get("rate_kbps", 1000)), int(data.get("ceil_kbps", 1000)),
                 int(data.get("prio", 3)), 1 if data.get("enabled", True) else 0),
            )
            self.db.commit()
            return int(cur.lastrowid)

    def update_qos(self, qid: int, data: dict) -> None:
        row = next((q for q in self.list_qos() if q["id"] == qid), None)
        if not row:
            return
        row.update({k: v for k, v in data.items() if k in row})
        with self._lock:
            self.db.execute(
                "UPDATE qos SET name=?,iface=?,target=?,rate_kbps=?,ceil_kbps=?,prio=?,enabled=? WHERE id=?",
                (row["name"], row["iface"], row["target"], int(row["rate_kbps"]), int(row["ceil_kbps"]),
                 int(row["prio"]), 1 if row["enabled"] else 0, qid),
            )
            self.db.commit()

    def delete_qos(self, qid: int) -> None:
        with self._lock:
            self.db.execute("DELETE FROM qos WHERE id=?", (qid,))
            self.db.commit()

    # ---------- bans / whitelist ----------
    def list_bans(self) -> list[dict]:
        now = int(time.time())
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM bans WHERE until=0 OR until>? ORDER BY created DESC", (now,)).fetchall()]

    def add_ban(self, ip: str, source: str, reason: str, ttl_seconds: int) -> bool:
        # ttl 0 = permanent; nonzero = now+ttl (negative already expired)
        until = (int(time.time()) + ttl_seconds) if ttl_seconds != 0 else 0
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO bans(ip,source,reason,created,until) VALUES(?,?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET source=excluded.source, reason=excluded.reason, "
                "created=excluded.created, until=excluded.until",
                (ip, source, reason, int(time.time()), until),
            )
            self.db.commit()
            return cur.rowcount > 0

    def remove_ban(self, ip: str) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM bans WHERE ip=?", (ip,))
            self.db.commit()
            return cur.rowcount > 0

    def expire_bans(self) -> list[str]:
        now = int(time.time())
        rows = self.db.execute("SELECT ip FROM bans WHERE until>0 AND until<=?", (now,)).fetchall()
        ips = [r["ip"] for r in rows]
        if ips:
            with self._lock:
                self.db.executemany("DELETE FROM bans WHERE ip=?", [(ip,) for ip in ips])
                self.db.commit()
        return ips

    def list_whitelist(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM whitelist ORDER BY ip").fetchall()]

    def add_whitelist(self, ip: str, comment: str = "") -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO whitelist(ip,comment,created) VALUES(?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET comment=excluded.comment",
                (ip, comment, int(time.time())),
            )
            self.db.commit()

    def remove_whitelist(self, ip: str) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM whitelist WHERE ip=?", (ip,))
            self.db.commit()
            return cur.rowcount > 0

    # ---------- vpn peers ----------
    def list_peers(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM peers ORDER BY id").fetchall()]

    def add_peer(self, data: dict) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO peers(name,ip,pubkey,privkey,psk,allowed,enabled,created) VALUES(?,?,?,?,?,?,?,?)",
                (data["name"], data["ip"], data["pubkey"], data["privkey"], data.get("psk", ""),
                 data.get("allowed", ""), 1 if data.get("enabled", True) else 0, int(time.time())),
            )
            self.db.commit()
            return int(cur.lastrowid)

    def update_peer(self, pid: int, data: dict) -> None:
        row = next((p for p in self.list_peers() if p["id"] == pid), None)
        if not row:
            return
        row.update({k: v for k, v in data.items() if k in row})
        with self._lock:
            self.db.execute(
                "UPDATE peers SET name=?,ip=?,allowed=?,enabled=?,psk=? WHERE id=?",
                (row["name"], row["ip"], row["allowed"], 1 if row["enabled"] else 0, row["psk"], pid),
            )
            self.db.commit()

    def delete_peer(self, pid: int) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM peers WHERE id=?", (pid,))
            self.db.commit()
            return cur.rowcount > 0

    # ---------- ldap users ----------
    def upsert_ldap_user(self, username: str, role: str = "admin") -> None:
        """Create/refresh a shadow user authenticated via LDAP (no local password)."""
        with self._lock:
            row = self.db.execute("SELECT id, source FROM users WHERE username=?",
                                  (username,)).fetchone()
            if row is None:
                self.db.execute(
                    "INSERT INTO users(username,salt,hash,role,created,source) "
                    "VALUES(?,?,?,?,?,?)",
                    (username, "", "", role, int(time.time()), "ldap"))
            elif row["source"] == "ldap":
                self.db.execute("UPDATE users SET role=? WHERE id=?", (role, row["id"]))
            self.db.commit()

    def list_users(self) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT id, username, role, created, source FROM users ORDER BY id").fetchall()]

    def remove_ldap_user(self, username: str) -> bool:
        with self._lock:
            cur = self.db.execute(
                "DELETE FROM users WHERE username=? AND source='ldap'", (username,))
            self.db.commit()
            return cur.rowcount > 0

    # ---------- content filter groups ----------
    def list_content_groups(self) -> list[dict]:
        groups = [dict(r) for r in self.db.execute(
            "SELECT * FROM content_groups ORDER BY builtin DESC, name").fetchall()]
        doms = self.db.execute(
            "SELECT group_id, pattern FROM content_domains ORDER BY pattern").fetchall()
        by_group: dict[int, list[str]] = {}
        for d in doms:
            by_group.setdefault(d["group_id"], []).append(d["pattern"])
        for g in groups:
            g["domains"] = by_group.get(g["id"], [])
            g["count"] = len(g["domains"])
        return groups

    def add_content_group(self, name: str, builtin: bool = False) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO content_groups(name,builtin,created) VALUES(?,?,?)",
                (name, 1 if builtin else 0, int(time.time())))
            self.db.commit()
            return int(cur.lastrowid)

    def update_content_group(self, gid: int, *, name: str | None = None,
                             enabled: int | None = None) -> None:
        with self._lock:
            if name is not None:
                self.db.execute("UPDATE content_groups SET name=? WHERE id=?", (name, gid))
            if enabled is not None:
                self.db.execute("UPDATE content_groups SET enabled=? WHERE id=?",
                                (1 if enabled else 0, gid))
            self.db.commit()

    def delete_content_group(self, gid: int) -> None:
        with self._lock:
            self.db.execute("DELETE FROM content_domains WHERE group_id=?", (gid,))
            self.db.execute("DELETE FROM content_groups WHERE id=?", (gid,))
            self.db.commit()

    def set_content_domains(self, gid: int, domains: list[str]) -> None:
        with self._lock:
            self.db.execute("DELETE FROM content_domains WHERE group_id=?", (gid,))
            seen = set()
            for d in domains:
                d = d.strip().lower().rstrip(".")
                if not d or d in seen:
                    continue
                seen.add(d)
                self.db.execute(
                    "INSERT OR IGNORE INTO content_domains(group_id,pattern) VALUES(?,?)",
                    (gid, d))
            self.db.commit()

    # ---------- object aliases (groups of IPs/CIDRs for rules) ----------
    def list_aliases(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT * FROM aliases ORDER BY name COLLATE NOCASE").fetchall()
        return [dict(r) for r in rows]

    def get_alias(self, name: str) -> dict | None:
        row = self.db.execute(
            "SELECT * FROM aliases WHERE name = ? COLLATE NOCASE",
            (name,)).fetchone()
        return dict(row) if row else None

    def add_alias(self, data: dict) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO aliases(name, entries, comment) VALUES(?,?,?)",
                (data["name"], data.get("entries", ""),
                 data.get("comment", "")))
            self.db.commit()
            return int(cur.lastrowid)

    def update_alias(self, aid: int, data: dict) -> None:
        cols = [c for c in ("name", "entries", "comment") if c in data]
        if not cols:
            return
        with self._lock:
            self.db.execute(
                f"UPDATE aliases SET {','.join(c + '=?' for c in cols)} "
                f"WHERE id=?", [data[c] for c in cols] + [aid])
            self.db.commit()

    def delete_alias(self, aid: int) -> None:
        with self._lock:
            self.db.execute("DELETE FROM aliases WHERE id=?", (aid,))
            self.db.commit()

    # ---------- PBR (policy-based routing) ----------
    def list_pbr_rules(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT * FROM pbr_rules ORDER BY pos, id").fetchall()
        return [dict(r) for r in rows]

    def add_pbr_rule(self, data: dict) -> int:
        with self._lock:
            pos = data.get("pos") or (
                self.db.execute("SELECT COALESCE(MAX(pos),0)+1 p FROM pbr_rules")
                .fetchone()["p"])
            cols = [c for c in ("name", "enabled", "src_addr", "dst_addr",
                                "proto", "dport", "channel")
                    if c in data]
            vals = [data[c] for c in cols] + [pos]
            cur = self.db.execute(
                f"INSERT INTO pbr_rules({','.join(cols)},pos) "
                f"VALUES({','.join('?' * (len(cols) + 1))})", vals)
            self.db.commit()
            return int(cur.lastrowid)

    def update_pbr_rule(self, rid: int, data: dict) -> None:
        cols = [c for c in ("name", "enabled", "src_addr", "dst_addr",
                            "proto", "dport", "channel") if c in data]
        if not cols:
            return
        with self._lock:
            self.db.execute(
                f"UPDATE pbr_rules SET {','.join(c + '=?' for c in cols)} "
                f"WHERE id=?", [data[c] for c in cols] + [rid])
            self.db.commit()

    def delete_pbr_rule(self, rid: int) -> None:
        with self._lock:
            self.db.execute("DELETE FROM pbr_rules WHERE id=?", (rid,))
            self.db.commit()

    # ---------- events / attempts ----------
    def event(self, kind: str, message: str, src_ip: str = "") -> None:
        with self._lock:
            self.db.execute("INSERT INTO events(ts,kind,src_ip,message) VALUES(?,?,?,?)",
                            (int(time.time()), kind, src_ip, message))
            self.db.commit()

    def list_events(self, limit: int = 100, kind: str = "") -> list[dict]:
        if kind:
            rows = self.db.execute(
                "SELECT * FROM events WHERE kind=? ORDER BY ts DESC, id DESC LIMIT ?", (kind, limit))
        else:
            rows = self.db.execute("SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def record_attempt(self, ip: str) -> int:
        """Record failed auth; return attempts count inside current GUI window."""
        prot = self.get_setting("protection") or {}
        now = int(time.time())
        window = int(prot.get("gui_window", 300))
        with self._lock:
            self.db.execute("INSERT INTO attempts(ip,ts) VALUES(?,?)", (ip, now))
            self.db.execute("DELETE FROM attempts WHERE ip=? AND ts<?", (ip, now - window))
            n = self.db.execute("SELECT COUNT(*) c FROM attempts WHERE ip=? AND ts>=?",
                                (ip, now - window)).fetchone()["c"]
            self.db.commit()
        return n

    def clear_attempts(self, ip: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM attempts WHERE ip=?", (ip,))
            self.db.commit()
