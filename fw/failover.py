"""WAN failover / failback with ping health-checking.

Monitors each provider channel (interface + optional gateway) by pinging
well-known targets *through* the channel (`ping -I <iface>`). After
`fail_threshold` consecutive failures the active channel switches to the
next healthy one (default route is rewritten). After `recover_threshold`
consecutive successes of a higher-priority channel — automatic failback.

Sim mode (no root / no `ip`): state machine still runs, route commands
are recorded as events instead of applied.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from .store import Store


def routing_available() -> bool:
    return shutil.which("ip") is not None and os.geteuid() == 0


class FailoverManager:
    def __init__(self, store: Store, pinger: Optional[Callable[[str, str], bool]] = None,
                 route_setter: Optional[Callable[[str, str], None]] = None,
                 prober: Optional[Callable[[str, str], dict]] = None) -> None:
        self.store = store
        self.mode = "live" if routing_available() else "sim"
        self._pinger = pinger or self._ping
        self._prober = prober
        self._route_setter = route_setter or self._set_default_route
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        # per-channel runtime counters: iface -> {fails, successes, last_ok, latency, reason}
        self.runtime: dict[str, dict] = {}
        self.last_error = ""

    # ---------- settings ----------
    def _cfg(self) -> dict:
        return self.store.get_setting("failover") or {}

    def _save(self, cfg: dict) -> None:
        self.store.set_setting("failover", cfg)

    # ---------- probes ----------
    def _ping(self, iface: str, target: str) -> bool:
        try:
            res = subprocess.run(
                ["ping", "-c", "1", "-W", "2", "-I", iface, target],
                capture_output=True, text=True, timeout=6)
            return res.returncode == 0
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            return False

    def _probe(self, iface: str, target: str) -> dict:
        """One probe with metrics: {ok, rtt(ms), loss(%), jitter(ms)}.

        Uses `ping -c 4`; mdev from the summary is a good jitter proxy
        (mean deviation of RTT samples)."""
        empty = {"ok": False, "rtt": 0.0, "loss": 100.0, "jitter": 0.0}
        try:
            res = subprocess.run(
                ["ping", "-c", "4", "-W", "1", "-I", iface, target],
                capture_output=True, text=True, timeout=10)
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            return empty
        out = (res.stdout or "") + (res.stderr or "")
        loss = 100.0
        m = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
        if m:
            loss = float(m.group(1))
        rtt = jitter = 0.0
        m = re.search(r"min/avg/max/mdev\s*=\s*[\d.]+/([\d.]+)/[\d.]+/([\d.]+)", out)
        if m:
            rtt, jitter = float(m.group(1)), float(m.group(2))
        return {"ok": res.returncode == 0 and loss < 100.0,
                "rtt": rtt, "loss": loss, "jitter": jitter}

    def _probe_channel(self, iface: str, targets: list[str]) -> dict:
        """Probe up to 2 targets -> aggregated metrics (worst-case)."""
        if self._prober is not None:
            probes = [self._prober(iface, t) for t in targets[:2]]
        elif self._pinger is not self._ping:
            # legacy injected bool pinger (tests / custom)
            ok = all(self._pinger(iface, t) for t in targets[:2])
            probes = [{"ok": ok, "rtt": 0.0,
                       "loss": 0.0 if ok else 100.0, "jitter": 0.0}]
        else:
            probes = [self._probe(iface, t) for t in targets[:2]]
        ok = all(p.get("ok") for p in probes)
        return {
            "ok": ok,
            "rtt": max((p.get("rtt", 0.0) for p in probes), default=0.0),
            "loss": max((p.get("loss", 0.0) for p in probes), default=100.0),
            "jitter": max((p.get("jitter", 0.0) for p in probes), default=0.0),
        }

    def _set_default_route(self, iface: str, gateway: str) -> None:
        if self.mode == "sim":
            # no root — record the intent as an event instead of touching routes
            self.store.event("failover", f"[sim] default route → {iface}"
                             + (f" via {gateway}" if gateway else ""))
            return
        # replace default route via this channel; metric lower = more preferred
        args = ["ip", "route", "replace", "default"]
        if gateway:
            args += ["via", gateway]
        args += ["dev", iface, "metric", "100"]
        res = subprocess.run(args, capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            self.last_error = res.stderr.strip()
            raise RuntimeError(self.last_error)

    # ---------- state machine ----------
    def _channel_state(self, iface: str) -> dict:
        if iface not in self.runtime:
            self.runtime[iface] = {"fails": 0, "successes": 0, "last_ok": 0.0,
                                   "up": True, "reason": "",
                                   "rtt": 0.0, "loss": 0.0, "jitter": 0.0,
                                   "sla_ok": True, "sla_msg": "", "sla_fails": 0}
        return self.runtime[iface]

    @staticmethod
    def _sla_violations(metrics: dict, sla: dict) -> list[str]:
        """Return human-readable SLA violations for probe metrics."""
        v = []
        lat = float(sla.get("latency_ms") or 0)
        if lat and metrics["rtt"] > lat:
            v.append(f"latency {metrics['rtt']:.0f}ms > {lat}ms")
        loss = float(sla.get("loss_pct") or 0)
        if loss and metrics["loss"] > loss:
            v.append(f"loss {metrics['loss']:.0f}% > {loss}%")
        jit = float(sla.get("jitter_ms") or 0)
        if jit and metrics["jitter"] > jit:
            v.append(f"jitter {metrics['jitter']:.0f}ms > {jit}ms")
        return v

    def check_once(self) -> dict:
        """One full check cycle. Returns status dict."""
        cfg = self._cfg()
        if not cfg.get("enabled"):
            return self.status()
        channels = list(cfg.get("channels") or [])
        if not channels:
            return self.status()
        targets = cfg.get("ping_targets") or ["1.1.1.1"]
        active = cfg.get("active") or channels[0]["iface"]
        fail_th = int(cfg.get("fail_threshold", 3))
        rec_th = int(cfg.get("recover_threshold", 3))

        sla = cfg.get("sla") or {}
        sla_on = bool(sla.get("enabled"))
        sla_checks = max(1, int(sla.get("checks", 2)))

        for ch in channels:
            iface = ch["iface"]
            st = self._channel_state(iface)
            m = self._probe_channel(iface, targets)
            ok = m["ok"]
            with self._lock:
                st["rtt"] = round(m["rtt"], 1)
                st["loss"] = round(m["loss"], 1)
                st["jitter"] = round(m["jitter"], 1)
                if ok:
                    st["fails"] = 0
                    st["successes"] += 1
                    st["up"] = True
                    st["last_ok"] = time.time()
                    st["reason"] = ""
                else:
                    st["successes"] = 0
                    st["fails"] += 1
                    st["up"] = False
                    st["reason"] = f"ping failed ({st['fails']})"
                # --- SLA evaluation ---
                if sla_on:
                    if st["up"]:
                        viols = self._sla_violations(m, sla)
                        st["sla_ok"] = not viols
                        st["sla_msg"] = "; ".join(viols)
                        st["sla_fails"] = 0 if not viols else st["sla_fails"] + 1
                    else:
                        st["sla_ok"] = False
                        st["sla_msg"] = st["reason"]
                        st["sla_fails"] += 1
                else:
                    st["sla_ok"] = True
                    st["sla_msg"] = ""
                    st["sla_fails"] = 0

        with self._lock:
            active_st = self._channel_state(active)
            ordered = sorted(channels, key=lambda c: int(c.get("priority", 50)))

            def _switch_to(backup: dict, reason: str) -> None:
                try:
                    self._route_setter(backup["iface"], backup.get("gateway", ""))
                    cfg["active"] = backup["iface"]
                    self._save(cfg)
                    self.store.event("failover", reason, src_ip=backup["iface"])
                    # reset counters so we don't flap back instantly
                    self.runtime[backup["iface"]]["successes"] = 0
                    self.runtime[backup["iface"]]["sla_fails"] = 0
                except Exception as e:  # noqa: BLE001
                    self.last_error = str(e)
                    self.store.event("failover", f"Route switch failed: {e}")

            # --- failover: active channel down (ping) ---
            if not active_st["up"] and active_st["fails"] >= fail_th:
                backup = next((c for c in ordered if c["iface"] != active
                               and self._channel_state(c["iface"])["up"]), None)
                if backup:
                    _switch_to(
                        backup,
                        f"FAILover: {active} → {backup['iface']} "
                        f"({backup.get('name', '')}): {active_st['reason']}")
            # --- SD-WAN: active channel violates SLA for N checks ---
            elif (sla_on and not active_st.get("sla_ok", True)
                    and active_st.get("sla_fails", 0) >= sla_checks):
                backup = next(
                    (c for c in ordered if c["iface"] != active
                     and self._channel_state(c["iface"]).get("sla_ok", True)
                     and self._channel_state(c["iface"])["up"]), None)
                if backup:
                    _switch_to(
                        backup,
                        f"SLA: {active} → {backup['iface']} "
                        f"({backup.get('name', '')}): {active_st['sla_msg']}")
            else:
                # --- failback: higher-priority channel recovered ---
                best = ordered[0] if ordered else None
                if (best and best["iface"] != active and best.get("priority", 50) <
                        next((c.get("priority", 50) for c in channels if c["iface"] == active), 999)):
                    best_st = self._channel_state(best["iface"])
                    sla_ready = (not sla_on) or best_st.get("sla_ok", True)
                    if best_st["up"] and sla_ready and best_st["successes"] >= rec_th:
                        _switch_to(
                            best,
                            f"FAILback: {active} → {best['iface']} "
                            f"({best.get('name', '')}): primary recovered")
        return self.status()

    # ---------- lifecycle ----------
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                cfg = self._cfg()
                if cfg.get("enabled") and cfg.get("channels"):
                    # initialize active if empty
                    if not cfg.get("active"):
                        channels = sorted(cfg["channels"], key=lambda c: int(c.get("priority", 50)))
                        if channels:
                            cfg["active"] = channels[0]["iface"]
                            self._save(cfg)
                    self.check_once()
                interval = max(3, int(self._cfg().get("interval", 10)))
            except Exception as e:  # noqa: BLE001
                self.last_error = str(e)
                interval = 10
            self._stop.wait(interval)

    def start(self) -> None:
        if self._thread:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="fwgate-failover")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ---------- management ----------
    def configure(self, patch: dict) -> dict:
        cfg = self._cfg() or {}
        if "channels" in patch:
            channels = []
            seen = set()
            for i, ch in enumerate(patch["channels"] or []):
                ctype = str(ch.get("type") or "iface").strip().lower()
                if ctype not in ("iface", "vlan", "pppoe"):
                    raise ValueError(f"неизвестный тип канала: {ctype}")
                iface = str(ch.get("iface", "")).strip()
                parent = str(ch.get("parent", "")).strip()
                if ctype == "vlan":
                    vid = int(ch.get("vlan_id") or 0)
                    if not parent or not (1 <= vid <= 4094):
                        raise ValueError("VLAN: требуются parent и vlan_id 1..4094")
                    if not iface:
                        iface = f"{parent}.{vid}"
                    addr = str(ch.get("address", "")).strip()
                    if addr and not re.match(r"^\d+\.\d+\.\d+\.\d+(/\d{1,2})?$", addr):
                        raise ValueError(f"некорректный адрес VLAN: {addr}")
                elif ctype == "pppoe":
                    user = str(ch.get("user", "")).strip()
                    if not parent or not user:
                        raise ValueError("PPPoE: требуются parent и пользователь")
                    if not iface:
                        iface = f"ppp{int(ch.get('unit') or 0)}"
                if not iface or iface in seen:
                    continue
                if not re.match(r"^[A-Za-z0-9._-]{1,15}$", iface):
                    raise ValueError(f"некорректный интерфейс: {iface}")
                if parent and not re.match(r"^[A-Za-z0-9._-]{1,15}$", parent):
                    raise ValueError(f"некорректный parent-интерфейс: {parent}")
                seen.add(iface)
                item = {
                    "name": str(ch.get("name") or f"WAN {i+1}"),
                    "type": ctype,
                    "iface": iface,
                    "gateway": str(ch.get("gateway", "")).strip(),
                    "priority": int(ch.get("priority", i)),
                }
                if ctype == "vlan":
                    item.update(parent=parent, vlan_id=vid,
                                address=str(ch.get("address", "")).strip())
                elif ctype == "pppoe":
                    # GUI never round-trips the password: keep the stored one
                    # unless a new value was supplied
                    old_pw = ""
                    for oc in (cfg.get("channels") or []):
                        if oc.get("iface") == iface:
                            old_pw = str(oc.get("_pw") or "")
                            break
                    unit = int(ch.get("unit") or 0)
                    if not unit:
                        um = re.match(r"^ppp(\d+)$", iface)
                        unit = int(um.group(1)) if um else 0
                    item.update(parent=parent, user=ch.get("user", ""),
                                _pw=str(ch.get("_pw") or "") or old_pw,
                                unit=unit)
                channels.append(item)
            patch["channels"] = channels
            if cfg.get("active") not in seen:
                cfg["active"] = channels[0]["iface"] if channels else ""
        if "sla" in patch:
            s = patch["sla"] or {}
            patch["sla"] = {
                "enabled": bool(s.get("enabled")),
                "latency_ms": max(10, int(s.get("latency_ms", 150))),
                "loss_pct": min(100, max(1, int(s.get("loss_pct", 10)))),
                "jitter_ms": max(1, int(s.get("jitter_ms", 50))),
                "checks": max(1, int(s.get("checks", 2))),
            }
        cfg.update({k: v for k, v in patch.items()})
        # normalize scalars
        for k in ("interval", "fail_threshold", "recover_threshold"):
            if k in cfg:
                cfg[k] = max(1, int(cfg[k]))
        if "ping_targets" in patch:
            tgts = [t.strip() for t in patch["ping_targets"] if str(t).strip()]
            cfg["ping_targets"] = tgts or ["1.1.1.1"]
        self._save(cfg)
        self.runtime.clear()
        self.provision()
        self.store.event("failover", "Settings updated" +
                         (" (enabled)" if cfg.get("enabled") else " (disabled)"))
        return cfg

    # ---------- channel provisioning (two providers over one port) ----------
    def provision(self) -> dict:
        """Create VLAN subinterfaces / PPPoE sessions for channels that need
        them. Idempotent; safe to call on every configure/apply."""
        created, errors = [], []
        for ch in self._cfg().get("channels") or []:
            ctype = ch.get("type")
            try:
                if ctype == "vlan":
                    msg = self._provision_vlan(ch)
                elif ctype == "pppoe":
                    msg = self._provision_pppoe(ch)
                else:
                    continue
                if msg:
                    created.append(msg)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ch.get('name')}: {exc}")
        if errors:
            self.last_error = "; ".join(errors)[:300]
            self.store.event("failover", "provision error: " + self.last_error)
        return {"created": created, "errors": errors}

    def _run(self, argv: list[str]) -> tuple[bool, str]:
        if self.mode == "sim":
            self.store.event("failover", "[sim] " + " ".join(argv))
            return True, "sim"
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "").strip()[:300]
        return True, proc.stdout.strip()

    def _provision_vlan(self, ch: dict) -> str:
        iface, parent, vid = ch["iface"], ch["parent"], ch["vlan_id"]
        ok, err = self._run(["ip", "link", "show", "dev", iface])
        if not ok:  # absent -> create
            ok, err = self._run(["ip", "link", "add", "link", parent, "name",
                                 iface, "type", "vlan", "id", str(vid)])
            if not ok:
                raise RuntimeError(f"создание VLAN: {err}")
        addr = ch.get("address") or ""
        if addr:
            self._run(["ip", "addr", "replace", addr, "dev", iface])
        self._run(["ip", "link", "set", iface, "up"])
        return f"{iface} (vlan {vid} on {parent})"

    def _provision_pppoe(self, ch: dict) -> str:
        """Write a pppd peer file for a PPPoE session on the parent port and
        start it. rp-pppoe allows several sessions over one physical port
        (distinct session-ids); routes stay ours (defaultroute off)."""
        iface, parent = ch["iface"], ch["parent"]
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", ch["name"])
        peer_name = f"fwgate-{safe}"
        peer_dir = Path(os.environ.get("FWGATE_PPP_DIR") or "/etc/ppp/peers")
        if self.mode != "sim":
            peer_dir.mkdir(parents=True, exist_ok=True)
        peer_path = peer_dir / peer_name
        pw = str(ch.get("_pw") or "")
        lines = [
            "plugin rp-pppoe.so",
            parent,
            'user "%s"' % str(ch.get("user") or "").replace('"', '\\"'),
            'password "%s"' % pw.replace('"', '\\"'),
            "noauth",
            "persist",
            "maxfail 0",
            "holdoff 10",
            "mtu 1492",
            "mru 1492",
            "nopeerdns",
            "nodefaultroute",
        ]
        unit = int(ch.get("unit") or 0)
        if unit:
            lines.append(f"unit {unit}")
        if self.mode == "sim":
            self.store.event("failover", f"[sim] pppoe peer {peer_path} ({iface})")
            return f"{iface} (pppoe sim)"
        peer_path.write_text("\n".join(lines) + "\n")
        peer_path.chmod(0o600)
        chk = subprocess.run(["pgrep", "-f", f"pppd.*{peer_name}"],
                             capture_output=True)
        if chk.returncode == 0:
            return ""  # already running
        ok, err = self._run(["pppd", "call", peer_name])
        if not ok:
            raise RuntimeError(f"запуск pppd: {err}")
        return f"{iface} (pppoe session on {parent})"

    def deprovision(self, ch: dict) -> None:
        """Tear down resources of a removed channel (called by apply)."""
        ctype = ch.get("type")
        if ctype == "vlan" and ch.get("iface"):
            self._run(["ip", "link", "delete", ch.get("iface")])
        elif ctype == "pppoe" and ch.get("name"):
            safe = re.sub(r"[^A-Za-z0-9_-]", "_", ch["name"])
            self._run(["pkill", "-f", f"pppd.*fwgate-{safe}"])

    # ---------- PBR (policy-based routing / SD-WAN) ----------
    def pbr_table(self, iface: str) -> int:
        """Stable routing-table id per channel: 100 + index in config."""
        for i, c in enumerate(self._cfg().get("channels") or []):
            if c["iface"] == iface:
                return 100 + i
        return 0

    def apply_pbr(self) -> tuple[bool, str]:
        """Install fwmark rules + per-channel tables for PBR.

        Matched LAN traffic gets meta mark N (nft mangle chain) ->
        `ip rule fwmark N lookup 100+N` -> default route of that channel.
        Idempotent: our rules/tables (100..) are flushed and re-created.
        """
        cfg = self._cfg()
        channels = list(cfg.get("channels") or [])
        rules = [r for r in self.store.list_pbr_rules() if r["enabled"]]
        if self.mode == "sim":
            for r in rules:
                tbl = self.pbr_table(r["channel"])
                if tbl:
                    self.store.event(
                        "failover",
                        f"[sim] pbr '{r['name']}' → {r['channel']} "
                        f"(fwmark {tbl} table {tbl})")
            return True, f"sim: {len(rules)} pbr rules"
        msgs = []
        try:
            # flush our previous rules/tables (owned range 100..)
            for tbl in range(100, 100 + max(len(channels), 1) + 8):
                subprocess.run(["ip", "rule", "del", "fwmark", str(tbl),
                                "lookup", str(tbl)],
                               capture_output=True, timeout=5)
                subprocess.run(["ip", "route", "flush", "table", str(tbl)],
                               capture_output=True, timeout=5)
            # default route of every channel into its table
            for i, ch in enumerate(channels):
                tbl = 100 + i
                args = ["ip", "route", "replace", "default"]
                if ch.get("gateway"):
                    args += ["via", ch["gateway"]]
                args += ["dev", ch["iface"], "table", str(tbl)]
                res = subprocess.run(args, capture_output=True, text=True,
                                     timeout=10)
                if res.returncode != 0:
                    msgs.append(f"{ch['iface']}: {res.stderr.strip()[:80]}")
            # fwmark rules for PBR entries
            for r in rules:
                tbl = self.pbr_table(r["channel"])
                if not tbl:
                    msgs.append(f"{r['name']}: канал {r['channel']} не найден")
                    continue
                res = subprocess.run(
                    ["ip", "rule", "add", "fwmark", str(tbl), "lookup",
                     str(tbl), "priority", "1000"],
                    capture_output=True, text=True, timeout=5)
                if res.returncode != 0 and "File exists" not in (res.stderr or ""):
                    msgs.append(f"{r['name']}: {res.stderr.strip()[:80]}")
            ok = not msgs
            self.store.event("failover",
                             f"PBR applied: {len(rules)} rules"
                             + ("" if ok else " (" + "; ".join(msgs) + ")"))
            return ok, ", ".join(msgs) if msgs else f"{len(rules)} pbr rules"
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            self.store.event("failover", f"PBR apply failed: {e}")
            return False, str(e)

    def force_switch(self, iface: str) -> None:
        cfg = self._cfg()
        ch = next((c for c in cfg.get("channels", []) if c["iface"] == iface), None)
        if not ch:
            raise ValueError("Канал не найден")
        self._route_setter(ch["iface"], ch.get("gateway", ""))
        cfg["active"] = iface
        self._save(cfg)
        self.store.event("failover", f"Manual switch → {iface} ({ch.get('name', '')})",
                         src_ip=iface)

    def status(self) -> dict:
        cfg = self._cfg()
        channels = []
        for ch in cfg.get("channels") or []:
            st = self.runtime.get(ch["iface"], {})
            item = {**ch}
            item.pop("_pw", None)  # never expose pppoe password
            item["pw_set"] = bool(ch.get("_pw"))
            item.update({
                "up": st.get("up", None),
                "fails": st.get("fails", 0),
                "successes": st.get("successes", 0),
                "last_ok": st.get("last_ok", 0),
                "rtt": st.get("rtt", 0.0),
                "loss": st.get("loss", 0.0),
                "jitter": st.get("jitter", 0.0),
                "sla_ok": st.get("sla_ok", True),
                "sla_msg": st.get("sla_msg", ""),
                "sla_fails": st.get("sla_fails", 0),
                "active": cfg.get("active") == ch["iface"],
            })
            channels.append(item)
        return {
            "mode": self.mode,
            "enabled": bool(cfg.get("enabled")),
            "interval": cfg.get("interval", 10),
            "fail_threshold": cfg.get("fail_threshold", 3),
            "recover_threshold": cfg.get("recover_threshold", 3),
            "ping_targets": cfg.get("ping_targets", []),
            "active": cfg.get("active", ""),
            "sla": cfg.get("sla") or {"enabled": False, "latency_ms": 150,
                                      "loss_pct": 10, "jitter_ms": 50,
                                      "checks": 2},
            "channels": channels,
            "pbr": self.store.list_pbr_rules(),
            "last_error": self.last_error,
        }
