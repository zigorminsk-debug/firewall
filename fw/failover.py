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
from typing import Callable, Optional

from .store import Store


def routing_available() -> bool:
    return shutil.which("ip") is not None and os.geteuid() == 0


class FailoverManager:
    def __init__(self, store: Store, pinger: Optional[Callable[[str, str], bool]] = None,
                 route_setter: Optional[Callable[[str, str], None]] = None) -> None:
        self.store = store
        self.mode = "live" if routing_available() else "sim"
        self._pinger = pinger or self._ping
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
                                   "up": True, "reason": ""}
        return self.runtime[iface]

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

        results: dict[str, bool] = {}
        for ch in channels:
            iface = ch["iface"]
            st = self._channel_state(iface)
            ok = all(self._pinger(iface, t) for t in targets[:2])  # probe up to 2 targets
            with self._lock:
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
            results[iface] = ok

        with self._lock:
            active_st = self._channel_state(active)
            # --- failover: active channel unhealthy ---
            if not active_st["up"] and active_st["fails"] >= fail_th:
                # pick the best healthy channel by priority order
                ordered = sorted(channels, key=lambda c: int(c.get("priority", 50)))
                backup = next((c for c in ordered if c["iface"] != active
                               and self._channel_state(c["iface"])["up"]), None)
                if backup:
                    try:
                        self._route_setter(backup["iface"], backup.get("gateway", ""))
                        cfg["active"] = backup["iface"]
                        self._save(cfg)
                        self.store.event(
                            "failover",
                            f"FAILover: {active} → {backup['iface']} "
                            f"({backup.get('name', '')}): {active_st['reason']}",
                            src_ip=backup["iface"])
                        # reset counters so we don't flap back instantly
                        self.runtime[backup["iface"]]["successes"] = 0
                    except Exception as e:  # noqa: BLE001
                        self.last_error = str(e)
                        self.store.event("failover", f"Route switch failed: {e}")
            else:
                # --- failback: higher-priority channel recovered ---
                ordered = sorted(channels, key=lambda c: int(c.get("priority", 50)))
                best = ordered[0] if ordered else None
                if (best and best["iface"] != active and best.get("priority", 50) <
                        next((c.get("priority", 50) for c in channels if c["iface"] == active), 999)):
                    best_st = self._channel_state(best["iface"])
                    if best_st["up"] and best_st["successes"] >= rec_th:
                        try:
                            self._route_setter(best["iface"], best.get("gateway", ""))
                            cfg["active"] = best["iface"]
                            self._save(cfg)
                            self.store.event(
                                "failover",
                                f"FAILback: {active} → {best['iface']} "
                                f"({best.get('name', '')}): primary recovered",
                                src_ip=best["iface"])
                            self.runtime[best["iface"]]["successes"] = 0
                        except Exception as e:  # noqa: BLE001
                            self.last_error = str(e)
                            self.store.event("failover", f"Route switch failed: {e}")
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
                iface = str(ch.get("iface", "")).strip()
                if not iface or iface in seen:
                    continue
                seen.add(iface)
                channels.append({
                    "name": str(ch.get("name") or f"WAN {i+1}"),
                    "iface": iface,
                    "gateway": str(ch.get("gateway", "")).strip(),
                    "priority": int(ch.get("priority", i)),
                })
            patch["channels"] = channels
            if cfg.get("active") not in seen:
                cfg["active"] = channels[0]["iface"] if channels else ""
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
        self.store.event("failover", "Settings updated" +
                         (" (enabled)" if cfg.get("enabled") else " (disabled)"))
        return cfg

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
            channels.append({
                **ch,
                "up": st.get("up", None),
                "fails": st.get("fails", 0),
                "successes": st.get("successes", 0),
                "last_ok": st.get("last_ok", 0),
                "active": cfg.get("active") == ch["iface"],
            })
        return {
            "mode": self.mode,
            "enabled": bool(cfg.get("enabled")),
            "interval": cfg.get("interval", 10),
            "fail_threshold": cfg.get("fail_threshold", 3),
            "recover_threshold": cfg.get("recover_threshold", 3),
            "ping_targets": cfg.get("ping_targets", []),
            "active": cfg.get("active", ""),
            "channels": channels,
            "last_error": self.last_error,
        }
