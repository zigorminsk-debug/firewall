"""System status: CPU, RAM, interfaces, traffic counters (no external deps)."""
from __future__ import annotations

import os
import platform
import socket
import time
from typing import Optional

_start = time.time()


def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def cpu_percent(interval: float = 0.3) -> float:
    def snap() -> tuple[int, int]:
        vals = _read("/proc/stat").splitlines()[0].split()[1:]
        idle = int(vals[3]) + (int(vals[4]) if len(vals) > 4 else 0)
        total = sum(int(v) for v in vals)
        return idle, total
    i1, t1 = snap()
    time.sleep(interval)
    i2, t2 = snap()
    dt = t2 - t1
    return round(100.0 * (1 - (i2 - i1) / dt), 1) if dt > 0 else 0.0


def mem_info() -> dict:
    info = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        info[k.strip()] = v.strip()
    def kb(key: str) -> int:
        return int(info.get(key, "0 kB").split()[0])
    total = kb("MemTotal")
    avail = kb("MemAvailable")
    return {"total_mb": total // 1024, "used_mb": (total - avail) // 1024,
            "percent": round(100 * (total - avail) / total, 1) if total else 0}


def uptime() -> dict:
    up = float((_read("/proc/uptime").split() or ["0"])[0])
    days = int(up // 86400)
    hours = int((up % 86400) // 3600)
    mins = int((up % 3600) // 60)
    return {"seconds": int(up), "text": f"{days}d {hours}h {mins}m"}


def load_avg() -> list[float]:
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except OSError:
        return [0.0, 0.0, 0.0]


def interfaces() -> list[dict]:
    out = []
    base = "/sys/class/net"
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base)):
        if name == "lo":
            continue
        oper = _read(f"{base}/{name}/operstate").strip()
        speed = _read(f"{base}/{name}/speed").strip()
        try:
            rx = int(_read(f"{base}/{name}/statistics/rx_bytes") or 0)
            tx = int(_read(f"{base}/{name}/statistics/tx_bytes") or 0)
        except ValueError:
            rx = tx = 0
        mac = _read(f"{base}/{name}/address").strip()
        out.append({
            "name": name, "state": oper, "speed_mbps": int(speed) if speed.isdigit() else None,
            "rx_bytes": rx, "tx_bytes": tx, "mac": mac,
        })
    return out


# traffic rate history (per interface, last N samples)
_history: dict[str, list[tuple[float, int, int]]] = {}
_hist_max = 120


def sample_traffic() -> list[dict]:
    now = time.time()
    rows = []
    for iface in interfaces():
        name = iface["name"]
        hist = _history.setdefault(name, [])
        prev = hist[-1] if hist else None
        hist.append((now, iface["rx_bytes"], iface["tx_bytes"]))
        if len(hist) > _hist_max:
            del hist[:- _hist_max]
        rx_kbps = tx_kbps = 0.0
        if prev and now > prev[0]:
            rx_kbps = (iface["rx_bytes"] - prev[1]) * 8 / (now - prev[0]) / 1000
            tx_kbps = (iface["tx_bytes"] - prev[2]) * 8 / (now - prev[0]) / 1000
        iface["rx_kbps"] = round(max(0.0, rx_kbps), 1)
        iface["tx_kbps"] = round(max(0.0, tx_kbps), 1)
        # sparkline history (kbps)
        spark_rx, spark_tx = [], []
        for i in range(1, len(hist)):
            dt = hist[i][0] - hist[i - 1][0]
            if dt <= 0:
                continue
            spark_rx.append(round((hist[i][1] - hist[i - 1][1]) * 8 / dt / 1000, 1))
            spark_tx.append(round((hist[i][2] - hist[i - 1][2]) * 8 / dt / 1000, 1))
        iface["spark_rx"] = spark_rx[-60:]
        iface["spark_tx"] = spark_tx[-60:]
        rows.append(iface)
    return rows


def hostname() -> str:
    return socket.gethostname()


def kernel() -> str:
    return platform.release()


def full_status(nft_mode: str = "", wg_status: Optional[dict] = None) -> dict:
    mem = mem_info()
    return {
        "hostname": hostname(),
        "kernel": kernel(),
        "platform": platform.platform(),
        "uptime": uptime(),
        "load": load_avg(),
        "cpu_percent": cpu_percent(),
        "memory": mem,
        "interfaces": sample_traffic(),
        "nft_mode": nft_mode,
        "wg": wg_status or {},
        "time": int(time.time()),
    }
