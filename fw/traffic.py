"""Traffic management: tc HTB queues (MikroTik simple-queue style)."""
from __future__ import annotations

import shutil
import subprocess

from .store import Store


def tc_available() -> bool:
    import os
    return shutil.which("tc") is not None and os.geteuid() == 0


class TrafficManager:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.mode = "live" if tc_available() else "sim"
        self.last_error = ""

    def _run(self, args: list[str]) -> tuple[bool, str]:
        if self.mode == "sim":
            return True, "sim: " + " ".join(args)
        try:
            res = subprocess.run(args, capture_output=True, text=True, timeout=10)
            ok = res.returncode == 0
            if not ok:
                self.last_error = res.stderr.strip()
            return ok, (res.stderr or res.stdout).strip()
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            return False, str(e)

    def apply(self) -> tuple[bool, str]:
        """(Re)build HTB trees per interface from qos table."""
        queues = [q for q in self.store.list_qos() if q["enabled"]]
        by_iface: dict[str, list[dict]] = {}
        for q in queues:
            by_iface.setdefault(q["iface"], []).append(q)

        errors = []
        for iface, qs in by_iface.items():
            # reset root qdisc
            self._run(["tc", "qdisc", "del", "dev", iface, "root"])
            ok, msg = self._run(["tc", "qdisc", "add", "dev", iface, "root", "handle", "1:",
                                 "htb", "default", "10"])
            if not ok and "File exists" not in msg:
                errors.append(f"{iface}: {msg}")
                continue
            for i, q in enumerate(qs, start=11):
                rate = f"{max(1, int(q['rate_kbps']))}kbit"
                ceil = f"{max(1, int(q['ceil_kbps']))}kbit"
                ok, msg = self._run([
                    "tc", "class", "add", "dev", iface, "parent", "1:", "classid", f"1:{i}",
                    "htb", "rate", rate, "ceil", ceil, "prio", str(q["prio"]),
                ])
                if not ok:
                    errors.append(f"{iface}/{q['name']}: {msg}")
                    continue
                if q["target"]:
                    ok, msg = self._run([
                        "tc", "filter", "add", "dev", iface, "protocol", "ip", "parent", "1:",
                        "prio", str(q["prio"]), "u32", "match", "ip", "dst", q["target"],
                        "flowid", f"1:{i}",
                    ])
                    if not ok:
                        errors.append(f"{iface}/{q['name']} filter: {msg}")
        if errors:
            self.last_error = "; ".join(errors)
            self.store.event("system", "tc apply issues: " + self.last_error)
            return False, self.last_error
        self.store.event("system", f"tc queues applied ({len(queues)} queues, {self.mode})")
        return True, f"{self.mode}: {len(queues)} queues"
