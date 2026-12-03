"""Global configuration and paths for FWGate."""
from __future__ import annotations

import os
import pathlib

APP_NAME = "FWGate"
APP_VERSION = "0.1.0"
HTTP_PORT = int(os.environ.get("FWGATE_PORT", "8080"))
HTTP_HOST = os.environ.get("FWGATE_HOST", "0.0.0.0")

# Data directory: SQLite DB, generated files, credentials note.
DATA_DIR = pathlib.Path(os.environ.get("FWGATE_DATA") or (pathlib.Path(__file__).resolve().parent.parent / "data"))

NFT_TABLE = "fw"
NFT_SET_WHITELIST = "whitelist"
NFT_SET_BLACKLIST = "blacklist"
WG_CONF_PATH = pathlib.Path(os.environ.get("FWGATE_WG_CONF", "/etc/wireguard/wg0.conf"))
PPPD_PEER_DIR = pathlib.Path(os.environ.get("FWGATE_PPP_DIR", "/etc/ppp/peers"))
PPPD_SECRETS = pathlib.Path(os.environ.get("FWGATE_PPP_SECRETS", "/etc/ppp/chap-secrets"))

SESSION_TTL = 12 * 3600  # seconds

DEFAULT_SETTINGS: dict = {
    # zone -> list of interfaces
    "zones": {"wan": [], "lan": [], "vpn": []},
    # local services reachable from mgmt zones (GUI, SSH)
    "mgmt": {"ports": [22, 8080], "zones": ["lan", "vpn"]},
    "wan": {"masquerade": True},
    "pppoe": {
        "enabled": False, "iface": "", "user": "", "pass": "",
        "peer": "fwgate", "mtu": 1492, "dns": True,
    },
    "wg": {
        "iface": "wg0", "port": 51820, "addr": "10.99.0.1/24",
        "dns": "1.1.1.1", "endpoint": "", "enabled": True,
        "private_key": "", "public_key": "",
    },
    "protection": {
        "enabled": True, "auto_ban": True,
        "gui_fail": 5, "gui_window": 300,   # login attempts per window
        "ssh_fail": 5, "ssh_window": 600,   # log patterns per window
        "ban_minutes": 60,
    },
}


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
