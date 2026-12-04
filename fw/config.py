"""Global configuration and paths for FWGate."""
from __future__ import annotations

import json
import os
import pathlib

APP_NAME = "FWGate"
APP_VERSION = "0.3.0"
HTTP_PORT = int(os.environ.get("FWGATE_PORT", "8080"))
HTTP_HOST = os.environ.get("FWGATE_HOST", "0.0.0.0")

# GitHub repo used for release checks / self-update
GITHUB_REPO = os.environ.get("FWGATE_REPO", "zigorminsk-debug/firewall")

# Build number is stamped by CI into fw/build_info.json ("dev" locally)
def _load_build() -> str:
    env = os.environ.get("FWGATE_BUILD")
    if env:
        return env
    info = pathlib.Path(__file__).parent / "build_info.json"
    try:
        return str(json.loads(info.read_text()).get("build", "dev"))
    except Exception:  # noqa: BLE001
        return "dev"


BUILD = _load_build()

# Data directory: SQLite DB, generated files, credentials note.
DATA_DIR = pathlib.Path(os.environ.get("FWGATE_DATA") or (pathlib.Path(__file__).resolve().parent.parent / "data"))

NFT_TABLE = "fw"
NFT_SET_WHITELIST = "whitelist"
NFT_SET_BLACKLIST = "blacklist"
NFT_SET_GEOIP4 = "geoip4"
NFT_SET_GEOIP6 = "geoip6"
WG_CONF_PATH = pathlib.Path(os.environ.get("FWGATE_WG_CONF", "/etc/wireguard/wg0.conf"))
PPPD_PEER_DIR = pathlib.Path(os.environ.get("FWGATE_PPP_DIR", "/etc/ppp/peers"))
PPPD_SECRETS = pathlib.Path(os.environ.get("FWGATE_PPP_SECRETS", "/etc/ppp/chap-secrets"))
HOSTAPD_DIR = pathlib.Path(os.environ.get("FWGATE_HOSTAPD_DIR", "/etc/hostapd"))

SESSION_TTL = 12 * 3600  # seconds

DEFAULT_SETTINGS: dict = {
    # zone -> list of interfaces (WLAN AP interfaces are managed in "wlan")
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
    # WLAN access points (hostapd): many APs on many adapters
    # ap = {id, iface, ssid, pass, channel, band(g|a), zone, country, enabled}
    "wlan": {"aps": []},
    # WAN failover / failback with ping health-check
    # channel = {name, iface, gateway, priority}
    "failover": {
        "enabled": False,
        "interval": 10,          # seconds between check cycles
        "fail_threshold": 3,     # consecutive failures -> switch
        "recover_threshold": 3,  # consecutive successes of primary -> failback
        "ping_targets": ["1.1.1.1", "8.8.8.8"],
        "channels": [],
        "active": "",            # iface of the currently active channel
    },
    # self-update from GitHub Releases
    "update": {"auto": True, "check_hours": 6},
    # LDAP / Active Directory (Windows Server) authentication
    "ldap": {
        "enabled": False,
        "server": "ldap://dc01.domain.local:389",  # or ldaps://dc:636
        "bind_dn": "CN=svc-fwgate,CN=Users,DC=domain,DC=local",
        "bind_pass": "",
        "base_dn": "DC=domain,DC=local",
        "user_filter": "(sAMAccountName={user})",  # {user} = escaped login
        "upn_suffix": "",        # if set: direct bind user@suffix (no search)
        "admin_group": "",       # DN/CN of group whose members get admin role
        "sync_filter": "",       # extra LDAP filter for user sync
        "sync_limit": 500,
        "timeout": 5,
        "fallback_local": True,  # allow local users if LDAP is down
    },
    # DNS content filter: block domains grouped by site categories
    "content": {
        "enabled": False,
        "upstream": ["1.1.1.1", "8.8.8.8"],
        "port": 5354,            # local DNS listener (LAN DNS redirected here)
        "redirect": True,        # nft: redirect LAN :53 -> filter
        "bypass_guard": False,   # nft: block LAN DoT(853) + DoH provider IPs
    },
    # GeoIP: allow/block whole countries (WL/BL by country)
    "geoip": {
        "enabled": False,
        "mode": "block",         # "block" = BL выбранных, "allow" = WL (только выбранные)
        "countries": [],         # ISO 3166-1 alpha-2, lowercase: ["cn", "ru"]
        "v6": True,              # also load IPv6 ranges
        "source": "github",      # github (ipverse/country-ip-blocks) | ipdeny
        "last_update": 0,
    },
}


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
