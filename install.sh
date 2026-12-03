#!/usr/bin/env bash
# FWGate installer — downloads the latest release from GitHub and installs
# it as a systemd service.
#
#   curl -fsSL https://raw.githubusercontent.com/zigorminsk-debug/firewall/main/install.sh | sudo bash
#
# Options (env):
#   FWGATE_VERSION=v0.2.0-12   install a specific release tag
#   FWGATE_PORT=8080           GUI port
#   FWGATE_REPO=owner/name     override GitHub repository
set -euo pipefail

REPO="${FWGATE_REPO:-zigorminsk-debug/firewall}"
PORT="${FWGATE_PORT:-8080}"
INSTALL_DIR="${FWGATE_HOME:-/opt/fwgate}"

if [[ $EUID -ne 0 ]]; then
  echo "Запустите от root: curl -fsSL .../install.sh | sudo bash" >&2
  exit 1
fi

echo "==> FWGate installer (repo: $REPO)"

# ---------- 1. system packages ----------
echo "==> Установка пакетов (nftables, wireguard-tools, ppp, hostapd, ldap3)…"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  nftables wireguard-tools wireguard iproute2 ppp hostapd qrencode \
  curl python3 ca-certificates python3-ldap3 >/dev/null \
  || apt-get install -y -qq python3-ldap3 >/dev/null || true  # optional (LDAP)

# ---------- 2. fetch release ----------
echo "==> Получение последнего релиза с GitHub…"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

api() { curl -fsSL -H "Accept: application/vnd.github+json" \
              -H "User-Agent: fwgate-installer" \
              "https://api.github.com/repos/$REPO/releases${1}"; }

if [[ -n "${FWGATE_VERSION:-}" ]]; then
  REL_JSON="$(api "/tags/$FWGATE_VERSION")"
else
  REL_JSON="$(api "/latest")"
fi

TAG=$(printf '%s' "$REL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name",""))')
if [[ -z "$TAG" ]]; then
  echo "Релиз не найден. Проверьте FWGATE_VERSION/repo." >&2
  exit 1
fi
echo "==> Версия: $TAG"

ASSET_URL=$(printf '%s' "$REL_JSON" | python3 -c '
import json,sys
rel = json.load(sys.stdin)
for a in rel.get("assets") or []:
    if a["name"].endswith(".tar.gz"):
        print(a["browser_download_url"]); break
')

if [[ -n "$ASSET_URL" ]]; then
  curl -fsSL -o "$TMP/fwgate.tar.gz" "$ASSET_URL"
else
  # fallback: source tarball of the tag
  curl -fsSL -o "$TMP/fwgate.tar.gz" \
    "https://github.com/$REPO/archive/refs/tags/$TAG.tar.gz"
fi

tar -xzf "$TMP/fwgate.tar.gz" -C "$TMP"
SRC=$(find "$TMP" -maxdepth 2 -type d -name 'fw' -printf '%h\n' | head -1)
if [[ -z "$SRC" || ! -d "$SRC/fw" ]]; then
  echo "Некорректный архив релиза." >&2
  exit 1
fi

# ---------- 3. install files ----------
echo "==> Копирование в $INSTALL_DIR…"
mkdir -p "$INSTALL_DIR"
# preserve runtime data across updates
if [[ -d "$INSTALL_DIR/data" ]]; then
  cp -a "$INSTALL_DIR/data" "$TMP/data-backup"
fi
rm -rf "$INSTALL_DIR/fw"
cp -r "$SRC/fw" "$INSTALL_DIR/fw"
find "$INSTALL_DIR" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
for f in install.sh README.md DESIGN.md LICENSE; do
  [[ -f "$SRC/$f" ]] && cp "$SRC/$f" "$INSTALL_DIR/"
done
if [[ -d "$TMP/data-backup" ]]; then
  rm -rf "$INSTALL_DIR/data"
  mv "$TMP/data-backup" "$INSTALL_DIR/data"
fi
chmod +x "$INSTALL_DIR/install.sh" 2>/dev/null || true

# ---------- 4. systemd unit ----------
echo "==> Systemd unit…"
cat > /etc/systemd/system/fwgate.service <<EOF
[Unit]
Description=FWGate firewall appliance (GUI + nftables)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/python3 -m fw --host 0.0.0.0 --port $PORT
Restart=always
RestartSec=3
Environment=FWGATE_DATA=$INSTALL_DIR/data
Environment=FWGATE_REPO=$REPO
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=$INSTALL_DIR/data /etc/wireguard /etc/ppp /etc/hostapd /run

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable fwgate.service >/dev/null 2>&1
systemctl restart fwgate.service
sleep 1
systemctl --quiet is-active fwgate.service || {
  echo "Сервис не стартовал: journalctl -u fwgate -n 50" >&2
  exit 1
}

IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "<ip>")
echo
echo "==> FWGate $TAG установлен."
echo "    GUI:   http://$IP:$PORT"
echo "    Лог:   journalctl -u fwgate -f"
CREDS="$INSTALL_DIR/data/initial-credentials.txt"
if [[ -f "$CREDS" ]]; then
  echo "    Логин/пароль:"
  sed 's/^/      /' "$CREDS"
fi
echo "    Смените пароль после первого входа!"
