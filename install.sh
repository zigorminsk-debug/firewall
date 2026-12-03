#!/usr/bin/env bash
# FWGate installer for Ubuntu/Debian Server
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Запустите от root: sudo bash install.sh" >&2
  exit 1
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "==> Установка пакетов (nftables, wireguard-tools, ppp)…"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  nftables wireguard-tools wireguard iproute2 ppp qrencode curl

echo "==> Копирование приложения в /opt/fwgate…"
mkdir -p /opt/fwgate
cp -r "$APP_DIR/fw" "$APP_DIR/README.md" "$APP_DIR/DESIGN.md" /opt/fwgate/ 2>/dev/null || true
cp -r "$APP_DIR/fw" /opt/fwgate/

echo "==> Systemd unit…"
cat > /etc/systemd/system/fwgate.service <<'EOF'
[Unit]
Description=FWGate firewall appliance (GUI + nftables)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/fwgate
ExecStart=/usr/bin/python3 -m fw --host 0.0.0.0 --port 8080
Restart=always
RestartSec=3
# capabilities for nft/tc/wg without full root when possible
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=/opt/fwgate/data /etc/wireguard /etc/ppp

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now fwgate.service || systemctl start fwgate.service

echo
echo "==> FWGate установлен и запущен."
echo "    GUI:  http://$(hostname -I 2>/dev/null | awk '{print $1}'):8080"
echo "    Лог:  journalctl -u fwgate -f"
echo "    Пароль: cat /opt/fwgate/data/initial-credentials.txt"
