# FWGate 🛡️

**Межсетевой экран уровня NGFW на Ubuntu/Debian Server с дружелюбным HTML-GUI** —
по принципу FortiGate (зоны, политики, NAT), с функциями MikroTik (VPN-сервер,
очереди трафика) и Fail2ban (авто white/black-листы против брутфорса).

Подробное описание функционала и **минимального железа** — в [DESIGN.md](DESIGN.md).

## Возможности

| Модуль | Что делает |
|---|---|
| 🧱 **Политики** | Зоны wan/lan/vpn, правила accept/drop по адресам/портам, порядок, логирование, masquerade/SNAT/DNAT (порт-форвардинг), атомарный apply `nftables` |
| 🚦 **Трафик/QoS** | Очереди tc-HTB: rate/ceil/приоритет на IP или интерфейс (аналог Simple Queue в MikroTik) |
| 🚧 **Защита** | Анти-брутфорс: следит за логами (sshd, веб) и входом в GUI, авто-бан в nft-набор с TTL, ручной бан, **whitelist/blacklist** с приоритетом |
| 🔐 **VPN** | WireGuard-сервер: пиры-клиенты, генерация ключей X25519, выдача `.conf` и статус handshake/rx/tx |
| 🌐 **Интернет** | PPPoE-клиент провайдера (pppd, persist, connect/disconnect из GUI) |
| 📜 **Журнал** | События (баны, VPN, ISP, входы), фильтр, экспорт CSV |
| ⚙️ **Настройки** | Зоны, management-порты, WG-параметры, смена пароля, просмотр ruleset |

## Установка (Ubuntu Server 22.04/24.04)

```bash
sudo bash install.sh
```

Затем откройте `http://<ip>:8080`, логин `admin`, пароль — в файле
`data/initial-credentials.txt` (выводится при первом запуске). **Смените пароль!**

## Запуск в демо-режиме (без root)

```bash
python3 -m fw --port 8080
```

Без root/`nft` приложение работает в режиме **sim**: GUI полностью функционален,
правила генерируются и отображаются, но в ядро не применяются. С root — режим
**live** (nftables/tc/wg/pppd реально управляются).

## Ручная установка без скрипта

```bash
sudo apt install nftables wireguard-tools ppp qrencode
sudo python3 -m fw            # live-режим
# или
python3 -m fw --port 8080     # demo
```

## Структура

```
fw/
├── __main__.py   точка входа
├── web.py        REST API + раздача GUI (stdlib http.server)
├── nft.py        генерация/apply nftables, white/black-листы
├── traffic.py    tc HTB очереди
├── wg.py         WireGuard (ключи X25519, пира, конфиги)
├── pppoe.py      PPPoE-клиент провайдера
├── protect.py    анти-брутфорс, лог-вотчер, авто-баны
├── system.py     CPU/RAM/интерфейсы/трафик
├── store.py      SQLite (правила, пирсы, баны, события)
└── static/       GUI: index.html · style.css · app.js
```

## API (для интеграций)

`POST /api/login` → cookie · `GET /api/status` · `GET|POST /api/rules` ·
`GET /api/qos` · `GET /api/protection` · `GET /api/vpn` · `GET /api/isp` ·
`GET /api/events` · `POST /api/apply` · `GET /api/ruleset`

## Тесты

```bash
python3 -m unittest discover -s tests -v
```
