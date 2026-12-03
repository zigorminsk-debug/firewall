# FWGate

**NGFW-межсетевой экран для Ubuntu/Debian Server с веб-панелью управления**

FWGate — программный фаервол уровня next-gen: зональная фильтрация и NAT на
nftables, управление трафиком, защита от брутфорса с автоматическими
white/black-листами, подключение к провайдеру по PPPoE с резервированием
каналов, VPN-сервер WireGuard и множество Wi-Fi точек доступа — всё в одном
приложении с дружелюбным HTML-GUI.

[![build](https://github.com/zigorminsk-debug/firewall/actions/workflows/build.yml/badge.svg)](https://github.com/zigorminsk-debug/firewall/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/zigorminsk-debug/firewall)](https://github.com/zigorminsk-debug/firewall/releases)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![platform](https://img.shields.io/badge/platform-Ubuntu%20%7C%20Debian%20x86__64%20%7C%20ARM64-lightgrey.svg)](#-требования)

---

## ✨ Возможности

| Модуль | Описание |
|---|---|
| 🧱 **Политики и NAT** | Зональная модель (wan/lan/vpn), правила accept/drop по адресам/CIDR/портам, порядок выполнения, логирование, masquerade / SNAT / DNAT (порт-форвардинг), атомарное применение nftables |
| 🚦 **Управление трафиком** | Очереди tc-HTB: гарантированная полоса (rate), максимум (ceil), приоритет — на интерфейс или конкретный IP/CIDR |
| 🚧 **Защита от брутфорса** | Мониторинг логов системы и попыток входа в GUI, автоматический бан по порогу в набор nftables с TTL, ручной бан/разбан, **whitelist** (никогда не банится) и **blacklist** |
| 🔐 **VPN-сервер** | WireGuard: автоматическая генерация ключей, управление клиентами, выдача `.conf` и QR-кодов, статус handshake/трафика |
| 🌐 **Подключение к провайдеру** | PPPoE-клиент (pppd): подключение/отключение из GUI, авто-реконнект |
| 🔀 **Резервирование каналов** | Несколько каналов провайдера: проверка **пингом через интерфейс канала** (ловит не только обрыв кабеля, но и «мёртвый» канал при link-up), автопереключение и **авто-возврат (failback)** при восстановлении основного канала. **Два провайдера через один порт**: VLAN-подинтерфейсы и параллельные PPPoE-сессии на одном физическом интерфейсе |
| 📵 **Фильтр контента** | Блокировка сайтов по **группам-категориям** (реклама, соцсети, ставки, 18+…) на уровне DNS: собственный DNS-слушатель + перенаправление LAN :53 через nftables, готовые наборы доменов, статистика блокировок |
| 👥 **LDAP / Active Directory** | Вход в GUI и синхронизация пользователей с **Windows Server (AD)** через ldap3: сервисная учётка, фильтры поиска, роль admin по группе AD, страховка на локальных пользователей при недоступности сервера |
| 📶 **Wi-Fi точки доступа** | Несколько AP (hostapd) на разных адаптерах: SSID, канал, WPA2, привязка к зоне фаервола |
| 🛡 **Защита GUI** | Сессии, PBKDF2-хэши паролей, ограничение попыток входа |
| 📜 **Журнал** | События (баны, VPN, ISP, failover, content, ldap, входы), фильтр, экспорт CSV |
| ⬆️ **Авто-обновление** | Проверка релизов GitHub, авто-установка новой версии и перезапуск сервиса |

## 📦 Установка

Одна команда на чистый Ubuntu Server 22.04/24.04 (нужен root):

```bash
curl -fsSL https://raw.githubusercontent.com/zigorminsk-debug/firewall/main/install.sh | sudo bash
```

Скрипт установит системные пакеты, скачает **последний релиз** с GitHub,
разместит приложение в `/opt/fwgate`, зарегистрирует и запустит
systemd-сервис `fwgate`.

```bash
# конкретная версия:
FWGATE_VERSION=v0.2.0-12 curl -fsSL .../install.sh | sudo bash
# другой порт GUI:
FWGATE_PORT=8443 curl -fsSL .../install.sh | sudo bash
```

**Первый вход:** `http://<ip>:8080` · логин `admin` · пароль — в
`/opt/fwgate/data/initial-credentials.txt` (выводится установщиком).
Сразу смените пароль в ⚙ Настройки.

Обновление: встроенным механизмом (⚙ Настройки → Обновление) или повторной
установкой скрипта — данные и конфигурация сохраняются.

## 🚀 Быстрый старт

1. ⚙ **Настройки → Сетевые зоны**: назначьте интерфейсы (`wan=eth0`, `lan=eth1`) → **✅ Применить**.
2. 🧱 **Политики**: создайте правила между зонами; для выхода в интернет включите masquerade.
3. 🌐 **Интернет**: введите логин/пароль PPPoE провайдера → **▶ Connect**.
4. 🚧 **Защита**: настройте пороги анти-брутфорса, добавьте управляющие сети в whitelist.
5. 🔐 **VPN**: задайте Endpoint и пул адресов, создайте клиентов, выдайте `.conf`/QR.
6. 🔀 **Резервирование**: добавьте основной и резервный каналы, включите мониторинг.

Полное пошаговое руководство — в самом приложении: раздел **📖 Руководство**.

## 🖥 Требования

| Конфигурация | Сценарий | CPU | RAM | Диск | Сеть |
|---|---|---|---|---|---|
| Минимальная | до 20 чел., ≤200 Мбит/с, ≤10 VPN | 2 vCPU | 2 ГБ | 16–32 ГБ SSD | 2×1 Гбит |
| Рекомендованная | до 150 чел., 0.5–1 Гбит, 50 VPN, QoS | 4 vCPU | 8 ГБ | 128–256 ГБ SSD | 2–4 порта 1/2.5 Гбит |
| Высокая нагрузка | 1–10 Гбит, 200+ VPN, анти-DoS | 8+ ядер (AES-NI) | 16–32 ГБ | NVMe | 10 Гбит |

Подробнее — в [DESIGN.md](DESIGN.md).

## 🏗 Архитектура

```
Браузер (SPA) ──REST/JSON──▶ fwgate (Python 3, stdlib, SQLite)
                               ├─ nft.py       фильтрация/NAT, white/black-листы
                               ├─ traffic.py   очереди tc-HTB
                               ├─ wg.py        WireGuard-сервер и клиенты
                               ├─ pppoe.py     PPPoE-клиент провайдера
                               ├─ failover.py  мониторинг каналов, failover/failback
                               ├─ wlan.py      Wi-Fi AP (hostapd)
                               ├─ protect.py   анти-брутфорс, авто-баны
                               └─ update.py    авто-обновление с GitHub Releases
                                      │
                        ядро Linux: nftables · tc · wg · pppd · hostapd
```

Режимы: **live** (root — реальное управление сетью) и **sim** (демо/разработка
без root: GUI и API полностью работают, команды логируются).

## 🔁 CI/CD и версии

Каждый push запускает GitHub Actions: юнит-тесты → сборка → **релиз с
уникальным номером** (`v<версия>-<номер сборки>`, напр. `v0.2.0-12`) с
tarball и SHA256. Номер сборки инкрементируется автоматически.
Приложение следит за релизами и может обновляться само.

## 🧪 Разработка

```bash
git clone https://github.com/zigorminsk-debug/firewall.git
cd firewall
python3 -m unittest discover -s tests -v   # тесты (без root)
python3 -m fw --port 8080                  # demo-режим (sim)
sudo python3 -m fw                         # live-режим
```

API: `POST /api/login` → cookie; далее `GET /api/status`, `/api/rules`,
`/api/qos`, `/api/protection`, `/api/vpn`, `/api/isp`, `/api/failover`,
`/api/wlan`, `/api/update`, `/api/events`, `POST /api/apply`.

## 🛡 Безопность

- Пароли — PBKDF2-SHA256 (200k итераций), сессии — HttpOnly cookie.
- GUI и SSH открываются только из management-зон; default-политика — drop.
- Whitelist всегда имеет приоритет над чёрным списком.
- При доступе к панели извне оборачивайте reverse-proxy с TLS (nginx/caddy).

## 📄 Лицензия

[MIT](LICENSE)
