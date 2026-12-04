/* FWGate SPA — vanilla JS */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtBytes = (b) => {
  if (b > 1e9) return (b/1e9).toFixed(1) + " ГБ";
  if (b > 1e6) return (b/1e6).toFixed(1) + " МБ";
  if (b > 1e3) return (b/1e3).toFixed(1) + " КБ";
  return b + " Б";
};
const fmtTime = (ts) => new Date(ts * 1000).toLocaleString("ru-RU");

let STATE = { page: "dashboard", status: null, settings: null, interfaces: [] };

/* ---------- API ---------- */
async function api(method, url, body) {
  const opt = { method, headers: {} };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(url, opt);
  let data = {};
  try { data = await r.json(); } catch (_) {}
  if (r.status === 401 && url !== "/api/login") { showLogin(); throw new Error("unauthorized"); }
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

function toast(msg, cls = "") {
  const t = document.createElement("div");
  t.className = "toast " + cls;
  t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), 3800);
}

/* ---------- modal ---------- */
function openModal(title, html) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = html;
  $("#modal-back").classList.remove("hidden");
}
function closeModal() { $("#modal-back").classList.add("hidden"); }
$("#modal-back").addEventListener("click", e => { if (e.target.id === "modal-back") closeModal(); });

/* ---------- auth ---------- */
async function tryLogin(user, pass) {
  return api("POST", "/api/login", { username: user, password: pass });
}
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#login-error");
  err.classList.add("hidden");
  try {
    await tryLogin($("#login-user").value.trim(), $("#login-pass").value);
    await boot();
  } catch (ex) {
    err.textContent = ex.message;
    err.classList.remove("hidden");
  }
});
$("#btn-logout").addEventListener("click", async () => {
  try { await api("POST", "/api/logout"); } catch (_) {}
  showLogin();
});

function showLogin() {
  $("#login-view").classList.remove("hidden");
  $("#app-view").classList.add("hidden");
}
function showApp() {
  $("#login-view").classList.add("hidden");
  $("#app-view").classList.remove("hidden");
}

/* ---------- router ---------- */
const TITLES = {
  dashboard: "Дашборд", rules: "Политики фильтрации", traffic: "Трафик / QoS",
  protection: "Защита · White/Black-листы", content: "Фильтр контента (категории сайтов)",
  vpn: "VPN (WireGuard)", isp: "Интернет-подключение",
  failover: "Резервирование провайдеров",
  wlan: "Wi-Fi точки доступа", ldap: "LDAP / Active Directory",
  logs: "Журнал событий", guide: "Руководство по настройке", settings: "Настройки",
};
function nav(page) {
  STATE.page = page;
  location.hash = page;
  $$("#nav a").forEach(a => a.classList.toggle("active", a.dataset.page === page));
  $("#page-title").textContent = TITLES[page] || page;
  render();
}
window.addEventListener("hashchange", () => {
  const p = location.hash.slice(1);
  if (TITLES[p] && p !== STATE.page) nav(p);
});

/* ---------- dirty badge ---------- */
function setDirty(d) {
  $("#dirty-badge").classList.toggle("hidden", !d);
}
$("#btn-apply").addEventListener("click", async () => {
  const btn = $("#btn-apply");
  btn.disabled = true; btn.textContent = "⏳ Применяю…";
  try {
    const r = await api("POST", "/api/apply");
    const msgs = Object.entries(r.results).map(([k, v]) => `${k}: ${v.msg}`).join(" · ");
    toast(r.ok ? `Применено — ${msgs}` : `Ошибки: ${msgs}`, r.ok ? "ok" : "err");
    setDirty(false);
    render();
  } catch (e) { toast(e.message, "err"); }
  finally { btn.disabled = false; btn.textContent = "✅ Применить"; }
});

/* ---------- pages ---------- */
async function render() {
  const page = STATE.page;
  const c = $("#content");
  try {
    if (page === "dashboard") return await renderDashboard(c);
    if (page === "rules") return await renderRules(c);
    if (page === "traffic") return await renderTraffic(c);
    if (page === "protection") return await renderProtection(c);
    if (page === "content") return await renderContent(c);
    if (page === "vpn") return await renderVpn(c);
    if (page === "isp") return await renderIsp(c);
    if (page === "failover") return await renderFailover(c);
    if (page === "wlan") return await renderWlan(c);
    if (page === "ldap") return await renderLdap(c);
    if (page === "logs") return await renderLogs(c);
    if (page === "guide") return await renderGuide(c);
    if (page === "settings") return await renderSettings(c);
  } catch (e) {
    if (e.message !== "unauthorized") c.innerHTML = `<div class="card"><div class="empty">Ошибка: ${esc(e.message)}</div></div>`;
  }
}

/* ===== dashboard ===== */
async function renderDashboard(c) {
  const st = await api("GET", "/api/status");
  STATE.status = st;
  setDirty(st.dirty);
  $("#brand-ver").textContent = "v" + (st.version || "");
  $("#sb-mode").textContent = `nft:${st.nft_mode} · ${st.uptime.text}`;
  const ifaces = st.interfaces.map(i => {
    const hot = i.rx_kbps > 50000 || i.tx_kbps > 50000;
    return `<tr>
      <td><b>${esc(i.name)}</b> <span class="badge ${i.state === "up" ? "ok" : "muted"}">${esc(i.state)}</span></td>
      <td class="right mono">${i.rx_kbps.toLocaleString()} <span class="muted">кбит/с ↓</span></td>
      <td class="right mono">${i.tx_kbps.toLocaleString()} <span class="muted">кбит/с ↑</span></td>
      <td class="right mono muted">${fmtBytes(i.rx_bytes)} / ${fmtBytes(i.tx_bytes)}</td>
      <td>${sparkline(i.spark_rx, i.spark_tx)}</td>
    </tr>`;
  }).join("");
  const wgPeers = (st.wg.peers || []).length;
  const activeBans = st.protect.active_bans;
  const ispUp = st.isp.state === "up";
  c.innerHTML = `
  <div class="grid c4" style="margin-bottom:16px">
    <div class="card"><h3>CPU</h3><div class="stat-val">${st.cpu_percent}%</div>
      <div class="bar"><i class="${st.cpu_percent > 85 ? "hot" : ""}" style="width:${st.cpu_percent}%"></i></div>
      <div class="stat-sub">load ${st.load.join(" · ")}</div></div>
    <div class="card"><h3>Память</h3><div class="stat-val">${st.memory.percent}%</div>
      <div class="bar"><i class="${st.memory.percent > 85 ? "hot" : ""}" style="width:${st.memory.percent}%"></i></div>
      <div class="stat-sub">${st.memory.used_mb} / ${st.memory.total_mb} МБ</div></div>
    <div class="card"><h3>Аптайм</h3><div class="stat-val">${esc(st.uptime.text)}</div>
      <div class="stat-sub">${esc(st.hostname)} · ${esc(st.kernel)}</div></div>
    <div class="card"><h3>Состояние</h3>
      <div style="display:flex;flex-direction:column;gap:6px;margin-top:4px">
        <span class="badge ${ispUp ? "ok" : "err"}">🌐 Интернет: ${ispUp ? "online" : "offline"}</span>
        <span class="badge ${wgPeers ? "ok" : "muted"}">🔐 VPN-пиров: ${wgPeers}</span>
        <span class="badge ${activeBans ? "err" : "ok"}">🚧 Банов: ${activeBans}</span>
      </div></div>
  </div>
  <div class="card" style="margin-bottom:16px">
    <h3>Интерфейсы и трафик</h3>
    <table><thead><tr><th>Интерфейс</th><th class="right">Приём</th><th class="right">Передача</th>
      <th class="right">Всего RX/TX</th><th>График</th></tr></thead>
      <tbody>${ifaces || `<tr><td colspan="5" class="empty">нет интерфейсов</td></tr>`}</tbody></table>
  </div>
  <div class="grid c2">
    <div class="card"><h3>Последние события</h3>
      <table>${(await api("GET", "/api/events?limit=8")).events.map(e =>
        `<tr><td class="mono muted">${fmtTime(e.ts)}</td>
         <td><span class="pill ${e.kind === "ban" ? "drop" : e.kind === "unban" ? "accept" : "nat"}">${esc(e.kind)}</span></td>
         <td>${esc(e.message)}</td></tr>`).join("") ||
        `<tr><td class="empty">пусто</td></tr>`}</table></div>
    <div class="card"><h3>Защита от брутфорса</h3>
      <div class="kv" style="margin-bottom:10px">
        <dt>Статус</dt><dd><span class="badge ${st.protect.enabled ? "ok" : "err"}">${st.protect.enabled ? "включена" : "выключена"}</span></dd>
        <dt>Отслеживается IP</dt><dd>${st.protect.tracked_ips}</dd>
        <dt>Активных банов</dt><dd>${st.protect.active_bans}</dd>
        <dt>Порог GUI</dt><dd>${st.protect.settings.gui_fail} попыток / ${st.protect.settings.gui_window} c</dd>
        <dt>Порог SSH/логи</dt><dd>${st.protect.settings.ssh_fail} / ${st.protect.settings.ssh_window} c</dd>
        <dt>Авто-бан</dt><dd>${st.protect.settings.auto_ban ? "да" : "нет"} · TTL ${st.protect.settings.ban_minutes} мин</dd>
      </div>
      <button class="btn small" onclick="nav('protection')">Управление →</button></div>
  </div>`;
}

function sparkline(rx, tx) {
  if (!rx || !rx.length) return `<span class="muted">—</span>`;
  const w = 120, h = 30;
  const max = Math.max(...rx, ...tx, 1);
  const path = (arr, color) => {
    const pts = arr.map((v, i) => `${(i / (arr.length - 1 || 1) * w).toFixed(1)},${(h - v / max * (h - 4) - 2).toFixed(1)}`).join(" ");
    return `<polyline fill="none" stroke="${color}" stroke-width="1.5" points="${pts}"/>`;
  };
  return `<svg class="spark" width="${w}" height="${h}">${path(rx, "#2f6fed")}${tx && tx.length ? path(tx, "#16a34a") : ""}</svg>`;
}

/* ===== rules ===== */
async function renderRules(c) {
  const { rules, zones } = await api("GET", "/api/rules");
  const { aliases } = await api("GET", "/api/aliases");
  const zoneOpts = (sel) => ["any", "wan", "lan", "vpn"]
    .map(z => `<option value="${z}" ${sel === z ? "selected" : ""}>${z === "any" ? "любая" : z}</option>`).join("");
  const aliasRows = aliases.map(a => `<tr>
    <td><b class="mono">@${esc(a.name)}</b></td>
    <td class="mono" style="word-break:break-all">${esc(a.entries || "—")}</td>
    <td class="muted">${esc(a.comment || "")}</td>
    <td class="right"><button class="btn small danger" onclick="aliasDel(${a.id})">🗑</button></td>
  </tr>`).join("");
  const rows = rules.map((r, i) => `<tr>
    <td class="muted right">${i + 1}</td>
    <td><b>${esc(r.name)}</b></td>
    <td><span class="pill ${r.action === "accept" ? "accept" : "drop"}">${r.action}</span>
        ${r.log ? '<span class="badge muted" title="логировать">📝</span>' : ""}
        ${r.schedule ? `<span class="badge muted" title="расписание: ${esc(r.schedule)}">🕐</span>` : ""}</td>
    <td class="mono">${esc(r.src_zone)}${r.src_addr ? " · " + esc(r.src_addr) : ""}</td>
    <td class="mono">${esc(r.dst_zone)}${r.dst_addr ? " · " + esc(r.dst_addr) : ""}</td>
    <td class="mono">${esc(r.proto)}${r.dport ? ":" + esc(r.dport) : ""}</td>
    <td>${r.nat && r.nat !== "none" ? `<span class="pill nat">${esc(r.nat)}${r.nat_addr ? " → " + esc(r.nat_addr) + (r.nat_port ? ":" + r.nat_port : "") : ""}</span>` : '<span class="muted">—</span>'}</td>
    <td><label class="tgl"><input type="checkbox" ${r.enabled ? "checked" : ""}
        onchange="toggleRule(${r.id}, this.checked)"><i></i></label></td>
    <td><div class="row-actions">
      <button class="btn small" onclick="moveRule(${r.id},-1)" title="выше">▲</button>
      <button class="btn small" onclick="moveRule(${r.id},1)" title="ниже">▼</button>
      <button class="btn small" onclick='editRule(${JSON.stringify(r)})'>✏️</button>
      <button class="btn small danger" onclick="delRule(${r.id})">🗑</button>
    </div></td></tr>`).join("");
  c.innerHTML = `
  <div class="section-note">🧱 Правила выполняются сверху вниз. Default-политика: <b>drop</b>.
  Белый список и чёрный список имеют приоритет над правилами.</div>
  <div class="toolbar">
    <button class="btn primary" onclick="editRule(null)">＋ Новое правило</button>
    <span class="spacer"></span>
    <span class="muted">Зоны: ${Object.entries(zones).map(([z, ifs]) => `<b>${z}</b>=[${ifs.join(", ") || "—"}]`).join(" · ")}</span>
    <button class="btn small" onclick="nav('settings')">настроить зоны</button>
  </div>
  <div class="card" style="margin-bottom:16px">
    <h3>🗂 Объекты (алиасы)</h3>
    <div class="stat-sub" style="margin-bottom:8px">Группы адресов для правил:
      в поле источника/назначения правила указывайте <span class="mono">@имя</span>
      — подставятся все адреса группы. Изменения применяются с <b>✅ Применить</b>.</div>
    <table><thead><tr><th>Имя</th><th>Адреса (IP/CIDR)</th><th>Комментарий</th><th></th></tr></thead>
      <tbody>${aliasRows || `<tr><td colspan="4" class="empty">объектов нет</td></tr>`}</tbody></table>
    <div class="form-grid" style="margin-top:10px">
      <div class="field"><label>Имя</label><input id="al-name" placeholder="серверы"></div>
      <div class="field" style="grid-column:span 2"><label>Адреса (IP/CIDR, через запятую или с новой строки)</label>
        <textarea id="al-entries" rows="2" placeholder="10.0.0.5, 192.168.10.0/24"></textarea></div>
      <div class="field"><label>Комментарий</label><input id="al-comment" placeholder="внутренние серверы"></div>
      <div class="field" style="display:flex;align-items:flex-end">
        <button class="btn primary" onclick="aliasAdd()">＋ Объект</button></div>
    </div>
  </div>
  <div class="card" style="padding:6px 10px">
    <table><thead><tr><th>#</th><th>Имя</th><th>Действие</th><th>Источник</th><th>Назначение</th>
      <th>Сервис</th><th>NAT</th><th>On</th><th></th></tr></thead>
      <tbody>${rows || `<tr><td colspan="9" class="empty">правил нет — создайте первое</td></tr>`}</tbody></table>
  </div>`;
}
window.aliasAdd = async function () {
  const body = { name: $("#al-name").value.trim(), entries: $("#al-entries").value.trim(),
                 comment: $("#al-comment").value.trim() };
  if (!body.name) return toast("Укажите имя объекта", "err");
  try {
    await api("POST", "/api/aliases", body);
    toast("Объект добавлен — ✅ Применить", "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); }
};
window.aliasDel = async function (id) {
  if (!confirm("Удалить объект? Правила, ссылающиеся на него, перестанут матчиться.")) return;
  try { await api("DELETE", `/api/aliases/${id}`); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); }
};

window.editRule = function (r) {
  const isNew = !r;
  r = r || { name: "", enabled: 1, src_zone: "lan", dst_zone: "wan", src_addr: "", dst_addr: "",
    proto: "tcp", dport: "", action: "accept", log: 0, nat: "none", nat_addr: "", nat_port: 0 };
  openModal(isNew ? "Новое правило" : `Правило: ${r.name}`, `
  <div class="form-grid">
    <div class="field full"><label>Имя</label><input id="f-name" value="${esc(r.name)}" placeholder="Например: HTTP наружу"></div>
    <div class="field"><label>Зона-источник</label><select id="f-src_zone">${zoneSel(r.src_zone)}</select></div>
    <div class="field"><label>Зона-назначение</label><select id="f-dst_zone">${zoneSel(r.dst_zone)}</select></div>
    <div class="field"><label>Адрес источника (CIDR или @алиас)</label><input id="f-src_addr" value="${esc(r.src_addr)}" placeholder="пусто = любые · @серверы"></div>
    <div class="field"><label>Адрес назначения (CIDR или @алиас)</label><input id="f-dst_addr" value="${esc(r.dst_addr)}" placeholder="пусто = любые · @сеть-офиса"></div>
    <div class="field"><label>Протокол</label><select id="f-proto">
      ${["tcp","udp","icmp","any"].map(p => `<option ${r.proto === p ? "selected" : ""}>${p}</option>`).join("")}</select></div>
    <div class="field"><label>Порты (напр. 80,443 или 1000-2000)</label><input id="f-dport" value="${esc(r.dport)}"></div>
    <div class="field"><label>Действие</label><select id="f-action">
      <option value="accept" ${r.action === "accept" ? "selected" : ""}>accept (разрешить)</option>
      <option value="drop" ${r.action === "drop" ? "selected" : ""}>drop (заблокировать)</option></select></div>
    <div class="field"><label>NAT</label><select id="f-nat" onchange="document.getElementById('dnat-fields').style.display=this.value==='dnat'||this.value==='snat'?'grid':'none'">
      ${["none","masquerade","snat","dnat"].map(n => `<option ${r.nat === n ? "selected" : ""}>${n}</option>`).join("")}</select></div>
    <div class="field full form-grid" id="dnat-fields" style="display:${r.nat === "dnat" || r.nat === "snat" ? "grid" : "none"}">
      <div class="field"><label>${r.nat === "snat" ? "SNAT-адрес" : "Внутренний хост (DNAT)"}</label>
        <input id="f-nat_addr" value="${esc(r.nat_addr)}" placeholder="192.168.1.10"></div>
      <div class="field"><label>Порт назначения (0 = тот же)</label>
        <input id="f-nat_port" type="number" value="${r.nat_port || 0}"></div>
    </div>
    <div class="field"><label>Логировать</label><select id="f-log">
      <option value="0" ${!r.log ? "selected" : ""}>нет</option><option value="1" ${r.log ? "selected" : ""}>да</option></select></div>
    <div class="field"><label>Включено</label><select id="f-enabled">
      <option value="1" ${r.enabled ? "selected" : ""}>да</option><option value="0" ${!r.enabled ? "selected" : ""}>нет</option></select></div>
    <div class="field"><label>Расписание</label>
      <select id="f-sched" onchange="schedChanged()">${schedOpts(r.schedule)}</select></div>
    <div class="field" id="f-sched-custom" style="display:${schedKey(r.schedule) === "custom" ? "grid" : "none"};grid-template-columns:1fr 1fr;gap:6px">
      <label style="grid-column:1/-1;font-size:12px;opacity:.8">Дни недели и часы (правило действует только в это время)</label>
      ${[["1","Пн"],["2","Вт"],["3","Ср"],["4","Чт"],["5","Пт"],["6","Сб"],["0","Вс"]].map(([v,l]) =>
        `<label style="font-size:12px"><input type="checkbox" class="sc-day" value="${v}" ${schedDays(r.schedule).includes(parseInt(v,10)) ? "checked" : ""}> ${l}</label>`).join("")}
      <label style="font-size:12px">С <input id="f-sfrom" type="time" value="${esc(schedFrom(r.schedule) || "09:00")}" style="width:95px"></label>
      <label style="font-size:12px">По <input id="f-sto" type="time" value="${esc(schedTo(r.schedule) || "18:00")}" style="width:95px"></label>
    </div>
  </div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="saveRule(${isNew ? "null" : r.id})">Сохранить</button>
  </div>`);
};
function zoneSel(v) {
  return ["any","wan","lan","vpn"].map(z => `<option value="${z}" ${v === z ? "selected" : ""}>${z === "any" ? "любая" : z}</option>`).join("");
}
/* schedule helpers (0=Sun..6=Sat, same as nft meta day) */
const SCHED_PRESETS = {
  work: { days: [1,2,3,4,5], from: "09:00", to: "18:00" },
  night: { days: [0,1,2,3,4,5,6], from: "22:00", to: "07:00" },
  weekend: { days: [0,6] },
};
function schedParse(raw) {
  if (!raw) return null;
  try { return typeof raw === "string" ? JSON.parse(raw) : raw; } catch (e) { return null; }
}
function schedKey(raw) {
  const s = schedParse(raw);
  if (!s) return "always";
  const j = JSON.stringify(s);
  for (const [k, p] of Object.entries(SCHED_PRESETS))
    if (j === JSON.stringify(p)) return k;
  return "custom";
}
function schedOpts(raw) {
  const cur = schedKey(raw);
  return [["always","всегда"],["work","будни 9:00–18:00"],["night","ночь 22:00–07:00"],
          ["weekend","выходные"],["custom","свой…"]]
    .map(([v,l]) => `<option value="${v}" ${cur === v ? "selected" : ""}>${l}</option>`).join("");
}
function schedDays(raw) { const s = schedParse(raw); return (s && s.days) || []; }
function schedFrom(raw) { const s = schedParse(raw); return (s && s.from) || ""; }
function schedTo(raw) { const s = schedParse(raw); return (s && s.to) || ""; }
window.schedChanged = function () {
  const el = $("#f-sched-custom");
  if (el) el.style.display = $("#f-sched").value === "custom" ? "grid" : "none";
};
window.saveRule = async function (id) {
  const body = {
    name: $("#f-name").value.trim(),
    src_zone: $("#f-src_zone").value, dst_zone: $("#f-dst_zone").value,
    src_addr: $("#f-src_addr").value.trim(), dst_addr: $("#f-dst_addr").value.trim(),
    proto: $("#f-proto").value, dport: $("#f-dport").value.trim(),
    action: $("#f-action").value, nat: $("#f-nat").value,
    nat_addr: ($("#f-nat_addr") && $("#f-nat_addr").value.trim()) || "",
    nat_port: parseInt(($("#f-nat_port") && $("#f-nat_port").value) || 0, 10),
    log: parseInt($("#f-log").value, 10), enabled: parseInt($("#f-enabled").value, 10),
  };
  const sk = $("#f-sched").value;
  if (sk === "custom") {
    const days = [...document.querySelectorAll(".sc-day:checked")].map(x => parseInt(x.value, 10));
    body.schedule = { days, from: $("#f-sfrom").value, to: $("#f-sto").value };
  } else if (sk !== "always") {
    body.schedule = sk;  // preset name — server expands
  } else {
    body.schedule = "";
  }
  try {
    await api(id ? "PUT" : "POST", id ? `/api/rules/${id}` : "/api/rules", body);
    closeModal(); toast("Сохранено — не забудьте «Применить»", "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); }
};
window.toggleRule = async function (id, on) {
  try { await api("PUT", `/api/rules/${id}`, { enabled: on ? 1 : 0 }); setDirty(true); }
  catch (e) { toast(e.message, "err"); render(); }
};
window.moveRule = async function (id, delta) {
  try { await api("POST", `/api/rules/${id}/move`, { delta }); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.delRule = async function (id) {
  if (!confirm("Удалить правило?")) return;
  try { await api("DELETE", `/api/rules/${id}`); setDirty(true); toast("Удалено", "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};

/* ===== traffic / QoS ===== */
async function renderTraffic(c) {
  const { queues, mode } = await api("GET", "/api/qos");
  const ifaces = (STATE.status?.interfaces || (await api("GET", "/api/status")).interfaces);
  const ifaceOpts = (sel) => ifaces.map(i => `<option value="${i.name}" ${sel === i.name ? "selected" : ""}>${i.name}</option>`).join("");
  const rows = queues.map(q => `<tr>
    <td><b>${esc(q.name)}</b></td>
    <td class="mono">${esc(q.iface)}</td>
    <td class="mono">${esc(q.target || "по умолчанию")}</td>
    <td class="mono">${q.rate_kbps} кбит/с</td>
    <td class="mono">${q.ceil_kbps} кбит/с</td>
    <td>${q.prio}</td>
    <td><label class="tgl"><input type="checkbox" ${q.enabled ? "checked" : ""}
        onchange="toggleQos(${q.id}, this.checked)"><i></i></label></td>
    <td><div class="row-actions">
      <button class="btn small" onclick='editQos(${JSON.stringify(q)})'>✏️</button>
      <button class="btn small danger" onclick="delQos(${q.id})">🗑</button></div></td></tr>`).join("");
  c.innerHTML = `
  <div class="section-note">🚦 Очереди tc-HTB: <b>rate</b> — гарантированная полоса, <b>ceil</b> — максимум.
  Target = IP/CIDR клиента (напр. 192.168.1.50/32). Режим движка: <b>${mode}</b>.</div>
  <div class="toolbar"><button class="btn primary" onclick="editQos(null)">＋ Новая очередь</button></div>
  <div class="card" style="padding:6px 10px">
    <table><thead><tr><th>Имя</th><th>Интерфейс</th><th>Цель</th><th>Rate</th><th>Ceil</th>
      <th>Prio</th><th>On</th><th></th></tr></thead>
      <tbody>${rows || `<tr><td colspan="8" class="empty">очередей нет</td></tr>`}</tbody></table></div>`;
}
window.editQos = function (q) {
  const isNew = !q;
  q = q || { name: "", iface: "", target: "", rate_kbps: 1000, ceil_kbps: 10000, prio: 3, enabled: 1 };
  const ifaces = (STATE.status?.interfaces || []).map(i => i.name);
  openModal(isNew ? "Новая очередь" : `Очередь: ${q.name}`, `
  <div class="form-grid">
    <div class="field"><label>Имя</label><input id="q-name" value="${esc(q.name)}"></div>
    <div class="field"><label>Интерфейс</label><input id="q-iface" list="q-ifaces" value="${esc(q.iface)}" placeholder="eth0">
      <datalist id="q-ifaces">${ifaces.map(i => `<option value="${i}">`).join("")}</datalist></div>
    <div class="field full"><label>Цель (IP/CIDR, пусто = весь трафик интерфейса)</label>
      <input id="q-target" value="${esc(q.target)}" placeholder="192.168.1.0/24"></div>
    <div class="field"><label>Rate — гарантированно, кбит/с</label><input id="q-rate" type="number" value="${q.rate_kbps}"></div>
    <div class="field"><label>Ceil — максимум, кбит/с</label><input id="q-ceil" type="number" value="${q.ceil_kbps}"></div>
    <div class="field"><label>Приоритет (1 — высший)</label><input id="q-prio" type="number" min="1" max="7" value="${q.prio}"></div>
  </div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="saveQos(${isNew ? "null" : q.id})">Сохранить</button>
  </div>`);
};
window.saveQos = async function (id) {
  const body = {
    name: $("#q-name").value.trim(), iface: $("#q-iface").value.trim(),
    target: $("#q-target").value.trim(),
    rate_kbps: parseInt($("#q-rate").value, 10) || 1000,
    ceil_kbps: parseInt($("#q-ceil").value, 10) || 1000,
    prio: parseInt($("#q-prio").value, 10) || 3,
  };
  try {
    await api(id ? "PUT" : "POST", id ? `/api/qos/${id}` : "/api/qos", body);
    closeModal(); setDirty(true); toast("Сохранено", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.toggleQos = async function (id, on) {
  try { await api("PUT", `/api/qos/${id}`, { enabled: on ? 1 : 0 }); setDirty(true); }
  catch (e) { toast(e.message, "err"); render(); }
};
window.delQos = async function (id) {
  if (!confirm("Удалить очередь?")) return;
  try { await api("DELETE", `/api/qos/${id}`); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); }
};

/* ===== protection ===== */
async function renderProtection(c) {
  const d = await api("GET", "/api/protection");
  const s = d.stats.settings;
  const banRows = d.bans.map(b => `<tr>
    <td class="mono"><b>${esc(b.ip)}</b></td>
    <td><span class="badge ${b.source === "manual" ? "muted" : "err"}">${esc(b.source)}</span></td>
    <td>${esc(b.reason)}</td>
    <td class="mono muted">${fmtTime(b.created)}</td>
    <td class="mono">${b.until ? fmtTime(b.until) : "постоянный"}</td>
    <td class="right"><button class="btn small" onclick="unbanIp('${esc(b.ip)}')">Снять</button></td></tr>`).join("");
  const wlRows = d.whitelist.map(w => `<tr>
    <td class="mono"><b>${esc(w.ip)}</b></td><td>${esc(w.comment)}</td>
    <td class="mono muted">${fmtTime(w.created)}</td>
    <td class="right"><button class="btn small danger" onclick="delWl('${esc(w.ip)}')">✕</button></td></tr>`).join("");
  c.innerHTML = `
  <div class="section-note">🚧 Движок следит за логами (sshd, веб-логины, попытки входа в GUI)
  и банит IP по порогу в nftables-набор с TTL. Whitelist имеет приоритет и никогда не банится.</div>
  <div class="grid c2" style="margin-bottom:16px">
    <div class="card"><h3>Параметры защиты</h3>
      <div class="form-grid">
        <div class="field"><label>Включена</label>
          <select id="p-enabled"><option value="1" ${s.enabled ? "selected" : ""}>да</option>
          <option value="0" ${!s.enabled ? "selected" : ""}>нет</option></select></div>
        <div class="field"><label>Авто-бан</label>
          <select id="p-auto"><option value="1" ${s.auto_ban ? "selected" : ""}>да</option>
          <option value="0" ${!s.auto_ban ? "selected" : ""}>нет</option></select></div>
        <div class="field"><label>Порог входа в GUI (за окно)</label><input id="p-guif" type="number" value="${s.gui_fail}"></div>
        <div class="field"><label>Окно GUI, сек</label><input id="p-guiw" type="number" value="${s.gui_window}"></div>
        <div class="field"><label>Порог SSH/логи</label><input id="p-sshf" type="number" value="${s.ssh_fail}"></div>
        <div class="field"><label>Окно SSH, сек</label><input id="p-sshw" type="number" value="${s.ssh_window}"></div>
        <div class="field"><label>Время бана, мин</label><input id="p-banm" type="number" value="${s.ban_minutes}"></div>
        <div class="field" style="display:flex;align-items:flex-end">
          <button class="btn primary" onclick="saveProt()">Сохранить</button></div>
      </div>
      <div class="stat-sub" style="margin-top:8px">Отслеживается IP: <b>${d.stats.tracked_ips}</b> ·
        активных банов: <b>${d.stats.active_bans}</b></div>
    </div>
    <div class="card"><h3>Ручное управление</h3>
      <div class="form-grid">
        <div class="field full"><label>Заблокировать IP (вручную)</label>
          <input id="m-ban-ip" placeholder="1.2.3.4"></div>
        <div class="field"><label>Время, мин (0 = навсегда)</label><input id="m-ban-ttl" type="number" value="60"></div>
        <div class="field" style="display:flex;align-items:flex-end">
          <button class="btn danger" onclick="manualBan()">Заблокировать</button></div>
        <div class="field full"><label>Whitelist — IP или CIDR (не банить, всегда пускать)</label>
          <input id="m-wl-ip" placeholder="10.0.0.0/8 или 1.2.3.4"></div>
        <div class="field"><label>Комментарий</label><input id="m-wl-note" placeholder="админы"></div>
        <div class="field" style="display:flex;align-items:flex-end">
          <button class="btn primary" onclick="addWl()">＋ В whitelist</button></div>
      </div>
    </div>
  </div>
  <div class="card" style="margin-bottom:16px;padding:6px 10px">
    <h3 style="padding:10px 8px 0">Чёрный список (авто- и ручные баны)</h3>
    <table><thead><tr><th>IP</th><th>Источник</th><th>Причина</th><th>Создан</th><th>До</th><th></th></tr></thead>
      <tbody>${banRows || `<tr><td colspan="6" class="empty">заблокированных IP нет 🎉</td></tr>`}</tbody></table></div>
  <div class="card" style="padding:6px 10px">
    <h3 style="padding:10px 8px 0">Белый список</h3>
    <table><thead><tr><th>IP/CIDR</th><th>Комментарий</th><th>Добавлен</th><th></th></tr></thead>
      <tbody>${wlRows || `<tr><td colspan="4" class="empty">пусто</td></tr>`}</tbody></table></div>
  ${geoipCard(await api("GET", "/api/geoip"))}`;
}
function geoipCard(g) {
  const sel = new Set(g.countries || []);
  const opts = Object.entries(g.catalog || {}).map(([cc, name]) =>
    `<option value="${cc}" ${sel.has(cc) ? "selected" : ""}>${esc(cc.toUpperCase())} — ${esc(name)}</option>`).join("");
  const pc = (g.per_country || []).map(x =>
    `<tr><td class="mono">${esc(x.cc.toUpperCase())}</td><td>${esc(x.name)}</td>
     <td class="mono">${x.v4}</td><td class="mono">${x.v6}</td>
     <td>${x.ok ? '<span class="badge ok">ok</span>' : '<span class="badge err">нет данных</span>'}</td></tr>`).join("");
  return `
  <div class="card" style="margin-top:16px">
    <h3>🌍 GeoIP — белый/чёрный список по странам</h3>
    <div class="section-note" style="margin:6px 0 10px">Загрузка диапазонов IP стран и
      фильтрация трафика <b>от/к целым странам</b> в nftables.
      Режим <b>WL (allow)</b> — пускать <i>только</i> выбранные страны (вход и выход);
      <b>BL (block)</b> — блокировать выбранные. Диапазоны скачиваются вручную кнопкой ниже.</div>
    <div class="form-grid">
      <div class="field"><label>Включить</label>
        <label class="tgl"><input id="gi-en" type="checkbox" ${g.enabled ? "checked" : ""}><i></i></label></div>
      <div class="field"><label>Режим</label>
        <select id="gi-mode">
          <option value="block" ${g.mode === "block" ? "selected" : ""}>BL — блокировать выбранные</option>
          <option value="allow" ${g.mode === "allow" ? "selected" : ""}>WL — разрешить только выбранные</option>
        </select></div>
      <div class="field"><label>Источник</label>
        <select id="gi-src">
          <option value="github" ${g.source === "github" ? "selected" : ""}>GitHub (ipverse)</option>
          <option value="ipdeny" ${g.source === "ipdeny" ? "selected" : ""}>ipdeny.com</option>
        </select></div>
      <div class="field"><label>IPv6-диапазоны</label>
        <label class="tgl"><input id="gi-v6" type="checkbox" ${g.v6 ? "checked" : ""}><i></i></label></div>
      <div class="field full"><label>Страны (ISO-коды, можно несколько)</label>
        <select id="gi-cc" multiple size="8" style="width:100%">${opts}</select></div>
      <div class="field"><label>Или вручную (через запятую, приоритет)</label>
        <input id="gi-cc-manual" placeholder="cn, ru, ua" value=""></div>
      <div class="field" style="display:flex;align-items:flex-end;gap:8px">
        <button class="btn primary" onclick="giSave()">Сохранить</button>
        <button class="btn" onclick="giUpdate()">📥 Скачать диапазоны</button></div>
    </div>
    <div class="stat-sub" style="margin-top:8px">
      Загружено: <b>${g.ranges_v4}</b> IPv4 / <b>${g.ranges_v6}</b> IPv6 диапазонов ·
      обновлено: <b>${g.last_update ? fmtTime(g.last_update) : "—"}</b>
      ${g.last_error ? `<div style="color:var(--err)">Ошибка: ${esc(g.last_error)}</div>` : ""}</div>
    ${pc ? `<table style="margin-top:8px"><thead><tr><th>Код</th><th>Страна</th><th>IPv4</th><th>IPv6</th><th></th></tr></thead>
      <tbody>${pc}</tbody></table>` : ""}
  </div>`;
}
window.giSave = async function () {
  const manual = $("#gi-cc-manual").value.trim();
  const selected = [...$("#gi-cc").selectedOptions].map(o => o.value);
  const countries = manual ? manual.split(/[\s,;]+/).filter(Boolean) : selected;
  try {
    await api("PUT", "/api/geoip", {
      enabled: $("#gi-en").checked, mode: $("#gi-mode").value,
      source: $("#gi-src").value, v6: $("#gi-v6").checked, countries,
    });
    toast("GeoIP сохранён — нажмите ✅ Применить", "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); }
};
window.giUpdate = async function () {
  const manual = $("#gi-cc-manual").value.trim();
  const selected = [...$("#gi-cc").selectedOptions].map(o => o.value);
  const countries = manual ? manual.split(/[\s,;]+/).filter(Boolean) : selected;
  if (!countries.length) return toast("Выберите страны", "err");
  toast("Скачиваю диапазоны…", "");
  try {
    const r = await api("POST", "/api/geoip/update", { countries });
    const n = (r.downloaded || []).reduce((a, x) => a + x.ranges, 0);
    toast(`Готово: ${n} диапазонов`, "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); render(); }
};
window.saveProt = async function () {
  const body = {
    enabled: parseInt($("#p-enabled").value, 10) === 1,
    auto_ban: parseInt($("#p-auto").value, 10) === 1,
    gui_fail: parseInt($("#p-guif").value, 10) || 5,
    gui_window: parseInt($("#p-guiw").value, 10) || 300,
    ssh_fail: parseInt($("#p-sshf").value, 10) || 5,
    ssh_window: parseInt($("#p-sshw").value, 10) || 600,
    ban_minutes: parseInt($("#p-banm").value, 10) || 60,
  };
  try { await api("PUT", "/api/settings", { protection: body }); toast("Настройки защиты сохранены", "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.manualBan = async function () {
  const ip = $("#m-ban-ip").value.trim();
  if (!ip) return toast("Укажите IP", "err");
  try {
    await api("POST", "/api/protection/ban", { ip, ttl_minutes: parseInt($("#m-ban-ttl").value, 10) || 0, reason: "manual" });
    toast(`${ip} заблокирован`, "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.unbanIp = async function (ip) {
  try { await api("POST", "/api/protection/unban", { ip }); toast(`${ip} разблокирован`, "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.addWl = async function () {
  const ip = $("#m-wl-ip").value.trim();
  if (!ip) return toast("Укажите IP/CIDR", "err");
  try {
    await api("POST", "/api/protection/whitelist", { ip, comment: $("#m-wl-note").value.trim() });
    toast(`${ip} в whitelist`, "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); }
};
window.delWl = async function (ip) {
  try { await api("DELETE", `/api/protection/whitelist?ip=${encodeURIComponent(ip)}`); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); }
};

/* ===== vpn ===== */
async function renderVpn(c) {
  const d = await api("GET", "/api/vpn");
  const srv = d.server;
  const peerRows = d.peers.map(p => {
    const live = (srv.peers || []).find(x => x.pubkey === p.pubkey);
    const hs = live && live.latest_handshake ? fmtTime(live.latest_handshake) : "—";
    const rx = live ? fmtBytes(live.rx) : "—", tx = live ? fmtBytes(live.tx) : "—";
    return `<tr>
      <td><b>${esc(p.name)}</b></td>
      <td class="mono">${esc(p.ip)}</td>
      <td class="mono muted" title="${esc(p.pubkey)}">${esc(p.pubkey.slice(0, 12))}…</td>
      <td class="mono">${hs}</td>
      <td class="mono">${rx} / ${tx}</td>
      <td><label class="tgl"><input type="checkbox" ${p.enabled ? "checked" : ""}
          onchange="togglePeer(${p.id}, this.checked)"><i></i></label></td>
      <td><div class="row-actions">
        <button class="btn small" onclick="dlPeer(${p.id})">⬇ conf</button>
        <button class="btn small" onclick="showPeerQr(${p.id}, '${esc(p.name)}')">QR</button>
        <button class="btn small danger" onclick="delPeer(${p.id})">🗑</button></div></td></tr>`;
  }).join("");
  c.innerHTML = `
  <div class="section-note">🔐 WireGuard-сервер: раздавайте клиентам конфиги (conf/QR).
  Ключевая пара генерируется автоматически (X25519).</div>
  <div class="grid c4" style="margin-bottom:16px">
    <div class="card"><h3>Статус сервера</h3>
      <span class="badge ${srv.running ? "ok" : srv.mode === "sim" ? "warn" : "err"}">
        ${srv.running ? "running" : srv.mode === "sim" ? "sim mode" : "stopped"}</span>
      <div class="stat-sub" style="margin-top:8px">${esc(srv.iface)} · :${srv.port}</div>
      <div class="stat-sub mono">${esc(srv.addr)}</div></div>
    <div class="card"><h3>Публичный ключ</h3>
      <div class="mono" style="word-break:break-all;font-size:11px">${esc(srv.public_key)}</div>
      <button class="btn small" style="margin-top:8px" onclick="copyText('${esc(srv.public_key)}')">📋 Копировать</button></div>
    <div class="card"><h3>Пиры</h3><div class="stat-val">${d.peers.length}</div>
      <div class="stat-sub">активных рукопожатий: ${(srv.peers || []).filter(p => p.latest_handshake).length}</div></div>
    <div class="card"><h3>Endpoint для клиентов</h3>
      <div class="mono">${esc(srv.endpoint || "—")}:${srv.port}</div>
      <div class="stat-sub">укажите во вкладке «Настройки»</div></div>
  </div>
  <div class="toolbar">
    <button class="btn primary" onclick="addPeer()">＋ Новый клиент</button>
    <span class="spacer"></span>
    <button class="btn" onclick="applyVpn()">⚙ Применить конфиг WG</button>
    <button class="btn" onclick="showSrvConf()">📄 Конфиг сервера</button>
  </div>
  <div class="card" style="padding:6px 10px">
    <table><thead><tr><th>Имя</th><th>IP клиента</th><th>Публичный ключ</th><th>Handshake</th>
      <th>RX/TX</th><th>On</th><th></th></tr></thead>
      <tbody>${peerRows || `<tr><td colspan="7" class="empty">клиентов нет — добавьте первого</td></tr>`}</tbody></table></div>`;
}
window.addPeer = async function () {
  const ip = await (async () => {
    try { const s = await api("GET", "/api/settings"); return ""; } catch (_) { return ""; }
  })();
  openModal("Новый VPN-клиент", `
  <div class="form-grid">
    <div class="field"><label>Имя</label><input id="v-name" placeholder="Ноутбук Ивана"></div>
    <div class="field"><label>IP (пусто = авто из пула)</label><input id="v-ip" placeholder="10.99.0.10"></div>
    <div class="field full"><label>AllowedIPs сервера для этого пира (пусто = только его IP/32)</label>
      <input id="v-allowed" placeholder="10.99.0.0/24"></div>
  </div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="savePeer()">Создать</button></div>`);
};
window.savePeer = async function () {
  try {
    const r = await api("POST", "/api/vpn/peers", {
      name: $("#v-name").value.trim(), ip: $("#v-ip").value.trim(),
      allowed: $("#v-allowed").value.trim(),
    });
    closeModal(); toast(`Клиент «${r.peer.name}» создан`, "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); }
};
window.togglePeer = async function (id, on) {
  try { await api("PUT", `/api/vpn/peers/${id}`, { enabled: on }); setDirty(true); }
  catch (e) { toast(e.message, "err"); }
};
window.delPeer = async function (id) {
  if (!confirm("Удалить клиента?")) return;
  try { await api("DELETE", `/api/vpn/peers/${id}`); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.dlPeer = function (id) { window.open(`/api/vpn/peer/${id}/config?format=text`, "_blank"); };
window.showPeerQr = async function (id, name) {
  try {
    const r = await api("GET", `/api/vpn/peer/${id}/config`);
    openModal(`QR — ${name}`, `
      <div class="section-note">Сканируйте приложением WireGuard. Если QR не отображается —
      скачайте .conf кнопкой ⬇.</div>
      <div style="text-align:center"><pre class="code" style="text-align:left;display:inline-block">${esc(r.config)}</pre></div>
      <div class="form-actions"><button class="btn primary" onclick="dlPeer(${id});closeModal()">⬇ Скачать conf</button></div>`);
  } catch (e) { toast(e.message, "err"); }
};
window.showSrvConf = async function () {
  const d = await api("GET", "/api/ruleset"); // just to keep API warm
  const st = await api("GET", "/api/status");
  openModal("Конфиг WireGuard-сервера", `<pre class="code" id="srv-conf">загрузка…</pre>
    <div class="form-actions"><button class="btn" onclick="closeModal()">Закрыть</button></div>`);
  // fetch via vpn endpoint: build from public API — server config not exposed fully (private key hidden).
  $("#srv-conf").textContent =
`# Серверный конфиг хранится в БД и применяется кнопкой «Применить конфиг WG».
# Публичный ключ: ${st.wg.public_key}
# ListenPort: ${st.wg.port}
# Address: ${st.wg.addr}
# Полный конфиг (с приватным ключом) смотрите на сервере: data/fwgate.db → settings.wg
# или файл /etc/wireguard/wg0.conf после применения.`;
};
window.applyVpn = async function () {
  try { const r = await api("POST", "/api/vpn/apply"); toast(r.msg, r.ok ? "ok" : "err"); if (r.ok) setDirty(false); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.copyText = function (t) {
  navigator.clipboard?.writeText(t).then(() => toast("Скопировано", "ok"));
};

/* ===== isp ===== */
async function renderIsp(c) {
  const st = await api("GET", "/api/isp");
  const set = (await api("GET", "/api/settings")).pppoe;
  const stateBadge = { up: ["ok", "online"], down: ["err", "offline"], connecting: ["warn", "connecting…"] }[st.state] || ["muted", st.state];
  c.innerHTML = `
  <div class="section-note">🌐 Подключение к провайдеру по PPPoE (pppd). Логин/пароль хранятся
  в конфиге <span class="mono">/etc/ppp/peers</span>, авто-реконнект включён (persist).</div>
  <div class="grid c4" style="margin-bottom:16px">
    <div class="card"><h3>Состояние</h3>
      <span class="badge ${stateBadge[0]}">${stateBadge[1]}</span>
      <div class="stat-sub" style="margin-top:8px">IP: <b class="mono">${esc(st.ip || "—")}</b></div></div>
    <div class="card"><h3>Интерфейс</h3><div class="stat-val" style="font-size:18px">${esc(st.iface || "—")}</div>
      <div class="stat-sub">peer: ${esc(st.peer)} · MTU ${st.mtu}</div></div>
    <div class="card"><h3>Учётная запись</h3><div class="stat-val" style="font-size:18px">${esc(st.user || "—")}</div>
      <div class="stat-sub">режим: ${st.mode}</div></div>
    <div class="card"><h3>Управление</h3>
      <div style="display:flex;gap:8px;margin-top:4px">
        <button class="btn primary small" onclick="ispAct('connect')">▶ Connect</button>
        <button class="btn danger small" onclick="ispAct('disconnect')">■ Disconnect</button>
      </div>
      <div class="stat-sub" style="margin-top:8px">persist: ${st.persist ? "да" : "нет"}</div></div>
  </div>
  <div class="card" style="max-width:640px">
    <h3>Параметры PPPoE</h3>
    <div class="form-grid">
      <div class="field"><label>WAN-интерфейс</label><input id="i-iface" value="${esc(set.iface)}" placeholder="eth0"></div>
      <div class="field"><label>Имя peer-файла</label><input id="i-peer" value="${esc(set.peer)}"></div>
      <div class="field"><label>Логин провайдера</label><input id="i-user" value="${esc(set.user)}"></div>
      <div class="field"><label>Пароль провайдера</label><input id="i-pass" type="password"
        value="" placeholder="${set.pass ? "•••• (изменить)" : "пароль"}"></div>
      <div class="field"><label>MTU</label><input id="i-mtu" type="number" value="${set.mtu}"></div>
    </div>
    <div class="form-actions"><button class="btn primary" onclick="saveIsp()">Сохранить</button></div>
  </div>`;
}
window.ispAct = async function (act) {
  try { const r = await api("POST", `/api/isp/${act}`); toast(r.msg, r.ok ? "ok" : "err"); setTimeout(render, 600); }
  catch (e) { toast(e.message, "err"); }
};
window.saveIsp = async function () {
  const body = {
    iface: $("#i-iface").value.trim(), peer: $("#i-peer").value.trim() || "fwgate",
    user: $("#i-user").value.trim(), mtu: parseInt($("#i-mtu").value, 10) || 1492,
    enabled: true,
  };
  const pass = $("#i-pass").value;
  if (pass) body.pass = pass;
  try { await api("PUT", "/api/settings", { pppoe: body }); toast("PPPoE сохранён", "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};

/* ===== logs ===== */
/* ===== failover (provider redundancy) ===== */
async function renderFailover(c) {
  const fo = await api("GET", "/api/failover");
  const slaOn = fo.sla && fo.sla.enabled;
  const chRows = fo.channels.map((ch, i) => `<tr>
    <td><b>${esc(ch.name)}</b> ${ch.active ? '<span class="badge ok">ACTIVE</span>' : ""}</td>
    <td class="mono">${esc(ch.iface)}${ch.type && ch.type !== "iface"
      ? ` <span class="badge muted">${esc(ch.type === "vlan" ? "vlan " + ch.vlan_id : "pppoe")}</span>` : ""}</td>
    <td class="mono">${esc(ch.gateway || "auto")}</td>
    <td>${ch.priority}</td>
    <td>${ch.up === null || ch.up === undefined ? '<span class="badge muted">нет данных</span>'
      : ch.up ? '<span class="badge ok">OK</span>' : `<span class="badge err">DOWN (${ch.fails})</span>`}</td>
    <td class="mono">${ch.rtt || ch.loss || ch.jitter
      ? `${ch.rtt || 0}ms · ${ch.jitter || 0}ms · ${ch.loss || 0}%` : "—"}</td>
    <td>${slaOn ? (ch.sla_ok ? '<span class="badge ok">SLA</span>'
      : `<span class="badge err" title="${esc(ch.sla_msg || "")}">VIOLATED</span>`) : "—"}</td>
    <td>${ch.successes}</td>
    <td class="right"><div class="row-actions">
      ${ch.active ? "" : `<button class="btn small" onclick="foSwitch('${esc(ch.iface)}')">→ этот</button>`}
      <button class="btn small" onclick='editChannel(${JSON.stringify(ch)})'>✏️</button>
      <button class="btn small danger" onclick="delChannel('${esc(ch.iface)}')">🗑</button>
    </div></td></tr>`).join("");
  const pbrRows = (fo.pbr || []).map(r => `<tr>
    <td><b>${esc(r.name)}</b> ${r.enabled ? "" : '<span class="badge muted">выкл</span>'}</td>
    <td class="mono">${esc(r.src_addr || "*")}</td>
    <td class="mono">${esc(r.dst_addr || "*")}</td>
    <td class="mono">${esc(r.proto)}${r.dport ? ":" + esc(r.dport) : ""}</td>
    <td class="mono">${esc(r.channel)}</td>
    <td class="right"><div class="row-actions">
      <label class="tgl"><input type="checkbox" ${r.enabled ? "checked" : ""}
        onchange="pbrToggle(${r.id}, this.checked)"><i></i></label>
      <button class="btn small danger" onclick="pbrDel(${r.id})">🗑</button>
    </div></td></tr>`).join("");
  c.innerHTML = `
  <div class="section-note">🔀 Резервирование каналов провайдера: основной WAN проверяется
  <b>пингом через свой интерфейс</b> (не только link-up). При ${fo.fail_threshold} подряд неудачах —
  переключение на резерв; после ${fo.recover_threshold} успешных пингов основного —
  <b>автоматический возврат (failback)</b>. Каналы ниже по приоритету (число больше) — резервные.</div>
  <div class="grid c4" style="margin-bottom:16px">
    <div class="card"><h3>Статус</h3>
      <span class="badge ${fo.enabled ? "ok" : "muted"}">${fo.enabled ? "мониторинг включён" : "выключен"}</span>
      <div class="stat-sub" style="margin-top:8px">Активный канал: <b class="mono">${esc(fo.active || "—")}</b></div>
      <div class="stat-sub">Режим: ${fo.mode}</div></div>
    <div class="card"><h3>Проверка</h3>
      <div class="stat-sub">Интервал: <b>${fo.interval} c</b></div>
      <div class="stat-sub">Цели: <span class="mono">${fo.ping_targets.map(esc).join(", ")}</span></div>
      <button class="btn small" style="margin-top:8px" onclick="foCheck()">🔍 Проверить сейчас</button></div>
    <div class="card"><h3>Пороги</h3>
      <div class="stat-sub">Переключение после: <b>${fo.fail_threshold}</b> неудач</div>
      <div class="stat-sub">Возврат после: <b>${fo.recover_threshold}</b> успехов</div></div>
    <div class="card"><h3>Управление</h3>
      <label class="tgl" style="vertical-align:middle"><input type="checkbox" ${fo.enabled ? "checked" : ""}
        onchange="foToggle(this.checked)"><i></i></label>
      <span class="stat-sub" style="margin-left:8px">авто-режим</span>
      <div style="margin-top:8px"><button class="btn small primary" onclick="editChannel(null)">＋ Канал</button></div></div>
  </div>
  <div class="grid c2" style="margin-bottom:16px">
    <div class="card"><h3>Параметры мониторинга</h3>
      <div class="form-grid">
        <div class="field"><label>Интервал проверки, сек</label>
          <input id="fo-int" type="number" min="3" value="${fo.interval}"></div>
        <div class="field"><label>Цели пинга (через запятую)</label>
          <input id="fo-targets" value="${esc(fo.ping_targets.join(", "))}"></div>
        <div class="field"><label>Неудач до переключения</label>
          <input id="fo-fail" type="number" min="1" value="${fo.fail_threshold}"></div>
        <div class="field"><label>Успехов до возврата</label>
          <input id="fo-rec" type="number" min="1" value="${fo.recover_threshold}"></div>
      </div>
      <div class="form-actions"><button class="btn primary" onclick="foSave()">Сохранить</button></div>
    </div>
    <div class="card"><h3>Как это работает</h3>
      <ol style="padding-left:18px;line-height:1.7;font-size:13px">
        <li>Каждые ${fo.interval} сек пинг идёт <b>через интерфейс канала</b> (<span class="mono">ping -I eth0</span>), т.е. проверяется реальный трафик провайдера, а не только link-up.</li>
        <li>${fo.fail_threshold} подряд ошибок → активный канал помечается DOWN, маршрут по умолчанию переключается на здоровый резерв (приоритет ниже = выше).</li>
        <li>Основной канал отвечает ${fo.rec_th || fo.recover_threshold} раз подряд → <b>failback</b>: маршрут возвращается на него.</li>
        <li>Все переключения пишутся в журнал с типом <span class="pill nat">failover</span>.</li>
      </ol></div>
  </div>
  <div class="grid c2" style="margin-bottom:16px">
    <div class="card"><h3>⚖️ SLA / SD-WAN</h3>
      <div class="stat-sub" style="margin-bottom:8px">Мониторинг качества канала
        (latency / jitter / loss) и авто-переключение при нарушении SLA
        — даже когда пинг ещё жив.</div>
      <div class="form-grid">
        <div class="field"><label>SLA включён</label>
          <label class="tgl"><input id="sla-en" type="checkbox" ${slaOn ? "checked" : ""}><i></i></label></div>
        <div class="field"><label>Проверок подряд до переключения</label>
          <input id="sla-checks" type="number" min="1" value="${(fo.sla && fo.sla.checks) || 2}"></div>
        <div class="field"><label>Latency, мс (макс.)</label>
          <input id="sla-lat" type="number" min="10" value="${(fo.sla && fo.sla.latency_ms) || 150}"></div>
        <div class="field"><label>Jitter, мс (макс.)</label>
          <input id="sla-jit" type="number" min="1" value="${(fo.sla && fo.sla.jitter_ms) || 50}"></div>
        <div class="field"><label>Потери, % (макс.)</label>
          <input id="sla-loss" type="number" min="1" max="100" value="${(fo.sla && fo.sla.loss_pct) || 10}"></div>
        <div class="field" style="display:flex;align-items:flex-end">
          <button class="btn primary" onclick="slaSave()">Сохранить SLA</button></div>
      </div>
      <div class="stat-sub">Метрики в таблице каналов: <span class="mono">RTT · Jitter · Loss</span>.
        Нарушение подряд ${((fo.sla && fo.sla.checks) || 2)}× → переключение с причиной в журнал.</div>
    </div>
    <div class="card"><h3>🧭 PBR — трафик через конкретный канал</h3>
      <div class="stat-sub" style="margin-bottom:8px">Правила маршрутизации: выбранный
        трафик (адреса/порты) идёт через указанный канал, минуя default-маршрут.
        Работает вместе с SLA: помеченный трафик не переключается автоматически.</div>
      <div class="form-grid">
        <div class="field"><label>Имя</label><input id="pbr-name" placeholder="VPN через резерв"></div>
        <div class="field"><label>Канал</label><select id="pbr-ch">
          ${fo.channels.map(c => `<option value="${esc(c.iface)}">${esc(c.name)} (${esc(c.iface)})</option>`).join("")}
        </select></div>
        <div class="field"><label>Источник (CIDR)</label><input id="pbr-src" placeholder="192.168.1.0/24"></div>
        <div class="field"><label>Назначение (CIDR)</label><input id="pbr-dst" placeholder="10.8.0.0/24"></div>
        <div class="field"><label>Протокол</label>
          <select id="pbr-proto">${["any","tcp","udp","icmp"].map(p => `<option>${p}</option>`).join("")}</select></div>
        <div class="field"><label>Порты</label><input id="pbr-dport" placeholder="53 или 500-600"></div>
        <div class="field" style="display:flex;align-items:flex-end">
          <button class="btn primary" onclick="pbrAdd()">＋ Правило</button></div>
      </div>
      <table style="margin-top:6px"><thead><tr><th>Имя</th><th>Источник</th><th>Назначение</th>
        <th>Сервис</th><th>Канал</th><th></th></tr></thead>
        <tbody>${pbrRows || `<tr><td colspan="6" class="empty">правил нет</td></tr>`}</tbody></table>
      <div class="stat-sub" style="margin-top:6px">Применяется кнопкой <b>✅ Применить</b>
        (ip rule fwmark + mangle-цепочка nft).</div>
    </div>
  </div>
  <div class="card" style="padding:6px 10px">
    <h3 style="padding:10px 8px 0">Каналы провайдеров</h3>
    <table><thead><tr><th>Канал</th><th>Интерфейс</th><th>Шлюз</th><th>Приоритет</th>
      <th>Состояние</th><th>RTT·Jit·Loss</th><th>SLA</th><th>Успехов</th><th></th></tr></thead>
      <tbody>${chRows || `<tr><td colspan="9" class="empty">каналов нет — добавьте основной WAN и резервный</td></tr>`}</tbody></table></div>`;
}
window.slaSave = async function () {
  try {
    await api("PUT", "/api/failover", { sla: {
      enabled: $("#sla-en").checked,
      checks: parseInt($("#sla-checks").value, 10) || 2,
      latency_ms: parseInt($("#sla-lat").value, 10) || 150,
      jitter_ms: parseInt($("#sla-jit").value, 10) || 50,
      loss_pct: parseInt($("#sla-loss").value, 10) || 10,
    }});
    toast("SLA сохранён", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.pbrAdd = async function () {
  const body = {
    name: $("#pbr-name").value.trim(),
    channel: $("#pbr-ch").value,
    src_addr: $("#pbr-src").value.trim(),
    dst_addr: $("#pbr-dst").value.trim(),
    proto: $("#pbr-proto").value,
    dport: $("#pbr-dport").value.trim(),
  };
  if (!body.name) return toast("Укажите имя", "err");
  try {
    await api("POST", "/api/failover/pbr", body);
    toast("Правило добавлено — ✅ Применить", "ok"); setDirty(true); render();
  } catch (e) { toast(e.message, "err"); }
};
window.pbrToggle = async function (id, on) {
  try { await api("PUT", `/api/failover/pbr/${id}`, { enabled: on ? 1 : 0 });
        setDirty(true); } catch (e) { toast(e.message, "err"); render(); }
};
window.pbrDel = async function (id) {
  if (!confirm("Удалить PBR-правило?")) return;
  try { await api("DELETE", `/api/failover/pbr/${id}`); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.foSave = async function () {
  try {
    await api("PUT", "/api/failover", {
      interval: parseInt($("#fo-int").value, 10) || 10,
      ping_targets: $("#fo-targets").value.split(",").map(x => x.trim()).filter(Boolean),
      fail_threshold: parseInt($("#fo-fail").value, 10) || 3,
      recover_threshold: parseInt($("#fo-rec").value, 10) || 3,
    });
    toast("Сохранено", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.foToggle = async function (on) {
  try { await api("PUT", "/api/failover", { enabled: on }); toast(on ? "Мониторинг включён" : "Мониторинг выключен", "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.foCheck = async function () {
  try { const r = await api("POST", "/api/failover/check", {}); toast(`Активный: ${r.active || "—"}`, "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.foSwitch = async function (iface) {
  try { await api("POST", "/api/failover/switch", { iface }); toast(`Переключено на ${iface}`, "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.editChannel = function (ch) {
  const isNew = !ch;
  ch = ch || { name: "", type: "iface", iface: "", gateway: "", priority: 50 };
  const t = ch.type || "iface";
  openModal(isNew ? "Новый канал провайдера" : `Канал: ${ch.name}`, `
  <div class="form-grid">
    <div class="field"><label>Название</label><input id="fc-name" value="${esc(ch.name)}" placeholder="Провайдер А"></div>
    <div class="field"><label>Тип канала</label>
      <select id="fc-type" onchange="fcTypeChanged()">
        <option value="iface" ${t === "iface" ? "selected" : ""}>Обычный интерфейс (eth0, ppp0)</option>
        <option value="vlan" ${t === "vlan" ? "selected" : ""}>VLAN на одном порту (второй провайдер)</option>
        <option value="pppoe" ${t === "pppoe" ? "selected" : ""}>PPPoE-сессия на том же порту</option>
      </select></div>
    <div class="field" id="fc-parent-w"><label>Физический интерфейс (parent)</label>
      <input id="fc-parent" value="${esc(ch.parent || "")}" placeholder="eth0"></div>
    <div class="field" id="fc-vlan-w"><label>VLAN ID (1–4094)</label>
      <input id="fc-vlan" type="number" min="1" max="4094" value="${ch.vlan_id || 100}"></div>
    <div class="field" id="fc-addr-w"><label>Адрес VLAN (CIDR, опц.)</label>
      <input id="fc-addr" value="${esc(ch.address || "")}" placeholder="10.10.10.2/24"></div>
    <div class="field" id="fc-user-w"><label>PPPoE пользователь</label>
      <input id="fc-user" value="${esc(ch.user || "")}"></div>
    <div class="field" id="fc-pass-w"><label>PPPoE пароль</label>
      <input id="fc-pass" type="password" value="${esc(ch._pw || "")}"></div>
    <div class="field" id="fc-unit-w"><label>Интерфейс PPP (pppN)</label>
      <input id="fc-unit" value="${esc(ch.iface || "")}" placeholder="ppp1"></div>
    <div class="field" id="fc-iface-w"><label>Интерфейс</label>
      <input id="fc-iface" value="${esc(ch.iface || "")}" placeholder="eth0 / ppp0"></div>
    <div class="field" id="fc-gw-w"><label>Шлюз (пусто = авто/DHCP)</label>
      <input id="fc-gw" value="${esc(ch.gateway || "")}"></div>
    <div class="field"><label>Приоритет (0 — основной, больше — резерв)</label>
      <input id="fc-prio" type="number" min="0" value="${ch.priority || 0}"></div>
  </div>
  <div class="stat-sub" id="fc-hint" style="margin-bottom:8px"></div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="saveChannel(${isNew ? "null" : JSON.stringify(ch.iface)})">Сохранить</button>
  </div>`);
  fcTypeChanged();
};
window.fcTypeChanged = function () {
  const t = $("#fc-type").value;
  const show = (id, on) => { const el = $(id); if (el) el.style.display = on ? "" : "none"; };
  show("#fc-parent-w", t !== "iface");
  show("#fc-vlan-w", t === "vlan");
  show("#fc-addr-w", t === "vlan");
  show("#fc-user-w", t === "pppoe");
  show("#fc-pass-w", t === "pppoe");
  show("#fc-unit-w", t === "pppoe");
  show("#fc-iface-w", t === "iface");
  show("#fc-gw-w", t === "iface");
  const hint = $("#fc-hint");
  if (hint) hint.innerHTML = t === "vlan"
    ? "Второй провайдер через один порт: тегированный VLAN (например eth0.100). Интерфейс создаётся автоматически."
    : t === "pppoe"
    ? "Вторая PPPoE-сессия на том же физическом порте (параллельно основной). Интерфейс — pppN."
    : "Обычный интерфейс или уже существующий ppp0.";
};
window.saveChannel = async function (oldIface) {
  const t = $("#fc-type").value;
  const ch = {
    name: $("#fc-name").value.trim(), type: t,
    gateway: $("#fc-gw") && $("#fc-gw").value.trim(),
    priority: parseInt($("#fc-prio").value, 10) || 0,
  };
  if (t === "iface") {
    ch.iface = $("#fc-iface").value.trim();
    if (!ch.iface) return toast("Укажите интерфейс", "err");
  } else if (t === "vlan") {
    ch.parent = $("#fc-parent").value.trim();
    ch.vlan_id = parseInt($("#fc-vlan").value, 10) || 0;
    ch.address = $("#fc-addr").value.trim();
    if (!ch.parent || !ch.vlan_id) return toast("Укажите parent и VLAN ID", "err");
  } else {
    ch.parent = $("#fc-parent").value.trim();
    ch.user = $("#fc-user").value.trim();
    ch._pw = $("#fc-pass").value;
    ch.iface = $("#fc-unit").value.trim();
    if (!ch.parent || !ch.user || !ch.iface)
      return toast("Укажите parent, пользователя и интерфейс pppN", "err");
  }
  try {
    const cur = await api("GET", "/api/failover");
    // keep full channel objects (types/parent/etc), drop only the edited one
    let channels = cur.channels.filter(x => x.iface !== oldIface);
    channels.push(ch);
    await api("PUT", "/api/failover", { channels });
    closeModal(); setDirty(true); toast("Канал сохранён — нажмите ✅ Применить для создания VLAN/PPPoE", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.delChannel = async function (iface) {
  if (!confirm("Удалить канал?")) return;
  try {
    const cur = await api("GET", "/api/failover");
    const channels = cur.channels.filter(x => x.iface !== iface);
    await api("PUT", "/api/failover", { channels });
    render();
  } catch (e) { toast(e.message, "err"); }
};

/* ===== wlan (multiple APs) ===== */
async function renderWlan(c) {
  const w = await api("GET", "/api/wlan");
  const zones = (STATE.settings && STATE.settings.zones) ||
    (await api("GET", "/api/settings")).zones;
  const apRows = w.aps.map(ap => `<tr>
    <td><b>${esc(ap.ssid)}</b></td>
    <td class="mono">${esc(ap.iface)}</td>
    <td>${ap.channel} <span class="muted">(${ap.band === "a" ? "5 ГГц" : "2.4 ГГц"})</span></td>
    <td>${ap.pass_set ? "🔒 WPA2" : '<span class="badge warn">открытая</span>'}</td>
    <td class="mono">${esc(ap.zone)}</td>
    <td>${ap.running ? '<span class="badge ok">AP up</span>' : '<span class="badge muted">down</span>'}
      ${ap.clients !== null && ap.clients !== undefined ? `<span class="badge muted">${ap.clients} кл.</span>` : ""}</td>
    <td><label class="tgl"><input type="checkbox" ${ap.enabled ? "checked" : ""}
        onchange="toggleAp(${ap.id}, this.checked)"><i></i></label></td>
    <td><div class="row-actions">
      <button class="btn small" onclick='editAp(${JSON.stringify(ap)})'>✏️</button>
      <button class="btn small danger" onclick="delAp(${ap.id})">🗑</button>
    </div></td></tr>`).join("");
  const zoneOpts = (sel) => Object.keys(zones).map(z =>
    `<option value="${z}" ${sel === z ? "selected" : ""}>${z}</option>`).join("");
  c.innerHTML = `
  <div class="section-note">📶 Несколько Wi-Fi точек доступа (hostapd): на разные адаптеры
  и/или разные SSID. Каждый AP попадает в выбранную зону фаервола (по умолчанию <b>lan</b>) —
  к Wi-Fi клиентам сразу применяются политики. Пароль WPA2: 8–63 символов (пусто = открытая).</div>
  <div class="grid c4" style="margin-bottom:16px">
    <div class="card"><h3>Режим</h3>
      <span class="badge ${w.mode === "live" ? "ok" : "warn"}">${w.mode}</span>
      <div class="stat-sub" style="margin-top:8px">hostapd: ${w.hostapd ? "установлен" : "не найден"}</div></div>
    <div class="card"><h3>Адаптеры</h3>
      <div class="mono" style="font-size:13px">${(w.adapters || []).map(esc).join(", ") || "не обнаружены"}</div>
      <div class="stat-sub">нужны драйверы с поддержкой AP (nl80211)</div></div>
    <div class="card"><h3>Точки доступа</h3><div class="stat-val">${w.aps.length}</div>
      <div class="stat-sub">активных: ${w.aps.filter(a => a.running).length}</div></div>
    <div class="card"><h3>Управление</h3>
      <button class="btn primary small" onclick="editAp(null)">＋ Новая точка</button>
      <div style="margin-top:8px"><button class="btn small" onclick="applyAll()">⚙ Применить всё</button></div></div>
  </div>
  <div class="card" style="padding:6px 10px">
    <table><thead><tr><th>SSID</th><th>Интерфейс</th><th>Канал</th><th>Шифрование</th>
      <th>Зона</th><th>Статус</th><th>On</th><th></th></tr></thead>
      <tbody>${apRows || `<tr><td colspan="8" class="empty">точек доступа нет — создайте первую</td></tr>`}</tbody></table></div>
  ${w.last_error ? `<div class="section-note" style="margin-top:14px;background:#fef2f2;border-color:#fecaca;color:#b91c1c">Ошибка: ${esc(w.last_error)}</div>` : ""}`;

  // stash zone options for modal
  window._zoneOpts = zoneOpts;
}
window.editAp = function (ap) {
  const isNew = !ap;
  ap = ap || { ssid: "", iface: "", pass: "", channel: 6, zone: "lan", country: "BY", enabled: 1 };
  const zoneOpts = window._zoneOpts || ((s) => `<option>lan</option>`);
  openModal(isNew ? "Новая Wi-Fi точка" : `AP: ${ap.ssid}`, `
  <div class="form-grid">
    <div class="field"><label>SSID</label><input id="wa-ssid" value="${esc(ap.ssid)}"></div>
    <div class="field"><label>Интерфейс</label><input id="wa-iface" value="${esc(ap.iface)}" placeholder="wlan0"></div>
    <div class="field full"><label>Пароль WPA2 (8–63, пусто = открытая сеть)</label>
      <input id="wa-pass" type="text" value="${esc(ap.pass || "")}" placeholder="минимум 8 символов"></div>
    <div class="field"><label>Канал (1–14 = 2.4 ГГц, 36–196 = 5 ГГц)</label>
      <input id="wa-ch" type="number" min="1" max="196" value="${ap.channel}"></div>
    <div class="field"><label>Страна (для DFS/мощности)</label>
      <input id="wa-country" maxlength="2" value="${esc(ap.country || "BY")}" placeholder="BY"></div>
    <div class="field"><label>Зона фаервола</label><select id="wa-zone">${zoneOpts(ap.zone)}</select></div>
    <div class="field"><label>Включена</label>
      <select id="wa-en"><option value="1" ${ap.enabled ? "selected" : ""}>да</option>
      <option value="0" ${!ap.enabled ? "selected" : ""}>нет</option></select></div>
  </div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="saveAp(${isNew ? "null" : ap.id})">Сохранить</button>
  </div>`);
};
window.saveAp = async function (id) {
  const body = {
    ssid: $("#wa-ssid").value.trim(), iface: $("#wa-iface").value.trim(),
    pass: $("#wa-pass").value, channel: parseInt($("#wa-ch").value, 10) || 6,
    country: $("#wa-country").value.trim().toUpperCase(), zone: $("#wa-zone").value,
    enabled: $("#wa-en").value === "1",
  };
  if (!body.ssid || !body.iface) return toast("SSID и интерфейс обязательны", "err");
  try {
    await api(id ? "PUT" : "POST", id ? `/api/wlan/aps/${id}` : "/api/wlan/aps", body);
    closeModal(); setDirty(true); toast("Сохранено — «Применить» запустит hostapd", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.toggleAp = async function (id, on) {
  try { await api("POST", `/api/wlan/aps/${id}/toggle`, { enabled: on }); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); render(); }
};
window.delAp = async function (id) {
  if (!confirm("Удалить точку доступа?")) return;
  try { await api("DELETE", `/api/wlan/aps/${id}`); setDirty(true); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.applyAll = async function () {
  const btn = $("#btn-apply");
  btn.click();
};

/* ===== content filter (site categories) ===== */
async function renderContent(c) {
  const d = await api("GET", "/api/content");
  const cfg = d.config || {};
  const sec = cfg.security || {};
  const st = d.status || {};
  const stats = st.stats || {};
  const havePreset = new Set(d.groups.map(g => g.name));
  const presetBtns = d.presets.map(k => {
    const label = k;
    return `<button class="btn small" onclick="addPreset('${esc(label)}')">＋ ${esc(label)}</button>`;
  }).join(" ");
  const rows = d.groups.map(g => `<tr>
    <td><b>${esc(g.name)}</b> ${g.builtin ? '<span class="badge muted">набор</span>' : ""}</td>
    <td>${g.count}</td>
    <td><label class="tgl"><input type="checkbox" ${g.enabled ? "checked" : ""}
      onchange="grpToggle(${g.id}, this.checked)"><i></i></label></td>
    <td>${(stats.by_group && stats.by_group[g.name]) || 0}</td>
    <td class="right"><div class="row-actions">
      <button class="btn small" onclick="grpEdit(${g.id})">✏️</button>
      <button class="btn small danger" onclick="grpDel(${g.id})">🗑</button>
    </div></td></tr>`).join("");
  const recent = (st.recent || []).slice(0, 10).map(r =>
    `<tr><td class="mono">${esc(fmtTime(r.ts))}</td><td class="mono">${esc(r.domain)}</td>
     <td>${esc(r.group)}</td></tr>`).join("");
  c.innerHTML = `
  <div class="section-note">📵 Фильтр контента блокирует доступ к сайтам по
  <b>группам-категориям</b> на уровне DNS: клиенты получают 0.0.0.0 вместо ответа.
  LAN-запросы перенаправляются сюда правилом nftables (<span class="mono">redirect :53</span>),
  либо укажите этот сервер как DNS в DHCP.</div>
  <div class="grid c4" style="margin-bottom:16px">
    <div class="card"><h3>Фильтр</h3>
      <label class="tgl" style="vertical-align:middle"><input type="checkbox" ${cfg.enabled ? "checked" : ""}
        onchange="cfToggle(this.checked)"><i></i></label>
      <span class="stat-sub" style="margin-left:8px">включён</span>
      <div class="stat-sub" style="margin-top:8px">Слушатель: <b class="mono">:${cfg.port || 5354}</b>
      ${st.running ? '<span class="badge ok">RUN</span>' : '<span class="badge muted">STOP</span>'}</div></div>
    <div class="card"><h3>Статистика</h3>
      <div class="stat-sub">Запросов: <b>${stats.queries || 0}</b></div>
      <div class="stat-sub">Заблокировано: <b>${stats.blocked || 0}</b></div>
      <div class="stat-sub">DNS Security: <b>${stats.sec_blocked || 0}</b>
        ${stats.sec_by_kind && Object.keys(stats.sec_by_kind).length
          ? `<span class="badge muted">${Object.entries(stats.sec_by_kind)
              .map(([k, v]) => k + ":" + v).join(" · ")}</span>` : ""}</div>
      <div class="stat-sub">Пропущено: <b>${stats.forwarded || 0}</b></div></div>
    <div class="card"><h3>DNS-редирект</h3>
      <label class="tgl" style="vertical-align:middle"><input type="checkbox" ${cfg.redirect !== false ? "checked" : ""}
        onchange="cfRedirect(this.checked)"><i></i></label>
      <span class="stat-sub" style="margin-left:8px">LAN :53 → фильтр</span>
      <div style="margin-top:8px">
        <label class="tgl" style="vertical-align:middle"><input type="checkbox" ${cfg.bypass_guard ? "checked" : ""}
          onchange="cfGuard(this.checked)"><i></i></label>
        <span class="stat-sub" style="margin-left:8px">Защита от обхода (DoH/DoT)</span></div>
      <div class="stat-sub" style="margin-top:8px">После включения нажмите
      <b>✅ Применить</b> для обновления nft.</div></div>
    <div class="card"><h3>Проверка домена</h3>
      <div class="row" style="gap:6px"><input id="cf-test-d" placeholder="example.com" style="flex:1">
      <button class="btn small" onclick="cfTest()">🔍</button></div>
      <div id="cf-test-r" class="stat-sub" style="margin-top:8px"></div></div>
  </div>
  <div class="card" style="margin-bottom:16px;padding:6px 10px">
    <h3 style="padding:10px 8px 0">Группы сайтов</h3>
    <table><thead><tr><th>Группа</th><th>Доменов</th><th>Вкл.</th><th>Блоков</th><th></th></tr></thead>
      <tbody>${rows || `<tr><td colspan="5" class="empty">групп нет — добавьте набор ниже или создайте свою</td></tr>`}</tbody></table>
    <div class="row" style="padding:10px 8px;gap:8px;flex-wrap:wrap;align-items:center">
      <button class="btn small primary" onclick="grpEdit(null)">＋ Своя группа</button>
      <span class="stat-sub">Готовые наборы:</span>${presetBtns}
    </div>
    <div class="row" style="padding:0 8px 12px;gap:6px">
      <input id="cf-upstream" value="${esc((cfg.upstream || []).join(", "))}" placeholder="DNS-серверы через запятую" style="flex:1">
      <input id="cf-port" type="number" min="1024" max="65535" value="${cfg.port || 5354}" style="width:110px" title="Порт слушателя">
      <button class="btn small" onclick="cfSaveNet()">Сохранить DNS</button>
    </div>
  </div>
  <div class="card" style="margin-bottom:16px">
    <h3>🛡 DNS Security (DGA / туннели / новые домены)</h3>
    <div class="stat-sub" style="margin-bottom:8px">Эвристики поверх DNS-фильтра:
      <b>DGA</b> — сгенерированные malware-имена (энтропия/гласные),
      <b>туннель</b> — длинные/многочисленные метки (выхлоп данных через DNS),
      <b>NRD</b> — домены из лента «новых регистраций» (URL текстового списка).
      Действие: <b>block</b> — sinkhole, <b>log</b> — только журнал.</div>
    <div class="form-grid">
      <div class="field"><label>DNS Security</label>
        <label class="tgl"><input id="ds-en" type="checkbox" ${(sec.enabled) ? "checked" : ""}><i></i></label></div>
      <div class="field"><label>DGA-детект</label>
        <label class="tgl"><input id="ds-dga" type="checkbox" ${sec.dga !== false ? "checked" : ""}><i></i></label></div>
      <div class="field"><label>Детект туннелей</label>
        <label class="tgl"><input id="ds-tun" type="checkbox" ${sec.tunnel !== false ? "checked" : ""}><i></i></label></div>
      <div class="field"><label>NRD (новые домены)</label>
        <label class="tgl"><input id="ds-nrd" type="checkbox" ${sec.nrd ? "checked" : ""}><i></i></label></div>
      <div class="field"><label>Действие</label>
        <select id="ds-act"><option value="block" ${(sec.action || "block") === "block" ? "selected" : ""}>block (sinkhole)</option>
          <option value="log" ${sec.action === "log" ? "selected" : ""}>log (только журнал)</option></select></div>
      <div class="field"><label>Лента NRD (URL, текст: домен в строке)</label>
        <input id="ds-feed" value="${esc(sec.nrd_feed || "")}" placeholder="https://…/nrd.txt (пусто = off)"></div>
      <div class="field" style="display:flex;align-items:flex-end">
        <button class="btn primary" onclick="cfSecSave()">Сохранить Security</button></div>
      <div class="field" style="display:flex;align-items:flex-end"><span class="stat-sub">
        NRD в ленте: <b>${(st.nrd && st.nrd.count) || 0}</b>
        ${(st.nrd && st.nrd.error) ? ` <span class="badge err">${esc(st.nrd.error)}</span>` : ""}</span></div>
    </div>
  </div>
  <div class="card" style="padding:6px 10px">
    <h3 style="padding:10px 8px 0">Последние блокировки</h3>
    <table><thead><tr><th>Время</th><th>Домен</th><th>Группа</th></tr></thead>
      <tbody>${recent || `<tr><td colspan="3" class="empty">пока пусто</td></tr>`}</tbody></table></div>`;
}
window.cfToggle = async function (on) {
  try { await api("PUT", "/api/content", { enabled: on }); toast(on ? "Фильтр включён" : "Фильтр выключен", "ok"); render(); }
  catch (e) { toast(e.message, "err"); render(); }
};
window.cfRedirect = async function (on) {
  try { await api("PUT", "/api/content", { redirect: on }); if (on) setDirty(true); toast("Сохранено", "ok"); }
  catch (e) { toast(e.message, "err"); }
};
window.cfSecSave = async function () {
  try {
    await api("PUT", "/api/content", { security: {
      enabled: $("#ds-en").checked,
      dga: $("#ds-dga").checked,
      tunnel: $("#ds-tun").checked,
      nrd: $("#ds-nrd").checked,
      action: $("#ds-act").value,
      nrd_feed: $("#ds-feed").value.trim(),
    }});
    toast("DNS Security сохранён", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.cfGuard = async function (on) {
  try { await api("PUT", "/api/content", { bypass_guard: on }); if (on) setDirty(true);
        toast(on ? "Обход DoH/DoT блокируется — ✅ Применить" : "Защита от обхода выключена", "ok"); }
  catch (e) { toast(e.message, "err"); }
};
window.cfSaveNet = async function () {
  try {
    await api("PUT", "/api/content", {
      upstream: $("#cf-upstream").value.split(",").map(x => x.trim()).filter(Boolean),
      port: parseInt($("#cf-port").value, 10) || 5354,
    });
    toast("DNS-настройки сохранены", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.cfTest = async function () {
  const domain = $("#cf-test-d").value.trim();
  if (!domain) return;
  try {
    const r = await api("POST", "/api/content/test", { domain });
    $("#cf-test-r").innerHTML = r.blocked
      ? `<span class="badge err">блок</span> группа «${esc(r.group)}» (паттерн ${esc(r.pattern)})`
      : `<span class="badge ok">разрешён</span>`;
  } catch (e) { $("#cf-test-r").textContent = e.message; }
};
window.addPreset = async function (key) {
  try { await api("POST", "/api/content/presets", { preset: key }); toast("Набор добавлен", "ok"); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.grpToggle = async function (id, on) {
  try { await api("PUT", `/api/content/groups/${id}`, { enabled: on }); }
  catch (e) { toast(e.message, "err"); render(); }
};
window.grpDel = async function (id) {
  if (!confirm("Удалить группу и все её домены?")) return;
  try { await api("DELETE", `/api/content/groups/${id}`); render(); }
  catch (e) { toast(e.message, "err"); }
};
window.grpEdit = async function (id) {
  let g = { name: "", domains: [], enabled: 1 };
  if (id !== null) {
    const d = await api("GET", "/api/content");
    g = d.groups.find(x => x.id === id) || g;
  }
  openModal(id === null ? "Новая группа сайтов" : `Группа: ${g.name}`, `
  <div class="form-grid">
    <div class="field"><label>Название</label><input id="cg-name" value="${esc(g.name)}" placeholder="Соцсети"></div>
    <div class="field"><label>Включена</label>
      <label class="tgl"><input id="cg-en" type="checkbox" ${g.enabled ? "checked" : ""}><i></i></label></div>
    <div class="field" style="grid-column:1/-1"><label>Домены (по одному на строку; <span class="mono">example.com</span> покрывает и поддомены)</label>
      <textarea id="cg-dom" rows="8" style="width:100%;font-family:monospace;font-size:12px"
        placeholder="example.com&#10;*.block-me.ru">${esc((g.domains || []).join("\n"))}</textarea></div>
  </div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="grpSave(${id === null ? "null" : id})">Сохранить</button>
  </div>`);
};
window.grpSave = async function (id) {
  const body = {
    name: $("#cg-name").value.trim(),
    enabled: $("#cg-en").checked,
    domains: $("#cg-dom").value.split("\n").map(x => x.trim()).filter(Boolean),
  };
  if (!body.name) return toast("Укажите название", "err");
  try {
    if (id === null) await api("POST", "/api/content/groups", body);
    else await api("PUT", `/api/content/groups/${id}`, body);
    closeModal(); render();
  } catch (e) { toast(e.message, "err"); }
};

/* ===== ldap / active directory ===== */
async function renderLdap(c) {
  const d = await api("GET", "/api/ldap");
  const cfg = d.config || {};
  const st = d.status || {};
  const users = await api("GET", "/api/users");
  const uRows = users.users.map(u => `<tr>
    <td class="mono">${esc(u.username)}</td>
    <td>${u.role === "admin" ? '<span class="badge ok">admin</span>' : esc(u.role)}</td>
    <td>${u.source === "ldap" ? '<span class="badge muted">LDAP</span>' : '<span class="badge">local</span>'}</td>
    <td class="right">${u.source === "ldap" ? `<button class="btn small danger" onclick="ldapDelUser('${esc(u.username)}')">🗑</button>` : ""}</td>
  </tr>`).join("");
  const ls = st.last_sync;
  c.innerHTML = `
  <div class="section-note">👥 Аутентификация и синхронизация пользователей с
  <b>Active Directory (Windows Server)</b>. Требуется пакет
  <span class="mono">python3-ldap3</span> ${st.available ? '<span class="badge ok">установлен</span>' : '<span class="badge err">не установлен — apt install python3-ldap3</span>'}.
  Пароли хранятся в AD; локальные админы работают всегда (страховка при
  недоступности сервера).</div>
  <div class="grid c2" style="margin-bottom:16px">
    <div class="card"><h3>Подключение к AD</h3>
      <div class="form-grid">
        <div class="field"><label>Включить LDAP-вход</label>
          <label class="tgl"><input id="ld-en" type="checkbox" ${cfg.enabled ? "checked" : ""}><i></i></label></div>
        <div class="field"><label>Страховка — локальные пользователи</label>
          <label class="tgl"><input id="ld-fb" type="checkbox" ${cfg.fallback_local !== false ? "checked" : ""}><i></i></label></div>
        <div class="field" style="grid-column:1/-1"><label>Сервер (ldap:// или ldaps://)</label>
          <input id="ld-srv" value="${esc(cfg.server || "ldap://dc01.domain.local:389")}" placeholder="ldap://dc01.domain.local:389"></div>
        <div class="field"><label>Сервисная учётка (bind DN)</label>
          <input id="ld-dn" value="${esc(cfg.bind_dn || "")}" placeholder="CN=svc-fwgate,CN=Users,DC=domain,DC=local"></div>
        <div class="field"><label>Пароль сервисной учётки</label>
          <input id="ld-pw" type="password" value="" placeholder="${cfg.bind_pass_set ? "•••• (задан)" : "не задан"}"></div>
        <div class="field" style="grid-column:1/-1"><label>Base DN</label>
          <input id="ld-base" value="${esc(cfg.base_dn || "")}" placeholder="DC=domain,DC=local"></div>
        <div class="field"><label>Фильтр пользователя</label>
          <input id="ld-uf" value="${esc(cfg.user_filter || "(sAMAccountName={user})")}"></div>
        <div class="field"><label>Прямой UPN-вход (suffix, опц.)</label>
          <input id="ld-upn" value="${esc(cfg.upn_suffix || "")}" placeholder="domain.local"></div>
        <div class="field"><label>Группа администраторов (DN/CN)</label>
          <input id="ld-ag" value="${esc(cfg.admin_group || "")}" placeholder="FWGate-Admins"></div>
        <div class="field"><label>Фильтр синхронизации</label>
          <input id="ld-sf" value="${esc(cfg.sync_filter || "")}" placeholder="(objectClass=user)"></div>
      </div>
      <div class="form-actions">
        <button class="btn" onclick="ldTest()">🔌 Тест</button>
        <button class="btn primary" onclick="ldSave()">Сохранить</button>
      </div></div>
    <div class="card"><h3>Синхронизация</h3>
      <div class="stat-sub">Статус: ${st.available
        ? (st.enabled ? '<span class="badge ok">включён</span>' : '<span class="badge muted">выключен</span>')
        : '<span class="badge err">ldap3 нет</span>'}</div>
      <div class="stat-sub">Последняя синхронизация: <b>${ls ? fmtTime(ls.ts) : "—"}</b>
        ${ls && ls.ok ? `— ${ls.synced} польз., ${ls.admins || 0} админов` : ""}</div>
      ${st.last_error ? `<div class="stat-sub" style="color:var(--err)">Ошибка: ${esc(st.last_error)}</div>` : ""}
      <div class="stat-sub" style="margin-top:10px">Синхронизация импортирует пользователей из AD
      (по фильтру), обновляет роли по группе администраторов и удаляет
      пропавших. Роли: члены группы — <b>admin</b>, остальные — <b>user</b>.</div>
      <div class="form-actions"><button class="btn primary" onclick="ldSync()">🔄 Синхронизировать</button></div>
      <div class="stat-sub" style="margin-top:6px">Вход: при включённом LDAP пароль проверяется
      на сервере AD; при недоступности AD — по локальной базе (если включена страховка).</div>
    </div>
  </div>
  <div class="card" style="padding:6px 10px">
    <h3 style="padding:10px 8px 0">Пользователи</h3>
    <table><thead><tr><th>Логин</th><th>Роль</th><th>Источник</th><th></th></tr></thead>
      <tbody>${uRows}</tbody></table></div>`;
}
window.ldSave = async function () {
  try {
    const body = {
      enabled: $("#ld-en").checked, fallback_local: $("#ld-fb").checked,
      server: $("#ld-srv").value.trim(), bind_dn: $("#ld-dn").value.trim(),
      base_dn: $("#ld-base").value.trim(), user_filter: $("#ld-uf").value.trim(),
      upn_suffix: $("#ld-upn").value.trim(), admin_group: $("#ld-ag").value.trim(),
      sync_filter: $("#ld-sf").value.trim(),
    };
    const pw = $("#ld-pw").value;
    if (pw) body.bind_pass = pw;
    await api("PUT", "/api/ldap", body);
    toast("LDAP сохранён", "ok"); render();
  } catch (e) { toast(e.message, "err"); }
};
window.ldTest = async function () {
  try {
    const r = await api("POST", "/api/ldap/test", {});
    toast(r.ok ? `OK — ${r.info || "привязка успешна"}` : `Ошибка: ${r.error}`, r.ok ? "ok" : "err");
  } catch (e) { toast(e.message, "err"); }
};
window.ldSync = async function () {
  try {
    const r = await api("POST", "/api/ldap/sync", {});
    toast(`Синхронизировано: ${r.synced} польз. (админов: ${r.admins || 0})`, "ok");
    render();
  } catch (e) { toast(e.message, "err"); }
};
window.ldapDelUser = async function (username) {
  if (!confirm(`Удалить LDAP-пользователя ${username}?`)) return;
  try { await api("DELETE", `/api/users/${encodeURIComponent(username)}`); render(); }
  catch (e) { toast(e.message, "err"); }
};

/* ===== guide (полный гайд по настройкам) ===== */
async function renderGuide(c) {
  c.innerHTML = `
  <div class="section-note">📖 Полное руководство по настройке FWGate — от первого запуска
  до продвинутых функций. Разделы соответствуют пунктам меню слева.</div>

  <div class="card" style="margin-bottom:16px">
    <h3>1. Первый запуск</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li><b>Установка:</b> <span class="mono">curl -fsSL https://raw.githubusercontent.com/zigorminsk-debug/firewall/main/install.sh | sudo bash</span></li>
      <li>Откройте <span class="mono">http://&lt;ip&gt;:8080</span>, логин <b>admin</b>,
        пароль — в <span class="mono">/opt/fwgate/data/initial-credentials.txt</span> (выводится при установке).</li>
      <li>Сразу <b>смените пароль</b>:⚙ Настройки → Смена пароля.</li>
      <li>Назначьте интерфейсы зонам: ⚙ Настройки → Сетевые зоны
        (например <span class="mono">wan=eth0, lan=eth1</span>) и нажмите <b>✅ Применить</b> вверху.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>2. Политики фильтрации</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>🧱 Политики → <b>＋ Новое правило</b>: зона-источник → зона-назначение, адреса/CIDR,
        протокол, порты (напр. <span class="mono">80,443</span> или <span class="mono">1000-2000</span>).</li>
      <li>Действие <b>accept</b> — разрешить, <b>drop</b> — заблокировать. Порядок правил — как
        в очереди: работают сверху вниз, двигайте ▲▼.</li>
      <li><b>NAT:</b> <i>masquerade</i> — общий выход в интернет; <i>snat</i> — фиксированный
        исходящий IP; <i>dnat</i> — порт-форвардинг: внешний адрес:порт → внутренний хост.</li>
      <li><b>Расписание:</b> в редакторе правила выберите «будни 9–18», «ночь 22–7»,
        «выходные» или свой интервал — правило сработает только в это время (часы сервера).</li>
      <li><b>Алиасы:</b> карточка «Объекты» — группа адресов (например, «серверы» =
        10.0.0.5, 192.168.10.0/24); в правилах пишите <span class="mono">@серверы</span>
        вместо списка CIDR. Изменения — после <b>✅ Применить</b>.</li>
      <li>Default-политика — <b>drop</b>. Белый список (Защита) имеет приоритет над правилами.</li>
      <li>Не забудьте <b>✅ Применить</b> — изменения вступают в силу только после apply.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>3. Трафик и QoS</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>🚦 Трафик → <b>＋ Новая очередь</b>: интерфейс + цель (IP/CIDR клиента).</li>
      <li><b>Rate</b> — гарантированная полоса, <b>Ceil</b> — максимум при свободном канале,
        <b>Prio</b> — приоритет (1 — высший, голос/SSH; 3 — обычный; 7 — фоновый).</li>
      <li>Пример: офису — rate 20000 / ceil 100000 на <span class="mono">eth1</span>;
        заблокировать торренты — очередь rate 100 / ceil 200 на их подсеть.</li>
      <li>Применить — дерево tc-HTB пересобирается атомарно.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>4. Защита от брутфорса и списки</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>🚧 Защита: задайте пороги — попыток входа в GUI за окно, попыток SSH за окно,
        время бана (TTL). Авто-бан включён по умолчанию.</li>
      <li>Движок следит за <span class="mono">/var/log/auth.log</span>, journalctl и попытками
        входа в сам GUI; при достижении порога IP уходит в nft-набор blacklist с TTL.</li>
      <li><b>Whitelist</b> (IP или CIDR) — никогда не банится, всегда проходит: добавьте
        свои рабочие сети и VPN-пул.</li>
      <li>Ручной бан/разбан — прямо в таблице чёрного списка. История — 📜 Журнал (тип ban/unban).</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>5. VPN-сервер WireGuard</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>⚙ Настройки → VPN: порт (51820), пул адресов (<span class="mono">10.99.0.1/24</span>),
        <b>Endpoint</b> — ваш публичный IP/домен:8080-не нужен, только IP:порт.</li>
      <li>🔐 VPN → <b>＋ Новый клиент</b>: имя, IP (или авто из пула). Ключи генерируются сами.</li>
      <li>Выдача: <b>⬇ conf</b> — скачать конфиг, <b>QR</b> — отсканировать телефоном в
        приложении WireGuard. Handshake/RX/TX видны в таблице.</li>
      <li>Примените конфиг сервера кнопкой <b>⚙ Применить конфиг WG</b>.</li>
      <li>Важно: включите зону <span class="mono">vpn</span> (wg интерфейс) в настройках зон,
        чтобы VPN-клиенты проходили по политикам.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>6. Подключение к провайдеру (PPPoE)</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>🌐 Интернет: WAN-интерфейс (напр. <span class="mono">eth0</span>), логин/пароль
        провайдера, MTU 1492. <b>▶ Connect</b> поднимает pppd с автореконнектом (persist).</li>
      <li>Статус online/offline и IP видны в карточках; события — 📜 Журнал (тип isp).</li>
      <li>Не работает? Проверьте, что интерфейс в зоне <b>wan</b> и masquerade включён.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>7. Резервирование провайдеров (failover/failback)</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>🔀 Резервирование → <b>＋ Канал</b>: основной (eth0/ppp0, приоритет 0) и резервный
        (4G-модем/второй провайдер, приоритет 50).</li>
      <li><b>Два провайдера через один порт:</b> в редакторе канала выберите тип
        <i>VLAN</i> (провайдер тегирует трафик — укажите parent и VLAN ID) или
        <i>PPPoE-сессия</i> (вторая сессия на том же кабеле — parent, логин, пароль,
        интерфейс pppN). Ресурсы создаются автоматически при <b>✅ Применить</b>.</li>
      <li>Включите мониторинг: пинг идёт <b>через интерфейс канала</b> — ловит не только обрыв
        кабеля, но и «мёртвый» канал провайдера при link-up.</li>
      <li>При ${"«"}неудач подряд → переключение маршрута; когда основной снова отвечает
        → <b>авто-возврат</b>. Пороги и интервал — в карточке «Параметры мониторинга».</li>
      <li><b>SLA / SD-WAN:</b> включите SLA и задайте пороги (latency/jitter/loss) —
        качество измеряется каждым прогоном пинга; нарушение подряд N раз →
        переключение, даже если пинг ещё жив. Статус SLA виден в таблице каналов.</li>
      <li><b>PBR:</b> правило «трафик из сети X в сеть Y (порт Z) → через канал W» —
        добавьте в карточке «PBR» и <b>примените</b>: трафик пойдёт через выбранный
        канал, минуя общий маршрут.</li>
      <li>Ручное переключение — кнопка <b>→ этот</b> у канала.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>8. Wi-Fi точки доступа (множественные AP)</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>📶 Wi-Fi: укажите адаптеры (<span class="mono">wlan0</span>, <span class="mono">wlan1</span>…),
        SSID, канал, пароль WPA2 (8–63 симв.), зону (lan).</li>
      <li>Один адаптер — один AP; для нескольких SSID используйте разные адаптеры или
        создайте AP на каждом (виртуальные интерфейсы поддерживаются драйвером).</li>
      <li><b>✅ Применить</b> записывает конфиги hostapd и запускает точки; клиенты Wi-Fi
        автоматически получают политики зоны lan.</li>
      <li>Нужен пакет <span class="mono">hostapd</span> и режим AP в драйвере
        (проверка: <span class="mono">iw list | grep "AP"</span>).</li>
      <li><b>🌍 GeoIP (WL/BL по странам)</b> — внизу страницы 🚧 Защита: выберите режим
        (блокировать выбранные / пускать только выбранные), отметьте страны и нажмите
        <b>📥 Скачать диапазоны</b>, затем <b>✅ Применить</b>. В режиме WL обязательно
        скачайте IPv6-диапазоны, иначе IPv6 обходит фильтр (при включённом IPv6).</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>9. Фильтр контента (категории сайтов)</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>📵 Контент → включите фильтр и <b>DNS-редирект</b> (LAN :53 → фильтр),
        затем <b>✅ Применить</b> — nftables направит DNS-запросы LAN на локальный
        слушатель (порт 5354 по умолчанию).</li>
      <li>Добавьте готовые наборы (реклама, соцсети, ставки, 18+…) кнопкой
        <b>＋</b> или создайте свою группу: название + список доменов
        (<span class="mono">example.com</span> покрывает и поддомены).</li>
      <li>Заблокированные домены отвечают <span class="mono">0.0.0.0</span>; последние
        блокировки — внизу страницы, все — в 📜 Журнал (тип <span class="pill">content</span>).</li>
      <li>Проверить домен можно в карточке «Проверка домена». Включите
        <b>защиту от обхода (DoH/DoT)</b> — nft заблокирует LAN-доступ к порту 853 и
        известным DoH-резолверам, чтобы фильтр нельзя было обойти.</li>
      <li><b>DNS Security:</b> карточка «🛡 DNS Security» — детект
        <b>DGA</b>-доменов (сгенерированные имена малвари), <b>DNS-туннелей</b>
        (выхлоп данных через длинные/энтеропичные поддомены) и <b>NRD</b>
        (домены из вашей ленты новых регистраций, URL в карточке).
        Действие <i>block</i> — синкхол, <i>log</i> — только журнал.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>10. LDAP / Active Directory (Windows Server)</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>👥 LDAP: нужен пакет <span class="mono">python3-ldap3</span> и сервисная
        учётка с правом поиска в AD (bind DN + пароль).</li>
      <li>Укажите сервер (<span class="mono">ldap://dc:389</span> или
        <span class="mono">ldaps://dc:636</span>), Base DN, фильтр
        <span class="mono">(sAMAccountName={user})</span> — кнопка <b>🔌 Тест</b>.</li>
      <li>Группа администраторов — члены получают роль admin при синхронизации.
        <b>🔄 Синхронизировать</b> импортирует пользователей по фильтру в список ниже.</li>
      <li>Вход в GUI: пароль проверяется на AD; при недоступности сервера работают
        локальные пользователи (страховка, опция по умолчанию).</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>11. Журнал и мониторинг</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>📜 Журнал: фильтры по типам (ban, failover, vpn, isp, login, content, ldap…),
        экспорт CSV.</li>
      <li>Дашборд обновляется каждые 5 сек: CPU/RAM, график трафика по интерфейсам,
        состояние интернета, VPN и банов.</li>
    </ol>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h3>12. Обновление с GitHub</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>⚙ Настройки → Обновление: авто-проверка новых релизов GitHub каждые 6 ч;
        при установке через скрипт — авто-обновление и перезапуск сервиса.</li>
      <li>Каждая удачная сборка CI получает номер (тег <span class="mono">vX.Y.Z-N</span>);
        текущая версия и build — в блоке «О системе».</li>
      <li>Ручная проверка — кнопка «Проверить сейчас» в настройках.</li>
    </ol>
  </div>

  <div class="card">
    <h3>13. Чек-лист безопасности после настройки</h3>
    <ol style="padding-left:20px;line-height:1.8">
      <li>☑ Сменён пароль admin; GUI доступен только из зон lan/vpn (mgmt-порты).</li>
      <li>☑ Whitelist управляющих сетей; пороги анти-брутфорса настроены.</li>
      <li>☑ Лишние порты закрыты (default drop); логирование включено на ключевых правилах.</li>
      <li>☑ HTTPS/TLS перед GUI (nginx/caddy reverse proxy) при доступе извне.</li>
      <li>☑ Резервный канал провайдера и авто-обновление включены.</li>
      <li>☑ Минимальное железо и рекомендации — в DESIGN.md репозитория.</li>
    </ol>
  </div>`;
}

async function renderLogs(c) {
  const kind = STATE.logKind || "";
  const d = await api("GET", `/api/events?limit=200${kind ? "&kind=" + kind : ""}`);
  const kinds = ["", "ban", "unban", "vpn", "isp", "login", "system", "wlan", "failover",
                 "update", "content", "ldap"];
  const rows = d.events.map(e => `<tr>
    <td class="mono muted" style="white-space:nowrap">${fmtTime(e.ts)}</td>
    <td><span class="pill ${e.kind === "ban" ? "drop" : e.kind === "unban" ? "accept" : "nat"}">${esc(e.kind)}</span></td>
    <td class="mono muted">${esc(e.src_ip || "")}</td>
    <td>${esc(e.message)}</td></tr>`).join("");
  c.innerHTML = `
  <div class="toolbar">
    <span>Фильтр:</span>
    ${kinds.map(k => `<button class="btn small ${STATE.logKind === k ? "primary" : ""}"
      onclick="setLogKind('${k}')">${k || "все"}</button>`).join("")}
    <span class="spacer"></span>
    <button class="btn small" onclick="exportCsv()">⬇ CSV</button>
  </div>
  <div class="card" style="padding:6px 10px">
    <table><thead><tr><th>Время</th><th>Тип</th><th>IP</th><th>Сообщение</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="4" class="empty">событий нет</td></tr>`}</tbody></table></div>`;
}
window.setLogKind = function (k) { STATE.logKind = k; render(); };
window.exportCsv = function () {
  const rows = [["ts", "kind", "ip", "message"]];
  // simple client-side export from current view
  $$("tbody tr").forEach(tr => {
    const td = [...tr.children].map(x => `"${x.textContent.replace(/"/g, '""')}"`);
    if (td.length === 4) rows.push(td);
  });
  const blob = new Blob([rows.map(r => r.join(",")).join("\n")], { type: "text/csv" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "fwgate-events.csv";
  a.click();
};

/* ===== settings ===== */
async function renderSettings(c) {
  const s = await api("GET", "/api/settings");
  STATE.settings = s;
  const st = STATE.status || await api("GET", "/api/status");
  const ifaces = (st.interfaces || []).map(i => i.name);
  const zoneBlock = (z) => `
    <div class="field"><label>Зона <b>${z}</b> — интерфейсы (через запятую)</label>
      <input id="z-${z}" value="${esc((s.zones[z] || []).join(", "))}" placeholder="${z === "wan" ? "eth0" : "eth1"}"></div>`;
  c.innerHTML = `
  <div class="grid c2">
    <div class="card"><h3>Сетевые зоны</h3>
      <div class="form-grid">
        ${zoneBlock("wan")}${zoneBlock("lan")}${zoneBlock("vpn")}
        <div class="field full"><label>Masquerade (NAT) на WAN</label>
          <select id="s-masq"><option value="1" ${s.wan.masquerade ? "selected" : ""}>включён</option>
          <option value="0" ${!s.wan.masquerade ? "selected" : ""}>выключен</option></select></div>
      </div>
      <div class="form-actions"><button class="btn primary" onclick="saveZones()">Сохранить зоны</button></div>
      <div class="stat-sub">Доступные интерфейсы: ${ifaces.join(", ") || "—"}</div>
    </div>
    <div class="card"><h3>Управление (доступ к GUI/SSH)</h3>
      <div class="form-grid">
        <div class="field"><label>Зоны доступа</label>
          <input id="m-zones" value="${esc((s.mgmt.zones || []).join(", "))}" placeholder="lan, vpn"></div>
        <div class="field"><label>Порты</label>
          <input id="m-ports" value="${esc((s.mgmt.ports || []).join(", "))}" placeholder="22, 8080"></div>
      </div>
      <div class="form-actions"><button class="btn primary" onclick="saveMgmt()">Сохранить</button></div>
      <div class="stat-sub">Порты GUI/SSH открываются только из этих зон. Белый список — приоритет.</div>
    </div>
    <div class="card"><h3>VPN-сервер (WireGuard)</h3>
      <div class="form-grid">
        <div class="field"><label>Порт</label><input id="w-port" type="number" value="${s.wg.port}"></div>
        <div class="field"><label>Пул адресов</label><input id="w-addr" value="${esc(s.wg.addr)}"></div>
        <div class="field full"><label>Endpoint (ваш публичный IP/домен для клиентов)</label>
          <input id="w-endp" value="${esc(s.wg.endpoint || "")}" placeholder="vpn.example.com или 1.2.3.4"></div>
        <div class="field"><label>DNS клиентов</label><input id="w-dns" value="${esc(s.wg.dns)}"></div>
        <div class="field"><label>Включён</label>
          <select id="w-en"><option value="1" ${s.wg.enabled ? "selected" : ""}>да</option>
          <option value="0" ${!s.wg.enabled ? "selected" : ""}>нет</option></select></div>
      </div>
      <div class="form-actions"><button class="btn primary" onclick="saveWg()">Сохранить WG</button></div>
    </div>
    <div class="card"><h3>Смена пароля администратора</h3>
      <div class="form-grid">
        <div class="field full"><label>Текущий пароль</label><input id="pw-old" type="password"></div>
        <div class="field full"><label>Новый пароль (≥6 симв.)</label><input id="pw-new" type="password"></div>
      </div>
      <div class="form-actions"><button class="btn primary" onclick="changePw()">Сменить пароль</button></div>
    </div>
    <div class="card"><h3>Сгенерированный nftables-правила</h3>
      <div class="stat-sub" style="margin-bottom:8px">Режим: <b>${s.nft_mode}</b> · применяется кнопкой «Применить»</div>
      <button class="btn" onclick="showRuleset()">Показать ruleset…</button></div>
    <div class="card"><h3>Обновление с GitHub</h3>
      <div class="kv" style="margin-bottom:10px">
        <dt>Версия</dt><dd><b>${esc(st.version)}</b> · build ${esc(st.build || "dev")}</dd>
        <dt>Репозиторий</dt><dd class="mono">zigorminsk-debug/firewall</dd>
        <dt>Авто-проверка</dt><dd><label class="tgl"><input type="checkbox" id="upd-auto"
          ${(s.update ? s.update.auto !== false : true) ? "checked" : ""}
          onchange="updAuto(this.checked)"><i></i></label></dd>
      </div>
      <div id="upd-box" class="stat-sub">Проверка обновлений…</div>
      <div style="display:flex;gap:8px;margin-top:10px">
        <button class="btn small" onclick="updCheck()">🔍 Проверить сейчас</button>
        <button class="btn small primary hidden" id="upd-run" onclick="updRun()">⬇ Обновить</button>
      </div>
    </div>
    <div class="card"><h3>О системе</h3>
      <div class="kv">
        <dt>Хост</dt><dd>${esc(st.hostname)}</dd>
        <dt>Ядро</dt><dd>${esc(st.kernel)}</dd>
        <dt>Платформа</dt><dd>${esc(st.platform)}</dd>
        <dt>Версия FWGate</dt><dd>${esc(st.version)}</dd>
        <dt>Движки</dt><dd>nft=${st.nft_mode} · wg=${st.wg.mode} · ppp=${st.isp.mode}</dd>
      </div></div>
  </div>`;
}
window.saveZones = async function () {
  const zones = {
    wan: $("#z-wan").value.split(",").map(x => x.trim()).filter(Boolean),
    lan: $("#z-lan").value.split(",").map(x => x.trim()).filter(Boolean),
    vpn: $("#z-vpn").value.split(",").map(x => x.trim()).filter(Boolean),
  };
  try { await api("PUT", "/api/settings", { zones, wan: { masquerade: $("#s-masq").value === "1" } });
    setDirty(true); toast("Зоны сохранены", "ok"); }
  catch (e) { toast(e.message, "err"); }
};
window.saveMgmt = async function () {
  const mgmt = {
    zones: $("#m-zones").value.split(",").map(x => x.trim()).filter(Boolean),
    ports: $("#m-ports").value.split(",").map(x => parseInt(x.trim(), 10)).filter(n => !isNaN(n)),
  };
  try { await api("PUT", "/api/settings", { mgmt }); setDirty(true); toast("Сохранено", "ok"); }
  catch (e) { toast(e.message, "err"); }
};
window.saveWg = async function () {
  const wg = {
    port: parseInt($("#w-port").value, 10) || 51820,
    addr: $("#w-addr").value.trim(), endpoint: $("#w-endp").value.trim(),
    dns: $("#w-dns").value.trim(), enabled: $("#w-en").value === "1",
  };
  try { await api("PUT", "/api/settings", { wg }); setDirty(true); toast("WG сохранён", "ok"); }
  catch (e) { toast(e.message, "err"); }
};
window.changePw = async function () {
  try {
    await api("POST", "/api/password", { old: $("#pw-old").value, new: $("#pw-new").value });
    toast("Пароль изменён", "ok");
    $("#pw-old").value = $("#pw-new").value = "";
  } catch (e) { toast(e.message, "err"); }
};
window.showRuleset = async function () {
  const r = await api("GET", "/api/ruleset");
  openModal(`nftables ruleset (${r.mode})`, `<pre class="code">${esc(r.ruleset)}</pre>
    <div class="form-actions"><button class="btn" onclick="closeModal()">Закрыть</button></div>`);
};

/* ----- self-update ----- */
window.updCheck = async function () {
  const box = $("#upd-box");
  box.textContent = "Проверяю GitHub…";
  try {
    const r = await api("GET", "/api/update");
    if (r.error) { box.innerHTML = `<span style="color:var(--danger)">Ошибка: ${esc(r.error)}</span>`; return; }
    if (r.update) {
      box.innerHTML = `<span class="badge warn">доступна ${esc(r.version)} (build ${r.build})</span>
        <div class="stat-sub">текущая: ${esc(r.local_version)}-${esc(r.local_build)} ·
        опубликовано ${esc((r.published || "").slice(0, 10))}</div>
        ${r.notes ? `<details style="margin-top:6px"><summary class="muted">что нового</summary>
          <div class="stat-sub" style="white-space:pre-wrap">${esc(r.notes.slice(0, 600))}</div></details>` : ""}`;
      $("#upd-run").classList.toggle("hidden", !r.service);
      if (!r.service) box.innerHTML += `<div class="stat-sub">Авто-установка доступна только для
        системной установки (systemctl). Обновите вручную: git pull.</div>`;
    } else {
      box.innerHTML = `<span class="badge ok">уже последняя версия</span>
        <div class="stat-sub">${esc(r.local_version)}-${esc(r.local_build)} · release ${esc(r.tag || "—")}</div>`;
      $("#upd-run").classList.add("hidden");
    }
  } catch (e) { box.innerHTML = `<span style="color:var(--danger)">${esc(e.message)}</span>`; }
};
window.updRun = async function () {
  if (!confirm("Обновить FWGate до новой версии и перезапустить сервис?")) return;
  const btn = $("#upd-run");
  btn.disabled = true; btn.textContent = "⏳ Обновляю…";
  try {
    const r = await api("POST", "/api/update/run", {});
    toast(r.restarted ? `Обновлено до ${r.tag}, сервис перезапущен`
                      : `Обновлено до ${r.tag} — перезапустите сервис`, "ok");
    setTimeout(() => location.reload(), 2500);
  } catch (e) { toast(e.message, "err"); }
  finally { btn.disabled = false; btn.textContent = "⬇ Обновить"; }
};
window.updAuto = async function (on) {
  try { await api("PUT", "/api/update/settings", { auto: on }); toast("Сохранено", "ok"); }
  catch (e) { toast(e.message, "err"); }
};

/* ---------- boot ---------- */
async function boot() {
  try {
    await api("GET", "/api/status");
  } catch (e) {
    showLogin();
    return;
  }
  showApp();
  const startPage = TITLES[location.hash.slice(1)] ? location.hash.slice(1) : "dashboard";
  nav(startPage);
  setInterval(() => { if (!$("#app-view").classList.contains("hidden")) render(); }, 5000);
}
boot();
