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
  protection: "Защита · White/Black-листы", vpn: "VPN (WireGuard)",
  isp: "Интернет-подключение", logs: "Журнал событий", settings: "Настройки",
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
    if (page === "vpn") return await renderVpn(c);
    if (page === "isp") return await renderIsp(c);
    if (page === "logs") return await renderLogs(c);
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
  const zoneOpts = (sel) => ["any", "wan", "lan", "vpn"]
    .map(z => `<option value="${z}" ${sel === z ? "selected" : ""}>${z === "any" ? "любая" : z}</option>`).join("");
  const rows = rules.map((r, i) => `<tr>
    <td class="muted right">${i + 1}</td>
    <td><b>${esc(r.name)}</b></td>
    <td><span class="pill ${r.action === "accept" ? "accept" : "drop"}">${r.action}</span>
        ${r.log ? '<span class="badge muted" title="логировать">📝</span>' : ""}</td>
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
  <div class="card" style="padding:6px 10px">
    <table><thead><tr><th>#</th><th>Имя</th><th>Действие</th><th>Источник</th><th>Назначение</th>
      <th>Сервис</th><th>NAT</th><th>On</th><th></th></tr></thead>
      <tbody>${rows || `<tr><td colspan="9" class="empty">правил нет — создайте первое</td></tr>`}</tbody></table>
  </div>`;
}

window.editRule = function (r) {
  const isNew = !r;
  r = r || { name: "", enabled: 1, src_zone: "lan", dst_zone: "wan", src_addr: "", dst_addr: "",
    proto: "tcp", dport: "", action: "accept", log: 0, nat: "none", nat_addr: "", nat_port: 0 };
  openModal(isNew ? "Новое правило" : `Правило: ${r.name}`, `
  <div class="form-grid">
    <div class="field full"><label>Имя</label><input id="f-name" value="${esc(r.name)}" placeholder="Например: HTTP наружу"></div>
    <div class="field"><label>Зона-источник</label><select id="f-src_zone">${zoneSel(r.src_zone)}</select></div>
    <div class="field"><label>Зона-назначение</label><select id="f-dst_zone">${zoneSel(r.dst_zone)}</select></div>
    <div class="field"><label>Адрес источника (CIDR, через запятую)</label><input id="f-src_addr" value="${esc(r.src_addr)}" placeholder="пусто = любые"></div>
    <div class="field"><label>Адрес назначения</label><input id="f-dst_addr" value="${esc(r.dst_addr)}"></div>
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
  </div>
  <div class="form-actions">
    <button class="btn" onclick="closeModal()">Отмена</button>
    <button class="btn primary" onclick="saveRule(${isNew ? "null" : r.id})">Сохранить</button>
  </div>`);
};
function zoneSel(v) {
  return ["any","wan","lan","vpn"].map(z => `<option value="${z}" ${v === z ? "selected" : ""}>${z === "any" ? "любая" : z}</option>`).join("");
}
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
      <tbody>${wlRows || `<tr><td colspan="4" class="empty">пусто</td></tr>`}</tbody></table></div>`;
}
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
  <div class="section-note">🔐 WireGuard-сервер: раздавайте клиентам конфиги (conf/QR), как в MikroTik.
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
async function renderLogs(c) {
  const kind = STATE.logKind || "";
  const d = await api("GET", `/api/events?limit=200${kind ? "&kind=" + kind : ""}`);
  const kinds = ["", "ban", "unban", "vpn", "isp", "login", "system"];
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
    <div class="form-actions"><button class="btn" onclick="closeModal()">Закрыить</button></div>`);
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
