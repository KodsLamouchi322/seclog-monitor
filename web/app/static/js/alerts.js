// Tableau de bord des alertes : indicateurs, liste filtrée, acquitter / mettre en pause / résoudre.
const app = document.getElementById("alerts-app");
const CAN_ACT = app.dataset.canAct === "true";
const PAGE_SIZE = 15;
const SEVERITY_CLASS = { critical: "danger", high: "warning", medium: "warning", low: "info" };
const STATUS = { open: ["danger", "Ouverte"], acknowledged: ["warning", "Acquittée"],
                 snoozed: ["secondary", "En pause"], resolved: ["success", "Résolue"] };
const SNOOZES = [[15, "15 minutes"], [60, "1 heure"], [240, "4 heures"], [1440, "24 heures"]];
const $ = (id) => document.getElementById(id);
let page = 1;

function el(tag, props = {}, text) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  if (text !== undefined) node.textContent = text;
  return node;
}
function fmtDate(s) {
  if (!s) return "-";
  const d = new Date(/(Z|[+-]\d\d:\d\d)$/.test(s) ? s : s + "Z");  // dates MongoDB : UTC sans fuseau
  return d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
}
function fmtMinutes(m) {
  if (m === null || m === undefined) return "-";
  return m >= 60 ? (m / 60).toFixed(1).replace(".", ",") + " h" : Math.round(m) + " min";
}
function showError(text) {
  $("alerts-error").textContent = text;
  $("alerts-error").classList.toggle("d-none", !text);
}
async function api(url, options = {}) {
  const r = await fetch(url, { headers: { Accept: "application/json", "Content-Type": "application/json" }, ...options });
  if (r.status === 401) { window.location.href = "/login?next=/alerts"; throw new Error("session expirée"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "Erreur " + r.status);
  return data;
}
function searchLink(a) {  // même logique que les liens des notifications
  const q = new URLSearchParams();
  if (a.rule_type === "failed_logins_by_ip") { q.set("ip", a.key); q.set("event_type", "authentication"); q.set("result", "failure"); }
  else if (a.rule_type === "sql_injection") { q.set("ip", a.key); q.set("event_type", "intrusion"); }
  else if (a.rule_type === "unauthorized_country") { q.set("country", a.key); q.set("event_type", "authentication"); q.set("result", "success"); }
  else return "/rules";
  return "/search?" + q.toString();
}

async function act(alert, action, body) {
  try {
    showError("");
    await api("/api/v1/alerts/" + alert.id + "/" + action, { method: "POST", body: body ? JSON.stringify(body) : undefined });
    await refresh();
  } catch (err) { showError(err.message); await refresh(); }
}
function actionsCell(a) {
  const td = el("td", { className: "text-nowrap text-end" });
  const view = el("a", { className: "btn btn-outline-secondary btn-sm me-1", href: searchLink(a) }, "Voir les logs");
  td.append(view);
  if (!CAN_ACT || a.status === "resolved") return td;
  if (a.status === "open" || a.status === "snoozed") {
    const ack = el("button", { className: "btn btn-outline-warning btn-sm me-1", type: "button" }, "Acquitter");
    ack.addEventListener("click", () => act(a, "acknowledge"));
    td.append(ack);
  }
  if (a.status === "open" || a.status === "acknowledged") {
    const group = el("div", { className: "btn-group me-1" });
    const toggle = el("button", { className: "btn btn-outline-secondary btn-sm dropdown-toggle", type: "button" }, "Pause");
    toggle.setAttribute("data-bs-toggle", "dropdown");
    const menu = el("ul", { className: "dropdown-menu" });
    SNOOZES.forEach(([minutes, label]) => {
      const item = el("button", { className: "dropdown-item", type: "button" }, label);
      item.addEventListener("click", () => act(a, "snooze", { minutes }));
      const li = el("li"); li.append(item); menu.append(li);
    });
    group.append(toggle, menu);
    td.append(group);
  }
  const done = el("button", { className: "btn btn-outline-success btn-sm", type: "button" }, "Résoudre");
  done.addEventListener("click", () => act(a, "resolve"));
  td.append(done);
  return td;
}
function row(a) {
  const tr = el("tr");
  const sev = el("span", { className: "badge text-bg-" + (SEVERITY_CLASS[a.severity] || "secondary") }, a.severity);
  const [kind, label] = STATUS[a.status] || ["secondary", a.status];
  const status = el("span", { className: "badge text-bg-" + kind }, label);
  const sevTd = el("td"); sevTd.append(sev);
  const statusTd = el("td"); statusTd.append(status);
  if (a.status === "snoozed" && a.snoozed_until) statusTd.append(el("div", { className: "small text-muted" }, "jusqu'à " + fmtDate(a.snoozed_until)));
  const block = a.blocked ? "IP bloquée" : (a.block_note || "-");
  tr.append(el("td", {}, fmtDate(a.created_at)), sevTd, el("td", {}, a.rule_name), el("td", { className: "fw-semibold" }, a.key),
            el("td", { className: "text-end" }, a.count), el("td", { className: "small" }, block), statusTd, actionsCell(a));
  return tr;
}

async function refresh() {
  const status = $("f-status").value, severity = $("f-severity").value;
  const qs = new URLSearchParams({ page, size: PAGE_SIZE });
  if (status) qs.set("status", status);
  if (severity) qs.set("severity", severity);
  try {
    const [stats, list] = await Promise.all([api("/api/v1/alerts/stats"), api("/api/v1/alerts?" + qs)]);
    $("k-open").textContent = stats.counts.open;
    $("k-ack").textContent = stats.counts.acknowledged;
    $("k-snoozed").textContent = stats.counts.snoozed;
    $("k-resolved").textContent = stats.counts.resolved;
    $("k-mttr").textContent = fmtMinutes(stats.mttr_minutes);
    const body = $("alerts-body");
    body.replaceChildren();
    if (!list.results.length) {
      const tr = el("tr"); tr.append(el("td", { colSpan: 8, className: "text-center text-muted py-3" }, "Aucune alerte."));
      body.append(tr);
    } else list.results.forEach((a) => body.append(row(a)));
    const pages = Math.max(1, Math.ceil(list.total / PAGE_SIZE));
    $("alerts-info").textContent = list.total + " alerte(s) - page " + list.page + " / " + pages;
    $("prev").disabled = list.page <= 1;
    $("next").disabled = list.page >= pages;
    showError("");
  } catch (err) { showError("Impossible de charger les alertes : " + err.message); }
}

$("f-status").addEventListener("change", () => { page = 1; refresh(); });
$("f-severity").addEventListener("change", () => { page = 1; refresh(); });
$("prev").addEventListener("click", () => { if (page > 1) { page -= 1; refresh(); } });
$("next").addEventListener("click", () => { page += 1; refresh(); });
refresh();
setInterval(refresh, 30000);
