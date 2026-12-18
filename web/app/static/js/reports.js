// Rapport de conformité mensuel : affichage en lecture seule du résultat de /api/v1/reports/compliance.
const $ = (id) => document.getElementById(id);
const SEVERITY_CLASS = { critical: "danger", high: "warning", medium: "warning", low: "info" };
const SEVERITY_LABEL = { critical: "critique", high: "haute", medium: "moyenne", low: "basse" };
const STATUS_LABEL = { open: "ouvertes", acknowledged: "acquittées", snoozed: "en pause", resolved: "résolues" };
const RESULT_CLASS = { success: "success", failure: "danger", denied: "warning" };
const RESULT_LABEL = { success: "réussi", failure: "échec", denied: "refusé" };
const SECTION_ORDER = ["admin", "config", "access"];

function el(tag, props = {}, text) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  if (text !== undefined) node.textContent = text; // textContent : jamais de HTML venant des données
  return node;
}
function when(iso) {
  return iso ? new Date(iso).toLocaleString("fr-FR", { timeZone: "UTC", hour12: false }) + " UTC" : "";
}
function detailText(detail) {
  return Object.entries(detail || {})
    .map(([k, v]) => k + " : " + (v !== null && typeof v === "object" ? JSON.stringify(v) : v))
    .join(" ; ");
}
function showError(text) {
  const box = $("report-error");
  box.textContent = text;
  box.classList.toggle("d-none", !text);
}

function kpi(label, value, tone) {
  const col = el("div", { className: "col-6 col-lg-3" });
  const card = el("div", { className: "card h-100" + (tone ? " border-" + tone : "") });
  const body = el("div", { className: "card-body" });
  body.append(el("div", { className: "text-muted small" }, label), el("div", { className: "kpi-value" }, String(value)));
  card.append(body);
  col.append(card);
  return col;
}

function renderAlerts(a) {
  const box = $("alerts-block");
  box.replaceChildren(el("h2", { className: "h5" }, "Alertes du mois : " + a.total));
  const row = el("div", { className: "row g-3" });
  const sevTable = el("table", { className: "table table-sm bg-white mb-0" });
  const sevBody = el("tbody");
  Object.entries(a.by_severity).reverse().forEach(([sev, n]) => {
    const tr = el("tr");
    const badge = el("span", { className: "badge text-bg-" + (SEVERITY_CLASS[sev] || "secondary") }, SEVERITY_LABEL[sev] || sev);
    const td = el("td"); td.append(badge);
    tr.append(td, el("td", { className: "text-end" }, String(n)));
    sevBody.append(tr);
  });
  sevTable.append(el("caption", { className: "caption-top" }, "Par gravité"), sevBody);
  const statusTable = el("table", { className: "table table-sm bg-white mb-0" });
  const statusBody = el("tbody");
  Object.entries(a.by_status).forEach(([st, n]) => {
    const tr = el("tr");
    tr.append(el("td", {}, STATUS_LABEL[st] || st), el("td", { className: "text-end" }, String(n)));
    statusBody.append(tr);
  });
  statusTable.append(el("caption", { className: "caption-top" }, "Par statut"), statusBody);
  const c1 = el("div", { className: "col-md-4" }); c1.append(sevTable);
  const c2 = el("div", { className: "col-md-4" }); c2.append(statusTable);
  const c3 = el("div", { className: "col-md-4" });
  c3.append(el("p", { className: "mb-1" }, "Adresses IP bloquées automatiquement : " + a.blocked_ips));
  const crit = el("p", { className: "mb-0 fw-semibold" + (a.critical_unresolved ? " text-danger" : "") },
                  "Alertes critiques non résolues : " + a.critical_unresolved);
  c3.append(crit);
  row.append(c1, c2, c3);
  box.append(row);
}

function renderSection(key, s) {
  const sec = el("section", { className: "mb-4" });
  const head = el("h2", { className: "h5" }, s.label + " : " + s.total);
  sec.append(head);
  if (!s.total) {
    sec.append(el("p", { className: "text-muted small" }, "Aucun enregistrement ce mois-ci."));
    return sec;
  }
  const chips = el("p", { className: "small" });
  s.by_action.forEach((item) => {
    chips.append(el("span", { className: "badge text-bg-light border me-1 mb-1" }, item.label + " : " + item.count));
  });
  sec.append(chips);
  if (key === "access" && s.by_action.some((i) => i.action === "auth.login")) {
    sec.append(el("p", { className: "small text-muted" },
                  "Les connexions réussies sont comptées ci-dessus mais ne sont pas listées une à une."));
  }
  if (!s.events.length) return sec;
  const wrap = el("div", { className: "table-responsive" });
  const table = el("table", { className: "table table-sm table-striped bg-white align-middle small" });
  const thead = el("thead"); const hr = el("tr");
  ["Date", "Acteur", "Action", "Cible", "Résultat", "IP", "Détail"].forEach((h) => hr.append(el("th", {}, h)));
  thead.append(hr);
  const tbody = el("tbody");
  s.events.forEach((e) => {
    const tr = el("tr");
    const actor = e.actor + (e.role ? " (" + e.role + ")" : "");
    const resTd = el("td"); resTd.append(el("span", { className: "badge text-bg-" + (RESULT_CLASS[e.result] || "secondary") },
                                            RESULT_LABEL[e.result] || e.result));
    tr.append(el("td", { className: "text-nowrap" }, when(e.at)), el("td", {}, actor), el("td", {}, e.label),
              el("td", { className: "text-break" }, e.target || ""), resTd,
              el("td", { className: "font-monospace" }, e.ip || ""), el("td", { className: "text-break" }, detailText(e.detail)));
    tbody.append(tr);
  });
  table.append(thead, tbody);
  wrap.append(table);
  sec.append(wrap);
  if (s.truncated) {
    sec.append(el("p", { className: "small text-muted" },
                  "Les " + s.events.length + " lignes les plus récentes sur " + s.listed_total +
                  " sont affichées. L'export CSV contient tout le mois."));
  }
  return sec;
}

function render(report) {
  const sm = report.summary;
  $("report-meta").textContent = "Période : " + when(report.period.from) + " au " + when(report.period.to) +
    " (fin exclue). Généré le " + when(report.generated_at) + " par " + report.generated_by + ".";
  $("kpis").replaceChildren(
    kpi("Actions d'administration", sm.admin_actions),
    kpi("Modifications de configuration", sm.config_changes),
    kpi("Accès sensibles", sm.sensitive_access),
    kpi("Alertes critiques", sm.critical_alerts, sm.critical_alerts ? "danger" : ""),
    kpi("Connexions réussies (dont admin)", sm.logins + " (" + sm.admin_logins + ")"),
    kpi("Échecs de connexion", sm.failed_logins),
    kpi("IP bloquées (5 échecs)", sm.ip_blocks),
    kpi("Accès refusés (droits)", sm.access_denied));
  renderAlerts(report.alerts);
  $("sections").replaceChildren(...SECTION_ORDER.map((key) => renderSection(key, report.audit[key])));
  $("report").classList.remove("d-none");
}

async function load(month) {
  showError("");
  $("report-loading").classList.remove("d-none");
  try {
    const r = await fetch("/api/v1/reports/compliance" + (month ? "?month=" + encodeURIComponent(month) : ""),
                          { headers: { Accept: "application/json" } });
    if (r.status === 401) { window.location.href = "/login?next=/reports"; return; }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || data.message || "Erreur " + r.status);
    $("month").value = data.month;
    $("export-csv").href = "/api/v1/reports/compliance/export?month=" + encodeURIComponent(data.month);
    render(data);
  } catch (err) {
    $("report").classList.add("d-none");
    showError("Impossible de charger le rapport : " + err.message);
  } finally {
    $("report-loading").classList.add("d-none");
  }
}

$("month-form").addEventListener("submit", (e) => { e.preventDefault(); load($("month").value); });
$("print").addEventListener("click", () => window.print());
load(new URLSearchParams(window.location.search).get("month") || "");
