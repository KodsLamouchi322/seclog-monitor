// Administration : comptes utilisateurs (création, rôle, désactivation, mot de passe) et adresses IP bloquées.
const root = document.getElementById("admin-app");
const ME = root.dataset.me;
const $ = (id) => document.getElementById(id);

let users = [];
let editing = null; // nom du compte en cours de modification (null = création)
let modal = null;

function el(tag, props = {}, text) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  if (text !== undefined) node.textContent = text; // textContent : jamais de HTML venant des données
  return node;
}
async function api(url, options = {}) {
  const r = await fetch(url, { headers: { Accept: "application/json", "Content-Type": "application/json" }, ...options });
  if (r.status === 401) { window.location.href = "/login?next=/admin"; throw new Error("session expirée"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || data.message || "Erreur " + r.status);
  return data;
}
function show(id, text) {
  const box = $(id);
  box.textContent = text;
  box.classList.toggle("d-none", !text);
}
// Mot de passe temporaire : affiché une seule fois, avec un bouton pour le copier.
function showSecret(username, password, extra) {
  const box = $("admin-notice");
  box.replaceChildren(
    el("div", {}, "Mot de passe temporaire de « " + username + " » (affiché une seule fois, note-le maintenant) :"),
    el("code", { className: "fs-5 user-select-all" }, password));
  if (extra) box.append(el("div", { className: "small mt-1" }, extra));
  const copy = el("button", { className: "btn btn-sm btn-outline-dark ms-2", type: "button" }, "Copier");
  copy.addEventListener("click", () => navigator.clipboard.writeText(password).then(() => { copy.textContent = "Copié"; }));
  box.append(copy);
  box.classList.remove("d-none");
}

// ---------- utilisateurs ----------
function renderUsers() {
  const body = $("users-body");
  body.replaceChildren();
  users.forEach((u) => {
    const own = u.username === ME;
    const tr = el("tr");
    const name = el("td", { className: "fw-semibold" }, u.username);
    if (own) name.append(el("span", { className: "badge text-bg-info ms-2" }, "vous"));
    const roleTd = el("td"); roleTd.append(el("span", { className: "badge text-bg-secondary" }, u.role));
    const stateTd = el("td");
    stateTd.append(el("span", { className: "badge text-bg-" + (u.active ? "success" : "danger") }, u.active ? "actif" : "désactivé"));
    const actions = el("td", { className: "text-nowrap text-end" });
    const edit = el("button", { className: "btn btn-outline-primary btn-sm me-1", type: "button" }, "Modifier");
    edit.addEventListener("click", () => openForm(u));
    const reset = el("button", { className: "btn btn-outline-secondary btn-sm me-1", type: "button" }, "Mot de passe");
    reset.addEventListener("click", () => resetPassword(u));
    actions.append(edit, reset);
    if (!own) {
      const toggle = el("button", { className: "btn btn-sm btn-outline-" + (u.active ? "danger" : "success"), type: "button" },
                        u.active ? "Désactiver" : "Réactiver");
      toggle.addEventListener("click", () => setActive(u, !u.active));
      actions.append(toggle);
    }
    tr.append(name, el("td", {}, u.email || ""), roleTd, stateTd, actions);
    body.append(tr);
  });
}
async function loadUsers() {
  try {
    users = (await api("/api/v1/users")).results;
    renderUsers();
  } catch (err) { show("admin-error", "Impossible de charger les comptes : " + err.message); }
}
async function setActive(user, active) {
  const verb = active ? "Réactiver" : "Désactiver";
  if (!window.confirm(verb + " le compte « " + user.username + " » ?")) return;
  try {
    show("admin-error", ""); show("admin-notice", "");
    await api("/api/v1/users/" + encodeURIComponent(user.username), { method: "PATCH", body: JSON.stringify({ active }) });
    await loadUsers();
  } catch (err) { show("admin-error", err.message); }
}
async function resetPassword(user) {
  if (!window.confirm("Générer un nouveau mot de passe pour « " + user.username + " » ? Ses sessions ouvertes seront fermées.")) return;
  try {
    show("admin-error", "");
    const res = await api("/api/v1/users/" + encodeURIComponent(user.username) + "/password-reset", { method: "POST" });
    showSecret(res.username, res.temporary_password, res.warning);
  } catch (err) { show("admin-error", err.message); }
}

// ---------- formulaire ----------
function openForm(user) {
  editing = user ? user.username : null;
  $("user-modal-title").textContent = user ? "Modifier « " + user.username + " »" : "Nouveau compte";
  $("u-username").value = user ? user.username : "";
  $("u-username").disabled = !!user;
  $("u-email").value = user ? user.email || "" : "";
  $("u-role").value = user ? user.role : "lecteur";
  $("u-role").disabled = !!user && user.username === ME;
  $("u-role-help").classList.toggle("d-none", !(user && user.username === ME));
  $("u-password").value = "";
  $("u-password-wrap").classList.toggle("d-none", !!user);
  show("user-form-error", "");
  modal = bootstrap.Modal.getOrCreateInstance($("user-modal"));
  modal.show();
}
$("new-user").addEventListener("click", () => openForm(null));
$("user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    show("user-form-error", ""); show("admin-error", ""); show("admin-notice", "");
    if (editing) {
      const current = users.find((u) => u.username === editing);
      const body = { email: $("u-email").value.trim() };
      if (!$("u-role").disabled && $("u-role").value !== current.role) body.role = $("u-role").value;
      await api("/api/v1/users/" + encodeURIComponent(editing), { method: "PATCH", body: JSON.stringify(body) });
    } else {
      const body = { username: $("u-username").value.trim(), email: $("u-email").value.trim(), role: $("u-role").value };
      if ($("u-password").value) body.password = $("u-password").value;
      const created = await api("/api/v1/users", { method: "POST", body: JSON.stringify(body) });
      if (created.temporary_password) showSecret(created.username, created.temporary_password);
    }
    modal.hide();
    await loadUsers();
  } catch (err) { show("user-form-error", err.message); }
});

// ---------- adresses IP bloquées ----------
function ttlText(ttl) {
  if (ttl < 0) return "sans limite";
  const m = Math.floor(ttl / 60), s = ttl % 60;
  return "dans " + (m ? m + " min " : "") + s + " s";
}
async function loadIps() {
  const body = $("ips-body");
  try {
    const data = await api("/api/v1/blacklist");
    body.replaceChildren();
    if (!data.items.length) {
      const tr = el("tr");
      tr.append(el("td", { colSpan: 3, className: "text-center text-muted py-3" }, "Aucune adresse bloquée."));
      body.append(tr);
      return;
    }
    data.items.forEach((item) => {
      const tr = el("tr");
      const unblock = el("button", { className: "btn btn-outline-danger btn-sm", type: "button" }, "Débloquer");
      unblock.addEventListener("click", () => unblockIp(item.ip));
      const actions = el("td", { className: "text-end" }); actions.append(unblock);
      tr.append(el("td", { className: "font-monospace" }, item.ip), el("td", {}, ttlText(item.ttl)), actions);
      body.append(tr);
    });
  } catch (err) { show("admin-error", "Impossible de charger les adresses bloquées : " + err.message); }
}
async function unblockIp(ip) {
  if (!window.confirm("Débloquer l'adresse " + ip + " ?")) return;
  try {
    show("admin-error", "");
    await api("/api/v1/blacklist/" + encodeURIComponent(ip), { method: "DELETE" });
    await loadIps();
  } catch (err) { show("admin-error", err.message); }
}
$("refresh-ips").addEventListener("click", loadIps);

loadUsers();
loadIps();
