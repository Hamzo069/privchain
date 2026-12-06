"use strict";
// All data is inserted with textContent – never innerHTML – so chain content cannot inject markup.
const view = document.getElementById("view");
// Page-change token: route() bumps it, every page render goes through paint(seq, …). A render that started
// before the user navigated away is dropped instead of overdrawing the new page.
let routeSeq = 0;
const paint = (seq, ...nodes) => { if (seq === routeSeq) view.replaceChildren(...nodes); return seq === routeSeq; };

// Desktop-app mode: the app opens /?app=<session token>. Keep it in sessionStorage and remove it from the URL.
const params = new URLSearchParams(location.search);
if (params.get("app")) {
  sessionStorage.setItem("token", params.get("app"));
  history.replaceState(null, "", "/" + location.hash);
}
const TOKEN = sessionStorage.getItem("token");
const APP = Boolean(TOKEN);
if (!APP) document.querySelectorAll("#appnav .w").forEach((a) => (a.hidden = true));
if (APP) {
  document.querySelector('#appnav a[href="#/tokens"]').lastChild.textContent = "Wallet";
  document.getElementById("brand-sub").hidden = true;
}
// Footer: the real network state from /api/status (refreshed on every page change).
function setFoot(n) {
  const peers = n.peers === 1 ? "1 Peer" : n.peers + " Peers";
  document.getElementById("foot").textContent = (n.mode === "local-only" ? "Netzwerk aus · Daten nur auf diesem PC"
    : n.mode === "local-test" ? "Test-Netzwerk ohne Tor (nur dieser PC) · " + peers
    : n.state === "ready" ? "Netzwerk an (Tor) · Blockchain wird mit " + peers + " geteilt"
    : n.state === "error" ? "Netzwerk an (Tor) · Fehler, siehe Seite Netzwerk"
    : "Netzwerk an (Tor) · verbinde …") + " · Updates nur mit Zustimmung";
}

// Narrow windows: the sidebar opens as a menu from the top bar (Esc closes, focus returns to the button).
const menuBtn = document.getElementById("menu-btn"), sidebar = document.getElementById("sidebar");
function setMenu(open, refocus) {
  document.body.classList.toggle("nav-open", open);
  menuBtn.setAttribute("aria-expanded", String(open));
  if (open) document.getElementById("q").focus();
  else if (refocus) menuBtn.focus();
}
menuBtn.addEventListener("click", () => setMenu(menuBtn.getAttribute("aria-expanded") !== "true", true));
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && document.body.classList.contains("nav-open")) setMenu(false, true);
});
sidebar.addEventListener("focusout", (ev) => {
  if (document.body.classList.contains("nav-open") && ev.relatedTarget && !sidebar.contains(ev.relatedTarget) && ev.relatedTarget !== menuBtn)
    setMenu(false, false);
});
document.getElementById("skip").addEventListener("click", (ev) => { ev.preventDefault(); view.tabIndex = -1; view.focus(); });
// Tables stack into cards below 600 px: each cell carries its column header as data-label.
new MutationObserver(() => {
  for (const t of view.querySelectorAll("table:not(.kv)")) {
    const head = t.rows[0] ? [...t.rows[0].cells].map((c) => c.textContent) : [];
    for (const r of [...t.rows].slice(1)) [...r.cells].forEach((c, i) => { if (head[i] && !c.dataset.label) c.dataset.label = head[i]; });
  }
}).observe(view, { childList: true, subtree: true });
document.addEventListener("click", (ev) => {
  if (document.body.classList.contains("nav-open") && !sidebar.contains(ev.target) && !menuBtn.contains(ev.target)) setMenu(false, false);
});

function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const c of children) e.append(c instanceof Node ? c : document.createTextNode(c ?? ""));
  return e;
}
const link = (href, text, cls) => el("a", cls ? { href, class: cls } : { href }, text);
const short = (h) => (h && h.length > 20 ? h.slice(0, 10) + "…" + h.slice(-8) : h);
const time = (ts) => new Date(ts * 1000).toLocaleString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
const bytes = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : (n / 1024).toFixed(1) + " KB");

// Every request goes through call(): errors always carry a German message; the parsed body and HTTP status
// stay on the error (e.g. 409 "bereits notarisiert" with the existing tx ids).
async function call(path, opts) {
  let r, body;
  try { r = await fetch("/api/" + path, opts); }
  catch { throw new Error("Keine Verbindung zur App. Läuft PrivChain noch?"); }
  try { body = JSON.parse(await r.text()); }
  catch { throw new Error("Server antwortet nicht wie erwartet (HTTP " + r.status + ")."); }
  if (!r.ok) throw Object.assign(new Error((body && body.error) || "Anfrage fehlgeschlagen (HTTP " + r.status + ")."), { status: r.status, body });
  return body;
}
const api = (path) => call(path);
const post = (path, body) => call(path, {
  method: "POST", headers: { "Content-Type": "application/json", "X-PrivChain-Token": TOKEN },
  body: JSON.stringify(body || {}),
});
// Message box: ok=true success, ok=false error (role=alert), or a kind "warn" / "info".
const msg = (ok, text) => {
  const kind = ok === true ? "ok" : ok === false ? "bad" : ok;
  return el("div", { class: "msg " + kind, role: kind === "bad" ? "alert" : "status" }, text);
};
// Safety net: a promise rejection nobody caught still reaches the user, in the fixed #alert region.
const alertBox = document.getElementById("alert");
function showAlert(text) {
  const x = el("button", { class: "icon-btn", type: "button", "aria-label": "Fehlermeldung schließen" }, icon("M6 6l12 12M18 6L6 18"));
  x.addEventListener("click", () => { alertBox.hidden = true; alertBox.replaceChildren(); });
  alertBox.replaceChildren(el("span", {}, text), x);
  alertBox.hidden = false;
}
window.addEventListener("unhandledrejection", (ev) => {
  ev.preventDefault();
  showAlert("Fehler: " + ((ev.reason && ev.reason.message) || String(ev.reason)));
});
// Page header: h1 (focus target after navigation), optional one-line lead, optional actions.
function pageHead(title, lead, ...actions) {
  const head = el("div", { class: "page-head" }, el("div", {}, el("h1", {}, title), lead ? el("p", { class: "lead" }, lead) : ""));
  if (actions.length) head.append(el("div", { class: "actions" }, ...actions));
  return head;
}
// Hash / ID / address text: mono, wraps anywhere, one click selects the whole value.
const hashText = (text) => el("span", { class: "mono select", title: "Ein Klick markiert den ganzen Wert" }, text);
const thead = (...labels) => el("thead", {}, el("tr", {}, ...labels.map((l) => el("th", { scope: "col" }, l))));
const TX_TYPES = { data: "Daten", notary: "Notarisierung", token_create: "Token erstellt", transfer: "Token-Überweisung",
  cert_issue: "Zertifikat ausgestellt", cert_revoke: "Zertifikat widerrufen" };
const txType = (t) => TX_TYPES[t] || "Sonstige";
let hintId = 0;
function focusTitle() { const h1 = view.querySelector("h1"); if (h1) { h1.tabIndex = -1; h1.focus(); } }

// Builds a form; onSubmit(values) returns a Node or string shown as success, exceptions are shown as errors.
// Fields with dev: "wallet" | "node" are left out while dev mode holds that password; otherwise the
// "remember" checkbox is added (unless quiet) and, when ticked, dev mode is enabled before the action runs.
function form(fields, submitLabel, onSubmit, btnClass = "primary") {
  const f = el("form", { class: "panel" }), out = el("div", { class: "out", "aria-live": "polite" });
  fields = fields.filter((x) => !(x.dev && dev[x.dev]));
  const remember = APP && fields.some((x) => x.dev && !x.quiet);
  if (remember) fields.push(DEV_CHECK);
  for (const x of fields) {
    if (x.type === "check") {
      const input = el("input", { type: "checkbox", name: x.name });
      if (x.onChange) input.addEventListener("change", () => x.onChange(input.checked, f));
      f.append(el("label", { class: "check" }, input, x.label));
      continue;
    }
    const input = x.type === "textarea" ? el("textarea", { name: x.name, maxlength: "4096" })
      : x.type === "select" ? el("select", { name: x.name }, ...x.options.map(([val, text]) => el("option", { value: val }, text)))
      : el("input", { type: x.type, name: x.name, autocomplete: x.type === "password" ? "off" : "on" });
    if (x.required) input.required = true;
    if (x.min) input.minLength = x.min;
    if (x.max) input.maxLength = x.max;
    if (x.value) input.value = x.value;
    const lab = el("label", { "data-field": x.name }, el("span", { class: "label-text" }, x.label));
    if (x.hint) {
      const id = "hint-" + ++hintId;
      lab.append(el("span", { class: "hint", id }, x.hint));
      input.setAttribute("aria-describedby", id);
    }
    lab.append(input);
    if (x.counter) { // remaining characters; maxlength already stops typing at the server limit
      const c = el("span", { class: "hint counter" }, "0 / " + x.max);
      input.addEventListener("input", () => (c.textContent = input.value.length + " / " + x.max));
      lab.append(c);
    }
    if (x.hidden) lab.hidden = true;
    f.append(lab);
  }
  const btn = el("button", { class: btnClass, type: "submit" }, submitLabel);
  f.append(el("div", { class: "form-actions" }, btn), out);
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const v = {};
    // single-line text is trimmed; multi-line content stays as typed (signed text is never altered)
    for (const i of f.querySelectorAll("input, textarea, select")) if (i.name) v[i.name] = i.type === "checkbox" ? i.checked : i.type === "text" ? i.value.trim() : i.value;
    f.querySelectorAll("[aria-invalid]").forEach((i) => i.removeAttribute("aria-invalid"));
    btn.disabled = true; btn.setAttribute("aria-busy", "true"); out.replaceChildren();
    try {
      const blank = [...f.querySelectorAll("input[type=text], textarea")].find((i) => i.required && i.name && !i.value.trim());
      if (blank) throw fieldError("Das Feld darf nicht nur aus Leerzeichen bestehen.", blank.name);
      if (remember && v.dev_remember) { await enableDev(v); f.querySelector("[name=dev_remember]").checked = false; }
      const res = await onSubmit(v, f);
      out.replaceChildren(res instanceof Element && res.classList.contains("msg") ? res : msg(true, res)); // a returned .msg keeps its own kind
    }
    catch (e) {
      out.replaceChildren(msg(false, "Fehler: " + e.message));
      const bad = e.field && f.querySelector('[name="' + e.field + '"]'); // client check names the field to fix
      if (bad) { bad.setAttribute("aria-invalid", "true"); bad.focus(); }
    }
    finally { btn.disabled = false; btn.removeAttribute("aria-busy"); }
  });
  return f;
}
const fieldError = (text, field) => Object.assign(new Error(text), { field });

// --- Developer mode: the server (not the browser) remembers passwords until "Sperren" or app exit ----------
let dev = { dev_mode: false, wallet: false, node: false }; // booleans only – never a password
const DEV_LABEL = "Entwicklermodus: Passwörter für diese Sitzung merken";
const DEV_CHECK = { name: "dev_remember", type: "check", label: DEV_LABEL,
  onChange: (on, f) => on && confirmDev(f.querySelector("[name=dev_remember]")) };
const devLive = document.getElementById("dev-live"), devDialog = document.getElementById("dev-warn");
function setDev(s) {
  const was = dev.dev_mode;
  dev = { dev_mode: !!s.dev_mode, wallet: !!s.wallet, node: !!s.node };
  document.querySelectorAll(".devmode").forEach((d) => (d.hidden = !dev.dev_mode));
  if (was !== dev.dev_mode) devLive.textContent = dev.dev_mode
    ? "Entwicklermodus aktiv: Passwörter werden bis zum Sperren gemerkt."
    : "Entwicklermodus gesperrt: Passwörter werden wieder abgefragt.";
}
const refreshDev = () => post("dev/status").then(setDev).catch(() => {}); // silent: keeps the last known state, pages show their own errors
// Warn once per app run (sessionStorage holds only this flag); cancelling unticks the box.
function confirmDev(box) {
  if (sessionStorage.getItem("devWarned")) return;
  devDialog.returnValue = "";
  devDialog.addEventListener("close", () => {
    if (devDialog.returnValue === "ok") sessionStorage.setItem("devWarned", "1");
    else box.checked = false;
    box.focus();
  }, { once: true });
  devDialog.showModal();
}
async function enableDev(v) {
  const body = {};
  for (const k of ["wallet_password", "node_password"]) if (v[k]) body[k] = v[k];
  if (!Object.keys(body).length) throw fieldError("Gib mindestens ein Passwort ein.", "wallet_password");
  setDev(await post("dev/enable", body));
}
document.querySelectorAll(".dev-lock").forEach((b) => b.addEventListener("click", async () => {
  try { setDev(await post("dev/lock")); } catch (e) { devLive.textContent = "Fehler: " + e.message; return; }
  await route(); focusTitle(); // forms show their password fields again
}));
const ICONS = { copy: "M9 9h11v11H9zM5 15H4V4h11v1", qr: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 18h2v2h-2zM14 18h2M18 14h2", send: "M7 17L17 7M9 7h8v8", receive: "M17 7L7 17M15 17H7V9" };
function icon(d) { // inline SVG (stroke icon); SVG needs the namespaced constructor, so it cannot go through el()
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: "18", height: "18", "aria-hidden": "true", focusable: "false", class: "ico" }))
    svg.setAttribute(k, v);
  path.setAttribute("d", d); svg.append(path);
  return svg;
}
// Copy button for addresses/hashes; falls back to selecting the text when the clipboard is blocked.
function copyButton(text, target) {
  const state = el("span", { class: "copy-state", role: "status" });
  const b = el("button", { type: "button", class: "copy" }, icon(ICONS.copy), "Kopieren");
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); state.textContent = "Kopiert"; }
    catch { getSelection().selectAllChildren(target); state.textContent = "Markiert. Mit Strg+C kopieren."; }
    setTimeout(() => (state.textContent = ""), 3000);
  });
  return el("span", { class: "copy-wrap" }, b, state);
}
const clearPasswords = (f) => f.querySelectorAll("input[type=password]").forEach((i) => (i.value = ""));

function setupPage(seq = routeSeq) {
  if (seq === routeSeq) document.body.classList.add("setup");
  paint(seq,
    pageHead("PrivChain einrichten"),
    el("h2", {}, "Neue Blockchain erstellen"),
    el("p", {}, "Lege zwei Passwörter fest. Sie verschlüsseln deine Schlüssel auf diesem PC. " +
      "Ohne Passwort kommst du nur mit den 24 Wiederherstellungswörtern wieder an deine Schlüssel. Schreib beides auf."),
    form([
      { name: "node_password", type: "password", label: "Node-Passwort", required: true, min: 8, hint: "Zum Erzeugen von Blöcken. Mindestens 8 Zeichen." },
      { name: "node_password2", type: "password", label: "Node-Passwort wiederholen", required: true },
      { name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, min: 8, hint: "Zum Signieren deiner Transaktionen. Darf anders sein." },
      { name: "wallet_password2", type: "password", label: "Wallet-Passwort wiederholen", required: true },
    ], "Blockchain erstellen", async (v, f) => {
      if (v.node_password !== v.node_password2) throw fieldError("Die Passwörter stimmen nicht überein.", "node_password2");
      if (v.wallet_password !== v.wallet_password2) throw fieldError("Die Passwörter stimmen nicht überein.", "wallet_password2");
      const r = await post("init", { node_password: v.node_password, wallet_password: v.wallet_password });
      clearPasswords(f);
      wordsPage(r.words, "Blockchain erstellt");
      return "";
    }),
    el("h2", {}, "… oder einer bestehenden Blockchain beitreten"),
    el("p", {}, "Dafür brauchst du die .onion-Adresse eines PrivChain-Nodes. Die Verbindung läuft über Tor, " +
      "der erste Start kann 1–3 Minuten dauern."),
    form([
      { name: "peer", type: "text", label: "Adresse des Nodes (…onion oder 127.0.0.1:Port für einen Test-Node auf diesem PC)", required: true },
      { name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, min: 8 },
      { name: "wallet_password2", type: "password", label: "Wallet-Passwort wiederholen", required: true },
    ], "Beitreten", async (v, f) => {
      if (v.wallet_password !== v.wallet_password2) throw fieldError("Die Passwörter stimmen nicht überein.", "wallet_password2");
      const r = await post("join", { peer: v.peer.trim(), wallet_password: v.wallet_password });
      clearPasswords(f);
      if (f.isConnected) joinPage(routeSeq, r.genesis, r.words); // otherwise the next page load shows the pending join
      focusTitle();
      return "";
    }),
  );
}

// Joined, but the genesis hash is not confirmed yet (node.json join_pending, survives reloads). Until the user
// confirms, the server refuses every write; the UI shows only this page. words: only right after the join.
function joinPage(seq, genesis, words) {
  const out = el("div", { class: "out", "aria-live": "polite" });
  const home = async () => { location.hash = "#/"; await route(); focusTitle(); };
  const go = actionButton("Genesis-Hash stimmt, bestätigen", true, out, async () => {
    await post("join/confirm");
    if (words) wordsPage(words, "Beigetreten"); else await home();
  });
  const no = actionButton("Stimmt nicht, abbrechen", "danger", out, async () => { await post("join/cancel"); await home(); });
  if (!paint(seq, pageHead("Genesis-Hash vergleichen", "Der Beitritt wartet auf deine Bestätigung."),
    msg("warn", "Vergleiche diesen Genesis-Hash mit dem Ersteller der Blockchain (z. B. am Telefon). Stimmt er nicht überein, " +
      "bist du mit einer falschen Blockchain verbunden. Dann brich ab. Bis du bestätigst, sind Transaktionen, Blöcke und " +
      "alle anderen Schreibaktionen gesperrt."),
    el("p", { class: "hash-block" }, hashText(genesis)),
    words ? "" : el("p", { class: "hint" }, "Deine Wiederherstellungswörter siehst du nach dem Bestätigen unter Einstellungen → " +
      "Wiederherstellungswörter anzeigen."),
    el("div", { class: "actions" }, go, no), out)) return;
  document.body.classList.add("setup"); // no navigation while pending: confirm or cancel
  focusTitle();
}

// Shows the 24 recovery words once; the user must confirm before continuing. Not gated by routeSeq on purpose:
// words returned only once (init, setup, join) must reach the user even if they clicked elsewhere meanwhile.
function wordsPage(words, title) {
  const grid = el("ol", { class: "words" });
  for (const w of words.split(" ")) grid.append(el("li", {}, w));
  const ok = el("input", { type: "checkbox" });
  const next = el("button", { class: "primary" }, "Weiter");
  next.disabled = true;
  ok.addEventListener("change", () => (next.disabled = !ok.checked));
  next.addEventListener("click", () => { grid.replaceChildren(); location.hash = "#/"; route(); });
  view.replaceChildren(
    pageHead(title + ": deine Wiederherstellungswörter"),
    msg("warn", "Schreibe diese 24 Wörter in der richtigen Reihenfolge auf Papier. Nicht fotografieren, nicht in die Cloud, " +
      "niemandem zeigen. Wer die Wörter hat, kann deine Schlüssel nutzen. Mit ihnen stellst du deine Schlüssel wieder her, " +
      "wenn Wallet-Datei oder Passwort verloren gehen."),
    grid,
    el("label", { class: "row confirm" }, ok, "Ich habe alle 24 Wörter aufgeschrieben."),
    el("div", { class: "actions" }, next));
  focusTitle();
}

function wordsSettings(st, creator) {
  const box = el("div", {}, el("h2", {}, "Wiederherstellungswörter"));
  if (st.recovery_words) {
    box.append(el("p", {}, "Neue Transaktionsschlüssel werden aus deinen 24 Wörtern abgeleitet und lassen sich damit wiederherstellen."),
      // creator: the words also yield the node key, so the node password is required too
      form([{ name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, dev: "wallet" },
        ...(creator ? [{ name: "node_password", type: "password", label: "Node-Passwort", required: true, dev: "node" }] : [])], "Wörter anzeigen",
        async (v, f) => {
          const r = await post("words/show", { wallet_password: v.wallet_password, node_password: v.node_password });
          clearPasswords(f); if (f.isConnected) wordsPage(r.words, "Noch einmal"); return "";
        }));
  } else {
    box.append(el("p", {}, "Noch nicht eingerichtet. Danach erzeugte Transaktionsschlüssel lassen sich mit 24 Wörtern wiederherstellen. " +
      "Bereits vorhandene Schlüssel und der Node-Schlüssel dieser Blockchain sind nur über Backups gesichert."),
      form([{ name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, dev: "wallet" }], "Wörter einrichten",
        async (v) => { wordsPage((await post("words/setup", { wallet_password: v.wallet_password })).words, "Eingerichtet"); return ""; }));
  }
  const details = el("details", {}, el("summary", {}, "Wallet aus Wörtern wiederherstellen"),
    el("p", {}, "Erstellt das Wallet neu und sucht in der Blockchain nach deinen Transaktionen. Vorhandene Wallet-Dateien werden " +
      "nicht gelöscht, sondern umbenannt. Den Node-Schlüssel stellt das nur bei Blockchains wieder her, die ab Version 1.4 eingerichtet wurden."),
    form([
      { name: "words", type: "textarea", label: "Die 24 Wörter, durch Leerzeichen getrennt", required: true },
      { name: "wallet_password", type: "password", label: "Neues Wallet-Passwort", required: true, min: 8 },
      { name: "node_password", type: "password", label: "Neues Node-Passwort (falls der Node-Schlüssel wiederhergestellt wird)" },
    ], "Wiederherstellen", async (v, f) => {
      const r = await post("words/recover", { words: v.words, wallet_password: v.wallet_password, node_password: v.node_password });
      clearPasswords(f); f.querySelector("textarea").value = "";
      return r.keys_recovered + " Schlüssel wiederhergestellt" + (r.node_key_recovered ? ", Node-Schlüssel ebenfalls." : ". Node-Schlüssel nicht aus den Wörtern ableitbar.");
    }));
  box.append(details);
  return box;
}

// --- Tokens ---------------------------------------------------------------------------------
const toInt = (v) => { const n = Number(v); if (!Number.isSafeInteger(n) || n < 1) throw new Error("Gib eine ganze Zahl ab 1 ein."); return n; };
const fmtNum = (n) => n.toLocaleString("de-DE");

async function tokensPage(seq = routeSeq) {
  const all = await api("tokens");
  const list = el("table", {}, thead("Kürzel", "Name", "Gesamtmenge", "Adressen mit Guthaben"));
  for (const t of all.tokens) list.append(el("tr", {}, el("td", { class: "mono" }, t.symbol), el("td", {}, t.name),
    el("td", {}, fmtNum(t.supply)), el("td", {}, String(t.holders))));
  const intro = el("p", {}, "Eigene Lern-Token ohne echten Geldwert. Die Blockchain prüft bei jeder Überweisung, ob genug Guthaben da ist. " +
    "Niemand kann Token doppelt ausgeben oder ins Minus gehen.");
  const parts = APP ? [pageHead("Wallet", "Lern-Token erstellen, ansehen und senden."), ...walletParts(intro, all.tokens)]
    : [pageHead("Token", "Alle Lern-Token dieser Blockchain."), intro];
  parts.push(el("h2", {}, "Alle Token in dieser Blockchain"),
    all.tokens.length ? el("div", { class: "wrap" }, list) : el("p", {}, "Noch keine Token."));
  if (!paint(seq, ...parts)) return;
  if (APP && dev.wallet) view.querySelector(".wallet-hero form").requestSubmit(); // dev mode: show the balance right away
}

// Wallet (app only): balance hero with Senden / Empfangen, token cards, history.
function walletParts(intro, chainTokens) {
  const pw = { name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, dev: "wallet" };
  const cards = el("div", { class: "token-cards" }, el("p", { class: "hint" }, "Nach „Guthaben anzeigen“ siehst du hier deine Token."));
  const hist = el("div", { class: "history" }, el("p", { class: "hint" }, "Nach „Guthaben anzeigen“ siehst du hier Ein- und Ausgänge."));
  const balance = el("div", { class: "balance", "aria-live": "polite" },
    form([pw], "Guthaben anzeigen", async (v, f) => {
      const r = await post("token/balances", { wallet_password: v.wallet_password });
      clearPasswords(f);
      showBalance(r);
      return "";
    }));
  function showBalance(r) {
    const main = [...r.tokens].sort((a, b) => b.pending - a.pending)[0];
    if (!main) balance.replaceChildren(el("p", { class: "balance-v" }, "0"),
      el("p", { class: "hint" }, "Noch keine Token. Erstelle unten einen oder lass dir welche schicken."));
    else {
      balance.replaceChildren(el("p", { class: "balance-v" }, fmtNum(main.confirmed), " ", el("span", { class: "balance-sym" }, main.symbol)),
        el("p", { class: "balance-sub" }, main.name + (main.pending !== main.confirmed ? " · inkl. ausstehend " + fmtNum(main.pending) : "") +
          (r.tokens.length > 1 ? " · " + (r.tokens.length - 1) + " weitere Token unten" : "")));
    }
    cards.replaceChildren(...(r.tokens.length ? r.tokens.map((t) => el("div", { class: "card token-card" },
      el("span", { class: "token-avatar", "aria-hidden": "true" }, t.symbol.slice(0, 2)),
      el("div", {}, el("p", { class: "token-name" }, t.name), el("p", { class: "token-sym mono" }, t.symbol)),
      el("p", { class: "token-amount" }, fmtNum(t.confirmed),
        t.pending !== t.confirmed ? el("span", { class: "hint" }, "inkl. ausstehend " + fmtNum(t.pending)) : ""))) :
      [el("p", { class: "hint" }, "Noch keine Token.")]));
    hist.replaceChildren(historyList(r.history || []));
    const sel = view.querySelector("#send-panel select[name=symbol]");
    if (sel && r.tokens.length) sel.replaceChildren(...r.tokens.map((t) => el("option", { value: t.symbol },
      t.symbol + " – " + t.name + " (" + fmtNum(t.pending) + ")")));
  }
  const panel = (id, ...kids) => el("section", { id, class: "wallet-panel", hidden: "" }, ...kids);
  const sendPanel = panel("send-panel", el("h2", {}, "Senden"),
    form([
      chainTokens.length ? { name: "symbol", type: "select", label: "Token", options: chainTokens.map((t) => [t.symbol, t.symbol + " – " + t.name]) }
        : { name: "symbol", type: "text", label: "Token-Kürzel", required: true },
      { name: "to", type: "text", label: "Empfänger-Adresse (pc1…)", required: true },
      { name: "amount", type: "number", label: "Menge", required: true },
      pw,
    ], "Senden", async (v, f) => {
      const r = await post("token/send", { symbol: v.symbol.trim().toUpperCase(), to: v.to.trim().toLowerCase(), amount: toInt(v.amount),
        wallet_password: v.wallet_password });
      clearPasswords(f);
      return el("span", {}, r.ids.length + " Überweisung(en) ausstehend bis zum nächsten Block. Die genutzten Adressen werden ganz " +
        "ausgegeben, der Rest geht an eine neue eigene Adresse. In der Blockchain sieht er aus wie eine normale Zahlung. · ",
        link("#/new-block", "Block erzeugen"));
    }));
  sendPanel.querySelector("[data-field=to]").after(scanner(sendPanel.querySelector("[name=to]")));
  sendPanel.addEventListener("panelclose", () => stopScan());
  const recvOut = el("div", { class: "receive-out" });
  const recvPanel = panel("recv-panel", el("h2", {}, "Empfangen"),
    el("p", {}, "Gib für jede Zahlung eine neue Adresse heraus. Dann lässt sich nicht verknüpfen, wer dir was geschickt hat."),
    form([pw], "Neue Empfangsadresse", async (v, f) => {
      const r = await post("token/receive", { wallet_password: v.wallet_password });
      clearPasswords(f);
      const addr = hashText(r.address);
      const again = el("button", { type: "button" }, "Noch eine neue Adresse");
      again.addEventListener("click", () => { recvOut.replaceChildren(); f.hidden = false; f.querySelector("input, button").focus(); });
      recvOut.replaceChildren(el("div", { class: "receive-box" }, el("p", { class: "k" }, "Deine Adresse"),
        qrSvg(r.address, "QR-Code deiner Empfangsadresse"), el("p", { class: "addr-big" }, addr), copyButton(r.address, addr),
        el("p", { class: "hint" }, "Gib diese Adresse nur für eine Zahlung weiter. Ein Klick markiert die ganze Adresse."), again));
      f.hidden = true; // the address replaces the form; "Noch eine neue Adresse" brings it back
      return "";
    }), recvOut);
  const toggle = (label, ico, target, other, primary) => {
    const b = el("button", { type: "button", class: "wallet-btn" + (primary ? " primary" : ""), "aria-expanded": "false",
      "aria-controls": target.id }, icon(ico), label);
    b.addEventListener("click", () => {
      const open = target.hidden;
      target.hidden = !open; b.setAttribute("aria-expanded", String(open));
      if (!open) target.dispatchEvent(new Event("panelclose"));
      if (open) { if (!other.hidden) other.dispatchEvent(new Event("panelclose")); other.hidden = true; b.parentNode.querySelectorAll("button").forEach((x) => x !== b && x.setAttribute("aria-expanded", "false"));
        target.querySelector("input:not([type=checkbox]), select")?.focus(); }
    });
    return b;
  };
  const hero = el("section", { class: "wallet-hero", "aria-labelledby": "bal-h" },
    el("h2", { id: "bal-h", class: "k" }, "Mein Guthaben"), balance,
    el("div", { class: "wallet-actions" }, toggle("Senden", ICONS.send, sendPanel, recvPanel, true),
      toggle("Empfangen", ICONS.receive, recvPanel, sendPanel)));
  return [hero, sendPanel, recvPanel,
    el("h2", {}, "Meine Token"), cards,
    el("h2", {}, "Verlauf"), hist,
    intro,
    el("details", {}, el("summary", {}, "Neuen Token erstellen"),
      el("p", {}, "Die Gesamtmenge wird einmalig festgelegt und landet komplett bei dir. Danach kann niemand mehr davon erzeugen, " +
        "auch du nicht."),
      msg("warn", "Keine persönlichen Daten – Name und Kürzel stehen für immer lesbar in der Blockchain."),
      form([
        { name: "symbol", type: "text", label: "Kürzel (2–8 Zeichen, A–Z und 0–9, z. B. PUNKT)", required: true },
        { name: "name", type: "text", label: "Name (z. B. Vereinspunkte)", required: true },
        { name: "supply", type: "number", label: "Gesamtmenge", required: true },
        pw,
      ], "Token erstellen", async (v, f) => {
        const r = await post("token/create", { symbol: v.symbol.trim().toUpperCase(), name: v.name, supply: toInt(v.supply),
          wallet_password: v.wallet_password });
        clearPasswords(f);
        return el("span", {}, "Token " + r.symbol + " kommt in den nächsten Block. · ", link("#/new-block", "Block erzeugen"));
      }))];
}
// --- QR code (encoder: byte mode, EC level M, versions 1–10; enough for addresses) ---------------------
const QR_ECC = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26], QR_BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
const QR_ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
const QR_MASKS = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x) => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => (x * y) % 2 + (x * y) % 3 === 0,
  (x, y) => ((x * y) % 2 + (x * y) % 3) % 2 === 0, (x, y) => ((x + y) % 2 + (x * y) % 3) % 2 === 0];
const qrBit = (v, i) => ((v >>> i) & 1) === 1;
function qrRaw(ver) { // data + EC codewords of a version
  let r = (16 * ver + 128) * ver + 64;
  if (ver >= 2) { const n = Math.floor(ver / 7) + 2; r -= (25 * n - 10) * n - 55; if (ver >= 7) r -= 36; }
  return Math.floor(r / 8);
}
function gfMul(x, y) { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; } return z; }
function rsDivisor(deg) {
  const r = Array(deg).fill(0); r[deg - 1] = 1; let root = 1;
  for (let i = 0; i < deg; i++) {
    for (let j = 0; j < deg; j++) { r[j] = gfMul(r[j], root); if (j + 1 < deg) r[j] ^= r[j + 1]; }
    root = gfMul(root, 2);
  }
  return r;
}
function rsRemainder(data, div) {
  const r = div.map(() => 0);
  for (const b of data) { const f = b ^ r.shift(); r.push(0); div.forEach((c, i) => (r[i] ^= gfMul(c, f))); }
  return r;
}
function qrPenalty(m) {
  const n = m.length; let p = 0, dark = 0;
  for (let y = 0; y < n; y++) for (const line of [m[y], m.map((row) => row[y])]) {
    let run = 1;
    for (let i = 1; i <= n; i++) { if (i < n && line[i] === line[i - 1]) run++; else { if (run >= 5) p += run - 2; run = 1; } }
    const str = line.map(Number).join("");
    for (const pat of ["10111010000", "00001011101"]) for (let k = str.indexOf(pat); k >= 0; k = str.indexOf(pat, k + 1)) p += 40;
  }
  for (let y = 0; y < n - 1; y++) for (let x = 0; x < n - 1; x++) {
    const c = m[y][x]; if (c === m[y][x + 1] && c === m[y + 1][x] && c === m[y + 1][x + 1]) p += 3;
  }
  m.forEach((row) => row.forEach((c) => (dark += c)));
  return p + Math.max(0, Math.ceil(Math.abs(dark * 20 - n * n * 10) / (n * n)) - 1) * 10;
}
function qrEncode(text) { // -> square boolean matrix (true = dark)
  const bytes = [...new TextEncoder().encode(text)];
  let ver = 1, cap;
  for (;; ver++) {
    if (ver > 10) throw new Error("Text zu lang für den QR-Code");
    cap = qrRaw(ver) - QR_ECC[ver - 1] * QR_BLOCKS[ver - 1];
    if (4 + (ver < 10 ? 8 : 16) + bytes.length * 8 <= cap * 8) break;
  }
  const bits = [], put = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >>> i) & 1); };
  put(4, 4); put(bytes.length, ver < 10 ? 8 : 16); bytes.forEach((b) => put(b, 8));
  put(0, Math.min(4, cap * 8 - bits.length)); put(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < cap * 8; pad ^= 0xec ^ 0x11) put(pad, 8);
  const data = []; for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  const nb = QR_BLOCKS[ver - 1], ecl = QR_ECC[ver - 1], raw = qrRaw(ver), nShort = nb - (raw % nb), shortLen = Math.floor(raw / nb);
  const div = rsDivisor(ecl), blocks = [];
  for (let i = 0, k = 0; i < nb; i++) {
    const d = data.slice(k, (k += shortLen - ecl + (i < nShort ? 0 : 1))), e = rsRemainder(d, div);
    if (i < nShort) d.push(0); // placeholder so all blocks interleave column by column
    blocks.push(d.concat(e));
  }
  const words = [];
  for (let i = 0; i < blocks[0].length; i++) blocks.forEach((b, j) => { if (i !== shortLen - ecl || j >= nShort) words.push(b[i]); });
  const size = ver * 4 + 17, grid = () => [...Array(size)].map(() => Array(size).fill(false));
  const m = grid(), fn = grid(), set = (x, y, d, mm = m) => { mm[y][x] = d; fn[y][x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
    const x = cx + dx, y = cy + dy, d = Math.max(Math.abs(dx), Math.abs(dy));
    if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4);
  }
  const al = QR_ALIGN[ver - 1], na = al.length;
  for (let i = 0; i < na; i++) for (let j = 0; j < na; j++) {
    if ((i === 0 && j === 0) || (i === 0 && j === na - 1) || (i === na - 1 && j === 0)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(al[i] + dx, al[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  const format = (mask, mm) => { // EC level M = 0b00
    let rem = mask; for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const b = ((mask << 10) | rem) ^ 0x5412;
    for (let i = 0; i <= 5; i++) set(8, i, qrBit(b, i), mm);
    set(8, 7, qrBit(b, 6), mm); set(8, 8, qrBit(b, 7), mm); set(7, 8, qrBit(b, 8), mm);
    for (let i = 9; i < 15; i++) set(14 - i, 8, qrBit(b, i), mm);
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, qrBit(b, i), mm);
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, qrBit(b, i), mm);
    set(8, size - 8, true, mm);
  };
  format(0, m); // reserves the format area before data is placed
  if (ver >= 7) {
    let rem = ver; for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const b = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) { const a = size - 11 + (i % 3), c = Math.floor(i / 3); set(a, c, qrBit(b, i)); set(c, a, qrBit(b, i)); }
  }
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) for (let j = 0; j < 2; j++) {
      const x = right - j, y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
      if (!fn[y][x] && i < words.length * 8) { m[y][x] = qrBit(words[i >>> 3], 7 - (i & 7)); i++; }
    }
  }
  let best = null, bestP = Infinity;
  QR_MASKS.forEach((mask, k) => {
    const mm = m.map((row, y) => row.map((c, x) => (fn[y][x] ? c : c !== mask(x, y))));
    format(k, mm);
    const p = qrPenalty(mm);
    if (p < bestP) { bestP = p; best = mm; }
  });
  return best;
}
// --- end QR encoder ---
function qrSvg(text, label) { // dark on white in both themes, 4-module quiet zone
  const m = qrEncode(text), n = m.length + 8, ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg"), bg = document.createElementNS(ns, "rect"), path = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({ viewBox: "0 0 " + n + " " + n, class: "qr", role: "img", "aria-label": label,
    "shape-rendering": "crispEdges" })) svg.setAttribute(k, v);
  for (const [k, v] of Object.entries({ width: n, height: n, class: "qr-bg" })) bg.setAttribute(k, v);
  let d = "";
  m.forEach((row, y) => row.forEach((c, x) => { if (c) d += "M" + (x + 4) + " " + (y + 4) + "h1v1h-1z"; }));
  path.setAttribute("d", d); path.setAttribute("class", "qr-fg");
  svg.append(bg, path);
  return svg;
}

// --- QR scan for "Senden": camera or image (file / paste); fills only a valid address, never sends ---------
let stopScan = () => {}, onPaste = null;
document.addEventListener("paste", (ev) => onPaste && onPaste(ev));
const loadJsQR = () => window.jsQR ? Promise.resolve() : new Promise((ok, fail) => {
  const sc = el("script", { src: "/jsQR.js" });
  sc.addEventListener("load", ok); sc.addEventListener("error", () => fail(new Error("QR-Leser konnte nicht geladen werden.")));
  document.head.append(sc);
});
function scanner(toInput) {
  const status = el("p", { class: "scan-status", role: "status" });
  const video = el("video", { class: "scan-video", muted: "", playsinline: "", hidden: "", "aria-label": "Kamerabild zum Scannen des QR-Codes" });
  const canvas = el("canvas"), ctx = canvas.getContext("2d", { willReadFrequently: true });
  const camBtn = el("button", { type: "button" }, "Kamera starten"), stopBtn = el("button", { type: "button", hidden: "" }, "Kamera stoppen");
  const file = el("input", { type: "file", accept: "image/*", id: "scan-file-" + ++hintId, class: "sr-only" });
  const box = el("div", { class: "scan-box", id: "scan-box", hidden: "" },
    el("div", { class: "row" }, camBtn, stopBtn, file, el("label", { class: "btn", for: file.id }, "QR-Code aus Bild laden")),
    el("p", { class: "hint" }, "Oder füge ein Bild mit dem QR-Code mit Strg+V ein."), video, status);
  const open = el("button", { type: "button", class: "scan-open", "aria-expanded": "false", "aria-controls": "scan-box" },
    icon(ICONS.qr), "QR-Code scannen");
  let stream = null, frame = 0, lastText = "";
  const say = (t) => { status.textContent = t; };
  const decode = (src, w, h) => {
    const k = Math.min(1, 1600 / Math.max(w, h)); canvas.width = Math.round(w * k); canvas.height = Math.round(h * k);
    ctx.drawImage(src, 0, 0, canvas.width, canvas.height);
    const r = window.jsQR(ctx.getImageData(0, 0, canvas.width, canvas.height).data, canvas.width, canvas.height);
    return r && r.data.trim();
  };
  const accept = (text) => { // true when a valid address was taken over
    const a = text.toLowerCase();
    if (!/^pc1[0-9a-f]{40}$/.test(a)) { if (text !== lastText) say("QR-Code erkannt, aber keine PrivChain-Adresse (pc1…)."); lastText = text; return false; }
    toInput.value = a; toInput.removeAttribute("aria-invalid");
    say("Adresse übernommen: " + short(a) + ". Prüf sie, gib dann die Menge ein und sende.");
    stop(); toInput.focus();
    return true;
  };
  function stop() {
    cancelAnimationFrame(frame);
    if (stream) stream.getTracks().forEach((t) => t.stop());
    stream = null; video.srcObject = null; video.hidden = true; stopBtn.hidden = true; camBtn.hidden = false;
  }
  function close() { stop(); onPaste = null; box.hidden = true; open.setAttribute("aria-expanded", "false"); }
  stopScan = close;
  const tick = () => {
    if (!stream) return;
    if (video.readyState >= 2) { const t = decode(video, video.videoWidth, video.videoHeight); if (t && accept(t)) return; }
    frame = requestAnimationFrame(tick);
  };
  camBtn.addEventListener("click", async () => {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return say("Keine Kamera verfügbar. Nutze „QR-Code aus Bild laden“.");
    try {
      await loadJsQR();
      const s = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      if (box.hidden) return s.getTracks().forEach((t) => t.stop()); // closed while waiting for permission
      stream = s; video.srcObject = s; video.hidden = false; await video.play();
      camBtn.hidden = true; stopBtn.hidden = false; stopBtn.focus(); lastText = "";
      say("Kamera läuft. Halte den QR-Code der Adresse ins Bild.");
      tick();
    } catch (e) {
      stop();
      say(e.name === "NotAllowedError" ? "Kamerazugriff verweigert. Erlaube die Kamera oder nutze „QR-Code aus Bild laden“."
        : e.name === "NotFoundError" || e.name === "OverconstrainedError" ? "Keine Kamera gefunden. Nutze „QR-Code aus Bild laden“."
        : "Kamera konnte nicht gestartet werden: " + e.message);
    }
  });
  stopBtn.addEventListener("click", () => { stop(); say("Kamera gestoppt."); camBtn.focus(); });
  const fromImage = async (blob) => {
    try {
      await loadJsQR();
      const bmp = await createImageBitmap(blob), t = decode(bmp, bmp.width, bmp.height); bmp.close();
      lastText = "";
      if (!t) say("Kein QR-Code im Bild gefunden."); else accept(t);
    } catch (e) { say("Bild konnte nicht gelesen werden: " + e.message); }
  };
  file.addEventListener("change", () => { if (file.files[0]) fromImage(file.files[0]); file.value = ""; });
  open.addEventListener("click", () => {
    if (!box.hidden) return close();
    box.hidden = false; open.setAttribute("aria-expanded", "true"); say("");
    onPaste = (ev) => {
      const item = [...(ev.clipboardData?.items || [])].find((x) => x.type.startsWith("image/"));
      if (item) { ev.preventDefault(); fromImage(item.getAsFile()); }
    };
  });
  return el("div", { class: "scan" }, open, box);
}

// History rows: direction is shown by arrow icon, the word Eingang/Ausgang and the sign – never by colour alone.
// Items from /api/token/balances: [{id, time, symbol, amount, direction: "in"|"out", pending}], newest first.
function historyList(items) {
  if (!items.length) return el("p", { class: "hint" }, "Noch keine Ein- oder Ausgänge.");
  return el("ul", { class: "tx-list" }, ...items.map((h) => {
    const inc = h.direction === "in";
    return el("li", { class: "tx-row " + (inc ? "in" : "out") },
      el("span", { class: "tx-ico" }, icon(inc ? ICONS.receive : ICONS.send)),
      el("span", { class: "tx-main" }, el("strong", {}, inc ? "Eingang" : "Ausgang"),
        el("span", { class: "hint" }, h.pending ? "ausstehend" : time(h.time)), link("#/tx/" + h.id, short(h.id), "mono")),
      el("span", { class: "tx-amt" }, (inc ? "+" : "−") + fmtNum(h.amount) + " " + h.symbol));
  }));
}

// --- Certificates ---------------------------------------------------------------------------
function certResult(r) {
  if (r.status === "unknown")
    return msg(false, "Nicht in dieser Blockchain registriert. Die Datei wurde verändert, ist gefälscht oder steht noch in keinem Block.");
  const c = r.content;
  const head = r.status === "valid"
    ? msg(r.issuer_matches_file, "Gültig: unverändert, nicht widerrufen, registriert am " + time(r.issued_at) + "." +
        (r.issuer_matches_file ? "" : " ACHTUNG: Die Aussteller-Adresse in der Datei stimmt nicht mit der Blockchain überein."))
    : msg(false, "Widerrufen am " + time(r.revoked_at) + ".");
  return el("div", { class: "result" }, head, kv([
    ["Titel", c.title], ["Ausgestellt für", c.holder], ["Details", c.details || "–"],
    ["Aussteller (Selbstangabe)", c.issuer_name], ["Aussteller-Adresse", link("#/address/" + r.issuer, r.issuer, "mono")],
    ["Registriert in Block", link("#/block/" + r.block_height, String(r.block_height), "mono")],
  ]), el("p", { class: "hint" }, "Verlass dich auf die Aussteller-Adresse, wenn du sie aus einer vertrauenswürdigen Quelle kennst. Der Name ist eine Selbstangabe."));
}

// Limits = certs.FIELDS on the server (single source of truth; tests/test_ui_113.py compares them).
const CERT_MAX = { issuer_name: 80, title: 120, holder: 120, details: 1000 };
async function certsPage(seq = routeSeq) {
  const pw = { name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, dev: "wallet" };
  // verify
  const input = el("input", { type: "file", id: "certfile", accept: ".json,application/json" });
  const drop = el("label", { class: "drop", for: "certfile" }, dropIcon(), el("strong", {}, "Zertifikatsdatei (.json) auswählen oder hierher ziehen"), input);
  const vout = el("div", { class: "out", "aria-live": "polite" });
  const check = async (file) => {
    if (!file) return;
    try {
      if (file.size > 64 * 1024) throw new Error("Datei zu groß für ein Zertifikat.");
      vout.replaceChildren(certResult(await post("cert/verify", { doc: JSON.parse(await file.text()) })));
    } catch (e) { vout.replaceChildren(msg(false, "Fehler: " + e.message)); }
  };
  input.addEventListener("change", () => check(input.files[0]));
  drop.addEventListener("dragover", (ev) => { ev.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (ev) => { ev.preventDefault(); drop.classList.remove("over"); check(ev.dataTransfer.files[0]); });
  // issued list
  const issued = (await post("cert/issued")).certs;
  const list = el("table", {}, thead("Titel", "Für", "Datum", "Transaktion", "Status", ""));
  for (const c of issued) {
    const cell = el("td"), rv = el("div");
    cell.append(rv);
    if (c.status === "valid") {
      const out = el("div");
      const btn = el("button", { class: "danger", "aria-label": `Zertifikat „${c.title}“ widerrufen` }, "Widerrufen");
      btn.addEventListener("click", () => {
        rv.replaceChildren(form([pw], "Endgültig widerrufen", async (v) => {
          await post("cert/revoke", { tx: c.tx, wallet_password: v.wallet_password });
          return el("span", {}, "Widerruf kommt in den nächsten Block. · ", link("#/new-block", "Block erzeugen"));
        }, "danger"), out);
        rv.querySelector("input").focus();
      });
      rv.append(btn);
    }
    const holder = el("td", {}, c.holder || "–");
    if (c.legacy_plaintext) holder.append(" ", el("span", { class: "pill warn" }, "alte Kopie mit Namen"));
    cell.append(deleteLocal(c, holder));
    list.append(el("tr", {}, el("td", {}, c.title), holder, el("td", {}, c.issued),
      el("td", {}, link("#/tx/" + c.tx, c.tx.slice(0, 8), "mono")),
      el("td", {}, el("span", { class: "pill " + { valid: "ok", revoked: "bad", unknown: "warn" }[c.status] },
        { valid: "gültig", revoked: "widerrufen", unknown: "ausstehend" }[c.status])), cell));
  }
  paint(seq,
    pageHead("Zertifikate", "Zertifikate ausstellen, prüfen und widerrufen."),
    el("p", {}, "Signierte Bescheinigungen, die jeder mit Zugriff auf diese Blockchain prüfen kann. In der Blockchain steht nur ein " +
      "Fingerabdruck. Namen und Inhalte stehen ausschließlich in der Zertifikatsdatei des Empfängers."),
    el("h2", {}, "Prüfen"), drop, vout,
    el("h2", {}, "Ausstellen"),
    form([
      { name: "issuer_name", type: "text", label: "Aussteller (z. B. Verein, Schule, dein Name)", required: true, max: CERT_MAX.issuer_name },
      { name: "title", type: "text", label: "Titel (z. B. Erste-Hilfe-Kurs bestanden)", required: true, max: CERT_MAX.title },
      { name: "holder", type: "text", label: "Ausgestellt für", required: true, max: CERT_MAX.holder },
      { name: "details", type: "textarea", label: "Details (optional)", hint: "Nur, was auf dem Zertifikat stehen soll. Keine sensiblen Daten.",
        max: CERT_MAX.details, counter: true },
      pw,
    ], "Zertifikat ausstellen", async (v, f) => {
      const r = await post("cert/issue", { issuer_name: v.issuer_name, title: v.title, holder: v.holder, details: v.details,
        wallet_password: v.wallet_password });
      clearPasswords(f);
      const out = el("div");
      return el("div", {}, el("p", {}, "Ausgestellt. Gib dem Empfänger beide Dateien: " + r.paths.join(" · ")),
        el("p", { class: "hint" }, "Nur diese Dateien enthalten Namen, Details und Salt. Die App behält davon nur Titel, Datum und Transaktion. " +
          "Wenn der Empfänger sie hat, lösch sie hier mit „Lokale Kopie löschen“."),
        el("div", { class: "actions" }, link("#/new-block", "Block erzeugen"),
          actionButton("Ordner öffnen", false, out, () => post("anchor/open-folder"))), out);
    }),
    el("h2", {}, "Von dir ausgestellt"),
    issued.length ? el("div", { class: "wrap" }, list) : el("p", {}, "Noch keine Zertifikate ausgestellt."),
    issued.some((c) => c.legacy_plaintext) ? el("p", { class: "hint" }, "„Alte Kopie mit Namen“: Vor Version 1.12 hat die App jedes Zertifikat " +
      "vollständig gespeichert, mit Namen, Details und Salt. „Lokale Kopie löschen“ kürzt es auf Titel, Datum und Transaktion. " +
      "Backups von vor 1.12 enthalten die vollständige Kopie weiter. Lösch alte Backups, die du nicht mehr brauchst.") : "",
  );
}

// "Lokale Kopie löschen": two steps (button, then a confirmation naming the consequence). The list entry stays.
function deleteLocal(c, holderCell) {
  const box = el("div"), out = el("div", { "aria-live": "polite" });
  const start = el("button", { type: "button", "aria-label": `Lokale Kopie von „${c.title}“ löschen` }, "Lokale Kopie löschen");
  const confirm = el("div", { class: "panel", hidden: "" },
    el("p", {}, "Löscht die Zertifikatsdateien (.json und .pdf) dieser Transaktion im Ordner „PrivChain Nachweise“" +
      (c.legacy_plaintext ? " und kürzt die alte Kopie auf Titel, Datum und Transaktion" : "") + ". " +
      "Danach kann diese App das Zertifikat nicht mehr erneut an den Empfänger geben. Prüfen mit der Datei des Empfängers und " +
      "Widerrufen bleiben möglich. Weitergegebene oder verschobene Kopien und alte Backups löscht die App nicht."),
    el("div", { class: "form-actions" }));
  const cancel = el("button", { type: "button" }, "Abbrechen");
  const ok = actionButton("Endgültig löschen", "danger", out, async () => {
    const r = await post("cert/delete-local", { tx: c.tx });
    confirm.hidden = true; start.hidden = true;
    holderCell.replaceChildren("–");
    out.replaceChildren(msg(true, r.deleted.length ? "Gelöscht: " + r.deleted.join(" · ")
      : r.reduced ? "Alte Kopie gekürzt. Im Ordner lagen keine Dateien zu diesem Zertifikat." : "Keine Dateien zu diesem Zertifikat gefunden."));
  });
  confirm.lastChild.append(cancel, ok);
  start.addEventListener("click", () => { confirm.hidden = false; start.hidden = true; cancel.focus(); });
  cancel.addEventListener("click", () => { confirm.hidden = true; start.hidden = false; start.focus(); });
  box.append(start, confirm, out);
  return box;
}

// --- Network --------------------------------------------------------------------------------
let netTimer = null;
async function networkPage(seq = routeSeq) {
  clearTimeout(netTimer);
  const st = await post("net/status");
  api("status").then((s) => s.network && setFoot(s.network)).catch(() => {}); // silent: footer only
  const toggle = el("input", { type: "checkbox", role: "switch" });
  toggle.checked = st.enabled;
  const out = el("div", { class: "out", "aria-live": "polite" });
  toggle.addEventListener("change", async () => {
    toggle.disabled = true;
    try { await post("net/enable", { enabled: toggle.checked }); await networkPage(seq); }
    catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); toggle.disabled = false; }
  });
  const state = { off: "aus", starting: "verbinde mit dem Tor-Netzwerk … (1–3 Minuten)", ready: "verbunden", error: "Fehler" }[st.state] || st.state;
  const peers = el("table", {}, thead("Peer", "Letzter Abgleich", ""));
  for (const p of st.peers) {
    const info = el("td", {}, p.time === undefined ? "noch nicht" : p.ok
      ? time(p.time) + " · Höhe " + p.peer_height + " · " + p.received + " Blöcke empfangen, " + p.sent + (p.sent === 1 ? " Transaktion" : " Transaktionen") + " gesendet"
      : time(p.time) + (p.conflict ? "" : " · Fehler: " + p.error));
    if (p.conflict) info.append(msg(false, p.error + " Die App wechselt nicht automatisch. Meist steckt ein zurückgespieltes Backup oder " +
      "ein zweiter Ersteller-Schlüssel dahinter. Prüf, welche Kette die richtige ist, bevor du weiter abgleichst."));
    else if (p.outdated) info.append(msg("warn", "Teilnehmer muss aktualisieren (PrivChain 1.12). Deine neuen Transaktionen gehen erst an diesen Node, " +
      "wenn er aktualisiert hat."));
    peers.append(el("tr", {}, el("td", {}, el("span", { class: "mono", title: p.address }, short(p.address))), info,
      el("td", {}, actionButton("Entfernen", "danger", out, async () => { await post("net/peer", { remove: p.address }); await networkPage(seq); }))));
  }
  const parts = [
    pageHead("Netzwerk", st.authority
      ? "Du bist Ersteller dieser Blockchain: Nur dein Node erzeugt Blöcke. Gib deine .onion-Adresse an Leute, die beitreten sollen."
      : "Du bist Teilnehmer: Du erhältst die Blöcke des Erstellers und schickst ihm deine Transaktionen."),
    el("label", { class: "row switch" }, toggle, "Netzwerk aktivieren (über Tor)"),
    el("p", { class: "hint" }, "Verbindungen laufen ausschließlich über Tor: verschlüsselt, ohne dass jemand deine IP-Adresse erfährt, ohne Router-Einstellungen. " +
      "Jeder empfangene Block wird vollständig geprüft. Ausgeschaltet verbindet sich die App mit keinem anderen Node. " +
      "Deine Transaktionen gehen einzeln, mit zufälligen Pausen und über getrennte Tor-Verbindungen raus. " +
      "Bitcoin-Verankerung läuft bei eingeschaltetem Netzwerk über Tor, sonst direkt. Die Update-Suche verbindet sich immer direkt."),
    out,
  ];
  if (!st.authority) { // participants: onion service only on request (opt-in)
    const pub = el("input", { type: "checkbox", role: "switch" });
    pub.checked = st.publish_onion;
    pub.addEventListener("change", async () => {
      pub.disabled = true;
      try { await post("net/enable", { enabled: st.enabled, publish_onion: pub.checked }); await networkPage(seq); }
      catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); pub.disabled = false; }
    });
    parts.splice(3, 0, el("label", { class: "row switch" }, pub, "Für andere Teilnehmer erreichbar (eigene Onion-Adresse)"),
      el("p", { class: "hint" }, "Brauchst du nur, wenn andere Teilnehmer sich direkt mit dir verbinden sollen. Für den Abgleich mit dem Ersteller " +
        "ist es nicht nötig. Ausgeschaltet bist du über Tor für niemanden erreichbar. Beim erneuten Einschalten bekommst du dieselbe Adresse wieder."));
  }
  if (st.enabled) {
    parts.push(kv([
      ["Status", el("span", { "aria-live": "polite" }, st.state === "error" ? "Fehler: " + st.error : state)],
      ["Deine Onion-Adresse", st.onion ? hashText(st.onion) : st.publish_onion ? "–" : "keine (nicht veröffentlicht)"],
      ["Test-Adresse (nur dieser PC)", st.local_address ? hashText(st.local_address) : "–"],
    ]));
    parts.push(el("h2", {}, "Peers"), st.peers.length ? el("div", { class: "wrap" }, peers) : el("p", {}, "Noch keine Peers."),
      form([{ name: "add", type: "text", label: "Peer hinzufügen (…onion)", required: true }], "Hinzufügen", async (v) => {
        await post("net/peer", { add: v.add.trim() });
        setTimeout(() => networkPage(seq).catch((e) => out.replaceChildren(msg(false, "Fehler: " + e.message))), 300);
        return "Hinzugefügt.";
      }),
      el("div", { class: "actions" }, actionButton("Jetzt abgleichen", true, out, async () => { await post("net/sync"); await networkPage(seq); })));
    if (st.state === "starting") netTimer = setTimeout(() => {
      if (seq === routeSeq) networkPage(seq).catch((e) => out.replaceChildren(msg(false, "Fehler: " + e.message)));
    }, 3000);
  }
  paint(seq, ...parts);
}

async function addressPage(addr, seq = routeSeq) {
  const r = await api("address/" + addr);
  paint(seq, pageHead("Adresse"), el("p", { class: "hash-block" }, hashText(r.address)),
    r.balances.length
      ? el("div", {}, el("h2", {}, "Guthaben"), kv(r.balances.map((b) => [b.symbol, fmtNum(b.balance)])))
      : el("p", {}, "Kein Guthaben (leer oder nie benutzt). Leere Adressen sind normal: Nach jeder Überweisung wandert der Rest auf eine neue Adresse."));
}

function newTxPage(seq = routeSeq) {
  paint(seq,
    pageHead("Neue Transaktion", "Eine Notiz oder Daten in die Blockchain schreiben."),
    el("p", {}, "Jede Transaktion wird mit einem neuen Einmal-Schlüssel signiert. Inhalte im Klartext sind dauerhaft lesbar. Trag keine persönlichen Daten ein."),
    form([
      { name: "text", type: "textarea", label: "Inhalt", required: true, hint: "Maximal 4096 Zeichen." },
      { name: "encrypt", type: "check", label: "Inhalt verschlüsseln",
        onChange: (on, f) => { const l = f.querySelector('[data-field="passphrase"]'); l.hidden = !on; l.querySelector("input").required = on; } },
      { name: "passphrase", type: "password", label: "Passphrase für den Inhalt", min: 8, hidden: true, hint: "Nur wer sie kennt, kann den Inhalt lesen." },
      { name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, dev: "wallet" },
    ], "Signieren und hinzufügen", async (v, f) => {
      const r = await post("tx", { text: v.text, wallet_password: v.wallet_password, passphrase: v.encrypt ? v.passphrase : "" });
      clearPasswords(f); f.querySelector("textarea").value = "";
      return el("span", {}, "Transaktion kommt in den nächsten Block: ", link("#/tx/" + r.id, short(r.id), "mono"), " · ",
        link("#/new-block", "Block erzeugen"));
    }),
  );
}

async function newBlockPage(seq = routeSeq) {
  const s = await api("status");
  if (!s.authority) {
    paint(seq, pageHead("Block erzeugen"),
      msg("info", "Blöcke erzeugt nur der Ersteller dieser Blockchain. Deine Transaktionen (" + s.pending + " ausstehend) werden " +
        "beim nächsten Abgleich an das Netzwerk geschickt und dort in einen Block aufgenommen."),
      el("div", { class: "actions" }, link("#/network", "Netzwerk öffnen", "btn")));
    return;
  }
  paint(seq,
    pageHead("Block erzeugen", s.pending + " Transaktion(en) ausstehend. Der Block wird mit dem Node-Schlüssel signiert."),
    form([{ name: "node_password", type: "password", label: "Node-Passwort", required: true, dev: "node" }],
      "Block erzeugen", async (v, f) => {
        const r = await post("block", { node_password: v.node_password });
        clearPasswords(f);
        return el("span", {}, "Block ", link("#/block/" + r.height, String(r.height), "mono"), " mit " + r.tx_count + " Transaktion(en) erstellt.");
      }),
  );
}

async function settingsPage(seq = routeSeq) {
  const st = await post("settings", {}), authority = (await api("status")).authority;
  const toggle = el("input", { type: "checkbox", role: "switch" });
  toggle.checked = st.update_check === true;
  toggle.disabled = !st.updates_configured;
  toggle.addEventListener("change", async () => {
    try { await post("settings", { update_check: toggle.checked }); }
    catch (e) { toggle.checked = !toggle.checked; updOut.replaceChildren(msg(false, "Fehler: " + e.message)); }
  });
  const updOut = el("div", { class: "out", "aria-live": "polite" }), bkOut = el("div", { class: "out", "aria-live": "polite" });
  const checkBtn = el("button", {}, "Jetzt nach Updates suchen");
  checkBtn.disabled = !st.updates_configured;
  checkBtn.addEventListener("click", async () => {
    checkBtn.disabled = true; checkBtn.setAttribute("aria-busy", "true");
    try { updOut.replaceChildren(updateInfo(await post("update/check"))); }
    catch (e) { updOut.replaceChildren(msg(false, "Fehler: " + e.message)); }
    finally { checkBtn.disabled = !st.updates_configured; checkBtn.removeAttribute("aria-busy"); }
  });
  const bkBtn = el("button", {}, "Backup erstellen");
  bkBtn.addEventListener("click", async () => {
    bkBtn.disabled = true; bkBtn.setAttribute("aria-busy", "true");
    try { bkOut.replaceChildren(msg(true, "Backup gespeichert in " + (await post("backup")).path)); }
    catch (e) { bkOut.replaceChildren(msg(false, "Fehler: " + e.message)); }
    finally { bkBtn.disabled = false; bkBtn.removeAttribute("aria-busy"); }
  });
  paint(seq,
    pageHead("Einstellungen", "Entwicklermodus, externe Apps, Updates, Wiederherstellungswörter, Passwörter und Backup."),
    devSettings(authority),
    extSettings(),
    authority ? autoBlockSettings(st) : "",
    el("h2", {}, "Updates"),
    el("p", {}, "Installierte Version: ", el("strong", {}, st.version)),
    el("p", {}, st.updates_configured
      ? "Die App fragt bei GitHub nach einer neuen Version: automatisch nur, wenn aktiviert, sonst nur auf Knopfdruck. GitHub sieht dabei deine IP-Adresse und dass die Anfrage von PrivChain kommt. Installiert wird ein Update nur mit gültiger Signatur."
      : "Diese Version wurde ohne Update-Schlüssel gebaut. Updates sind deaktiviert."),
    el("label", { class: "row switch" }, toggle, "Beim Start automatisch nach Updates suchen"),
    el("div", { class: "actions" }, checkBtn), updOut,
    wordsSettings(st, authority),
    passwordSettings(authority),
    el("h2", {}, "Backup"),
    kv([["Datenordner", hashText(st.data_dir)], ["Backup-Ordner", hashText(st.backup_dir)]]),
    el("div", { class: "actions" }, bkBtn), bkOut,
    restoreSettings(),
    autoBackupSettings(st),
  );
}

// Restore (D2, D6): check the folder first, show what it holds, then an explicit confirmation – a second one when
// the backup belongs to another chain. The server renames current data to *.before-restore-<time>, never deletes it.
function restoreSettings() {
  const plan = el("div", { "aria-live": "polite" });
  return el("section", { "aria-labelledby": "restore-h" }, el("h3", { id: "restore-h" }, "Aus Backup wiederherstellen"),
    el("p", {}, "Ersetzt Blockchain, Wallets und Einstellungen durch ein Backup. Zuerst prüft die App das Backup, geändert wird erst nach deiner Bestätigung."),
    form([{ name: "path", type: "text", label: "Backup-Ordner", required: true,
      hint: "Vollständiger Pfad des Backup-Ordners, z. B. E:\\PrivChain-Backups\\privchain-backup-20261201-120000." }],
    "Backup prüfen", async (v, f) => {
      plan.replaceChildren();
      const r = await post("restore/check", { path: v.path });
      if (f.isConnected) plan.replaceChildren(restorePlan(v.path, r));
      return r.ok ? "Backup geprüft. Details stehen unten." : msg(false, "Dieses Backup lässt sich nicht wiederherstellen.");
    }), plan);
}

// r = /api/restore/check: {ok, errors, blocks, genesis, same_chain, contents, creator, has_onion, created}
function restorePlan(path, r) {
  const box = el("div", { class: "result" }, kv([
    ["Blöcke", fmtNum(r.blocks)],
    ["Genesis-Hash", r.genesis ? hashText(r.genesis) : "–"],
    ["Dieselbe Blockchain", r.same_chain ? "ja" : verdict(false, "", "nein, eine andere Blockchain")],
    ["Ersteller-Backup", r.creator ? "ja (mit Node-Schlüssel)" : "nein (Teilnehmer)"],
    ["Onion-Adresse", r.has_onion ? "im Backup enthalten" : "nicht im Backup"],
    ["Inhalt", r.contents.join(", ") || "–"],
    ["Stand", r.created ? time(r.created) : "–"],
  ]));
  if (!r.ok) { box.append(el("pre", {}, r.errors.join("\n"))); return box; }
  if (!r.same_chain) box.append(msg("warn", "Dieses Backup gehört zu einer anderen Blockchain als der jetzigen. Danach arbeitest du mit dieser anderen Blockchain."));
  let onion = null;
  if (r.creator && r.has_onion) { // D2: the onion identity only comes back from a creator backup
    onion = el("input", { type: "checkbox", checked: "" });
    box.append(el("label", { class: "check" }, onion, "Onion-Adresse des Erstellers wiederherstellen"),
      msg("warn", "Teilnehmer erreichen den Ersteller unter dieser Adresse. Läuft der alte PC noch, schalte dort das Netzwerk aus – " +
        "zwei Nodes mit derselben Onion-Adresse stören sich."));
  }
  const out = el("div", { class: "out", "aria-live": "polite" }), ask = el("div");
  const start = el("button", { type: "button", class: "danger" }, "Wiederherstellen …");
  const step = (text, label, next) => {
    const yes = actionButton(label, "danger", out, next), no = el("button", { type: "button" }, "Abbrechen");
    no.addEventListener("click", () => { ask.replaceChildren(); start.hidden = false; start.focus(); });
    ask.replaceChildren(el("div", { class: "msg warn", role: "status" }, el("p", {}, text), el("div", { class: "actions" }, yes, no)));
    no.focus();
  };
  const run = async () => {
    const res = await post("restore", { path, confirm: true, confirm_other_chain: !r.same_chain, restore_onion: Boolean(onion && onion.checked) });
    ask.replaceChildren();
    out.replaceChildren(msg(true, "Wiederhergestellt: " + fmtNum(res.blocks) + " Blöcke. Das Netzwerk ist jetzt aus. Schalte es auf der Seite " +
      "Netzwerk wieder ein, wenn du so weit bist. Deine bisherigen Daten sind nicht gelöscht, sondern umbenannt (*.before-restore-*): " +
      ((res.kept_as || []).join(" · ") || "–")));
  };
  start.addEventListener("click", () => {
    start.hidden = true;
    const first = "Die aktuellen Daten werden in „…before-restore-<Zeit>“ umbenannt (nicht gelöscht) und durch das Backup ersetzt. " +
      "Das Netzwerk wird ausgeschaltet. Fortfahren?";
    if (r.same_chain) step(first, "Ja, wiederherstellen", run);
    else step(first, "Weiter", async () => step("Zweite Bestätigung: Du ersetzt die jetzige Blockchain durch eine andere (Genesis " +
      short(r.genesis) + "). Wirklich wiederherstellen?", "Ja, andere Blockchain wiederherstellen", run));
  });
  box.append(el("div", { class: "actions" }, start), ask, out);
  return box;
}

function devSettings(authority) {
  const box = el("section", { "aria-labelledby": "dev-h" }, el("h2", { id: "dev-h" }, "Entwicklermodus"),
    el("p", {}, "Nur zum Ausprobieren. Die App merkt sich deine Passwörter ohne Zeitlimit, bis du sperrst oder die App beendest. Sie liegen nur im " +
      "Arbeitsspeicher der App, nie im Browser."));
  if (dev.dev_mode) {
    const lock = el("button", { type: "button", class: "danger" }, "Sperren");
    lock.addEventListener("click", () => document.querySelector(".dev-lock").click());
    box.append(el("div", { class: "row" }, el("span", { class: "pill warn" }, "Entwicklermodus aktiv"),
      el("span", {}, "Gemerkt: " + [dev.wallet && "Wallet-Passwort", dev.node && "Node-Passwort"].filter(Boolean).join(", "))),
      el("div", { class: "actions" }, lock));
  }
  if (!dev.wallet || (authority && !dev.node)) box.append(form([
    { name: "wallet_password", type: "password", label: "Wallet-Passwort", dev: "wallet" },
    ...(authority ? [{ name: "node_password", type: "password", label: "Node-Passwort (zum Erzeugen von Blöcken)", dev: "node" }] : []),
  ], "Passwörter merken", async (v, f) => {
    if (!v.dev_remember) throw fieldError("Setz zuerst das Häkchen.", "dev_remember");
    clearPasswords(f); await route(); focusTitle();
    return "";
  }));
  return box;
}

// External apps (e.g. CIVITAS): the API key lives only in this closure and is shown once – it is gone when the page changes.
function extSettings() {
  const box = el("section", { "aria-labelledby": "ext-h" }), body = el("div", {});
  const out = el("div", { class: "out", "aria-live": "polite" });
  let key = null;
  const ask = (question, yesLabel, yesClass, fn, back) => { // in-page confirmation instead of window.confirm
    const yes = actionButton(yesLabel, yesClass, out, fn), no = el("button", { type: "button" }, "Abbrechen");
    no.addEventListener("click", () => { out.replaceChildren(); back.focus(); });
    out.replaceChildren(el("div", { class: "msg warn", role: "status" }, el("p", {}, question), el("div", { class: "actions" }, yes, no)));
    no.focus();
  };
  const create = async () => { key = (await post("extkey/create")).key; out.replaceChildren(); await render(); body.querySelector(".ext-key .copy")?.focus(); };
  const render = async () => {
    const st = await post("extkey/status");
    const state = !st.exists ? [el("span", { class: "pill" }, "Aus"), "Kein API-Schlüssel"]
      : st.running ? [el("span", { class: "pill ok" }, "An"), "Aktiv auf 127.0.0.1:" + st.port]
      : [el("span", { class: "pill bad" }, "Gestoppt"), "API-Schlüssel vorhanden, Schnittstelle läuft nicht"];
    const parts = [el("p", { class: "row", role: "status" }, ...state)];
    if (st.error) parts.push(msg(false, "Fehler: " + st.error));
    if (key && st.exists) {
      const k = hashText(key);
      parts.push(el("div", { class: "receive-box ext-key" }, el("p", { class: "k" }, "Dein API-Schlüssel"),
        el("p", { class: "addr-big" }, k), copyButton(key, k), msg("warn", "Wird nur jetzt angezeigt. Füge ihn jetzt in CIVITAS ein.")));
    }
    if (!st.exists) parts.push(el("div", { class: "actions" }, actionButton("API-Schlüssel erzeugen", true, out, create)));
    else {
      const again = el("button", { type: "button" }, "Neu erzeugen"), del = el("button", { type: "button", class: "danger" }, "Löschen");
      again.addEventListener("click", () => ask("Neuen API-Schlüssel erzeugen? Der alte funktioniert danach sofort nicht mehr. " +
        "Externe Apps brauchen dann den neuen.", "Ja, neu erzeugen", true, create, again));
      del.addEventListener("click", () => ask("API-Schlüssel löschen? Externe Apps haben danach keinen Zugriff mehr, die Schnittstelle wird beendet.",
        "Ja, löschen", "danger", async () => { await post("extkey/delete"); key = null; out.replaceChildren(msg(true, "API-Schlüssel gelöscht.")); await render(); }, del));
      parts.push(el("div", { class: "actions" }, again, del));
    }
    body.replaceChildren(...parts);
  };
  box.append(el("h2", { id: "ext-h" }, "Externe Apps (z. B. CIVITAS)"),
    el("p", {}, "Andere Programme auf diesem PC können mit einem API-Schlüssel Zertifikate ausstellen, widerrufen und Dateien " +
      "notarisieren und dabei die Bitcoin-Verankerung auslösen. Die Schnittstelle ist nur von diesem PC aus erreichbar (127.0.0.1)."),
    el("p", { class: "hint" }, "Schreiben geht nur im Entwicklermodus mit gemerktem Wallet-Passwort" +
      (dev.wallet ? ". Das ist gerade der Fall." : ". Das ist gerade nicht der Fall, externe Apps werden abgewiesen (Fehler „locked“).")),
    body, out);
  render().catch((e) => body.replaceChildren(msg(false, "Fehler: " + e.message)));
  return box;
}

function autoBlockSettings(st) {
  const a = st.auto_block_status || {}, toggle = el("input", { type: "checkbox", role: "switch" });
  const out = el("div", { class: "out", "aria-live": "polite" });
  toggle.checked = st.auto_blocks === true;
  toggle.addEventListener("change", async () => {
    try { await post("settings", { auto_blocks: toggle.checked }); out.replaceChildren(msg(true, toggle.checked ? "Eingeschaltet." : "Ausgeschaltet.")); }
    catch (e) { toggle.checked = !toggle.checked; out.replaceChildren(msg(false, "Fehler: " + e.message)); }
  });
  return el("section", { "aria-labelledby": "auto-h" }, el("h2", { id: "auto-h" }, "Automatische Blöcke"),
    el("p", {}, "Erzeugt jede Minute einen Block, wenn Transaktionen ausstehen. Externe Apps brauchen das, damit ihre Transaktionen in einen Block kommen."),
    el("label", { class: "row switch" }, toggle, "Blöcke automatisch erzeugen (alle 60 s)"),
    dev.node ? "" : msg("warn", "Das Node-Passwort ist nicht gemerkt. Ohne Entwicklermodus entstehen keine automatischen Blöcke."),
    kv([["Letzter Lauf", a.last_run ? time(a.last_run) : "–"], ["Letzter Block", a.last_block ?? "–"],
      ["Letzter Fehler", a.last_error ? el("span", { class: "bad" }, a.last_error) : "–"]]),
    out);
}

function passwordSettings(authority) {
  const change = (which, label) => form([
    { name: which + "_password", type: "password", label: "Aktuelles " + label, required: true, dev: which, quiet: true },
    { name: "new_password", type: "password", label: "Neues " + label, required: true, min: 8, hint: "Mindestens 8 Zeichen." },
    { name: "new_password2", type: "password", label: "Neues " + label + " wiederholen", required: true },
  ], label + " ändern", async (v, f) => {
    if (v.new_password !== v.new_password2) throw fieldError("Die Passwörter stimmen nicht überein.", "new_password2");
    await post("password", { which, [which + "_password"]: v[which + "_password"], new_password: v.new_password });
    clearPasswords(f);
    return label + " geändert.";
  });
  return el("section", { "aria-labelledby": "pw-h" }, el("h2", { id: "pw-h" }, "Passwort ändern"),
    el("div", { class: "form-grid" }, change("wallet", "Wallet-Passwort"), ...(authority ? [change("node", "Node-Passwort")] : [])));
}

function autoBackupSettings(st) {
  const status = st.last_auto_backup_error ? msg(false, "Letzter Versuch fehlgeschlagen: " + st.last_auto_backup_error)
    : st.last_auto_backup ? msg(true, "Letztes automatisches Backup: " + time(st.last_auto_backup))
    : st.auto_backup_dir ? msg("info", "Noch kein automatisches Backup.") : "";
  const out = el("div", { class: "out", "aria-live": "polite" });
  return el("div", {},
    el("h2", {}, "Automatisches Backup"),
    el("p", {}, "Sichert einmal täglich (solange die App läuft) Blockchain und verschlüsselte Wallets in einen Ordner deiner Wahl, " +
      "am besten auf einem USB-Stick oder einer externen Festplatte. Die neuesten 10 Backups bleiben erhalten. " +
      "Ist der Ordner nicht erreichbar, versucht die App es später erneut."),
    status,
    form([{ name: "auto_backup_dir", type: "text", label: "Zielordner (leer = aus)", value: st.auto_backup_dir || "",
            hint: "z. B. E:\\PrivChain-Backups. Der Ordner muss schon existieren." }],
      "Speichern", async (v) => {
        const r = await post("settings", { auto_backup_dir: v.auto_backup_dir });
        return r.auto_backup_dir ? "Gespeichert. Das erste Backup folgt innerhalb einer Stunde, sofort mit „Jetzt sichern“." : "Automatisches Backup ausgeschaltet.";
      }),
    st.auto_backup_dir ? el("div", { class: "actions" }, actionButton("Jetzt sichern", false, out, async () => {
      out.replaceChildren(msg(true, "Gesichert: " + (await post("backup/now")).path));
    })) : "", out);
}

function updateInfo(u) {
  if (!u.available) return msg(true, "Du hast die neueste Version (" + u.current + ").");
  const btn = el("button", { class: "primary" }, "Version " + u.latest + " installieren");
  const out = el("div", { class: "out", "aria-live": "polite" });
  btn.addEventListener("click", async () => {
    btn.disabled = true; btn.setAttribute("aria-busy", "true"); btn.textContent = "Lade herunter und prüfe Signatur …";
    try { await post("update/install"); out.replaceChildren(msg(true, "Update geprüft. Die App wird jetzt neu gestartet.")); }
    catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); btn.disabled = false; btn.textContent = "Erneut versuchen"; }
    finally { btn.removeAttribute("aria-busy"); }
  });
  return el("div", { class: "msg ok", role: "status" }, el("p", {}, "Neue Version " + u.latest + " verfügbar (installiert: " + u.current + ")."),
    u.notes ? el("details", {}, el("summary", {}, "Was ist neu?"), el("pre", {}, u.notes)) : "", btn, out);
}

// SHA-256 is computed here in the window – the file itself never leaves this page.
const MAX_HASH_BYTES = 1024 * 1024 * 1024; // shortcut: whole file in memory, 1 GB cap; use `privchain notarize` for bigger files
async function sha256File(file) {
  if (file.size > MAX_HASH_BYTES) throw new Error("Datei größer als 1 GB. Nutze in PowerShell `privchain notarize <datei>`.");
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

const dropIcon = () => {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "32"); svg.setAttribute("height", "32");
  svg.setAttribute("aria-hidden", "true"); svg.setAttribute("class", "drop-icon");
  path.setAttribute("d", "M12 16V4M7 9l5-5 5 5M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4");
  svg.append(path);
  return svg;
};

async function filesPage(seq = routeSeq) {
  const input = el("input", { type: "file", id: "file" });
  const drop = el("label", { class: "drop", for: "file" }, dropIcon(),
    el("strong", {}, "Datei auswählen oder hierher ziehen"),
    el("span", { class: "hint" }, "Die Datei bleibt auf diesem PC. Nur ihr SHA-256-Fingerabdruck wird berechnet."), input);
  const out = el("div", { class: "out", "aria-live": "polite" });
  // Salt for notarizations made on another node (format 1.12): typed in or read from the proof JSON.
  const salt = el("input", { type: "text", id: "salt", class: "mono", autocomplete: "off", spellcheck: "false", "aria-describedby": "salt-hint" });
  const proof = el("input", { type: "file", id: "prooffile", accept: ".json,application/json", class: "sr-only" });
  const saltBox = el("details", {}, el("summary", {}, "Notarisierung von einem anderen Node prüfen (Salt)"),
    el("label", { for: "salt" }, el("span", { class: "label-text" }, "Salt aus dem Nachweis"),
      el("span", { class: "hint", id: "salt-hint" }, "32 Zeichen (0–9, a–f). Steht im PDF und in „… - Nachweis.json“. " +
        "Für Notarisierungen auf diesem PC und für ältere ohne Salt nicht nötig."), salt),
    el("div", { class: "actions" }, el("label", { for: "prooffile", class: "btn" }, "Nachweis.json laden"), proof));
  let last = null;
  const handle = async (file) => {
    if (!file) return;
    last = file;
    out.replaceChildren(msg("info", "Berechne Fingerabdruck von „" + file.name + "“ …"));
    try {
      const sv = salt.value.trim().toLowerCase();
      if (sv && !/^[0-9a-f]{32}$/.test(sv)) throw new Error("Der Salt hat 32 Zeichen aus 0–9 und a–f.");
      const hash = await sha256File(file);
      const res = await api("notary/" + hash + (sv ? "?salt=" + sv : ""));
      out.replaceChildren(notaryResult(file, hash, res, sv));
    } catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); }
  };
  salt.addEventListener("change", () => handle(last));
  proof.addEventListener("change", async () => {
    try {
      const f = proof.files[0]; proof.value = "";
      if (!f || f.size > 64 * 1024) throw new Error("Das ist keine Nachweis-Datei.");
      const j = JSON.parse(await f.text());
      if (j.format !== "privchain-notary-proof" || !/^[0-9a-f]{32}$/.test(j.salt)) throw new Error("Das ist keine Nachweis-Datei von PrivChain.");
      salt.value = j.salt;
      if (last) handle(last); else out.replaceChildren(msg("info", "Salt übernommen. Wähl jetzt die Datei aus."));
    } catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); }
  });
  input.addEventListener("change", () => handle(input.files[0]));
  drop.addEventListener("dragover", (ev) => { ev.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (ev) => { ev.preventDefault(); drop.classList.remove("over"); handle(ev.dataTransfer.files[0]); });
  const anchors = await anchorsOverview();
  paint(seq,
    pageHead("Dateien notarisieren und prüfen", ""),
    el("p", {}, "Speichert den Fingerabdruck einer Datei in der Blockchain. Später kannst du prüfen, ob eine Datei seitdem unverändert ist. " +
      "Schon ein geändertes Zeichen ergibt einen völlig anderen Fingerabdruck."),
    drop, saltBox, out,
    anchors,
    el("h2", {}, "Hinweise"),
    el("ul", { class: "notes" },
      el("li", {}, "Die Blockchain speichert nur den Fingerabdruck, keinen Dateinamen, keine Größe, keinen Inhalt."),
      el("li", {}, "Neue Notarisierungen speichern den Fingerabdruck zusammen mit einem zufälligen Salt. Wer nur die Datei hat, findet sie " +
        "in der Blockchain nicht. Wer sie auf einem anderen Node prüfen soll, braucht Datei und Salt: Gib den Nachweis (PDF oder Nachweis.json) mit."),
      el("li", {}, "Ältere Notarisierungen ohne Salt (vor Version 1.12) kann jeder finden, der dieselbe Datei besitzt."),
      el("li", {}, "Die Notarisierung in deiner eigenen Blockchain belegt dir selbst, dass die Datei unverändert ist. " +
        "Gegenüber Dritten wird der Zeitpunkt erst durch die Bitcoin-Verankerung belastbar."),
      el("li", {}, "Bitcoin-Verankerung sendet nur einen verschleierten Wert, nie die Datei. Nachweise und Salts liegen lokal und werden im Backup gesichert.")),
  );
}

// Button that runs an async action; errors are shown in `out`.
function actionButton(label, primary, out, fn) { // primary: true, false or a class name such as "danger"
  const b = el("button", primary ? { class: primary === true ? "primary" : primary } : {}, label);
  b.addEventListener("click", async () => {
    b.disabled = true; b.setAttribute("aria-busy", "true");
    try { await fn(); } catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); }
    finally { b.disabled = false; b.removeAttribute("aria-busy"); }
  });
  return b;
}

// --- Bitcoin anchoring (OpenTimestamps) ---------------------------------------------------
function anchorStatus(a) {
  if (!a) return null;
  if (a.error) return msg(false, "Nachweis-Datei beschädigt.");
  if (a.complete && a.verification && a.verification.time)
    return msg(true, "Selbst gegen Bitcoin geprüft: Block " + a.verification.height + " vom " + time(a.verification.time) +
      " (Quellen: " + a.verification.sources.join(", ") + "; Rechenarbeit und Merkle-Wurzel geprüft).");
  return a.complete
    ? msg(true, "In der Bitcoin-Blockchain verankert (Block " + a.bitcoin_heights.join(", ") + ").")
    : msg("info", "Bitcoin-Bestätigung ausstehend (meist 1–12 Stunden). " +
        "Klick danach auf „Nachweis aktualisieren“.");
}

function anchorSection(file, hash, a, note) {
  const box = el("section", { class: "anchor" }, el("h2", {}, "Bitcoin-Verankerung (OpenTimestamps)"));
  const out = el("div", { class: "out", "aria-live": "polite" });
  const button = (label, primary, fn) => actionButton(label, primary, out, fn);
  const rerender = (info, note) => box.replaceWith(anchorSection(file, hash, info, note));
  if (!a) {
    box.append(
      el("p", {}, "Macht den Zeitpunkt auch gegenüber anderen nachweisbar. Dafür wird ein mit einer Zufallszahl " +
        "verschleierter Wert an drei öffentliche OpenTimestamps-Server geschickt, nicht die Datei und nicht ihr Fingerabdruck. " +
        "Bei eingeschaltetem Netzwerk läuft das über Tor. Ohne Netzwerk sehen die Server deine IP-Adresse."),
      el("div", { class: "actions" }, button("Mit Bitcoin verankern", true, async () => {
        out.replaceChildren(msg("info", "Sende an die Zeitstempel-Server …"));
        const r = await post("anchor", { sha256: hash });
        rerender(r);
      })), out);
    return box;
  }
  box.append(anchorStatus(a));
  if (!a.complete) {
    box.append(el("div", { class: "actions" }, button("Nachweis aktualisieren", true, async () => {
      const r = await post("anchor/refresh", { sha256: hash });
      rerender(r.anchors[0], r.anchors[0].complete ? "" : "Noch nicht bestätigt. Versuch es später erneut.");
    })), out);
    if (note) box.append(el("p", { class: "hint" }, note));
    return box;
  }
  if (!a.verification) {
    box.append(
      el("p", {}, "Selbst prüfen: PrivChain holt den Bitcoin-Block bei zwei unabhängigen Quellen (blockstream.info, " +
        "mempool.space), vergleicht beide und prüft Rechenarbeit und Merkle-Wurzel. Die Quellen sehen deine IP-Adresse und die Blocknummer."),
      el("div", { class: "actions" }, button("Mit Bitcoin prüfen", true, async () => {
        out.replaceChildren(msg("info", "Frage Bitcoin-Blockheader ab …"));
        rerender({ ...a, verification: await post("anchor/verify", { sha256: hash }) });
      })), out);
  }
  box.append(el("p", {}, "Mit der Nachweis-Datei (.ots) und der Originaldatei kann jeder den Zeitpunkt unabhängig prüfen " +
    "(z. B. auf opentimestamps.org), ohne dir oder PrivChain vertrauen zu müssen."));
  return box;
}

let otsPoll = null; // "Alle aktualisieren" runs on the server, one proof at a time with pauses; this only re-reads /api/anchors
async function anchorsOverview(running) {
  clearTimeout(otsPoll);
  const res = await api("anchors");
  if (!res.anchors.length) return "";
  const t = el("table", {}, thead("Fingerabdruck", "Status"));
  for (const a of res.anchors) {
    t.append(el("tr", {}, el("td", {}, el("span", { class: "mono", title: a.file_sha256 }, short(a.file_sha256))),
      el("td", {}, el("span", { class: "pill " + (a.error ? "bad" : a.complete ? "ok" : "warn") },
        a.error ? "beschädigt" : a.complete ? "Bitcoin-Block " + a.bitcoin_heights.join(", ") : "Bestätigung ausstehend"))));
  }
  const box = el("div", {}, el("h2", {}, "Meine Verankerungen"), el("div", { class: "wrap" }, t));
  const open = res.anchors.filter((a) => !a.complete && !a.error).length;
  const poll = (until) => (otsPoll = setTimeout(async () => {
    if (box.isConnected) box.replaceWith(await anchorsOverview(Date.now() < until ? until : 0).catch(() => box)); // keep the old list on error
  }, 15000));
  if (APP && open && running) {
    box.append(msg("info", "Läuft im Hintergrund, einzeln mit Pausen von 10 bis 60 Sekunden zwischen den Nachweisen. " +
      "Diese Liste aktualisiert sich selbst."));
    poll(running);
  } else if (APP && open) {
    const b = el("button", {}, "Alle aktualisieren"), out = el("div", { class: "out", "aria-live": "polite" });
    b.addEventListener("click", async () => {
      b.disabled = true; b.setAttribute("aria-busy", "true");
      try {
        const r = await post("anchor/refresh");
        box.replaceWith(await anchorsOverview(Date.now() + (r.count + 1) * 75000)); // upper bound: 60 s pause + request per proof
      } catch (e) { out.replaceChildren(msg(false, "Fehler: " + e.message)); b.disabled = false; b.removeAttribute("aria-busy"); }
    });
    box.append(el("div", { class: "actions" }, b), out);
  }
  return box;
}

function exportSection(file, hash, salt) {
  const out = el("div", { class: "out", "aria-live": "polite" });
  return el("section", { class: "anchor" }, el("h2", {}, "Nachweis speichern"),
    el("p", {}, "Speichert einen PDF-Bericht im Ordner „PrivChain Nachweise“ in deinen Dokumenten, dazu die .ots-Datei (falls verankert) " +
      "und bei Notarisierungen mit Salt die Datei „Nachweis.json“."),
    el("div", { class: "actions" }, actionButton("Nachweis speichern (PDF)", true, out, async () => {
      const r = await post("export", { sha256: hash, name: file.name, salt: salt || "" });
      out.replaceChildren(msg(true, "Gespeichert: " + r.paths.join(" · ")),
        el("div", { class: "actions" }, actionButton("Ordner öffnen", false, out, () => post("anchor/open-folder"))));
    })), out);
}

function notaryResult(file, hash, res, salt) {
  const box = el("div", { class: "result" });
  box.append(kv([["Datei", file.name + " (nur lokal angezeigt)"], ["SHA-256", hashText(hash)]]));
  if (res.records.length) {
    const first = res.records.find((r) => r.status === "confirmed");
    box.append(msg(res.chain_valid, first
      ? "Notarisiert in Block " + first.block_height + " am " + time(first.block_timestamp) + ". Die Datei ist seitdem unverändert." +
        (res.chain_valid ? "" : " ACHTUNG: Die Blockchain ist beschädigt, das Ergebnis ist nicht vertrauenswürdig.")
      : "Notarisierung kommt in den nächsten Block."));
    const t = el("table", {}, thead("Status", "Block", "Zeit", "Transaktion", "Salt"));
    for (const r of res.records) {
      t.append(el("tr", {}, el("td", {}, el("span", { class: "pill " + (r.status === "confirmed" ? "ok" : "warn") }, r.status === "confirmed" ? "bestätigt" : "ausstehend")),
        el("td", {}, r.block_height !== null ? link("#/block/" + r.block_height, String(r.block_height), "mono") : "–"),
        el("td", {}, time(r.block_timestamp || r.tx_timestamp)), el("td", {}, link("#/tx/" + r.tx_id, short(r.tx_id), "mono")),
        el("td", {}, r.salt ? hashText(r.salt) : "ohne (älteres Format)")));
    }
    box.append(el("div", { class: "wrap" }, t));
    if (!first && APP) box.append(el("p", {}, link("#/new-block", "Block erzeugen")));
    if (res.records.some((r) => r.salt)) box.append(el("p", { class: "hint" }, "Wer diese Notarisierung auf einem anderen Node prüfen soll, " +
      "braucht die Datei und den Salt. Beides steht im Nachweis."));
    if (APP) box.append(anchorSection(file, hash, res.anchor), exportSection(file, hash, salt));
    else if (res.anchor) box.append(anchorStatus(res.anchor));
    return box;
  }
  box.append(msg("warn", "Diese Datei ist in genau dieser Form nicht notarisiert" +
    (salt ? " (auch nicht mit diesem Salt)." : ". Stammt die Notarisierung von einem anderen Node, gib oben den Salt aus dem Nachweis ein.")));
  if (APP) {
    let again = false; // set only by "Trotzdem erneut notarisieren" after the server reported a duplicate
    box.append(form([{ name: "wallet_password", type: "password", label: "Wallet-Passwort", required: true, dev: "wallet" }],
      "Fingerabdruck notarisieren", async (v, f) => {
        let r;
        try { r = await post("notarize", { sha256: hash, wallet_password: v.wallet_password, again }); }
        catch (e) {
          if (e.status !== 409 || !e.body || !e.body.existing) throw e;
          const redo = el("button", { type: "button" }, "Trotzdem erneut notarisieren");
          redo.addEventListener("click", () => { again = true; f.requestSubmit(); });
          return el("div", { class: "msg warn", role: "status" }, el("p", {}, e.message), // existing: tx ids (I-A1)
            el("p", {}, "Vorhandene Transaktion: ", ...e.body.existing.flatMap((id, i) => [i ? " · " : "", link("#/tx/" + id, short(id), "mono")])),
            el("div", { class: "actions" }, redo));
        } finally { again = false; }
        clearPasswords(f);
        return el("span", {}, "Notarisierung ", link("#/tx/" + r.id, short(r.id), "mono"), " kommt in den nächsten Block. · ",
          link("#/new-block", "Block erzeugen"), el("br"), "Salt: ", hashText(r.salt),
          " – steht auch im Nachweis (PDF und Nachweis.json). Ohne ihn kann niemand auf einem anderen Node die Datei zuordnen.");
      }));
    box.append(anchorSection(file, hash, res.anchor));
    if (res.anchor) box.append(exportSection(file, hash));
  } else if (res.anchor) box.append(anchorStatus(res.anchor));
  return box;
}

function closeBanner() {
  const x = el("button", { class: "icon-btn banner-close", type: "button", "aria-label": "Hinweis schließen" }, icon("M6 6l12 12M18 6L6 18"));
  x.addEventListener("click", () => (document.getElementById("banner").hidden = true));
  return x;
}

async function startupUpdate() {
  if (!APP) return;
  const banner = document.getElementById("banner");
  const st = await post("settings", {});
  if (!st.updates_configured) return;
  if (st.update_check === undefined || st.update_check === null) {
    const yes = el("button", { class: "primary" }, "Ja, nach Updates suchen"), no = el("button", {}, "Nein");
    const done = async (v) => {
      try { await post("settings", { update_check: v }); banner.hidden = true; if (v) await startupUpdate(); }
      catch (e) { banner.replaceChildren(msg(false, "Fehler: " + e.message), closeBanner()); }
    };
    yes.addEventListener("click", () => done(true)); no.addEventListener("click", () => done(false));
    banner.replaceChildren(el("span", {}, "Soll PrivChain beim Start bei GitHub nach Updates suchen? Du kannst das jederzeit in den Einstellungen ändern."), yes, no);
    banner.hidden = false;
  } else if (st.update_check) {
    try {
      const u = await post("update/check");
      if (u.available) { banner.replaceChildren(updateInfo(u), closeBanner()); banner.hidden = false; }
    } catch { /* intentionally silent: offline at start is normal; the settings page shows errors on demand */ }
  }
}

function card(k, v, small) {
  return el("div", { class: "card" }, el("div", { class: "k" }, k), el("div", { class: "v" + (small ? " small" : "") }, v));
}
function kv(rows) {
  const t = el("table", { class: "kv" });
  for (const [k, v] of rows) t.append(el("tr", {}, el("th", { scope: "row" }, k), el("td", {}, v)));
  return el("div", { class: "wrap" }, t);
}
function verdict(ok, yes, no) { return el("span", { class: ok ? "ok" : "bad" }, ok ? yes : no); }

// --- Block view (dashboard #blockview) ---------------------------------------------------
// CSP-safe: builds DOM with createElement + textContent + className only (no style, no innerHTML).

const BV_TYPES = [ // [key, label] in display order; shape/colour come from CSS class bv-c-<key>
  ["data", "Daten"], ["notary", "Notarisierung"], ["token", "Token"], ["cert", "Zertifikat"], ["other", "Sonstige"]];
const BV_GROUP = { data: "data", notary: "notary", token_create: "token", transfer: "token",
  cert_issue: "cert", cert_revoke: "cert" };
const BV_MAX_CELLS = 20; // 5 x 4 waffle per card

function bvEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// /api/block/<h>.txs -> {data, notary, token, cert, other}
function bvTypesOf(txs) {
  const t = {};
  for (const x of txs) { const k = BV_GROUP[x.type] || "other"; t[k] = (t[k] || 0) + 1; }
  return t;
}

const bvTotal = (types) => BV_TYPES.reduce((s, [k]) => s + (types[k] || 0), 0);

// Cells per type. Up to max tx: one cell = one tx. Above: largest-remainder scaling so proportions hold,
// and every type that is present keeps at least one cell (a lone certificate must not vanish).
function bvCells(types, max) {
  const n = BV_TYPES.map(([k]) => types[k] || 0), total = n.reduce((a, b) => a + b, 0);
  if (total <= max) return n;
  const raw = n.map((v) => (v * max) / total), out = raw.map(Math.floor);
  let left = max - out.reduce((a, b) => a + b, 0);
  raw.map((r, i) => [r - out[i], i]).sort((a, b) => b[0] - a[0]).slice(0, left).forEach(([, i]) => out[i]++);
  n.forEach((v, i) => { if (v && !out[i]) { out[i] = 1; out[out.indexOf(Math.max(...out))]--; } });
  return out;
}

const bvFmtTime = new Intl.DateTimeFormat("de-DE", { hour: "2-digit", minute: "2-digit" });
const bvFmtDay = new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit" });
const bvFmtDate = new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" });
function bvShortTime(ts, now) { // today -> "14:05", else "02.12."
  const d = new Date(ts * 1000);
  return d.toDateString() === now.toDateString() ? bvFmtTime.format(d) : bvFmtDay.format(d);
}
const bvFullTime = (ts) => { const d = new Date(ts * 1000); return bvFmtDate.format(d) + " " + bvFmtTime.format(d); };
const bvTx = (n) => (n === 1 ? "1 Transaktion" : n + " Transaktionen");

function bvLabel(b) { // "Block 7, 3 Transaktionen: 2 Notarisierung, 1 Token, 02.12.2026 14:05"
  const n = bvTotal(b.types);
  const parts = BV_TYPES.filter(([k]) => b.types[k]).map(([k, l]) => b.types[k] + " " + l);
  return "Block " + b.height + ", " + (n ? bvTx(n) + ": " + parts.join(", ") : "keine Transaktionen") +
    ", " + bvFullTime(b.timestamp);
}

function bvWaffle(cells, hollow) {
  const w = bvEl("span", "bv-waffle");
  w.setAttribute("aria-hidden", "true");
  cells.forEach((c, i) => { for (let j = 0; j < c; j++) w.append(bvEl("span", "bv-cell bv-c-" + BV_TYPES[i][0])); });
  for (let j = 0; j < Math.min(hollow, BV_MAX_CELLS); j++) w.append(bvEl("span", "bv-cell bv-c-pending"));
  return w;
}

function bvBlock(b, now) {
  const n = bvTotal(b.types);
  const a = bvEl("a", "bv-block");
  a.href = "#/block/" + b.height;
  a.setAttribute("aria-label", bvLabel(b));
  a.title = bvLabel(b);
  a.append(bvEl("span", "bv-h", "Block " + b.height));
  if (n) a.append(bvWaffle(bvCells(b.types, BV_MAX_CELLS), 0));
  else a.append(bvEl("span", "bv-waffle bv-empty", "leer"));
  const meta = bvEl("span", "bv-meta");
  meta.append(bvEl("span", "", n + " Tx" + (n > BV_MAX_CELLS ? " ≈" : "")), bvEl("span", "", bvShortTime(b.timestamp, now)));
  a.append(meta);
  return a;
}

function bvWait(pending, next, href) { // count only: /api/status gives no types, so tiles are hollow
  const box = bvEl(href ? "a" : "div", "bv-wait");
  const label = pending ? bvTx(pending) + " ausstehend für Block " + next : "Keine ausstehenden Transaktionen";
  if (href) { box.href = href; box.setAttribute("aria-label", label + ", Block erzeugen"); }
  else { box.setAttribute("role", "group"); box.setAttribute("aria-label", label); }
  box.append(bvEl("span", "bv-h", "Ausstehend"));
  const body = pending ? bvWaffle([], pending) : bvEl("span", "bv-waffle bv-empty", "keine");
  box.append(body);
  const meta = bvEl("span", "bv-meta");
  meta.append(bvEl("span", "bv-count", pending + " Tx"), bvEl("span", "bv-wide", "für Block " + next));
  box.append(meta);
  if (href) box.append(bvEl("span", "bv-act", "Block erzeugen"));
  return box;
}

function bvLegend(blocks) {
  const used = new Set(blocks.flatMap((b) => Object.keys(b.types).filter((k) => b.types[k])));
  const ul = bvEl("ul", "bv-legend");
  ul.setAttribute("aria-label", "Legende");
  for (const [k, l] of BV_TYPES) {
    if (k === "other" && !used.has(k)) continue;
    const li = bvEl("li");
    li.append(bvEl("span", "bv-cell bv-c-" + k), document.createTextNode(l));
    ul.append(li);
  }
  const li = bvEl("li");
  li.append(bvEl("span", "bv-cell bv-c-pending"), document.createTextNode("ausstehend"));
  ul.append(li);
  return ul;
}

// blocks: [{height, timestamp, types:{data, notary, token, cert, other}}] newest first; pending: count (status.pending)
let bvLastHeight = null, bvTimer = null;
function renderBlockView(container, { blocks, pending, authority }) {
  const now = new Date();
  const newest = blocks.length ? blocks[0].height : -1;
  const prev = bvLastHeight;
  bvLastHeight = newest;
  const chain = bvEl("ol", "bv-chain");
  chain.setAttribute("aria-label", "Bestätigte Blöcke, neueste zuerst");
  for (const b of blocks) { const li = bvEl("li"); li.append(bvBlock(b, now)); chain.append(li); }
  if (prev !== null && newest > prev) chain.classList.add("bv-grown"); // CSS plays the slide-in once
  const head = bvEl("div", "bv-head");
  const title = bvEl("h2", "bv-title", "Letzte Blöcke");
  title.id = "blockview-h";
  head.append(title, bvLegend(blocks));
  const scroll = bvEl("div", "bv-scroll");
  scroll.append(bvWait(pending || 0, newest + 1, APP && pending > 0 && authority ? "#/new-block" : ""), chain);
  container.classList.add("bv");
  container.replaceChildren(head, scroll);
}

const bvCache = new Map(); // block hash -> types; blocks are immutable, so only new ones are fetched
// api = app.js's api(path) helper (prefixes "/api/"). Returns the argument object for renderBlockView.
async function loadBlockView(api, limit = 8) {
  const [status, list] = await Promise.all([api("status"), api("blocks?limit=" + limit)]);
  const blocks = await Promise.all(list.blocks.map(async (b) => {
    if (!bvCache.has(b.hash)) bvCache.set(b.hash, b.tx_count ? bvTypesOf((await api("block/" + b.height)).txs) : {});
    return { height: b.height, timestamp: b.timestamp, types: bvCache.get(b.hash) };
  }));
  const keep = new Set(list.blocks.map((b) => b.hash));
  for (const h of bvCache.keys()) if (!keep.has(h)) bvCache.delete(h);
  return { blocks, pending: status.pending, authority: status.authority };
}
const refreshBlockView = async (box) => renderBlockView(box, await loadBlockView(api));

// One status-strip row: pill (word, never colour alone) + plain sentence + optional action link.
function statusRow(kind, word, text, href, label) {
  const pill = el("span", { class: "pill " + kind }, word), txt = el("span", { class: "text" }, text);
  const row = el("li", {}, pill, txt);
  if (href) row.append(link(href, label));
  return row;
}

async function dashboard(seq = routeSeq) {
  const s = await api("status");
  if (!s.initialized) {
    if (APP) return setupPage(seq);
    paint(seq, el("h1", {}, "Noch keine Blockchain"), el("p", {}, "Führe zuerst „privchain init“ aus."));
    return;
  }
  const list = await api("blocks?limit=15");
  const n = s.network, net = { "local-only": "nur lokal", tor: "Tor", "local-test": "Test (lokal)" }[n.mode] + " · " +
    n.nodes + (n.nodes === 1 ? " Node" : " Nodes");
  let overall = el("li", {}, el("span", { class: "pill" }, "Prüfung"), el("span", { class: "text" }, "Wird geprüft …"));
  const rows = el("ul", { class: "status-rows", "aria-live": "polite" }, overall);
  const p = s.pending;
  rows.append(!p ? statusRow("ok", "Nichts ausstehend", "Alle Transaktionen stehen in Blöcken.")
    : !APP ? statusRow("warn", p + " ausstehend", p + (p === 1 ? " Transaktion steht" : " Transaktionen stehen") + " noch in keinem Block.")
    : s.authority ? statusRow("warn", p + " ausstehend", p + (p === 1 ? " Transaktion steht" : " Transaktionen stehen") + " noch in keinem Block.", "#/new-block", "Block erzeugen")
    : statusRow("warn", p + " ausstehend", p + (p === 1 ? " Transaktion geht" : " Transaktionen gehen") + " beim nächsten Abgleich an den Ersteller.", "#/network", "Netzwerk öffnen"));
  rows.append(n.mode === "local-only" ? statusRow("", "Aus", "Die Blockchain liegt nur auf diesem PC.")
    : n.mode === "local-test" ? statusRow("info", "Test", "Nur auf diesem PC · " + net + ".")
    : n.state === "ready" ? statusRow("ok", "Verbunden", "Über Tor · " + n.nodes + (n.nodes === 1 ? " Node." : " Nodes."))
    : n.state === "error" ? statusRow("bad", "Fehler", "Tor-Verbindung fehlgeschlagen. Den Grund zeigt die Seite Netzwerk.", APP ? "#/network" : "", "Netzwerk öffnen")
    : statusRow("", "Verbinde", "Tor startet, das kann 1–3 Minuten dauern."));
  if (APP) {
    post("settings", {}).then((st) => {
      const old = st.last_auto_backup && Date.now() / 1000 - st.last_auto_backup > 3 * 86400;
      rows.append(st.last_auto_backup_error ? statusRow("bad", "Backup", "Letztes Backup fehlgeschlagen. Prüf den Zielordner in den Einstellungen.", "#/settings", "Einstellungen öffnen")
        : !st.auto_backup_dir ? statusRow("warn", "Backup aus", "Kein Zielordner für automatische Backups eingestellt.", "#/settings", "Backup einrichten")
        : st.last_auto_backup ? statusRow(old ? "warn" : "ok", "Backup", "Letztes automatisches Backup: " + time(st.last_auto_backup) + ".")
        : statusRow("", "Backup", "Noch kein automatisches Backup."));
    }).catch(() => {}); // silent: the backup row is optional, Settings shows the full state
  }
  const strip = el("section", { class: "status-strip", "aria-labelledby": "state-h" }, el("h2", { id: "state-h", class: "sr-only" }, "Zustand"), rows);
  const integrityDetail = el("span", {}, "wird geprüft …");
  const errors = el("div");
  const blockview = el("section", { id: "blockview", class: "card", "aria-labelledby": "blockview-h" });
  try { await refreshBlockView(blockview); }
  catch (e) { blockview.replaceChildren(el("h2", { id: "blockview-h" }, "Letzte Blöcke"), el("p", { class: "hint" }, "Blockansicht nicht verfügbar: " + e.message)); }
  const older = list.blocks.length && list.blocks[list.blocks.length - 1].height > 0
    ? el("p", {}, link("#/blocks/" + list.blocks[list.blocks.length - 1].height, "Ältere Blöcke")) : "";
  const details = el("details", {}, el("summary", {}, "Technische Details"),
    kv([
      ["Blockhöhe", el("span", { class: "mono" }, String(s.height))],
      ["Integrität", integrityDetail],
      ["Netzwerk", net],
      ["Datenbank", s.database.engine + " v" + s.database.schema_version + " · " + bytes(s.database.size_bytes) + " · " + s.database.integrity],
      ["Konsens", s.consensus],
      ["Genesis-Block", link("#/block/0", s.genesis_hash, "mono")],
      ["Genesis gepinnt", s.genesis_pinned ? verdict(s.genesis_pinned === s.genesis_hash, "ja, stimmt überein", "weicht ab") : "nein"],
      ["Letzter Block", s.latest ? link("#/block/" + s.latest.height, s.latest.hash, "mono") : "–"],
      ["Transaktionstypen", s.tx_types.join(", ")],
      ["Version", s.version],
    ]),
    el("h2", {}, "Neueste Blöcke"), blockTable(list.blocks), older);
  const fullOut = el("div", { class: "out", "aria-live": "polite" });
  if (!paint(seq,
    el("div", { class: "page-head" }, el("div", {}, el("h1", {}, "Übersicht"),
      el("p", { class: "lead" }, "Prüfstatus, ausstehende Transaktionen und letzte Blöcke.")),
      APP ? el("div", { class: "actions" }, link("#/new-tx", "Neue Transaktion", "btn")) : ""),
    strip,
    fullOut,
    errors,
    blockview,
    el("div", { class: "grid stats" },
      card("Blöcke", fmtNum(s.blocks)),
      card("Transaktionen", fmtNum(s.transactions)),
      card("Ausstehend", fmtNum(s.pending)),
      card("Letzter Block", s.latest ? time(s.latest.timestamp) : "–", true)),
    details,
  )) return;
  // Light refresh while the dashboard is shown: 2 requests + 1 per new block (types are cached by hash).
  clearInterval(bvTimer);
  bvTimer = setInterval(() => {
    if (!blockview.isConnected) return clearInterval(bvTimer);
    if (!document.hidden) refreshBlockView(blockview).catch(() => {}); // silent: keeps the last view, retried in 15 s
  }, 15000);
  // Integrity: the cached result (D4) right away; "Vollständig prüfen" re-verifies every block (/api/validate?full=1).
  const fullBtn = el("button", { type: "button" }, "Vollständig prüfen");
  const showValidation = (v) => {
    const ok = v.ok && s.database.integrity === "ok" && (!s.genesis_pinned || s.genesis_pinned === s.genesis_hash);
    const row = ok ? statusRow("ok", "In Ordnung", "Alle " + v.blocks_checked + " Blöcke und die Datenbank geprüft.")
      : statusRow("bad", "Problem", "Prüfung fehlgeschlagen. Details unter „Technische Details“.");
    row.append(el("span", { class: "hint" }, v.full_checked_at ? "Zuletzt vollständig geprüft: " + time(v.full_checked_at)
      : "Noch nicht vollständig geprüft."), fullBtn);
    overall.replaceWith(row); overall = row;
    integrityDetail.replaceChildren(verdict(v.ok, "gültig (" + v.blocks_checked + " Blöcke geprüft)", "UNGÜLTIG"));
    strip.classList.remove("good", "problem"); strip.classList.add(ok ? "good" : "problem");
    if (!v.ok) { details.open = true; errors.replaceChildren(el("h2", {}, "Gefundene Probleme"), el("pre", {}, v.errors.join("\n"))); }
    else errors.replaceChildren();
  };
  fullBtn.addEventListener("click", async () => {
    fullBtn.disabled = true; fullBtn.setAttribute("aria-busy", "true");
    fullOut.replaceChildren(msg("info", "Prüfe alle Blöcke vollständig … Bei vielen Blöcken dauert das eine Weile."));
    try {
      const v = await api("validate?full=1");
      showValidation({ full_checked_at: Date.now() / 1000, ...v });
      fullOut.replaceChildren(msg(v.ok, v.ok ? "Vollständige Prüfung abgeschlossen: alle " + v.blocks_checked + " Blöcke gültig."
        : "Vollständige Prüfung abgeschlossen: Probleme gefunden, siehe unten."));
    } catch (e) { fullOut.replaceChildren(msg(false, "Fehler: " + e.message)); }
    finally { fullBtn.disabled = false; fullBtn.removeAttribute("aria-busy"); }
  });
  try { showValidation(await api("validate")); }
  catch (e) {
    const row = statusRow("bad", "Fehler", "Prüfung nicht möglich: " + e.message);
    row.append(fullBtn); overall.replaceWith(row); overall = row;
  }
}

function blockTable(blocks) {
  const t = el("table", {}, thead("Höhe", "Hash", "Zeit", "Transaktionen"));
  for (const b of blocks) {
    t.append(el("tr", {}, el("td", {}, link("#/block/" + b.height, String(b.height), "mono")),
      el("td", {}, link("#/block/" + b.height, short(b.hash), "mono")), el("td", {}, time(b.timestamp)), el("td", {}, String(b.tx_count))));
  }
  return el("div", { class: "wrap" }, t);
}

async function blocksPage(before, seq = routeSeq) {
  const list = await api("blocks?limit=50&before=" + before);
  const last = list.blocks[list.blocks.length - 1];
  paint(seq, pageHead("Blöcke unter Höhe " + before, "Neueste zuerst. Ein Klick öffnet den Block."), blockTable(list.blocks),
    last && last.height > 0 ? el("div", { class: "actions" }, link("#/blocks/" + last.height, "Ältere Blöcke", "btn")) : "");
}

async function blockPage(ref, seq = routeSeq) {
  const [b, st] = await Promise.all([api("block/" + ref), api("status")]), h = b.header;
  const txs = el("table", {}, thead("Art", "Zeit", "ID"));
  for (const t of b.txs) txs.append(el("tr", {}, el("td", {}, txType(t.type)), el("td", {}, time(t.timestamp)),
    el("td", {}, link("#/tx/" + t.id, short(t.id), "mono"))));
  const nav = [];
  if (h.height > 0) nav.push(link("#/block/" + (h.height - 1), "Vorheriger: Block " + (h.height - 1), "btn"));
  if (h.height < st.height) nav.push(link("#/block/" + (h.height + 1), "Nächster: Block " + (h.height + 1), "btn"));
  paint(seq,
    pageHead(h.height === 0 ? "Genesis-Block" : "Block " + h.height,
      "Erstellt am " + time(h.timestamp) + " · " + (h.tx_count === 1 ? "1 Transaktion" : h.tx_count + " Transaktionen"), ...nav),
    el("h2", {}, "Übersicht"),
    kv([["Blocknummer", el("span", { class: "mono" }, String(h.height))], ["Zeit", time(h.timestamp)], ["Transaktionen", String(h.tx_count)]]),
    el("h2", {}, "Transaktionen"), b.txs.length ? el("div", { class: "wrap" }, txs) : el("p", {}, "Keine Transaktionen."),
    el("details", {}, el("summary", {}, "Technische Details"),
      kv([
        ["Hash", hashText(b.hash)],
        ["Vorheriger Hash", h.height > 0 ? link("#/block/" + (h.height - 1), h.prev_hash, "mono") : hashText(h.prev_hash)],
        ["Zeitstempel (Unix)", String(h.timestamp)],
        ["Merkle-Wurzel", hashText(h.merkle_root)],
        ["Version", String(h.version)],
        ["Konsens", h.consensus.type.toUpperCase()],
        ["Ersteller-Schlüssel", hashText(h.consensus.authority)],
        ["Signatur", hashText(h.consensus.signature)],
      ]),
      el("h3", {}, "Erweiterungsfelder (extra)"), el("pre", {}, JSON.stringify(h.extra, null, 2))),
  );
}

async function txPage(id, seq = routeSeq) {
  const r = await api("tx/" + id), t = r.tx, confirmed = r.status === "confirmed";
  paint(seq,
    pageHead(txType(t.type), "Transaktion · " + (confirmed ? "bestätigt in Block " + r.block_height : "ausstehend bis zum nächsten Block")),
    el("h2", {}, "Übersicht"),
    kv([
      ["Status", confirmed ? el("span", { class: "pill ok" }, "bestätigt") : el("span", { class: "pill warn" }, "ausstehend")],
      ["Art", txType(t.type)],
      ["Zeit", time(t.timestamp)],
      ["Block", r.block_height !== null ? link("#/block/" + r.block_height, String(r.block_height), "mono") : "–"],
      ["Signatur", verdict(r.signature_valid, "gültig (Ed25519)", "UNGÜLTIG")],
    ]),
    el("h2", {}, "Inhalt"),
    r.notary_sha256 ? kv([["Notarisierter Fingerabdruck (SHA-256)", hashText(r.notary_sha256)]]) :
    r.notary_commit ? el("div", {}, kv([["Notarisierung mit Salt", hashText(r.notary_commit)]]),
      el("p", { class: "hint" }, "Ohne die Datei und ihren Salt aus dem Nachweis lässt sich nicht erkennen, zu welcher Datei dieser Wert gehört.")) :
    t.type === "cert_issue" ? kv([["Zertifikat registriert", el("span", {}, "Fingerabdruck ", hashText(t.payload.digest))],
      ["Aussteller-Adresse", link("#/address/" + r.sender_address, r.sender_address, "mono")]]) :
    t.type === "cert_revoke" ? kv([["Widerruf von", link("#/tx/" + t.payload.cert, t.payload.cert, "mono")]]) :
    r.token && t.type === "token_create" ? kv([["Neuer Token", r.token.symbol + " – " + r.token.name],
      ["Gesamtmenge", fmtNum(r.token.supply)], ["An", link("#/address/" + r.token.to, r.token.to, "mono")]]) :
    r.token && r.token.outputs ? el("div", {}, kv([["Token", r.token.token],
      ["Von", el("span", {}, ...r.token.inputs.flatMap((a, i) => [i ? el("br") : "", fmtNum(a.amount) + " von ", link("#/address/" + a.from, a.from, "mono")]))],
      ...r.token.outputs.map((o) => ["An", el("span", {}, fmtNum(o.amount) + " an ", link("#/address/" + o.to, o.to, "mono"))])]),
      el("p", { class: "hint" }, "Format ab PrivChain 1.12: Jeder Eingang nennt seinen Betrag. Die Wallet gibt jede Absender-Adresse ganz aus, ein Rest ist eine normale Ausgabe, " +
        "nicht als Wechselgeld gekennzeichnet. Mehrere Absender-Adressen in einer Überweisung gehören erkennbar derselben Person.")) :
    r.token ? kv([["Token", r.token.token], ["Menge", fmtNum(r.token.amount)],
      ["Von", link("#/address/" + r.sender_address, r.sender_address, "mono")], ["An", link("#/address/" + r.token.to, r.token.to, "mono")],
      ["Rest (Wechselgeld) an", r.token.change ? link("#/address/" + r.token.change, r.token.change, "mono") : "–"]]) :
    r.encrypted && APP
      ? form([{ name: "passphrase", type: "password", label: "Passphrase", required: true }], "Entschlüsseln",
          async (v) => el("pre", {}, (await post("decrypt", { id: t.id, passphrase: v.passphrase })).text))
      : el("pre", {}, r.encrypted ? "[verschlüsselt – entschlüsseln mit: privchain tx show " + t.id + " --decrypt]" : t.payload.text),
    el("details", {}, el("summary", {}, "Technische Details"),
      kv([
        ["Transaktions-ID", hashText(t.id)],
        ["Absender-Adresse", hashText(r.sender_address)],
        ["Verschlüsselung", r.encrypted ? "verschlüsselt (Argon2id + AES-256-GCM)" : "Klartext"],
        ["Typ-Kennung", el("span", { class: "mono" }, t.type)],
      ]),
      el("h3", {}, "Rohdaten"), el("pre", {}, JSON.stringify(t, null, 2))),
  );
}

async function route(ev) {
  const seq = ++routeSeq;
  const parts = location.hash.replace(/^#\/?/, "").split("/");
  for (const a of document.querySelectorAll("#appnav a")) {
    if (a.getAttribute("href") === "#/" + parts[0]) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  if (ev) setMenu(false, false);
  clearInterval(bvTimer); stopScan();
  document.body.classList.remove("setup");
  let st = null;
  if (APP) {
    await refreshDev();
    if (seq !== routeSeq) return;
    try { st = await api("status"); } catch { /* silent: badge/footer only, the page below reports its own errors */ }
    if (seq !== routeSeq) return;
    if (st) {
      const b = document.getElementById("pending-badge");
      b.hidden = !st.pending; b.replaceChildren(String(st.pending), el("span", { class: "sr-only" }, " ausstehend"));
      if (st.network) setFoot(st.network);
    }
  }
  try {
    if (st && st.join_pending) joinPage(seq, st.join_pending); // every page load while the join is unconfirmed
    else if (parts[0] === "block" && parts[1]) await blockPage(parts[1], seq);
    else if (parts[0] === "blocks" && parts[1]) await blocksPage(parts[1], seq);
    else if (parts[0] === "tx" && parts[1]) await txPage(parts[1], seq);
    else if (parts[0] === "files") await filesPage(seq);
    else if (parts[0] === "tokens") await tokensPage(seq);
    else if (APP && parts[0] === "certs") await certsPage(seq);
    else if (APP && parts[0] === "network") await networkPage(seq);
    else if (parts[0] === "address" && parts[1]) await addressPage(parts[1], seq);
    else if (APP && parts[0] === "new-tx") newTxPage(seq);
    else if (APP && parts[0] === "new-block") await newBlockPage(seq);
    else if (APP && parts[0] === "settings") await settingsPage(seq);
    else await dashboard(seq);
  } catch (e) {
    const missing = e.status === 404 || e.status === 400; // unknown or malformed block/tx/address
    paint(seq, pageHead(missing ? "Nicht gefunden" : "Fehler"), msg(false, String(e.message)),
      missing ? el("p", { class: "hint" }, "Gib in der Suche eine Blockhöhe (z. B. 7), einen 64-stelligen Hash oder eine Adresse (pc1…) ein.") : "",
      el("div", { class: "actions" }, link("#/", "Zur Übersicht", "btn")));
  }
  if (seq !== routeSeq) return; // title and focus belong to the page that is shown now
  const h1 = view.querySelector("h1");
  if (h1) document.title = h1.textContent + " – PrivChain";
  if (ev && h1) { h1.tabIndex = -1; h1.focus(); }
}

document.getElementById("search").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const q = document.getElementById("q").value.trim().toLowerCase(), qi = document.getElementById("q");
  const smsg = document.getElementById("search-msg");
  smsg.textContent = ""; qi.removeAttribute("aria-invalid");
  if (/^pc1[0-9a-f]{40}$/.test(q)) location.hash = "#/address/" + q;
  else if (/^\d+$/.test(q)) location.hash = "#/block/" + q;
  else if (/^[0-9a-f]{64}$/.test(q)) {
    try { await api("tx/" + q); location.hash = "#/tx/" + q; } catch { location.hash = "#/block/" + q; } // not a tx: the block page reports "not found" itself
  } else {
    smsg.textContent = "Nicht erkannt. Gib eine Blockhöhe (z. B. 7), einen 64-stelligen Hash oder eine Adresse (pc1…) ein.";
    qi.setAttribute("aria-invalid", "true"); qi.setAttribute("aria-describedby", "search-msg");
  }
});
document.getElementById("q").addEventListener("input", () => {
  document.getElementById("search-msg").textContent = ""; document.getElementById("q").removeAttribute("aria-invalid");
});
window.addEventListener("hashchange", route);
route();
startupUpdate().catch(() => {}); // silent like the update check itself: no banner when settings cannot be read at start
