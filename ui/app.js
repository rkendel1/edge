// edge management UI. Vanilla JS, no build step, no dependencies.
// Every value shown comes from the management API; nothing is cached or invented.
"use strict";

// ---------- tiny DOM helper (never uses innerHTML with data) ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (sel) => document.querySelector(sel);
const main = () => $("#main");

// ---------- API ----------
let csrf = null;
class ApiError extends Error {
  constructor(status, body) { super(body.error || `HTTP ${status}`); this.status = status; this.hint = body.hint || ""; }
}
async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET") { opts.headers["x-edge-csrf"] = csrf || ""; }
  if (body !== undefined) { opts.headers["content-type"] = "application/json"; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/api/login") { csrf = null; location.hash = "#/login"; throw new ApiError(401, data); }
  if (!r.ok) throw new ApiError(r.status, data);
  return data;
}

// ---------- formatting ----------
const now = () => Math.floor(Date.now() / 1000);
function ago(ts) {
  if (!ts) return "never";
  const d = now() - ts;
  if (d < 0) return "in " + dur(-d);
  return dur(d) + " ago";
}
function dur(s) {
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 172800) return Math.floor(s / 3600) + "h";
  return Math.floor(s / 86400) + "d";
}
const date = (ts) => (ts ? new Date(ts * 1000).toISOString().slice(0, 10) : "—");
const bytes = (n) => (n == null ? "—" : n > 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : Math.round(n / 1024) + " KB");
function pill(state) {
  const cls = { healthy: "ok", ok: "ok", valid: "ok", up: "ok", degraded: "warn", pending: "warn", "renewal-failing": "warn", attention: "bad",
    down: "bad", failed: "bad", expired: "bad", disabled: "off", off: "off" }[state] || "off";
  return h("span", { class: "pill " + cls }, state);
}
function toast(msg, bad) {
  const t = h("div", { class: bad ? "bad" : "" }, msg);
  $("#toast").append(t);
  setTimeout(() => t.remove(), bad ? 8000 : 3500);
}
function errorBox(e) {
  return h("div", { class: "notice bad" }, h("strong", {}, e.message), e.hint ? h("div", {}, e.hint) : null);
}
async function act(btn, fn, okMsg) {
  btn.disabled = true;
  try { const r = await fn(); if (okMsg) toast(typeof okMsg === "function" ? okMsg(r) : okMsg); return r; }
  catch (e) { toast(e.message + (e.hint ? " — " + e.hint : ""), true); throw e; }
  finally { btn.disabled = false; }
}

// ---------- router ----------
const screens = {};
let timer = null;
let generation = 0;
async function route() {
  clearInterval(timer);
  generation++;
  const [path, qs] = (location.hash.slice(1) || "/overview").split("?");
  const name = path.split("/")[1] || "overview";
  const params = new URLSearchParams(qs || "");
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.screen === name));
  if (name !== "login" && !csrf) {
    const s = await fetch("/api/session", { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({}));
    if (!s.authenticated) { location.hash = "#/login"; return; }
    csrf = s.csrf;
  }
  $("#logout").hidden = name === "login";
  $("#nav").hidden = name === "login";
  const fn = screens[name] || screens.overview;
  try { await fn(params, generation); }
  catch (e) { if (e.status !== 401) main().replaceChildren(errorBox(e)); }
}
function every(ms, fn) { timer = setInterval(() => fn().catch(() => {}), ms); }
function render(...nodes) { main().replaceChildren(...nodes); }

// ---------- login ----------
screens.login = async (params) => {
  const s = await fetch("/api/session").then((r) => r.json());
  if (s.authenticated) { csrf = s.csrf; location.hash = "#/overview"; return; }
  const err = params.get("error");
  const msgs = { "link-invalid": "That login link is invalid, expired or already used. Run `edge ui` again.",
    "remote-needs-password": "Remote access needs a UI password. On the server run: sudo edge ui password" };
  const pw = h("input", { type: "password", autocomplete: "current-password", required: true, minlength: 12 });
  const status = h("div");
  const form = h("form", { class: "panel", onsubmit: async (ev) => {
    ev.preventDefault();
    try { const r = await api("POST", "/api/login", { password: pw.value }); csrf = r.csrf; location.hash = "#/overview"; }
    catch (e) { status.replaceChildren(errorBox(e)); }
  } },
    h("h1", {}, "Sign in to edge"),
    err ? h("div", { class: "notice bad" }, msgs[err] || err) : null,
    h("p", {}, "Run this on the server for a one-time login link:"),
    h("pre", { class: "log" }, "edge ui"),
    s.password_set ? [h("label", {}, "Or use the UI password", pw), h("div", { class: "actions" }, h("button", { class: "primary" }, "Sign in"))]
      : h("p", { class: "muted small" }, "Password sign-in is off. Enable it with: sudo edge ui password"),
    status);
  render(h("div", { class: "login" }, form));
};

// ---------- overview ----------
screens.overview = async () => {
  const draw = async () => {
    const o = await api("GET", "/api/overview");
    const st = o.status;
    const healthText = { ok: "Healthy", degraded: "Degraded", attention: "Needs attention" }[o.health];
    render(
      h("div", { class: "spread" }, h("h1", {}, "Overview"), pill(o.health)),
      h("div", { class: "grid" },
        card("Server", healthText, `edge ${st.version} · up ${dur(st.now - st.started_at)}`),
        card("Resources", `${st.cpu_percent == null ? "—" : st.cpu_percent.toFixed(1) + "%"} CPU`, `${bytes(st.rss_bytes)} memory · ${st.connections} connections`),
        card("Routes", `${o.routes.enabled} active`, `${o.routes.healthy} healthy · ${o.routes.degraded} degraded · ${o.routes.down} down · ${o.routes.disabled} disabled`),
        card("Upstreams", `${o.upstreams.healthy}/${o.upstreams.total} up`, "active health checks"),
        card("Certificates", `${o.certs.valid}/${o.certs.total} valid`, `${o.certs.pending} pending · ${o.certs.failing} failing${o.certs.next_expiry ? " · next expiry " + date(o.certs.next_expiry) : ""}`),
        card("Traffic", `${st.requests.toLocaleString()} request${st.requests === 1 ? "" : "s"}`, `config generation ${st.generation}, loaded ${ago(st.loaded_at)}`)),
      h("h2", {}, "Recent errors and warnings"),
      eventList(o.recent_errors, "No warnings or errors since start."),
      h("h2", {}, "Recent events"),
      eventList(o.recent_events, "No events yet."));
  };
  await draw();
  every(5000, draw);
};
function card(label, value, sub) {
  return h("div", { class: "card" }, h("div", { class: "label" }, label), h("div", { class: "value" }, value), h("div", { class: "sub" }, sub));
}
function eventList(list, empty) {
  if (!list.length) return h("p", { class: "muted" }, empty);
  return h("div", { class: "log" }, list.map((e) => h("div", { class: e.level.toUpperCase() },
    `${new Date(e.ts * 1000).toISOString().replace("T", " ").slice(0, 19)}  ${e.level.toUpperCase().padEnd(5)} [${e.category}]${e.route ? " " + e.route : ""}  ${e.msg}`)));
}

// ---------- routes ----------
screens.routes = async (params) => {
  const draw = async () => {
    const routes = await api("GET", "/api/routes");
    const rows = routes.map((r) => h("tr", {},
      h("td", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, ({ static: "static files", redirect: "redirect", respond: "fixed response" })[r.kind] || "reverse proxy")),
      h("td", { "data-label": "Address" }, r.urls.map((u) => h("div", { class: "mono" }, u.startsWith("http") && !u.includes("<") ? h("a", { href: u, target: "_blank", rel: "noopener" }, u) : u))),
      h("td", { "data-label": "Destination" }, r.targets.map((t) => h("div", { class: "mono" }, t))),
      h("td", { "data-label": "HTTPS" }, r.tls === "off" ? pill("off") : pill(r.https === "ok" ? "valid" : r.https), h("div", { class: "small muted" }, r.tls === "off" ? "HTTP only" : "HTTPS (" + r.tls + ")")),
      h("td", { "data-label": "Health" }, pill(r.health), r.kind === "proxy" && r.enabled ? h("div", { class: "small muted" }, `${r.upstreams.filter((u) => u.healthy).length}/${r.upstreams.length} up · ${r.last_check ? "checked " + ago(r.last_check) : "not checked yet"}`) : null),
      h("td", { class: "nowrap" },
        h("button", { class: "link", onclick: () => editRoute(r, draw) }, "Edit"),
        h("button", { class: "link", onclick: (ev) => testRoute(r.name, ev.target) }, "Test"),
        h("a", { class: "link", href: `#/logs?route=${encodeURIComponent(r.name)}` }, "Logs"),
        h("button", { class: "link", onclick: (ev) => act(ev.target, () => api("POST", `/api/routes/${r.name}/${r.enabled ? "disable" : "enable"}`), r.enabled ? "Route disabled" : "Route enabled").then(draw) }, r.enabled ? "Disable" : "Enable"),
        h("button", { class: "link danger", onclick: (ev) => { if (confirm(`Remove route "${r.name}"? The previous configuration is kept in history.`)) act(ev.target, () => api("DELETE", `/api/routes/${r.name}`), "Route removed").then(draw); } }, "Remove"))));
    render(
      h("div", { class: "spread" }, h("h1", {}, "Routes"), h("button", { class: "primary", onclick: () => editRoute(null, draw) }, "Add route")),
      routes.length ? h("div", { class: "table-wrap" }, h("table", { class: "stack" },
        h("thead", {}, h("tr", {}, ["Name", "Address", "Destination", "HTTPS", "Health", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, rows)))
        : h("div", { class: "panel" }, h("p", {}, "No routes yet. Add one to publish an application."), h("p", { class: "muted small" }, "CLI equivalent: edge expose myapp 3000 --domain example.com")),
      h("div", { id: "test-result" }));
  };
  await draw();
  if (params.get("new") === "1") editRoute(null, draw);
  every(5000, async () => { if (!document.querySelector("dialog[open]")) await draw(); });
};

async function testRoute(name, btn) {
  const r = await act(btn, () => api("POST", `/api/routes/${name}/test`));
  const box = $("#test-result");
  if (!box) return;
  box.replaceChildren(h("h2", {}, `Connectivity test: ${name}`), h("div", { class: "table-wrap" }, h("table", {},
    h("tbody", {}, r.results.map((x) => h("tr", {}, h("td", {}, pill(x.ok ? "ok" : "failed")), h("td", { class: "mono" }, x.target), h("td", {}, x.detail)))))));
}

function editRoute(r, after) {
  const isNew = !r;
  // Redirects and fixed responses are defined in the config file; their target is not edited here.
  const fixed = !!r && (r.kind === "redirect" || r.kind === "respond");
  const f = {
    name: h("input", { name: "name", value: r ? r.name : "", required: true, pattern: "[a-z0-9_\\-]{1,63}", disabled: !isNew, autocomplete: "off" }),
    targets: h("input", { name: "targets", value: r ? r.targets.join(", ") : "", required: true, disabled: fixed, placeholder: "3000  or  10.0.0.5:8080, 10.0.0.6:8080  or  /srv/site", autocomplete: "off" }),
    domains: h("input", { name: "domains", value: r ? r.domains.join(", ") : "", placeholder: "example.com, www.example.com", autocomplete: "off" }),
    path: h("input", { name: "path", value: r ? r.path : "/" }),
    health: h("input", { name: "health_path", value: r ? r.health_path : "", placeholder: "/healthz (optional)" }),
    https: h("input", { type: "checkbox", checked: r ? r.tls !== "off" : true }),
    strip: h("input", { type: "checkbox", checked: r ? r.strip_path : false }),
    spa: h("input", { type: "checkbox", checked: r ? r.spa : false }),
  };
  const status = h("div");
  const list = (s) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const dlg = h("dialog", {},
    h("form", { method: "dialog", onsubmit: async (ev) => {
      ev.preventDefault();
      const domains = list(f.domains.value);
      const spec = { targets: list(f.targets.value), domains, path: f.path.value || "/", strip_path: f.strip.checked,
        health_path: f.health.value, tls: f.https.checked && domains.length ? (r && r.tls === "manual" ? "manual" : "auto") : "off" };
      if (fixed) delete spec.targets;
      if (spec.targets.length === 1 && spec.targets[0].startsWith("/")) { spec.spa = f.spa.checked; delete spec.health_path; }
      try {
        if (isNew) { spec.name = f.name.value; await api("POST", "/api/routes", spec); toast(`Route ${spec.name} added`); }
        else { await api("PUT", `/api/routes/${r.name}`, spec); toast(`Route ${r.name} updated`); }
        dlg.close(); dlg.remove(); after();
      } catch (e) { status.replaceChildren(errorBox(e)); }
    } },
      h("h1", {}, isNew ? "Add route" : `Edit ${r.name}`),
      h("div", { class: "form-grid" },
        h("label", {}, "Name", f.name, h("div", { class: "help" }, "Lowercase letters, digits, - and _.")),
        h("label", {}, "Domains", f.domains, h("div", { class: "help" }, "Comma separated. Leave empty for plain HTTP on any host."))),
      h("label", {}, "Destination", f.targets, h("div", { class: "help" }, "A port on this machine, host:port, http(s)://URL (several = load balanced), or a directory of static files.")),
      h("div", { class: "form-grid" },
        h("label", {}, "Path prefix", f.path),
        h("label", {}, "Health check path", f.health)),
      h("label", { class: "check" }, f.https, "Automatic HTTPS (needs a domain pointing to this server)"),
      h("label", { class: "check" }, f.strip, "Strip the path prefix before forwarding"),
      h("label", { class: "check" }, f.spa, "Static sites: single-page app fallback to index.html"),
      status,
      h("div", { class: "actions" },
        h("button", { class: "primary" }, isNew ? "Add route" : "Save"),
        h("button", { type: "button", onclick: () => { dlg.close(); dlg.remove(); } }, "Cancel"))));
  document.body.append(dlg);
  dlg.showModal();
  (isNew ? f.name : f.targets).focus();
}

// ---------- certificates ----------
screens.certs = async () => {
  const draw = async () => {
    const certs = await api("GET", "/api/certs");
    render(h("h1", {}, "Certificates"),
      certs.length ? h("div", { class: "table-wrap" }, h("table", { class: "stack" },
        h("thead", {}, h("tr", {}, ["Domain", "State", "Issuer", "Expires", "Renewal", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, certs.map((c) => [
          h("tr", {},
            h("td", {}, h("strong", {}, c.domain), h("div", { class: "small muted" }, c.ui ? "management UI" : (c.routes.join(", ") || "—"))),
            h("td", { "data-label": "State" }, pill(c.state), h("div", { class: "small muted" }, c.source)),
            h("td", { "data-label": "Issuer" }, c.issuer || "—"),
            h("td", { class: "nowrap", "data-label": "Expires" }, c.not_after ? `${date(c.not_after)} (${dur(Math.max(0, c.not_after - now()))})` : "—"),
            h("td", { class: "small", "data-label": "Renewal" },
              c.source === "manual" ? "manual (not renewed by edge)" : [
                h("div", {}, `last attempt: ${ago(c.last_attempt)}${c.last_challenge ? " via " + c.last_challenge : ""}`),
                h("div", {}, `last success: ${ago(c.last_success)}`),
                c.next_attempt > now() ? h("div", {}, `next retry: ${ago(c.next_attempt)} (failure ${c.failures})`) : null]),
            h("td", {}, c.source === "acme" ? h("button", { class: "link", onclick: (ev) => act(ev.target, () => api("POST", `/api/certs/${c.domain}/retry`), "Attempt scheduled").then(() => setTimeout(draw, 1500)) }, "Retry now") : null)),
          c.last_error || c.hint ? h("tr", {}, h("td", { colspan: 6 },
            h("div", { class: c.state === "valid" ? "notice" : "notice bad" },
              c.last_error ? h("div", { class: "mono small" }, c.last_error) : null, c.hint ? h("div", {}, c.hint) : null))) : null,
        ]))))
        : h("div", { class: "panel" }, h("p", {}, "No HTTPS routes yet. Routes with a domain get certificates automatically.")),
      h("p", { class: "muted small" }, "Private keys are never shown or sent by the management interface."));
  };
  await draw();
  every(5000, draw);
};

// ---------- logs ----------
screens.logs = async (params, gen) => {
  const routes = await api("GET", "/api/routes");
  const sel = (name, opts, val) => h("select", { name }, opts.map(([v, t]) => h("option", { value: v, selected: v === val }, t)));
  const f = {
    level: sel("level", [["", "All levels"], ["warn", "Warnings and errors"], ["error", "Errors"]], params.get("level") || ""),
    category: sel("category", [["", "All categories"], ["access", "Access"], ["config", "Configuration"], ["cert", "Certificates"], ["health", "Upstream health"], ["system", "System"]], params.get("category") || ""),
    route: sel("route", [["", "All routes"], ...routes.map((r) => [r.name, r.name])], params.get("route") || ""),
    q: h("input", { type: "search", placeholder: "Search", value: params.get("q") || "" }),
    follow: h("input", { type: "checkbox", checked: true }),
  };
  const out = h("div", { class: "log" });
  const note = h("div");
  let last = 0;
  const qs = () => { const p = new URLSearchParams(); for (const k of ["level", "category", "route"]) if (f[k].value) p.set(k, f[k].value); if (f.q.value) p.set("q", f.q.value); return p; };
  const line = (e) => h("div", { class: e.level.toUpperCase() }, `${new Date(e.ts * 1000).toISOString().replace("T", " ").slice(0, 19)}  ${e.level.toUpperCase().padEnd(5)} [${e.category}]${e.route ? " " + e.route : ""}  ${e.msg}`);
  const load = async () => {
    const p = qs(); p.set("limit", "500");
    const r = await api("GET", "/api/logs?" + p);
    out.replaceChildren(...r.entries.map(line));
    last = r.last_seq;
    out.scrollTop = out.scrollHeight;
    note.replaceChildren(!r.access_log ? h("p", { class: "muted small" }, "Access logging is off (Settings → Access log).") : "");
    if (!r.entries.length) out.append(h("div", { class: "muted" }, "No matching log entries."));
  };
  const follow = async () => {
    while (gen === generation) {
      if (!f.follow.checked) { await new Promise((r) => setTimeout(r, 1000)); continue; }
      const p = qs(); p.set("after", String(last)); p.set("wait", "25");
      try {
        const r = await api("GET", "/api/logs?" + p);
        if (gen !== generation) return;
        if (r.entries.length) {
          if (out.firstChild && out.firstChild.classList && out.firstChild.classList.contains("muted")) out.replaceChildren();
          const stick = out.scrollTop + out.clientHeight >= out.scrollHeight - 20;
          r.entries.forEach((e) => out.append(line(e)));
          while (out.childNodes.length > 2000) out.firstChild.remove();
          if (stick) out.scrollTop = out.scrollHeight;
        }
        last = Math.max(last, r.last_seq);
      } catch (e) { if (e.status === 401) return; await new Promise((r) => setTimeout(r, 3000)); }
    }
  };
  for (const k of ["level", "category", "route"]) f[k].addEventListener("change", load);
  let deb; f.q.addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(load, 300); });
  render(h("h1", {}, "Logs and events"),
    h("div", { class: "filters" }, f.level, f.category, f.route, f.q, h("label", { class: "check" }, f.follow, "Live")),
    note, out);
  await load();
  follow();
};

// ---------- settings ----------
screens.settings = async () => {
  const s = await api("GET", "/api/settings");
  const num = (k, help) => h("label", {}, labelFor(k), h("input", { type: "number", name: k, value: s[k], min: 0 }), help ? h("div", { class: "help" }, help) : null);
  const txt = (k, help, ph) => h("label", {}, labelFor(k), h("input", { name: k, value: s[k] || "", placeholder: ph || "" }), help ? h("div", { class: "help" }, help) : null);
  const staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
  const prod = "https://acme-v02.api.letsencrypt.org/directory";
  const dir = h("select", { name: "acme_directory" },
    h("option", { value: prod, selected: s.acme_directory === prod }, "Let's Encrypt (production)"),
    h("option", { value: staging, selected: s.acme_directory === staging }, "Let's Encrypt staging (testing, untrusted certificates)"),
    ![prod, staging].includes(s.acme_directory) ? h("option", { value: s.acme_directory, selected: true }, s.acme_directory) : null);
  const level = h("select", { name: "log_level" }, ["debug", "info", "warn", "error"].map((l) => h("option", { value: l, selected: l === s.log_level }, l)));
  const access = h("input", { type: "checkbox", name: "access_log", checked: s.access_log });
  const status = h("div");
  const form = h("form", { class: "panel", onsubmit: async (ev) => {
    ev.preventDefault();
    const fd = new FormData(form);
    const patch = {};
    for (const [k, v] of fd.entries()) patch[k] = ["http_port", "https_port", "renew_before_days", "connect_timeout_secs", "upstream_timeout_secs", "health_interval_secs", "max_connections"].includes(k) ? Number(v) : v;
    patch.access_log = access.checked;
    try {
      const r = await api("PUT", "/api/settings", patch);
      toast("Saved and applied." + (r.restart_required.length ? ` Restart edge for: ${r.restart_required.join(", ")}.` : ""));
      await route(); // re-render so the audit trail and history show this change
    } catch (e) { status.replaceChildren(errorBox(e)); }
  } },
    h("h2", {}, "Listeners"),
    h("div", { class: "form-grid" }, num("http_port"), num("https_port"), txt("bind", "Empty = all interfaces.", "all interfaces"), num("max_connections", "0 = unlimited. Restart required.")),
    h("h2", {}, "Certificates"),
    h("div", { class: "form-grid" }, txt("acme_email", "Optional contact for the certificate authority.", "you@example.com"), h("label", {}, "Certificate authority", dir), num("renew_before_days")),
    h("p", { class: "muted small" }, "Certificates and the ACME account are stored in ", h("code", {}, s.state_dir), " (restart to change)."),
    h("h2", {}, "Logging and limits"),
    h("div", { class: "form-grid" }, h("label", {}, "Log level", level), h("label", { class: "check" }, access, "Access log (one line per request)"),
      num("connect_timeout_secs"), num("upstream_timeout_secs"), num("health_interval_secs")),
    h("h2", {}, "Management access"),
    h("div", { class: "form-grid" }, txt("ui_listen", "Loopback only. Empty disables the UI. Restart required."),
      txt("ui_domain", "Optional: serve this UI over HTTPS on a public name. Requires a UI password.", "admin.example.com")),
    h("p", { class: "muted small" }, s.ui_password_set ? "A UI password is set." : "No UI password is set (remote access stays disabled). Set one on the server: sudo edge ui password"),
    status,
    h("div", { class: "actions" }, h("button", { class: "primary" }, "Save settings")));
  const cfg = await api("GET", "/api/config");
  const ta = h("textarea", { spellcheck: "false" }, cfg.text);
  const cfgStatus = h("div");
  const audit = await api("GET", "/api/audit?limit=50");
  render(h("h1", {}, "Settings"), form,
    h("h2", {}, "Advanced: configuration file"),
    h("div", { class: "panel" },
      h("p", { class: "muted small" }, cfg.path, " — validated before saving; the previous version is kept in history."), ta, cfgStatus,
      h("div", { class: "actions" },
        h("button", { class: "primary", onclick: async (ev) => {
          try { await act(ev.target, () => api("PUT", "/api/config", { text: ta.value }), "Configuration saved and applied"); cfgStatus.replaceChildren(); }
          catch (e) { cfgStatus.replaceChildren(errorBox(e)); }
        } }, "Validate and save"))),
    h("h2", {}, "Configuration history"),
    cfg.history.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, cfg.history.slice(0, 15).map((x) => h("tr", {},
      h("td", { class: "mono" }, x.id), h("td", {}, new Date(x.saved_at * 1000).toLocaleString()),
      h("td", {}, h("button", { class: "link", onclick: (ev) => { if (confirm("Restore this configuration? The current one is saved to history first.")) act(ev.target, () => api("POST", "/api/config/rollback", { id: x.id }), "Configuration restored").then(() => route()); } }, "Restore")))))))
      : h("p", { class: "muted" }, "No previous versions yet."),
    h("h2", {}, "Audit trail"),
    audit.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, audit.slice().reverse().map((a) => h("tr", {},
      h("td", { class: "nowrap" }, new Date(a.ts * 1000).toLocaleString()), h("td", { class: "mono" }, a.actor), h("td", {}, `${a.action} ${a.target}`),
      h("td", {}, a.ok ? pill("ok") : [pill("failed"), h("div", { class: "small" }, a.detail)]))))))
      : h("p", { class: "muted" }, "No changes recorded yet."));
};
function labelFor(k) {
  return { http_port: "HTTP port", https_port: "HTTPS port", bind: "Bind address", max_connections: "Max connections", acme_email: "ACME email",
    renew_before_days: "Renew days before expiry", connect_timeout_secs: "Upstream connect timeout (s)", upstream_timeout_secs: "Upstream response timeout (s)",
    health_interval_secs: "Health check interval (s)", ui_listen: "UI listen address", ui_domain: "Remote UI domain" }[k] || k;
}

// ---------- system ----------
screens.system = async () => {
  const draw = async () => {
    const s = await api("GET", "/api/system");
    const st = s.status;
    const upd = h("div");
    const lu = s.last_upgrade;
    render(h("h1", {}, "System"),
      h("div", { class: "grid" },
        card("Version", s.version, `${s.commit} · ${s.os}/${s.arch}`),
        card("Uptime", dur(st.now - st.started_at), `pid ${st.pid}`),
        card("CPU", st.cpu_percent == null ? "—" : st.cpu_percent.toFixed(1) + "%", `${st.threads ?? "—"} threads`),
        card("Memory", bytes(st.rss_bytes), `${st.open_fds ?? "—"} open files · ${st.connections} connections`)),
      h("h2", {}, "Build and installation"),
      h("div", { class: "panel" }, h("dl", { class: "kv" },
        h("dt", {}, "Binary"), h("dd", { class: "mono" }, s.exe),
        h("dt", {}, "Release asset"), h("dd", { class: "mono" }, s.asset),
        h("dt", {}, "Release source"), h("dd", { class: "mono" }, s.release_url),
        h("dt", {}, "Listening"), h("dd", { class: "mono" }, `http ${st.listen_http} · https ${st.listen_https} · ui ${st.listen_ui || "off"}`),
        h("dt", {}, "Config"), h("dd", { class: "mono" }, st.config))),
      h("h2", {}, "Updates"),
      h("div", { class: "panel" },
        lu ? h("div", { class: lu.ok ? "notice ok" : "notice bad" }, `Last ${lu.action} (${new Date(lu.finished_at * 1000).toLocaleString()}): ${lu.message}`) : null,
        s.upgrade_pending ? h("div", { class: "notice" }, "An upgrade or rollback request is being processed.") : null,
        h("div", { class: "row" },
          h("button", { onclick: async (ev) => {
            try { const r = await act(ev.target, () => api("POST", "/api/system/check-update"));
              upd.replaceChildren(h("div", { class: r.update_available ? "notice" : "notice ok" }, r.update_available ? `edge ${r.latest} is available (installed ${r.current}).` : `edge ${r.current} is the latest release.`)); }
            catch (e) { upd.replaceChildren(errorBox(e)); }
          } }, "Check for updates"),
          h("button", { disabled: !s.upgrade_helper, onclick: (ev) => { if (confirm("Upgrade edge to the latest release? The binary is verified first and rolled back automatically if the new version fails to start.")) act(ev.target, () => api("POST", "/api/system/upgrade", {}), (r) => r.message).then(() => setTimeout(draw, 3000)); } }, "Upgrade"),
          s.previous_binary ? h("span", { class: "muted small" }, " Roll back from a shell: sudo edge rollback") : null),
        upd,
        !s.upgrade_helper ? h("p", { class: "muted small" }, "In-UI upgrades need the systemd helper installed by `edge install`. From a shell: sudo edge upgrade · sudo edge rollback") : null));
  };
  await draw();
  every(10000, draw);
};

// ---------- variables (optional Resolver integration) ----------
const qp = (o) => new URLSearchParams(o).toString();
// ---------- environment files ----------
// The files on disk are the source of truth: every view re-reads them, and a write names the
// revision it saw. Values stay hidden until asked for, one at a time.
screens.env = async (params) => {
  const name = params.get("file");
  if (!name) {
    const files = await api("GET", "/api/env");
    const stacks = [...new Set(files.map((f) => f.stack))].sort();
    render(h("div", {}, h("h1", {}, "Environment"),
      files.length ? null : h("p", { class: "muted" }, "No files listed. On the server run: sudo edge env discover"),
      stacks.map((stack) => h("div", { class: "panel" }, h("h2", {}, stack || "other"),
        h("table", {}, h("tbody", {}, files.filter((f) => f.stack === stack).map((f) => h("tr", {},
          h("td", {}, h("a", { href: `#/env?file=${f.name}` }, f.name), h("div", { class: "small muted mono" }, f.path)),
          h("td", {}, f.error ? h("span", { class: "pill bad" }, f.error) : `${f.keys.length} variables`, f.read_only ? " · read only" : ""),
          h("td", {}, f.modified ? "changed " + ago(f.modified) : "")))))))));
    return;
  }
  const url = `/api/env/${name}`;
  const f = await api("GET", url);
  if (f.error) { render(h("h1", {}, name), h("div", { class: "notice bad" }, f.error)); return; }
  // On a conflict the screen is reloaded, so the next attempt is against what is there now.
  const save = async (btn, fn, msg) => {
    try { await act(btn, fn, msg); } finally { await route(); }
  };
  const edit = (key) => {
    const k = h("input", { value: key || "", disabled: !!key, autocomplete: "off", placeholder: "NAME" });
    const v = h("input", { type: "password", autocomplete: "new-password" });
    const dlg = modal(key ? `Change ${key}` : "Add variable",
      h("label", {}, "Name", k), h("label", {}, "Value", v),
      h("div", { class: "actions" }, h("button", { class: "primary", type: "button", onclick: (ev) => {
        const target = k.value.trim();
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(target)) { toast("Names are letters, digits and _", true); return; }
        const value = v.value;
        dlg.close(); dlg.remove();
        save(ev.target, () => api("PUT", `${url}/keys/${target}`, { value, revision: f.revision }), "Saved. Apply to restart what reads this file.");
      } }, "Save")));
  };
  const row = (key) => {
    const shown = h("span", { class: "mono" }, "••••••••");
    const reveal = h("button", { class: "link", onclick: async (ev) => {
      if (ev.target.textContent === "Hide") { shown.textContent = "••••••••"; ev.target.textContent = "Reveal"; return; }
      const r = await act(ev.target, () => api("POST", `${url}/reveal`, { key }));
      shown.textContent = r.value;
      ev.target.textContent = "Hide";
    } }, "Reveal");
    return h("tr", {}, h("td", { class: "mono" }, key), h("td", {}, shown),
      h("td", {}, reveal, f.read_only ? null : [" ",
        h("button", { class: "link", onclick: () => edit(key) }, "Change"), " ",
        h("button", { class: "link", onclick: (ev) => { if (confirm(`Remove ${key} from ${name}?`)) save(ev.target, () => api("DELETE", `${url}/keys/${key}`, { revision: f.revision }), "Removed"); } }, "Remove")]));
  };
  render(h("div", {},
    h("div", { class: "spread" }, h("h1", {}, name), h("a", { href: "#/env" }, "All files")),
    h("p", { class: "small muted mono" }, f.path),
    h("div", { class: "panel" },
      h("table", {}, h("tbody", {}, f.keys.map(row))),
      h("div", { class: "actions" },
        f.read_only ? h("span", { class: "muted" }, "Read only") : h("button", { class: "primary", onclick: () => edit() }, "Add variable"),
        f.apply ? h("button", { onclick: async (ev) => {
          if (!confirm(`Run on the server?\n\n${f.apply}`)) return;
          const r = await act(ev.target, () => api("POST", `${url}/apply`, {}));
          modal(r.ok ? "Applied" : "Apply failed", h("pre", { class: "log" }, r.output || "(no output)"));
        } }, "Apply") : null)),
    f.history.length ? h("div", { class: "panel" }, h("h2", {}, "Earlier versions"),
      f.history.map((id) => h("div", {}, new Date(Number(id)).toISOString().replace("T", " ").slice(0, 19), " ",
        f.read_only ? null : h("button", { class: "link", onclick: (ev) => { if (confirm("Restore this version of the file?")) save(ev.target, () => api("POST", `${url}/restore`, { id, revision: f.revision }), "Restored"); } }, "Restore")))) : null));
};

function modal(title, ...body) {
  const dlg = h("dialog", {}, h("h1", {}, title), ...body,
    h("div", { class: "actions" }, h("button", { type: "button", onclick: () => { dlg.close(); dlg.remove(); } }, "Close")));
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}
function statusPill(st) {
  const map = { ok: "valid", missing: "failed", forbidden: "failed", revoked: "expired", invalid: "failed", unavailable: "pending", unset: "off", "no-mapping": "off" };
  return h("span", { class: "pill " + ({ valid: "ok", failed: "bad", expired: "bad", pending: "warn", off: "off" }[map[st] || "off"]) }, st);
}
screens.vars = async (params) => {
  const st = await api("GET", "/api/vars/status");
  if (!st.configured) return varsConnect();
  const health = h("div", { class: st.authenticated ? "notice ok" : "notice bad" },
    `Resolver ${st.url}: `, st.authenticated ? "connected" : (st.reachable ? "reachable, but Edge's key was refused" : "unreachable"),
    st.error ? h("div", { class: "small" }, st.error) : null, st.hint ? h("div", { class: "small" }, st.hint) : null,
    !st.authenticated ? h("div", { class: "small" }, "Variables operations are unavailable until this is fixed. Existing mappings in Resolver are unchanged; nothing is served from a cache.") : null);
  const tab = params.get("tab") || "apps";
  const tabs = h("div", { class: "row" }, [["apps", "Applications"], ["refs", "References"], ["grants", "Grants"]].map(([k, t]) =>
    h("a", { class: "link" + (k === tab ? " active-tab" : ""), href: `#/vars?tab=${k}` }, t)));
  const body = h("div");
  render(h("div", { class: "spread" }, h("h1", {}, "Variables"), tabs), health, body,
    h("p", { class: "muted small" }, "Values and secrets are never shown here. Resolver authorizes every operation with its own grants and records every revision."));
  if (!st.authenticated) return;
  if (tab === "refs") return varsRefs(body, params.get("prefix") || "", st.vars_prefix);
  if (tab === "grants") return varsGrants(body);
  return varsApps(body, st);
};

function varsConnect() {
  const url = h("input", { type: "url", required: true, placeholder: "http://127.0.0.1:21020" });
  const key = h("input", { type: "password", required: true, autocomplete: "off" });
  const envs = h("input", { value: "dev, staging, prod" });
  render(h("h1", {}, "Variables"), h("div", { class: "panel" },
    h("p", {}, h("strong", {}, "Resolver integration is not configured.")),
    h("p", {}, "Edge works fully without it: routing, HTTPS, static sites and management are unaffected. To use Variables, connect a Resolver below."),
    h("p", { class: "muted" }, "Resolver stores your variable values and secrets. Edge uses the admin key once to create its own key (read and write, never reveal), then discards it."),
    h("form", { onsubmit: async (ev) => {
      ev.preventDefault();
      const body = { url: url.value.trim(), admin_key: key.value.trim(), environments: envs.value.split(",").map((e) => e.trim()).filter(Boolean) };
      const r = await act(ev.submitter, () => api("POST", "/api/vars/connect", body), "Connected");
      if (r) { key.value = ""; screens.vars(new URLSearchParams()); }
    } },
      h("label", {}, "Resolver URL", url),
      h("label", {}, "Resolver admin key", key),
      h("label", {}, "Environments", envs),
      h("div", { class: "actions" }, h("button", { class: "primary" }, "Connect")))));
}

async function varsApps(body, st) {
  const v = await api("GET", "/api/vars");
  const envs = v.environments;
  const warn = Object.entries(v.environment_state || {}).filter(([, s]) => s.status !== "ok")
    .map(([e, s]) => h("div", { class: "notice" }, `${e}: ${s.status}`, s.error ? ` (${s.error})` : ""));
  const addBtn = h("button", { class: "primary", onclick: () => editVar(null, envs, () => varsApps(body, st)) }, "Add variable");
  const apps = v.applications.map((a) => h("div", {},
    h("div", { class: "spread" }, h("h2", {}, a.name),
      h("div", { class: "row" }, envs.map((e) => a.mappings[e] ? h("button", { class: "link", onclick: () => mappingHistory(a.name, e, () => varsApps(body, st)) }, `${e} history (r${a.mappings[e].revision})`) : null),
        h("button", { class: "link", onclick: () => testAccess(a.name, envs) }, "Test an app key"))),
    h("div", { class: "table-wrap" }, h("table", { class: "stack" },
      h("thead", {}, h("tr", {}, h("th", {}, "Variable"), envs.map((e) => h("th", {}, e)))),
      h("tbody", {}, a.variables.map((x) => h("tr", {},
        h("td", {}, h("strong", { class: "mono" }, x.name)),
        envs.map((e) => {
          const c = x.environments[e] || { status: "unset" };
          return h("td", { "data-label": e },
            c.ref ? h("div", { class: "mono small" }, c.ref) : null,
            statusPill(c.status), c.kind ? h("span", { class: "small muted" }, ` ${c.kind} r${c.revision}`) : null,
            c.error ? h("div", { class: "small muted" }, c.error) : null,
            h("div", {}, h("button", { class: "link", onclick: () => editVar({ app: a.name, name: x.name, env: e, ref: c.ref || "" }, envs, () => varsApps(body, st)) }, c.ref ? "Change" : "Set"),
              c.ref ? h("button", { class: "link danger", onclick: (ev) => { if (confirm(`Remove ${x.name} from ${a.name} in ${e}? The mapping keeps its history in Resolver.`)) act(ev.target, () => api("DELETE", `/api/vars/apps/${a.name}/${e}/${x.name}`), "Removed").then(() => varsApps(body, st)); } }, "Remove") : null));
        }))))))));
  body.replaceChildren(...warn, h("div", { class: "spread" }, h("p", { class: "muted" }, `Mappings live in Resolver at ref://<environment>/${st.vars_prefix}/<application>.`), addBtn),
    apps.length ? h("div", {}, apps) : h("div", { class: "panel" }, h("p", {}, "No application variables yet."), h("p", { class: "muted small" }, "CLI: edge vars set DATABASE_URL ref://prod/database/url --app myapp --env prod")));
}

function editVar(cur, envs, after) {
  const f = {
    app: h("input", { name: "app", value: cur ? cur.app : "", required: true, disabled: !!cur, placeholder: "storefront" }),
    name: h("input", { name: "name", value: cur ? cur.name : "", required: true, disabled: !!cur, placeholder: "DATABASE_URL" }),
    env: h("select", { name: "env", disabled: !!cur }, envs.map((e) => h("option", { value: e, selected: cur && cur.env === e }, e))),
    ref: h("input", { name: "ref", value: cur ? cur.ref : "", required: true, placeholder: "ref://prod/database/url" }),
  };
  const status = h("div");
  const dlg = h("dialog", {}, h("form", { onsubmit: async (ev) => {
    ev.preventDefault();
    try {
      const r = await api("PUT", `/api/vars/apps/${f.app.value}/${f.env.value}/${f.name.value}`, { ref: f.ref.value.trim() });
      toast(`${f.name.value} set (mapping revision ${r.revision})`); dlg.close(); dlg.remove(); after();
    } catch (e) { status.replaceChildren(errorBox(e)); }
  } },
    h("h1", {}, cur ? `${cur.name} in ${cur.env}` : "Add variable"),
    h("div", { class: "form-grid" }, h("label", {}, "Application", f.app), h("label", {}, "Environment", f.env)),
    h("label", {}, "Variable name", f.name, h("div", { class: "help" }, "The name the application reads, e.g. DATABASE_URL.")),
    h("label", {}, "Resolver reference", f.ref, h("div", { class: "help" }, "Only a ref:// reference. The value or secret stays in Resolver; Resolver rejects anything else.")),
    status,
    h("div", { class: "actions" }, h("button", { class: "primary" }, "Save"), h("button", { type: "button", onclick: () => { dlg.close(); dlg.remove(); } }, "Cancel"))));
  document.body.append(dlg); dlg.showModal();
}

async function mappingHistory(app, env, after) {
  const v = await api("GET", `/api/vars/apps/${app}/${env}/history`);
  const dlg = modal(`${app} in ${env}: mapping history`,
    h("p", { class: "mono small" }, v.mapping),
    h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, v.entries.slice().reverse().map((e) => h("tr", {},
      h("td", {}, `r${e.revision}`), h("td", { class: "small" }, e.at, h("div", { class: "muted" }, e.reason || ""), h("div", { class: "muted mono" }, e.actor || "")),
      h("td", { class: "small mono" }, Object.entries(e.variables).map(([k, r]) => h("div", {}, `${k} = ${r || "(not a reference)"}`))),
      h("td", {}, h("button", { class: "link", onclick: (ev) => { if (confirm(`Roll ${app}/${env} back to revision ${e.revision}? Resolver records this as a new revision.`)) act(ev.target, () => api("POST", "/api/vars/ref/rollback", { ref: v.mapping, revision: e.revision }), "Rolled back").then(() => { dlg.close(); dlg.remove(); after(); }); } }, "Roll back to this"))))))));
}

function testAccess(app, envs) {
  const env = h("select", {}, envs.map((e) => h("option", { value: e }, e)));
  const key = h("input", { type: "password", autocomplete: "off", placeholder: "the application's Resolver API key" });
  const out = h("div");
  modal(`Test ${app}'s access`,
    h("p", { class: "small muted" }, "Checks which mapped references this key may read, as Resolver decides. The key is used once and not stored. Reveal permission cannot be tested without revealing, so it is not."),
    h("div", { class: "form-grid" }, h("label", {}, "Environment", env), h("label", {}, "Application key", key)),
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: async (ev) => {
      try {
        const r = await act(ev.target, () => api("POST", `/api/vars/apps/${app}/${env.value}/test`, { api_key: key.value }));
        key.value = "";
        out.replaceChildren(h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, r.results.map((x) => h("tr", {}, h("td", { class: "mono" }, x.name), h("td", { class: "mono small" }, x.ref), h("td", {}, statusPill(x.read))))))));
      } catch (e) { out.replaceChildren(errorBox(e)); }
    } }, "Test")), out);
}

async function varsRefs(body, prefix, varsPrefix) {
  const isMapping = (ref) => ref.split("/")[3] === varsPrefix && ref.split("/").length === 5;
  const filter = h("input", { value: prefix, placeholder: "ref://prod/" });
  const v = await api("GET", "/api/vars/refs" + (prefix ? "?" + qp({ prefix }) : ""));
  body.replaceChildren(
    h("form", { class: "row", onsubmit: (ev) => { ev.preventDefault(); location.hash = "#/vars?" + qp({ tab: "refs", prefix: filter.value }); } }, filter, h("button", {}, "Filter")),
    h("div", { class: "table-wrap" }, h("table", { class: "stack" },
      h("thead", {}, h("tr", {}, ["Reference", "Kind", "Revision", "State", "Updated", ""].map((t) => h("th", {}, t)))),
      h("tbody", {}, v.refs.map((r) => h("tr", {},
        h("td", { class: "mono" }, r.ref), h("td", { "data-label": "Kind" }, r.kind), h("td", { "data-label": "Revision" }, `r${r.revision}`),
        h("td", { "data-label": "State" }, statusPill(r.state === "active" ? "ok" : r.state)), h("td", { class: "small", "data-label": "Updated" }, r.updated_at),
        h("td", { class: "nowrap" },
          h("button", { class: "link", onclick: () => refHistory(r.ref, () => varsRefs(body, prefix, varsPrefix)) }, "History"),
          isMapping(r.ref) ? h("span", { class: "small muted" }, " variables mapping")
            : r.kind === "secret" ? h("button", { class: "link", onclick: () => rotate(r.ref, () => varsRefs(body, prefix, varsPrefix)) }, "Rotate")
            : ["value", "endpoint"].includes(r.kind) ? h("button", { class: "link", onclick: () => setTarget(r.ref, r.kind, () => varsRefs(body, prefix, varsPrefix)) }, "Set target") : null))))),
      v.refs.length ? null : h("p", { class: "muted" }, "No references visible to Edge's key with this prefix.")));
}

async function refHistory(ref, after) {
  const v = await api("GET", "/api/vars/ref/history?" + qp({ ref }));
  const dlg = modal(`History: ${ref}`, h("p", { class: "small muted" }, "Values are not shown. Rolling back makes Resolver create a new revision equal to the chosen one."),
    h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, v.entries.slice().reverse().map((e) => h("tr", {},
      h("td", {}, `r${e.revision}`), h("td", {}, e.action), h("td", { class: "small" }, e.at, h("div", { class: "muted" }, e.reason || ""), h("div", { class: "muted mono" }, e.actor || "")),
      h("td", {}, h("button", { class: "link", onclick: (ev) => { if (confirm(`Roll ${ref} back to revision ${e.revision}?`)) act(ev.target, () => api("POST", "/api/vars/ref/rollback", { ref, revision: e.revision }), "Rolled back").then(() => { dlg.close(); dlg.remove(); after(); }); } }, "Roll back to this"))))))));
}

function rotate(ref, after) {
  const secret = h("input", { type: "password", autocomplete: "new-password" });
  const out = h("div");
  modal(`Rotate ${ref}`, h("p", { class: "small muted" }, "The new secret goes straight to Resolver's vault. Edge does not store, log or return it."),
    h("label", {}, "New secret", secret), out,
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: async (ev) => {
      try { const r = await act(ev.target, () => api("POST", "/api/vars/ref/secret", { ref, secret: secret.value })); secret.value = ""; out.replaceChildren(h("div", { class: "notice ok" }, `Stored as revision ${r.revision}.`)); after(); }
      catch (e) { secret.value = ""; out.replaceChildren(errorBox(e)); }
    } }, "Rotate secret")));
}

function setTarget(ref, kind, after) {
  const val = h("input", { autocomplete: "off", placeholder: kind === "endpoint" ? '{"url":"https://api.example.com"}' : "new value (text or JSON)" });
  const out = h("div");
  modal(`Set target: ${ref}`, h("p", { class: "small muted" }, "The current value is not shown. Resolver validates the new one against the reference's kind and schema."),
    h("label", {}, "New target", val), out,
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: async (ev) => {
      let value = val.value; try { value = JSON.parse(val.value); } catch (e) { /* plain text */ }
      try { const r = await act(ev.target, () => api("POST", "/api/vars/ref/target", { ref, kind, value })); val.value = ""; out.replaceChildren(h("div", { class: "notice ok" }, `Revision ${r.revision}.`)); after(); }
      catch (e) { out.replaceChildren(errorBox(e)); }
    } }, "Save")));
}

async function varsGrants(body) {
  try {
    const v = await api("GET", "/api/vars/grants");
    body.replaceChildren(h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Subject", "Actions", "Pattern", "Created"].map((t) => h("th", {}, t)))),
      h("tbody", {}, v.grants.map((g) => h("tr", {}, h("td", { class: "mono small" }, g.subject), h("td", {}, g.actions.join(", ")), h("td", { class: "mono" }, g.pattern), h("td", { class: "small" }, g.created_at)))))),
      h("p", { class: "muted small" }, "Grants are managed in Resolver (resolver grant / ungrant). They decide what every application and environment may read."));
  } catch (e) { body.replaceChildren(errorBox(e)); }
}

// ---------- boot ----------
$("#logout").addEventListener("click", async () => {
  try { await api("POST", "/api/logout"); } catch (e) { /* ignore */ }
  csrf = null; location.hash = "#/login";
});
window.addEventListener("hashchange", route);
route();
