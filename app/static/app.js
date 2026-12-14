const appState = {
  page: "overview",
  tenant: "",
  role: "viewer",
  user: null,
  csrfToken: "",
  dashboard: null,
  alerts: [],
  alertPage: 1,
  alertPageSize: 10,
  alertSortBy: "created_at",
  alertSortDir: "desc",
  incidents: [],
  selectedIncidentId: null,
  confirmCallback: null,
};

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtTime(iso) {
  if (!iso) return "-";
  return String(iso).replace("T", " ").slice(0, 19);
}

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 3000);
}

function showAuthGate(errText = "") {
  appState.user = null;
  appState.csrfToken = "";
  appState.role = "viewer";
  document.getElementById("auth-user-label").textContent = "Not Signed In";
  document.getElementById("auth-role-badge").textContent = "GUEST";
  document.getElementById("auth-error").textContent = errText;
  document.getElementById("auth-gate").classList.add("open");
}

async function api(path, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (appState.csrfToken && ["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    headers["X-CSRF-Token"] = appState.csrfToken;
  }
  const res = await fetch(path, { ...opts, method, headers, credentials: "same-origin" });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    showAuthGate("Session expired or authentication required.");
    throw new Error("Authentication required");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "API request failed");
  }
  return res.json();
}

function sevBadge(sev) {
  const s = (sev || "info").toLowerCase();
  return `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
}

function stPill(st) {
  const s = (st || "new").toLowerCase();
  return `<span class="st-pill st-${esc(s)}">${esc(s.replace(/_/g, " "))}</span>`;
}

function applyRolePermissions() {
  const r = appState.user?.role || "viewer";
  const canAnalyst = ["admin", "security_engineer", "soc_analyst"].includes(r);
  const canEngineer = ["admin", "security_engineer"].includes(r);
  document.querySelectorAll(".role-write").forEach((el) => {
    el.disabled = !canAnalyst;
    if (!canAnalyst) el.title = "Viewer role cannot execute mutations";
    else el.removeAttribute("title");
  });
  document.querySelectorAll(".role-engineer").forEach((el) => {
    el.disabled = !canEngineer;
    if (!canEngineer) el.title = "Admin or Security Engineer role required";
    else el.removeAttribute("title");
  });
}

function openConfirm(title, body, onConfirm) {
  if (!["admin", "security_engineer", "soc_analyst"].includes(appState.user?.role || "viewer")) {
    return toast("Read-Only Viewer role cannot approve or run actions.");
  }
  document.getElementById("confirm-title").textContent = title;
  document.getElementById("confirm-body").textContent = body;
  appState.confirmCallback = onConfirm;
  document.getElementById("confirm-modal-backdrop").classList.add("open");
}

document.getElementById("btn-confirm-cancel").addEventListener("click", () => {
  document.getElementById("confirm-modal-backdrop").classList.remove("open");
  appState.confirmCallback = null;
});
document.getElementById("btn-confirm-ok").addEventListener("click", async () => {
  document.getElementById("confirm-modal-backdrop").classList.remove("open");
  const cb = appState.confirmCallback;
  appState.confirmCallback = null;
  if (cb) await cb();
});

// --- NAVIGATION & SHELL ---
window.navigateTo = function (page) {
  appState.page = page;
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.page === page));
  document.querySelectorAll(".page-panel").forEach((p) => p.classList.toggle("active", p.id === `page-${page}`));

  if (page === "overview") loadOverview();
  if (page === "alerts") loadAlertsPage();
  if (page === "incidents") loadIncidentsPage();
  if (page === "investigation") loadInvestigationPage();
  if (page === "intel") loadIntelPage();
  if (page === "rules") loadRulesPage();
  if (page === "mitre") loadMitrePage();
  if (page === "playbooks") loadPlaybooksPage();
  if (page === "assets") loadAssetsPage();
  if (page === "integrations") loadIntegrationsPage();
  if (page === "reports") loadReportsPage();
  if (page === "settings") loadSettingsPage();
};

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => navigateTo(btn.dataset.page));
});

document.getElementById("btn-collapse-sidebar").addEventListener("click", () => {
  document.getElementById("app-shell").classList.toggle("sidebar-collapsed");
});

document.getElementById("btn-shortcut-settings").addEventListener("click", () => navigateTo("settings"));

document.getElementById("env-select").addEventListener("change", (e) => {
  appState.tenant = e.target.value;
  appState.selectedIncidentId = null;
  navigateTo(appState.page);
});

document.getElementById("timerange-select").addEventListener("change", (e) => {
  document.getElementById("ov-timerange-label").textContent = e.target.options[e.target.selectedIndex].text;
});

document.getElementById("btn-open-mitre-from-ov").addEventListener("click", () => navigateTo("mitre"));
document.getElementById("btn-assets-connect").addEventListener("click", () => navigateTo("integrations"));
document.getElementById("btn-assets-refresh").addEventListener("click", () => loadAssetsPage());

// Notification Center
document.getElementById("btn-notifs").addEventListener("click", () => {
  const pop = document.getElementById("notif-popover");
  pop.classList.toggle("open");
  const d = appState.dashboard;
  if (!d) return;
  const items = (d.recent_alerts || []).slice(0, 6);
  pop.innerHTML = `<div style="font-weight:700;margin-bottom:8px;">SOC Notification Center</div>` +
    (items.length
      ? items.map((a) => `<div style="border-bottom:1px solid var(--border);padding:6px 0;">
          <div style="display:flex;justify-content:space-between;">${sevBadge(a.severity)}<span class="mono muted">${esc(a.id)}</span></div>
          <div style="margin-top:3px;font-size:12px;">${esc(a.title)}</div>
        </div>`).join("")
      : `<div class="muted">No recent notifications.</div>`);
});

// --- 1. OVERVIEW DASHBOARD ---
function renderAlertsLineChart(series) {
  const host = document.getElementById("chart-alerts-line");
  if (!series || !series.length) {
    host.innerHTML = `<div class="muted" style="padding:28px 0;">No alerts in selected window.</div>`;
    return;
  }
  const w = 560, h = 165, px = 28, py = 16, cw = w - px * 2, ch = h - py * 2;
  const step = cw / Math.max(1, series.length - 1);
  const pts = series.map((s, i) => {
    const x = series.length === 1 ? px + cw / 2 : px + i * step;
    const y = py + ch - (s.risk_score / 100) * ch;
    return { x, y, s };
  });
  const line = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const dots = pts
    .map((p) => {
      const c = p.s.severity === "critical" ? "#EF4444" : p.s.severity === "high" ? "#F97316" : p.s.severity === "medium" ? "#F59E0B" : "#3B82F6";
      return `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.5" fill="${c}"><title>${esc(p.s.id)}: Risk ${p.s.risk_score} (${esc(p.s.title)})</title></circle>`;
    })
    .join("");
  host.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:165px;display:block;">
    <line x1="${px}" y1="${py}" x2="${w - px}" y2="${py}" stroke="#263445" stroke-dasharray="3 3"/>
    <line x1="${px}" y1="${py + ch / 2}" x2="${w - px}" y2="${py + ch / 2}" stroke="#263445" stroke-dasharray="3 3"/>
    <line x1="${px}" y1="${py + ch}" x2="${w - px}" y2="${py + ch}" stroke="#263445"/>
    ${pts.length > 1 ? `<polyline fill="none" stroke="#3B82F6" stroke-width="2" points="${line}"/>` : ""}
    ${dots}
  </svg>`;
}

function renderSeverityDonut(sev, total) {
  const host = document.getElementById("chart-sev-donut");
  const leg = document.getElementById("chart-sev-legend");
  const t = Math.max(1, total);
  const items = [
    { label: "Critical", val: sev.critical || 0, color: "#EF4444" },
    { label: "High", val: sev.high || 0, color: "#F97316" },
    { label: "Medium", val: sev.medium || 0, color: "#F59E0B" },
    { label: "Low", val: (sev.low || 0) + (sev.info || 0), color: "#22C55E" },
  ];
  const r = 42, circ = 2 * Math.PI * r;
  let off = 0;
  const arcs = items
    .filter((i) => i.val > 0)
    .map((i) => {
      const len = (i.val / t) * circ;
      const res = `<circle cx="56" cy="56" r="${r}" fill="transparent" stroke="${i.color}" stroke-width="11" stroke-dasharray="${len.toFixed(1)} ${(circ - len).toFixed(1)}" stroke-dashoffset="${(-off).toFixed(1)}" transform="rotate(-90 56 56)"/>`;
      off += len;
      return res;
    })
    .join("");
  host.innerHTML = `<svg viewBox="0 0 112 112" style="width:112px;height:112px;display:block;margin:auto;">
    <circle cx="56" cy="56" r="${r}" fill="transparent" stroke="#263445" stroke-width="11"/>
    ${arcs}
    <text x="56" y="54" text-anchor="middle" fill="#F8FAFC" font-size="18" font-weight="700">${total}</text>
    <text x="56" y="68" text-anchor="middle" fill="#94A3B8" font-size="9">ALERTS</text>
  </svg>`;
  document.getElementById("ov-sev-total").textContent = `${total} total`;
  leg.innerHTML = items
    .map(
      (i) => `<div style="display:flex;justify-content:space-between;align-items:center;padding:4px 0;border-bottom:1px solid var(--border);font-size:12px;">
        <span style="display:inline-flex;align-items:center;gap:6px;"><span style="width:8px;height:8px;border-radius:2px;background:${i.color};"></span>${i.label}</span>
        <span class="mono">${i.val}</span>
      </div>`
    )
    .join("");
}

async function loadOverview() {
  const q = appState.tenant ? `?tenant_id=${encodeURIComponent(appState.tenant)}` : "";
  const [dash, mitre, ints] = await Promise.all([
    api(`/api/dashboard${q}`),
    api("/api/mitre/techniques"),
    api("/api/integrations/status"),
  ]);
  appState.dashboard = dash;
  appState.incidents = dash.incidents || [];
  if (!appState.selectedIncidentId && appState.incidents.length) appState.selectedIncidentId = appState.incidents[0].id;

  const k = dash.kpis;
  document.getElementById("nav-cnt-alerts").textContent = k.total_alerts;
  document.getElementById("nav-cnt-inc").textContent = k.open_incidents;
  const epCount = k.endpoint_agents_count ?? 0;
  document.getElementById("demo-data-badge").textContent =
    epCount > 0 || dash.splunk?.mode === "live"
      ? `Live Telemetry (${epCount} Endpoint${epCount === 1 ? "" : "s"})`
      : "Awaiting Endpoint Telemetry";

  const cards = [
    { label: "Total Security Alerts", val: k.total_alerts, delta: "+12% vs 24h", color: "var(--accent)" },
    { label: "Critical Incidents", val: k.critical_incidents ?? 0, delta: "Immediate SLA", color: "var(--critical)" },
    { label: "High-Severity Incidents", val: k.high_incidents ?? 0, delta: "Tier-2 Review", color: "var(--high)" },
    { label: "Open Investigations", val: k.open_incidents, delta: `${k.contained_incidents} contained`, color: "var(--warning)" },
    { label: "Detected Anomalies", val: k.ml_anomalies ?? 0, delta: `ML Avg ${k.avg_ml_score ?? 0}`, color: "var(--accent)" },
    { label: "Mean Time to Respond", val: `${k.mttr_minutes ?? 14}m`, delta: `MTTD ${k.mttd_minutes ?? 3}m`, color: "var(--success)" },
  ];
  document.getElementById("ov-kpi-grid").innerHTML = cards
    .map(
      (c) => `<div class="kpi-card">
        <div class="kpi-head"><span>${c.label}</span><span style="width:7px;height:7px;border-radius:50%;background:${c.color};"></span></div>
        <div class="kpi-val" style="color:${c.color};">${c.val}</div>
        <div class="kpi-meta"><span>${c.delta}</span></div>
      </div>`
    )
    .join("");

  renderAlertsLineChart(dash.timeline_series || []);
  renderSeverityDonut(dash.severity_breakdown || {}, k.total_alerts);

  document.getElementById("ov-timeline").innerHTML = (dash.recent_alerts || []).slice(0, 8)
    .map(
      (a) => `<div class="timeline-item">
        <div style="display:flex;justify-content:space-between;gap:6px;">
          <strong style="font-size:12px;">${esc(a.title)}</strong>${sevBadge(a.severity)}
        </div>
        <div class="muted mono">${esc(a.id)} · ${esc(a.source)} · ${fmtTime(a.created_at)}</div>
      </div>`
    )
    .join("") || `<div class="muted">No events recorded.</div>`;

  // Top Alert Sources & Hosts
  const hostCounts = {};
  (dash.recent_alerts || []).forEach((a) => {
    const key = a.hostname || a.src_ip || a.source;
    hostCounts[key] = (hostCounts[key] || 0) + 1;
  });
  const topHosts = Object.entries(hostCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  document.getElementById("ov-top-sources").innerHTML = topHosts.length
    ? topHosts
        .map(
          ([name, cnt]) => `<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);">
            <span class="mono">${esc(name)}</span><span class="badge sev-info">${cnt} alerts</span>
          </div>`
        )
        .join("")
    : `<div class="muted">No sources yet.</div>`;

  // System Health (F)
  document.getElementById("ov-system-health").innerHTML = ints
    .filter((i) => ["splunk-enterprise", "openai-gemini-api", "mitre-attack", "threat-feeds"].includes(i.id))
    .map(
      (i) => `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border);">
        <span>${esc(i.name)}</span>${stPill(i.status)}
      </div>`
    )
    .join("") +
    `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;">
      <span>ML Anomaly Engine (IsolationForest)</span>${stPill("active")}
    </div>`;

  // MITRE Overview (E)
  document.getElementById("ov-mitre-summary").innerHTML = mitre
    .slice(0, 5)
    .map(
      (col) => `<div class="mitre-col">
        <div class="mitre-tactic">${esc(col.tactic)}</div>
        ${col.techniques
          .map(
            (t) => `<div class="mitre-cell ${t.alert_count > 0 ? "hit-" + esc(t.max_severity) : ""}">
              <span class="mono" style="font-weight:700;">${esc(t.id)}</span> · ${esc(t.name)} <span class="muted">(${t.alert_count})</span>
            </div>`
          )
          .join("")}
      </div>`
    )
    .join("");
  applyRolePermissions();
}

document.getElementById("btn-pull-splunk-top").addEventListener("click", async () => {
  const res = await api("/api/splunk/pull", {
    method: "POST",
    body: JSON.stringify({ limit: 10, tenant_id: appState.tenant || "acme-corp" }),
  });
  toast(`Pulled ${res.events_ingested} Splunk alerts (${res.mode})`);
  await loadOverview();
});

document.getElementById("btn-pull-sentinel-top").addEventListener("click", async () => {
  const res = await api("/api/sentinel/pull", {
    method: "POST",
    body: JSON.stringify({ limit: 10, tenant_id: appState.tenant || "acme-corp" }),
  });
  toast(`Pulled ${res.events_ingested} Microsoft Sentinel events (${res.mode})`);
  await loadOverview();
});

document.getElementById("btn-run-all-scenarios").addEventListener("click", async () => {
  const scns = await api("/api/scenarios");
  for (const s of scns) {
    await api("/api/scenarios/run", {
      method: "POST",
      body: JSON.stringify({ scenario_id: s.id, tenant_id: appState.tenant || "acme-corp" }),
    });
  }
  toast("Simulated all 4 enterprise attack scenarios.");
  await loadOverview();
});

document.getElementById("btn-reset-demo").addEventListener("click", () => {
  openConfirm("Purge Simulated Data", "Remove all simulated scenario/lab endpoints and alerts while keeping manually configured endpoints and their real logs?", async () => {
    const res = await api("/api/system/purge-simulated", { method: "POST" });
    appState.selectedIncidentId = null;
    toast(`Removed ${res.alerts_removed} simulated alerts & kept ${res.manual_agents_kept} manual endpoint(s).`);
    await loadOverview();
  });
});

// --- 2. SECURITY ALERTS ---
async function loadAlertsPage() {
  const params = new URLSearchParams();
  if (appState.tenant) params.set("tenant_id", appState.tenant);
  const sev = document.getElementById("al-sev").value;
  const st = document.getElementById("al-status").value;
  const src = document.getElementById("al-source").value.trim();
  const q = document.getElementById("al-search").value.trim();
  if (sev) params.set("severity", sev);
  if (st) params.set("status", st);
  if (src) params.set("source", src);
  if (q) params.set("search", q);
  params.set("sort_by", appState.alertSortBy);
  params.set("sort_dir", appState.alertSortDir);

  appState.alerts = await api(`/api/alerts?${params.toString()}`);
  renderAlertsTable();
}

function renderAlertsTable() {
  const total = appState.alerts.length;
  const start = (appState.alertPage - 1) * appState.alertPageSize;
  const slice = appState.alerts.slice(start, start + appState.alertPageSize);
  document.getElementById("al-page-info").textContent = `Showing ${total ? start + 1 : 0}-${Math.min(start + appState.alertPageSize, total)} of ${total} alerts`;

  document.getElementById("alerts-table-body").innerHTML = slice.length
    ? slice
        .map(
          (a) => `<tr class="clickable" data-act="open-alert" data-id="${esc(a.id)}">
            <td class="mono">${esc(a.id)}</td>
            <td class="mono muted">${fmtTime(a.created_at)}</td>
            <td>${sevBadge(a.severity)}</td>
            <td><strong>${esc(a.title)}</strong></td>
            <td class="mono">${esc(a.src_ip || "-")}</td>
            <td class="mono">${esc(a.dst_ip || "-")}</td>
            <td class="mono">${esc(a.hostname || "-")}</td>
            <td>${esc(a.rule_name || "-")}</td>
            <td>${stPill(a.status)}</td>
            <td class="muted">${esc(a.assigned_analyst || "Unassigned")}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="10" class="muted">No alerts match current filters.</td></tr>`;
}

["al-search", "al-source"].forEach((id) => document.getElementById(id).addEventListener("input", () => { appState.alertPage = 1; loadAlertsPage(); }));
["al-sev", "al-status"].forEach((id) => document.getElementById(id).addEventListener("change", () => { appState.alertPage = 1; loadAlertsPage(); }));
document.getElementById("al-prev").addEventListener("click", () => { if (appState.alertPage > 1) { appState.alertPage--; renderAlertsTable(); } });
document.getElementById("al-next").addEventListener("click", () => {
  if (appState.alertPage * appState.alertPageSize < appState.alerts.length) { appState.alertPage++; renderAlertsTable(); }
});
document.querySelectorAll("#page-alerts th[data-sort]").forEach((th) => {
  th.addEventListener("click", () => {
    const col = th.dataset.sort;
    if (appState.alertSortBy === col) appState.alertSortDir = appState.alertSortDir === "desc" ? "asc" : "desc";
    else { appState.alertSortBy = col; appState.alertSortDir = "desc"; }
    loadAlertsPage();
  });
});

window.openAlertDrawer = function (alertId) {
  const a = appState.alerts.find((x) => x.id === alertId);
  if (!a) return;
  const drawer = document.getElementById("alert-drawer");
  drawer.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
      <div><span class="mono muted">${esc(a.id)}</span><h2 style="margin:2px 0 0;font-size:16px;">${esc(a.title)}</h2></div>
      <button class="btn btn-sm" data-act="close-drawer" type="button">Close</button>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
      ${sevBadge(a.severity)} ${stPill(a.status)}
      <span class="badge sev-info">Risk ${a.risk_score}/100</span>
      <span class="badge sev-info">ML Anomaly ${a.ml_anomaly_score}/100</span>
    </div>
    <div class="card" style="margin-bottom:10px;">
      <div class="card-title">AI Triage Explanation</div>
      <p style="margin:6px 0 0;font-size:12.5px;">${esc(a.ai_triage_summary)}</p>
    </div>
    <div class="card" style="margin-bottom:10px;">
      <div class="card-title">Normalized Details &amp; MITRE ATT&amp;CK</div>
      <div class="muted" style="margin-top:4px;">Rule: ${esc(a.rule_name)} · Techniques: <span class="mono">${esc((a.mitre_techniques || []).join(", ") || "N/A")}</span></div>
      <div style="display:flex;gap:6px;margin-top:10px;flex-wrap:wrap;">
        <button class="btn btn-sm role-write" data-act="upd-alert" data-id="${esc(a.id)}" data-status="investigating" data-analyst="assign" type="button">Assign to Me &amp; Investigate</button>
        <button class="btn btn-success btn-sm role-write" data-act="upd-alert" data-id="${esc(a.id)}" data-status="resolved" type="button">Resolve</button>
        <button class="btn btn-sm role-write" data-act="upd-alert" data-id="${esc(a.id)}" data-status="false_positive" type="button">Mark False Positive</button>
      </div>
    </div>
    <div class="card">
      <div class="card-title">Raw Log Evidence (Untrusted Input)</div>
      <pre class="code-block" style="margin-top:6px;">${esc(JSON.stringify(a.raw_log, null, 2))}</pre>
    </div>
  `;
  document.getElementById("alert-drawer-backdrop").classList.add("open");
  applyRolePermissions();
};

window.updateAlert = async function (alertId, status, analyst) {
  await api(`/api/alerts/${alertId}`, {
    method: "PATCH",
    body: JSON.stringify({ status, assigned_analyst: analyst }),
  });
  toast(`Alert ${alertId} updated (${status})`);
  document.getElementById("alert-drawer-backdrop").classList.remove("open");
  await loadAlertsPage();
};

// --- 3. INCIDENTS ---
async function loadIncidentsPage() {
  const st = document.getElementById("inc-status-filter").value;
  const params = new URLSearchParams();
  if (appState.tenant) params.set("tenant_id", appState.tenant);
  if (st) params.set("status", st);
  const incs = await api(`/api/incidents?${params.toString()}`);
  appState.incidents = incs;
  if (!appState.selectedIncidentId && incs.length) appState.selectedIncidentId = incs[0].id;

  document.getElementById("incidents-table-body").innerHTML = incs.length
    ? incs
        .map((i) => {
          const assets = (i.entities?.hosts || []).concat(i.entities?.users || []).slice(0, 2).join(", ") || "-";
          return `<tr class="clickable" data-act="sel-inc" data-id="${esc(i.id)}">
            <td class="mono">${esc(i.id)}</td>
            <td><strong>${esc(i.title)}</strong></td>
            <td>${sevBadge(i.severity)}</td>
            <td class="mono">${i.risk_score}/100</td>
            <td class="mono muted">${esc(assets)}</td>
            <td>${esc(i.owner || "Tier-3 SOC Lead")}</td>
            <td class="mono muted">${fmtTime(i.created_at)}</td>
            <td>${stPill(i.status)}</td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="8" class="muted">No incidents found.</td></tr>`;

  if (appState.selectedIncidentId) await renderIncidentDetailCard(appState.selectedIncidentId);
}

document.getElementById("inc-status-filter").addEventListener("change", loadIncidentsPage);

window.selectIncidentDetail = function (incId) {
  appState.selectedIncidentId = incId;
  renderIncidentDetailCard(incId);
};

async function renderIncidentDetailCard(incId) {
  const host = document.getElementById("incident-detail-panel");
  const d = await api(`/api/incidents/${incId}`);
  const inc = d.incident;
  const brief = inc.ai_brief || {};
  host.innerHTML = `
    <div class="card-head">
      <div><span class="mono muted">${esc(inc.id)}</span> <h2 class="card-title" style="display:inline;margin-left:6px;">${esc(inc.title)}</h2></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <select class="ctl-select role-write" id="inc-lifecycle-sel" data-act="inc-status" data-id="${esc(inc.id)}">
          ${["new", "investigating", "containment_pending", "contained", "resolved", "closed"]
            .map((s) => `<option value="${s}" ${inc.status === s ? "selected" : ""}>${s.replace(/_/g, " ").toUpperCase()}</option>`)
            .join("")}
        </select>
        <button class="btn btn-primary btn-sm" data-act="open-ai" data-id="${esc(inc.id)}" type="button">Open in AI Workspace</button>
      </div>
    </div>
    <p style="margin:0 0 10px;">${esc(brief.executive_summary || "")}</p>
    <div class="grid-2" style="margin-bottom:0;">
      <div>
        <div class="card-title" style="margin-bottom:6px;">Event Timeline (${d.alerts.length} alerts)</div>
        ${d.alerts.map((a) => `<div class="timeline-item"><strong>${esc(a.title)}</strong><div class="muted mono">${esc(a.id)} · ${esc(a.source)}</div></div>`).join("")}
      </div>
      <div>
        <div class="card-title" style="margin-bottom:6px;">Analyst Notes &amp; Evidence</div>
        <div style="display:flex;gap:6px;margin-bottom:8px;">
          <input id="inc-note-input" placeholder="Add investigation note..." />
          <button class="btn btn-sm role-write" data-act="add-note" data-id="${esc(inc.id)}" type="button">Add Note</button>
        </div>
        <pre class="code-block">${esc(JSON.stringify(inc.entities, null, 2))}</pre>
      </div>
    </div>
  `;
  applyRolePermissions();
}

window.changeIncidentStatus = async function (incId, status) {
  await api(`/api/incidents/${incId}`, { method: "PATCH", body: JSON.stringify({ status }) });
  toast(`Incident ${incId} -> ${status}`);
  await loadIncidentsPage();
};

window.addIncidentNote = async function (incId) {
  const inp = document.getElementById("inc-note-input");
  const note = inp.value.trim();
  if (!note) return;
  await api(`/api/incidents/${incId}`, { method: "PATCH", body: JSON.stringify({ analyst_note: note }) });
  inp.value = "";
  toast("Analyst note recorded.");
  await renderIncidentDetailCard(incId);
};

// --- 4. AI INVESTIGATION WORKSPACE ---
async function loadInvestigationPage() {
  const q = appState.tenant ? `?tenant_id=${encodeURIComponent(appState.tenant)}` : "";
  const incs = await api(`/api/incidents${q}`);
  appState.incidents = incs;
  const sel = document.getElementById("ai-inc-select");
  if (!incs.length) {
    sel.innerHTML = `<option value="">No active incidents</option>`;
    return;
  }
  if (!appState.selectedIncidentId || !incs.some((i) => i.id === appState.selectedIncidentId)) {
    appState.selectedIncidentId = incs[0].id;
  }
  sel.innerHTML = incs
    .map((i) => `<option value="${esc(i.id)}" ${i.id === appState.selectedIncidentId ? "selected" : ""}>${esc(i.id)} — ${esc(i.title)}</option>`)
    .join("");
  await renderAIWorkspace(appState.selectedIncidentId);
}

document.getElementById("ai-inc-select").addEventListener("change", (e) => {
  appState.selectedIncidentId = e.target.value;
  if (appState.selectedIncidentId) renderAIWorkspace(appState.selectedIncidentId);
});

async function renderAIWorkspace(incId) {
  const d = await api(`/api/incidents/${incId}`);
  const inc = d.incident;
  const brief = inc.ai_brief || {};
  document.getElementById("ai-provider-label").textContent = brief.generated_by || "";

  document.getElementById("ai-left-panel").innerHTML = `
    <div style="margin-bottom:8px;">${sevBadge(inc.severity)} ${stPill(inc.status)}</div>
    <div style="font-weight:600;margin-bottom:8px;">${esc(inc.title)}</div>
    <div class="muted" style="margin-bottom:6px;">Related Alerts (${d.alerts.length})</div>
    ${d.alerts.map((a) => `<div style="border-bottom:1px solid var(--border);padding:5px 0;font-size:12px;"><span class="mono">${esc(a.id)}</span> · ${esc(a.title)}</div>`).join("")}
    <div class="muted" style="margin:10px 0 4px;">Affected Assets &amp; Identities</div>
    <pre class="code-block">${esc(JSON.stringify(inc.entities, null, 2))}</pre>
  `;

  const obs = brief.verified_observations || brief.observed_facts || [];
  const con = brief.analytical_conclusions || [];
  const hyp = brief.unverified_hypotheses || (brief.root_cause_hypothesis ? [brief.root_cause_hypothesis] : []);
  const cites = brief.rag_citations || [];

  document.getElementById("ai-findings-panel").innerHTML = `
    <div style="margin-bottom:10px;">
      <div style="font-weight:700;color:var(--success);font-size:12px;">1. VERIFIED OBSERVATIONS (Evidence Cited)</div>
      <ul style="margin:4px 0;padding-left:18px;">${obs.map((o) => `<li class="mono" style="font-size:11.5px;">${esc(o)}</li>`).join("") || "<li>None</li>"}</ul>
    </div>
    <div style="margin-bottom:10px;">
      <div style="font-weight:700;color:var(--accent);font-size:12px;">2. ANALYTICAL CONCLUSIONS</div>
      <ul style="margin:4px 0;padding-left:18px;">${con.map((c) => `<li>${esc(c)}</li>`).join("") || `<li>${esc(brief.executive_summary || "")}</li>`}</ul>
    </div>
    <div style="margin-bottom:10px;">
      <div style="font-weight:700;color:var(--warning);font-size:12px;">3. UNVERIFIED HYPOTHESES (Requires Verification)</div>
      <ul style="margin:4px 0;padding-left:18px;">${hyp.map((h) => `<li>${esc(h)}</li>`).join("")}</ul>
    </div>
    <div>
      <div style="font-weight:700;font-size:12px;margin-bottom:4px;">MITRE Techniques &amp; RAG Splunk Citations</div>
      <div class="mono" style="margin-bottom:6px;">${esc((inc.mitre_chain || []).join(", ") || "None")}</div>
      ${cites.map((c) => `<div style="border-top:1px solid var(--border);padding:6px 0;"><strong>${esc(c.doc_id)}: ${esc(c.title)}</strong><div class="code-block" style="margin-top:4px;">${esc(c.spl_query)}</div></div>`).join("")}
    </div>
  `;

  const checklist = brief.checklist || [];
  const pb = (d.recommended_playbooks || [])[0];
  document.getElementById("ai-right-panel").innerHTML = `
    <div style="display:flex;justify-content:space-between;margin-bottom:6px;"><span>Risk Score</span><strong class="mono">${inc.risk_score}/100</strong></div>
    <div style="display:flex;justify-content:space-between;margin-bottom:12px;"><span>AI Confidence</span><strong class="mono">${brief.confidence_score || 82}%</strong></div>
    <div style="font-weight:700;font-size:12px;margin-bottom:6px;">Recommended Actions</div>
    <ul style="margin:0 0 12px;padding-left:18px;font-size:12px;">${(brief.recommended_actions || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
    <div style="font-weight:700;font-size:12px;margin-bottom:6px;">Investigation Checklist</div>
    ${checklist.map((c) => `<div style="font-size:12px;padding:3px 0;">${c.done ? "☑" : "☐"} ${esc(c.step)}</div>`).join("")}
    ${pb ? `<button class="btn btn-danger btn-sm role-write" style="width:100%;margin-top:12px;" data-act="approve-pb" data-pbid="${esc(pb.id)}" data-incid="${esc(inc.id)}" data-pbname="${esc(pb.name)}" type="button">Approve &amp; Run ${esc(pb.id)}</button>` : ""}
  `;
  applyRolePermissions();
}

document.querySelectorAll(".ai-act-btn").forEach((b) => {
  b.addEventListener("click", async () => {
    if (!appState.selectedIncidentId) return;
    await api(`/api/investigate/${appState.selectedIncidentId}`, {
      method: "POST",
      body: JSON.stringify({ incident_id: appState.selectedIncidentId, action: b.dataset.action }),
    });
    toast(`AI action '${b.dataset.action}' completed.`);
    await renderAIWorkspace(appState.selectedIncidentId);
  });
});

document.getElementById("btn-ai-export-report").addEventListener("click", async () => {
  if (!appState.selectedIncidentId) return;
  const rpt = await api(`/api/incidents/${appState.selectedIncidentId}/export`);
  const blob = new Blob([JSON.stringify(rpt, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${appState.selectedIncidentId}-investigation-report.json`;
  a.click();
  toast("Incident report exported.");
});

async function sendAIChat() {
  const inp = document.getElementById("ai-chat-input");
  const q = inp.value.trim();
  if (!q) return;
  inp.value = "";
  const box = document.getElementById("ai-chat-box");
  box.innerHTML += `<div class="chat-msg chat-user">${esc(q)}</div>`;
  const res = await api("/api/ai/chat", { method: "POST", body: JSON.stringify({ incident_id: appState.selectedIncidentId, question: q }) });
  box.innerHTML += `<div class="chat-msg chat-ai"><div class="muted mono">${esc(res.provider)}</div>${esc(res.answer)}</div>`;
  box.scrollTop = box.scrollHeight;
}
document.getElementById("btn-ai-chat-send").addEventListener("click", sendAIChat);
document.getElementById("ai-chat-input").addEventListener("keydown", (e) => { if (e.key === "Enter") sendAIChat(); });

document.getElementById("btn-agent-hunt").addEventListener("click", async () => {
  const panel = document.getElementById("agent-hunt-panel");
  panel.style.display = "block";
  panel.innerHTML = `<div class="muted">Cybersecurity Agent running read-only log correlation, anomaly detection &amp; AI prompt-injection audit...</div>`;
  const h = await api("/api/agent/hunt", { method: "POST" });
  const badgeCls = h.verdict === "CLEAN" ? "sev-low" : h.verdict === "ANOMALOUS_ACTIVITY" ? "sev-high" : "sev-critical";
  panel.innerHTML = `
    <div class="card-head">
      <div><strong>Autonomous Cyber Agent Hunt</strong> <span class="badge ${badgeCls}">${esc(h.verdict)}</span></div>
      <span class="mono muted">${esc(h.run_id)} · Mode: ${esc(h.ai_security_audit?.agent_mode || "READ_ONLY_SANDBOXED")}</span>
    </div>
    <p style="margin:0 0 8px;">${esc(h.summary)}</p>
    <div class="grid-2" style="margin-bottom:0;">
      <div>
        <div class="card-title" style="margin-bottom:4px;">Correlated Chains &amp; Anomalies</div>
        ${(h.correlated_chains || []).slice(0, 4).map((c) => `<div style="font-size:12px;padding:3px 0;border-bottom:1px solid var(--border);"><span class="mono">${esc(c.pivot_type)}:${esc(c.pivot_value)}</span> · ${c.alert_count} alerts · Risk ${c.peak_risk}/100</div>`).join("") || `<div class="muted">No multi-alert threat chains.</div>`}
      </div>
      <div>
        <div class="card-title" style="margin-bottom:4px;">AI Security &amp; RAG Recommendations</div>
        <ul style="margin:0;padding-left:18px;font-size:12px;">${(h.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      </div>
    </div>
  `;
  toast(`Agent hunt completed (${h.verdict})`);
});

// --- 5. THREAT INTEL (VIRUSTOTAL, URLSCAN, HISTORY, FILE INTEGRITY) ---
function renderDeepIntelDossier(d) {
  const vt = d.virustotal || {};
  const usHist = d.urlscan_history || {};
  const usAct = d.urlscan_active || null;
  const hist = d.history || {};
  const ai = d.ai_assessment || {};
  const vulns = (ai.vulnerabilities_detected || []);
  const sig = vt.integrity_signature || {};
  const stats = vt.stats || {};

  const vtHtml = vt.configured
    ? `<div style="font-size:12px;line-height:1.5;">
        <div><strong>Mode:</strong> ${esc(vt.mode)} · <strong>Verdict:</strong> ${sevBadge(vt.verdict === "malicious" ? "critical" : vt.verdict === "suspicious" ? "medium" : "info")}</div>
        ${vt.stats ? `<div class="mono" style="margin-top:4px;">Engines: malicious=${stats.malicious || 0}, suspicious=${stats.suspicious || 0}, harmless=${stats.harmless || 0}, undetected=${stats.undetected || 0}</div>` : ""}
        ${vt.as_owner ? `<div><strong>ASN / Network:</strong> ${esc(vt.as_owner)} (${esc(vt.asn || "")}) · ${esc(vt.country || "")}</div>` : ""}
        ${vt.meaningful_name ? `<div><strong>File:</strong> ${esc(vt.meaningful_name)} (${esc(vt.type_description || "")})</div>` : ""}
        ${sig.verified ? `<div><strong>File Signature / Integrity:</strong> <span class="mono">${esc(sig.verified)}</span> ${sig.signers ? "· " + esc(sig.signers) : ""}</div>` : ""}
        ${(vt.passive_dns_history || []).length ? `<div style="margin-top:6px;"><strong>Passive DNS History:</strong><ul>${vt.passive_dns_history.map((r) => `<li class="mono">${esc(r.host_name || r.ip_address || "")}</li>`).join("")}</ul></div>` : ""}
        ${(vt.communicating_malware_history || []).length ? `<div style="margin-top:6px;"><strong>Historical Communicating Malware:</strong><ul>${vt.communicating_malware_history.map((f) => `<li class="mono">${esc(f.sha256.slice(0, 18))}... (${esc(f.name || "sample")}, mal=${f.malicious})</li>`).join("")}</ul></div>` : ""}
        ${vt.vt_link ? `<div style="margin-top:6px;"><a class="btn btn-sm" href="${esc(vt.vt_link)}" target="_blank" rel="noopener noreferrer">Open VirusTotal Report</a></div>` : ""}
        ${vt.error ? `<div class="muted" style="color:var(--warning);">${esc(vt.error)}</div>` : ""}
      </div>`
    : `<div class="muted">${esc(vt.note || "VirusTotal API key not configured.")}</div>`;

  const usScans = usHist.recent_scans || [];
  const usHtml = `<div style="font-size:12px;line-height:1.5;">
      ${usAct ? `<div style="padding:8px;border:1px solid var(--border);border-radius:6px;margin-bottom:8px;">
        <strong>Active URLscan Result:</strong> ${esc(usAct.status || "submitted")} ${usAct.verdict ? "· " + sevBadge(usAct.verdict === "malicious" ? "critical" : usAct.verdict === "suspicious" ? "medium" : "info") : ""}
        ${(usAct.web_security_findings || []).length ? `<div style="margin-top:4px;"><strong>Web Header Vulnerabilities:</strong> ${esc(usAct.web_security_findings.join("; "))}</div>` : ""}
        ${usAct.report_url ? `<div style="margin-top:6px;display:flex;gap:6px;"><a class="btn btn-sm" href="${esc(usAct.report_url)}" target="_blank" rel="noopener noreferrer">Open Report</a>${usAct.screenshot_url ? `<a class="btn btn-sm" href="${esc(usAct.screenshot_url)}" target="_blank" rel="noopener noreferrer">View Screenshot</a>` : ""}</div>` : ""}
      </div>` : ""}
      <div><strong>Historical URLscan Captures (${usScans.length}):</strong></div>
      ${usScans.length ? `<ul>${usScans.map((s) => `<li><span class="mono">${fmtTime(s.time)}</span> · ${esc(s.url || s.domain)} (score=${s.score}, TLS=${esc(s.tls_issuer || "N/A")}) ${s.report_url ? `<a href="${esc(s.report_url)}" target="_blank" rel="noopener noreferrer">[Report]</a>` : ""}</li>`).join("")}</ul>` : `<div class="muted">${esc(usHist.error || "No prior URLscan captures matched this indicator.")}</div>`}
    </div>`;

  const timeline = hist.investigation_timeline || [];
  const alerts = hist.internal_alerts || [];
  const histHtml = `<div style="font-size:12px;">
      <div><strong>Internal Alert Hits:</strong> ${alerts.length} · <strong>Recorded Lookups:</strong> ${timeline.length}</div>
      ${alerts.length ? `<ul style="margin-top:4px;">${alerts.slice(0, 5).map((a) => `<li><span class="mono">${esc(a.id)}</span> · ${sevBadge(a.severity)} ${esc(a.title)} (${fmtTime(a.created_at)})</li>`).join("")}</ul>` : ""}
      ${timeline.length ? `<ul style="margin-top:4px;">${timeline.slice(0, 5).map((h) => `<li><span class="mono">${fmtTime(h.observed_at)}</span> [${esc(h.source_provider)}] ${esc(h.verdict)} (${h.risk_score}/100) — ${esc(h.summary)}</li>`).join("")}</ul>` : ""}
    </div>`;

  return `
    <div style="border:1px solid var(--border);border-radius:8px;padding:12px;background:var(--panel-alt, rgba(255,255,255,0.02));">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <div><strong>Unified Verdict:</strong> ${sevBadge(d.verdict === "malicious" ? "critical" : d.verdict === "suspicious" ? "high" : "info")} <span class="mono">Risk ${d.risk_score}/100 · Type: ${esc(d.indicator_type)}</span></div>
        ${vulns.length ? `<span class="badge sev-high">Vulns: ${esc(vulns.slice(0, 4).join(", "))}</span>` : `<span class="badge sev-info">No CVEs Detected</span>`}
      </div>
      <div style="margin-bottom:10px;font-size:13px;">${esc(ai.summary || "")}</div>
      <div class="grid-3">
        <div class="card"><div class="card-head"><h3 class="card-title">VirusTotal v3 &amp; Integrity</h3></div>${vtHtml}</div>
        <div class="card"><div class="card-head"><h3 class="card-title">URLscan.io Captures &amp; Headers</h3></div>${usHtml}</div>
        <div class="card"><div class="card-head"><h3 class="card-title">Indicator History Timeline</h3></div>${histHtml}</div>
      </div>
    </div>
  `;
}

async function loadIntelPage() {
  const q = document.getElementById("ti-search").value.trim();
  const qTenant = appState.tenant ? `?tenant_id=${encodeURIComponent(appState.tenant)}` : "";
  const [iocs, baselines] = await Promise.all([
    api(`/api/threat-intelligence?search=${encodeURIComponent(q)}`),
    api(`/api/intel/file-integrity${qTenant}`),
  ]);
  document.getElementById("ti-table-body").innerHTML = iocs
    .map(
      (i) => `<tr>
        <td class="mono">${esc(i.indicator)}</td><td>${esc(i.ioc_type)}</td><td>${sevBadge(i.threat_level)}</td>
        <td class="mono">${i.confidence}%</td><td>${esc(i.source_feed)}</td>
        <td class="mono muted">${fmtTime(i.first_seen)}</td><td class="mono muted">${fmtTime(i.last_seen)}</td>
        <td class="mono">${esc((i.mitre_techniques || []).join(", "))}</td>
      </tr>`
    )
    .join("");
  document.getElementById("fim-table-body").innerHTML = baselines.length
    ? baselines
        .map(
          (b) => `<tr>
            <td class="mono"><strong>${esc(b.file_path_or_name)}</strong></td>
            <td class="mono" style="font-size:11px;">${esc(b.expected_sha256.slice(0, 20))}...</td>
            <td class="mono" style="font-size:11px;">${esc((b.last_checked_sha256 || "").slice(0, 20))}...</td>
            <td>${stPill(b.integrity_state)}</td>
            <td>${esc(b.signer_subject || "N/A")}</td>
            <td class="mono muted">${fmtTime(b.updated_at)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No file integrity baselines registered yet. Select a file above to compute SHA-256 and register or verify.</td></tr>`;
}

document.getElementById("btn-intel-deep").addEventListener("click", async () => {
  const ind = document.getElementById("intel-deep-input").value.trim();
  if (!ind) return toast("Enter an IP, file hash, domain, URL, or CVE to investigate.");
  const outEl = document.getElementById("intel-deep-out");
  outEl.innerHTML = `<div class="muted">Querying VirusTotal, URLscan.io, local IOCs, and historical alert timeline...</div>`;
  try {
    const res = await api("/api/intel/investigate", {
      method: "POST",
      body: JSON.stringify({
        indicator: ind,
        submit_active_urlscan: document.getElementById("intel-active-urlscan").checked,
        tenant_id: appState.tenant || "acme-corp",
      }),
    });
    outEl.innerHTML = renderDeepIntelDossier(res);
  } catch (e) {
    outEl.innerHTML = `<div style="color:var(--danger);">${esc(e.message)}</div>`;
  }
});

document.getElementById("fim-file-picker").addEventListener("change", async (ev) => {
  const file = ev.target.files && ev.target.files[0];
  if (!file) return;
  document.getElementById("fim-file-name").value = file.name;
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  document.getElementById("fim-sha256").value = hex;
  toast(`Computed local SHA-256 for ${file.name}`);
});

async function runFimAction(registerBaseline) {
  const fileName = document.getElementById("fim-file-name").value.trim();
  const sha256 = document.getElementById("fim-sha256").value.trim();
  const expected = document.getElementById("fim-expected-sha256").value.trim();
  if (!fileName || !sha256) return toast("Provide a file name and SHA-256/MD5 hash (or select a file).");
  const r = await api("/api/intel/file-integrity", {
    method: "POST",
    body: JSON.stringify({
      file_name: fileName,
      sha256,
      expected_sha256: expected,
      register_baseline: registerBaseline,
      tenant_id: appState.tenant || "acme-corp",
    }),
  });
  const vt = r.virustotal || {};
  document.getElementById("fim-out").innerHTML = `<div style="padding:8px;border:1px solid var(--border);border-radius:6px;font-size:12px;">
    <strong>Integrity Status:</strong> ${esc(r.integrity_status)} · <strong>VT Verdict:</strong> ${esc(vt.verdict || "unconfigured")}
    ${vt.integrity_signature ? `<div>Signer: ${esc(vt.integrity_signature.verified || "")} (${esc(vt.integrity_signature.signers || "none")})</div>` : ""}
    ${r.tamper_alert ? `<div style="color:var(--danger);">Tamper Alert Raised: ${esc(r.tamper_alert.alert_id)}</div>` : ""}
  </div>`;
  toast(`File Integrity: ${r.integrity_status}`);
  loadIntelPage();
}
document.getElementById("btn-fim-verify").addEventListener("click", () => runFimAction(false));
document.getElementById("btn-fim-baseline").addEventListener("click", () => runFimAction(true));

document.getElementById("ti-search").addEventListener("input", loadIntelPage);
document.getElementById("btn-ti-enrich").addEventListener("click", async () => {
  const q = document.getElementById("ti-enrich-input").value.trim();
  if (!q) return;
  const r = await api("/api/iocs/enrich", { method: "POST", body: JSON.stringify({ query: q }) });
  document.getElementById("ti-enrich-out").innerHTML = `<pre class="code-block">${esc(JSON.stringify(r.results, null, 2))}</pre>`;
});
document.getElementById("btn-ti-add").addEventListener("click", async () => {
  const ind = document.getElementById("ti-new-ind").value.trim();
  if (!ind) return;
  await api("/api/iocs", {
    method: "POST",
    body: JSON.stringify({
      indicator: ind,
      ioc_type: document.getElementById("ti-new-type").value,
      threat_level: document.getElementById("ti-new-sev").value,
      description: document.getElementById("ti-new-desc").value.trim(),
    }),
  });
  document.getElementById("ti-new-ind").value = "";
  toast(`Added IOC ${ind}`);
  loadIntelPage();
});

// --- 6. DETECTION RULES ---
async function loadRulesPage() {
  const rules = await api("/api/detection-rules");
  document.getElementById("rules-table-body").innerHTML = rules
    .map(
      (r) => `<tr>
        <td class="mono">${esc(r.id)}</td><td><strong>${esc(r.name)}</strong><div class="muted">${esc(r.description)}</div></td>
        <td>${esc(r.category)}</td><td>${sevBadge(r.severity)}</td>
        <td class="mono">${esc((r.mitre_techniques || []).join(", "))}</td>
        <td class="mono">${r.hit_count}</td>
        <td><code class="mono" style="font-size:11px;">${esc(r.spl_query)}</code></td>
        <td><button class="btn btn-sm role-engineer" data-act="toggle-rule" data-id="${esc(r.id)}" data-enabled="${!r.enabled}" type="button">${r.enabled ? "Enabled" : "Disabled"}</button></td>
      </tr>`
    )
    .join("");
  applyRolePermissions();
}
window.toggleRule = async function (id, enabled) {
  await api(`/api/detection-rules/${id}`, { method: "PATCH", body: JSON.stringify({ enabled }) });
  toast(`Rule ${id} ${enabled ? "enabled" : "disabled"}`);
  loadRulesPage();
};

// --- 7. MITRE ATT&CK ---
async function loadMitrePage() {
  const mitre = await api("/api/mitre/techniques");
  document.getElementById("mitre-full-matrix").innerHTML = mitre
    .map(
      (col) => `<div class="mitre-col">
        <div class="mitre-tactic">${esc(col.tactic)}</div>
        ${col.techniques
          .map(
            (t) => `<div class="mitre-cell ${t.alert_count > 0 ? "hit-" + esc(t.max_severity) : ""}">
              <div style="display:flex;justify-content:space-between;"><strong class="mono">${esc(t.id)}</strong><span class="mono">${t.alert_count}</span></div>
              <div style="margin-top:2px;">${esc(t.name)}</div>
            </div>`
          )
          .join("")}
      </div>`
    )
    .join("");
}

// --- 8. RESPONSE PLAYBOOKS ---
window.requestPlaybookApproval = function (pbId, incId, pbName) {
  openConfirm(
    `Human Approval Required: ${pbName}`,
    `You are about to execute high-impact containment playbook ${pbId} against incident ${incId || "standalone"}. Confirm authorization?`,
    async () => {
      if (incId) {
        await api(`/api/playbooks/${pbId}/approve`, {
          method: "POST",
          body: JSON.stringify({ incident_id: incId, approved_by: "Tier-3 SOC Lead", note: "Approved via UI modal" }),
        });
      } else {
        await api("/api/playbooks/run", { method: "POST", body: JSON.stringify({ playbook_id: pbId, mode: "simulate_live" }) });
      }
      toast(`Approved & executed ${pbId}`);
      if (appState.page === "playbooks") loadPlaybooksPage();
      if (appState.page === "investigation" && incId) renderAIWorkspace(incId);
    }
  );
};

async function loadPlaybooksPage() {
  const [data, incs] = await Promise.all([api("/api/playbooks"), api("/api/incidents")]);
  const sel = document.getElementById("pb-target-inc");
  sel.innerHTML = incs.length
    ? incs.map((i) => `<option value="${esc(i.id)}">${esc(i.id)} — ${esc(i.title)}</option>`).join("")
    : `<option value="">Standalone Simulation</option>`;

  document.getElementById("pb-cards-grid").innerHTML = data.playbooks
    .map(
      (pb) => `<div class="card">
        <div style="display:flex;justify-content:space-between;"><span class="badge sev-info">${esc(pb.trigger_category)}</span><span class="mono muted">${esc(pb.id)}</span></div>
        <h3 style="margin:6px 0 4px;font-size:14px;">${esc(pb.name)}</h3>
        <div class="muted" style="margin-bottom:8px;">${esc(pb.description)}</div>
        <ol style="margin:0 0 10px;padding-left:18px;font-size:12px;">${pb.steps.map((s) => `<li>${esc(s.action)}</li>`).join("")}</ol>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-sm" data-act="dry-pb" data-id="${esc(pb.id)}" type="button">Dry-Run</button>
          <button class="btn btn-danger btn-sm role-write" data-act="approve-pb" data-pbid="${esc(pb.id)}" data-pbname="${esc(pb.name)}" type="button">Approve &amp; Execute</button>
        </div>
      </div>`
    )
    .join("");

  document.getElementById("pb-history-list").innerHTML = data.runs.length
    ? data.runs.map((r) => `<div style="border-bottom:1px solid var(--border);padding:8px 0;">
        <div style="display:flex;justify-content:space-between;"><strong>${esc(r.playbook_name)}</strong>${stPill(r.mode === "simulate_live" ? "contained" : "investigating")}</div>
        <div class="muted mono">${esc(r.id)} · Target=${esc(r.incident_id || "standalone")} · ${fmtTime(r.executed_at)}</div>
      </div>`).join("")
    : `<div class="muted">No playbook executions recorded yet.</div>`;
  applyRolePermissions();
}

window.dryRunPlaybook = async function (pbId) {
  const incId = document.getElementById("pb-target-inc").value || null;
  await api("/api/playbooks/run", { method: "POST", body: JSON.stringify({ playbook_id: pbId, incident_id: incId, mode: "dry_run" }) });
  toast(`Dry-run completed for ${pbId}`);
  loadPlaybooksPage();
};

// --- 9. ASSETS & ENDPOINTS ---
async function loadAssetsPage() {
  const [assets, agents] = await Promise.all([api("/api/assets"), api("/api/collectors/agents")]);
  document.getElementById("assets-agents-body").innerHTML = agents.length
    ? agents
        .map(
          (ag) => `<tr>
            <td class="mono">${esc(ag.agent_id)}</td>
            <td class="mono"><strong>${esc(ag.hostname)}</strong></td>
            <td>${esc(ag.os_type)}</td>
            <td class="mono">${esc(ag.ip_address)}</td>
            <td class="mono">${ag.events_received}</td>
            <td>${stPill(ag.status)}</td>
            <td class="mono muted">${fmtTime(ag.last_seen)}</td>
            <td>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-sm" data-act="view-dev" data-host="${esc(ag.hostname)}" type="button">View Logs</button>
                ${
                  ag.status === "isolated"
                    ? `<button class="btn btn-success btn-sm role-write" data-act="dev-act" data-id="${esc(ag.agent_id)}" data-op="release" data-host="${esc(ag.hostname)}" type="button">Release</button>`
                    : `<button class="btn btn-danger btn-sm role-write" data-act="dev-act" data-id="${esc(ag.agent_id)}" data-op="isolate" data-host="${esc(ag.hostname)}" type="button">Isolate</button>`
                }
                <button class="btn btn-sm role-engineer" data-act="dev-rm" data-id="${esc(ag.agent_id)}" data-host="${esc(ag.hostname)}" type="button">Remove</button>
              </div>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="muted">No endpoint devices enrolled yet. Click "Connect New Endpoint" to stream Windows/Linux logs.</td></tr>`;

  document.getElementById("assets-table-body").innerHTML = assets.length
    ? assets
        .map(
          (a) => `<tr>
            <td class="mono"><strong>${esc(a.display_name)}</strong></td>
            <td>${esc(a.entity_type)}</td>
            <td>${stPill(a.status)}</td>
            <td class="mono">${a.alert_count}</td>
            <td class="mono">${a.peak_risk}/100</td>
            <td class="mono muted">${fmtTime(a.updated_at)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No tracked assets yet.</td></tr>`;
  applyRolePermissions();
}

window.viewDeviceLogs = async function (hostname) {
  const logs = await api(`/api/alerts?search=${encodeURIComponent(hostname)}`);
  const drawer = document.getElementById("alert-drawer");
  drawer.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
      <div><span class="mono muted">DEVICE LOG STREAM</span><h2 style="margin:2px 0 0;font-size:16px;">${esc(hostname)} (${logs.length} events)</h2></div>
      <button class="btn btn-sm" data-act="close-drawer" type="button">Close</button>
    </div>
    ${
      logs.length
        ? logs
            .map(
              (l) => `<div class="card" style="margin-bottom:8px;">
                <div style="display:flex;justify-content:space-between;gap:6px;">
                  <strong>${esc(l.title)}</strong>${sevBadge(l.severity)}
                </div>
                <div class="muted mono" style="margin:4px 0;">${esc(l.id)} · ${esc(l.source)} · Risk ${l.risk_score} · ML ${l.ml_anomaly_score} · ${fmtTime(l.created_at)}</div>
                <pre class="code-block">${esc(JSON.stringify(l.raw_log, null, 2))}</pre>
              </div>`
            )
            .join("")
        : `<div class="muted">No events found for ${esc(hostname)}.</div>`
    }
  `;
  document.getElementById("alert-drawer-backdrop").classList.add("open");
};

window.deviceAction = function (agentId, action, hostname) {
  const verb = action === "isolate" ? "Isolate Endpoint Device" : "Release Device Isolation";
  openConfirm(verb, `Confirm ${action.toUpperCase()} for device ${hostname} (${agentId})?`, async () => {
    await api(`/api/collectors/agents/${agentId}/action`, {
      method: "POST",
      body: JSON.stringify({ action, approved_by: "Tier-3 SOC Lead" }),
    });
    toast(`Device ${hostname} -> ${action === "isolate" ? "ISOLATED" : "ONLINE"}`);
    await loadAssetsPage();
  });
};

window.deviceRemove = function (agentId, hostname) {
  openConfirm("Remove Endpoint Device", `Unenroll ${hostname} (${agentId}) from SentinelAI?`, async () => {
    await api(`/api/collectors/agents/${agentId}`, { method: "DELETE" });
    toast(`Removed endpoint ${hostname}`);
    await loadAssetsPage();
    await loadOverview();
  });
};

document.getElementById("btn-purge-assets-sim").addEventListener("click", () => {
  openConfirm("Purge Simulated Endpoints", "Remove all simulated endpoints and lab assets while preserving manually configured endpoints?", async () => {
    const res = await api("/api/system/purge-simulated", { method: "POST" });
    toast(`Purged ${res.entities_removed} simulated asset(s); kept ${res.manual_agents_kept} manual endpoint(s).`);
    await loadAssetsPage();
    await loadOverview();
  });
});

const LLM_DEFAULTS = {
  local_fallback: { model: "aegis-analyst-deterministic-v1", endpoint: "" },
  openai: { model: "gpt-4o-mini", endpoint: "https://api.openai.com/v1/chat/completions" },
  gemini: { model: "gemini-2.5-flash", endpoint: "https://generativelanguage.googleapis.com/v1beta" },
  ollama: { model: "llama3.1:8b", endpoint: "http://localhost:11434/api/chat" },
};

function bindLlmProviderDefaults(selectId, modelId, endpointId) {
  document.getElementById(selectId).addEventListener("change", () => {
    const def = LLM_DEFAULTS[document.getElementById(selectId).value];
    if (def) {
      document.getElementById(modelId).value = def.model;
      document.getElementById(endpointId).value = def.endpoint;
    }
  });
}

// --- 10. INTEGRATIONS ---
async function loadIntegrationsPage() {
  const [ints, sp, ms, agents, llm, tiCfg] = await Promise.all([
    api("/api/integrations/status"),
    api("/api/splunk/config"),
    api("/api/sentinel/config"),
    api("/api/collectors/agents"),
    api("/api/settings/llm"),
    api("/api/intel/providers"),
  ]);
  document.getElementById("integrations-grid").innerHTML = ints
    .map(
      (i) => `<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>${esc(i.name)}</strong>${stPill(i.status)}
        </div>
        <div class="muted" style="margin:6px 0;">${esc(i.details)}</div>
        <div class="mono muted" style="font-size:11px;">Category: ${esc(i.category)} · Sync: ${fmtTime(i.last_sync)}</div>
      </div>`
    )
    .join("");

  const origin = window.location.origin;
  const mobileUrl = `${origin}/mobile`;
  document.getElementById("int-endpoint-url").textContent = `${origin}/api/collectors/endpoint`;
  document.getElementById("int-splunk-webhook").textContent = `${origin}/api/collectors/splunk`;
  document.getElementById("int-sentinel-webhook").textContent = `${origin}/api/collectors/sentinel`;
  document.getElementById("int-win-cmd").textContent = `.\\windows_endpoint_collector.ps1 -EndpointUrl "${origin}" -TenantId "${appState.tenant || "acme-corp"}" -Loop -IntervalSeconds 30`;
  document.getElementById("int-lin-cmd").textContent = `python3 linux_endpoint_collector.py --url "${origin}" --tenant "${appState.tenant || "acme-corp"}" --watch --interval 30`;
  document.getElementById("int-mobile-url").textContent = mobileUrl;
  document.getElementById("btn-open-mobile-url").href = mobileUrl;
  document.getElementById("int-mob-cmd").textContent = `python3 mobile_endpoint_collector.py --url "${origin}" --tenant "${appState.tenant || "acme-corp"}" --watch`;

  document.getElementById("int-agents-body").innerHTML = agents.length
    ? agents
        .map(
          (a) => `<tr>
            <td class="mono">${esc(a.agent_id)}</td>
            <td class="mono"><strong>${esc(a.hostname)}</strong></td>
            <td>${esc(a.os_type)}</td>
            <td class="mono">${esc(a.ip_address)}</td>
            <td class="mono">${a.events_received}</td>
            <td>${stPill(a.status)}</td>
            <td class="mono muted">${fmtTime(a.last_seen)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="muted">No endpoint agents have reported yet. Download and run the Windows or Linux collector above to stream real host logs.</td></tr>`;

  document.getElementById("int-sp-mode").value = sp.mode;
  document.getElementById("int-sp-url").value = sp.base_url;
  document.getElementById("int-sp-index").value = sp.default_index;
  document.getElementById("int-sp-spl").value = sp.spl_query;

  document.getElementById("int-ms-mode").value = ms.mode;
  document.getElementById("int-ms-tenant").value = ms.azure_tenant_id || "";
  document.getElementById("int-ms-client").value = ms.client_id || "";
  document.getElementById("int-ms-workspace").value = ms.workspace_id || "";
  document.getElementById("int-ms-kql").value = ms.kql_query || "SecurityAlert | union SecurityEvent | take 20";

  document.getElementById("int-llm-provider").value = llm.provider;
  document.getElementById("int-llm-model").value = llm.model || "";
  document.getElementById("int-llm-endpoint").value = llm.endpoint_url || "";
  document.getElementById("int-llm-active-label").textContent = llm.has_api_key
    ? `Key stored (${llm.api_key_preview})`
    : `Mode: ${llm.provider}`;
  document.getElementById("int-ti-status-label").textContent = `VT: ${tiCfg.has_virustotal_key ? tiCfg.virustotal_key_preview : "unset"} · URLscan: ${tiCfg.has_urlscan_key ? tiCfg.urlscan_key_preview : "public"}`;
  applyRolePermissions();
}

bindLlmProviderDefaults("int-llm-provider", "int-llm-model", "int-llm-endpoint");
bindLlmProviderDefaults("set-llm-provider", "set-llm-model", "set-llm-endpoint");

document.getElementById("btn-copy-mobile-url").addEventListener("click", async () => {
  const url = document.getElementById("int-mobile-url").textContent;
  try {
    await navigator.clipboard.writeText(url);
    toast("Mobile Agent URL copied! Open it in Safari/Chrome on your phone.");
  } catch {
    toast(url);
  }
});

document.getElementById("btn-int-test-splunk").addEventListener("click", async () => {
  const el = document.getElementById("int-sp-test-status");
  el.textContent = "Testing Splunk connectivity...";
  const r = await api("/api/splunk/test", { method: "POST" });
  el.style.color = r.ok ? "var(--success)" : "var(--warning)";
  el.textContent = r.ok ? r.message : `${r.error} ${r.hint ? "— " + r.hint : ""}`;
});

document.getElementById("btn-int-test-sentinel").addEventListener("click", async () => {
  const el = document.getElementById("int-ms-test-status");
  el.textContent = "Testing Microsoft Sentinel Log Analytics connectivity...";
  const r = await api("/api/sentinel/test", { method: "POST" });
  el.style.color = r.ok ? "var(--success)" : "var(--warning)";
  el.textContent = r.ok ? r.message : `${r.error} ${r.hint ? "— " + r.hint : ""}`;
});

document.getElementById("btn-int-save-llm").addEventListener("click", async () => {
  const r = await api("/api/settings/llm", {
    method: "PUT",
    body: JSON.stringify({
      provider: document.getElementById("int-llm-provider").value,
      model: document.getElementById("int-llm-model").value,
      endpoint_url: document.getElementById("int-llm-endpoint").value,
      api_key: document.getElementById("int-llm-key").value || null,
    }),
  });
  document.getElementById("int-llm-key").value = "";
  toast(`AI LLM updated: ${r.provider} (${r.model})`);
  loadIntegrationsPage();
});

document.getElementById("btn-int-test-llm").addEventListener("click", async () => {
  const el = document.getElementById("int-llm-test-status");
  el.textContent = "Testing LLM connection...";
  const r = await api("/api/settings/llm/test", { method: "POST" });
  el.style.color = r.ok ? "var(--success)" : "var(--warning)";
  el.textContent = r.ok ? r.message : `${r.error} ${r.hint ? "— " + r.hint : ""}`;
});

document.getElementById("btn-int-save-ti").addEventListener("click", async () => {
  await api("/api/intel/providers", {
    method: "PUT",
    body: JSON.stringify({
      virustotal_api_key: document.getElementById("int-vt-key").value || null,
      urlscan_api_key: document.getElementById("int-urlscan-key").value || null,
      abuseipdb_api_key: document.getElementById("int-abuse-key").value || null,
      otx_api_key: document.getElementById("int-otx-key").value || null,
    }),
  });
  ["int-vt-key", "int-urlscan-key", "int-abuse-key", "int-otx-key"].forEach((id) => {
    document.getElementById(id).value = "";
  });
  toast("Encrypted VirusTotal & URLscan Threat Intel keys saved.");
  loadIntegrationsPage();
});

async function runTiProviderTest(provider) {
  const el = document.getElementById("int-ti-test-status");
  el.textContent = `Testing ${provider} connectivity...`;
  const r = await api(`/api/intel/providers/${encodeURIComponent(provider)}/test`, { method: "POST" });
  el.style.color = r.ok ? "var(--success)" : "var(--warning)";
  el.textContent = r.ok ? r.message : r.error;
}
document.getElementById("btn-int-test-vt").addEventListener("click", () => runTiProviderTest("virustotal"));
document.getElementById("btn-int-test-urlscan").addEventListener("click", () => runTiProviderTest("urlscan"));

document.getElementById("btn-int-save-splunk").addEventListener("click", async () => {
  await api("/api/splunk/config", {
    method: "PUT",
    body: JSON.stringify({
      mode: document.getElementById("int-sp-mode").value,
      base_url: document.getElementById("int-sp-url").value,
      default_index: document.getElementById("int-sp-index").value,
      spl_query: document.getElementById("int-sp-spl").value,
      verify_ssl: true,
      api_token: document.getElementById("int-sp-token").value || null,
    }),
  });
  document.getElementById("int-sp-token").value = "";
  toast("Splunk integration saved.");
  loadIntegrationsPage();
});

document.getElementById("btn-int-pull-splunk").addEventListener("click", async () => {
  const r = await api("/api/splunk/pull", { method: "POST", body: JSON.stringify({ limit: 10, tenant_id: appState.tenant || "acme-corp" }) });
  toast(`Splunk sync ingested ${r.events_ingested} alerts (${r.mode})`);
  loadIntegrationsPage();
});

document.getElementById("btn-int-save-sentinel").addEventListener("click", async () => {
  await api("/api/sentinel/config", {
    method: "PUT",
    body: JSON.stringify({
      mode: document.getElementById("int-ms-mode").value,
      azure_tenant_id: document.getElementById("int-ms-tenant").value,
      client_id: document.getElementById("int-ms-client").value,
      workspace_id: document.getElementById("int-ms-workspace").value,
      kql_query: document.getElementById("int-ms-kql").value,
      client_secret: document.getElementById("int-ms-secret").value || null,
    }),
  });
  document.getElementById("int-ms-secret").value = "";
  toast("Microsoft Sentinel integration saved.");
  loadIntegrationsPage();
});

document.getElementById("btn-int-pull-sentinel").addEventListener("click", async () => {
  const r = await api("/api/sentinel/pull", { method: "POST", body: JSON.stringify({ limit: 10, tenant_id: appState.tenant || "acme-corp" }) });
  toast(`Microsoft Sentinel sync ingested ${r.events_ingested} events (${r.mode})`);
  loadIntegrationsPage();
});

// --- 11. REPORTS & ANALYTICS ---
async function loadReportsPage() {
  const q = appState.tenant ? `?tenant_id=${encodeURIComponent(appState.tenant)}` : "";
  const r = await api(`/api/reports${q}`);
  document.getElementById("reports-body").innerHTML = `
    <div class="grid-3">
      <div class="card"><div class="kpi-head">Mean Time to Detect (MTTD)</div><div class="kpi-val" style="color:var(--accent);">${r.metrics.mttd_minutes}m</div></div>
      <div class="card"><div class="kpi-head">Mean Time to Respond (MTTR)</div><div class="kpi-val" style="color:var(--success);">${r.metrics.mttr_minutes}m</div></div>
      <div class="card"><div class="kpi-head">Containment Rate</div><div class="kpi-val">${r.metrics.containment_rate}%</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-head"><h2 class="card-title">Report Catalog</h2></div>
        ${r.report_catalog.map((c) => `<div style="border-bottom:1px solid var(--border);padding:8px 0;display:flex;justify-content:space-between;"><div><strong>${esc(c.title)}</strong><div class="muted">${esc(c.scope)}</div></div><span class="mono">${c.records} records</span></div>`).join("")}
      </div>
      <div class="card">
        <div class="card-head"><h2 class="card-title">Operations &amp; Triage Activity</h2></div>
        ${r.analyst_performance.map((a) => `<div style="border-bottom:1px solid var(--border);padding:8px 0;display:flex;justify-content:space-between;"><div><strong>${esc(a.analyst)}</strong><div class="muted">Role: ${esc(a.role || "analyst")} · Avg Latency: ${a.avg_mttr_min}m</div></div><span class="mono">${a.incidents_handled} records</span></div>`).join("")}
      </div>
    </div>
  `;
}

document.getElementById("btn-export-csv").addEventListener("click", async () => {
  const q = appState.tenant ? `?tenant_id=${encodeURIComponent(appState.tenant)}` : "";
  const res = await fetch(`/api/reports/export${q}`, { credentials: "same-origin" });
  if (!res.ok) return toast("CSV export failed or unauthorized.");
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "sentinelai-soc-report.csv";
  a.click();
});
document.getElementById("btn-export-pdf").addEventListener("click", () => window.print());

// --- 12. SETTINGS, COLLECTOR TOKENS, RBAC & AUDIT MONITORING ---
async function loadSettingsPage() {
  const [cfg, auditVerify, audits] = await Promise.all([
    api("/api/settings/llm"),
    api("/api/audit/verify"),
    api("/api/audit?limit=30"),
  ]);
  document.getElementById("set-llm-provider").value = cfg.provider;
  document.getElementById("set-llm-model").value = cfg.model;
  document.getElementById("set-llm-endpoint").value = cfg.endpoint_url || "";
  document.getElementById("set-llm-status").textContent = cfg.has_api_key ? `Key configured (${cfg.api_key_preview})` : "Using deterministic fallback";
  if (!document.getElementById("set-ing-raw").value) {
    document.getElementById("set-ing-raw").value = JSON.stringify(
      { EventCode: 4688, user: "finance.user@acme-corp.io", host: "WS-FIN-14", parent_process: "winword.exe", process: "powershell.exe -EncodedCommand ZQBjAGgAbwA=", remote_ip: "45.142.212.61" },
      null,
      2
    );
  }

  const chainBadge = document.getElementById("audit-chain-status");
  chainBadge.textContent = auditVerify.intact ? `Chain INTACT (${auditVerify.checked} entries)` : `Chain BROKEN at ${auditVerify.broken_id}`;
  chainBadge.className = `badge ${auditVerify.intact ? "sev-low" : "sev-critical"}`;
  document.getElementById("set-audit-body").innerHTML = audits
    .map(
      (a) => `<tr>
        <td class="mono muted">${fmtTime(a.timestamp)}</td>
        <td>${esc(a.actor)}</td>
        <td class="mono">${esc(a.action)}</td>
        <td class="mono">${esc(a.target)}</td>
        <td>${stPill(a.result || "success")}</td>
        <td class="mono muted">${esc(a.request_id || "-")}</td>
      </tr>`
    )
    .join("");

  if (["admin", "security_engineer"].includes(appState.user?.role)) {
    const toks = await api("/api/admin/collector-tokens").catch(() => []);
    document.getElementById("set-ctok-body").innerHTML = toks.length
      ? toks
          .map(
            (t) => `<tr>
              <td class="mono">${esc(t.token_prefix)}...</td>
              <td>${esc(t.name)}</td>
              <td class="mono">${esc(t.scope)}</td>
              <td class="mono">${esc(t.tenant_id)}</td>
              <td>${stPill(t.is_active ? "online" : "locked")}</td>
              <td>${t.is_active ? `<button class="btn btn-danger btn-sm role-engineer" data-act="revoke-ctok" data-id="${esc(t.id)}" type="button">Revoke</button>` : "-"}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="muted">No collector tokens.</td></tr>`;
  } else {
    document.getElementById("set-ctok-body").innerHTML = `<tr><td colspan="6" class="muted">Admin or Security Engineer role required.</td></tr>`;
  }

  if (appState.user?.role === "admin") {
    const users = await api("/api/admin/users").catch(() => []);
    document.getElementById("admin-users-body").innerHTML = users
      .map(
        (u) => `<tr>
          <td class="mono">${esc(u.email)}</td>
          <td>
            <select class="ctl-select" data-act="user-role" data-id="${esc(u.id)}">
              ${["admin", "security_engineer", "soc_analyst", "viewer"].map((r) => `<option value="${r}" ${u.role === r ? "selected" : ""}>${r}</option>`).join("")}
            </select>
          </td>
          <td class="mono">${esc(u.tenant_id)}</td>
          <td>${u.mfa_enabled ? "ON" : "OFF"}</td>
          <td>${u.locked_until ? `<button class="btn btn-sm" data-act="user-unlock" data-id="${esc(u.id)}" type="button">Unlock</button>` : (u.is_active ? "Active" : "Disabled")}</td>
        </tr>`
      )
      .join("");
  } else {
    document.getElementById("admin-users-body").innerHTML = `<tr><td colspan="5" class="muted">Admin role required.</td></tr>`;
  }

  applyRolePermissions();
}

document.getElementById("btn-create-ctoken").addEventListener("click", async () => {
  const name = document.getElementById("set-ctok-name").value.trim() || "Collector-Agent";
  const scope = document.getElementById("set-ctok-scope").value;
  const r = await api("/api/admin/collector-tokens", {
    method: "POST",
    body: JSON.stringify({ name, tenant_id: appState.tenant || "acme-corp", scope }),
  });
  const box = document.getElementById("set-ctok-created");
  box.style.display = "block";
  box.textContent = `Copy token now (shown once): ${r.token}`;
  document.getElementById("set-ctok-name").value = "";
  toast("Scoped collector token issued.");
  loadSettingsPage();
});

document.getElementById("btn-save-llm").addEventListener("click", async () => {
  const r = await api("/api/settings/llm", {
    method: "PUT",
    body: JSON.stringify({
      provider: document.getElementById("set-llm-provider").value,
      model: document.getElementById("set-llm-model").value,
      endpoint_url: document.getElementById("set-llm-endpoint").value,
      api_key: document.getElementById("set-llm-key").value || null,
    }),
  });
  document.getElementById("set-llm-key").value = "";
  toast(`AI provider updated: ${r.provider}`);
  loadSettingsPage();
});

document.getElementById("btn-test-llm").addEventListener("click", async () => {
  const el = document.getElementById("set-llm-status");
  el.textContent = "Testing connection...";
  const r = await api("/api/settings/llm/test", { method: "POST" });
  el.style.color = r.ok ? "var(--success)" : "var(--warning)";
  el.textContent = r.ok ? r.message : `${r.error} ${r.hint ? "— " + r.hint : ""}`;
});

document.getElementById("btn-set-ingest").addEventListener("click", async () => {
  let raw = document.getElementById("set-ing-raw").value.trim();
  try { raw = JSON.parse(raw); } catch {}
  const res = await api("/api/events", {
    method: "POST",
    body: JSON.stringify({
      source: document.getElementById("set-ing-source").value.trim() || "custom",
      raw_log: raw,
      scenario_id: document.getElementById("set-ing-scn").value.trim() || null,
      tenant_id: appState.tenant || "acme-corp",
    }),
  });
  toast(`Ingested ${res.alert_id} (${res.severity.toUpperCase()})`);
});

// --- GLOBAL SEARCH (Ctrl+K) ---
const searchBackdrop = document.getElementById("search-modal-backdrop");
const searchInput = document.getElementById("global-search-input");
function renderSearch(q = "") {
  const ql = q.toLowerCase();
  const items = [
    ...["overview", "alerts", "incidents", "investigation", "intel", "rules", "mitre", "playbooks", "assets", "integrations", "reports", "settings"].map((p) => ({
      label: `Page: ${p.toUpperCase()}`,
      action: () => navigateTo(p),
    })),
    ...(appState.incidents || []).map((i) => ({
      label: `Incident ${i.id}: ${i.title}`,
      action: () => { appState.selectedIncidentId = i.id; navigateTo("investigation"); },
    })),
  ].filter((x) => !ql || x.label.toLowerCase().includes(ql)).slice(0, 12);
  const host = document.getElementById("global-search-results");
  host.innerHTML = items.map((m, idx) => `<div class="clickable" style="padding:8px 10px;border-radius:5px;" data-idx="${idx}">${esc(m.label)}</div>`).join("");
  host.querySelectorAll("[data-idx]").forEach((el, idx) => el.addEventListener("click", () => {
    searchBackdrop.classList.remove("open");
    items[idx].action();
  }));
}
document.getElementById("btn-global-search").addEventListener("click", () => {
  searchBackdrop.classList.add("open");
  searchInput.value = "";
  renderSearch("");
  setTimeout(() => searchInput.focus(), 20);
});
searchBackdrop.addEventListener("click", (e) => { if (e.target === searchBackdrop) searchBackdrop.classList.remove("open"); });
searchInput.addEventListener("input", () => renderSearch(searchInput.value));
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); document.getElementById("btn-global-search").click(); }
  if (e.key === "Escape") { searchBackdrop.classList.remove("open"); document.getElementById("alert-drawer-backdrop").classList.remove("open"); document.getElementById("notif-popover").classList.remove("open"); }
});

// --- DELEGATED CSP-SAFE EVENT HANDLERS (ZERO INLINE JS) ---
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-act]");
  if (!el) return;
  const act = el.dataset.act;
  if (act === "open-alert") openAlertDrawer(el.dataset.id);
  else if (act === "close-drawer") document.getElementById("alert-drawer-backdrop").classList.remove("open");
  else if (act === "upd-alert") updateAlert(el.dataset.id, el.dataset.status, el.dataset.analyst ? appState.user?.email || "SOC Analyst" : null);
  else if (act === "sel-inc") selectIncidentDetail(el.dataset.id);
  else if (act === "open-ai") { appState.selectedIncidentId = el.dataset.id; navigateTo("investigation"); }
  else if (act === "add-note") addIncidentNote(el.dataset.id);
  else if (act === "approve-pb") {
    const incId = el.dataset.incid || document.getElementById("pb-target-inc")?.value || "";
    requestPlaybookApproval(el.dataset.pbid, incId, el.dataset.pbname);
  }
  else if (act === "dry-pb") dryRunPlaybook(el.dataset.id);
  else if (act === "toggle-rule") toggleRule(el.dataset.id, el.dataset.enabled === "true");
  else if (act === "view-dev") viewDeviceLogs(el.dataset.host);
  else if (act === "dev-act") deviceAction(el.dataset.id, el.dataset.op, el.dataset.host);
  else if (act === "dev-rm") deviceRemove(el.dataset.id, el.dataset.host);
  else if (act === "revoke-ctok") {
    await api(`/api/admin/collector-tokens/${el.dataset.id}`, { method: "DELETE" });
    toast("Collector token revoked.");
    loadSettingsPage();
  }
  else if (act === "user-unlock") {
    await api(`/api/admin/users/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ unlock: true }) });
    toast("Account unlocked.");
    loadSettingsPage();
  }
});

document.addEventListener("change", async (e) => {
  const el = e.target.closest("[data-act]");
  if (!el) return;
  if (el.dataset.act === "inc-status") changeIncidentStatus(el.dataset.id, el.value);
  else if (el.dataset.act === "user-role") {
    await api(`/api/admin/users/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ role: el.value }) });
    toast(`Updated user role -> ${el.value}`);
    loadSettingsPage();
  }
});

// --- AUTHENTICATION GATE, MFA & BOOT ---
function setAuthenticatedUser(data) {
  appState.user = data.user;
  appState.csrfToken = data.csrf_token || "";
  appState.role = data.user.role;
  document.getElementById("auth-user-label").textContent = data.user.email;
  document.getElementById("auth-role-badge").textContent = data.user.role.toUpperCase();
  document.getElementById("auth-error").textContent = "";
  document.getElementById("auth-gate").classList.remove("open");
  applyRolePermissions();
}

function switchAuthTab(tab) {
  document.getElementById("auth-login-form").style.display = tab === "login" ? "block" : "none";
  document.getElementById("auth-register-form").style.display = tab === "register" ? "block" : "none";
  document.getElementById("auth-reset-form").style.display = tab === "reset" ? "block" : "none";
  document.getElementById("auth-tab-login").className = `btn btn-sm ${tab === "login" ? "btn-primary" : ""}`;
  document.getElementById("auth-tab-register").className = `btn btn-sm ${tab === "register" ? "btn-primary" : ""}`;
  document.getElementById("auth-tab-reset").className = `btn btn-sm ${tab === "reset" ? "btn-primary" : ""}`;
  document.getElementById("auth-error").textContent = "";
}
document.getElementById("auth-tab-login").addEventListener("click", () => switchAuthTab("login"));
document.getElementById("auth-tab-register").addEventListener("click", () => switchAuthTab("register"));
document.getElementById("auth-tab-reset").addEventListener("click", () => switchAuthTab("reset"));

document.getElementById("auth-login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email: document.getElementById("login-email").value.trim(),
        password: document.getElementById("login-password").value,
        totp_code: document.getElementById("login-totp").value.trim(),
      }),
    });
    document.getElementById("login-password").value = "";
    setAuthenticatedUser(res);
    toast(`Signed in as ${res.user.email} (${res.user.role})`);
    await loadOverview();
  } catch (err) {
    document.getElementById("auth-error").textContent = err.message;
  }
});

document.getElementById("auth-register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        display_name: document.getElementById("reg-name").value.trim(),
        email: document.getElementById("reg-email").value.trim(),
        tenant_id: document.getElementById("reg-tenant").value.trim(),
        password: document.getElementById("reg-password").value,
      }),
    });
    document.getElementById("reg-password").value = "";
    toast("Account created with Viewer role. Sign in now.");
    switchAuthTab("login");
  } catch (err) {
    document.getElementById("auth-error").textContent = err.message;
  }
});

document.getElementById("btn-req-reset").addEventListener("click", async () => {
  try {
    const res = await api("/api/auth/password-reset/request", {
      method: "POST",
      body: JSON.stringify({ email: document.getElementById("rst-email").value.trim() }),
    });
    if (res.dev_reset_token) document.getElementById("rst-token").value = res.dev_reset_token;
    toast("If account exists, password reset token issued.");
  } catch (err) {
    document.getElementById("auth-error").textContent = err.message;
  }
});

document.getElementById("auth-reset-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/password-reset/confirm", {
      method: "POST",
      body: JSON.stringify({
        reset_token: document.getElementById("rst-token").value.trim(),
        new_password: document.getElementById("rst-newpw").value,
      }),
    });
    toast("Password reset complete. Sign in with new password.");
    switchAuthTab("login");
  } catch (err) {
    document.getElementById("auth-error").textContent = err.message;
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" }).catch(() => {});
  showAuthGate("Signed out cleanly.");
});

document.getElementById("btn-open-mfa").addEventListener("click", async () => {
  document.getElementById("mfa-modal-backdrop").classList.add("open");
  const res = await api("/api/auth/mfa/setup", { method: "POST" });
  document.getElementById("mfa-secret-box").textContent = `Secret: ${res.secret}\nURI: ${res.otpauth_uri}`;
});
document.getElementById("btn-mfa-close").addEventListener("click", () => {
  document.getElementById("mfa-modal-backdrop").classList.remove("open");
});
document.getElementById("btn-mfa-activate").addEventListener("click", async () => {
  try {
    await api("/api/auth/mfa/enable", {
      method: "POST",
      body: JSON.stringify({ code: document.getElementById("mfa-verify-code").value.trim() }),
    });
    document.getElementById("mfa-modal-backdrop").classList.remove("open");
    toast("TOTP MFA enabled on your account.");
  } catch (err) {
    toast(err.message);
  }
});

// Boot: verify authenticated session before loading SOC workspace
api("/api/auth/me")
  .then((me) => {
    setAuthenticatedUser(me);
    return loadOverview();
  })
  .catch(() => showAuthGate(""));
