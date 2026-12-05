const appState = {
  page: "overview",
  tenant: "",
  role: "lead",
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
    .replace(/"/g, "&quot;");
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

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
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
  const readOnly = appState.role === "auditor";
  document.querySelectorAll(".role-write").forEach((el) => {
    el.disabled = readOnly;
    if (readOnly) el.title = "Read-Only Auditor role cannot execute mutations";
    else el.removeAttribute("title");
  });
}

function openConfirm(title, body, onConfirm) {
  if (appState.role === "auditor") return toast("Read-Only Auditor role cannot approve or run actions.");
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

document.getElementById("role-select").addEventListener("change", (e) => {
  appState.role = e.target.value;
  applyRolePermissions();
  toast(`Active role switched to ${e.target.options[e.target.selectedIndex].text}`);
});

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
          (a) => `<tr class="clickable" onclick="openAlertDrawer('${esc(a.id)}')">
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
      <button class="btn btn-sm" onclick="document.getElementById('alert-drawer-backdrop').classList.remove('open')">Close</button>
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
        <button class="btn btn-sm role-write" onclick="updateAlert('${esc(a.id)}', 'investigating', 'Tier-3 SOC Lead')">Assign to Me &amp; Investigate</button>
        <button class="btn btn-success btn-sm role-write" onclick="updateAlert('${esc(a.id)}', 'resolved', null)">Resolve</button>
        <button class="btn btn-sm role-write" onclick="updateAlert('${esc(a.id)}', 'false_positive', null)">Mark False Positive</button>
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
          return `<tr class="clickable" onclick="selectIncidentDetail('${esc(i.id)}')">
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
        <select class="ctl-select role-write" id="inc-lifecycle-sel" onchange="changeIncidentStatus('${esc(inc.id)}', this.value)">
          ${["new", "investigating", "containment_pending", "contained", "resolved", "closed"]
            .map((s) => `<option value="${s}" ${inc.status === s ? "selected" : ""}>${s.replace(/_/g, " ").toUpperCase()}</option>`)
            .join("")}
        </select>
        <button class="btn btn-primary btn-sm" onclick="appState.selectedIncidentId='${esc(inc.id)}';navigateTo('investigation')">Open in AI Workspace</button>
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
          <button class="btn btn-sm role-write" onclick="addIncidentNote('${esc(inc.id)}')">Add Note</button>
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
    ${pb ? `<button class="btn btn-danger btn-sm role-write" style="width:100%;margin-top:12px;" onclick="requestPlaybookApproval('${esc(pb.id)}', '${esc(inc.id)}', '${esc(pb.name)}')">Approve &amp; Run ${esc(pb.id)}</button>` : ""}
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

// --- 5. THREAT INTEL ---
async function loadIntelPage() {
  const q = document.getElementById("ti-search").value.trim();
  const iocs = await api(`/api/threat-intelligence?search=${encodeURIComponent(q)}`);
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
}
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
        <td><button class="btn btn-sm role-write" onclick="toggleRule('${esc(r.id)}', ${!r.enabled})">${r.enabled ? "Enabled" : "Disabled"}</button></td>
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
          <button class="btn btn-sm" onclick="dryRunPlaybook('${esc(pb.id)}')">Dry-Run</button>
          <button class="btn btn-danger btn-sm role-write" onclick="requestPlaybookApproval('${esc(pb.id)}', document.getElementById('pb-target-inc').value, '${esc(pb.name)}')">Approve &amp; Execute</button>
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
                <button class="btn btn-sm" onclick="viewDeviceLogs('${esc(ag.hostname)}')">View Logs</button>
                ${
                  ag.status === "isolated"
                    ? `<button class="btn btn-success btn-sm role-write" onclick="deviceAction('${esc(ag.agent_id)}', 'release', '${esc(ag.hostname)}')">Release</button>`
                    : `<button class="btn btn-danger btn-sm role-write" onclick="deviceAction('${esc(ag.agent_id)}', 'isolate', '${esc(ag.hostname)}')">Isolate</button>`
                }
                <button class="btn btn-sm role-write" onclick="deviceRemove('${esc(ag.agent_id)}', '${esc(ag.hostname)}')">Remove</button>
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
      <button class="btn btn-sm" onclick="document.getElementById('alert-drawer-backdrop').classList.remove('open')">Close</button>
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
  const [ints, sp, ms, agents, llm] = await Promise.all([
    api("/api/integrations/status"),
    api("/api/splunk/config"),
    api("/api/sentinel/config"),
    api("/api/collectors/agents"),
    api("/api/settings/llm"),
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

document.getElementById("btn-int-save-splunk").addEventListener("click", async () => {
  await api("/api/splunk/config", {
    method: "PUT",
    body: JSON.stringify({
      mode: document.getElementById("int-sp-mode").value,
      base_url: document.getElementById("int-sp-url").value,
      default_index: document.getElementById("int-sp-index").value,
      spl_query: document.getElementById("int-sp-spl").value,
      verify_ssl: false,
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
  document.getElementById("btn-export-csv").href = `/api/reports/export${q}`;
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
        <div class="card-head"><h2 class="card-title">Analyst Performance Metrics</h2></div>
        ${r.analyst_performance.map((a) => `<div style="border-bottom:1px solid var(--border);padding:8px 0;display:flex;justify-content:space-between;"><div><strong>${esc(a.analyst)}</strong><div class="muted">Avg MTTR: ${a.avg_mttr_min}m</div></div><span class="mono">${a.incidents_handled} handled (${a.accuracy_pct}%)</span></div>`).join("")}
      </div>
    </div>
  `;
}
document.getElementById("btn-export-pdf").addEventListener("click", () => window.print());

// --- 12. SETTINGS ---
async function loadSettingsPage() {
  const cfg = await api("/api/settings/llm");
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
  applyRolePermissions();
}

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

// Boot
loadOverview().catch((e) => toast(`Init error: ${e.message}`));
