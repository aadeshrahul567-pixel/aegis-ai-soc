const state = {
  dashboard: null,
  scenarios: [],
  incidents: [],
  selectedIncidentId: null,
  lastGraph: null,
  playbooks: [],
  autoRefreshTimer: null,
};

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function cssVar(name, fallback) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 3200);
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

function statusPill(st) {
  const s = (st || "open").toLowerCase();
  return `<span class="status-pill st-${esc(s)}">${esc(s)}</span>`;
}

function riskChip(score) {
  const n = Number(score || 0);
  const color = n >= 85 ? "var(--critical)" : n >= 65 ? "var(--high)" : n >= 40 ? "var(--medium)" : "var(--accent)";
  return `<span class="risk-chip"><span>${n}</span><span class="risk-mini-bar"><span style="width:${n}%;background:${color};"></span></span></span>`;
}

// --- THEME & GUIDE PERSISTENCE ---
function applyTheme(theme) {
  const chosen = ["obsidian", "cyber", "light"].includes(theme) ? theme : "obsidian";
  document.documentElement.setAttribute("data-theme", chosen);
  localStorage.setItem("aegis_theme", chosen);
  document.querySelectorAll(".theme-opt").forEach((b) => {
    b.classList.toggle("active", b.dataset.themeChoice === chosen);
  });
  if (state.dashboard) {
    renderRiskVelocitySvg(state.dashboard.timeline_series || []);
    renderSeverityDonutAndCategories(
      state.dashboard.severity_breakdown || {},
      state.dashboard.category_breakdown || {},
      state.dashboard.kpis?.total_alerts || 0
    );
  }
  if (state.lastGraph) renderAttackGraphSvg(state.lastGraph);
}

document.querySelectorAll(".theme-opt").forEach((btn) => {
  btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
});
applyTheme(localStorage.getItem("aegis_theme") || "obsidian");

const guideBanner = document.getElementById("guide-banner");
if (localStorage.getItem("aegis_guide_dismissed") === "1" && guideBanner) {
  guideBanner.style.display = "none";
}
document.getElementById("btn-dismiss-guide")?.addEventListener("click", () => {
  localStorage.setItem("aegis_guide_dismissed", "1");
  guideBanner.style.display = "none";
});

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
  if (tabName === "investigate") loadInvestigationTab();
  if (tabName === "intel") loadIntelTab();
  if (tabName === "soar") loadSoarTab();
  if (tabName === "settings") loadSettingsTab();
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function renderRiskVelocitySvg(series) {
  const host = document.getElementById("svg-risk-chart");
  if (!series || !series.length) {
    host.innerHTML = `<div class="muted" style="padding:24px 0;">No telemetry events ingested yet.</div>`;
    return;
  }
  const gridColor = cssVar("--chart-grid", "#1e2c4a");
  const labelColor = cssVar("--text-muted", "#8b9ec2");
  const accentColor = cssVar("--accent", "#38bdf8");

  const w = 620;
  const h = 165;
  const padX = 28;
  const padY = 18;
  const chartW = w - padX * 2;
  const chartH = h - padY * 2;
  const barW = Math.max(8, Math.min(24, chartW / Math.max(series.length, 1) - 4));
  const step = chartW / Math.max(series.length, 1);

  const colorFor = (sev) =>
    sev === "critical" ? "#ef4444" : sev === "high" ? "#f97316" : sev === "medium" ? "#eab308" : accentColor;

  const pts = [];
  const bars = series
    .map((item, idx) => {
      const cx = padX + idx * step + step / 2;
      const bh = Math.max(6, (item.risk_score / 100) * chartH);
      const y = padY + chartH - bh;
      pts.push(`${cx.toFixed(1)},${y.toFixed(1)}`);
      return `<g>
        <title>${esc(item.id)} (${esc(item.label)}) · Risk ${item.risk_score}/100\n${esc(item.title)}</title>
        <rect x="${(cx - barW / 2).toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(
        1
      )}" rx="5" fill="${colorFor(item.severity)}" fill-opacity="0.78" />
        <text x="${cx.toFixed(1)}" y="${h - 3}" text-anchor="middle" fill="${labelColor}" font-size="8.5">${esc(
        item.label.slice(0, 6)
      )}</text>
      </g>`;
    })
    .join("");

  const poly = pts.length > 1 ? `<polyline fill="none" stroke="${accentColor}" stroke-width="2" points="${pts.join(" ")}" />` : "";
  host.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:170px;display:block;">
    <line x1="${padX}" y1="${padY}" x2="${w - padX}" y2="${padY}" stroke="${gridColor}" stroke-dasharray="3 3"/>
    <line x1="${padX}" y1="${padY + chartH / 2}" x2="${w - padX}" y2="${padY + chartH / 2}" stroke="${gridColor}" stroke-dasharray="3 3"/>
    <line x1="${padX}" y1="${padY + chartH}" x2="${w - padX}" y2="${padY + chartH}" stroke="${gridColor}"/>
    ${bars}
    ${poly}
  </svg>`;
}

function renderSeverityDonutAndCategories(sev, cats, totalAlerts) {
  const donut = document.getElementById("svg-severity-donut");
  const trackColor = cssVar("--chart-grid", "#1e2c4a");
  const textColor = cssVar("--text", "#eef3fb");
  const mutedColor = cssVar("--text-muted", "#8b9ec2");

  const total = Math.max(totalAlerts, 1);
  const segs = [
    { key: "critical", val: sev.critical || 0, color: "#ef4444" },
    { key: "high", val: sev.high || 0, color: "#f97316" },
    { key: "medium", val: sev.medium || 0, color: "#eab308" },
    { key: "low", val: (sev.low || 0) + (sev.info || 0), color: "#22c55e" },
  ];
  const r = 42;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  const circles = segs
    .filter((s) => s.val > 0)
    .map((s) => {
      const len = (s.val / total) * circ;
      const dash = `${len.toFixed(1)} ${(circ - len).toFixed(1)}`;
      const c = `<circle cx="56" cy="56" r="${r}" fill="transparent" stroke="${s.color}" stroke-width="12"
        stroke-dasharray="${dash}" stroke-dashoffset="${(-offset).toFixed(1)}" transform="rotate(-90 56 56)" />`;
      offset += len;
      return c;
    })
    .join("");

  donut.innerHTML = `<svg viewBox="0 0 112 112" style="width:118px;height:118px;display:block;margin:auto;">
    <circle cx="56" cy="56" r="${r}" fill="transparent" stroke="${trackColor}" stroke-width="12" />
    ${circles}
    <text x="56" y="54" text-anchor="middle" fill="${textColor}" font-size="18" font-weight="800">${totalAlerts}</text>
    <text x="56" y="68" text-anchor="middle" fill="${mutedColor}" font-size="9">ALERTS</text>
  </svg>`;
  document.getElementById("severity-summary-label").textContent = `${sev.critical || 0} Crit · ${sev.high || 0} High`;

  const catHost = document.getElementById("category-bars");
  const catEntries = Object.entries(cats || {});
  if (!catEntries.length) {
    catHost.innerHTML = `<div class="muted">No categories recorded.</div>`;
    return;
  }
  catHost.innerHTML = catEntries
    .map(([name, cnt]) => {
      const pct = Math.round((cnt / total) * 100);
      return `<div class="dist-bar-row">
        <div style="display:flex;justify-content:space-between;font-size:11.5px;">
          <span>${esc(name.replace("_", " / ").toUpperCase())}</span>
          <span class="mono">${cnt} (${pct}%)</span>
        </div>
        <div class="dist-bar-track"><div class="dist-bar-fill" style="width:${pct}%"></div></div>
      </div>`;
    })
    .join("");
}

function renderIncidentsTable() {
  const q = (document.getElementById("inc-filter-q")?.value || "").toLowerCase();
  const sev = document.getElementById("inc-filter-sev")?.value || "";
  const filtered = (state.incidents || []).filter((i) => {
    const matchQ = !q || i.title.toLowerCase().includes(q) || i.id.toLowerCase().includes(q) || i.category.toLowerCase().includes(q);
    const matchS = !sev || i.severity === sev;
    return matchQ && matchS;
  });

  document.getElementById("overview-incidents-body").innerHTML = filtered.length
    ? filtered
        .map(
          (i) => `
          <tr class="clickable" onclick="openIncident('${esc(i.id)}')">
            <td class="mono">${esc(i.id)}</td>
            <td><strong>${esc(i.title)}</strong><div class="muted">${esc(i.category)}</div></td>
            <td>${sevBadge(i.severity)}</td>
            <td>${riskChip(i.risk_score)}</td>
            <td>${statusPill(i.status)}</td>
            <td class="mono">${esc((i.mitre_chain || []).slice(0, 4).join(", "))}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No matching incidents.</td></tr>`;
}

document.getElementById("inc-filter-q").addEventListener("input", renderIncidentsTable);
document.getElementById("inc-filter-sev").addEventListener("change", renderIncidentsTable);

function currentTenant() {
  return document.getElementById("tenant-select")?.value || "";
}

document.getElementById("tenant-select")?.addEventListener("change", () => {
  state.selectedIncidentId = null;
  refreshOverview().catch(() => {});
});

async function refreshOverview() {
  const t = currentTenant();
  const dashUrl = t ? `/api/dashboard?tenant_id=${encodeURIComponent(t)}` : "/api/dashboard";
  const [dash, scns] = await Promise.all([api(dashUrl), api("/api/scenarios")]);
  state.dashboard = dash;
  state.scenarios = scns;
  state.incidents = dash.incidents || [];
  if (!state.selectedIncidentId && state.incidents.length) {
    state.selectedIncidentId = state.incidents[0].id;
  }

  const k = dash.kpis;
  document.getElementById("nav-badge-open").textContent = k.open_incidents;
  document.getElementById("nav-badge-inc").textContent = k.total_incidents;
  document.getElementById("nav-badge-ioc").textContent = k.ioc_total || 11;
  document.getElementById("nav-badge-pb").textContent = k.playbooks_enabled || 4;
  document.getElementById("sidebar-posture-text").textContent = `${k.open_incidents} active · ${k.contained_entities} contained assets`;

  const llm = dash.llm || {};
  document.getElementById("llm-pill").textContent = `AI: ${llm.provider || "local_fallback"}`;

  const kpiCards = [
    {
      label: "Active Incidents",
      val: k.open_incidents,
      color: "var(--critical)",
      sub: `${k.contained_incidents} contained / ${k.total_incidents} total`,
      pct: k.total_incidents ? Math.round((k.open_incidents / k.total_incidents) * 100) : 0,
      icon: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    },
    {
      label: "Containment Rate",
      val: `${k.containment_rate ?? 0}%`,
      color: "var(--low)",
      sub: `${k.contained_entities} isolated/locked entities`,
      pct: k.containment_rate ?? 0,
      icon: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
    },
    {
      label: "Critical & High Alerts",
      val: k.critical_alerts + k.high_alerts,
      color: "var(--high)",
      sub: `${k.critical_alerts} critical · ${k.total_alerts} total ingested`,
      pct: k.total_alerts ? Math.round(((k.critical_alerts + k.high_alerts) / k.total_alerts) * 100) : 0,
      icon: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    },
    {
      label: "Threat Intel IOC Hits",
      val: k.ioc_hits,
      color: "var(--accent)",
      sub: `Across ${k.ioc_total || 11} active indicators`,
      pct: Math.min(100, k.ioc_hits * 12),
      icon: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/></svg>`,
    },
    {
      label: "Mean Risk & ML Score",
      val: `${k.avg_risk_score}<span style="font-size:14px;color:var(--text-muted);">/100</span>`,
      color: "var(--medium)",
      sub: `IsolationForest Avg ML ${k.avg_ml_score ?? 0} (${k.ml_anomalies ?? 0} outliers)`,
      pct: k.avg_risk_score,
      icon: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20V10"/><path d="M18 20V4"/><path d="M6 20v-4"/></svg>`,
    },
  ];

  document.getElementById("kpi-grid").innerHTML = kpiCards
    .map(
      (c) => `
    <div class="kpi-card">
      <div class="kpi-top">
        <div class="kpi-label">${c.label}</div>
        <div class="kpi-icon" style="color:${c.color};">${c.icon}</div>
      </div>
      <div class="kpi-val" style="color:${c.color};">${c.val}</div>
      <div class="kpi-sub">${c.sub}</div>
      <div class="kpi-bar"><span style="width:${c.pct}%;background:${c.color};"></span></div>
    </div>`
    )
    .join("");

  renderRiskVelocitySvg(dash.timeline_series || []);
  renderSeverityDonutAndCategories(dash.severity_breakdown || {}, dash.category_breakdown || {}, k.total_alerts);

  document.getElementById("scenario-grid").innerHTML = scns
    .map(
      (s) => `
      <div class="scenario-card">
        <div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <span class="badge sev-info">${esc(s.category)}</span>
            <span class="muted mono">${esc(s.id)}</span>
          </div>
          <div style="font-weight:750;margin-top:7px;font-size:13.5px;">${esc(s.name)}</div>
          <div class="muted" style="margin-top:3px;">${esc(s.industry_context)}</div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:7px;">${esc(s.summary)}</div>
        </div>
        <div>
          <div class="stage-chips" style="margin-bottom:10px;">
            ${s.stages
              .map(
                (st) =>
                  `<button class="stage-chip" onclick="runScenario('${esc(s.id)}', ${st.index})">+ Stage ${
                    st.index + 1
                  }: ${esc(st.source)}</button>`
              )
              .join("")}
          </div>
          <button class="btn btn-primary btn-sm" style="width:100%;" onclick="runScenario('${esc(s.id)}', null)">
            Simulate Full ${s.stage_count}-Stage Attack Chain
          </button>
        </div>
      </div>`
    )
    .join("");

  renderIncidentsTable();

  document.getElementById("entity-states-body").innerHTML = (dash.entity_states || []).length
    ? dash.entity_states
        .map(
          (e) => `
          <tr>
            <td class="mono">${esc(e.display_name)}</td>
            <td class="muted">${esc(e.entity_type)}</td>
            <td>${statusPill(e.status)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="3" class="muted">No tracked entities yet.</td></tr>`;

  document.getElementById("overview-alerts-body").innerHTML = (dash.recent_alerts || []).length
    ? dash.recent_alerts
        .map(
          (a) => `
          <tr>
            <td class="mono">${esc(a.id)}</td>
            <td>${esc(a.title)}</td>
            <td class="mono">${esc(a.source)}</td>
            <td>${esc(a.category)}</td>
            <td>${sevBadge(a.severity)}</td>
            <td>${riskChip(a.risk_score)}</td>
            <td>${riskChip(a.ml_anomaly_score ?? 0)}</td>
            <td class="mono">${esc((a.mitre_techniques || []).join(", "))}</td>
            <td>${statusPill(a.status)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="9" class="muted">No alerts ingested.</td></tr>`;
}

window.runScenario = async function (scenarioId, stageIndex) {
  const autoSoar = document.getElementById("chk-auto-soar").checked;
  const tenantId = currentTenant() || "acme-corp";
  const res = await api("/api/scenarios/run", {
    method: "POST",
    body: JSON.stringify({ scenario_id: scenarioId, stage_index: stageIndex, auto_soar: autoSoar, tenant_id: tenantId }),
  });
  const streamBox = document.getElementById("replay-stream-box");
  streamBox.style.display = "block";
  streamBox.textContent = res.results
    .map(
      (r) =>
        `[REPLAY:${tenantId}] ${r.stage_name} -> ${r.alert_id} [${r.severity.toUpperCase()} | Risk ${r.risk_score} | ML ${r.ml_anomaly_score}] Incident=${
          r.incident_id || "none"
        } | MITRE=${(r.mitre_techniques || []).join(",")}`
    )
    .join("\n");

  showToast(`Simulated ${res.stages_replayed} stage(s) for ${scenarioId}`);
  if (res.incident_ids && res.incident_ids.length) {
    state.selectedIncidentId = res.incident_ids[0];
  }
  await refreshOverview();
};

async function pullSplunkBatch() {
  const tenantId = currentTenant() || "acme-corp";
  const splQuery = document.getElementById("splunk-spl")?.value || null;
  const res = await api("/api/splunk/pull", {
    method: "POST",
    body: JSON.stringify({ spl_query: splQuery, limit: 10, tenant_id: tenantId }),
  });
  const streamBox = document.getElementById("replay-stream-box");
  if (streamBox) {
    streamBox.style.display = "block";
    streamBox.textContent =
      `[SPLUNK:${res.mode.toUpperCase()}] Pulled ${res.events_ingested} alerts -> Incidents: ${res.incident_ids.join(", ")}\n` +
      res.results
        .map((r) => `  • ${r.alert_id} [${r.severity.toUpperCase()} | Risk ${r.risk_score} | ML ${r.ml_anomaly_score}] ${r.title}`)
        .join("\n");
  }
  const out = document.getElementById("splunk-pull-output");
  if (out) {
    out.innerHTML = `<div class="code-block">${esc(
      JSON.stringify({ mode: res.mode, fallback_note: res.fallback_note, events_ingested: res.events_ingested, incident_ids: res.incident_ids }, null, 2)
    )}</div>`;
  }
  showToast(`Pulled & analyzed ${res.events_ingested} Splunk alerts!`);
  await refreshOverview();
}

document.getElementById("btn-splunk-quick-pull")?.addEventListener("click", pullSplunkBatch);

window.openIncident = function (incidentId) {
  state.selectedIncidentId = incidentId;
  switchTab("investigate");
};

document.getElementById("btn-reset-demo").addEventListener("click", async () => {
  await api("/api/system/reset-demo?seed_default=true", { method: "POST" });
  state.selectedIncidentId = null;
  document.getElementById("replay-stream-box").style.display = "none";
  showToast("Demo environment reset with baseline identity incident.");
  await refreshOverview();
});

document.getElementById("btn-auto-refresh").addEventListener("click", (e) => {
  if (state.autoRefreshTimer) {
    clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
    e.target.textContent = "Auto-Refresh: OFF";
  } else {
    state.autoRefreshTimer = setInterval(() => refreshOverview().catch(() => {}), 15000);
    e.target.textContent = "Auto-Refresh: ON (15s)";
    showToast("Live 15s auto-refresh enabled.");
  }
});

// --- TAB 2: INVESTIGATION & AI COPILOT ---
function renderAttackGraphSvg(graph) {
  state.lastGraph = graph;
  const host = document.getElementById("inv-attack-graph");
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  if (nodes.length <= 1) {
    host.innerHTML = `<div class="muted" style="padding:20px;">No entity graph edges available yet.</div>`;
    return;
  }

  const edgeStroke = cssVar("--border-bright", "#2d426d");
  const edgeLabelColor = cssVar("--text-muted", "#8b9ec2");
  const nodeBg = cssVar("--graph-node-bg", "#121e38");
  const centerBg = cssVar("--graph-center-bg", "#1e1b4b");
  const containedBg = cssVar("--graph-contained-bg", "#0d2b1f");
  const textColor = cssVar("--text", "#eef3fb");
  const accentColor = cssVar("--accent", "#38bdf8");
  const containedSub = cssVar("--low-text", "#86efac");

  const w = 540;
  const h = 250;
  const cx = w / 2;
  const cy = h / 2;
  const centerNode = nodes[0];
  const outer = nodes.slice(1);
  const pos = { [centerNode.id]: { x: cx, y: cy } };

  outer.forEach((n, idx) => {
    const angle = (idx / outer.length) * Math.PI * 2 - Math.PI / 2;
    const rx = 185;
    const ry = 88;
    pos[n.id] = { x: cx + Math.cos(angle) * rx, y: cy + Math.sin(angle) * ry };
  });

  const isContained = (st) => ["locked", "isolated", "quarantined", "sinkholed", "blocked", "contained", "resolved"].includes(st);

  const edgeSvg = edges
    .map((e) => {
      const a = pos[e.source];
      const b = pos[e.target];
      if (!a || !b) return "";
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2;
      return `<g>
        <line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="${edgeStroke}" stroke-width="1.6" stroke-dasharray="4 3"/>
        <text x="${mx.toFixed(1)}" y="${(my - 3).toFixed(1)}" text-anchor="middle" fill="${edgeLabelColor}" font-size="8.5">${esc(e.label)}</text>
      </g>`;
    })
    .join("");

  const nodeSvg = nodes
    .map((n, idx) => {
      const p = pos[n.id];
      const contained = isContained(n.status);
      const fill = idx === 0 ? centerBg : contained ? containedBg : nodeBg;
      const stroke = idx === 0 ? "#ef4444" : contained ? "#22c55e" : accentColor;
      const labelShort = n.label.length > 22 ? n.label.slice(0, 20) + ".." : n.label;
      return `<g>
        <title>${esc(n.kind)}: ${esc(n.label)} (${esc(n.status)})</title>
        <rect x="${(p.x - 62).toFixed(1)}" y="${(p.y - 18).toFixed(1)}" width="124" height="36" rx="9" fill="${fill}" stroke="${stroke}" stroke-width="1.6"/>
        <text x="${p.x.toFixed(1)}" y="${(p.y - 2).toFixed(1)}" text-anchor="middle" fill="${textColor}" font-size="9.5" font-weight="700">${esc(labelShort)}</text>
        <text x="${p.x.toFixed(1)}" y="${(p.y + 10).toFixed(1)}" text-anchor="middle" fill="${contained ? containedSub : edgeLabelColor}" font-size="8">${esc(n.sublabel)} · ${esc(n.status.toUpperCase())}</text>
      </g>`;
    })
    .join("");

  host.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:245px;display:block;">${edgeSvg}${nodeSvg}</svg>`;
}

async function loadInvestigationTab() {
  const incidents = await api("/api/incidents");
  state.incidents = incidents;
  const sel = document.getElementById("inv-incident-select");
  if (!incidents.length) {
    sel.innerHTML = `<option value="">No incidents</option>`;
    document.getElementById("inv-title").textContent = "No active incidents";
    return;
  }
  if (!state.selectedIncidentId || !incidents.some((i) => i.id === state.selectedIncidentId)) {
    state.selectedIncidentId = incidents[0].id;
  }
  sel.innerHTML = incidents
    .map(
      (i) =>
        `<option value="${esc(i.id)}" ${i.id === state.selectedIncidentId ? "selected" : ""}>${esc(
          i.id
        )} — [${esc(i.severity.toUpperCase())}] ${esc(i.title)}</option>`
    )
    .join("");
  await renderIncidentDetail(state.selectedIncidentId);
}

document.getElementById("inv-incident-select").addEventListener("change", async (e) => {
  state.selectedIncidentId = e.target.value;
  if (state.selectedIncidentId) await renderIncidentDetail(state.selectedIncidentId);
});

async function renderIncidentDetail(incidentId) {
  const [data, graph] = await Promise.all([
    api(`/api/incidents/${incidentId}`),
    api(`/api/incidents/${incidentId}/graph`),
  ]);
  const inc = data.incident;
  document.getElementById("inv-title").innerHTML = `${esc(inc.id)}: ${esc(inc.title)} ${sevBadge(inc.severity)} ${statusPill(inc.status)}`;
  document.getElementById("inv-meta").textContent = `Category: ${inc.category} | Risk Score: ${inc.risk_score}/100 | MITRE Chain: ${(inc.mitre_chain || []).join(" -> ")}`;
  document.getElementById("inv-entities").textContent = JSON.stringify(inc.entities, null, 2);

  renderAttackGraphSvg(graph);

  document.getElementById("inv-timeline").innerHTML = data.alerts
    .map(
      (a) => `
      <div class="timeline-item">
        <div style="display:flex;justify-content:space-between;gap:8px;">
          <strong>${esc(a.title)}</strong>
          <span>${sevBadge(a.severity)}</span>
        </div>
        <div class="muted mono">${esc(a.id)} · source=${esc(a.source)} · MITRE=[${esc((a.mitre_techniques || []).join(", "))}]</div>
        <div style="font-size:12.5px;margin-top:4px;">${esc(a.ai_triage_summary)}</div>
        <details style="margin-top:6px;">
          <summary class="muted" style="cursor:pointer;">View Raw Telemetry &amp; IOC Matches</summary>
          <pre class="code-block" style="margin-top:6px;">${esc(JSON.stringify({ raw_log: a.raw_log, ioc_matches: a.ioc_matches }, null, 2))}</pre>
        </details>
      </div>`
    )
    .join("");

  const brief = inc.ai_brief || {};
  document.getElementById("inv-ai-provider").textContent = brief.generated_by || "";
  const cmds = (brief.containment_commands || []).join("\n");
  const obsFacts = brief.observed_facts || [];
  const ragCites = brief.rag_citations || [];
  document.getElementById("inv-ai-brief").innerHTML = `
    <p style="margin:0 0 8px;"><strong>Executive Summary:</strong> ${esc(brief.executive_summary || "N/A")}</p>
    ${
      obsFacts.length
        ? `<div style="margin-bottom:8px;"><strong>Observed Facts (Evidence Grounded):</strong><ul style="margin:4px 0;padding-left:18px;">${obsFacts
            .map((f) => `<li class="mono" style="font-size:11.5px;">${esc(f)}</li>`)
            .join("")}</ul></div>`
        : ""
    }
    <p style="margin:0 0 8px;"><strong>Hypothesis:</strong> ${esc(brief.root_cause_hypothesis || "N/A")}</p>
    <div><strong>Recommended Actions (Requires Human Approval):</strong>
      <ul style="margin:4px 0 8px;padding-left:18px;">
        ${(brief.recommended_actions || []).map((x) => `<li>${esc(x)}</li>`).join("")}
      </ul>
    </div>
    ${
      ragCites.length
        ? `<details style="margin:8px 0;"><summary class="muted" style="cursor:pointer;">RAG Knowledge Base &amp; Splunk SPL Citations (${ragCites.length})</summary>${ragCites
            .map(
              (c) =>
                `<div class="card" style="padding:8px;margin-top:6px;"><strong>${esc(c.doc_id)}: ${esc(
                  c.title
                )}</strong><div class="muted" style="margin:3px 0;">${esc(c.guidance)}</div><div class="code-block">${esc(
                  c.spl_query
                )}</div></div>`
            )
            .join("")}</details>`
        : ""
    }
    ${cmds ? `<div class="code-block">${esc(cmds)}</div>` : ""}
  `;

  const recPbs = data.recommended_playbooks || [];
  document.getElementById("inv-soar-actions").innerHTML = recPbs
    .map(
      (pb) => `
      <button class="btn btn-sm" onclick="triggerIncidentPlaybook('${esc(pb.id)}', '${esc(inc.id)}', 'dry_run')">
        Dry-Run: ${esc(pb.name)}
      </button>
      <button class="btn btn-danger btn-sm" onclick="approveAndRunPlaybook('${esc(pb.id)}', '${esc(inc.id)}')">
        Human-Approve &amp; Execute: ${esc(pb.id)}
      </button>`
    )
    .join("");

  const runs = data.playbook_runs || [];
  document.getElementById("inv-soar-output").innerHTML = runs.length
    ? `<div class="code-block">${esc(
        runs[0].steps_log.map((s) => `[Step ${s.step}] ${s.action} -> ${s.target} => ${s.result}`).join("\n")
      )}</div>`
    : "";
}

window.approveAndRunPlaybook = async function (playbookId, incidentId) {
  const res = await api(`/api/playbooks/${playbookId}/approve`, {
    method: "POST",
    body: JSON.stringify({ incident_id: incidentId, approved_by: "Tier-2 SOC Lead", note: "Analyst verified evidence & approved" }),
  });
  showToast(`Approved & executed ${res.playbook_id}!`);
  await renderIncidentDetail(incidentId);
  await refreshOverview();
};

window.triggerIncidentPlaybook = async function (playbookId, incidentId, mode) {
  const res = await api("/api/playbooks/run", {
    method: "POST",
    body: JSON.stringify({ playbook_id: playbookId, incident_id: incidentId, mode }),
  });
  showToast(`Playbook ${res.playbook_id} (${res.mode}) completed!`);
  await renderIncidentDetail(incidentId);
  await refreshOverview();
};

document.getElementById("btn-run-ai-brief").addEventListener("click", async () => {
  if (!state.selectedIncidentId) return;
  showToast("Running AI deep analysis...");
  await api("/api/ai/investigate", {
    method: "POST",
    body: JSON.stringify({ incident_id: state.selectedIncidentId }),
  });
  await renderIncidentDetail(state.selectedIncidentId);
  showToast("AI Investigation Brief updated.");
});

document.getElementById("btn-export-report").addEventListener("click", async () => {
  if (!state.selectedIncidentId) return;
  const report = await api(`/api/incidents/${state.selectedIncidentId}/export`);
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${state.selectedIncidentId}-forensics-report.json`;
  a.click();
  URL.revokeObjectURL(a.href);
  showToast(`Exported ${state.selectedIncidentId} forensics report.`);
});

document.getElementById("btn-mark-investigating").addEventListener("click", async () => {
  if (!state.selectedIncidentId) return;
  await api(`/api/incidents/${state.selectedIncidentId}`, {
    method: "PATCH",
    body: JSON.stringify({ status: "investigating" }),
  });
  await renderIncidentDetail(state.selectedIncidentId);
  await refreshOverview();
});

document.getElementById("btn-mark-resolved").addEventListener("click", async () => {
  if (!state.selectedIncidentId) return;
  await api(`/api/incidents/${state.selectedIncidentId}`, {
    method: "PATCH",
    body: JSON.stringify({ status: "resolved" }),
  });
  await renderIncidentDetail(state.selectedIncidentId);
  await refreshOverview();
});

async function sendCopilotMessage(question) {
  if (!question.trim()) return;
  const chat = document.getElementById("copilot-chat");
  chat.innerHTML += `<div class="chat-msg chat-user">${esc(question)}</div>`;
  chat.scrollTop = chat.scrollHeight;
  const res = await api("/api/ai/chat", {
    method: "POST",
    body: JSON.stringify({ incident_id: state.selectedIncidentId, question }),
  });
  chat.innerHTML += `<div class="chat-msg chat-ai"><div class="muted mono" style="margin-bottom:4px;">${esc(res.provider)}</div>${esc(res.answer)}</div>`;
  chat.scrollTop = chat.scrollHeight;
}

document.getElementById("btn-copilot-send").addEventListener("click", () => {
  const inp = document.getElementById("copilot-input");
  const q = inp.value;
  inp.value = "";
  sendCopilotMessage(q);
});
document.getElementById("copilot-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("btn-copilot-send").click();
});
document.querySelectorAll(".copilot-prompt").forEach((b) => {
  b.addEventListener("click", () => sendCopilotMessage(b.dataset.q));
});

// --- TAB 3: THREAT INTEL & MITRE ---
async function loadIntelTab() {
  const q = document.getElementById("ioc-search").value || "";
  const t = document.getElementById("ioc-type-filter").value || "";
  const [iocs, mitre] = await Promise.all([
    api(`/api/iocs?search=${encodeURIComponent(q)}&ioc_type=${encodeURIComponent(t)}`),
    api("/api/mitre"),
  ]);
  document.getElementById("ioc-table-body").innerHTML = iocs
    .map(
      (i) => `
      <tr>
        <td class="mono">${esc(i.indicator)}</td>
        <td>${esc(i.ioc_type)}</td>
        <td>${sevBadge(i.threat_level)}</td>
        <td class="mono">${i.confidence}%</td>
        <td class="muted">${esc(i.source_feed)}</td>
        <td class="mono">${esc((i.mitre_techniques || []).join(", "))}</td>
        <td class="mono">${i.hit_count}</td>
        <td class="muted">${esc(i.description)}</td>
      </tr>`
    )
    .join("");

  document.getElementById("mitre-grid").innerHTML = mitre
    .map(
      (col) => `
      <div class="mitre-col">
        <div class="mitre-tactic">${esc(col.tactic)}</div>
        ${col.techniques
          .map(
            (t) => `
            <div class="mitre-tech ${t.alert_count > 0 ? "hit-" + esc(t.max_severity) : ""}">
              <div style="display:flex;justify-content:space-between;">
                <span class="mono" style="font-weight:700;">${esc(t.id)}</span>
                <span class="mono">${t.alert_count} hits</span>
              </div>
              <div style="margin-top:2px;">${esc(t.name)}</div>
            </div>`
          )
          .join("")}
      </div>`
    )
    .join("");
}

document.getElementById("ioc-search").addEventListener("input", () => loadIntelTab());
document.getElementById("ioc-type-filter").addEventListener("change", () => loadIntelTab());

document.getElementById("btn-enrich").addEventListener("click", async () => {
  const query = document.getElementById("enrich-input").value.trim();
  if (!query) return;
  const res = await api("/api/iocs/enrich", { method: "POST", body: JSON.stringify({ query }) });
  document.getElementById("enrich-results").innerHTML = res.results.length
    ? res.results
        .map(
          (r) => `
          <div class="card" style="padding:10px;margin-bottom:8px;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong class="mono">${esc(r.indicator)} (${esc(r.ioc_type)})</strong>
              <span>${sevBadge(r.threat_level)} · <strong>${esc(r.verdict.toUpperCase())}</strong> (${r.confidence}%)</span>
            </div>
            <div class="muted" style="margin-top:4px;">${esc(r.description)}</div>
            <div class="mono muted" style="margin-top:4px;">Context: ${esc(JSON.stringify(r.context))}</div>
          </div>`
        )
        .join("")
    : `<div class="muted">No extractable indicators found in input.</div>`;
});

document.getElementById("btn-add-ioc").addEventListener("click", async () => {
  const indicator = document.getElementById("new-ioc-val").value.trim();
  if (!indicator) return showToast("Enter an indicator first.");
  await api("/api/iocs", {
    method: "POST",
    body: JSON.stringify({
      indicator,
      ioc_type: document.getElementById("new-ioc-type").value,
      threat_level: document.getElementById("new-ioc-sev").value,
      tags: document.getElementById("new-ioc-tags").value.split(",").map((s) => s.trim()).filter(Boolean),
      mitre_techniques: document.getElementById("new-ioc-mitre").value.split(",").map((s) => s.trim()).filter(Boolean),
      description: document.getElementById("new-ioc-desc").value.trim(),
    }),
  });
  document.getElementById("new-ioc-val").value = "";
  showToast(`IOC ${indicator} saved.`);
  loadIntelTab();
});

// --- TAB 4: SOAR PLAYBOOKS & AUDIT ---
async function loadSoarTab() {
  const [pbData, incs, audits] = await Promise.all([
    api("/api/playbooks"),
    api("/api/incidents"),
    api("/api/audit"),
  ]);
  state.playbooks = pbData.playbooks;

  const sel = document.getElementById("soar-target-incident");
  sel.innerHTML = incs.length
    ? incs.map((i) => `<option value="${esc(i.id)}">${esc(i.id)} — ${esc(i.title)}</option>`).join("")
    : `<option value="">(No open incidents — standalone simulation)</option>`;

  document.getElementById("playbooks-grid").innerHTML = pbData.playbooks
    .map(
      (pb) => `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <span class="badge sev-info">${esc(pb.trigger_category)}</span>
          <span class="mono muted">${esc(pb.id)}</span>
        </div>
        <div style="font-weight:700;margin-top:6px;">${esc(pb.name)}</div>
        <div class="muted" style="margin:4px 0 8px;">${esc(pb.description)}</div>
        <div class="switch-row">
          <label><input type="checkbox" ${pb.enabled ? "checked" : ""} onchange="togglePlaybookFlag('${esc(pb.id)}', 'enabled', this.checked)" /> Enabled</label>
          <label><input type="checkbox" ${pb.auto_execute ? "checked" : ""} onchange="togglePlaybookFlag('${esc(pb.id)}', 'auto_execute', this.checked)" /> Auto-Execute</label>
        </div>
        <ol style="padding-left:18px;margin:0 0 12px;font-size:12px;">
          ${pb.steps.map((s) => `<li>${esc(s.action)}</li>`).join("")}
        </ol>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-sm" onclick="runSoarFromTab('${esc(pb.id)}', 'dry_run')">Dry-Run</button>
          <button class="btn btn-danger btn-sm" onclick="runSoarFromTab('${esc(pb.id)}', 'simulate_live')">Execute Containment</button>
        </div>
      </div>`
    )
    .join("");

  document.getElementById("playbook-runs-list").innerHTML = pbData.runs.length
    ? pbData.runs
        .map(
          (r) => `
          <div style="border-bottom:1px solid var(--border);padding:8px 0;">
            <div style="display:flex;justify-content:space-between;">
              <strong>${esc(r.playbook_name)}</strong>
              ${statusPill(r.mode === "simulate_live" ? "contained" : "investigating")}
            </div>
            <div class="muted mono">${esc(r.id)} · Target=${esc(r.incident_id || "standalone")} · ${esc(r.mode)}</div>
            <pre class="code-block" style="margin-top:6px;">${esc(
              r.steps_log.map((s) => `[${s.step}] ${s.action} (${s.target}) -> ${s.result}`).join("\n")
            )}</pre>
          </div>`
        )
        .join("")
    : `<div class="muted">No playbook runs recorded yet.</div>`;

  document.getElementById("audit-body").innerHTML = audits
    .map(
      (a) => `
      <tr>
        <td class="mono">${esc(a.actor)}</td>
        <td class="mono">${esc(a.action)}</td>
        <td class="mono">${esc(a.target)}</td>
        <td class="muted">${esc(a.details)}</td>
      </tr>`
    )
    .join("");
}

window.togglePlaybookFlag = async function (pbId, field, value) {
  await api(`/api/playbooks/${pbId}`, {
    method: "PATCH",
    body: JSON.stringify({ [field]: value }),
  });
  showToast(`Playbook ${pbId} ${field}=${value}`);
  await refreshOverview();
};

window.runSoarFromTab = async function (pbId, mode) {
  const incId = document.getElementById("soar-target-incident").value || null;
  await api("/api/playbooks/run", {
    method: "POST",
    body: JSON.stringify({ playbook_id: pbId, incident_id: incId, mode }),
  });
  showToast(`Executed ${pbId} (${mode})`);
  await loadSoarTab();
  await refreshOverview();
};

// --- TAB 5: AI SETTINGS & LOG INGESTION ---
const LOG_PRESETS = {
  okta: {
    source: "okta",
    payload: {
      event_type: "user.session.start",
      user: "alex.mercer@acme-corp.io",
      src_ip: "91.214.124.88",
      geo_distance_km: 8400,
      travel_minutes: 10,
      impossible_travel: true,
      outcome: "SUCCESS",
    },
  },
  edr: {
    source: "crowdstrike",
    payload: {
      event_type: "process_rollup2",
      user: "finance.admin@acme-corp.io",
      host: "WS-EXEC-09",
      parent_process: "winword.exe",
      process: "powershell.exe -EncodedCommand ZQBjAGgAbwAgAC0A",
      command_line: "vssadmin.exe delete shadows /all /quiet",
      remote_ip: "45.142.212.61",
    },
  },
  cloud: {
    source: "aws_cloudtrail",
    payload: {
      eventName: "GetObject",
      iam_user: "ci-deploy-bot",
      s3_bucket: "corp-payroll-exports",
      objects_downloaded: 3100,
      src_ip: "185.220.101.47",
    },
  },
};

function applyPreset(name) {
  const p = LOG_PRESETS[name];
  document.getElementById("ingest-source").value = p.source;
  document.getElementById("ingest-payload").value = JSON.stringify(p.payload, null, 2);
}
document.querySelectorAll(".preset-log").forEach((b) => {
  b.addEventListener("click", () => applyPreset(b.dataset.preset));
});
applyPreset("edr");

async function loadSettingsTab() {
  const [cfg, sp] = await Promise.all([api("/api/settings/llm"), api("/api/splunk/config")]);
  document.getElementById("llm-provider").value = cfg.provider;
  document.getElementById("llm-model").value = cfg.model;
  document.getElementById("llm-endpoint").value = cfg.endpoint_url || "";
  document.getElementById("llm-status-msg").textContent = cfg.has_api_key
    ? `API Key configured (${cfg.api_key_preview})`
    : "No remote API key stored (Local Fallback active if needed)";

  document.getElementById("splunk-mode").value = sp.mode;
  document.getElementById("splunk-url").value = sp.base_url;
  document.getElementById("splunk-index").value = sp.default_index;
  document.getElementById("splunk-spl").value = sp.spl_query;
  document.getElementById("splunk-status-msg").textContent = sp.has_token
    ? `Token stored (${sp.token_preview})`
    : `Mode: ${sp.mode.toUpperCase()}`;
}

document.getElementById("btn-save-splunk")?.addEventListener("click", async () => {
  const res = await api("/api/splunk/config", {
    method: "PUT",
    body: JSON.stringify({
      mode: document.getElementById("splunk-mode").value,
      base_url: document.getElementById("splunk-url").value,
      default_index: document.getElementById("splunk-index").value,
      spl_query: document.getElementById("splunk-spl").value,
      verify_ssl: false,
      api_token: document.getElementById("splunk-token").value || null,
    }),
  });
  document.getElementById("splunk-token").value = "";
  showToast(`Splunk collector saved (${res.mode})`);
  await loadSettingsTab();
});

document.getElementById("btn-pull-splunk")?.addEventListener("click", pullSplunkBatch);

document.getElementById("btn-save-llm").addEventListener("click", async () => {
  const res = await api("/api/settings/llm", {
    method: "PUT",
    body: JSON.stringify({
      provider: document.getElementById("llm-provider").value,
      model: document.getElementById("llm-model").value,
      endpoint_url: document.getElementById("llm-endpoint").value,
      api_key: document.getElementById("llm-key").value || null,
    }),
  });
  document.getElementById("llm-key").value = "";
  showToast(`AI Engine updated to ${res.provider} (${res.model})`);
  await loadSettingsTab();
  await refreshOverview();
});

document.getElementById("btn-ingest-log").addEventListener("click", async () => {
  const source = document.getElementById("ingest-source").value.trim() || "custom";
  const scenarioId = document.getElementById("ingest-scenario").value.trim() || null;
  const rawText = document.getElementById("ingest-payload").value.trim();
  let rawLog = rawText;
  try {
    rawLog = JSON.parse(rawText);
  } catch {
    // keep raw string
  }
  const res = await api("/api/ingest", {
    method: "POST",
    body: JSON.stringify({
      source,
      raw_log: rawLog,
      scenario_id: scenarioId,
      tenant_id: currentTenant() || "acme-corp",
      auto_correlate: true,
    }),
  });
  document.getElementById("ingest-result").innerHTML = `<div class="code-block">${esc(JSON.stringify(res, null, 2))}</div>`;
  showToast(`Ingested ${res.alert_id} (${res.severity.toUpperCase()})`);
  await refreshOverview();
});

// --- COMMAND PALETTE (Ctrl+K) ---
const cmdBackdrop = document.getElementById("cmd-modal-backdrop");
const cmdInput = document.getElementById("cmd-search-input");

function renderCmdResults(q = "") {
  const ql = q.toLowerCase();
  const items = [];
  for (const inc of state.incidents || []) {
    items.push({ label: `${inc.id}: ${inc.title}`, kind: "Incident", action: () => openIncident(inc.id) });
  }
  for (const s of state.scenarios || []) {
    items.push({ label: `Simulate: ${s.name}`, kind: "Scenario", action: () => runScenario(s.id, null) });
  }
  items.push({ label: "Switch Theme: Obsidian Dark", kind: "Theme", action: () => applyTheme("obsidian") });
  items.push({ label: "Switch Theme: Cyber Indigo", kind: "Theme", action: () => applyTheme("cyber") });
  items.push({ label: "Switch Theme: Executive Daylight", kind: "Theme", action: () => applyTheme("light") });
  items.push({ label: "Go to Threat Intel & MITRE ATT&CK", kind: "Tab", action: () => switchTab("intel") });
  items.push({ label: "Go to SOAR Playbooks & Audit", kind: "Tab", action: () => switchTab("soar") });
  items.push({ label: "Go to AI Settings & Log Ingestion", kind: "Tab", action: () => switchTab("settings") });

  const matched = items.filter((x) => !ql || x.label.toLowerCase().includes(ql) || x.kind.toLowerCase().includes(ql)).slice(0, 12);
  const host = document.getElementById("cmd-results");
  host.innerHTML = matched
    .map(
      (m, idx) =>
        `<div class="cmd-item" data-cmd-idx="${idx}"><span>${esc(m.label)}</span><span class="badge sev-info">${esc(m.kind)}</span></div>`
    )
    .join("");
  host.querySelectorAll(".cmd-item").forEach((el, idx) => {
    el.addEventListener("click", () => {
      cmdBackdrop.classList.remove("open");
      matched[idx].action();
    });
  });
}

function openCmdPalette() {
  cmdBackdrop.classList.add("open");
  cmdInput.value = "";
  renderCmdResults("");
  setTimeout(() => cmdInput.focus(), 20);
}

document.getElementById("btn-open-cmd").addEventListener("click", openCmdPalette);
cmdBackdrop.addEventListener("click", (e) => {
  if (e.target === cmdBackdrop) cmdBackdrop.classList.remove("open");
});
cmdInput.addEventListener("input", () => renderCmdResults(cmdInput.value));
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openCmdPalette();
  } else if (e.key === "Escape") {
    cmdBackdrop.classList.remove("open");
  }
});

// Initialize on load
refreshOverview().catch((e) => showToast(`Init error: ${e.message}`));
