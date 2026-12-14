const ua = navigator.userAgent || "";
const detectedOS = /iPhone|iPad|iPod/i.test(ua) ? "iOS" : "Android";
document.getElementById("dev-os").value = detectedOS;
const savedName = localStorage.getItem("sentinel_phone_name");
document.getElementById("dev-name").value =
  savedName || (detectedOS === "iOS" ? "iPhone-Endpoint" : "Android-Phone");

const urlParams = new URLSearchParams(window.location.search);
const urlParamTok = urlParams.get("token");
if (urlParamTok && window.history && window.history.replaceState) {
  window.history.replaceState({}, document.title, window.location.pathname);
}
try {
  localStorage.removeItem("sentinel_collector_token");
} catch {}
const urlTok = urlParamTok || sessionStorage.getItem("sentinel_collector_token") || "";
document.getElementById("dev-token").value = urlTok;

let timer = null;
let enrolledOnce = false;

function logLine(msg) {
  const el = document.getElementById("log-out");
  el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\n` + el.textContent;
}

async function gatherDeviceSnapshot(eventType, extra = {}) {
  const navConn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  let battery = null;
  if (navigator.getBattery) {
    try {
      const b = await navigator.getBattery();
      battery = { level_pct: Math.round(b.level * 100), charging: b.charging };
    } catch {}
  }
  return {
    source: `mobile:${document.getElementById("dev-os").value.toLowerCase()}`,
    event_type: eventType,
    host: document.getElementById("dev-name").value.trim(),
    os_type: document.getElementById("dev-os").value,
    platform: navigator.platform || "mobile",
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
    language: navigator.language || "en",
    screen: `${window.screen.width}x${window.screen.height}`,
    online: navigator.onLine,
    network: navConn
      ? { effectiveType: navConn.effectiveType, downlinkMbps: navConn.downlink, rttMs: navConn.rtt }
      : null,
    battery,
    user_agent: ua,
    ...extra,
  };
}

async function shipEvents(events) {
  const hostname = document.getElementById("dev-name").value.trim() || "Mobile-Device";
  localStorage.setItem("sentinel_phone_name", hostname);
  const osType = document.getElementById("dev-os").value;
  const tenant = document.getElementById("dev-tenant").value.trim() || "acme-corp";
  const collTok = document.getElementById("dev-token").value.trim();
  if (collTok) sessionStorage.setItem("sentinel_collector_token", collTok);

  const headers = { "Content-Type": "application/json" };
  if (collTok) headers["X-Collector-Token"] = collTok;

  const resp = await fetch("/api/collectors/endpoint", {
    method: "POST",
    headers,
    body: JSON.stringify({
      hostname,
      os_type: osType,
      ip_address: "mobile-client",
      agent_version: "1.2.0-mobile-web",
      tenant_id: tenant,
      events,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    logLine(`Error (${resp.status}): ${data.detail || "Authentication failed"}`);
    return;
  }
  document.getElementById("agent-id-label").textContent = data.agent_id || hostname;

  const pill = document.getElementById("status-pill");
  const banner = document.getElementById("iso-banner");
  if (data.device_status === "isolated") {
    pill.className = "pill isolated";
    pill.textContent = "Isolated";
    banner.style.display = "block";
  } else {
    pill.className = "pill online";
    pill.textContent = "Online";
    banner.style.display = "none";
  }
  logLine(`Shipped ${data.events_received} event(s) | status=${data.device_status} | alerts=${data.alerts_created}`);
}

document.getElementById("btn-connect").addEventListener("click", async () => {
  if (timer) clearInterval(timer);
  const ev = await gatherDeviceSnapshot(enrolledOnce ? "mobile_heartbeat_checkin" : "mobile_device_enrolled");
  enrolledOnce = true;
  await shipEvents([ev]);
  timer = setInterval(async () => {
    try {
      await shipEvents([{ source: "endpoint:heartbeat", event_type: "agent_heartbeat", message: "Mobile agent heartbeat" }]);
    } catch (e) {
      logLine(`Heartbeat error: ${e.message}`);
    }
  }, 20000);
});

document.getElementById("btn-checkin").addEventListener("click", async () => {
  const ev = await gatherDeviceSnapshot("mobile_security_posture_checkin");
  await shipEvents([ev]);
});

document.getElementById("btn-report-phish").addEventListener("click", async () => {
  const suspicious = prompt("Paste suspicious URL, SMS domain, or message to analyze:", "http://invoice-portal-verify.top/login");
  if (!suspicious) return;
  const ev = await gatherDeviceSnapshot("mobile_phishing_report", {
    message: `User reported suspicious mobile SMS/link: ${suspicious}`,
    callback_domain: suspicious.replace(/^https?:\/\//i, "").split("/")[0],
    severity_hint: "high",
  });
  await shipEvents([ev]);
});

window.addEventListener("online", async () => {
  if (enrolledOnce) await shipEvents([await gatherDeviceSnapshot("mobile_network_reconnected")]);
});
