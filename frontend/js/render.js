/**
 * DOM renderers driven cleanly by central dashboard state.
 */

import { actionBadgeClass, escapeHtml, formatBytes, formatTime, severityBadgeClass } from "./formatters.js";

export function renderKpis(state) {
  const s = state.stats || {};
  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val ?? 0);
  };
  setText("kpi-total", s.total_events || 0);
  setText("kpi-allowed", s.allowed_events || 0);
  setText("kpi-blocked", s.blocked_events || 0);
  setText("kpi-bans", state.bans?.length ?? s.active_bans ?? 0);
  setText("kpi-alerts", s.unacknowledged_alerts || 0);

  const backendPill = document.getElementById("backend-pill");
  if (backendPill) {
    backendPill.textContent = `backend: ${state.backend} (${formatBytes(s.total_bytes || 0)})`;
  }

  const conn = document.getElementById("conn-badge");
  if (conn) {
    conn.textContent = state.sseConnected ? "Live Stream" : "Polling / Idle";
    conn.className = `badge ${state.sseConnected ? "badge-ok" : "badge-muted"}`;
  }
}

export function renderProfilesSelect(state) {
  const sel = document.getElementById("profile-select");
  if (!sel) return;
  const profiles = state.profiles.length > 0 ? state.profiles : [state.activeProfile];
  sel.innerHTML = profiles
    .map((p) => `<option value="${escapeHtml(p)}"${p === state.activeProfile ? " selected" : ""}>${escapeHtml(p)}</option>`)
    .join("");
}
