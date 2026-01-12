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

export function renderEventsTable(state) {
  const tbody = document.getElementById("events-tbody");
  if (!tbody) return;
  const filter = state.eventFilter || "all";
  const rows = (state.events || []).filter((ev) => filter === "all" || ev.action === filter);

  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No packet events captured yet. Click "Inject Demo Burst" or run fwctl simulate.</td></tr>';
    return;
  }

  tbody.innerHTML = rows
    .slice(0, 60)
    .map((ev) => {
      const badge = actionBadgeClass(ev.action);
      return `<tr>
        <td class="mono">${escapeHtml(formatTime(ev.timestamp_ms))}</td>
        <td><span class="badge ${badge}">${escapeHtml(ev.action)}</span></td>
        <td class="mono">${escapeHtml(String(ev.protocol || "").toUpperCase())}</td>
        <td class="mono">${escapeHtml(ev.src_ip)}:${escapeHtml(ev.src_port || 0)}</td>
        <td class="mono">${escapeHtml(ev.dst_ip)}:${escapeHtml(ev.dst_port || 0)}</td>
        <td>${escapeHtml(ev.reason)}</td>
      </tr>`;
    })
    .join("");
}
