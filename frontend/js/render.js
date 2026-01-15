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

export function renderTrafficMix(state) {
  const container = document.getElementById("traffic-bars");
  if (container) {
    const s = state.stats || {};
    const total = Math.max(1, Number(s.total_events || 0));
    const allowPct = Math.round(((s.allowed_events || 0) / total) * 100);
    const blockPct = Math.round(((s.blocked_events || 0) / total) * 100);

    const protoCounts = { tcp: 0, udp: 0, icmp: 0 };
    for (const ev of state.events || []) {
      const p = String(ev.protocol || "").toLowerCase();
      if (p in protoCounts) protoCounts[p] += 1;
    }
    const evTotal = Math.max(1, (state.events || []).length);
    const tcpPct = Math.round((protoCounts.tcp / evTotal) * 100);
    const udpPct = Math.round((protoCounts.udp / evTotal) * 100);
    const icmpPct = Math.round((protoCounts.icmp / evTotal) * 100);

    const barRow = (label, pct, cls = "") => `
      <div class="bar-row">
        <div class="bar-meta"><span>${label}</span><span class="mono">${pct}%</span></div>
        <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
      </div>`;

    container.innerHTML = [
      barRow(`Allowed (${s.allowed_events || 0})`, allowPct, "allow"),
      barRow(`Blocked (${s.blocked_events || 0})`, blockPct, "block"),
      barRow("TCP", tcpPct),
      barRow("UDP", udpPct),
      barRow("ICMP", icmpPct),
    ].join("");
  }

  const list = document.getElementById("top-blocked-list");
  if (list) {
    const top = state.stats?.top_blocked_sources || [];
    if (top.length === 0) {
      list.innerHTML = '<li class="mini-item"><span class="muted-meta">No blocked sources recorded</span></li>';
    } else {
      list.innerHTML = top
        .map(
          (item) =>
            `<li class="mini-item"><span class="mono">${escapeHtml(item.src_ip)}</span><span class="badge badge-block">${escapeHtml(item.blocked_count)}</span></li>`
        )
        .join("");
    }
  }
}

export function renderRulesTable(state) {
  const defaultsEl = document.getElementById("policy-defaults");
  if (defaultsEl) {
    const defs = state.defaults || { inbound: "block", outbound: "allow" };
    defaultsEl.textContent = `default inbound: ${defs.inbound} | outbound: ${defs.outbound}`;
  }

  const tbody = document.getElementById("rules-tbody");
  if (!tbody) return;
  const rules = state.rules || [];
  if (rules.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No firewall rules defined in active profile.</td></tr>';
    return;
  }

  tbody.innerHTML = rules
    .map((rule) => {
      const port = rule.dst_port !== null && rule.dst_port !== undefined ? `:${rule.dst_port}` : ":*";
      const cidr = rule.src_cidr ? ` from ${rule.src_cidr}` : "";
      const matchStr = `${String(rule.protocol || "any").toUpperCase()}${port}${cidr} (${rule.direction || "inbound"})`;
      const stateBadge = rule.enabled ? '<span class="badge badge-ok">ON</span>' : '<span class="badge badge-muted">OFF</span>';
      return `<tr>
        <td class="mono">${escapeHtml(rule.priority)}</td>
        <td class="mono">${escapeHtml(rule.id)}</td>
        <td><span class="badge ${actionBadgeClass(rule.action)}">${escapeHtml(rule.action)}</span></td>
        <td class="mono">${escapeHtml(matchStr)}</td>
        <td>${stateBadge}</td>
        <td class="actions-cell">
          <button class="btn btn-sm btn-ghost" data-rule-toggle="${escapeHtml(rule.id)}" type="button">${rule.enabled ? "Disable" : "Enable"}</button>
          <button class="btn btn-sm btn-danger" data-rule-delete="${escapeHtml(rule.id)}" type="button">Delete</button>
        </td>
      </tr>`;
    })
    .join("");
}

export function renderBansList(state) {
  const ul = document.getElementById("bans-list");
  if (!ul) return;
  const bans = state.bans || [];
  if (bans.length === 0) {
    ul.innerHTML = '<li class="mini-item"><span class="muted-meta">No active IP bans</span></li>';
    return;
  }
  ul.innerHTML = bans
    .map(
      (b) => `<li class="mini-item">
        <div>
          <strong class="mono">${escapeHtml(b.ip)}</strong>
          <div class="muted-meta">${escapeHtml(b.reason || "Blocked")}</div>
        </div>
        <button class="btn btn-sm btn-ghost" data-unban-ip="${escapeHtml(b.ip)}" type="button">Unban</button>
      </li>`
    )
    .join("");
}

export function renderAlertsList(state) {
  const ul = document.getElementById("alerts-list");
  if (!ul) return;
  const alerts = state.alerts || [];
  if (alerts.length === 0) {
    ul.innerHTML = '<li class="mini-item"><span class="muted-meta">No IDS alerts triggered</span></li>';
    return;
  }
  ul.innerHTML = alerts
    .slice(0, 15)
    .map((a) => {
      const ackBtn = a.acknowledged
        ? '<span class="badge badge-ok">ACK</span>'
        : `<button class="btn btn-sm btn-ghost" data-ack-alert="${escapeHtml(a.id)}" type="button">Ack</button>`;
      return `<li class="mini-item">
        <div>
          <span class="badge ${severityBadgeClass(a.severity)}">${escapeHtml(a.severity)}</span>
          <strong class="mono">${escapeHtml(a.src_ip)}</strong>
          <div class="muted-meta">${escapeHtml(a.summary)}</div>
        </div>
        ${ackBtn}
      </li>`;
    })
    .join("");
}

export function renderAll(state) {
  renderKpis(state);
  renderProfilesSelect(state);
  renderEventsTable(state);
  renderTrafficMix(state);
  renderRulesTable(state);
  renderBansList(state);
  renderAlertsList(state);
}
