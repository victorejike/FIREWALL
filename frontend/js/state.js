/**
 * Central client-side dashboard state store with simple pub/sub updates.
 */

export const state = {
  backend: "simulation",
  activeProfile: "default",
  profiles: [],
  defaults: { inbound: "block", outbound: "allow" },
  stats: {
    total_events: 0,
    allowed_events: 0,
    blocked_events: 0,
    total_bytes: 0,
    active_bans: 0,
    unacknowledged_alerts: 0,
    top_blocked_sources: [],
  },
  events: [],
  eventFilter: "all",
  rules: [],
  bans: [],
  alerts: [],
  sseConnected: false,
};

const listeners = new Set();

export function subscribeState(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function notifyState() {
  for (const listener of listeners) {
    listener(state);
  }
}

export function updateState(patch) {
  Object.assign(state, patch);
  notifyState();
}

export function pushLivePacket(sseItem) {
  const ev = sseItem?.event;
  const dec = sseItem?.decision;
  if (!ev || !dec) return;
  const normalized = {
    timestamp_ms: ev.timestamp_ms,
    action: dec.action,
    protocol: ev.protocol,
    src_ip: ev.src_ip,
    src_port: ev.src_port,
    dst_ip: ev.dst_ip,
    dst_port: ev.dst_port,
    reason: dec.reason,
    length: ev.length || 64,
  };
  state.events = [normalized, ...state.events].slice(0, 120);
  state.stats = {
    ...state.stats,
    total_events: Number(state.stats.total_events || 0) + 1,
    allowed_events: Number(state.stats.allowed_events || 0) + (dec.action === "allow" ? 1 : 0),
    blocked_events: Number(state.stats.blocked_events || 0) + (dec.action === "block" ? 1 : 0),
    total_bytes: Number(state.stats.total_bytes || 0) + Number(ev.length || 64),
  };
  if (Array.isArray(sseItem.alerts) && sseItem.alerts.length > 0) {
    state.stats.unacknowledged_alerts =
      Number(state.stats.unacknowledged_alerts || 0) + sseItem.alerts.length;
  }
  notifyState();
}
