/**
 * HTTP API client and optional X-API-Key helper for Ejicode Firewall dashboard.
 */

const STORAGE_KEY = "ejicode_firewall_api_key";

export function getApiKey() {
  try {
    return window.localStorage.getItem(STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function setApiKey(key) {
  try {
    const trimmed = String(key || "").trim();
    if (trimmed) {
      window.localStorage.setItem(STORAGE_KEY, trimmed);
    } else {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted contexts
  }
}

export async function apiFetch(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  const key = getApiKey();
  if (key) {
    headers["X-API-Key"] = key;
  }

  const response = await fetch(path, { ...options, headers });
  const text = await response.text();
  let payload = {};
  try {
    payload = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`Invalid server response (${response.status})`);
  }

  if (!response.ok || payload.success === false) {
    throw new Error(payload.error || `Request failed (${response.status})`);
  }
  return payload;
}

export const fetchHealth = () => apiFetch("/api/health");
export const fetchStats = () => apiFetch("/api/stats");
export const fetchProfiles = () => apiFetch("/api/profiles");
export const fetchRules = () => apiFetch("/api/rules");
export const fetchBans = () => apiFetch("/api/bans");

export function fetchEvents({ action = "", limit = 60 } = {}) {
  const qs = new URLSearchParams({ limit: String(limit) });
  if (action && action !== "all") {
    qs.set("action", action);
  }
  return apiFetch(`/api/events?${qs.toString()}`);
}

export function fetchAlerts({ unacknowledged = false, limit = 30 } = {}) {
  const qs = new URLSearchParams({
    limit: String(limit),
    unacknowledged: unacknowledged ? "true" : "false",
  });
  return apiFetch(`/api/alerts?${qs.toString()}`);
}

export const fetchPolicyPreview = () => apiFetch("/api/enforcer/preview");

export const ingestPackets = (packets) =>
  apiFetch("/api/events/ingest", { method: "POST", body: JSON.stringify({ packets }) });

export const switchProfile = (profile) =>
  apiFetch("/api/profiles/switch", { method: "POST", body: JSON.stringify({ profile }) });

export const addRule = (rule) =>
  apiFetch("/api/rules", { method: "POST", body: JSON.stringify(rule) });

export const toggleRule = (ruleId) =>
  apiFetch(`/api/rules/${encodeURIComponent(ruleId)}/toggle`, { method: "PATCH", body: JSON.stringify({}) });

export const deleteRule = (ruleId) =>
  apiFetch(`/api/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" });

export const banIp = (ip, ttlSec = 900, reason = "Blocked via dashboard") =>
  apiFetch("/api/bans", { method: "POST", body: JSON.stringify({ ip, ttl_sec: ttlSec, reason }) });

export const unbanIp = (ip) =>
  apiFetch(`/api/bans/${encodeURIComponent(ip)}`, { method: "DELETE" });

export const ackAlert = (alertId) =>
  apiFetch(`/api/alerts/${encodeURIComponent(String(alertId))}/ack`, { method: "POST", body: JSON.stringify({}) });

export const applyPolicy = (apply = false) =>
  apiFetch("/api/enforcer/apply", { method: "POST", body: JSON.stringify({ apply }) });
