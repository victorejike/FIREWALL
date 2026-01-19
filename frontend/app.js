/**
 * Main entrypoint for the Ejicode Firewall interactive telemetry dashboard.
 */

import {
  ackAlert,
  addRule,
  banIp,
  deleteRule,
  fetchAlerts,
  fetchBans,
  fetchEvents,
  fetchHealth,
  fetchPolicyPreview,
  fetchProfiles,
  fetchRules,
  fetchStats,
  ingestPackets,
  switchProfile,
  toggleRule,
  unbanIp,
} from "./js/api.js";
import { renderAll } from "./js/render.js";
import { pushLivePacket, state, subscribeState, updateState } from "./js/state.js";
import { initModalDismissHandlers, openApiKeyPrompt, openPolicyModal, showToast } from "./js/ui.js";

subscribeState(renderAll);

export async function refreshAll() {
  try {
    const [health, statsResp, profilesResp, eventsResp, rulesResp, bansResp, alertsResp] = await Promise.all([
      fetchHealth(),
      fetchStats(),
      fetchProfiles(),
      fetchEvents({ limit: 80 }),
      fetchRules(),
      fetchBans(),
      fetchAlerts({ limit: 30 }),
    ]);

    updateState({
      backend: health.backend || "simulation",
      activeProfile: profilesResp.active || health.profile || "default",
      profiles: profilesResp.data || [],
      defaults: rulesResp.defaults || { inbound: "block", outbound: "allow" },
      stats: statsResp.data || {},
      events: eventsResp.data || [],
      rules: rulesResp.data || [],
      bans: bansResp.data || [],
      alerts: alertsResp.data || [],
    });
  } catch (err) {
    showToast(`Sync failed: ${err.message}`);
  }
}

let activeStream = null;

export function connectLiveStream() {
  if (typeof window === "undefined" || typeof window.EventSource !== "function") {
    return;
  }
  if (activeStream) {
    activeStream.close();
  }
  const source = new window.EventSource("/api/stream");
  activeStream = source;

  source.onopen = () => updateState({ sseConnected: true });
  source.onerror = () => {
    updateState({ sseConnected: false });
  };
  source.onmessage = (evt) => {
    try {
      const parsed = JSON.parse(evt.data);
      pushLivePacket(parsed);
      if (Array.isArray(parsed.alerts) && parsed.alerts.length > 0) {
        Promise.all([fetchAlerts({ limit: 30 }), fetchBans()]).then(([a, b]) => {
          updateState({ alerts: a.data || [], bans: b.data || [] });
        }).catch(() => {});
      }
    } catch {
      // Ignore heartbeat / malformed frames
    }
  };
}
