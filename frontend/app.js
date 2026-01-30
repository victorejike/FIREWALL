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

function buildDemoBurstPackets() {
  const now = Date.now();
  const list = [
    { timestamp_ms: now, src_ip: "192.168.1.25", dst_ip: "10.0.0.1", protocol: "tcp", dst_port: 443 },
    { timestamp_ms: now + 5, src_ip: "192.168.1.30", dst_ip: "10.0.0.1", protocol: "udp", dst_port: 53 },
    { timestamp_ms: now + 10, src_ip: "203.0.113.55", dst_ip: "10.0.0.1", protocol: "tcp", dst_port: 23 },
  ];
  for (let i = 0; i < 18; i += 1) {
    list.push({
      timestamp_ms: now + 20 + i,
      src_ip: "198.51.100.77",
      dst_ip: "10.0.0.1",
      protocol: "tcp",
      dst_port: 4000 + i,
      syn: true,
    });
  }
  return list;
}

function bindTopbarActions() {
  const profileSel = document.getElementById("profile-select");
  if (profileSel) {
    profileSel.addEventListener("change", async () => {
      try {
        await switchProfile(profileSel.value);
        showToast(`Switched profile to '${profileSel.value}'`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  const simBtn = document.getElementById("btn-simulate");
  if (simBtn) {
    simBtn.addEventListener("click", async () => {
      try {
        await ingestPackets(buildDemoBurstPackets());
        showToast("Injected 21 demo & probe packets");
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  const previewBtn = document.getElementById("btn-preview-policy");
  if (previewBtn) {
    previewBtn.addEventListener("click", async () => {
      try {
        const resp = await fetchPolicyPreview();
        openPolicyModal(resp.data);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  const keyBtn = document.getElementById("btn-api-key");
  if (keyBtn) {
    keyBtn.addEventListener("click", openApiKeyPrompt);
  }
}

function bindRuleHandlers() {
  const form = document.getElementById("rule-form");
  if (form) {
    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const id = document.getElementById("rule-id")?.value.trim();
      const action = document.getElementById("rule-action")?.value || "allow";
      const protocol = document.getElementById("rule-proto")?.value || "tcp";
      const portRaw = document.getElementById("rule-port")?.value.trim();
      const cidrRaw = document.getElementById("rule-cidr")?.value.trim();
      if (!id) return;

      try {
        await addRule({
          id,
          name: `Dashboard rule ${id}`,
          priority: 25,
          action,
          protocol,
          dst_port: portRaw || null,
          src_cidr: cidrRaw || null,
          direction: "inbound",
        });
        form.reset();
        showToast(`Rule '${id}' added`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  const tbody = document.getElementById("rules-tbody");
  if (tbody) {
    tbody.addEventListener("click", async (evt) => {
      const target = evt.target;
      if (!(target instanceof HTMLElement)) return;
      const toggleId = target.getAttribute("data-rule-toggle");
      const deleteId = target.getAttribute("data-rule-delete");
      try {
        if (toggleId) {
          await toggleRule(toggleId);
          showToast(`Toggled rule '${toggleId}'`);
          await refreshAll();
        } else if (deleteId) {
          await deleteRule(deleteId);
          showToast(`Deleted rule '${deleteId}'`);
          await refreshAll();
        }
      } catch (err) {
        showToast(err.message);
      }
    });
  }
}

function bindBanAndAlertHandlers() {
  const banForm = document.getElementById("ban-form");
  if (banForm) {
    banForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const ip = document.getElementById("ban-ip")?.value.trim();
      const ttl = Number(document.getElementById("ban-ttl")?.value || 900);
      if (!ip) return;
      try {
        await banIp(ip, ttl, "Banned via dashboard console");
        banForm.reset();
        const ttlEl = document.getElementById("ban-ttl");
        if (ttlEl) ttlEl.value = "900";
        showToast(`Banned ${ip} for ${ttl}s`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  const panel = document.getElementById("bans-alerts-panel");
  if (panel) {
    panel.addEventListener("click", async (evt) => {
      const target = evt.target;
      if (!(target instanceof HTMLElement)) return;
      const unbanTarget = target.getAttribute("data-unban-ip");
      const ackTarget = target.getAttribute("data-ack-alert");
      try {
        if (unbanTarget) {
          await unbanIp(unbanTarget);
          showToast(`Unbanned ${unbanTarget}`);
          await refreshAll();
        } else if (ackTarget) {
          await ackAlert(ackTarget);
          showToast(`Acknowledged alert #${ackTarget}`);
          await refreshAll();
        }
      } catch (err) {
        showToast(err.message);
      }
    });
  }
}

function bindFilterChips() {
  const group = document.querySelector("#events-panel .chip-group");
  if (!group) return;
  group.addEventListener("click", (evt) => {
    const target = evt.target;
    if (!(target instanceof HTMLElement)) return;
    const filter = target.getAttribute("data-filter");
    if (!filter) return;
    for (const btn of group.querySelectorAll(".chip")) {
      btn.classList.toggle("active", btn === target);
    }
    updateState({ eventFilter: filter });
  });
}

export function initDashboard() {
  initModalDismissHandlers();
  bindTopbarActions();
  bindRuleHandlers();
  bindBanAndAlertHandlers();
  bindFilterChips();
  refreshAll();
  connectLiveStream();
  window.setInterval(refreshAll, 15000);
  window.addEventListener("keydown", (evt) => {
    if (evt.shiftKey && evt.key === "R") {
      refreshAll();
      showToast("Telemetry refreshed");
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initDashboard);
  } else {
    initDashboard();
  }
}
