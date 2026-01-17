/**
 * Toast notification and accessible modal dialog helpers.
 */

import { getApiKey, setApiKey } from "./api.js";
import { escapeHtml } from "./formatters.js";

export function showToast(message, durationMs = 3200) {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const item = document.createElement("div");
  item.className = "toast";
  item.textContent = message;
  root.appendChild(item);
  window.setTimeout(() => item.remove(), durationMs);
}

export function closeModal() {
  const root = document.getElementById("modal-root");
  if (root) root.classList.add("hidden");
}

export function openModal(title, htmlContent) {
  const root = document.getElementById("modal-root");
  const heading = document.getElementById("modal-title");
  const body = document.getElementById("modal-body");
  if (!root || !heading || !body) return;
  heading.textContent = title;
  body.innerHTML = htmlContent;
  root.classList.remove("hidden");
}

export function initModalDismissHandlers() {
  const root = document.getElementById("modal-root");
  const closeBtn = document.getElementById("modal-close");
  if (closeBtn) {
    closeBtn.addEventListener("click", closeModal);
  }
  if (root) {
    root.addEventListener("click", (evt) => {
      if (evt.target === root) closeModal();
    });
  }
  window.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape") closeModal();
  });
}

export function openApiKeyPrompt() {
  const current = escapeHtml(getApiKey());
  openModal(
    "API Key Authentication",
    `<p class="muted-meta">If the firewall server was launched with <code>--api-key</code> or <code>FIREWALL_API_KEY</code>, enter the key below to unlock mutations from this browser.</p>
     <form id="api-key-form" class="inline-form">
       <input id="modal-api-key-input" type="password" value="${current}" placeholder="Enter X-API-Key (blank clears)">
       <button class="btn btn-primary" type="submit">Save Key</button>
     </form>`
  );
  const form = document.getElementById("api-key-form");
  if (form) {
    form.addEventListener("submit", (evt) => {
      evt.preventDefault();
      const input = document.getElementById("modal-api-key-input");
      setApiKey(input ? input.value : "");
      closeModal();
      showToast("API key settings updated");
    });
  }
}

export function openPolicyModal(preview) {
  const nft = escapeHtml(preview?.nftables_script || "");
  const ipt = escapeHtml((preview?.iptables_commands || []).join("\n"));
  openModal(
    `Kernel Policy Preview (${escapeHtml(preview?.backend || "simulation")})`,
    `<p class="muted-meta">Generated host firewall commands reflecting your active profile and dynamic bans. Use <code>sudo fwctl apply --apply</code> to commit safely on Linux.</p>
     <h3 class="subhead">nftables Ruleset</h3>
     <pre class="code-block">${nft}</pre>
     <h3 class="subhead">iptables Equivalent</h3>
     <pre class="code-block">${ipt}</pre>`
  );
}
