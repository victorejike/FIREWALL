import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { actionBadgeClass, escapeHtml, formatBytes } from "../js/formatters.js";
import { pushLivePacket, state } from "../js/state.js";

const frontendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const html = fs.readFileSync(path.join(frontendDir, "index.html"), "utf8");

const DYNAMIC_IDS = new Set(["api-key-form", "modal-api-key-input"]);

test("all static getElementById references exist in index.html", () => {
  const jsFiles = [
    path.join(frontendDir, "app.js"),
    path.join(frontendDir, "js", "api.js"),
    path.join(frontendDir, "js", "render.js"),
    path.join(frontendDir, "js", "ui.js"),
    path.join(frontendDir, "js", "state.js"),
    path.join(frontendDir, "js", "formatters.js"),
  ];

  const referencedIds = new Set();
  for (const file of jsFiles) {
    const src = fs.readFileSync(file, "utf8");
    for (const match of src.matchAll(/getElementById\(\s*["']([^"']+)["']\s*\)/g)) {
      referencedIds.add(match[1]);
    }
  }

  for (const id of referencedIds) {
    if (DYNAMIC_IDS.has(id)) continue;
    assert.ok(
      html.includes(`id="${id}"`),
      `Expected index.html to define id="${id}"`
    );
  }
});

test("formatters escape HTML and format bytes/actions safely", () => {
  assert.equal(escapeHtml('<script>"alert"</script>'), "&lt;script&gt;&quot;alert&quot;&lt;/script&gt;");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(actionBadgeClass("allow"), "badge-ok");
  assert.equal(actionBadgeClass("block"), "badge-block");
});

test("pushLivePacket updates counters and prepends live event", () => {
  state.events = [];
  state.stats = { total_events: 0, allowed_events: 0, blocked_events: 0, total_bytes: 0 };
  pushLivePacket({
    event: { timestamp_ms: 1700000000000, protocol: "tcp", src_ip: "203.0.113.5", src_port: 44444, dst_ip: "10.0.0.1", dst_port: 23, length: 120 },
    decision: { action: "block", reason: "Block telnet" },
    alerts: [{ severity: "high" }],
  });
  assert.equal(state.events.length, 1);
  assert.equal(state.stats.total_events, 1);
  assert.equal(state.stats.blocked_events, 1);
  assert.equal(state.stats.total_bytes, 120);
});
