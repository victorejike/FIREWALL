import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";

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
