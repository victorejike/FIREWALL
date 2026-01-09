/**
 * Pure formatting and HTML-escaping helpers for dashboard rendering.
 */

export function escapeHtml(raw) {
  return String(raw ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatTime(tsMs) {
  const num = Number(tsMs);
  if (!Number.isFinite(num) || num <= 0) return "--:--:--";
  const d = new Date(num);
  return d.toTimeString().slice(0, 8);
}

export function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function actionBadgeClass(action) {
  if (action === "allow") return "badge-ok";
  if (action === "block") return "badge-block";
  if (action === "rate_limit") return "badge-warn";
  return "badge-muted";
}

export function severityBadgeClass(severity) {
  const s = String(severity || "").toLowerCase();
  if (s === "high" || s === "critical") return "badge-block";
  if (s === "medium") return "badge-warn";
  return "badge-muted";
}
