/**
 * Zero-dependency Node.js application firewall middleware.
 */

export function normalizeIp(rawIp = "") {
  const clean = String(rawIp).trim().split("%")[0];
  if (clean.startsWith("::ffff:")) {
    return clean.slice(7);
  }
  if (clean === "::1") {
    return "127.0.0.1";
  }
  return clean;
}

export function ipv4ToInt(ip) {
  const parts = normalizeIp(ip).split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

export function parseCidr(cidr) {
  const text = String(cidr).trim();
  const [ipPart, prefixPart] = text.split("/");
  const baseInt = ipv4ToInt(ipPart);
  if (baseInt === null) return null;
  const prefix = prefixPart === undefined ? 32 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return { network: (baseInt & mask) >>> 0, mask };
}

export function ipMatchesCidrList(ip, cidrList = []) {
  const target = ipv4ToInt(ip);
  if (target === null) return false;
  for (const cidr of cidrList) {
    const parsed = typeof cidr === "string" ? parseCidr(cidr) : cidr;
    if (parsed && ((target & parsed.mask) >>> 0) === parsed.network) {
      return true;
    }
  }
  return false;
}
