# Security Policy

## Safe-by-Default Design

- **Kernel Isolation (`dry_run=True`):** Neither `fwctl apply` nor `POST /api/enforcer/apply` modifies host `nftables`/`iptables` tables unless explicitly requested with `--apply` / `"apply": true`.
- **Authenticated Mutations:** Always start the HTTP server with `--api-key` (or `FIREWALL_API_KEY`) when binding beyond loopback (`127.0.0.1`). Mutating endpoints verify `X-API-Key` / `Authorization: Bearer` using `hmac.compare_digest`.
- **Reverse Proxy Hardening:** Both Python and Node.js application SDKs ignore `X-Forwarded-For` unless the connecting peer is in `trusted_proxies`.

## Reporting a Vulnerability

If you discover a security bug (e.g., rule bypass, parser bounds issue, or authentication bypass), open a private security report via GitHub Security Advisories or contact the maintainer directly before public disclosure.
