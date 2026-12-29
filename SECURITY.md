# Security Policy

## Supported Versions

Only the latest stable release series receives active security patches and dependency updates.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `3.6.x` | Yes | Current release (Schema `v24`, alpha) |
| `3.5.x` | Upgrade recommended | Please upgrade to `3.6.0+` |
| `3.4.x` | Upgrade recommended | Please upgrade to `3.6.0+` |
| `3.3.x` | Upgrade recommended | Please upgrade to `3.6.0+` |
| `<= 3.2.x` | No | End of support |

---

## Reporting a Vulnerability

**Please do NOT open public GitHub issues for suspected security vulnerabilities.**

To report a security issue privately:

1. Submit a private report via **GitHub Security Advisories**:
   [`https://github.com/TylerHats/Vitrine-RMM/security/advisories/new`](https://github.com/TylerHats/Vitrine-RMM/security/advisories/new)
2. Include as much detail as possible to help reproduce and assess the issue:
   - Affected version / commit SHA and deployment mode (bare-metal `systemd` or Docker).
   - Clear reproduction steps or proof-of-concept request/payload.
   - Potential impact (authentication bypass, privilege escalation, tenant boundary violation, SSRF, XSS, RCE, agent impersonation, etc.).

### Response & Disclosure Timeline

- **Initial acknowledgement**: Within **48 hours** of submission.
- **Triage & severity assessment**: Within **5 business days**.
- **Patch & coordinated disclosure**: Security fixes are prioritized for the next patch release and credited to the reporter (unless anonymity is requested) once a patched version is available.

---

## Production Hardening Guidelines

- Always terminate TLS in front of Vitrine RMM using a trusted reverse proxy (`Nginx`, `Caddy`, `Traefik`, or `Cloudflare Tunnel`), set `VITRINE_TRUST_PROXY=true`, and bind the container or service port to `127.0.0.1` (`127.0.0.1:8080:8080` in `docker-compose.yml`).
- Prefer `VITRINE_MASTER_KEY_FILE` (Docker Secrets or a `0400`/`0600` key file) or `.vault-key.json` (`0600`) over plaintext environment variables, and store your Backup Recovery Key offline.
- Enforce RFC 6238 TOTP MFA (or OIDC `S256 PKCE` SSO with IdP MFA) for all technician and administrator accounts.
- Keep `data/` permissions locked to `0700` under the dedicated non-privileged `vitrine` service user (or `node` UID `1000` inside Docker).
- Never enable `ENABLE_LAB_DEMO=true` or `SEED_DEMO_DATA=true` on production servers.
