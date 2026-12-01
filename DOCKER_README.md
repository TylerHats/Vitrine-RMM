# Vitrine RMM — Official Multi-Arch Docker Image (`v3.0.0`)

Vitrine RMM is a modern, glassmorphic, self-hosted Remote Monitoring and Management (RMM) platform built for zero-trust MSP governance, native **WSS (`/ws/agent` & `/ws/media`) Remote Control & Ghost Sessions** with server-side `ffmpeg` WebM recording, OpenID Connect (`OIDC` + `S256 PKCE`) SSO, native 6-section UCRT Windows PE, C++17 POSIX Linux (`.deb`/`.rpm`/`.sh`), and macOS Universal (`.pkg`) agents — with **zero MeshCentral dependency**.

---

## 🏗️ Supported Architectures (`linux/amd64` & `linux/arm64`)

Both `tylerhats/vitrine-rmm:latest` and `tylerhats/vitrine-rmm:3.0.0` are published as **multi-architecture OCI manifests** supporting:
*   **`linux/amd64`** — Intel / AMD `x86_64` bare-metal servers, Proxmox VMs, and cloud instances.
*   **`linux/arm64`** — ARM64 servers, AWS Graviton, Oracle Ampere, Apple Silicon Docker hosts, and Raspberry Pi 5 appliances.

Both architecture images pre-compile all **5 native 64-bit Windows PE executable templates** (`vitrine-installer-template.exe`, `vitrine-companion-setup-template.exe`, `vitrine-quicksupport-template.exe`, `vitrine-companion-template.exe`, and `vitrine-tray-template.exe`) via **Clang + LLD + MinGW-w64 UCRT** AND pre-compile all **4 unified C++17 Linux native agents** (`vitrine-agent-linux-x86_64`, `vitrine-agent-linux-headless-x86_64`, `vitrine-agent-linux-arm64`, and `vitrine-agent-linux-headless-arm64`) — plus bundle **`ffmpeg`**, **`openssl`**, and **`ca-certificates`** in the minimal runtime stage for automatic server-side VP8 `.webm` session recording and TLS cert generation. *(Universal macOS binaries built by GitHub Actions are cached automatically into `/app/data/macos-cache` for Linux-native `.pkg` packaging.)*

Docker automatically pulls the native image matching your host CPU architecture.

---

## ⚡ Quickstart (`docker-compose.yml`)

Use Docker named volumes (`vitrine_data` and `vitrine_branding`) so Docker initializes `/app/data` and `/app/branding` with `node:node` (`1000:1000`) ownership automatically:

```yaml
services:
  vitrine-rmm:
    image: tylerhats/vitrine-rmm:latest
    container_name: vitrine-rmm
    ports:
      - "8080:8080"
      # Optional: add this mapping to the repo's default docker-compose.yml ONLY if enabling opt-in Intel vPro / AMT CIRA MPS
      # - "4433:4433"
    volumes:
      # Named volumes are populated from the image with `node:node` ownership so `USER node` never hits EACCES
      - vitrine_data:/app/data
      - vitrine_branding:/app/branding
    environment:
      - PORT=8080
      - DATA_DIR=/app/data
      - BRANDING_DIR=/app/branding
      - NODE_ENV=production
      - VITRINE_DOCKER=true
      # Enable VITRINE_TRUST_PROXY=true ONLY when running behind a trusted reverse proxy (Caddy/Nginx/Traefik/Cloudflare Tunnel)
      # - VITRINE_TRUST_PROXY=true
      # - VITRINE_PUBLIC_URL=https://rmm.example.com
      # Optional: supply an explicit 64-hex-char (32-byte) master vault key via secret manager
      # (LAPS_MASTER_SECRET is also supported as an alias)
      # - VITRINE_MASTER_KEY=your_64_char_hex_key
      # - VITRINE_ALLOW_PRIVATE_OIDC=true
    healthcheck:
      test: ["CMD", "node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
    restart: unless-stopped

volumes:
  vitrine_data:
  vitrine_branding:
```

### Using Host Bind Mounts Instead of Named Volumes
If you prefer host bind mounts (`./data:/app/data` and `./branding:/app/branding`), **pre-create both directories and assign UID/GID `1000:1000`** before starting the container so unprivileged `USER node` never encounters `EACCES`:
```bash
mkdir -p data branding
sudo chown -R 1000:1000 data branding
```

### Launch the Container
```bash
docker compose up -d
```

### Optional Legacy MeshCentral 2 Migration Profile (`--profile full-stack`)
Vitrine RMM `v3.0.0` runs **100% natively without MeshCentral 2**. If you are migrating an existing fleet via the built-in **Agent Migration Hub** or want an isolated co-located MeshCentral container, launch the optional `full-stack` profile:
```bash
MESHCENTRAL_HOSTNAME=mesh.example.com docker compose --profile full-stack up -d
```
*   **Container-to-Container URL**: Inside Vitrine's **Settings -> Code Signing, Proxy & Remote Engine** (or **Agent Migrations**), connect using `https://meshcentral:443`.
*   **Self-Signed TLS**: Enable **Allow Self-Signed TLS** in Vitrine (or set `MESHCENTRAL_ALLOW_SELF_SIGNED=true`).
*   **Post-Setup Lockdown**: Once your MeshCentral administrator account is created and a Login Token is generated, set `MESHCENTRAL_ALLOW_NEW_ACCOUNTS=false` and recreate the `meshcentral` container to close public registration.

### First-Run Bootstrap & MeshCentral-Free OOBE
Open `http://localhost:8080` in your browser:
1. **Initial MSP Super Admin & Mandatory TOTP Verification**: Create your Super Admin account, scan the generated QR code (or save the Base32 secret and 8 single-use recovery codes), and verify a 6-digit TOTP code before unlocking the Setup Wizard.
2. **Self-Contained Setup Wizard**: Configure white-label branding & QuickSupport (`/remote`), run the built-in **Reverse Proxy Self-Test Suite** (testing WSS upgrades, 5 MB/25 MB uploads, streaming downloads & read timeouts), configure optional EV Code Signing (`POST /sign` with `None` / `Bearer` / `X-API-Key` / custom headers), SMTP, OIDC SSO, and toggle **Feature Modules** (`Settings -> Feature Modules`).

---

## 🏷️ Image Tags & Updating

*   `tylerhats/vitrine-rmm:latest` — Latest stable multi-arch production release (`v3.0.0`, `linux/amd64` + `linux/arm64`).
*   `tylerhats/vitrine-rmm:3.0.0` — Pinned version tag for reproducible deployments (`linux/amd64` + `linux/arm64`).

Because containers are immutable, Vitrine RMM detects `VITRINE_DOCKER=true` in **Settings -> Updates & System Backups** and surfaces update availability alongside exact upgrade commands:

```bash
docker compose pull
docker compose up -d
```

---

## 🔧 Environment Variables & Ports Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8080` | HTTP/WebSocket listen port for Fastify control plane (`/api/*`, `/ws/agent`, `/ws/media/:sessionId`, `/ws/terminal`, `/ws/telemetry`, `/ws/proxy-selftest`, `/ws/amt-kvm/:deviceId`, `/ws/amt-sol/:deviceId`). |
| `HOST` | `0.0.0.0` | Network bind address inside the container. |
| `DATA_DIR` | `/app/data` | Persistent storage for SQLite WAL DB (`v19`), vault key, backups, WebM recordings, packages, signed agents, and macOS cache. |
| `BRANDING_DIR` | `/app/branding` | Persistent storage for custom white-label logos (`logo.png` seeded on first boot if empty). |
| `NODE_ENV` | `production` | Runtime mode (`production` disables cross-port dev CORS and enforces production OIDC HTTPS checks). |
| `VITRINE_DOCKER` | `true` | Enables container-mode detection in System Updates (prevents in-place git self-pull inside immutable images). |
| `VITRINE_TRUST_PROXY` | `false` | Set `true` **only** behind a trusted reverse proxy (`Nginx`, `Caddy`, `Traefik`, `Cloudflare Tunnel`) to honor `X-Forwarded-*` headers. |
| `VITRINE_PUBLIC_URL` *(alias `PUBLIC_URL`)* | *(unset)* | Explicit external base URL (e.g., `https://rmm.example.com`) used when generating agent enrollment & callback links. |
| `VITRINE_ALLOWED_ORIGINS` | *(unset)* | Comma-separated extra CORS/WebSocket `Origin` allowlist entries beyond same-host and configured `custom_domain`. |
| `VITRINE_MASTER_KEY` / `LAPS_MASTER_SECRET` | *(auto `.vault-key.json`)* | Optional explicit master key (min 16 chars; 64-hex-char 32-byte recommended) overriding `.vault-key.json`. |
| `VITRINE_ALLOW_PRIVATE_OIDC` *(alias `ALLOW_LOCAL_OIDC`)* | `false` | Set `true` to allow OIDC discovery/token/JWKS endpoints on RFC1918/ULA private LAN addresses (HTTPS still required in production). |
| `VITRINE_ALLOW_LOOPBACK_INTEGRATIONS` | `false` | Allow loopback (`127.0.0.1` / `localhost`) URLs for co-located integration targets during local testing. |
| `FORCE_SECURE_COOKIE` | `false` | Forces `Secure` flag on `vitrine_session` cookies regardless of TLS termination headers. |
| `MESHCENTRAL_ALLOW_SELF_SIGNED` | `false` | Global override allowing self-signed TLS certificates when connecting to optional MeshCentral 2 servers. |
| `SMTP_ALLOW_SELF_SIGNED` | `false` | Global override allowing self-signed TLS certificates on outbound SMTP relays. |
| `CODE_SIGNING_URL` | *(unset)* | Default HTTP/HTTPS URL for the Authenticode / RFC 3161 signing microservice (`POST /sign`). |
| `CODE_SIGNING_API_KEY` | *(unset)* | Default signing API credential if configured via environment rather than Settings. |
| `VITRINE_GITHUB_REPO` | `TylerHats/Vitrine-RMM` | GitHub `owner/repo` slug queried by the System Updates catalog checker and macOS universal release asset sync. |
| `VITRINE_MACOS_RELEASE_URL` | *(unset)* | Optional custom HTTP/HTTPS URL override for downloading `vitrine-macos-universal.tar.gz` (useful for air-gapped or self-hosted mirrors). |
| `VITRINE_ENABLE_GIT_SELF_PULL` / `VITRINE_DISABLE_GIT_SELF_PULL` | *(unset)* | Explicit overrides controlling bare-metal git self-updater pulls outside Docker deployments. |

### Exposed Ports
*   **`8080/tcp`**: Primary HTTP & WebSocket control plane (place behind TLS reverse proxy for HTTPS & WSS).
*   **`4433/tcp`**: Optional Intel vPro / AMT CIRA MPS TLS listener (active **only** when the `intel_amt` module is explicitly enabled & configured with TLS certificates for CIRA MPS, WS-MAN power control including `boot_sol`, native RFB 3.8/4.0 `<canvas>` KVMR on `/ws/amt-kvm/:deviceId`, and `@xterm/xterm` Serial-Over-LAN on `/ws/amt-sol/:deviceId`).

---

## 📁 Persistent Volumes & Disaster Recovery (`/app/data` & `/app/branding`)

*   `/app/data` (`chmod 700` inside container):
    *   `vitrine.db`: SQLite WAL database (Schema `v19`) with HMAC-SHA256 hash-chained audit logs.
    *   `.vault-key.json`: Auto-generated instance master secret & KDF salt (`0600` permissions, unless overridden by `VITRINE_MASTER_KEY` / `LAPS_MASTER_SECRET`).
    *   `backups/`: Scheduled, manual, and pre-upgrade AES-256-GCM `.vrmm-backup.gz` (`VRMMENC1`) archives.
    *   `recordings/`: Server-side `ffmpeg` VP8 `.webm` remote & Ghost session recordings with SHA-256 verification.
    *   `packages/`: Uploaded MSI/DEB/binary software packages served to endpoints.
    *   `signed-agents/`: Authenticode verification metadata, auto re-signed OTA binaries, and cached signed executables (`0700`).
    *   `signing-staging/`: Temporary `0700` staging directory used during Authenticode script/executable signing.
    *   `macos-cache/`: Cached universal macOS agent + `VitrineHelper` tarballs synced from GitHub Releases for `.pkg` building (`0700`).
*   `/app/branding`: Stores custom uploaded white-label logos (`logo.png`). On first boot with an empty volume/bind-mount, the container automatically seeds the default Vitrine logo from `/app/branding-defaults/logo.png`.

> **Important**: Store your **Backup Encryption Recovery Key** offline in your password vault! Super Admins can reveal, copy, or download a `.txt` escrow copy at any time via **Settings -> Updates & System Backups -> Reveal / Export Recovery Key (MFA)**.

---

## 📖 Full Documentation

*   [**GitHub Repository**](https://github.com/TylerHats/Vitrine-RMM)
*   [**Vitrine RMM GitHub Wiki**](https://github.com/TylerHats/Vitrine-RMM/wiki)
*   **License**: GNU General Public License v3.0 (GPL-3.0)
