# Vitrine RMM — Official Multi-Arch Docker Image (`v3.5.0`)

Vitrine RMM is a modern, glassmorphic, self-hosted Remote Monitoring and Management (RMM) platform built for zero-trust MSP governance, **Super-Admin-Configurable Dual-Control Approval Workflows**, **WORM SIEM Streaming & External Audit Chain Anchoring**, **Streaming V3 Backups (`VRMMENC2`)**, native **WSS (`/ws/agent` & `/ws/media`) Remote Control & Interactive Ghost Hidden GUI Sessions** with server-side `ffmpeg` WebM recording, Fast Reliable **`VFT1` Binary File Transfers (up to `2 GiB`)**, GNOME & KDE Plasma Wayland ScreenCast + X11/`Xrandr` + `Xvfb`/`dbus-daemon` support, Cross-OS Light/Dark **Theme Parity**, OpenID Connect (`OIDC` + `S256 PKCE`) SSO, native 6-section UCRT Windows PE, C++17 POSIX Linux (`.deb`/`.rpm`/`.sh`), and macOS Universal (`.pkg` + `VitrineHelper` LaunchAgent) agents — with **zero MeshCentral dependency**.

---

## 🏗️ Supported Architectures & Image Hardening (`linux/amd64` & `linux/arm64`)

Both `tylerhats/vitrine-rmm:3.5.0` (`:3.5`) and `tylerhats/vitrine-rmm:latest` are published as **multi-architecture OCI manifests** supporting:
*   **`linux/amd64`** — Intel / AMD `x86_64` bare-metal servers, Proxmox VMs, and cloud instances.
*   **`linux/arm64`** — ARM64 servers, AWS Graviton, Oracle Ampere, Apple Silicon Docker hosts, and Raspberry Pi 5 appliances.

Both architecture images are compiled natively on GitHub Actions (`ubuntu-24.04` for `linux/amd64` and `ubuntu-24.04-arm` for `linux/arm64` — zero QEMU emulation), built on **`node:22-trixie-slim`**, run under **`tini` (`/usr/bin/tini`)** as PID 1, bundle a slim multi-arch static **`ffmpeg`** binary (`mwader/static-ffmpeg:9.1`) alongside **`openssl`**, **`ca-certificates`**, and **`osslsigncode`**, pre-compile all **5 native 64-bit Windows PE executable templates** (`vitrine-installer-template.exe`, `vitrine-companion-setup-template.exe`, the single self-contained `vitrine-quicksupport-template.exe` bundling QuickSupport UI + companion + tray, `vitrine-companion-template.exe`, and `vitrine-tray-template.exe`) via **Clang + LLD + MinGW-w64 UCRT**, and pre-compile all **4 unified C++17 Linux native agents** (`vitrine-agent-linux-x86_64`, `vitrine-agent-linux-headless-x86_64`, `vitrine-agent-linux-arm64`, and `vitrine-agent-linux-headless-arm64`). *(Universal macOS binaries built by GitHub Actions are cached automatically into `/app/data/macos-cache` for Linux-native `.pkg` packaging.)*

Docker automatically pulls the native image matching your host CPU architecture.

---

## ⚡ Quickstart (`docker-compose.yml`)

Use Docker named volumes (`vitrine_data` and `vitrine_branding`) so Docker initializes `/app/data` and `/app/branding` with `node:node` (`1000:1000`) ownership automatically. The default `docker-compose.yml` pins **`tylerhats/vitrine-rmm:3.5.0`**, binds **`127.0.0.1:8080:8080`** for reverse-proxy termination, runs `/usr/bin/tini --` as PID 1 from the image entrypoint, and applies strict runtime hardening (`cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`, `tmpfs: [/tmp:size=256m,nosuid,nodev,noexec]`, `pids_limit: 256`, `mem_limit: 2g`):

```yaml
services:
  vitrine-rmm:
    # Pinned to v3.5.0 for reproducible deployments; switch to :latest if tracking rolling stable releases.
    image: tylerhats/vitrine-rmm:3.5.0
    container_name: vitrine-rmm
    ports:
      # Bound to localhost by default for reverse-proxy deployments (Nginx, Caddy, Traefik, Cloudflare Tunnel).
      # Change to "8080:8080" ONLY if exposing directly on a LAN/WAN interface without a local reverse proxy.
      - "127.0.0.1:8080:8080"
      # Optional: expose 4433 ONLY if enabling opt-in Intel vPro / AMT CIRA MPS (`Settings -> Feature Modules`)
      # - "4433:4433"
    volumes:
      - vitrine_data:/app/data
      - vitrine_branding:/app/branding
    # Optional Docker Secrets mount for file-based master vault key:
    # secrets:
    #   - vitrine_master_key
    environment:
      - PORT=8080
      - DATA_DIR=/app/data
      - BRANDING_DIR=/app/branding
      - NODE_ENV=production
      - VITRINE_DOCKER=true
      # - VITRINE_TRUST_PROXY=true
      # - VITRINE_PUBLIC_URL=https://rmm.example.com
      # - VITRINE_MASTER_KEY_FILE=/run/secrets/vitrine_master_key
      # - VITRINE_MASTER_KEY=your_64_char_hex_master_key
      # - VITRINE_ALLOW_PRIVATE_OIDC=true
      # - VITRINE_MACOS_PINNED_SHA256=optional_64_char_hex_sha256_for_macos_bundle
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:size=256m,nosuid,nodev,noexec
    pids_limit: 256
    mem_limit: 2g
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
mkdir -p data/tmp branding
sudo chown -R 1000:1000 data branding
sudo chmod 700 data data/tmp
```

### Using Docker Secrets (`VITRINE_MASTER_KEY_FILE`)
Instead of passing a plaintext secret via `VITRINE_MASTER_KEY`, generate a 32-byte (64-hex-char) key file and mount it as a Docker Secret:
```bash
mkdir -p secrets && chmod 700 secrets
openssl rand -hex 32 > secrets/vitrine_master_key.txt
chmod 400 secrets/vitrine_master_key.txt
```
Uncomment `secrets:` and `- VITRINE_MASTER_KEY_FILE=/run/secrets/vitrine_master_key` in `docker-compose.yml`.

### Launch the Container
```bash
docker compose up -d
```

### Optional Legacy MeshCentral 2 Migration Profile (`--profile full-stack`)
Vitrine RMM `v3.5.0` runs **100% natively without MeshCentral 2**. If you are migrating an existing fleet via the built-in **Agent Migration Hub** or want an isolated co-located MeshCentral container, launch the optional `full-stack` profile:
```bash
# Public registration is disabled by default (MESHCENTRAL_ALLOW_NEW_ACCOUNTS=false).
# Pass MESHCENTRAL_ALLOW_NEW_ACCOUNTS=true ONLY for first-time MeshCentral admin creation:
MESHCENTRAL_HOSTNAME=mesh.example.com MESHCENTRAL_ALLOW_NEW_ACCOUNTS=true docker compose --profile full-stack up -d

# After creating your MeshCentral admin & Login Token, recreate to lock registration down:
MESHCENTRAL_HOSTNAME=mesh.example.com docker compose --profile full-stack up -d
```
*   **Container-to-Container URL**: Inside Vitrine's **Settings -> Code Signing, Proxy & Remote Engine** (or **Agent Migrations**), connect using `https://meshcentral:443`.
*   **Self-Signed TLS**: Enable **Allow Self-Signed TLS** in Vitrine (or set `MESHCENTRAL_ALLOW_SELF_SIGNED=true`).

### First-Run Bootstrap & MeshCentral-Free OOBE
Open `http://localhost:8080` (or your HTTPS reverse proxy URL) in your browser:
1. **One-Time Setup Code (`vitrine-setup-code` / `VITRINE_SETUP_CODE`)**: Creating the initial Super Admin requires the server's one-time setup code printed in `docker logs vitrine-rmm` on boot until setup finishes (or pinned for unattended deployments via `VITRINE_SETUP_CODE`). Inspect or rotate it at any time with `docker exec vitrine-rmm vitrine-setup-code show` or `docker exec vitrine-rmm vitrine-setup-code regenerate`.
2. **Initial MSP Super Admin & Mandatory TOTP Verification**: Create your Super Admin account, scan the generated QR code (or save the Base32 secret and 8 single-use `hmac:`-sealed recovery codes), and verify a 6-digit TOTP code before unlocking the Setup Wizard.
3. **Self-Contained Setup Wizard**: Configure white-label branding & QuickSupport (`/remote`), run the built-in **Reverse Proxy Self-Test Suite** (testing WSS upgrades, 5 MB/25 MB uploads, streaming downloads & read timeouts), configure optional EV Code Signing (`POST /sign` with `None` / `Bearer` / `X-API-Key` / custom headers), SMTP, OIDC SSO, and toggle **Feature Modules** (`Settings -> Feature Modules`).

---

## 🏷️ Image Tags, Channels & Independent Agent Binary Slots

*   `tylerhats/vitrine-rmm:3.5.0` (`:3.5`, `:3`; also mirrored to `ghcr.io/tylerhats/vitrine-rmm`) — Pinned multi-arch production release (`v3.5.0`, `linux/amd64` + `linux/arm64`, Schema `v24`) used by default in `docker-compose.yml`.
*   `tylerhats/vitrine-rmm:latest` — Rolling latest stable multi-arch production release (`linux/amd64` + `linux/arm64`).
*   *Note on the Alpha Channel*: CI publishes server container images only on GitHub Releases (never an `:alpha` rolling Docker tag). Keep the **Control Plane** on Stable to pull release images (`docker compose pull && docker compose up -d`), or build the server container locally from source on `main`.
*   **In-UI Per-OS Agent Updates (Works Directly Inside Docker!)**: Unlike the read-only control-plane container image, **Windows, Linux, and macOS agent binary slots** live in persistent volume storage (`/app/data/agent-slots/`). Inside **Settings -> Updates & System Backups**, Docker administrators can update individual OS agent slots from GitHub (`v*`, targeted `agent-<os>-v*` releases, or rolling `alpha-agents`), upload verified manual `.tar.gz` bundles, roll back a slot cleanly via `.prev`, inspect `pendingCiBuild` status if GitHub `macos-15` runners are queued (keeping working cached macOS binaries active with zero OTA loop), and review the pre-update **Compatibility Warning Modal** listing any active endpoints below `v2.4.0`, unknown versions, or legacy protocol before applying updates.

Inside **Settings -> Updates & System Backups**, Vitrine detects `VITRINE_DOCKER=true`, separates the **Control Plane** engine (creating pre-upgrade encrypted `.vrmm-backup.gz` archives and displaying host `docker compose` commands) from **Per-OS Agent Binary Slots** and **Hierarchical Endpoint Agent Rollout Policies** (`Device > Site > Client > Global` with version pinning, Wire Protocol `v1`/`v2` compatibility, and `.ota.prev` rollback):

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
| `DATA_DIR` | `/app/data` | Persistent storage for SQLite WAL DB (Schema `v24` + FTS5), vault key, streaming V3/V1 backups, WebM recordings, packages, persistent per-OS `agent-slots/` (Windows/Linux/macOS + `.prev` rollback), signed agents, macOS cache, and `tmp/`. |
| `BRANDING_DIR` | `/app/branding` | Persistent storage for custom white-label logos (`logo.png` seeded on first boot from `/app/branding-defaults/logo.png` if empty) and privacy screen hold-theme clips (`BRANDING_DIR/hold-themes/`). |
| `NODE_ENV` | `production` | Runtime mode (`production` disables cross-port dev CORS and enforces production OIDC HTTPS checks). |
| `VITRINE_DOCKER` | `true` | Enables container-mode detection in System Updates (prevents in-place git self-pull inside immutable images). |
| `VITRINE_GIT_COMMIT` | `v3.5.0` | Build-time commit/tag identifier displayed in Settings -> Updates & System Backups. |
| `VITRINE_TRUST_PROXY` | `false` | Set `true` **only** behind a trusted reverse proxy (`Nginx`, `Caddy`, `Traefik`, `Cloudflare Tunnel`) to honor `X-Forwarded-*` headers (client IP and protocol for rate limiting, secure session cookies, OIDC redirects and WebSocket origin checks). Leave `false` when port 8080 is reachable directly, otherwise clients can spoof their IP. |
| `VITRINE_PUBLIC_URL` *(alias `PUBLIC_URL`)* | *(unset)* | Explicit external base URL (e.g., `https://rmm.example.com`) used when generating agent enrollment & callback links. |
| `VITRINE_ALLOWED_ORIGINS` | *(unset)* | Comma-separated extra CORS/WebSocket `Origin` allowlist entries beyond same-host and configured `custom_domain`. |
| `VITRINE_MASTER_KEY_FILE` | *(unset)* | Path to a file (e.g., Docker Secret `/run/secrets/vitrine_master_key`) containing the master vault key (min 16 chars; 64-hex-char 32-byte recommended). Takes precedence over `VITRINE_MASTER_KEY` and `.vault-key.json`. |
| `VITRINE_MASTER_KEY` / `LAPS_MASTER_SECRET` | *(auto `.vault-key.json`)* | Optional explicit master key (min 16 chars; 64-hex-char 32-byte recommended) overriding `.vault-key.json`. |
| `VITRINE_SETUP_CODE` | *(auto `DATA_DIR/setup-code`)* | Optional operator-pinned first-run setup code for unattended admin bootstrap (automatically ignored once the first Super Admin exists). |
| `VITRINE_OSV_ENABLED` | `true` | Set `false` to disable **OSV.dev** Linux package CVE checks server-wide (overrides the Settings UI switch). |
| `VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE` | `false` | Set `true` only if your egress proxy returns `198.18.0.0/15` synthetic DNS IPs for operator-fixed endpoints such as `api.osv.dev` (user-supplied URLs remain blocked). |
| *(signed package URLs)* | *n/a* | Ephemeral signed package URLs are HMAC-signed with a subkey derived (HKDF) from the vault master key above; there is no separate HMAC secret variable, so rotating the master key invalidates outstanding signed URLs. |
| `VITRINE_ALLOW_PRIVATE_OIDC` *(alias `ALLOW_LOCAL_OIDC`)* | `false` | Set `true` to allow OIDC discovery/token/JWKS endpoints on RFC1918/ULA private LAN addresses (HTTPS still required in production). |
| `VITRINE_ALLOW_LOOPBACK_INTEGRATIONS` | `false` | Allow loopback (`127.0.0.1` / `localhost`) URLs for co-located integration targets during local testing. |
| `FORCE_SECURE_COOKIE` | `false` | Forces `Secure` flag on `vitrine_session` cookies regardless of TLS termination headers. |
| `MESHCENTRAL_ALLOW_SELF_SIGNED` | `false` | Global override allowing self-signed TLS certificates when connecting to optional MeshCentral 2 servers. |
| `VITRINE_ADMIN_TOKEN` / `VITRINE_API_TOKEN` | *(unset)* | **Used only by `uninstall.sh`** (not read by the server): an existing API bearer token the uninstaller uses to deregister endpoints through the running server (`VITRINE_API_TOKEN` is preferred over `VITRINE_ADMIN_TOKEN`). When unset, the uninstaller mints a short-lived (120 s) session for the first admin user instead. `VITRINE_LOCAL_URL`, `VITRINE_PORT`, `VITRINE_SERVER_ACTIVE` and `VITRINE_API_KEY` are passed through by the same script. |
| `SIGNER_API_KEY` | *(unset)* | **Not read by Vitrine itself.** It is the environment variable used by the sample Python/Flask code-signing webhook shown under **Settings -> Code Signing** (`SigningApiGuideBox`). Set it on the *signing service*, then enter the same value as the API key in Vitrine (or use `CODE_SIGNING_API_KEY` below). |
| `MESHCENTRAL_ALLOW_LOOPBACK_SELF_SIGNED` | `false` | When `true` **and** `VITRINE_ALLOW_LOOPBACK_INTEGRATIONS=true`, allows self-signed TLS only for MeshCentral URLs whose host is exactly loopback (`127.0.0.1`, `localhost`, `::1`). Narrower than `MESHCENTRAL_ALLOW_SELF_SIGNED`. |
| `SMTP_ALLOW_SELF_SIGNED` | `false` | Global override allowing self-signed TLS certificates on outbound SMTP relays. |
| `CODE_SIGNING_URL` | *(unset)* | Default HTTP/HTTPS URL for the Authenticode / RFC 3161 signing microservice (`POST /sign`). |
| `CODE_SIGNING_API_KEY` | *(unset)* | Default signing API credential if configured via environment rather than Settings. |
| `VITRINE_GITHUB_REPO` | `TylerHats/Vitrine-RMM` | GitHub `owner/repo` slug queried by the System Updates catalog checker and macOS universal release asset sync. |
| `VITRINE_MACOS_RELEASE_URL` | *(unset)* | Optional custom HTTP/HTTPS URL override for downloading `vitrine-macos-universal.tar.gz` (useful for air-gapped or self-hosted mirrors). |
| `VITRINE_MACOS_SHA256_URL` | `${VITRINE_MACOS_RELEASE_URL}.sha256` | Optional custom HTTP/HTTPS URL override for downloading the macOS bundle checksum file (`vitrine-macos-universal.tar.gz.sha256`). |
| `VITRINE_MACOS_PINNED_SHA256` | *(unset)* | Optional pinned 64-hex SHA-256 checksum enforced when fetching `vitrine-macos-universal.tar.gz` for Linux-hosted macOS `.pkg` generation. |
| `VITRINE_RATE_LIMIT_MAX_STRICT` / `_API` / `_AGENT` / `_WEB` | `30` / `400` / `1200` / `300` | Optional per-minute bucket limits for global `@fastify/rate-limit` throttling (`strict` auth/public/guest/guest-portal per IP, `api` dashboard keyed by verified user ID, `agent` telemetry/check-ins/OTA keyed by verified `devices.id`, and `web` static/WS upgrades). |
| `VITRINE_ENABLE_GIT_SELF_PULL` / `VITRINE_DISABLE_GIT_SELF_PULL` | *(unset in Docker; `DISABLE=true` on systemd)* | Explicit overrides controlling bare-metal git self-updater pulls outside Docker deployments (`install.sh` sets `VITRINE_DISABLE_GIT_SELF_PULL=true` by default under `ProtectSystem=strict`). |
| `VITRINE_AMT_TLS` / `VITRINE_AMT_TLS_REJECT_UNAUTHORIZED` | *(unset / `false`)* | Optional Intel AMT TLS overrides for CIRA MPS / WS-MAN TLS verification (`VITRINE_AMT_TLS_REJECT_UNAUTHORIZED=true` enables strict certificate verification). |
| `VITRINE_SKIP_AGENT_COMPILE` | `false` | Optional build-time toggle skipping native agent compilation during backend builds (not read at runtime). |
| `SEED_DEMO_DATA` | `false` | Non-production helper: when `true` on an empty database, seeds demo tenants/devices. Never enable in production. |
| `ENABLE_LAB_DEMO` | `false` | Non-production helper: enables lab/demo routes (`404`/`403` disabled in production by default). |
| `VITRINE_ALLOW_LOCAL_SELF_EXEC` | `false` | Enables local self-execution bridge paths for testing only. Keep `false` in production. |

### Exposed Ports
*   **`8080/tcp`**: Primary HTTP & WebSocket control plane (bound to `127.0.0.1:8080:8080` by default in `docker-compose.yml`; place behind a TLS reverse proxy for HTTPS & WSS).
*   **`4433/tcp`**: Optional Intel vPro / AMT CIRA MPS TLS listener (active **only** when the `intel_amt` module is explicitly enabled & configured with TLS certificates for CIRA MPS, WS-MAN power control including `boot_sol`, native RFB 3.8/4.0 `<canvas>` KVMR on `/ws/amt-kvm/:deviceId`, and `@xterm/xterm` Serial-Over-LAN on `/ws/amt-sol/:deviceId`).

---

## 📁 Persistent Volumes & Disaster Recovery (`/app/data` & `/app/branding`)

*   `/app/data` (`chmod 700` inside container):
    *   `vitrine.db`: SQLite WAL database (Schema **`v24`** + `devices_fts`) with `v2:` canonical HMAC-SHA256 hash-chained audit logs and `audit_chain_anchors`.
    *   `.vault-key.json`: Auto-generated instance master secret & KDF salt (`0600` permissions, unless overridden by `VITRINE_MASTER_KEY_FILE`, `VITRINE_MASTER_KEY`, or `LAPS_MASTER_SECRET`).
    *   `backups/`: Scheduled, manual, and pre-upgrade Streaming V3 AES-256-GCM `.vrmm-backup.gz` (`VRMMENC2`, backward-compatible with `VRMMENC1`) archives.
    *   `recordings/`: Server-side `ffmpeg` VP8 `.webm` remote & Ghost session recordings with SHA-256 verification.
    *   `packages/`: Uploaded MSI/DEB/binary software packages served to endpoints.
    *   `signed-agents/`: Authenticode verification metadata, auto re-signed OTA binaries, and cached signed executables (`0700`).
    *   `agent-slots/`: Persistent per-OS agent binary slots (`windows/`, `linux/`, `macos/`) and `.prev` rollback directories (`0700` root) enabling in-UI agent updates, manual `.tar.gz` uploads, and independent Stable/`alpha-agents` channels inside immutable Docker containers.
    *   `signing-staging/`: Temporary `0700` staging directory used during Authenticode script/executable signing.
    *   `macos-cache/`: Cached universal macOS agent + `VitrineHelper` tarballs synced from GitHub Releases for `.pkg` building (`0700`).
    *   `tmp/`: Isolated `0700` scratch directory used for atomic database backup snapshots cleanly within the container's read-only root filesystem.
*   `/app/branding`: Stores custom uploaded white-label logos (`logo.png`). On first boot with an empty volume or bind mount, the container automatically seeds the default Vitrine logo from `/app/branding-defaults/logo.png`.

> **Important**: Store your **Backup Encryption Recovery Key** offline in your password vault! Super Admins can reveal, copy, or download a `.txt` escrow copy at any time via **Settings -> Updates & System Backups -> Reveal / Export Recovery Key (MFA)**.

---

## 📖 Full Documentation

*   [**GitHub Repository**](https://github.com/TylerHats/Vitrine-RMM)
*   [**Vitrine RMM GitHub Wiki**](https://github.com/TylerHats/Vitrine-RMM/wiki)
*   **License**: GNU General Public License v3.0 (`GPL-3.0-only`)
