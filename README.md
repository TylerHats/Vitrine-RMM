# Vitrine RMM

<p align="center">
  <img src="branding/logo.png" alt="Vitrine RMM Logo" width="220" />
</p>

<p align="center">
  <strong>Modern, glassmorphic self-hosted RMM with native WSS Remote Control &amp; Ghost Sessions.</strong><br/>
  Modular enterprise MSP platform featuring OpenID Connect (PKCE) SSO, 22-permission RBAC &amp; scoped API keys, <strong>Super-Admin-Configurable Dual-Control (Four-Eyes) Approval Workflows</strong>, HMAC-SHA256 hash-chained audit logs with <strong>WORM SIEM Streaming &amp; External Chain Anchoring</strong>, <strong>Streaming V3 Backups (<code>VRMMENC2</code>)</strong>, SQLite <strong>FTS5</strong> instant search, server-enforced two-way remote consent &amp; role/lock-screen bypass controls, encrypted OEM Hardware Warranty APIs, native ConPTY/POSIX PTY multi-tab terminals &amp; pop-out windows, Win32/Xvfb/macOS Ghost Sessions with server-side WebM recording, Wayland ScreenCast remote desktop, 4-tier cascading policy &amp; visual tray/banner designers, per-site relay agents, Redfish/SNMP/Hypervisor orchestration, restic backups, server-side PDF QBRs, and universal macOS CI builds.
</p>

<p align="center">
  <a href="https://github.com/TylerHats/Vitrine-RMM/releases/latest"><img src="https://img.shields.io/badge/Release-v3.7.0_Alpha-00f2fe?style=flat-square&logo=github" alt="v3.7.0 Alpha" /></a>
  <a href="https://github.com/TylerHats/Vitrine-RMM/wiki"><img src="https://img.shields.io/badge/Documentation-GitHub_Wiki-00f2fe?style=flat-square&logo=github" alt="Wiki Documentation" /></a>
  <a href="https://hub.docker.com/r/tylerhats/vitrine-rmm"><img src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-blue?style=flat-square&logo=docker" alt="Docker Hub Multi-Arch" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-green?style=flat-square" alt="License" /></a>
</p>

---

## 🧪 Alpha Testers Wanted

Vitrine RMM is a self-hosted remote monitoring and management (RMM) platform for MSPs, IT teams and homelabs: agent-based device management, patching, scripting, policies, remote control, QuickSupport sessions and more.

> **Status: alpha.** Vitrine is under active development. **Expect bugs and breaking changes between versions, and please don't use it on production fleets or devices you can't afford to break.** Test it in a lab, on VMs or on spare machines, and keep backups.

**How to try it**

*   **Docker (recommended):** `git clone https://github.com/TylerHats/Vitrine-RMM.git && cd Vitrine-RMM && docker compose up -d` (see [Quick Start](#2-multi-arch-docker-compose-deployment-recommended--amd64--arm64) and [`DOCKER_README.md`](DOCKER_README.md)).
*   **Bare metal (systemd):** `./install.sh` from the cloned repo (see [Quick Start](#3-automated-bare-metal-installation-systemd)).
*   First-run setup needs the one-time setup code: `install.sh` prints it in its summary, and Docker prints it to the container log (`docker logs <container>`) until setup is complete.

**What would help most**

*   Fresh installs on different Linux distros, architectures and Docker hosts.
*   Agent enrollment and updates on Windows and Linux test machines.
*   SSO/OIDC with your identity provider, QuickSupport sessions, and upgrades from earlier versions.

**How to report issues**

*   Bugs and rough edges: open a [GitHub issue](https://github.com/TylerHats/Vitrine-RMM/issues) with your version or commit, install method (Docker or `install.sh`), OS, steps to reproduce, and relevant logs.
*   Questions, ideas and general feedback: start a [GitHub Discussion](https://github.com/TylerHats/Vitrine-RMM/discussions).
*   Security problems: please **don't** open a public issue. Report them privately as described in [SECURITY.md](SECURITY.md).

## 💜 Support the Project

Vitrine RMM is free and open source (AGPL-3.0-or-later). If it's useful to you, or you'd like to help it get to a stable release, you can support development through [GitHub Sponsors](https://github.com/sponsors/TylerHats). Testing, bug reports and feedback help just as much.

---

## 📸 Product Tour

<p align="center">
  <img src="docs/screenshots/fleet-dashboard.png" alt="Vitrine RMM Fleet Dashboard" width="100%" />
</p>

| Endpoint Hardware &amp; Telemetry (`7D` View) | Silent Background Tools &amp; Live ConPTY |
| :---: | :---: |
| ![Device Hardware Telemetry](docs/screenshots/device-detail-telemetry.png) | ![Background Tools Live Terminal](docs/screenshots/background-tools-terminal.png) |

| OEM Hardware Warranty APIs (`Settings`) | Manual Override &amp; Verified Entitlement (`Device Detail`) |
| :---: | :---: |
| ![OEM Hardware Warranty APIs](docs/screenshots/settings-warranty-apis.png) | ![Device Detail OEM Warranty](docs/screenshots/device-detail-warranty.png) |

| Server-Enforced Two-Way Consent Controls (`Policies`) | Visual Dynamic Notice &amp; Reboot Snooze Banner Designer |
| :---: | :---: |
| ![Two-Way Remote Consent Settings](docs/screenshots/policies-consent-settings.png) | ![Visual Banner Designer](docs/screenshots/visual-banner-designer.png) |

| Native Intel AMT RFB 3.8/4.0 KVM &amp; Ghost Sessions | Multi-Tab Native OEM Drivers &amp; Firmware (Dell / Lenovo / HP / LVFS) |
| :---: | :---: |
| ![Intel AMT RFB Hardware KVM](docs/screenshots/remote-control-amt-ghost.png) | ![Native OEM Driver Platform](docs/screenshots/oem-drivers-firmware.png) |

| Native Windows EV-Signed GUI Installer | Linux GNOME &amp; KDE Plasma SNI Live Trays |
| :---: | :---: |
| ![Windows Installer Live](docs/screenshots/windows-agent-live.png) | ![Linux KDE Plasma Agent Live](docs/screenshots/linux-kde-agent-live.png) |

| macOS ScreenCaptureKit &amp; `VitrineHelper` Menu Bar | Live WSS Tray Branding &amp; Interactive Menu Builder |
| :---: | :---: |
| ![macOS Agent Live](docs/screenshots/macos-agent-live.png) | ![Policies Tray Editor](docs/screenshots/policies-tray-editor.png) |

| Dual-Channel Updater (Stable Releases vs Alpha Commits) | Hierarchical Agent Rollout &amp; Protocol Compatibility |
| :---: | :---: |
| ![Updates Channels & Watchdog](docs/screenshots/settings-updates-channels.png) | ![Agent Rollout Policies](docs/screenshots/settings-updates-rollout.png) |

| Session Recordings Archive (`ffmpeg` VP9 / H.264 `.webm`) | Cross-Distro Linux GNOME Support Tray |
| :---: | :---: |
| ![Session Recordings Archive](docs/screenshots/session-recordings.png) | ![Linux GNOME Agent Live](docs/screenshots/linux-agent-live.png) |

| Restic REST/S3 Backups &amp; Granular File Recovery | Network Relays, Redfish OOB &amp; L2 Topology |
| :---: | :---: |
| ![Restic Granular File Recovery](docs/screenshots/endpoint-backups-restic.png) | ![Network Topology & Relays](docs/screenshots/network-topology-relays.png) |

| Cryptographic Audit Chain &amp; Global Search (`Ctrl+K`) | Modular Feature Gating (`Settings -> Feature Modules`) |
| :---: | :---: |
| ![Audit Trail & Global Search](docs/screenshots/audit-global-search.png) | ![Feature Modules Settings](docs/screenshots/feature-modules-settings.png) |

| Per-Policy &amp; Tray Square Icon Cropper | QuickSupport Client Portal (`/remote`) |
| :---: | :---: |
| ![Icon Cropper Modal](docs/screenshots/policies-icon-cropper.png) | ![QuickSupport Portal](docs/screenshots/quicksupport-portal.png) |

| System Settings &amp; Multi-Tenant Administration |
| :---: |
| ![System Settings Overview](docs/screenshots/settings-overview.png) |

---

## 📖 Detailed Documentation (GitHub Wiki)

All deep architectural guides, API references, security specifications, and setup walkthroughs are maintained in the [**GitHub Wiki**](https://github.com/TylerHats/Vitrine-RMM/wiki):

*   [**Installation & Setup**](https://github.com/TylerHats/Vitrine-RMM/wiki/Installation-and-Setup) — Node.js `>=22.13.0` (Node 22 LTS), Clang + LLD + MinGW-w64 UCRT Windows PE & Linux `x86_64`/`arm64` C++17 toolchains, hardened bare-metal `systemd` install (dedicated locked `vitrine` system user, `ProtectSystem=strict`, `ProtectHome=yes` or `read-only` under `/home` or `/root`, `UMask=0077`), hardened multi-arch (`linux/amd64` & `linux/arm64`) `node:22-trixie-slim` + `tini` + static `ffmpeg` Docker Compose deployment (`127.0.0.1:8080`, `read_only: true`, `cap_drop: ALL`, Docker Secrets `VITRINE_MASTER_KEY_FILE`, `/app/data/agent-slots/` persistent agent storage), guided **Setup Wizard** with live **Reverse Proxy Self-Test Suite**, **Feature Modules** toggles, and `Signing API` configuration.
*   [**Architecture & Security**](https://github.com/TylerHats/Vitrine-RMM/wiki/Architecture-and-Security) — Async `crypto.scrypt` & OpenID Connect (`S256 PKCE`) SSO, **22-permission RBAC** & scoped API keys, **Super-Admin-Only Configurable Dual-Control Approval Workflows** (with self-protecting rule updates & 3-layer anti-lockout), RFC 6238 Step-Up MFA + HMAC-SHA256 recovery codes, **Cryptographic HMAC-SHA256 Hash-Chained Audit Logs (`v2:`) + WORM SIEM (`json`/`cef`/`splunk_hec`) & External Audit Chain Anchoring**, AES-256-GCM Secret Vault (HKDF subkeys, `.vault-key.json` / `VITRINE_MASTER_KEY_FILE`), `sessionTokenHash`-bound ephemeral WebSocket tickets, QuickSupport `t-quicksupport` sandbox tenant isolation, single-use consumed remote consent requests, Authenticode PKCS#7 checks, strict CSP & SSRF defense, and **Modular Guest Access Portal**.
*   [**Offboarding & Data Archive Vault**](https://github.com/TylerHats/Vitrine-RMM/wiki/Offboarding-and-Archive-Vault) — Clean endpoint & client offboarding, **Per-Site Primary/Fallback Relay `409` Offboarding Protection Guard**, offline queue & auto-archive rules, preserved BitLocker/LAPS Data Archive Vault, automatic resurrection, and deleted-tenant tombstones.
*   [**Hierarchical Policy & Condition Alerting Engine**](https://github.com/TylerHats/Vitrine-RMM/wiki/Hierarchical-Policy-Engine) — 4-tier cascading governance (`Global -> Client -> Site -> Role`), **Cross-OS Light/Dark Theme Parity** (admin `theme_mode` / `tray_theme_mode` / `themeMode` overriding OS preference across Win32 `AppsUseLightTheme`/`SystemUsesLightTheme`/`uxtheme.dll`/dark `COMBOBOX`, macOS `VitrineHelper` `NSApp.appearance` + dynamic AppKit materials, Linux GNOME/KDE `vitrine-tray.py` via Gio D-Bus XDG Portal + `kdeglobals`, and Web UI), **Visual Tray Menu Editor** with live Light/Dark preview, **Visual Dynamic Notice & Reboot Snooze Banner Designer** (Windows/Linux/macOS native dialogs + ack telemetry), **Windows Event ID Alerting**, Script-to-Custom-Field rules, and stateful incidents across Web UI, SMTP, Multi-Channel Webhooks, and auto-closing PSA tickets.
*   [**Native WSS Agents, Remote Control, Ghost Sessions & Migrations**](https://github.com/TylerHats/Vitrine-RMM/wiki/Native-WSS-Agents-and-Remote-Control) — Native **WSS (`/ws/agent` + `/ws/media/:sessionId`)** transport, enterprise-grade **Remote Control** (up to `3840px` native resolution, `12 FPS` / `75` quality defaults, live `set_quality`, Fit-to-Screen vs `1:1` Pixels, Fullscreen, Multi-Monitor `select_monitor`, Autotype Clipboard + sync, Special Keys incl. Session-0 `SendSAS` `Ctrl+Alt+Del`, Lock Screen, View-Only, Session-0 -> Console `TokenUIAccess`, **Wayland `org.freedesktop.portal.ScreenCast` + `RemoteDesktop` PipeWire capture** + X11/`Xrandr` multi-monitor & shifted-key support, macOS `ScreenCaptureKit`), **Interactive Ghost Hidden GUI Sessions** (Win32 `CreateDesktopW` `1920x1080` + `ChildWindowFromPointEx`/`WM_NCHITTEST`/`WM_MOUSEWHEEL` for `control.exe`/`appwiz.cpl`/`.msc`/`.msi`; Linux `Xvfb` `1920x1080x24` + isolated `dbus-daemon` + `Gtk`/`Vte.Terminal`; macOS Backstage PTY + `forkpty` Ghost canvas), **Admin Auto-Record + Tech Ad-Hoc `.webm` Recording** (`Start`/`Pause`/`Resume`/`Stop`, stealth mode, resolution-safe `ffmpeg`), **single-binary QuickSupport (`QuickSupport-<ServiceName>.exe`)** with ad-hoc self-elevation & optional tech-code gating, GitHub Actions **per-OS agent bundle workflows** (`agent-bundles.yml` + `macos-agent.yml` with `macos-15`/`macos-14` runner dispatch, Apple Developer ID Hardened Runtime signing, `agent-<os>-v*` scoped releases, & `alpha-agents`), Auto Re-Sign & per-OS OTA self-updates, and the self-contained **Agent Migration Hub** (including optional **MeshCentral 2** migration wizard).
*   [**Network Discovery, Relays, Redfish OOB & Virtualization**](https://github.com/TylerHats/Vitrine-RMM/wiki/Network-Discovery-and-Topology) — Per-Site Primary/Fallback Relay Agents with automatic failover, relay-routed **SNMPv2c/v3 L2 Topology (`LLDP`/`CDP`/VLANs)**, relay-routed **DMTF Redfish OOB** (Dell iDRAC / HPE iLO / Supermicro sensors, SEL & power actions), **Proxmox VE / VMware vSphere / Hyper-V** monitoring & actions, and opt-in **Native Intel vPro / AMT CIRA MPS (`:4433`)** with browser **RFB 3.8/4.0 `<canvas>` KVMR**, **`@xterm/xterm` Serial-Over-LAN (`SOL`)**, and **`boot_sol` BIOS redirect**.
*   [**Backups, Self-Updater & Disaster Recovery**](https://github.com/TylerHats/Vitrine-RMM/wiki/Backups-Updates-and-Maintenance) — Streaming V3 AES-256-GCM `.vrmm-backup.gz` (**`VRMMENC2`** 64 KiB chunked AEAD + streaming USTAR tar + gzip + legacy `VRMMENC1` compat, Schema **`v24`**, isolated `data/tmp/`, including `branding/hold-themes/*.{mp4,webm}`) control-plane backups with DR keys (`VITRINE_MASTER_KEY_FILE`), **Split Control Plane vs. Per-OS Agent Binary Slots (`Windows`, `Linux`, `macOS` under `$DATA_DIR/agent-slots/`)** supporting in-UI Docker agent updates, independent Stable/`alpha-agents` channels, manual `.tar.gz` bundle uploads, `.prev` slot rollback & **Pre-Update Compatibility Warning Modal** (flagging active endpoints `< v2.4.0`, unknown version, or legacy protocol), **Pre-DB Boot Watchdog Rollback (`checkPendingBootWatchdogBeforeDb()`)** & endpoint `.ota.prev` self-rollback, **Hierarchical Agent Rollout (`Global -> Client -> Site -> Device`)** with version pinning and Wire Protocol `v1`/`v2` compatibility, **Modular Endpoint Restic Backups** (Local Host Path, automatic SMB/NFS OS mount/unmount, append-only `rest:` REST server, S3/B2 with auto-`restic` setup, **Restore Path Hardening**, granular snapshot file browser & selective `--include` restore), and key escrow.
*   [**Silent Background Management Suite**](https://github.com/TylerHats/Vitrine-RMM/wiki/Background-Management-Suite) — Multi-tab `@xterm/xterm` **ConPTY / `forkpty` PTY terminals** with standalone **Pop-Out Windows**, **Fast Reliable Binary File Transfers (`VFT1` `256 KiB` WSS frames with credit flow control, streaming `IncrementalSha256`, `fs_list`/`fs_op`, dedicated worker threads, lazy `file.slice()` `2 MiB` chunked browser staging up to `10 GiB` with 6h idle TTL, resume/retry/cancel + `/transfer-status/:uploadId`, and HTTP `Range` downloads)** + ACL editor, Process Tree & Kill Tree, Service Startup Type editor, Expandable Windows Registry tree + `Up` button + recursive search & CRUD / Linux `sysctl` / macOS `defaults`, Full Windows Task Scheduler folder tree (up to 1000 tasks), Cross-OS Startup Items, and **Mobile PWA mode** with Desktop View override.
*   [**Patch Management, Deep Telemetry & Shadow IT**](https://github.com/TylerHats/Vitrine-RMM/wiki/Patch-Management-and-Deployments) — Vault-encrypted Windows OS Product Key reveal, real **NVMe/SATA SMART** disk health, **Native OEM Driver & Firmware Platforms** (Dell `dcu-cli.exe`, Lenovo `LSUClient`, HP `HPIA`/`HPCMSL`, Linux LVFS `fwupdmgr`), Linux `apt`/`dnf`/`pacman`/`snap`/`flatpak` inventory, OS & 3rd-party updates with **`kb_blacklist` exclusion** across `winget`/`brew`/`apt`/`dnf`, **1-click silent software uninstall**, Pending Reboot triggers, Defender + 3rd-party AV/EDR telemetry, **OSV.dev** Linux package CVE tracking (`VITRINE_OSV_ENABLED`), and modular **Shadow IT / Rogue Remote-Tool Detection**.
*   [**Self-Healing, Script Versioning & Automations**](https://github.com/TylerHats/Vitrine-RMM/wiki/Self-Healing-and-Automations) — Condition watchdogs with circuit-breaker flap protection, **Script Version History, Diff & Rollback**, native `cmd.exe /d /c` batch execution, **Expanded Script-to-Custom-Fields** (`VITRINE_CF_SET`, JSON stdout & regex), Scheduled Cron Automations, and modular Runbooks/SOPs.
*   [**Two-Way PSA, Bidirectional ITFlow, QBR PDFs & REST API**](https://github.com/TylerHats/Vitrine-RMM/wiki/Two-Way-PSA-and-REST-API) — **Bidirectional ITFlow** setup wizard & asset/ticket sync, HaloPSA/ConnectWise/Autotask/Syncro/Zammad adapters with **PSA auto-close on recovery**, **NinjaRMM-style Global Search (`Ctrl+K`)**, server-side **`pdfkit` Executive QBR PDFs** with monthly/quarterly email scheduling, and REST/WebSocket reference.

---

## 🛠️ High-Level System Architecture

```mermaid
graph TD
    Client["Managed Endpoints<br/>(Win32 UCRT PE / Linux C++17 .deb,.rpm,.sh / macOS Universal .pkg)"] -->|Native WSS /ws/agent & /ws/media| API["Vitrine Fastify Control Plane"]
    Relay["Per-Site Primary & Fallback Relay Agents"] -->|LAN SNMP L2, Redfish iDRAC/iLO & Subnets| API
    Appliances["Hypervisors & OOB Hardware<br/>(Proxmox / vSphere / Hyper-V / Redfish / Optional AMT :4433)"] -->|Direct, Relay & CIRA MPS| API
    IdP["Enterprise OIDC IdP (Authentik / Okta / Entra ID)"] <-->|Auth Code + S256 PKCE| API
    UI["Modular Glassmorphic SPA & Mobile PWA<br/>(Desktop, Pop-Out PTY/Remote/Ghost, /remote, /guest)"] -->|Strict CSP + Auth + WS| API
    API --> DB[("SQLite WAL Database (Schema v24 + FTS5)")]
    API --> Vault[("AES-256-GCM Vault (HKDF), Audit Chain v2, SIEM & Dual-Control")]
    API --> Archive[("Data Archive Vault, Tombstones & Relay Guards")]
    API --> Media["WSS Media Relay + ffmpeg Server-Side WebM Recorder"]
    API --> Policy["4-Tier Policy, Live WSS Tray/Banner Push & Event ID Rules"]
    API --> Ops["Feature Modules: Restic Backups, Shadow IT, QBR PDFs, Scripts & Migrations Hub"]
    API -->|RFC 3161 Authenticode| Signer["Auto Re-Sign, Channel Updater & Agent Rollout Engine"]
    API <-->|Bidirectional Assets, Tickets, Replies & Auto-Close| PSA["ITFlow / HaloPSA / ConnectWise / Autotask / Syncro / Zammad"]
    API -->|Direct High-Priority Alerts & Digests| Notify["SMTP Relay, Slack, Teams, Discord & PagerDuty"]
```

---

## ⚡ Quick Start

### 1. Requirements
*   **Operating System**: Linux (`x86_64` / `amd64` or `aarch64` / `arm64`, Debian 12+ or Ubuntu 22.04/24.04 LTS recommended) or any Docker host.
*   **Runtime & Media Tools**: Node.js **>=22.13.0** (**Node 22 LTS**) & `npm`, `python3`, `make`, `g++`, plus `ffmpeg` + `openssl` + `ca-certificates` + `osslsigncode` for server-side `.webm` session recording, TLS cert generation, and Authenticode verification (pre-baked in Docker images via `node:22-trixie-slim` + static `ffmpeg`; installed automatically on Debian/Ubuntu by `./install.sh`). Bare-metal builds also use `clang`, `lld`, `mingw-w64`, and cross-arch `g++` for native PE/POSIX agent templates.
*   **Self-Contained Architecture**: Vitrine RMM runs natively using its own WSS agent transport for enrollment, PTY terminals, background tools, remote control, Ghost sessions, and recording. For teams moving off an existing **MeshCentral 2** installation, use the self-contained **Agent Migration Hub** wizard (`Agent Migrations` view).

### 2. Multi-Arch Docker Compose Deployment (Recommended — `amd64` & `arm64`)
```bash
git clone https://github.com/TylerHats/Vitrine-RMM.git
cd Vitrine-RMM
docker compose up -d
```
Pulls the pinned multi-architecture (`linux/amd64` & `linux/arm64`) image from Docker Hub (`tylerhats/vitrine-rmm:3.7.0`; `:latest` also available). By default `docker-compose.yml` binds `127.0.0.1:8080:8080` for reverse-proxy termination with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `tini` (`init: true`), `pids_limit: 256`, and `mem_limit: 2g`. See [`DOCKER_README.md`](DOCKER_README.md) for Docker Secrets (`VITRINE_MASTER_KEY_FILE`), host bind-mount permissions, direct LAN exposure (`8080:8080`), optional port `4433` (Intel AMT CIRA MPS), and full environment variable details.

> **Release automation:** publishing a GitHub Release builds the multi-arch image with GitHub Actions (Trivy-gated) and pushes it to Docker Hub (`tylerhats/vitrine-rmm`) and GitHub Container Registry (`ghcr.io/tylerhats/vitrine-rmm`) with the same tags: `:X.Y.Z`, `:X.Y`, `:X` and `:latest` (stable releases only).

### 3. Automated Bare-Metal Installation (`systemd`)
```bash
git clone https://github.com/TylerHats/Vitrine-RMM.git
cd Vitrine-RMM
./install.sh
```
`install.sh` automatically provisions a self-contained, SHA-256-verified **Node.js 22 LTS** runtime in `.node-runtime/` if a system-accessible Node 22 LTS (`>=22.13.0`, `<23`, not under `/root/` or `/home/`) is not already present (override with `VITRINE_FORCE_MANAGED_NODE=true`); installs **`python3`**, **`make`**, **`g++`**, **`ffmpeg`**, **`openssl`**, **`ca-certificates`**, best-effort **`osslsigncode`**, **Clang + LLD + MinGW-w64**, and Linux POSIX (`x86_64` / `aarch64`) cross-compiler toolchains (`DEBIAN_FRONTEND=noninteractive`); stops any active `vitrine-rmm.service` cleanly before updating `node_modules/` and `dist/`; runs clean `npm ci` builds for `frontend/` and `backend/` (with `better-sqlite3` v13 N-API support); prompts interactively for **bind host IP** (default `127.0.0.1`, overridable via `VITRINE_HOST`/`HOST`), **`VITRINE_TRUST_PROXY`**, and **in-app git self-updates** (`VITRINE_DISABLE_GIT_SELF_PULL`); locks `./data` subdirectories (`chmod 700`, including `agent-slots/`, `signed-agent-templates/`, `file-staging/`, `data/tmp/`, and `data/macos-cache/`); preserves `.env` (`0600`) overrides across upgrades; creates/uses a dedicated locked `vitrine` system user (`VITRINE_SERVICE_USER`); and installs/restarts a sandboxed `vitrine-rmm.service` (`ProtectSystem=strict`, `ProtectHome=yes` automatically relaxed to `read-only` if installed under `/home` or `/root`, `NoNewPrivileges=true`, `PrivateTmp=true`, `UMask=0077`). Supports `--systemd`, `--no-systemd`, and `--non-interactive` flags.

### 4. First-Run Bootstrap & Guided Setup Wizard
Open `http://localhost:8080/` (or your reverse-proxy HTTPS URL) in your browser:

> **One-time setup code.** Creating the first administrator needs a setup code that the server makes on its first start. `install.sh` shows it in its final summary, and Docker prints it in the container log on every start until setup is done (`docker logs <container>`). To show it again or make a new one: `sudo vitrine-setup-code show|regenerate` on a bare-metal install, or `docker exec <container> vitrine-setup-code show|regenerate` in Docker. The code stops working once the first administrator exists. To pin a code yourself (for automation), set `VITRINE_SETUP_CODE`.
>
> **Outbound checks behind a "fake IP" proxy.** CVE lookups (OSV.dev) go through the same outbound safety guard as everything else, so DNS answers in special ranges are refused. If your egress proxy hands out addresses from `198.18.0.0/15`, set `VITRINE_OUTBOUND_ALLOW_FAKE_IP_RANGE=true`. This only applies to operator-fixed endpoints such as OSV, never to URLs that users enter.
1. **Create Your Initial MSP Super Admin & Verify TOTP**: Fresh installs start clean (zero hardcoded/demo credentials) and guide you through enrolling RFC 6238 TOTP MFA + saving 8 single-use emergency recovery codes (`hmac:` sealed).
2. **Guided Setup Wizard**:
   * **White-Label Branding & Icon Cropper**: Upload and crop custom logos/icons, configure adaptive Light/Dark/System themes, and customize QuickSupport (`/remote`) profiles.
   * **Live Reverse Proxy Self-Test Suite & Optional TLS Certificate Pinning (`--pinnedpubkey`)**: Verify `VITRINE_TRUST_PROXY=true`, forwarded headers, live WSS upgrade (`/ws/proxy-selftest`), 5 MB/25 MB upload throughput, unbuffered streaming downloads, and long-poll timeout checks with copyable Remediation snippets for **Nginx**, **Nginx Proxy Manager**, **Caddy**, **Traefik**, **Apache**, and **Cloudflare Tunnel**. Optionally enable **TLS SPKI SHA-256 Certificate Pinning** (during OOBE or later in **Settings -> Agents, Signing & Proxy**), with live server pin auto-detection (`POST /api/proxy-tls/extract-pin`), primary + backup rotation pins, and embedded OpenSSL/Certbot `--reuse-key` rotation instructions so `curl --pinnedpubkey` enforces exact key matching across deployment one-liners and Linux/macOS installers (even in `self_signed` LAN mode).
   * **Code Signing API, SMTP, OIDC SSO & Key Escrow**: Configure local/LAN Authenticode signing (`POST /sign` with `None` / `Bearer` / `X-API-Key` / custom header + Live Test Sign), SMTP relays, OIDC PKCE SSO, and backup recovery passphrase escrow.
   * **SSO setup guide**: see [docs/SSO.md](docs/SSO.md) for provider settings, Authentik notes (email_verified, groups, sign-out), role mapping and MFA re-checks.
   * **Global Admin Feature Modules (`Settings -> Feature Modules`)**: Enable/disable optional platform capabilities cleanly across the UI and APIs:
     * **Enabled by Default**: `virtualization` (`Hypervisors & Virtualization`), `network_topology` (`Network, L2 Topology & Redfish OOB`).
     * **Disabled by Default (Opt-In)**: `backups` (`Endpoint Backup & Recovery`), `documentation` (`Runbooks & Knowledge Base`), `psa_ticketing` (`Built-In PSA Tickets & Time Tracking`), `guest_access` (`Guest & Vendor Access Portal`), `shadow_it` (`Shadow IT & Rogue Tool Detection`), `intel_amt` (`Intel vPro / AMT Out-of-Band Engine` — requires explicit CIRA FQDN, TLS cert, and randomized MEBx policy before activation).

### 5. Upgrading to `v3.7.0` & Key Architecture Notes
*   **Automatic Schema Migration (`v24`)**: Startup migrates SQLite WAL databases cleanly from prior releases (`Schema v23` and earlier) to Schema **`v24`** (always export a pre-upgrade `.vrmm-backup.gz` archive first), adding Passkeys/WebAuthn credential storage (`user_passkeys`), SCIM 2.0 provisioning (`users.scim_external_id`, `settings.scim_*`, `scim_groups`, `scim_group_members`), CIS Level 1 compliance runs (`cis_scan_runs`, `cis_check_results`), JIT Admin Elevation grants (`jit_elevation_grants`), H.264/privacy media settings (`h264_streaming_enabled`), and per-policy Screen Hold Theme overrides (`blank_screen_theme_json`, with clips stored under `BRANDING_DIR/hold-themes/` and included in V3 backups).
*   **Removed Active MDM Profile Management**: MDM profile creation, CRUD tabs, policy bindings, and `/api/mdm-profiles` endpoints remain removed. Passive, read-only OS MDM inventory columns (`mdm_compliance_status`, `mdm_provider`) remain intact.
*   **Modular Feature Defaults**: `documentation`, `psa_ticketing`, and `guest_access` start **OFF** by default in `Settings -> Feature Modules` — re-enable any module you require.
*   **Bare-Metal Media & macOS Cache**: Install `ffmpeg` and `openssl` on bare-metal servers for server-side `.webm` recordings and TLS cert generation. Use `VITRINE_MACOS_PINNED_SHA256` to pin expected macOS universal bundle digests in air-gapped or high-assurance setups.
*   **Agent Migrations**: Existing fleets can move off legacy **MeshCentral 2** safely using the self-contained **Agent Migrations** wizard (`MigrationsHubView`), which connects lazily only while migrating endpoints.

### 6. Rust Agent Workspace & Native Backend Accelerator (Opt-In Coexistence)
Vitrine RMM includes a parallel Rust agent workspace and an optional `napi-rs` backend native accelerator alongside the default C++17 agents:
*   **Rust Agent Workspace (`agents/`)**: Houses `vitrine-core`, `vitrine-agent-posix`, `vitrine-win-common`, `vitrine-installer`, `vitrine-companion`, `vitrine-tray`, and `vitrine-quicksupport` — verified in CI via `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
*   **Opt-In `VITRINE_AGENT_IMPL=rust`**: Set `VITRINE_AGENT_IMPL=rust` when running `backend/posix-agent/build.sh`, `./install.sh`, Docker builds (`--build-arg VITRINE_AGENT_IMPL=rust`), or manual `agent-bundles.yml` / `macos-agent.yml` dispatches. **`cpp` remains the default** pending full VM E2E sign-off. The macOS Swift menu-bar/capture helper (`VitrineHelper.swift`) and Linux Python GTK3 tray UI remain unchanged.
*   **Backend Native Accelerator (`backend/native/vitrine-native`)**: Optional `napi-rs` addon accelerating `VRMMENC2` chunked AEAD crypto, `VFT1` file-transfer framing, `VMF1`/`VMF2`/`VH26`/`VVID` media framing, SHA-256, and gzip. Built automatically in Docker (`VITRINE_BUILD_NATIVE_ACCEL=true`) and best-effort in `./install.sh` when `cargo` is installed. If absent—or when `VITRINE_DISABLE_NATIVE=1` is set—the backend falls back seamlessly to pure JavaScript.

---

## 🛡️ What's New & Comprehensive Matrix (`v3.7.0`)

0. **What's New in `v3.7.0`, `v3.6.1`, `v3.6.0`, `v3.5.0`, `v3.4.2`, `v3.4.1` & `v3.4.0`**:
   * **`v3.7.0` Adaptive H.264/VP9/AV1 Codecs, Cross-OS Live Chat Popout, 11-Brand Warranties, Windows NVD CVEs & Fleet/UI Overhaul**:
     * **Adaptive Hardware-Accelerated Codecs & Protocol v3**: Negotiates **H.264 / VP9 / AV1** dynamically over `VH26`/`VVID` (strictly zero HEVC/H.265 or VP8) with server HW decode/encode relay matrix, automatic Windows & Linux FFmpeg codec-pack provisioning, native macOS VideoToolbox HW H.264, collapsed GPU `Enc:`/`Dec:` pills inside the GPU card (hidden on macOS), and unified Wire Protocol **`v3`** (`[1, 2, 3]`).
     * **Remote Desktop, Ghost Mode & Pop-Out Polish**: Decoupled Windows interactive input thread (eliminating mouse/keyboard rubberbanding), fixed lock-screen desktop switch freezes, added 60s same-user consent reconnect grace, Linux X11 Ghost window management (`libX11` `_NET_CLIENT_LIST` focus/close), non-shifting overlay toasts & viewport-clamped dropdowns, and clean Pop-Out closing for both Remote Desktop (preserving lock state) and Terminal.
     * **Cross-OS Dedicated Live Chat Popout**: Native chat popout windows on Windows (Win32/GDI+), Linux (GTK3), and macOS (AppKit) with 25 MiB sandboxed file/screenshot attachments, screen capture button, animated 3-dot tech typing indicator, and live end-user typing preview.
     * **10 GiB Uploads, Registry Tree & Task Scheduler Hierarchy**: Raised chunked uploads to **`10 GiB`** (`6h` idle TTL, streaming `IncrementalSha256`), added Registry `Up` button + expandable left tree + search jump, and exposed the full Windows Task Scheduler folder hierarchy (up to 1000 tasks).
     * **Inventory, Conditional Patching, Windows NVD CVEs & 11-Brand Warranties**: Consolidated onboarding + 6h periodic deep inventory into a single `Refresh Live Telemetry & Inventory` action; gated `Silent Uninstall` & `auto_patchable` with `VERSION > NEWVERSION` + `Update` button; added **NIST NVD API v2.0 + CISA KEV** Windows CVE scanning (optional NVD API key + 24h `nvd_cpe_cache`); expanded OEM warranties across **11 brands** (Dell, Lenovo + no-key public fallback, HP, Microsoft Surface Entra/Graph, plus 7 portal brands) with 3-tier auto-detection (SMBIOS → motherboard/BIOS → serial patterns), direct URL serial injection (Dell/Lenovo), and one-click portal buttons that copy S/N to clipboard by default; hid OEM Vendor Catalog unless matching Dell/Lenovo/HP.
     * **Fleet Operations, SSO & Strict No-Cache**: Offline-queued Wake-on-LAN enablement (`POST /api/devices/:id/enable-wol`); MeshCentral queued auto-push (`mesh_migration_queue`) & default hiding of unattempted imports; `Push to Fleet` immediate force OTA & `companion_installed = 1` compatible-endpoint filtering; Alpha self-update ancestor check; Fleet Task Log & Device Tasks Overview card; Network History `Approved`/`Not Approved`/`Unrated` classification; JIT eligible non-admin dropdown & CIS L1 `Clear Results`; SSO-only passwordless accounts, Authentik MFA-only step-up ACR flow & OIDC discovery validation; strict `no-store` caching (no `ETag`/`304`, service worker unregister); `better-sqlite3` v13 N-API; and interactive `install.sh` host IP / `VITRINE_TRUST_PROXY` / self-update prompts.
   * **`v3.6.1` AGPL-3.0-or-Later Relicensing, Migration-Only MeshCentral Decoupling & E2E Lab Hardening**:
     * **License Update (`AGPL-3.0-or-later`)**: Relicensed the entire repository to **GNU Affero General Public License v3.0 or later**, added `THIRD_PARTY_NOTICES.md`, `CLA.md`, and SPDX headers across source files, and updated Windows PE `LegalCopyright`, AppStream metadata, and README badges to `AGPL-3.0-or-later`.
     * **Strict Migration-Only MeshCentral Decoupling**: Extracted native endpoint execution to `backend/src/services/agent/deviceExecutor.ts`, slimmed `meshBridge` to a lazy migration-only bridge (never connects on boot), added the self-contained **Connect & Import from MeshCentral 2** panel inside `Agent Migrations`, and removed non-migration MeshCentral UI, fallbacks, Docker profile, and installer checks.
     * **E2E Multi-OS VM Lab Hardening, RBAC & Performance**: Verified end-to-end across Windows 11, Ubuntu, and macOS Sonoma VMs plus Authentik OIDC, ITFlow, MeshCentral2, and EV code signing (`144/144` tests). Removed all runtime demo/simulation stubs, hardened `scripts:run` & `UI_SAFE_SETTINGS_KEYS` RBAC projections, fixed signed PowerShell Authenticode PKCS#7 pinning, rewrote Ubuntu `OSV.dev` scanning to paginated `POST /v1/querybatch`, fixed Windows silent Session 1+ tray launch and macOS `NGROUPS_MAX` `setgroups` clamping, improved cache invalidation, and added weak `ETag` / `304` + 15s memoization on status/slot routes.
   * **`v3.6.0` Multi-Pass Security Hardening, Native Agent Safety, DB Performance & Stability**:
     * **Dual-Control, Auth & SSRF Hardening**: Persisted `__skipAutoRun` on approval requests, closed cross-tenant fleet-wide `multi_admin` voting, gated OS key / Intel AMT MEBx reveals (`laps_reveal_export`), scheduled automation runs, and agent pushes behind Dual-Control + Step-Up MFA; enforced discoverable passkey logins (omitting `allowCredentials`), full session revocation on backup restore & SCIM role sync (fixing `[object Object]` audit logging), orphaned hold-theme `404`, sanitized backup target responses, and IPv4-mapped IPv6 (`::ffff:...`) + zone-ID unwrapping across inline relay and SMTP SSRF guards.
     * **Native Agent Safety (Windows, Linux, macOS)**: Fixed Linux JIT sudoers expiry persistence for dotted usernames (`-dot-` slug unification + legacy `_` unlink), macOS `end_user_uac` AppleScript escaping, white-labeled macOS FileVault PRK unlink, `VTCompressionSession` AB-BA deadlock & `blackFrameCount` reset in `VitrineHelper.swift`, `/var/run/vitrine-cap-<uid>` capture fallback, POSIX `spawnWorker` busy/FD/slot cleanup, PTY `reapExited()` + 16-session cap, `SIGPIPE = SIG_DFL` child resets, Windows `strictAuthenticodeVerify` propagation into `companion-config.json`, `isSafeDirectoryNoReparse` handle/final-path checks, `killProcessesByExeName` `SYNCHRONIZE`, QuickSupport staged lock handle across `CreateProcessWithLogonW`, and Windows tray `WM_QUIT` modal teardown.
     * **Database Performance, Retention & WebSocket Reliability**: Fixed broken daily operational retention pruning (`script_executions.executed_at`, `installer_audit_log.downloaded_at`) and expanded isolated `safePrune` coverage to 16 operational/cache tables; normalized legacy `device_telemetry_history.recorded_at` timestamps and removed non-sargable `REPLACE(...)` calls; added 4 composite/partial alert indexes and a `WHEN` guard on `devices_fts_au`; eliminated `os_type` N+1 alert lookups and `GET /api/guest-grants` N+1 lookups; fixed global maintenance window suppression in self-healing; fixed TLS-over-CIRA `Duplex` backpressure (`onceDrainOrClose`), `/ws/terminal` backpressure & archived device enforcement, and `stopFfmpegProcess` `SIGTERM` fallback.
     * **Frontend Hardening & Bundle Optimization**: Fixed `AbortController` cancellation/races in `ReverseProxySelfTestPanel`, WebCodecs `VideoDecoder` release + JPEG dimension checks + lazy-loaded Intel AMT components (`RemoteScreenModal` down from `84.31 kB` to `66.18 kB`, deferring `xterm-vendor` on non-AMT sessions), linear OSC escape stripping in `MultiTabTerminalPanel`, RFB `ServerInit` clamping (`1..8192`), Dual-Control `202` `approvalRequired` & Step-Up MFA handling across settings/fleet/device views, `!document.hidden` + in-flight polling guards, and plaintext elevation password clearing.
     * **Infra, CI & Runtime**: Bumped Node.js floor to **`>=22.13.0`** (Node 22 LTS), added `osslsigncode` to Docker & `install.sh`, hardened `docker-compose.yml` `/tmp` with `noexec`, enabled `tsc -p tsconfig.test.json --noEmit` in CI (fixing 19 pre-existing test TS errors), set `macos-agent.yml` timeout to `240` minutes, and updated Dependabot major ignores (`@types/node`, `node`, `typescript`).
   * **`v3.5.0` Enterprise Identity, CIS & JIT Security, H.264 Streaming, and Privacy Hold Themes**:
     * **Passkeys (WebAuthn / FIDO2)** & **SCIM 2.0 User/Group Provisioning**: Hardware security key, Touch ID/Face ID, and Windows Hello passwordless/MFA passkeys alongside RFC 7643/7644 `/scim/v2/*` automated provisioning (`Users` & `Groups` lifecycle sync with Authentik/Entra/Okta, role mapping, and instant session/deprovision revocation).
     * **CIS Level 1 Benchmarks & QBR Compliance Reporting**: Live OS-specific **CIS Level 1** compliance scanning across Windows (`cis-windows-l1`), Linux (`cis-linux-l1`), and macOS (`cis-macos-l1`) with Fleet Compliance Dashboards, remediation guidance, and automatic scorecards embedded into generated **QBR PDF reports** (`GET /api/reports/qbr` / `/qbr.pdf`).
     * **Offline-Safe Just-in-Time (JIT) Admin Elevation**: Time-boxed local administrator privilege grants (`POST /api/devices/:id/jit-elevation`) with MFA step-up enforcement, optional Dual-Control approval gating, automatic expiry rollback inside native Windows/Linux/macOS agents even while offline, and instant manual revocation.
     * **H.264 Over `/ws/media` + Enhanced Remote Viewer Controls**: Native hardware/software H.264 Annex-B streaming (`Media Foundation` MFT on Windows, GStreamer/`libx264` on Linux, `VideoToolbox` on macOS) decoded via browser **WebCodecs** with seamless JPEG fallback, server-side `ffmpeg` H.264 `.webm` recording (locking single-session codec during active recordings with clear UI notice), **`30 FPS` cap** with **live FPS counter**, **Stream Codec (`Auto H.264 / JPEG` vs `Force JPEG`)**, **Show Remote Endpoint Cursor** toggle (`win_media`/`XFixes`/Wayland/`VitrineHelper`), and persisted **Local Cursor Style** (`Crosshair` / `Arrow` / `Dot` / `Hidden`).
     * **Block User Input, Blank User Screens & Hierarchical Screen Hold Themes**: Technician toggles to lock endpoint keyboard/mouse (`WH_KEYBOARD_LL`/`WH_MOUSE_LL` on Windows allowing tagged remote `SendInput`, `xinput` on X11, `CGEventTap` on macOS) and blank local screens with `WDA_EXCLUDEFROMCAPTURE` / `NSWindow.sharingType = .none` so remote technicians keep seeing the live desktop — rendered via `Global -> Client -> Site -> Role` cascading **Screen Hold Themes** (`Black`, `Branded Card`, or looping **MP4/WebM Video Clip** up to 25 MB with optional audio & custom banner overlay) and unconditionally auto-released on disconnect.
   * **`v3.4.2` Maintenance & Dependency Updates**: Fixed `docker-release.yml` registry target handling for automatic release-triggered `linux/amd64` + `linux/arm64` Docker publishes, upgraded `vite` `7.3.8 -> 8.4.2` & `nodemailer` `10.6.4 -> 10.6.5`, and cleared the final frontend ESLint warning (`0` errors, `0` warnings).
   * **`v3.4.1` Additions**: Global tiered API rate limiting (`@fastify/rate-limit` across `agent`/`strict`/`api`/`web` buckets), optional TLS SPKI SHA-256 certificate pinning (`curl --pinnedpubkey`) with OOBE Step 4 & Settings UI + backup rotation pins, OS-specific step-by-step **"How to Connect"** end-user instructions in the QuickSupport Portal, macOS QuickSupport -> permanent promotion helper/folder cleanup, CodeQL/Semgrep path-containment hardenings (`0` open alerts), and native `linux/arm64` + `linux/amd64` multi-arch Docker release builds.
   * **Single-Binary QuickSupport & Signed Agent Updates (Ed25519)**: Consolidated QuickSupport into a single self-contained executable on Windows (`QuickSupport-<ServiceName>.exe`) and single-file POSIX scripts with tech-code gating enabled by default and zero local LAPS account mutation, plus server-generated Ed25519 update signing keys (`agent-update-signing.key`, backed up/restored in `.vrmm-backup.gz`) verified across Windows (`ed25519_verify.hpp`), Linux, and macOS OTA updates.
   * **Security, OIDC SSO, First-Run Setup Code & OSV.dev CVE Tracking**: Enforced segment-normalized RBAC path checks, strict 16-byte AES-GCM auth tags, one-time first-run setup code (`vitrine-setup-code` / `VITRINE_SETUP_CODE`), replay-resistant timestamped webhook signatures, linear safe-trim helpers resolving 21 ReDoS alerts, hand-set vs SSO role mapping + opt-in JIT provisioning + password reset/invite hardening, Alpine Linux installers, and real OSV.dev Linux CVE tracking enabled by default (disable via `VITRINE_OSV_ENABLED=false` or Settings UI).
   * **Included from `v3.3.0`**: **Super-Admin-Configurable Dual-Control (Four-Eyes) Approval Workflows** (`bulk_script_run`, `script_run_default`, `laps_reveal_export`, `device_offboard`, `backup_restore`, `dual_control_config`, `updater_apply`, `user_role_elevation`, `POST /api/approvals/rules/bulk`, 3-layer anti-lockout); **Streaming V3 Backups (`VRMMENC2`)**; **WORM SIEM Streaming & External Audit Chain Anchoring**; and **Win32/POSIX/Wayland/FTS5 security & performance hardening**.
1. **Security, Container & Service Hardening**:
   * **Secret Vault, Rate Limiting, Auth & Endpoint Host Hardening**: Added global tiered **`@fastify/rate-limit`** protection across all routes (separating hashed `agent`, `strict` auth/public, authenticated `api`, and `web` buckets), `VITRINE_MASTER_KEY_FILE` file/Docker-Secrets support (`backend/src/services/vault/index.ts`), deterministic DR key derivation alongside legacy salt fallback, HKDF subkeys (`deriveVaultSubkey`), `v2:` canonical JSON HMAC-SHA256 audit log framing (`audit_logs`), `hmac:`-sealed recovery codes, `sessionTokenHash`-bound ephemeral `?ticket=` WebSocket auth (no raw `?token=` permitted on `/ws/*`), QuickSupport `t-quicksupport` sandbox tenant isolation with optional technician code verification, single-use `remote_consent_requests` consumption, **22** granular RBAC permissions (`ALL_GRANULAR_PERMISSIONS`, gating `laps:reveal`, `remote:elevate`, `devices:manage`, `remote:unattended`, `alerts:read`/`triage`, `docs:read`/`write`), Windows `%ProgramFiles%` elevation ACL hardening (`hardenAdminOnlyAcl`) + `tray\inbox`/`tray\outbox` separation, POSIX `O_CREAT|O_EXCL|O_NOFOLLOW` IPC, and endpoint Restic restore path hardening (`assertSafeRestoreTargetPath`).
   * **Hardened Docker & `systemd` Runtime**: Pinned `node:22-trixie-slim` base images, `tini` PID 1 init, multi-arch static `ffmpeg` (`mwader/static-ffmpeg:9.1`), `127.0.0.1:8080` default bind, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 256`, `mem_limit: 2g`, `data/tmp` (`0700`); plus bare-metal `vitrine` locked system service user, full `systemd` sandboxing (`ProtectSystem=strict`, `PrivateTmp=true`, `UMask=0077`, `VITRINE_DISABLE_GIT_SELF_PULL=true`), and **pre-DB boot watchdog rollback (`checkPendingBootWatchdogBeforeDb()`)** before SQLite initialization.
   * **CI/CD & Supply Chain Automation**: Added `.github/workflows/ci.yml` (TypeScript typechecks, tests, ESLint, Vite, MinGW-w64/Clang/POSIX agent builds, `bash -n`), `.github/workflows/docker-release.yml` & `.github/workflows/docker-build-check.yml` (native `ubuntu-24.04` `amd64` + `ubuntu-24.04-arm` `arm64` matrix builds with zero QEMU, per-arch Trivy `CRITICAL`/`HIGH` gating, `imagetools` OCI manifest merge, and GHCR/Docker Hub provenance attestations, skipping `agent-*` and prereleases), `.github/workflows/agent-bundles.yml` & hardened `.github/workflows/macos-agent.yml` (independent `vitrine-windows-agents.tar.gz`, `vitrine-linux-agents.tar.gz`, and universal `macos-15`/`macos-14` `vitrine-macos-universal.tar.gz` bundles + `.sha256` + concurrency-safe `agent-manifest.json`, targeted `agent-<os>-v*` releases, and rolling `alpha-agents` prerelease updates with Apple Developer ID Hardened Runtime signing gated by `REQUIRE_APPLE_SIGNING=true`), `.github/dependabot.yml`, `SECURITY.md`, and `CONTRIBUTING.md`.
   * **Split Control Plane & Persistent Per-OS Agent Slots (Docker UI Support & Compatibility Warnings)**: Separated **Control Plane (Server & Web UI)** updates from independent **Windows / Linux / macOS Agent Binary Slots** persisted in `$DATA_DIR/agent-slots/` (`/app/data/agent-slots/` in Docker containers). Operators—including Docker deployments running `read_only: true`—can switch individual OS slots between **Stable Releases** (`v*` / `agent-<os>-v*`) and **Alpha Agents** (`alpha-agents`), upload validated manual `.tar.gz` bundles, roll back via `.prev` backups, retain verified macOS cache binaries safely if GitHub `macos-15` capacity queues (`pendingCiBuild` surface without false OTA loops), and review the pre-update **Agent Compatibility Warning Modal** listing endpoints below `v2.4.0`, with unknown versions, or on legacy wire protocol `v1` before updating or pushing fleet rollouts (Wire Protocol **`v1`/`v2`/`v3`**).
2. **Server-Enforced Two-Way Remote Consent & Ghost Session Exemption**:
   * **End-User Allow / Deny Prompt Engine**: Interactive desktop sessions (`Remote Desktop`) are server-enforced via `/api/devices/:id/consent-status`, `/api/devices/:id/remote-consent/request`, `/api/agent/consent-response`, and WSS/task polling so `/api/devices/:id/remote-session` rejects unapproved workstation connections cleanly until permitted or explicitly exempt (with single-use approval consumption).
   * **Granular Policy Controls (`Policies -> Remote Control Privacy Consent`)**: Configure **Consent Prompt Timeout (`5s–300s`)**, **Action If Consent Times Out** (`Allow` or `Deny`), **When Locked or at Sign-In Screen** (`consent_skip_when_locked` powered by OS lock/greeter detection), and **Skip Consent Prompt by Device Role** (configurable per tier, defaulting to `Server` & `Domain Controller`).
   * **Ghost Session Exemption**: **Ghost Sessions** remain completely isolated in the background and exempt from foreground user consent prompts.
3. **11-Brand OEM Hardware Warranty Lookup, Auto-Detection & Manual Overrides**:
   * **Admin Vendor API Configuration (`Settings -> SSO, PSA & SMTP`)**: Store AES-256-GCM encrypted credentials for **Dell TechDirect v5** (`Client ID + Secret`), **Lenovo Support v2.5** (`API Key` + no-key `pcsupport.lenovo.com` fallback), **HP Warranty v2** (`API Key + Secret`), and **Microsoft Surface** (`Tenant ID + Client ID + Secret` via Entra ID / Graph) with live `Configured` / `Not Configured` status pills.
   * **3-Tier Auto-Detection, Direct Portal Links & Manual Entry (`Device Detail`)**: Detects all 11 brands (Dell, Lenovo, HP, Microsoft Surface, Apple, Acer, ASUS, Samsung, MSI, Razer, Framework) via SMBIOS metadata → motherboard/BIOS hints → high-confidence serial patterns; provides one-click **Open `<Brand>` Warranty Lookup** buttons (pre-filling S/N in URL for Dell/Lenovo and copying S/N to clipboard by default for all brands); supports manual overrides (**Edit Manually**) and honest **`Unknown`** fallback.
4. **Native WSS Remote Control, Theme Parity, Ghost GUI & `.webm` Recording**:
   * **Cross-OS Native Theme Parity**: Native Light/Dark theme detection across Windows Win32 (`AppsUseLightTheme` / `SystemUsesLightTheme` + `uxtheme.dll` + dark `COMBOBOX`), macOS (`VitrineHelper` `NSApp.appearance` + `ThemeAwareEffectView` dynamic AppKit materials), Linux GNOME & KDE Plasma (`vitrine-tray.py` / `vitrine-install-confirm.py` via Gio D-Bus XDG Portal + `kdeglobals`), and Web UI — with admin policy (`theme_mode` / `tray_theme_mode` / `themeMode`) taking priority over OS preference.
   * **Interactive Remote Control**: Native capture defaults (`12 FPS`, `75` quality, live `set_quality` up to `3840px` width), **Fit-to-Screen vs `1:1` Pixels**, **Fullscreen**, **Multi-Monitor enumeration & switching (`select_monitor`)**, **Autotype Clipboard (`text_input`) + Clipboard Sync (`media_clipboard`)**, **Special Keys Menu** (`Ctrl+Alt+Del` with Windows Session-0 `SendSAS`, `Win/Super`, `Alt+Tab`, `Alt+F4`, `Ctrl+Shift+Esc`, `Ctrl+Alt+Backspace`, `Print Screen`), **Lock Screen Now**, and **View-Only** toggle.
   * **Windows Session-0 -> Console Session `TokenUIAccess` Helper**: `vitrine-companion.exe` (`LocalSystem` Service) spawns an interactive console helper (`--media-helper`) across dual unidirectional Named Pipes (`_up`/`_dn`) with DPI awareness and `TokenUIAccess` so Interactive Remote Control captures real physical pixels (`winsta0\default` and `winsta0\winlogon` UAC/login screens) and delivers `SendInput` mouse/keyboard control cleanly.
   * **Linux Wayland ScreenCast & X11/Xrandr Support**: Supports both X11 (`dlopen` `libX11`/`libXtst`/`libXrandr` multi-monitor & `XKeycodeToKeysym` shifted keys) and **Wayland** desktops across **GNOME (`xdg-desktop-portal-gnome`)** and **KDE Plasma 6 (`xdg-desktop-portal-kde`)** via `org.freedesktop.portal.RemoteDesktop` + `org.freedesktop.portal.ScreenCast` (`PipeWire` + GStreamer `pipewiresrc`), persistent `0600` `restore_token` storage, `loginctl` key-value session detection, and `StatusNotifierItem` / `com.canonical.dbusmenu` live WSS tray updates with `KillMode=process` + `systemd-run --user` OTA tray persistence.
   * **Interactive Ghost Hidden GUI Sessions (Zero Physical Screen Disturbance)**:
     * **Windows (`CreateDesktopW`, `1920x1080`)**: Creates an isolated Win32 desktop (`1920x1080` capture via `PrintWindow`) with recursive child-window/popup hit-testing (`RealChildWindowFromPoint` / `ChildWindowFromPointEx`), `WM_NCHITTEST` dragging/window controls, and `WM_MOUSEWHEEL` scrolling — supporting real Control Panel (`control.exe`), Programs & Features (`appwiz.cpl`), `.msc` snap-ins (`services.msc`, `devmgmt.msc`), Task Manager, Regedit, `.msi`/`.exe` installers, and expanded allowlist while leaving the end-user's screen untouched.
     * **Linux (`Xvfb` `1920x1080x24` + Isolated `dbus-daemon`)**: Launches an isolated `Xvfb` virtual display + isolated `dbus-daemon --session` for modern GTK/Qt GUI apps, window manager, **`Gtk`/`Vte` (`Vte.Terminal`) Ghost terminal fallback**, and clean process-group teardown (`0` orphaned processes).
     * **macOS**: Backstage PTY console (`posix_pty`) + offscreen `forkpty` Ghost canvas (`VMF1`).
   * **Admin Auto-Record + Tech Ad-Hoc `.webm` Recording**: Pipes relayed `/ws/media/:sessionId` H.264/VP9/AV1/JPEG frames through resolution-safe `ffmpeg` (`scale=...:force_original_aspect_ratio=decrease:force_divisible_by=2,pad=...` VP9 / H.264 `.webm` in `data/recordings/` with SHA-256 checksums and hardware acceleration where available — zero browser `getDisplayMedia` prompt). Supports both **Admin Auto-Record (`session_recording_enabled = 1`)** and **Technician Ad-Hoc Recording (`Start`/`Pause`/`Resume`/`Stop` via `/ws/media` & `POST /api/remote-sessions/:sessionId/recording`)** even when auto-record is OFF, unless hidden by **`session_recording_stealth_for_techs = 1`**, plus `session_recording_quality` and `session_recording_visual_indicator`.
5. **Modular Platform, Passive MDM Inventory & NinjaRMM Global Search**:
   * **Passive MDM Telemetry**: Tracks OS-reported `mdm_compliance_status` and `mdm_provider` passively on devices without profile management overhead.
   * **Deep Global Search (`Ctrl+K` / `GET /api/search`)**: Searches across hostnames, IPs, MACs, serial numbers, hardware specs, logged-in users, tags, notes, non-secret custom fields, installed software, clients/sites, and enabled modules — grouping results into **Exact Matches** vs **Similar Matches** with **Matched Field** badges.
   * **Zero Footer Attribution (AGPL-3.0-or-later)**: Clean white-label UI, installers, PE version resources (`GNU AGPL v3`), and PDF QBR exports without attribution footers.
6. **Multi-Tab Native PTY, `VFT1` 10 GiB Binary File Transfers, Intel AMT & macOS Universal CI**:
   * **Multi-Tab `ConPTY` / `forkpty` Terminal + Pop-Out Windows**: Open parallel PowerShell, CMD, Bash, or SYSTEM/User shell tabs in `BackgroundToolsModal` or pop out Terminal, Interactive Remote, and Ghost sessions into dedicated `/popout/...` browser windows (automatically closing the source pane cleanly).
   * **Fast Reliable Binary File Transfers (`VFT1`, up to `10 GiB`) + Range Downloads + ACL Editor**: Lazy `file.slice()` `2 MiB` chunked browser staging up to `10 GiB` (6h idle TTL, streaming `IncrementalSha256`) with resume/retry/cancel + Stage-1/Stage-2 `/transfer-status/:uploadId` polling, WebSocket binary **`VFT1` `256 KiB` frames** with credit flow control, incremental SHA-256 verification, native `fs_list`/`fs_op`, dedicated worker threads (never blocking heartbeats/PTY), authenticated HTTP `Range` downloads, and `icacls` / `chmod` / `chown` permission editing.
   * **Cross-OS Background Tools**: Process Tree + Kill Tree, Service Startup Type editor, Expandable Windows Registry left tree + `Up` button + recursive search + full-type CRUD (`REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_BINARY`), Linux `sysctl` / macOS `defaults`, Full Windows Task Scheduler folder hierarchy (up to 1000 tasks), and Cross-OS Startup Items manager.
   * **Intel AMT / vPro Out-of-Band RFB KVM & Serial-Over-LAN (Opt-In)**: Negotiates full AMT Redirection sessions (`0x10..0x14` Digest/Basic authentication using vaulted per-device MEBx passwords) over CIRA MPS (`:4433`) or LAN `:16994` to stream live hardware **RFB 3.8/4.0 `<canvas>`** pixels (`/ws/amt-kvm/:deviceId`) and interactive **`@xterm/xterm` Serial-Over-LAN (`SOL`)** consoles (`/ws/amt-sol/:deviceId` with `boot_sol`, serial break, and Ctrl+Alt+Del).
   * **GitHub Actions macOS Universal CI (`macos-15`) & Full Endpoint Parity**: Builds universal (`arm64` + `x86_64`, `-mmacosx-version-min=12.0`, `-fno-vectorize -fno-slp-vectorize` on `x86_64` + versioned LibreSSL dyld loading) C++ `vitrine-agent-macos-universal` and LaunchAgent Swift `VitrineHelper`, signs with Apple Developer ID Hardened Runtime (`codesign --force --options runtime --timestamp`, gated by `REQUIRE_APPLE_SIGNING=true` on tagged releases, or ad-hoc fallback) — featuring `NSApp.appearance` + `ThemeAwareEffectView` dynamic AppKit materials, `ScreenCaptureKit` (CPU `CGContext` JPEG + `CGDisplayCreateImage` fallback over authenticated UNIX domain socket), `CGEventPost` input injection, clipboard sync, `forkpty` Ghost canvas (clean ANSI CSI/OSC rendering) + Backstage PTY console (`posix_pty`), floating `.screenSaver`-level `NSPanel` notice/reboot banners with countdown timer + `.common` RunLoop scheduling + `/api/agent/banner-ack`, `--check-permissions`, Linux-native `'application/octet-stream'` `.pkg` packaging, live menu/icon WSS push, and automatic **FileVault PRK escrow** (`POST /api/agent/filevault-escrow`).
7. **Per-Site Relay Agents, Redfish OOB, Virtualization & Agent Migration Hub**:
   * **Primary / Fallback Site Relays + `409` Offboarding Protection**: Route subnet sweeps, SNMP L2 LLDP/CDP/VLAN topology walks, Hypervisor polling, and DMTF **Redfish (iDRAC/iLO/BMC)** inspection/power actions through site relay agents with automatic failover, offline alerts, and a hard `409 Conflict` guard blocking offboarding/archiving/deletion of active relays until reassigned.
   * **Agent Migration Hub (`MigrationsHubView`)**: Self-contained `MigrationProvider` workflow (including the **MeshCentral 2** migration wizard) to connect lazily, discover and import endpoints, deploy signed native Vitrine WSS agents, verify WSS + `rpc_exec` + telemetry health gates, and safely remove the legacy agent.
8. **Visual Tray/Banner Designers, Native OEM Drivers, Restic File Recovery, QBRs & Mobile PWA**:
   * **Visual Designers**: Live Light/Dark **Tray Menu Editor** and **Dynamic Notice & Reboot Snooze Banner Designer** delivering interactive modals with countdowns, snooze dropdowns, links, and acknowledgement tracking (`device_banner_acks`).
   * **Deep Telemetry, Native OEM Drivers & `kb_blacklist` Patch Enforcement**: Encrypted OS Product Key reveal, real SMART disk health, **Native OEM Driver & Firmware updates** (`Dell dcu-cli.exe`, `Lenovo LSUClient`, `HP HPIA/HPCMSL`, Linux LVFS `fwupdmgr`), Linux `apt`/`dnf`/`pacman`/`snap`/`flatpak` inventory, `kb_blacklist`-scoped 3rd-party auto-patching (`winget`/`brew`/`apt`/`dnf`), **1-click silent software uninstall**, Pending Reboot triggers, Defender + 3rd-party AV/EDR, and modular **Shadow IT** detection.
   * **Restic Endpoint Backups, Server-Side `pdfkit` QBRs & Mobile PWA**: Encrypted `restic` backups across Local Host Path, automatic Windows/POSIX SMB & NFS mount/unmount targets, append-only `rest:` REST repositories, and S3/B2 — complete with **Granular Snapshot File Browser (`restic ls --json`)** and **selective `--include` restore with path hardening (`assertSafeRestoreTargetPath` blocking UNC/device paths, traversal, and protected OS directories)**; multi-page server-generated **PDF QBR reports** with scheduled delivery; and responsive `< 768px` **Mobile PWA mode** with persistent **Desktop View** override.

---

## 🧹 Clean Uninstallation & Selective Data Retention

```bash
# Interactive uninstaller (choose keep-all-data, custom retention, or full wipe)
./uninstall.sh

# Non-interactive automated examples:
./uninstall.sh --non-interactive --export-backup ~/vitrine-final-backup.tar.gz --keep-backups --keep-env
./uninstall.sh --non-interactive --purge-all-data --remove-agents --remove-dir
```
`uninstall.sh` supports three interactive cleanup profiles plus full CLI flags (`--keep-db`, `--keep-vault`, `--keep-backups`, `--keep-recordings`, `--keep-packages`, `--keep-branding`, `--keep-env`, `--keep-all-data`, `--purge-all-data`, `--export-backup`, `--remove-agents`, `--remove-dir`) so operators can preserve SQLite databases, `.vault-key.json` master keys, encrypted `.vrmm-backup.gz` archives, recordings, or branding cleanly — or perform a complete wipe.

> **Security Warning (`--export-backup`)**: Pre-uninstall `--export-backup` snapshots are saved as restricted (`0600`) **unencrypted `.tar.gz`** archives containing `vitrine.db` and `.vault-key.json`. Move exported tarballs to encrypted offline storage or shred after migration; for AES-256-GCM encrypted backups, export `.vrmm-backup.gz` (`VRMMENC2` streaming V3 / `VRMMENC1` compat) from **Settings -> Updates & System Backups**.

---

## 📄 License

Vitrine RMM is free, open-source software licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full terms.

---

### How this project is built:
_I'm not a classically trained developer. I'm more of a project architect and manager. I work with several AI agents to build out code bases, fix bugs and maintain my projects. I take great care in their design, testing and hardening, though my lack of a traditional software background may show from time to time, so I appreciate all feedback! Everything I post in issues, PRs, emails or chat messages is written directly by me, never an agent._
