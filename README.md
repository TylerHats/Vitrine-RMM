# Vitrine RMM

<p align="center">
  <img src="branding/logo.png" alt="Vitrine RMM Logo" width="220" />
</p>

<p align="center">
  <strong>Modern, glassmorphic self-hosted RMM with native WSS Remote Control &amp; Ghost Sessions — zero MeshCentral dependency.</strong><br/>
  Modular enterprise MSP platform featuring OpenID Connect (PKCE) SSO, 20-permission RBAC &amp; scoped API keys, HMAC-SHA256 hash-chained audit logs, server-enforced two-way remote consent &amp; role/lock-screen bypass controls, encrypted OEM Hardware Warranty APIs with manual overrides, native ConPTY/POSIX PTY multi-tab terminals &amp; pop-out windows, Win32/Xvfb/macOS Ghost Sessions with server-side WebM recording, 4-tier cascading policy &amp; visual tray/banner designers, per-site relay agents with offboarding guards, Redfish/SNMP/Hypervisor orchestration, restic backups, server-side PDF QBRs, and universal macOS CI builds.
</p>

<p align="center">
  <a href="https://github.com/TylerHats/Vitrine-RMM/releases/latest"><img src="https://img.shields.io/badge/Release-v3.1.0_Stable-00f2fe?style=flat-square&logo=github" alt="v3.1.0 Stable" /></a>
  <a href="https://github.com/TylerHats/Vitrine-RMM/wiki"><img src="https://img.shields.io/badge/Documentation-GitHub_Wiki-00f2fe?style=flat-square&logo=github" alt="Wiki Documentation" /></a>
  <a href="https://hub.docker.com/r/tylerhats/vitrine-rmm"><img src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-blue?style=flat-square&logo=docker" alt="Docker Hub Multi-Arch" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-green?style=flat-square" alt="License" /></a>
</p>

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

| Native Windows EV-Signed GUI Installer | Cross-Distro Linux Theme-Aware Tray &amp; Dialogs |
| :---: | :---: |
| ![Windows Installer Live](docs/screenshots/windows-agent-live.png) | ![Linux Agent Live](docs/screenshots/linux-agent-live.png) |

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

*   [**Installation & Setup**](https://github.com/TylerHats/Vitrine-RMM/wiki/Installation-and-Setup) — Node.js 20+ (22 recommended), Clang + LLD + MinGW-w64 UCRT Windows PE & Linux `x86_64`/`arm64` C++17 toolchains, bare-metal `systemd` install, multi-arch (`linux/amd64` & `linux/arm64`) Docker Compose deployment, **MeshCentral-free OOBE** with live **Reverse Proxy Self-Test Suite**, **Feature Modules** toggles, and `Signing API` configuration.
*   [**Architecture & Security**](https://github.com/TylerHats/Vitrine-RMM/wiki/Architecture-and-Security) — Scrypt & OpenID Connect (`S256 PKCE`) SSO, 20-permission RBAC & scoped API keys, RFC 6238 Step-Up MFA, **Cryptographic HMAC-SHA256 Hash-Chained Audit Logs**, AES-256-GCM Secret Vault, LAPS & OS Product Key escrow, High-Priority Direct SMTP Routing & Health Digests, strict CSP & SSRF defense, and **Modular Guest Access Portal**.
*   [**Offboarding & Data Archive Vault**](https://github.com/TylerHats/Vitrine-RMM/wiki/Offboarding-and-Archive-Vault) — Clean endpoint & client offboarding, **Per-Site Primary/Fallback Relay `409` Offboarding Protection Guard**, offline queue & auto-archive rules, preserved BitLocker/LAPS Data Archive Vault, automatic resurrection, and deleted-tenant tombstones.
*   [**Hierarchical Policy & Condition Alerting Engine**](https://github.com/TylerHats/Vitrine-RMM/wiki/Hierarchical-Policy-Engine) — 4-tier cascading governance (`Global -> Client -> Site -> Role`), **Visual Tray Menu Editor** with live Light/Dark preview, **Visual Dynamic Notice & Reboot Snooze Banner Designer** (Windows/Linux/macOS native dialogs + ack telemetry), **Windows Event ID Alerting**, Script-to-Custom-Field rules, and stateful incidents across Web UI, SMTP, Multi-Channel Webhooks, and auto-closing PSA tickets.
*   [**Native WSS Agents, Remote Control, Ghost Sessions & Migrations**](https://github.com/TylerHats/Vitrine-RMM/wiki/Native-WSS-Agents-and-Remote-Control) — Zero-MeshCentral **Native WSS (`/ws/agent` + `/ws/media/:sessionId`)** transport, Session-0 -> Console Session `TokenUIAccess` interactive remote control, **Native Ghost Sessions** (Win32 `CreateDesktopW` / Linux `Xvfb`), automatic server-side **`ffmpeg` VP8 `.webm` session recordings**, QuickSupport ad-hoc self-elevation, login/lock-screen consent detection, GitHub Actions **macOS Universal CI + Linux `.pkg` builder**, Auto Re-Sign & OTA self-updates, and the **Agent Migration Hub** (`MeshCentral 2` provider).
*   [**Network Discovery, Relays, Redfish OOB & Virtualization**](https://github.com/TylerHats/Vitrine-RMM/wiki/Network-Discovery-and-Topology) — Per-Site Primary/Fallback Relay Agents with automatic failover, relay-routed **SNMPv2c/v3 L2 Topology (`LLDP`/`CDP`/VLANs)**, relay-routed **DMTF Redfish OOB** (Dell iDRAC / HPE iLO / Supermicro sensors, SEL & power actions), **Proxmox VE / VMware vSphere / Hyper-V** monitoring & actions, and opt-in **Native Intel vPro / AMT CIRA MPS (`:4433`)** with browser **RFB 3.8/4.0 `<canvas>` KVMR**, **`@xterm/xterm` Serial-Over-LAN (`SOL`)**, and **`boot_sol` BIOS redirect**.
*   [**Backups, Self-Updater & Disaster Recovery**](https://github.com/TylerHats/Vitrine-RMM/wiki/Backups-Updates-and-Maintenance) — Unified AES-256-GCM `.vrmm-backup.gz` (`VRMMENC1`, Schema `v20`) control-plane backups, **Modular Endpoint Restic Backups** (Local Host Path, automatic SMB/NFS OS mount/unmount, append-only `rest:` REST server, S3/B2 with auto-`restic` setup, granular snapshot file browser & selective `--include` restore), key escrow, and bare-metal/Docker upgrades.
*   [**Silent Background Management Suite**](https://github.com/TylerHats/Vitrine-RMM/wiki/Background-Management-Suite) — Multi-tab `@xterm/xterm` **ConPTY / `forkpty` PTY terminals** with standalone **Pop-Out Windows**, 2 MiB reverse-proxy-safe **chunked binary file transfers + ACL editor**, Process Tree & Kill Tree, Service Startup Type editor, Recursive Windows Registry search & CRUD / Linux `sysctl` / macOS `defaults`, Rich Scheduled Task CRUD, Cross-OS Startup Items, and **Mobile PWA mode** with Desktop View override.
*   [**Patch Management, Deep Telemetry & Shadow IT**](https://github.com/TylerHats/Vitrine-RMM/wiki/Patch-Management-and-Deployments) — Vault-encrypted Windows OS Product Key reveal, real **NVMe/SATA SMART** disk health, **Native OEM Driver & Firmware Platforms** (Dell `dcu-cli.exe`, Lenovo `LSUClient`, HP `HPIA`/`HPCMSL`, Linux LVFS `fwupdmgr`), Linux `apt`/`dnf`/`pacman`/`snap`/`flatpak` inventory, OS & 3rd-party updates with **`kb_blacklist` exclusion** across `winget`/`brew`/`apt`/`dnf`, **1-click silent software uninstall**, Pending Reboot triggers, Defender + 3rd-party AV/EDR telemetry, NVD CVE tracking, and modular **Shadow IT / Rogue Remote-Tool Detection**.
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
    API --> DB[("SQLite WAL Database (Schema v20)")]
    API --> Vault[("AES-256-GCM Secret Vault & HMAC Audit Chain")]
    API --> Archive[("Data Archive Vault, Tombstones & Relay Guards")]
    API --> Media["WSS Media Relay + ffmpeg Server-Side WebM Recorder"]
    API --> Policy["4-Tier Policy, Visual Tray/Banner Designers & Event ID Rules"]
    API --> Ops["Feature Modules: Restic Backups, Shadow IT, QBR PDFs, Scripts & Migrations Hub"]
    API -->|RFC 3161 Authenticode| Signer["EV Code Signing Pipeline & Auto Re-Sign OTA"]
    API <-->|Bidirectional Assets, Tickets, Replies & Auto-Close| PSA["ITFlow / HaloPSA / ConnectWise / Autotask / Syncro / Zammad"]
    API -->|Direct High-Priority Alerts & Digests| Notify["SMTP Relay, Slack, Teams, Discord & PagerDuty"]
```

---

## ⚡ Quick Start

### 1. Requirements
*   **Operating System**: Linux (`x86_64` / `amd64` or `aarch64` / `arm64`, Debian 12+ or Ubuntu 22.04/24.04 LTS recommended) or any Docker host.
*   **Runtime & Media Tools**: Node.js **20+** (Node 22 recommended) & `npm`, plus `ffmpeg` + `openssl` for server-side `.webm` session recording and TLS cert generation (pre-baked in Docker images; install via `sudo apt install -y ffmpeg openssl` on bare-metal hosts). Bare-metal builds also use `clang`, `lld`, `mingw-w64`, and cross-arch `g++` for native PE/POSIX agent templates.
*   **MeshCentral 2 Independence**: MeshCentral 2 is **no longer required** for installation, OOBE, PTY terminals, background tools, interactive remote control, Ghost sessions, or session recording. Users migrating from an existing MeshCentral 2 environment can use the built-in **Agent Migration Hub** (or optional `--profile full-stack` Compose profile) to migrate endpoints safely.

### 2. Multi-Arch Docker Compose Deployment (Recommended — `amd64` & `arm64`)
```bash
git clone https://github.com/TylerHats/Vitrine-RMM.git
cd Vitrine-RMM
docker compose up -d
```
Pull the official multi-architecture (`linux/amd64` & `linux/arm64`) image directly from Docker Hub (`tylerhats/vitrine-rmm:3.1.0` / `tylerhats/vitrine-rmm:latest`). See [`DOCKER_README.md`](DOCKER_README.md) for persistent volume permissions, optional `--profile full-stack` legacy MeshCentral migration stack, optional port `4433` (Intel AMT CIRA MPS), and environment variable details.

### 3. Automated Bare-Metal Installation (`systemd`)
```bash
git clone https://github.com/TylerHats/Vitrine-RMM.git
cd Vitrine-RMM
./install.sh
```
`install.sh` automatically validates/installs **Node.js 20+**, **`ffmpeg`**, **`openssl`**, **`ca-certificates`**, **Clang + LLD + MinGW-w64**, and Linux POSIX (`x86_64` / `aarch64`) cross-compiler toolchains; runs clean `npm ci` builds for `frontend/` and `backend/`; locks `./data` subdirectories (`chmod 700`, including `data/macos-cache/`); preserves `.env` overrides across upgrades; and installs/restarts `vitrine-rmm.service`.

### 4. First-Run Bootstrap & MeshCentral-Free OOBE
Open `http://localhost:8080/` in your browser:
1. **Create Your Initial MSP Super Admin & Verify TOTP**: Fresh installs start clean (zero hardcoded/demo credentials) and guide you through enrolling RFC 6238 TOTP MFA + saving 8 single-use emergency recovery codes.
2. **Guided Setup Wizard (Zero MeshCentral Required)**:
   * **White-Label Branding & Icon Cropper**: Upload and crop custom logos/icons, configure adaptive Light/Dark/System themes, and customize QuickSupport (`/remote`) profiles.
   * **Live Reverse Proxy Self-Test Suite**: Verify `VITRINE_TRUST_PROXY=true`, forwarded headers, live WSS upgrade (`/ws/proxy-selftest`), 5 MB/25 MB upload throughput, unbuffered streaming downloads, and long-poll timeout checks with copyable Remediation snippets for **Nginx**, **Nginx Proxy Manager**, **Caddy**, **Traefik**, **Apache**, and **Cloudflare Tunnel**.
   * **Code Signing API, SMTP, OIDC SSO & Key Escrow**: Configure local/LAN Authenticode signing (`POST /sign` with `None` / `Bearer` / `X-API-Key` / custom header + Live Test Sign), SMTP relays, OIDC PKCE SSO, and backup recovery passphrase escrow.
   * **Global Admin Feature Modules (`Settings -> Feature Modules`)**: Enable/disable optional platform capabilities cleanly across the UI and APIs:
     * **Enabled by Default**: `virtualization` (`Hypervisors & Virtualization`), `network_topology` (`Network, L2 Topology & Redfish OOB`).
     * **Disabled by Default (Opt-In)**: `backups` (`Endpoint Backup & Recovery`), `documentation` (`Runbooks & Knowledge Base`), `psa_ticketing` (`Built-In PSA Tickets & Time Tracking`), `guest_access` (`Guest & Vendor Access Portal`), `shadow_it` (`Shadow IT & Rogue Tool Detection`), `intel_amt` (`Intel vPro / AMT Out-of-Band Engine` — requires explicit CIRA FQDN, TLS cert, and randomized MEBx policy before activation).

### 5. Upgrading to `v3.1.0` & Key Architecture Notes
*   **Automatic Schema Migration (`v20`)**: Startup migrates SQLite WAL databases cleanly from prior releases to Schema `v20` (always export a pre-upgrade backup archive first), adding encrypted OEM Warranty API settings, real Two-Way Remote Consent request storage (`remote_consent_requests`), policy role-skip & lock-screen bypass columns, O(1) HMAC agent token indexing (`agent_token_hash`), and strict per-tenant scopes on software packages & PSA tickets.
*   **Removed Active MDM Profile Management**: MDM profile creation, CRUD tabs, policy bindings, and `/api/mdm-profiles` endpoints have been removed. Passive, read-only OS MDM enrollment inventory (`mdm_enrolled`, `mdm_provider`) remains intact.
*   **Modular Feature Defaults**: `documentation`, `psa_ticketing`, and `guest_access` start **OFF** by default in `Settings -> Feature Modules` — re-enable any module you require.
*   **Bare-Metal Media & macOS Cache**: Install `ffmpeg` and `openssl` on bare-metal servers for server-side `.webm` recordings and TLS cert generation.
*   **Optional MeshCentral Transition**: Existing fleets can move off legacy `MeshAgent` safely using **Agent Migrations** (`MigrationsHubView`) while keeping optional `--profile full-stack` connectivity until migration completes.

---

## 🛡️ What's New & Comprehensive Matrix (`v3.1.0 Stable`)

1. **Server-Enforced Two-Way Remote Consent & Ghost Session Exemption (`v3.1.0`)**:
   * **End-User Allow / Deny Prompt Engine**: Interactive desktop sessions (`Remote Desktop`) are server-enforced via `/api/devices/:id/consent-status`, `/api/devices/:id/remote-consent/request`, `/api/agent/consent-response`, and WSS/task polling so `/api/devices/:id/remote-session` rejects unapproved workstation connections cleanly until permitted or explicitly exempt.
   * **Granular Policy Controls (`Policies -> Remote Control Privacy Consent`)**: Configure **Consent Prompt Timeout (`5s–300s`)**, **Action If Consent Times Out** (`Allow` or `Deny`), **When Locked or at Sign-In Screen** (`consent_skip_when_locked` powered by OS lock/greeter detection), and **Skip Consent Prompt by Device Role** (configurable per tier, defaulting to `Server` & `Domain Controller`).
   * **Ghost Session Exemption**: **Ghost Sessions** remain completely isolated in the background and exempt from foreground user consent prompts.
2. **Encrypted OEM Hardware Warranty Lookup APIs & Manual Overrides (`v3.1.0`)**:
   * **Admin Vendor API Configuration (`Settings -> SSO, PSA & SMTP`)**: Store AES-256-GCM encrypted credentials for **Dell TechDirect** (`Client ID + Secret`), **Lenovo Support** (`API Key`), and **HP Warranty** (`API Key + Secret`) with live `Configured` / `Not Configured` status pills.
   * **Manual Entry & Honest `Unknown` Fallback (`Device Detail`)**: Run live verification (`Refresh OEM`), override any warranty field manually (**Edit Manually** — manufacturer, service tag, purchase date, expiration date, SLA, status, notes), or show **`Unknown`** cleanly when unconfigured or unmatched — zero fabricated dates.
3. **Security, Performance & Product UI Polish (`v3.1.0`)**:
   * **Zero-Trust Security Hardening**: Async `crypto.scrypt` authentication, immediate REST + WebSocket revocation via `authEpoch` bumps on logout/password/MFA changes, Step-Up MFA enforcement on security-weakening policy creation & edits, strict SSRF outbound host validation across ITFlow/Redfish/Virtualization/direct AMT, `itflow_allow_self_signed=false` TLS default, immutable post-OOBE `is_onboarded` state (`403` guard), atomic QuickSupport `409` claim replay defense, and removal of development demo routes in production.
   * **Scalability & UI Polish**: O(1) HMAC-indexed agent token lookup (`agent_token_hash`), slim paginated `/api/devices` payloads, HTTP `gzip` compression, low-overhead `<canvas>` AMT RFB streaming, fixed Global Search (`Ctrl+K`) queries, and refined product-grade UI copy throughout (replacing internal/developer phrasing across status indicators, policies, appliance cards, and modals while preserving **Ghost Session** branding).
4. **Native WSS Remote Control, Ghost Sessions & Server-Side `.webm` Recording**:
   * **Windows Session-0 -> Console Session `TokenUIAccess` Helper**: `vitrine-companion.exe` (`LocalSystem` Service) spawns an interactive console helper (`--media-helper`) across dual unidirectional Named Pipes (`_up`/`_dn`) with DPI awareness and `TokenUIAccess` so Interactive Remote Control captures real physical pixels (`winsta0\default` and `winsta0\winlogon` UAC/login screens) and delivers `SendInput` mouse/keyboard control cleanly without MeshCentral.
   * **Native Ghost Sessions (Zero Physical Screen Disturbance)**:
     * **Windows**: Creates an isolated Win32 desktop (`CreateDesktopW`) inside the active session, launching `conhost.exe` (`cmd.exe` / `powershell.exe`) and GUI tools (`notepad.exe`, `taskmgr.exe`, `regedit.exe`, `control.exe`, `services.msc`) composited offscreen via `PrintWindow` while leaving the end-user's physical screen completely undisturbed.
     * **Linux**: Launches an isolated `Xvfb` display + lightweight window manager/app launcher captured via runtime `dlopen` `libX11`/`libXtst` with clean process-group teardown (`0` orphaned processes).
   * **Automatic Server-Side `ffmpeg` Recording**: Pipes relayed `/ws/media/:sessionId` JPEG frames directly into server-side `ffmpeg` (producing VP8 `.webm` recordings in `data/recordings/` with SHA-256 checksums playable in Session Recordings Archive — zero browser `getDisplayMedia` prompt).
   * **Login/Lock-Screen Consent Detection & QuickSupport Ad-Hoc Elevation**: Real OS lock/greeter detection (`WTSSessionInfoEx` / `OpenInputDesktop`, Linux `loginctl`, macOS `ioreg`), corrected unattended consent timeout semantics, and standard-user QuickSupport UAC/admin-credential self-elevation.
5. **Modular Platform, MDM Removal & NinjaRMM Global Search**:
   * **Full MDM & Mobile Management Removal**: Removed MDM profile creation, CRUD tabs, policy bindings, and API routes while keeping passive, read-only OS MDM enrollment inventory (`mdm_enrolled`, `mdm_provider`) on endpoints.
   * **Deep Global Search (`Ctrl+K` / `GET /api/search`)**: Searches across hostnames, IPs, MACs, serial numbers, hardware specs, logged-in users, tags, notes, non-secret custom fields, installed software, clients/sites, and enabled modules — grouping results into **Exact Matches** vs **Similar Matches** with **Matched Field** badges.
   * **Zero Footer Attribution (Strictly GPL-3.0)**: Clean white-label UI, installers, PE version resources (`GNU GPL v3`), and PDF QBR exports without attribution footers.
6. **Zero-Trust Security, Audit Integrity, SMTP Routing & Script Governance**:
   * **HMAC-SHA256 Hash-Chained Audit Logs (`GET /api/audit-logs/verify`)**: Sequential `seq_num`, `prev_hash`, and HMAC-SHA256 `row_hash` verified live in **Audit Explorer** with signed JSON export.
   * **High-Priority Direct SMTP Routing & Health Digests**: Route high/critical alerts directly to designated users/emails while optionally scheduling daily/weekly fleet health digests.
   * **Script Versioning, Native `cmd.exe` Batch & Custom-Field Ingestion**: Auto-snapshot `script_versions` with diff & rollback, direct `cmd.exe /d /c` batch execution without PowerShell wrapping, Windows **Event ID Alerting**, **PSA Ticket Auto-Close** on alert recovery, and multi-field `VITRINE_CF_SET` / JSON / regex custom-field updates.
7. **Multi-Tab Native PTY, 2 MiB Chunked Files, Expanded Tools & macOS Universal CI**:
   * **Multi-Tab `ConPTY` / `forkpty` Terminal + Pop-Out Windows**: Open parallel PowerShell, CMD, Bash, or SYSTEM/User shell tabs in `BackgroundToolsModal` or pop out Terminal, Interactive Remote, and Ghost sessions into dedicated `/popout/...` browser windows.
   * **Reverse-Proxy-Safe Chunked File Transfers + ACL Editor**: Transfer up to 50 MiB via 2 MiB binary chunks with SHA-256 verification and `icacls` / `chmod` / `chown` permission editing.
   * **Cross-OS Background Tools**: Process Tree + Kill Tree, Service Startup Type editor, Recursive Windows Registry search + full-type CRUD (`REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_BINARY`), Linux `sysctl` / macOS `defaults`, Rich Scheduled Task CRUD, and Cross-OS Startup Items manager.
   * **Intel AMT / vPro Out-of-Band RFB KVM & Serial-Over-LAN (Opt-In)**: Negotiates full AMT Redirection sessions (`0x10..0x14` Digest/Basic authentication using vaulted per-device MEBx passwords) over CIRA MPS (`:4433`) or LAN `:16994` to stream live hardware **RFB 3.8/4.0 `<canvas>`** pixels (`/ws/amt-kvm/:deviceId`) and interactive **`@xterm/xterm` Serial-Over-LAN (`SOL`)** consoles (`/ws/amt-sol/:deviceId` with `boot_sol`, serial break, and Ctrl+Alt+Del).
   * **GitHub Actions macOS Universal CI & Full Endpoint Parity**: Builds universal (`arm64` + `x86_64`) C++ `vitrine-agent-macos-universal` and Swift `VitrineHelper` on `macos-latest` — featuring `ScreenCaptureKit` (`--capture-stream` with `<12.3` `screencapture` fallback), `CGEventPost` input injection, clipboard sync, `forkpty` Ghost canvas, glassmorphic floating `NSPanel` notice/reboot banners with countdown timer + snooze dropdown + `/api/agent/banner-ack`, `--check-permissions` (`CGPreflightScreenCaptureAccess` + `AXIsProcessTrusted`), and automatic **FileVault PRK escrow** (`POST /api/agent/filevault-escrow`).
8. **Per-Site Relay Agents, Redfish OOB, Virtualization & Built-In Agent Migration Hub**:
   * **Primary / Fallback Site Relays + `409` Offboarding Protection**: Route subnet sweeps, SNMP L2 LLDP/CDP/VLAN topology walks, Hypervisor polling, and DMTF **Redfish (iDRAC/iLO/BMC)** inspection/power actions through site relay agents with automatic failover, offline alerts, and a hard `409 Conflict` guard blocking offboarding/archiving/deletion of active relays until reassigned.
   * **Agent Migration Hub (`MigrationsHubView`)**: Extensible `MigrationProvider` workflow (starting with **MeshCentral 2**) to discover groups, deploy EV-signed native Vitrine WSS agents, verify WSS + `rpc_exec` + telemetry health gates, and safely uninstall legacy `MeshAgent`.
9. **Visual Tray/Banner Designers, Native OEM Drivers, Restic File Recovery, QBRs & Mobile PWA**:
   * **Visual Designers**: Live Light/Dark **Tray Menu Editor** and **Dynamic Notice & Reboot Snooze Banner Designer** delivering interactive modals with countdowns, snooze dropdowns, links, and acknowledgement tracking (`device_banner_acks`).
   * **Deep Telemetry, Native OEM Drivers & `kb_blacklist` Patch Enforcement**: Encrypted OS Product Key reveal, real SMART disk health, **Native OEM Driver & Firmware updates** (`Dell dcu-cli.exe`, `Lenovo LSUClient`, `HP HPIA/HPCMSL`, Linux LVFS `fwupdmgr`), Linux `apt`/`dnf`/`pacman`/`snap`/`flatpak` inventory, `kb_blacklist`-scoped 3rd-party auto-patching (`winget`/`brew`/`apt`/`dnf`), **1-click silent software uninstall**, Pending Reboot triggers, Defender + 3rd-party AV/EDR, and modular **Shadow IT** detection.
   * **Restic Endpoint Backups, Server-Side `pdfkit` QBRs & Mobile PWA**: Encrypted `restic` backups across Local Host Path, automatic Windows/POSIX SMB & NFS mount/unmount targets, append-only `rest:` REST repositories, and S3/B2 — complete with **Granular Snapshot File Browser (`restic ls --json`)** and **selective `--include` restore**; multi-page server-generated **PDF QBR reports** with scheduled delivery; and responsive `< 768px` **Mobile PWA mode** with persistent **Desktop View** override.

---

## 🧹 Clean Uninstallation & Selective Data Retention

```bash
# Interactive uninstaller (choose keep-all-data, custom retention, or full wipe)
./uninstall.sh

# Non-interactive automated examples:
./uninstall.sh --non-interactive --export-backup ~/vitrine-final.vrmm-backup.gz --keep-backups --keep-env
./uninstall.sh --non-interactive --purge-all-data --remove-agents --remove-dir
```
`uninstall.sh` supports three interactive cleanup profiles plus full CLI flags (`--keep-db`, `--keep-vault`, `--keep-backups`, `--keep-recordings`, `--keep-packages`, `--keep-branding`, `--keep-env`, `--purge-all-data`, `--export-backup`, `--remove-agents`, `--remove-dir`) so operators can preserve encrypted databases, vaults, `.vrmm-backup.gz` archives, recordings, or branding cleanly — or perform a complete wipe while leaving any separate legacy MeshCentral 2 directory untouched.

---

## 📄 License

Vitrine RMM is free, open-source software licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) for full terms.
