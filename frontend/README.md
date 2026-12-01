# Vitrine RMM Frontend (`v3.1.0`)

Single-page web application and Mobile PWA for **Vitrine RMM**, built with **React 18**, **TypeScript**, and **Vite 5** (Node.js **20+** required).

## Development

```bash
npm ci
npm run dev
```

*   Runs the Vite dev server on **`http://localhost:5173`**.
*   `vite.config.ts` proxies `/api`, `/ws` (WebSocket upgrades enabled), and `/branding` to the Fastify backend at `http://localhost:8080`.

## Scripts

*   `npm run dev` — Start Vite HMR development server (`:5173`).
*   `npm run build` — Run `tsc -b && vite build` to produce the production bundle in `dist/`.
*   `npm run lint` — Run ESLint across the TypeScript/React codebase.
*   `npm run preview` — Preview the production `dist/` build locally.

## Architecture Highlights

*   **Code-Split Views & Modals (`src/App.tsx`)**: Route-level views (`DevicesView`, `DeviceDetailView`, `SessionRecordingsView`, `AuditExplorerView`, `BackupsView`, `MigrationsHubView`, `ShadowItView`, `DocumentationView`, `NetworkTopologyView`, `VirtualizationView`, `PsaSyncView`, `SettingsView`, `QuickSupportPortalView`, and `GuestPortalView`) are lazy-loaded via `React.lazy`, with manual vendor chunks (`react-vendor`, `icons-vendor`) keeping the core entry bundle lightweight.
*   **Native WSS Remote Control, Two-Way Consent, Ghost & Intel AMT Consoles (`RemoteScreenModal`, `AmtKvmCanvas`, `AmtSolTerminal`)**: HTML5 `<canvas>` streaming over `/ws/media/:sessionId` with server-enforced Allow/Deny consent workflows (timeout, lock-screen detection, role skips, and Ghost Session exemption), native RFB 3.8/4.0 `<canvas>` Intel AMT hardware KVM (`/ws/amt-kvm/:deviceId`), `@xterm/xterm` Serial-Over-LAN (`/ws/amt-sol/:deviceId`), and standalone pop-out routes (`/popout/remote/:deviceId`, `/popout/ghost/:deviceId`, `/popout/terminal/:deviceId`).
*   **Multi-Tab Interactive PTY, OEM Warranty/Drivers & Restic File Recovery**: Embeds parallel `@xterm/xterm` + `@xterm/addon-fit` tabs connected to `/ws/terminal`, 2 MiB chunked file transfers + ACL editing, Process/Service/Registry/Task/Startup managers, the **Native OEM Driver & Firmware Platform** (`PatchManagementView` / `DeviceDetailView`), **OEM Warranty APIs + inline Manual Overrides** (`SettingsView` / `DeviceDetailView`), and the **Granular Restic Snapshot File Browser & Selective Restore** (`BackupsView` / `DeviceDetailView`).
*   **Modular Feature Gating & Global Search (`src/utils/modules.ts`, `TopNavbar`)**: Dynamically gates navigation, Device Detail tabs, Policies, and Global Search (`Ctrl+K` Exact vs. Similar match groups with Matched Field pills) based on Global Admin toggles under `Settings -> Feature Modules` (note: active MDM profile tabs remain removed).
*   **Visual Designers, Consent Policy Controls, OOBE & Proxy Diagnostics**: Includes the Light/Dark **Visual Tray Menu Editor**, **Dynamic Notice & Reboot Banner Designer**, and **Two-Way Remote Consent Controls** (`PoliciesView`), **Square Icon Cropper** (`IconCropModal`), **Reverse Proxy Self-Test Suite** (`ReverseProxySelfTestPanel`), **Code Signing API Setup Guide** (`SigningApiGuideBox`), and **QBR Report Scheduler** (`QbrReportModal`).
*   **Mobile PWA & Desktop View Override**: `public/manifest.webmanifest` and `public/sw.js` provide installable PWA support (`< 768px` responsive bottom bar + action sheets paired with a persistent Desktop View override) while bypassing `/api/`, `/ws/`, and `/branding/` caches.
