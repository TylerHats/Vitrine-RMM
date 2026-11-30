# Vitrine RMM Frontend (`v3.0.0`)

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

*   **Code-Split Views & Modals (`src/App.tsx`)**: Route-level views (`DevicesView`, `DeviceDetailView`, `SessionRecordingsView`, `AuditExplorerView`, `BackupsView`, `MigrationsHubView`, `ShadowItView`, `DocumentationView`, `NetworkTopologyView`, `VirtualizationView`, `PsaSyncView`, `SettingsView`, `QuickSupportPortalView`, and `GuestPortalView`) are lazy-loaded via `React.lazy`, with manual vendor chunks (`react-vendor`, `icons-vendor`) keeping the core entry bundle at `~37 kB` gzipped.
*   **Native WSS Remote Control, Ghost & Pop-Out Windows (`RemoteScreenModal`)**: HTML5 `<canvas>` streaming over `/ws/media/:sessionId` supporting Interactive Desktop, Ghost Sessions (`mode: 'ghost'`), `/ws/amt-kvm/:deviceId` Intel AMT KVMR tunnel diagnostics, and standalone pop-out routes (`/popout/remote/:deviceId`, `/popout/ghost/:deviceId`, `/popout/terminal/:deviceId`).
*   **Multi-Tab Interactive PTY & Background Tools (`MultiTabTerminalPanel`, `BackgroundToolsModal`)**: Embeds parallel `@xterm/xterm` + `@xterm/addon-fit` tabs connected to `/ws/terminal` (`SYSTEM`/`root` or logged-in user), plus 2 MiB chunked file transfers + ACL editing, Process Tree/Kill Tree, Service Startup Type editor, Recursive Registry / `sysctl` / `defaults`, Scheduled Tasks, and Startup Items.
*   **Modular Feature Gating & Global Search (`src/utils/modules.ts`, `TopNavbar`)**: Dynamically gates navigation, Device Detail tabs, Policies, and Global Search (`Ctrl+K` Exact vs. Similar match groups with Matched Field pills) based on Global Admin toggles under `Settings -> Feature Modules` (note: active MDM profile tabs have been removed in `v3.0.0`).
*   **Visual Designers, OOBE & Proxy Diagnostics**: Includes the Light/Dark **Visual Tray Menu Editor** and **Dynamic Notice & Reboot Banner Designer** (`PoliciesView`), **Square Icon Cropper** (`IconCropModal`), **Reverse Proxy Self-Test Suite** (`ReverseProxySelfTestPanel`), **Code Signing API Setup Guide** (`SigningApiGuideBox`), and **QBR Report Scheduler** (`QbrReportModal`).
*   **Mobile PWA & Desktop View Override**: `public/manifest.webmanifest` and `public/sw.js` provide installable PWA support (`< 768px` responsive bottom bar + action sheets paired with a persistent Desktop View override) while bypassing `/api/`, `/ws/`, and `/branding/` caches.
