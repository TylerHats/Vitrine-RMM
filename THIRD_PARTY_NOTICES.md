# Third-Party Notices & Container Source Offer

Vitrine RMM itself is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE).

## Container Image Bundled Tools & Source Offer

Distributed Vitrine RMM Docker images include the following third-party system packages and static binaries alongside the Vitrine RMM control plane:

| Component | Source / Package | License | Role |
| :--- | :--- | :--- | :--- |
| **FFmpeg (static)** | [`mwader/static-ffmpeg`](https://github.com/mwader/static-ffmpeg) (`9.1`) | GPL-3.0 (see upstream build notes for linked codecs) | Server-side `.webm` remote session recording |
| **osslsigncode** | Debian `osslsigncode` package | GPL-3.0-or-later | PE Authenticode verification |
| **tini** | Debian `tini` package | MIT | PID 1 init / zombie-process reaper |
| **OpenSSL** | Debian `openssl` package | Apache-2.0 | TLS certificate generation (Intel AMT CIRA MPS) |
| **CA Certificates** | Debian `ca-certificates` package | MPL-2.0 / GPL-2.0+ | Root TLS trust store |
| **Node.js Runtime** | Official `node:22-trixie-slim` base image | MIT | Control-plane runtime |

**Written Offer for Corresponding Source:** In accordance with GNU GPL-3.0 and GNU AGPL-3.0, the complete corresponding source code for Vitrine RMM is available at <https://github.com/TylerHats/Vitrine-RMM>. Upstream source code for the pinned container components above is available from their respective Debian Trixie source packages (`apt source`) and the `mwader/static-ffmpeg` upstream repository. If you require corresponding source code directly from the maintainer, please open an issue at <https://github.com/TylerHats/Vitrine-RMM/issues>.

## Runtime Dependencies (npm)

The majority of runtime npm packages bundled with the backend and frontend are licensed under permissive licenses (`MIT`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`):

### Backend (`backend/package.json`)
- **Fastify ecosystem** (`fastify`, `@fastify/compress`, `@fastify/cors`, `@fastify/rate-limit`, `@fastify/websocket`) — MIT
- **`@simplewebauthn/server`** — MIT
- **`better-sqlite3`** — MIT
- **`nodemailer`** — MIT-0
- **`pdfkit`** — MIT
- **`resedit`** — MIT
- **`ws`** — MIT

### Frontend (`frontend/package.json`)
- **`react`, `react-dom`** — MIT
- **`@xterm/xterm`, `@xterm/addon-fit`** — MIT
- **`lucide-react`** — ISC

All third-party copyrights and licenses remain the property of their respective authors. Full license texts for installed npm packages can be inspected within each package's `LICENSE` file in `node_modules/`.
