# Contributing to Vitrine RMM

Thank you for contributing to **Vitrine RMM**! This guide covers local development setup, native agent toolchains, verification commands, and security expectations.

---

## Prerequisites

- **Node.js**: `20.19.0+` (**Node 22 LTS** recommended) and `npm`
- **Build Tools**: `python3`, `make`, `g++`
- **Native Windows & POSIX Agent Toolchains** (Debian/Ubuntu):
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    python3 make g++ clang lld \
    g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64 \
    g++-aarch64-linux-gnu ffmpeg openssl ca-certificates
  ```
- *(Optional for macOS agent builds)*: Xcode Command Line Tools (`clang++`, `swiftc`, `lipo`) on macOS 12+.

---

## Local Development Setup

```bash
# 1. Install dependencies cleanly
cd backend && npm ci
cd ../frontend && npm ci

# 2. Run backend API & frontend Vite dev server in separate terminals
cd backend && npm run dev
cd frontend && npm run dev
```

---

## Required Verification Before Opening a PR

Run all checks matching the areas you touched:

```bash
# Backend typecheck, tests & native agent template compilation
cd backend
npx tsc --noEmit
npm test
npx tsc && bash windows-agent/build.sh && bash posix-agent/build.sh

# Frontend typecheck, ESLint & production Vite bundle
cd ../frontend
npx tsc -b --noEmit
npm run lint
npm run build

# Installer / uninstaller syntax verification
cd ..
bash -n install.sh
bash -n uninstall.sh
```

---

## Coding & Security Guidelines

- **Zero Secrets in Source or Logs**: Never hardcode credentials, fallback secrets, or sample tokens. Store sensitive credentials in the AES-256-GCM vault (`backend/src/services/vault/index.ts`).
- **Parameterized SQL Only**: Always bind SQLite parameters using `?` placeholders via `better-sqlite3` prepared statements.
- **SSRF Protection**: All outbound HTTP/HTTPS requests to user-supplied or configured URLs must use `safeOutboundFetch` (or `assertSafeOutboundUrl`) unless explicit documented overrides are validated.
- **Tenant & RBAC Boundaries**: Every tenant-scoped route must enforce both `hasUserPermission()` (from the 22 granular RBAC permissions) and `canUserAccessTenant()` checks.
- **No Unrelated Churn**: Keep pull requests tightly scoped and preserve unrelated comments, docstrings, and formatting.

---

## License & Contributor License Agreement (CLA)

Vitrine RMM is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

By submitting a pull request, patch, or other contribution to Vitrine RMM, you agree that:

1. **Original Work**: You have the right to submit the contribution and it does not knowingly infringe any third-party copyright or license.
2. **Outbound OSS License**: Your contribution may be distributed as part of Vitrine RMM under **`AGPL-3.0-or-later`** (SPDX: `AGPL-3.0-or-later`).
3. **Dual-Licensing Grant (Inbound CLA)**: You grant **Tyler Hatfield** and **Hat's Things LLC** a perpetual, worldwide, non-exclusive, royalty-free, irrevocable copyright and patent license to use, reproduce, modify, sublicense, and distribute your contribution under both `AGPL-3.0-or-later` and alternative or commercial licenses, while you retain copyright ownership of your own contribution.
