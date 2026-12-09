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

## License

By contributing to Vitrine RMM, you agree that your contributions will be licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**. See [LICENSE](LICENSE).
