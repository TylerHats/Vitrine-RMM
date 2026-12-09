#!/usr/bin/env bash

# Exit immediately on command failure or unset variable errors
set -euo pipefail

PROJ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJ_ROOT"

NON_INTERACTIVE=0
FORCE_SYSTEMD=-1

usage() {
    cat <<'EOF'
Vitrine RMM Installation & Upgrade Script

Usage:
  ./install.sh [OPTIONS]

Options:
  --systemd              Configure, enable, and start vitrine-rmm.service automatically
  --no-systemd           Skip systemd service configuration
  --non-interactive      Run without interactive prompts (restarts systemd if already configured)
  -h, --help             Show this help message

Environment Overrides:
  PORT=<port>                  TCP listen port (default: preserve existing/.env or scan 8080..8090)
  VITRINE_SERVICE_USER=<user>  Dedicated locked system user for systemd (default: vitrine)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --systemd) FORCE_SYSTEMD=1 ;;
        --no-systemd) FORCE_SYSTEMD=0 ;;
        --non-interactive) NON_INTERACTIVE=1 ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
    shift
done

TMP_UNIT=""
cleanup_tmp_unit() {
    if [ -n "${TMP_UNIT:-}" ] && [ -f "$TMP_UNIT" ]; then
        rm -f -- "$TMP_UNIT" || true
    fi
}
trap cleanup_tmp_unit EXIT

run_priv() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo &> /dev/null; then
        sudo "$@"
    else
        echo "Error: root privileges or 'sudo' are required to execute: $*" >&2
        exit 1
    fi
}

APT_UPDATED=0
run_apt_update_once() {
    if [ "$APT_UPDATED" -eq 0 ]; then
        run_priv env DEBIAN_FRONTEND=noninteractive apt-get update -qq
        APT_UPDATED=1
    fi
}

apt_install_pkgs() {
    run_apt_update_once
    run_priv env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

# 1. Check Node.js version (>=20.19.0 required by Vite 7 / Fastify 5 / better-sqlite3; 22 LTS recommended) and npm
if ! command -v node &> /dev/null; then
    echo "Error: node is not installed. Please install Node.js 20.19+ (22 LTS recommended)." >&2
    exit 1
fi
if ! command -v npm &> /dev/null; then
    echo "Error: npm is not installed. Please install npm alongside Node.js 20.19+ (22 LTS recommended)." >&2
    exit 1
fi

NODE_RAW_VER="$(node -v | sed 's/^v//')"
NODE_MAJOR="$(printf '%s' "$NODE_RAW_VER" | cut -d'.' -f1)"
NODE_MINOR="$(printf '%s' "$NODE_RAW_VER" | cut -d'.' -f2)"
if ! [[ "$NODE_MAJOR" =~ ^[0-9]+$ ]] || ! [[ "$NODE_MINOR" =~ ^[0-9]+$ ]] || \
   [ "$NODE_MAJOR" -lt 20 ] || { [ "$NODE_MAJOR" -eq 20 ] && [ "$NODE_MINOR" -lt 19 ]; }; then
    echo "Error: Node.js version must be >= 20.19.0 (Node 22 LTS recommended). Detected: $(node -v)" >&2
    exit 1
fi

CURR_USER="${SUDO_USER:-$(id -un)}"
CURR_GROUP="$(id -gn "$CURR_USER" 2>/dev/null || id -gn)"

run_as_owner() {
    if [ "$(id -u)" -eq 0 ] && [ "$CURR_USER" != "root" ]; then
        if command -v sudo &> /dev/null; then
            sudo -u "$CURR_USER" -H env "PATH=$PATH" "$@"
        else
            su -s /bin/sh "$CURR_USER" -c 'PATH="$1"; export PATH; shift; exec "$@"' _ "$PATH" "$@"
        fi
    else
        "$@"
    fi
}

can_traverse_parent() {
    local dir="$1"
    while [ -n "$dir" ] && [ "$dir" != "/" ]; do
        if [ -e "$dir" ]; then
            [ -x "$dir" ] && return 0 || return 1
        fi
        dir="$(dirname -- "$dir")"
    done
    return 0
}

is_nearest_ancestor_writable() {
    local dir="$1"
    while [ -n "$dir" ] && [ "$dir" != "/" ]; do
        if [ -e "$dir" ]; then
            [ -w "$dir" ] && [ -x "$dir" ] && return 0 || return 1
        fi
        dir="$(dirname -- "$dir")"
    done
    [ -w "/" ] && [ -x "/" ]
}

path_check_priv() {
    local op="$1"
    local p="$2"
    if test "$op" "$p" 2>/dev/null; then
        return 0
    fi
    if can_traverse_parent "$(dirname -- "$p")"; then
        return 1
    fi
    run_priv test "$op" "$p" 2>/dev/null
}

path_needs_priv() {
    local p="$1"
    if path_check_priv -e "$p"; then
        [ ! -w "$p" ] || [ ! -x "$p" ] || [ ! -O "$p" ]
    else
        ! is_nearest_ancestor_writable "$(dirname -- "$p")"
    fi
}

stat_owner_group() {
    local p="$1"
    path_check_priv -d "$p" || return 0
    if can_traverse_parent "$(dirname -- "$p")"; then
        stat -c '%U:%G' "$p" 2>/dev/null || true
    else
        run_priv stat -c '%U:%G' "$p" 2>/dev/null || true
    fi
}

ENV_FILE_PATH="$PROJ_ROOT/.env"
read_env_key() {
    local key="$1"
    local env_file="$ENV_FILE_PATH"
    path_check_priv -f "$env_file" || return 0
    local sed_expr="s/^[[:space:]]*${key}=[[:space:]]*[\"']\\{0,1\\}\\([^\"'#]*\\)[\"']\\{0,1\\}[[:space:]]*\$/\\1/p"
    if [ -r "$env_file" ]; then
        sed -n "$sed_expr" "$env_file" | tail -n 1 | sed 's/[[:space:]]*$//'
    else
        run_priv sed -n "$sed_expr" "$env_file" | tail -n 1 | sed 's/[[:space:]]*$//'
    fi
}

ensure_data_subdirs() {
    local target_data="$1"
    local priv_prefix="${2:-}"
    local dirs=(
        "$target_data"
        "$target_data/backups"
        "$target_data/packages"
        "$target_data/signed-agents"
        "$target_data/signing-staging"
        "$target_data/recordings"
        "$target_data/macos-cache"
        "$target_data/tmp"
    )
    if [ -n "$priv_prefix" ]; then
        "$priv_prefix" mkdir -p "${dirs[@]}"
        "$priv_prefix" chmod 700 "${dirs[@]}"
    else
        mkdir -p "${dirs[@]}"
        chmod 700 "${dirs[@]}"
    fi
}

APP_VERSION="$(node -p "try { require('./package.json').version || require('./backend/package.json').version } catch { '3.2.0' }" 2>/dev/null || echo "3.2.0")"

LOCAL_MS2_FOUND=0
LOCAL_MS2_DIR=""
LOCAL_MS2_SERVICE=""

# Strictly read-only detection of any local MeshCentral 2 instance on this host (never touches files outside $PROJ_ROOT)
detect_local_meshcentral() {
    LOCAL_MS2_FOUND=0
    LOCAL_MS2_DIR=""
    LOCAL_MS2_SERVICE=""

    local canon_proj
    canon_proj="$(cd "$PROJ_ROOT" 2>/dev/null && pwd -P || printf '%s' "$PROJ_ROOT")"

    if command -v systemctl &> /dev/null; then
        local unit_files line unit_name unit_cfg wd
        unit_files="$(systemctl list-unit-files --no-pager 2>/dev/null || true)"
        while IFS= read -r line; do
            unit_name="${line%%[[:space:]]*}"
            if [[ -n "$unit_name" && "$unit_name" != "vitrine-rmm.service" && "$unit_name" == *meshcentral*.service ]]; then
                LOCAL_MS2_FOUND=1
                LOCAL_MS2_SERVICE="$unit_name"
                unit_cfg="$(systemctl cat "$unit_name" 2>/dev/null || true)"
                wd="$(printf '%s\n' "$unit_cfg" | sed -n 's/^WorkingDirectory=//p' | head -n 1 | sed 's/^"//; s/"$//')"
                if [ -n "$wd" ] && [ -d "$wd" ]; then
                    LOCAL_MS2_DIR="$wd"
                fi
                break
            fi
        done <<< "$unit_files"
    fi

    if [ "$LOCAL_MS2_FOUND" -eq 0 ] && command -v pgrep &> /dev/null; then
        local proc_lines pline
        proc_lines="$(pgrep -af "node.*meshcentral" 2>/dev/null || true)"
        while IFS= read -r pline; do
            if [ -n "$pline" ] && [[ "$pline" != *"$canon_proj"* ]] && [[ "$pline" != *"dev-meshcentral"* ]]; then
                LOCAL_MS2_FOUND=1
                break
            fi
        done <<< "$proc_lines"
    fi

    if [ "$LOCAL_MS2_FOUND" -eq 0 ] || [ -z "$LOCAL_MS2_DIR" ]; then
        local candidates=(
            "/opt/meshcentral"
            "/var/lib/meshcentral"
            "/srv/meshcentral"
            "/usr/local/meshcentral"
            "/root/meshcentral"
            "/root"
        )
        local hdir
        for hdir in /home/*; do
            if [ -d "$hdir" ]; then
                candidates+=("$hdir" "$hdir/meshcentral")
            fi
        done

        local cand resolved_cand
        for cand in "${candidates[@]}"; do
            [ -d "$cand" ] || continue
            resolved_cand="$(cd "$cand" 2>/dev/null && pwd -P || true)"
            [ -n "$resolved_cand" ] || continue
            if [ "$resolved_cand" = "$canon_proj" ] || [[ "$resolved_cand" == "$canon_proj/"* ]]; then
                continue
            fi
            if [ -f "$resolved_cand/node_modules/meshcentral/meshctrl.js" ] || [ -f "$resolved_cand/meshcentral-data/config.json" ]; then
                LOCAL_MS2_FOUND=1
                if [ -z "$LOCAL_MS2_DIR" ]; then
                    LOCAL_MS2_DIR="$resolved_cand"
                fi
                break
            fi
        done
    fi
}

detect_local_meshcentral

echo "=========================================================="
echo "             Vitrine RMM Installation Script              "
echo "=========================================================="
echo "Modern, Glassmorphic Self-Hosted RMM (v${APP_VERSION})"
if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
    echo "Powered by Native WSS & Optional MeshCentral 2 Bridge (Co-Existence Safe)"
else
    echo "Native WSS Fleet Orchestration Engine (Zero MeshCentral Required)"
fi
echo "=========================================================="
echo "--> Node.js $(node -v) and npm $(npm -v) detected."

# 2. Host Environment & Local MeshCentral 2 Check (ZERO writes outside $PROJ_ROOT)
echo "--> Checking host environment for local MeshCentral 2 services (strictly read-only)..."
if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
    LOCAL_MS2_LOC="${LOCAL_MS2_DIR:-$LOCAL_MS2_SERVICE}"
    echo "    [✓] Detected local MeshCentral 2 installation (${LOCAL_MS2_LOC:-detected}) — running in isolated co-existence mode (never modified or stopped)."
else
    echo "    [i] Standalone host detected (no local MeshCentral 2 instance found on this host)."
fi

# 3. Port Validation & Upgrade-Safe Collision Check (TCP only)
validate_port_int() {
    local p="$1"
    [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ]
}

is_port_in_use() {
    local check_port="$1"
    if command -v ss &> /dev/null; then
        local ss_out
        ss_out="$(ss -tln 2>/dev/null || true)"
        if [[ "$ss_out" =~ :${check_port}([[:space:]]|$) ]]; then
            return 0
        fi
        return 1
    fi
    node -e "const net=require('net');const port=Number(process.argv[1]);const s=net.createServer();s.once('error',()=>process.exit(0));s.once('listening',()=>s.close(()=>process.exit(1)));s.listen(port,'0.0.0.0');" "$check_port" 2>/dev/null
}

is_port_owned_by_vitrine() {
    local check_port="$1"
    local svc_pid=""
    if command -v systemctl &> /dev/null && systemctl is-active --quiet vitrine-rmm.service 2>/dev/null; then
        svc_pid="$(systemctl show -p MainPID --value vitrine-rmm.service 2>/dev/null || true)"
    fi
    if command -v ss &> /dev/null; then
        local ss_proc
        ss_proc="$(ss -tlnp 2>/dev/null | grep -E ":${check_port}([[:space:]]|$)" || true)"
        if [ -n "$svc_pid" ] && [ "$svc_pid" != "0" ] && [[ "$ss_proc" == *"pid=${svc_pid},"* ]]; then
            return 0
        fi
    fi
    if [ -n "$EXISTING_VITRINE_PORT" ] && [ "$check_port" = "$EXISTING_VITRINE_PORT" ] && command -v systemctl &> /dev/null; then
        if systemctl is-active --quiet vitrine-rmm.service 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

EXISTING_VITRINE_PORT=""
ENV_PORT="$(read_env_key "PORT" || true)"
if [ -n "$ENV_PORT" ] && validate_port_int "$ENV_PORT"; then
    EXISTING_VITRINE_PORT="$ENV_PORT"
elif [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    EXISTING_VITRINE_PORT="$(sed -n 's/^Environment="PORT=\([0-9][0-9]*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 || true)"
fi
if [ -n "$EXISTING_VITRINE_PORT" ] && ! validate_port_int "$EXISTING_VITRINE_PORT"; then
    EXISTING_VITRINE_PORT=""
fi

ENV_DATA_DIR="$(read_env_key "DATA_DIR" || true)"
ENV_BRAND_DIR="$(read_env_key "BRANDING_DIR" || true)"
if [ -z "$ENV_DATA_DIR" ] && [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    ENV_DATA_DIR="$(sed -n 's/^Environment="DATA_DIR=\(.*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 || true)"
fi
if [ -z "$ENV_BRAND_DIR" ] && [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    ENV_BRAND_DIR="$(sed -n 's/^Environment="BRANDING_DIR=\(.*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 || true)"
fi
DATA_PATH="${DATA_DIR:-${ENV_DATA_DIR:-$PROJ_ROOT/data}}"
BRAND_PATH="${BRANDING_DIR:-${ENV_BRAND_DIR:-$PROJ_ROOT/branding}}"

DEFAULT_PORT=""
if [ -n "${PORT:-}" ]; then
    if ! validate_port_int "$PORT"; then
        echo "Error: Invalid PORT='${PORT}'. PORT must be an integer between 1 and 65535." >&2
        exit 1
    fi
    DEFAULT_PORT="$PORT"
    if is_port_in_use "$DEFAULT_PORT" && ! is_port_owned_by_vitrine "$DEFAULT_PORT"; then
        echo "    [!] Requested PORT=${DEFAULT_PORT} is currently in use by another process; scanning 8080..8090 for an open port..."
        DEFAULT_PORT=""
    else
        echo "    [✓] Using requested PORT=${DEFAULT_PORT}."
    fi
elif [ -n "$EXISTING_VITRINE_PORT" ]; then
    if ! is_port_in_use "$EXISTING_VITRINE_PORT" || is_port_owned_by_vitrine "$EXISTING_VITRINE_PORT"; then
        DEFAULT_PORT="$EXISTING_VITRINE_PORT"
        echo "    [✓] Preserving existing Vitrine RMM service port: ${DEFAULT_PORT}"
    else
        echo "    [!] Previously configured port ${EXISTING_VITRINE_PORT} is occupied by another process; scanning 8080..8090..."
    fi
fi

if [ -z "$DEFAULT_PORT" ]; then
    for candidate_port in $(seq 8080 8090); do
        if ! is_port_in_use "$candidate_port" || is_port_owned_by_vitrine "$candidate_port"; then
            DEFAULT_PORT="$candidate_port"
            if [ "$candidate_port" -eq 8080 ]; then
                if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
                    echo "    [✓] Port ${DEFAULT_PORT} is available and isolated from local MeshCentral ports."
                else
                    echo "    [✓] Port ${DEFAULT_PORT} is available."
                fi
            else
                echo "    [✓] Auto-selected available non-conflicting port: ${DEFAULT_PORT}"
            fi
            break
        else
            echo "    [!] Port ${candidate_port} is currently in use."
        fi
    done
fi

if [ -z "$DEFAULT_PORT" ]; then
    echo "Error: All candidate ports 8080..8090 are currently in use. Set PORT=<free_port> and re-run install.sh." >&2
    exit 1
fi

install_pkg_deps() {
    local pkg_dir="$1"
    cd "$pkg_dir"
    if [ -f package-lock.json ]; then
        run_as_owner npm ci --no-audit --no-fund
    else
        run_as_owner npm install --no-audit --no-fund
    fi
}

# 4. System Prerequisites & Native Compiler Toolchains
if ! command -v python3 &> /dev/null || ! command -v make &> /dev/null || ! command -v g++ &> /dev/null; then
    if command -v apt-get &> /dev/null; then
        echo "--> Installing core native build tools (python3, make, g++)..."
        apt_install_pkgs python3 make g++
    else
        echo "Error: Missing required build prerequisites (python3, make, g++)." >&2
        echo "Install them via your distribution package manager (e.g., dnf install python3 make gcc-c++, or pacman -S python make gcc) and re-run ./install.sh." >&2
        exit 1
    fi
fi

# Ensure runtime media & TLS tools (ffmpeg, openssl, ca-certificates) are installed for WebM session recording and TLS cert generation
if ! command -v ffmpeg &> /dev/null || ! command -v openssl &> /dev/null || [ ! -d /etc/ssl/certs ]; then
    if command -v apt-get &> /dev/null; then
        echo "--> Installing runtime media & TLS prerequisites (ffmpeg, openssl, ca-certificates)..."
        apt_install_pkgs ffmpeg openssl ca-certificates || true
    elif command -v dnf &> /dev/null; then
        echo "    [!] Warning: Please ensure 'ffmpeg', 'openssl', and 'ca-certificates' are installed (e.g., sudo dnf install -y ffmpeg openssl ca-certificates) for WebM recordings & TLS certs."
    else
        echo "    [!] Warning: 'ffmpeg' or 'openssl' not found on PATH; server-side .webm recording & cert generation require them."
    fi
fi

if ! command -v x86_64-w64-mingw32-g++ &> /dev/null || ! command -v x86_64-w64-mingw32-windres &> /dev/null || ! command -v clang++ &> /dev/null || ! command -v ld.lld &> /dev/null; then
    if command -v apt-get &> /dev/null; then
        echo "--> Installing Windows PE cross-compiler toolchain (mingw-w64, clang, lld)..."
        apt_install_pkgs g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64
        apt_install_pkgs clang lld || echo "    [!] Warning: clang/lld unavailable on this apt suite; falling back to g++ PE pipeline."
    else
        if ! command -v x86_64-w64-mingw32-g++ &> /dev/null || ! command -v x86_64-w64-mingw32-windres &> /dev/null; then
            echo "Error: Missing MinGW-w64 cross-compiler prerequisites (x86_64-w64-mingw32-g++ and x86_64-w64-mingw32-windres)." >&2
            echo "On non-Debian distributions, install mingw-w64 + clang + lld before running ./install.sh:" >&2
            echo "  - Fedora/RHEL: sudo dnf install -y mingw64-gcc-c++ mingw64-binutils clang lld" >&2
            echo "  - Arch Linux:  sudo pacman -S --needed mingw-w64-gcc clang lld" >&2
            exit 1
        fi
        echo "    [!] Warning: clang++ / ld.lld not found; falling back to mingw-w64 g++ PE pipeline."
    fi
fi

# Ensure Linux POSIX cross-compiler for companion architecture (amd64 <-> arm64) is present when available
if command -v apt-get &> /dev/null; then
    HOST_MACHINE="$(uname -m 2>/dev/null || echo unknown)"
    if [ "$HOST_MACHINE" = "x86_64" ] && ! command -v aarch64-linux-gnu-g++ &> /dev/null; then
        echo "--> Installing Linux ARM64 POSIX cross-compiler (g++-aarch64-linux-gnu)..."
        apt_install_pkgs g++-aarch64-linux-gnu || true
    elif [ "$HOST_MACHINE" = "aarch64" ] || [ "$HOST_MACHINE" = "arm64" ]; then
        if ! command -v x86_64-linux-gnu-g++ &> /dev/null; then
            echo "--> Installing Linux x86_64 POSIX cross-compiler (g++-x86-64-linux-gnu)..."
            apt_install_pkgs g++-x86-64-linux-gnu || true
        fi
    fi
fi

# 5. Stop running vitrine-rmm.service cleanly before modifying node_modules/ or dist/ during upgrades
WAS_RUNNING_SYSTEMD=0
EXISTING_SYSTEMD_UNIT=0
if command -v systemctl &> /dev/null; then
    [ -f /etc/systemd/system/vitrine-rmm.service ] && EXISTING_SYSTEMD_UNIT=1
    if systemctl is-active --quiet vitrine-rmm.service 2>/dev/null; then
        WAS_RUNNING_SYSTEMD=1
        echo "--> Stopping active vitrine-rmm.service cleanly before updating build artifacts..."
        run_priv systemctl stop vitrine-rmm.service
    fi
fi

# Ensure existing build directories are writable by builder user (e.g., upgrading after prior systemd run)
for build_dir in "$PROJ_ROOT/backend/node_modules" "$PROJ_ROOT/backend/dist" "$PROJ_ROOT/frontend/node_modules" "$PROJ_ROOT/frontend/dist"; do
    if [ -d "$build_dir" ] && [ ! -w "$build_dir" ] && [ "$(id -u)" -ne 0 ]; then
        run_priv chown -R "$CURR_USER:$CURR_GROUP" "$build_dir"
    elif [ -d "$build_dir" ] && [ "$(id -u)" -eq 0 ] && [ "$CURR_USER" != "root" ]; then
        chown -R "$CURR_USER:$CURR_GROUP" "$build_dir"
    fi
done

echo "--> Installing Backend dependencies..."
install_pkg_deps "$PROJ_ROOT/backend"

echo "--> Installing Frontend dependencies..."
install_pkg_deps "$PROJ_ROOT/frontend"

echo "--> Building Production Frontend Assets (Vite)..."
cd "$PROJ_ROOT/frontend"
run_as_owner npm run build

echo "--> Building Production Backend Service (TypeScript & Native Agents)..."
cd "$PROJ_ROOT/backend"
run_as_owner npm run build

cd "$PROJ_ROOT"

# 6. Ensure persistent isolated directories exist with hardened permissions
EXISTING_DATA_OWNER="$(stat_owner_group "$DATA_PATH")"
EXISTING_BRAND_OWNER="$(stat_owner_group "$BRAND_PATH")"

DATA_NEEDS_PRIV=0
if path_needs_priv "$DATA_PATH"; then
    DATA_NEEDS_PRIV=1
fi

BRAND_NEEDS_PRIV=0
if path_needs_priv "$BRAND_PATH"; then
    BRAND_NEEDS_PRIV=1
fi

if [ "$DATA_NEEDS_PRIV" -eq 1 ]; then
    ensure_data_subdirs "$DATA_PATH" run_priv
else
    ensure_data_subdirs "$DATA_PATH"
fi

if [ "$BRAND_NEEDS_PRIV" -eq 1 ]; then
    run_priv mkdir -p "$BRAND_PATH"
    run_priv chmod 755 "$BRAND_PATH"
else
    mkdir -p "$BRAND_PATH"
    chmod 755 "$BRAND_PATH"
fi

# Record current git commit SHA and version metadata for the Self-Updater before final ownership alignment
GIT_COMMIT=$(git -c safe.directory="$PROJ_ROOT" rev-parse --short HEAD 2>/dev/null || echo "release-build")
NODE_BIN="$(command -v node)"
META_PATH="$DATA_PATH/install-meta.json"
META_SCRIPT='const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({version:process.argv[2],commit:process.argv[3],installedAt:new Date().toISOString()}),{mode:0o600});'
if [ "$DATA_NEEDS_PRIV" -eq 0 ] && [ -w "$DATA_PATH" ] && { [ ! -e "$META_PATH" ] || { [ -w "$META_PATH" ] && [ -O "$META_PATH" ]; }; }; then
    "$NODE_BIN" -e "$META_SCRIPT" "$META_PATH" "$APP_VERSION" "$GIT_COMMIT"
    chmod 600 "$META_PATH"
else
    run_priv "$NODE_BIN" -e "$META_SCRIPT" "$META_PATH" "$APP_VERSION" "$GIT_COMMIT"
    run_priv chmod 600 "$META_PATH"
fi

CURRENT_UID_GID="$(id -un):$(id -gn)"
if [ -n "$EXISTING_DATA_OWNER" ] && [ "$EXISTING_DATA_OWNER" != "$CURRENT_UID_GID" ]; then
    run_priv chown -R "$EXISTING_DATA_OWNER" "$DATA_PATH"
fi
if [ -n "$EXISTING_BRAND_OWNER" ] && [ "$EXISTING_BRAND_OWNER" != "$CURRENT_UID_GID" ]; then
    run_priv chown -R "$EXISTING_BRAND_OWNER" "$BRAND_PATH"
fi

echo "--> Vitrine RMM v${APP_VERSION} compilation completed successfully!"

# 7. Systemd Service Creation Option (Strictly isolated to vitrine-rmm.service)
SETUP_SERVICE="n"
if [ "$FORCE_SYSTEMD" -eq 1 ]; then
    SETUP_SERVICE="y"
elif [ "$FORCE_SYSTEMD" -eq 0 ]; then
    SETUP_SERVICE="n"
elif [ "$NON_INTERACTIVE" -eq 1 ]; then
    if [ "$WAS_RUNNING_SYSTEMD" -eq 1 ] || [ "$EXISTING_SYSTEMD_UNIT" -eq 1 ]; then
        SETUP_SERVICE="y"
    else
        SETUP_SERVICE="n"
    fi
elif [ -t 0 ]; then
    echo ""
    read -p "Would you like to configure Vitrine RMM as a sandboxed systemd service on port ${DEFAULT_PORT}? (y/n): " -n 1 -r
    echo ""
    SETUP_SERVICE="$REPLY"
fi

if [[ "$SETUP_SERVICE" =~ ^[Yy]$ ]]; then
    if ! command -v systemctl &> /dev/null; then
        echo "Error: systemctl not found on this host; cannot configure systemd service." >&2
        exit 1
    fi

    SERVICE_USER="${VITRINE_SERVICE_USER:-vitrine}"
    if ! [[ "$SERVICE_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || [ "$SERVICE_USER" = "root" ]; then
        echo "Error: VITRINE_SERVICE_USER='${SERVICE_USER}' must be a valid non-root system account name." >&2
        exit 1
    fi

    if ! id "$SERVICE_USER" &> /dev/null; then
        NOLOGIN_SHELL="$(command -v nologin || echo /usr/sbin/nologin)"
        [ -x "$NOLOGIN_SHELL" ] || NOLOGIN_SHELL="/bin/false"
        echo "--> Creating dedicated locked system user '${SERVICE_USER}'..."
        if command -v useradd &> /dev/null; then
            if getent group "$SERVICE_USER" >/dev/null 2>&1; then
                run_priv useradd --system --no-create-home --home-dir "$PROJ_ROOT" --shell "$NOLOGIN_SHELL" -g "$SERVICE_USER" "$SERVICE_USER"
            else
                run_priv useradd --system --no-create-home --home-dir "$PROJ_ROOT" --shell "$NOLOGIN_SHELL" --user-group "$SERVICE_USER"
            fi
        elif command -v adduser &> /dev/null; then
            run_priv adduser --system --group --no-create-home --home "$PROJ_ROOT" --shell "$NOLOGIN_SHELL" "$SERVICE_USER"
        else
            echo "Error: Neither useradd nor adduser is available to create '${SERVICE_USER}'." >&2
            exit 1
        fi
        run_priv usermod -L "$SERVICE_USER" 2>/dev/null || true
    fi
    SERVICE_GROUP="$(id -gn "$SERVICE_USER")"

    NODE_PATH="$(command -v node)"
    NODE_BIN_DIR="$(dirname "$NODE_PATH")"
    SERVER_PATH="$PROJ_ROOT/backend/dist/server.js"
    WORK_DIR="$PROJ_ROOT/backend"

    # Ensure persistent data/branding & .env are owned by dedicated service user with strict modes
    ensure_data_subdirs "$DATA_PATH" run_priv
    run_priv mkdir -p "$BRAND_PATH"
    run_priv chmod 755 "$BRAND_PATH"
    run_priv chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "$DATA_PATH" "$BRAND_PATH"
    if [ "$DATA_PATH" != "$PROJ_ROOT/data" ] && path_check_priv -d "$PROJ_ROOT/data"; then
        ensure_data_subdirs "$PROJ_ROOT/data" run_priv
        run_priv chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "$PROJ_ROOT/data"
    fi
    if [ "$BRAND_PATH" != "$PROJ_ROOT/branding" ] && path_check_priv -d "$PROJ_ROOT/branding"; then
        run_priv chmod 755 "$PROJ_ROOT/branding"
        run_priv chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "$PROJ_ROOT/branding"
    fi
    if path_check_priv -f "$ENV_FILE_PATH"; then
        run_priv chmod 0600 "$ENV_FILE_PATH"
        run_priv chown "${SERVICE_USER}:${SERVICE_GROUP}" "$ENV_FILE_PATH"
    fi

    # Ensure compiled app files are readable by service user without granting write access
    run_priv chmod -R a+rX \
        "$PROJ_ROOT/backend/dist" \
        "$PROJ_ROOT/backend/node_modules" \
        "$PROJ_ROOT/frontend/dist" \
        "$PROJ_ROOT/frontend/node_modules"
    run_priv chmod a+r "$PROJ_ROOT/package.json" "$PROJ_ROOT/backend/package.json" 2>/dev/null || true

    # Verify parent directory traversal permission for dedicated service user
    if ! run_priv su -s /bin/sh "$SERVICE_USER" -c 'test -r "$1"' _ "$SERVER_PATH" 2>/dev/null; then
        echo "Error: System user '${SERVICE_USER}' cannot read '${SERVER_PATH}' (likely blocked by 0700 permissions on a parent directory such as /root or \$HOME)." >&2
        echo "Move Vitrine RMM to /opt/vitrine-rmm or grant traverse permission (e.g., chmod o+x on parent directories)." >&2
        exit 1
    fi

    TMP_UNIT="$(mktemp "${TMPDIR:-/tmp}/vitrine-rmm.service.XXXXXX")"

    # Systemd specifier/quoting helpers:
    # - WorkingDirectory= and EnvironmentFile= take unquoted paths (with '%' escaped as '%%').
    # - Environment="K=V" and quoted ExecStart= args escape '\', '"', and '%'.
    esc_systemd_raw() {
        local val="$1"
        printf '%s' "${val//%/%%}"
    }
    esc_systemd_quoted() {
        printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/%/%%/g'
    }
    quote_systemd_arg() {
        local val="$1"
        if [[ "$val" =~ [[:space:]\"\'\\] ]]; then
            printf '"%s"' "$(esc_systemd_quoted "$val")"
        else
            esc_systemd_raw "$val"
        fi
    }

    SERVICE_DESC="Vitrine RMM Fleet Orchestration Engine"
    if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
        SERVICE_DESC="Vitrine RMM Fleet Orchestration Engine (Isolated from MeshCentral)"
    fi

    CAP_DIRECTIVES=""
    if [ "$DEFAULT_PORT" -lt 1024 ]; then
        CAP_DIRECTIVES=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE'
    else
        CAP_DIRECTIVES="CapabilityBoundingSet="
    fi

    RW_PATHS="$(quote_systemd_arg "$DATA_PATH") $(quote_systemd_arg "$BRAND_PATH")"
    if [ "$DATA_PATH" != "$PROJ_ROOT/data" ] && path_check_priv -d "$PROJ_ROOT/data"; then
        RW_PATHS="${RW_PATHS} $(quote_systemd_arg "$PROJ_ROOT/data")"
    fi
    if [ "$BRAND_PATH" != "$PROJ_ROOT/branding" ] && path_check_priv -d "$PROJ_ROOT/branding"; then
        RW_PATHS="${RW_PATHS} $(quote_systemd_arg "$PROJ_ROOT/branding")"
    fi

    ENV_DISABLE_SELF_PULL="$(read_env_key "VITRINE_DISABLE_GIT_SELF_PULL" || true)"
    ENV_ENABLE_SELF_PULL="$(read_env_key "VITRINE_ENABLE_GIT_SELF_PULL" || true)"
    ENV_ALLOW_IN_PLACE="$(read_env_key "VITRINE_ALLOW_IN_PLACE_UPDATE" || true)"
    EFF_DISABLE_SELF_PULL="${VITRINE_DISABLE_GIT_SELF_PULL:-${ENV_DISABLE_SELF_PULL:-}}"
    EFF_ENABLE_SELF_PULL="${VITRINE_ENABLE_GIT_SELF_PULL:-${ENV_ENABLE_SELF_PULL:-}}"
    EFF_ALLOW_IN_PLACE="${VITRINE_ALLOW_IN_PLACE_UPDATE:-${ENV_ALLOW_IN_PLACE:-}}"

    if [ -n "$EFF_DISABLE_SELF_PULL" ]; then
        GIT_SELF_PULL_DIRECTIVE="Environment=\"VITRINE_DISABLE_GIT_SELF_PULL=$(esc_systemd_quoted "$EFF_DISABLE_SELF_PULL")\""
    elif [ "$EFF_ENABLE_SELF_PULL" = "true" ] || [ "$EFF_ALLOW_IN_PLACE" = "true" ]; then
        GIT_SELF_PULL_DIRECTIVE='Environment="VITRINE_DISABLE_GIT_SELF_PULL=false"'
    else
        GIT_SELF_PULL_DIRECTIVE='Environment="VITRINE_DISABLE_GIT_SELF_PULL=true"'
    fi
    if [ "$EFF_ALLOW_IN_PLACE" = "true" ]; then
        GIT_SELF_PULL_DIRECTIVE="${GIT_SELF_PULL_DIRECTIVE}"$'\n''Environment="VITRINE_ALLOW_IN_PLACE_UPDATE=true"'
    fi

    echo "--> Generating sandboxed vitrine-rmm.service unit (User=${SERVICE_USER})..."
    cat <<EOF > "$TMP_UNIT"
[Unit]
Description=$SERVICE_DESC
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_GROUP
WorkingDirectory=$(esc_systemd_raw "$WORK_DIR")
Environment="NODE_ENV=production"
Environment="DATA_DIR=$(esc_systemd_quoted "$DATA_PATH")"
Environment="BRANDING_DIR=$(esc_systemd_quoted "$BRAND_PATH")"
Environment="PATH=$(esc_systemd_quoted "${NODE_BIN_DIR}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")"
Environment="PORT=$DEFAULT_PORT"
$GIT_SELF_PULL_DIRECTIVE
EnvironmentFile=-$(esc_systemd_raw "$ENV_FILE_PATH")
ExecStart=$(quote_systemd_arg "$NODE_PATH") $(quote_systemd_arg "$SERVER_PATH")
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
$CAP_DIRECTIVES
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$RW_PATHS
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
UMask=0077
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

    echo "--> Installing service unit to systemd..."
    run_priv install -m 0644 "$TMP_UNIT" /etc/systemd/system/vitrine-rmm.service
    rm -f -- "$TMP_UNIT"
    TMP_UNIT=""
    run_priv systemctl daemon-reload
    run_priv systemctl enable vitrine-rmm.service
    run_priv systemctl restart vitrine-rmm.service

    echo "--> Waiting for Vitrine RMM health endpoint on http://127.0.0.1:${DEFAULT_PORT}/api/health ..."
    HEALTH_OK=0
    for _ in $(seq 1 20); do
        if node -e "fetch('http://127.0.0.1:' + process.argv[1] + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))" "$DEFAULT_PORT" 2>/dev/null; then
            HEALTH_OK=1
            break
        fi
        sleep 0.5
    done

    if [ "$HEALTH_OK" -ne 1 ] || ! run_priv systemctl is-active --quiet vitrine-rmm.service; then
        echo "Error: vitrine-rmm.service failed health verification on port ${DEFAULT_PORT}. Check logs with: journalctl -u vitrine-rmm.service -n 50 --no-pager" >&2
        exit 1
    fi

    echo "--> Vitrine RMM systemd service is active, healthy, and enabled on boot (User=${SERVICE_USER})!"
else
    if [ "$(id -u)" -eq 0 ] && [ "$CURR_USER" != "root" ]; then
        if [ -z "$EXISTING_DATA_OWNER" ] || [ "$EXISTING_DATA_OWNER" = "root:root" ] || [ "$EXISTING_DATA_OWNER" = "${CURR_USER}:${CURR_GROUP}" ]; then
            chown -R "$CURR_USER:$CURR_GROUP" "$DATA_PATH"
        fi
        if [ -z "$EXISTING_BRAND_OWNER" ] || [ "$EXISTING_BRAND_OWNER" = "root:root" ] || [ "$EXISTING_BRAND_OWNER" = "${CURR_USER}:${CURR_GROUP}" ]; then
            chown -R "$CURR_USER:$CURR_GROUP" "$BRAND_PATH"
        fi
        chown -R "$CURR_USER:$CURR_GROUP" \
            "$PROJ_ROOT/backend/dist" \
            "$PROJ_ROOT/backend/node_modules" \
            "$PROJ_ROOT/frontend/dist" \
            "$PROJ_ROOT/frontend/node_modules"
    fi
    echo "--> Skipping systemd service setup."
fi

echo ""
echo "=========================================================="
echo "Vitrine RMM v${APP_VERSION} setup completed successfully!"
if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
    echo "Local MeshCentral 2 installation was left untouched."
fi
echo "Native WSS (/ws/agent & /ws/media) is active with zero MeshCentral required."
echo "Use Agent Migrations later if you wish to import legacy MeshCentral fleets."
echo ""
echo "Open http://localhost:${DEFAULT_PORT}/ in your browser to create"
echo "your initial Super Admin account and launch the OOBE Wizard."
echo "=========================================================="
