#!/usr/bin/env bash

# Exit immediately on command failure or unset variable errors
set -euo pipefail

PROJ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJ_ROOT"

APP_VERSION="$(sed -n 's/^[[:space:]]*"version":[[:space:]]*"\([^"]*\)".*/\1/p' "$PROJ_ROOT/package.json" 2>/dev/null | head -n 1 || true)"
if [ -z "$APP_VERSION" ]; then
    APP_VERSION="$(sed -n 's/^[[:space:]]*"version":[[:space:]]*"\([^"]*\)".*/\1/p' "$PROJ_ROOT/backend/package.json" 2>/dev/null | head -n 1 || true)"
fi
[ -n "$APP_VERSION" ] || APP_VERSION="3.6.0"

RESOLVED_DATA_DIR=""
RESOLVED_BRANDING_DIR=""
RESOLVED_ENV_FILE=""
RESOLVED_PORT="8080"

NON_INTERACTIVE=0
EXPORT_BACKUP=0
EXPORT_BACKUP_PATH=""
REMOVE_AGENTS=0
REMOVE_DIR=0

RETENTION_MODE=""
HAS_KEEP_ALL=0
HAS_PURGE_ALL=0
HAS_KEEP_SELECTIVE=0
KEEP_DB=0
KEEP_VAULT=0
KEEP_BACKUPS=0
KEEP_RECORDINGS=0
KEEP_PACKAGES=0
KEEP_BRANDING=0
KEEP_ENV=0

usage() {
    cat <<EOF
Vitrine RMM Uninstallation Script (v${APP_VERSION})

Usage:
  ./uninstall.sh [OPTIONS]

Data Retention Options:
  --keep-all-data        Retain all local data/, branding/, and .env files
  --purge-all-data       Delete ALL Vitrine data, vault key, recordings, backups, branding uploads, and .env
  --keep-db              Retain SQLite database (vitrine.db*)
  --keep-vault           Retain master vault key (.vault-key.json)
  --keep-backups         Retain encrypted backup archives (data/backups/)
  --keep-recordings      Retain WebM session recordings (data/recordings/)
  --keep-packages        Retain packages, signed agents, staging & macOS cache
  --keep-branding        Retain custom branding uploads (branding/)
  --keep-env             Retain .env configuration overrides

Execution Options:
  --export-backup [FILE] Export a restricted (0600) UNENCRYPTED .tar.gz pre-uninstall snapshot
  --remove-agents        Queue/push Vitrine companion cleanup to connected endpoints before stopping server
  --remove-dir           Delete the installation directory (only when no data is kept inside it)
  --non-interactive      Run without interactive prompts using explicit flags (default: keep all data)
  -h, --help             Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --non-interactive) NON_INTERACTIVE=1 ;;
        --keep-all-data)
            HAS_KEEP_ALL=1
            RETENTION_MODE="keep_all"
            ;;
        --purge-all-data)
            HAS_PURGE_ALL=1
            RETENTION_MODE="purge_all"
            ;;
        --keep-db)
            KEEP_DB=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --keep-vault)
            KEEP_VAULT=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --keep-backups)
            KEEP_BACKUPS=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --keep-recordings)
            KEEP_RECORDINGS=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --keep-packages)
            KEEP_PACKAGES=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --keep-branding)
            KEEP_BRANDING=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --keep-env)
            KEEP_ENV=1
            HAS_KEEP_SELECTIVE=1
            [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective"
            ;;
        --remove-agents) REMOVE_AGENTS=1 ;;
        --remove-dir) REMOVE_DIR=1 ;;
        --export-backup)
            EXPORT_BACKUP=1
            if [ "${2:-}" != "" ] && [[ "${2:-}" != -* ]]; then
                EXPORT_BACKUP_PATH="$2"
                shift
            fi
            ;;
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

if [ "$HAS_PURGE_ALL" -eq 1 ] && { [ "$HAS_KEEP_ALL" -eq 1 ] || [ "$HAS_KEEP_SELECTIVE" -eq 1 ]; }; then
    echo "Error: --purge-all-data cannot be combined with --keep-* retention flags." >&2
    exit 1
fi

if [ "$NON_INTERACTIVE" -eq 1 ] && [ -z "$RETENTION_MODE" ]; then
    RETENTION_MODE="keep_all"
fi

if [ "$RETENTION_MODE" = "keep_all" ]; then
    KEEP_DB=1
    KEEP_VAULT=1
    KEEP_BACKUPS=1
    KEEP_RECORDINGS=1
    KEEP_PACKAGES=1
    KEEP_BRANDING=1
    KEEP_ENV=1
fi

LOCAL_MS2_FOUND=0
LOCAL_MS2_DIR=""
LOCAL_MS2_SERVICE=""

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
                    LOCAL_MS2_DIR="$(cd "$wd" 2>/dev/null && pwd -P || printf '%s' "$wd")"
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
echo "             Vitrine RMM Uninstallation Script            "
echo "=========================================================="
echo "Vitrine RMM v${APP_VERSION}"
echo "This script will cleanly remove Vitrine RMM from your system."
if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
    echo "SAFETY GUARANTEE: Local MeshCentral 2 services (${LOCAL_MS2_DIR:-$LOCAL_MS2_SERVICE}),"
    echo "databases, certificates, and agents will NOT be touched."
fi
echo "=========================================================="
echo ""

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

TARGET_USER="${SUDO_USER:-$(id -un)}"
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || id -gn)"
TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || true)"
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
    TARGET_HOME="${HOME:-/tmp}"
fi
if [ "$(id -u)" -ne 0 ] && [ ! -w "$TARGET_HOME" ]; then
    TARGET_HOME="${HOME:-/tmp}"
fi
if [ ! -d "$TARGET_HOME" ] || { [ "$(id -u)" -ne 0 ] && [ ! -w "$TARGET_HOME" ]; }; then
    TARGET_HOME="/tmp"
fi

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

canonicalize_path() {
    local raw="$1"
    if [ -z "$raw" ]; then
        return 1
    fi
    local need_priv=0
    if ! can_traverse_parent "$(dirname -- "$raw")"; then
        need_priv=1
    fi
    if command -v realpath &> /dev/null; then
        if [ "$need_priv" -eq 1 ]; then
            run_priv realpath -m -- "$raw" 2>/dev/null && return 0
        else
            realpath -m -- "$raw" 2>/dev/null && return 0
        fi
    fi
    if command -v python3 &> /dev/null; then
        if [ "$need_priv" -eq 1 ]; then
            run_priv python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$raw" 2>/dev/null && return 0
        else
            python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$raw" 2>/dev/null && return 0
        fi
    fi
    if [ "$need_priv" -eq 0 ] && [ -d "$raw" ]; then
        (cd "$raw" 2>/dev/null && pwd -P) && return 0
    fi
    local parent base
    parent="$(dirname -- "$raw")"
    base="$(basename -- "$raw")"
    if [ "$need_priv" -eq 0 ] && [ -d "$parent" ]; then
        printf '%s/%s\n' "$(cd "$parent" 2>/dev/null && pwd -P)" "$base"
        return 0
    fi
    printf '%s\n' "$raw"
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

path_needs_priv_read() {
    local p="$1"
    path_check_priv -e "$p" || return 1
    can_traverse_parent "$p" || return 0
    [ -r "$p" ] || return 0
    if [ -d "$p" ]; then
        [ -x "$p" ] || return 0
        if find "$p" \( ! -r -o \( -type d ! -x \) \) -print -quit 2>/dev/null | grep -q .; then
            return 0
        fi
    fi
    return 1
}

read_env_key_from() {
    local env_file="$1"
    local key="$2"
    path_check_priv -f "$env_file" || return 0
    local sed_expr="s/^[[:space:]]*${key}=[[:space:]]*[\"']\\{0,1\\}\\([^\"'#]*\\)[\"']\\{0,1\\}[[:space:]]*\$/\\1/p"
    if [ -r "$env_file" ]; then
        sed -n "$sed_expr" "$env_file" | tail -n 1 | tr -d '\r' | sed 's/[[:space:]]*$//'
    else
        run_priv sed -n "$sed_expr" "$env_file" | tail -n 1 | tr -d '\r' | sed 's/[[:space:]]*$//'
    fi
}

resolve_relative_to_proj() {
    local raw="$1"
    [ -n "$raw" ] || return 0
    if [[ "$raw" == /* ]]; then
        printf '%s\n' "$raw"
    elif [ -e "$PROJ_ROOT/backend/$raw" ]; then
        printf '%s\n' "$PROJ_ROOT/backend/$raw"
    else
        printf '%s\n' "$PROJ_ROOT/$raw"
    fi
}

resolve_config_paths() {
    RESOLVED_ENV_FILE="${ENV_FILE:-$PROJ_ROOT/.env}"

    local env_data="" env_brand="" env_port=""
    if path_check_priv -f "$RESOLVED_ENV_FILE"; then
        env_data="$(read_env_key_from "$RESOLVED_ENV_FILE" "DATA_DIR" || true)"
        env_brand="$(read_env_key_from "$RESOLVED_ENV_FILE" "BRANDING_DIR" || true)"
        env_port="$(read_env_key_from "$RESOLVED_ENV_FILE" "PORT" || true)"
    fi

    local unit_file="/etc/systemd/system/vitrine-rmm.service"
    local unit_data="" unit_brand="" unit_port=""
    if [ -f "$unit_file" ]; then
        unit_data="$(sed -n 's/^Environment="DATA_DIR=\(.*\)"/\1/p' "$unit_file" | head -n 1 | sed 's/%%/%/g; s/\\"/"/g; s/\\\\/\\/g' || true)"
        unit_brand="$(sed -n 's/^Environment="BRANDING_DIR=\(.*\)"/\1/p' "$unit_file" | head -n 1 | sed 's/%%/%/g; s/\\"/"/g; s/\\\\/\\/g' || true)"
        unit_port="$(sed -n 's/^Environment="PORT=\([0-9][0-9]*\)"/\1/p' "$unit_file" | head -n 1 || true)"
    fi

    local chosen_data="${DATA_DIR:-${env_data:-${unit_data:-$PROJ_ROOT/data}}}"
    local chosen_brand="${BRANDING_DIR:-${env_brand:-${unit_brand:-$PROJ_ROOT/branding}}}"
    RESOLVED_DATA_DIR="$(resolve_relative_to_proj "$chosen_data")"
    RESOLVED_BRANDING_DIR="$(resolve_relative_to_proj "$chosen_brand")"

    RESOLVED_PORT="${PORT:-${env_port:-${unit_port:-8080}}}"
    if ! [[ "$RESOLVED_PORT" =~ ^[0-9]+$ ]] || [ "$RESOLVED_PORT" -lt 1 ] || [ "$RESOLVED_PORT" -gt 65535 ]; then
        RESOLVED_PORT="8080"
    fi
}

resolve_config_paths

validate_safe_target_path() {
    local raw="$1"
    local label="${2:-target}"
    [ -n "$raw" ] || { echo "Error: Empty path rejected for ${label}." >&2; return 1; }

    # Reject symlinks to avoid symlink-redirection deletion
    if path_check_priv -L "$raw"; then
        echo "Error: Refusing symlink path for ${label}: $raw" >&2
        return 1
    fi

    # Also reject if any parent of $raw is not resolved cleanly or canonical path differs unexpectedly
    local canon
    canon="$(canonicalize_path "$raw" || true)"
    if [ -z "$canon" ] || [[ "$canon" != /* ]] || [ "$canon" = "/" ]; then
        echo "Error: Unsafe canonical path for ${label}: '${canon:-empty}' (from '$raw')." >&2
        return 1
    fi

    local home_clean="${HOME:-}"
    home_clean="${home_clean%/}"
    local thome_clean="${TARGET_HOME%/}"
    if { [ -n "$home_clean" ] && [ "$canon" = "$home_clean" ]; } || \
       { [ -n "$thome_clean" ] && [ "$canon" = "$thome_clean" ]; }; then
        echo "Error: Refusing to operate on home directory for ${label}: $canon" >&2
        return 1
    fi

    case "$canon" in
        /|/bin|/boot|/dev|/etc|/etc/*|/home|/lib|/lib32|/lib64|/libx32|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/local|/var|/var/lib|/var/log|/var/tmp)
            echo "Error: Refusing to operate on protected system path for ${label}: $canon" >&2
            return 1
            ;;
    esac

    # Reject top-level user home directories like /home/alice
    if [[ "$canon" =~ ^/home/[^/]+$ ]]; then
        echo "Error: Refusing to operate on user home root for ${label}: $canon" >&2
        return 1
    fi

    if [ -n "$LOCAL_MS2_DIR" ]; then
        if [ "$canon" = "$LOCAL_MS2_DIR" ] || [[ "$canon" == "$LOCAL_MS2_DIR/"* ]]; then
            echo "Error: Refusing to modify local MeshCentral 2 path for ${label}: $canon" >&2
            return 1
        fi
    fi

    return 0
}

safe_rm_path() {
    local target="$1"
    [ -n "$target" ] || return 0
    if ! validate_safe_target_path "$target" "safe_rm_path"; then
        return 1
    fi
    if ! path_check_priv -e "$target" && ! path_check_priv -L "$target"; then
        return 0
    fi
    local parent
    parent="$(dirname -- "$target")"
    if can_traverse_parent "$target" && [ -w "$parent" ] && { [ ! -d "$target" ] || { [ -r "$target" ] && [ -w "$target" ] && [ -x "$target" ]; }; }; then
        rm -rf -- "$target" 2>/dev/null || run_priv rm -rf -- "$target"
    else
        run_priv rm -rf -- "$target"
    fi
}

cleanup_branding_dir() {
    path_check_priv -d "$RESOLVED_BRANDING_DIR" || return 0
    local canon_brand canon_default_brand
    canon_brand="$(canonicalize_path "$RESOLVED_BRANDING_DIR" || true)"
    canon_default_brand="$(canonicalize_path "$PROJ_ROOT/branding" || true)"
    if [ -d "$PROJ_ROOT/.git" ] && [ -n "$canon_brand" ] && [ "$canon_brand" = "$canon_default_brand" ] && command -v git &> /dev/null; then
        if [ -r "$RESOLVED_BRANDING_DIR" ] && [ -w "$RESOLVED_BRANDING_DIR" ] && [ -x "$RESOLVED_BRANDING_DIR" ]; then
            git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" clean -fdX -- branding/ 2>/dev/null || run_priv git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" clean -fdX -- branding/ 2>/dev/null || true
            git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" clean -fd -- branding/ 2>/dev/null || run_priv git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" clean -fd -- branding/ 2>/dev/null || true
            git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" checkout -- branding/ 2>/dev/null || run_priv git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" checkout -- branding/ 2>/dev/null || true
        else
            run_priv git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" clean -fdX -- branding/ 2>/dev/null || true
            run_priv git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" clean -fd -- branding/ 2>/dev/null || true
            run_priv git -c safe.directory="$PROJ_ROOT" -C "$PROJ_ROOT" checkout -- branding/ 2>/dev/null || true
            if [ "$TARGET_USER" != "root" ]; then
                run_priv chown -R "$TARGET_USER:$TARGET_GROUP" "$RESOLVED_BRANDING_DIR" 2>/dev/null || true
            fi
        fi
    else
        safe_rm_path "$RESOLVED_BRANDING_DIR"
    fi
}

CANON_PROJ="$(canonicalize_path "$PROJ_ROOT" || printf '%s' "$PROJ_ROOT")"

is_inside_proj() {
    local p="$1"
    [ -n "$p" ] || return 1
    local cp
    cp="$(canonicalize_path "$p" || printf '%s' "$p")"
    [ "$cp" = "$CANON_PROJ" ] || [[ "$cp" == "$CANON_PROJ/"* ]]
}

# Validate user-overridable paths early before any destructive work
validate_safe_target_path "$RESOLVED_DATA_DIR" "DATA_DIR" || exit 1
validate_safe_target_path "$RESOLVED_BRANDING_DIR" "BRANDING_DIR" || exit 1
validate_safe_target_path "$RESOLVED_ENV_FILE" "ENV_FILE" || exit 1

find_vitrine_pids() {
    local pid_dir pid cmd cwd
    local matches=()

    if [ -d /proc ]; then
        for pid_dir in /proc/[0-9]*; do
            pid="${pid_dir##*/}"
            if [ "$pid" = "$$" ]; then
                continue
            fi
            [ -r "$pid_dir/cmdline" ] || continue
            cmd="$(tr '\0' ' ' < "$pid_dir/cmdline" 2>/dev/null || true)"
            [ -n "$cmd" ] || continue
            if [[ "$cmd" == *"$CANON_PROJ/backend/dist/server.js"* ]] || [[ "$cmd" == *"$CANON_PROJ/backend/src/server.ts"* ]]; then
                matches+=("$pid")
                continue
            fi
            if [[ "$cmd" == *"dist/server.js"* ]] || [[ "$cmd" == *"src/server.ts"* ]]; then
                cwd="$(readlink -f "$pid_dir/cwd" 2>/dev/null || true)"
                if [ "$cwd" = "$CANON_PROJ" ] || [[ "$cwd" == "$CANON_PROJ/"* ]]; then
                    matches+=("$pid")
                fi
            fi
        done
    elif command -v pgrep &> /dev/null; then
        local escaped_root
        escaped_root="$(printf '%s' "$CANON_PROJ" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
        while IFS= read -r pid; do
            [ -n "$pid" ] && matches+=("$pid")
        done < <(pgrep -f "${escaped_root}/backend/(dist/server\\.js|src/server\\.ts)" 2>/dev/null || true)
    fi

    if [ "${#matches[@]}" -gt 0 ]; then
        printf '%s\n' "${matches[@]}"
    fi
}

is_vitrine_running() {
    if [ -f /etc/systemd/system/vitrine-rmm.service ] && command -v systemctl &> /dev/null; then
        if systemctl is-active --quiet vitrine-rmm.service 2>/dev/null; then
            return 0
        fi
    fi
    local running_pids
    running_pids="$(find_vitrine_pids || true)"
    [ -n "$running_pids" ]
}

VITRINE_STOPPED=0
stop_vitrine_processes() {
    if [ "$VITRINE_STOPPED" -eq 1 ]; then
        return 0
    fi
    if [ -f /etc/systemd/system/vitrine-rmm.service ] && command -v systemctl &> /dev/null; then
        if systemctl is-active --quiet vitrine-rmm.service 2>/dev/null; then
            echo "--> Stopping vitrine-rmm.service cleanly..."
            run_priv systemctl stop vitrine-rmm.service || true
        fi
    fi

    local pids=()
    while IFS= read -r p; do
        [ -n "$p" ] && pids+=("$p")
    done < <(find_vitrine_pids)

    if [ "${#pids[@]}" -gt 0 ]; then
        echo "--> Stopping active Vitrine RMM Node.js server process(es) (${pids[*]})..."
        local pid
        for pid in "${pids[@]}"; do
            kill -TERM "$pid" 2>/dev/null || run_priv kill -TERM "$pid" 2>/dev/null || true
        done
        local waited=0
        while [ "$waited" -lt 10 ]; do
            local still_alive=0
            for pid in "${pids[@]}"; do
                if kill -0 "$pid" 2>/dev/null || run_priv kill -0 "$pid" 2>/dev/null; then
                    still_alive=1
                    break
                fi
            done
            [ "$still_alive" -eq 0 ] && break
            sleep 0.5
            waited=$((waited + 1))
        done
        for pid in "${pids[@]}"; do
            if kill -0 "$pid" 2>/dev/null || run_priv kill -0 "$pid" 2>/dev/null; then
                echo "    [!] Process $pid did not exit after SIGTERM; sending SIGKILL..."
                kill -KILL "$pid" 2>/dev/null || run_priv kill -KILL "$pid" 2>/dev/null || true
            fi
        done
    fi
    VITRINE_STOPPED=1
}

run_node_as_db_owner() {
    local db_file="$RESOLVED_DATA_DIR/vitrine.db"
    local db_owner=""
    if path_check_priv -e "$db_file"; then
        if can_traverse_parent "$db_file"; then
            db_owner="$(stat -c '%U' "$db_file" 2>/dev/null || true)"
        else
            db_owner="$(run_priv stat -c '%U' "$db_file" 2>/dev/null || true)"
        fi
    elif path_check_priv -d "$RESOLVED_DATA_DIR"; then
        if can_traverse_parent "$RESOLVED_DATA_DIR"; then
            db_owner="$(stat -c '%U' "$RESOLVED_DATA_DIR" 2>/dev/null || true)"
        else
            db_owner="$(run_priv stat -c '%U' "$RESOLVED_DATA_DIR" 2>/dev/null || true)"
        fi
    fi

    # Export API credentials rather than placing secrets inside env KEY=VAL argv where possible
    export PATH="$PATH"
    export NODE_ENV="${NODE_ENV:-production}"
    export DATA_DIR="$RESOLVED_DATA_DIR"
    export BRANDING_DIR="$RESOLVED_BRANDING_DIR"
    export VITRINE_SERVER_ACTIVE="${VITRINE_SERVER_ACTIVE:-0}"
    export VITRINE_PORT="${VITRINE_PORT:-$RESOLVED_PORT}"
    [ -n "${VITRINE_API_TOKEN:-}" ] && export VITRINE_API_TOKEN
    [ -n "${VITRINE_ADMIN_TOKEN:-}" ] && export VITRINE_ADMIN_TOKEN
    [ -n "${VITRINE_API_KEY:-}" ] && export VITRINE_API_KEY
    [ -n "${VITRINE_LOCAL_URL:-}" ] && export VITRINE_LOCAL_URL

    if [ -n "$db_owner" ] && [ "$db_owner" != "UNKNOWN" ] && [ "$db_owner" != "$(id -un)" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            su -m -s /bin/sh "$db_owner" -c 'cd "$1" && shift && exec "$@"' _ "$PROJ_ROOT/backend" "$@"
        elif command -v sudo &> /dev/null; then
            sudo --preserve-env=PATH,NODE_ENV,DATA_DIR,BRANDING_DIR,VITRINE_SERVER_ACTIVE,VITRINE_PORT,VITRINE_API_TOKEN,VITRINE_ADMIN_TOKEN,VITRINE_API_KEY,VITRINE_LOCAL_URL -u "$db_owner" "$@"
        else
            run_priv "$@"
        fi
    else
        "$@"
    fi
}

# 0. Optional Vitrine-only endpoint agent cleanup (never touches MeshCentral MeshAgent)
#    Dispatches BEFORE stopping Vitrine processes so running control plane / WSS / checkin can push tasks to online agents!
DB_EXISTS=0
if path_check_priv -f "$RESOLVED_DATA_DIR/vitrine.db"; then
    DB_EXISTS=1
fi

if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ] && [ "$DB_EXISTS" -eq 1 ] && command -v node &> /dev/null; then
    echo "Optional: Remove the Vitrine agent/companion, tray, and scheduled tasks from connected endpoints?"
    echo "  (Note: Any neighboring MeshCentral 2 MeshAgent services, certs, and tunnels remain untouched.)"
    read -p "Push Vitrine agent removal to online endpoints before uninstalling? [y/N]: " -n 1 -r
    echo ""
    if [[ "${REPLY:-n}" =~ ^[Yy]$ ]]; then
        REMOVE_AGENTS=1
    fi
fi

if [ "$REMOVE_AGENTS" -eq 1 ] && [ "$DB_EXISTS" -eq 1 ] && [ -f "$PROJ_ROOT/backend/dist/db/index.js" ] && command -v node &> /dev/null; then
    NODE_BIN="$(command -v node)"
    SERVER_ACTIVE=0
    if is_vitrine_running; then
        SERVER_ACTIVE=1
    fi
    echo "--> Queuing/pushing Vitrine companion/agent cleanup while control plane status is active=${SERVER_ACTIVE}..."
    (
        cd "$PROJ_ROOT/backend" && \
        NODE_ENV="${NODE_ENV:-production}" \
        DATA_DIR="$RESOLVED_DATA_DIR" \
        BRANDING_DIR="$RESOLVED_BRANDING_DIR" \
        VITRINE_SERVER_ACTIVE="$SERVER_ACTIVE" \
        VITRINE_PORT="$RESOLVED_PORT" \
        run_node_as_db_owner "$NODE_BIN" --input-type=module -e '
          import crypto from "crypto";
          import { db, initDatabase, closeDatabase } from "./dist/db/index.js";
          const serverActive = process.env.VITRINE_SERVER_ACTIVE === "1";
          const localPort = Number(process.env.VITRINE_PORT || 8080) || 8080;
          const baseUrl = (process.env.VITRINE_LOCAL_URL || `http://127.0.0.1:${localPort}`).replace(/\/+$/, "");
          let transientSessionHash = null;
          let timeout = setTimeout(() => {
            console.error("    [!] Endpoint cleanup timed out.");
            try {
              if (transientSessionHash) db.prepare("DELETE FROM auth_sessions WHERE token_hash = ?").run(transientSessionHash);
            } catch {}
            try { closeDatabase(); } catch {}
            process.exit(0);
          }, 75000);
          timeout.unref();
          try {
            initDatabase();
            const cols = new Set((db.prepare("PRAGMA table_info(devices)").all() || []).map((c) => c.name));
            const lifecycleExpr = cols.has("lifecycle_state") ? "COALESCE(lifecycle_state, '\''active'\'') = '\''active'\''" : "1=1";
            const wsColExpr = cols.has("ws_connected") ? "COALESCE(ws_connected, 0) AS ws_connected" : "0 AS ws_connected";
            const devs = db.prepare(`SELECT id, hostname, status, mesh_node_id, agent_auth_token, ${wsColExpr} FROM devices WHERE ${lifecycleExpr}`).all();

            const apiCleanedIds = new Set();
            if (serverActive) {
              let apiUp = false;
              try {
                const hRes = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(2500) });
                apiUp = hRes.ok;
              } catch {}

              if (apiUp) {
                let bearerToken = (process.env.VITRINE_API_TOKEN || process.env.VITRINE_ADMIN_TOKEN || "").trim();
                if (!bearerToken) {
                  try {
                    const adminUser = db.prepare(
                      "SELECT id FROM users WHERE role IN ('\''msp_super_admin'\'', '\''super_admin'\'') AND COALESCE(active, 1) = 1 ORDER BY CASE WHEN COALESCE(totp_enabled, 0) = 0 OR totp_confirmed_at IS NOT NULL THEN 0 ELSE 1 END LIMIT 1"
                    ).get();
                    if (adminUser && adminUser.id) {
                      const rawTok = crypto.randomBytes(32).toString("base64url");
                      const tokHash = crypto.createHash("sha256").update(rawTok).digest("hex");
                      const expIso = new Date(Date.now() + 120_000).toISOString();
                      db.prepare(
                        "INSERT INTO auth_sessions (token_hash, user_id, expires_at, mfa_verified_until, ip_address, user_agent) VALUES (?, ?, ?, ?, '\''127.0.0.1'\'', '\''vitrine-uninstall'\'')"
                      ).run(tokHash, adminUser.id, expIso, expIso);
                      transientSessionHash = tokHash;
                      bearerToken = rawTok;
                    }
                  } catch {}
                }

                if (bearerToken) {
                  try {
                    const clnRes = await fetch(`${baseUrl}/api/system/cleanup-vitrine-companions`, {
                      method: "POST",
                      headers: {
                        "Content-Type": "application/json",
                        "Authorization": `Bearer ${bearerToken}`
                      },
                      body: JSON.stringify({ removeLapsAccount: false }),
                      signal: AbortSignal.timeout(15000)
                    });
                    if (clnRes.ok) {
                      const clnJson = await clnRes.json();
                      if (Array.isArray(clnJson && clnJson.results)) {
                        for (const r of clnJson.results) {
                          if (r && r.deviceId && (r.live || r.status === "cleaned")) {
                            apiCleanedIds.add(r.deviceId);
                          }
                        }
                      }
                      if (apiCleanedIds.size > 0) {
                        console.log(`    [OK] Live API cleaned Vitrine companion on ${apiCleanedIds.size} MeshCentral-managed endpoint(s) (MeshAgent preserved).`);
                      }
                    }
                  } catch {}
                }
              }
            }

            const insertStmt = db.prepare(
              "INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status) VALUES (?, ?, '\''self_uninstall'\'', '\''{\"preserveMeshAgent\":true}'\'', '\''queued'\'')"
            );
            const queuedOnlineIds = [];
            const taskByDeviceId = new Map();
            let queuedTotal = 0;
            for (const d of devs) {
              if (apiCleanedIds.has(d.id)) continue;
              if (d.agent_auth_token) {
                try {
                  const taskId = "utask-" + crypto.randomUUID().slice(0, 8);
                  insertStmt.run(taskId, d.id);
                  taskByDeviceId.set(d.id, taskId);
                  queuedTotal++;
                  if (d.status === "online" || d.status === "isolated" || d.ws_connected === 1) {
                    queuedOnlineIds.push(taskId);
                  }
                } catch (insertErr) {
                  console.error(`    [!] Failed to queue self_uninstall for device ${d.hostname || d.id}:`, insertErr?.message || insertErr);
                }
              }
            }
            console.log(`    Queued self_uninstall task(s) for ${queuedTotal} native WSS endpoint(s) (${queuedOnlineIds.length} online, preserveMeshAgent=true).`);

            try {
              const { meshBridge } = await import("./dist/services/meshcentral/index.js");
              const meshDevs = devs.filter((d) => d.mesh_node_id && !apiCleanedIds.has(d.id) && (d.status === "online" || d.status === "isolated"));
              if (meshDevs.length > 0) {
                if (await meshBridge.reconnectAndWait(4500)) {
                  let cleaned = 0;
                  const markDoneStmt = db.prepare("UPDATE agent_tasks SET status = '\''completed'\'', completed_at = CURRENT_TIMESTAMP WHERE id = ?");
                  for (const md of meshDevs) {
                    const res = await meshBridge.removeVitrineCompanionOnlyOverMesh(md.id);
                    if (res.live) {
                      cleaned++;
                      const qTid = taskByDeviceId.get(md.id);
                      if (qTid) {
                        try { markDoneStmt.run(qTid); } catch {}
                      }
                      console.log("    [OK] Cleaned Vitrine companion over MS2 on " + md.hostname);
                    }
                  }
                  console.log(`    MeshCentral companion cleanup completed (${cleaned}/${meshDevs.length} endpoint(s)).`);
                } else {
                  console.error("    [!] MeshCentral bridge unavailable; skipping live MS2 companion removal.");
                }
              }
            } catch (meshErr) {
              console.error("    [!] MeshCentral companion cleanup error:", meshErr?.message || meshErr);
            }

            if (serverActive && queuedOnlineIds.length > 0) {
              let maxIvSec = 30;
              try {
                const polRow = db.prepare("SELECT COALESCE(MAX(telemetry_interval_sec), 30) AS max_iv FROM policies").get();
                if (polRow && Number(polRow.max_iv) > 0) maxIvSec = Number(polRow.max_iv);
              } catch {}
              const waitBudgetMs = Math.min(65000, Math.max(35000, (maxIvSec + 5) * 1000));
              const placeholders = queuedOnlineIds.map(() => "?").join(",");
              const checkStmt = db.prepare(
                `SELECT COUNT(*) AS remaining FROM agent_tasks WHERE id IN (${placeholders}) AND status = '\''queued'\''`
              );
              const preRow = checkStmt.get(...queuedOnlineIds);
              if (preRow && preRow.remaining > 0) {
                console.log(`    Waiting up to ${Math.round(waitBudgetMs / 1000)}s for running Vitrine server/WSS check-ins to dispatch ${preRow.remaining} queued self_uninstall task(s)...`);
                const deadline = Date.now() + waitBudgetMs;
                while (Date.now() < deadline) {
                  const row = checkStmt.get(...queuedOnlineIds);
                  if (!row || row.remaining === 0) break;
                  await new Promise((r) => setTimeout(r, 500));
                }
              }
              const afterRow = checkStmt.get(...queuedOnlineIds);
              const dispatched = queuedOnlineIds.length - (afterRow?.remaining || 0);
              console.log(`    Dispatched ${dispatched}/${queuedOnlineIds.length} online self_uninstall task(s) before server shutdown.`);
            }
          } catch (err) {
            console.error("    [!] Endpoint cleanup failed:", err?.message || err);
          } finally {
            clearTimeout(timeout);
            try {
              if (transientSessionHash) db.prepare("DELETE FROM auth_sessions WHERE token_hash = ?").run(transientSessionHash);
            } catch {}
            try { await closeDatabase(); } catch {}
          }
          process.exit(0);
        '
    ) || echo "    [!] Warning: Endpoint cleanup script exited non-zero." >&2
fi

# 1. Stop Vitrine RMM processes cleanly (leaves SQLite WAL quiescent before export/removal)
stop_vitrine_processes

# 2. Optional pre-uninstall backup export BEFORE deleting service unit or build files
HAS_EXPORT_SOURCES=0
for check_p in "$RESOLVED_DATA_DIR" "$RESOLVED_BRANDING_DIR" "$RESOLVED_ENV_FILE"; do
    if path_check_priv -e "$check_p"; then
        HAS_EXPORT_SOURCES=1
        break
    fi
done

if [ "$HAS_EXPORT_SOURCES" -eq 1 ]; then
    if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ] && [ "$EXPORT_BACKUP" -eq 0 ]; then
        read -p "Export a restricted (0600) UNENCRYPTED pre-uninstall backup archive (.tar.gz) before removing Vitrine? [y/N]: " -n 1 -r
        echo ""
        [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && EXPORT_BACKUP=1
    fi

    if [ "$EXPORT_BACKUP" -eq 1 ]; then
        if [ -n "$EXPORT_BACKUP_PATH" ]; then
            if path_check_priv -L "$EXPORT_BACKUP_PATH"; then
                echo "Error: Refusing symlink path for --export-backup: $EXPORT_BACKUP_PATH" >&2
                exit 1
            fi
            validate_safe_target_path "$EXPORT_BACKUP_PATH" "EXPORT_BACKUP_PATH" || exit 1
            CANON_BAK="$(canonicalize_path "$EXPORT_BACKUP_PATH" || true)"
            CANON_DATA="$(canonicalize_path "$RESOLVED_DATA_DIR" || true)"
            if [ -n "$CANON_BAK" ] && [ -n "$CANON_DATA" ] && { [ "$CANON_BAK" = "$CANON_DATA" ] || [[ "$CANON_BAK" == "$CANON_DATA/"* ]]; }; then
                echo "Error: --export-backup path cannot be inside DATA_DIR ($RESOLVED_DATA_DIR)." >&2
                exit 1
            fi
            FINAL_BAK="$EXPORT_BACKUP_PATH"
        elif [ "${TARGET_HOME%/}" = "/tmp" ]; then
            FINAL_BAK="$(mktemp --suffix=.tar.gz "/tmp/vitrine-rmm-final-backup-$(date +%Y%m%d-%H%M%S)-XXXXXX" 2>/dev/null || mktemp "/tmp/vitrine-rmm-final-backup-XXXXXX")"
        else
            FINAL_BAK="${TARGET_HOME%/}/vitrine-rmm-final-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
        fi

        TAR_ARGS=()
        NEED_PRIV_TAR=0
        if path_check_priv -d "$RESOLVED_DATA_DIR"; then
            TAR_ARGS+=(-C "$(dirname -- "$RESOLVED_DATA_DIR")" "$(basename -- "$RESOLVED_DATA_DIR")")
            path_needs_priv_read "$RESOLVED_DATA_DIR" && NEED_PRIV_TAR=1
        fi
        if path_check_priv -d "$RESOLVED_BRANDING_DIR"; then
            TAR_ARGS+=(-C "$(dirname -- "$RESOLVED_BRANDING_DIR")" "$(basename -- "$RESOLVED_BRANDING_DIR")")
            path_needs_priv_read "$RESOLVED_BRANDING_DIR" && NEED_PRIV_TAR=1
        fi
        if path_check_priv -f "$RESOLVED_ENV_FILE"; then
            TAR_ARGS+=(-C "$(dirname -- "$RESOLVED_ENV_FILE")" "$(basename -- "$RESOLVED_ENV_FILE")")
            path_needs_priv_read "$RESOLVED_ENV_FILE" && NEED_PRIV_TAR=1
        fi

        if [ "${#TAR_ARGS[@]}" -gt 0 ]; then
            BAK_PARENT="$(dirname -- "$FINAL_BAK")"
            if [ "$NEED_PRIV_TAR" -eq 0 ] && is_nearest_ancestor_writable "$BAK_PARENT"; then
                mkdir -p "$BAK_PARENT"
                (umask 077 && tar -czf "$FINAL_BAK" "${TAR_ARGS[@]}")
                chmod 600 "$FINAL_BAK"
            else
                NEED_PRIV_TAR=1
                run_priv mkdir -p "$BAK_PARENT"
                run_priv bash -c 'umask 077 && tar -czf "$1" "${@:2}" && chmod 600 "$1"' _ "$FINAL_BAK" "${TAR_ARGS[@]}"
            fi
            if { [ "$(id -u)" -eq 0 ] || [ "$NEED_PRIV_TAR" -eq 1 ]; } && [ "$TARGET_USER" != "root" ]; then
                if [ "$(id -u)" -eq 0 ]; then
                    chown "$TARGET_USER:$TARGET_GROUP" "$FINAL_BAK" || true
                else
                    run_priv chown "$TARGET_USER:$TARGET_GROUP" "$FINAL_BAK" || true
                fi
            fi
            echo "--> Saved restricted (0600) final backup archive to: $FINAL_BAK"
            echo "    [SECURITY NOTICE] This .tar.gz archive is UNENCRYPTED and includes vitrine.db and .vault-key.json."
            echo "                      Move to encrypted offline storage or shred after migration."
        fi
    fi
fi

# 3. Remove ONLY vitrine-rmm.service and vitrine-setup-code (never touch neighboring MeshCentral services)
if [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    echo "--> Removing vitrine-rmm.service systemd unit..."
    run_priv systemctl disable vitrine-rmm.service || true
    run_priv rm -f -- /etc/systemd/system/vitrine-rmm.service
    run_priv systemctl daemon-reload
    echo "--> vitrine-rmm systemd service removed."
fi

if [ -e /usr/local/bin/vitrine-setup-code ] || [ -L /usr/local/bin/vitrine-setup-code ]; then
    echo "--> Removing /usr/local/bin/vitrine-setup-code helper..."
    if [ -w /usr/local/bin ]; then
        rm -f -- /usr/local/bin/vitrine-setup-code
    else
        run_priv rm -f -- /usr/local/bin/vitrine-setup-code
    fi
fi

if [ -n "$LOCAL_MS2_SERVICE" ]; then
    echo "--> Verified: Neighboring ${LOCAL_MS2_SERVICE} remains intact and untouched."
elif command -v systemctl &> /dev/null; then
    UNIT_FILES="$(systemctl list-unit-files --no-pager 2>/dev/null || true)"
    if [[ "$UNIT_FILES" == *"meshcentral"* ]]; then
        echo "--> Verified: Neighboring MeshCentral service(s) remain intact and untouched."
    fi
fi

# 4. Clean Vitrine build artifacts, dist bundles, and workspace node_modules
echo "--> Cleaning Vitrine build artifacts and dependencies..."
safe_rm_path "$PROJ_ROOT/frontend/dist"
safe_rm_path "$PROJ_ROOT/backend/dist"
safe_rm_path "$PROJ_ROOT/node_modules"
safe_rm_path "$PROJ_ROOT/backend/node_modules"
safe_rm_path "$PROJ_ROOT/frontend/node_modules"

# 5. Granular data retention selection & execution
if [ "$HAS_EXPORT_SOURCES" -eq 1 ]; then
    if [ -z "$RETENTION_MODE" ]; then
        if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
            echo ""
            echo "Select Vitrine RMM data retention mode:"
            echo "  [1] Keep ALL local data & configuration (data/, branding/, .env)"
            echo "  [2] Choose individually what to retain (DB, Vault Key, Backups, Recordings, Packages/Cache, Branding, .env)"
            echo "  [3] Purge ALL Vitrine local data, vault key, backups, recordings, branding uploads, and .env"
            if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
                echo "      (Note: Neighboring MeshCentral 2 data will NEVER be modified.)"
            fi
            read -p "Choice [1/2/3] (default 1): " -n 1 -r
            echo ""
            case "${REPLY:-1}" in
                2) RETENTION_MODE="selective" ;;
                3)
                    read -p "Confirm FULL PURGE of all Vitrine databases, keys, recordings & backups? [y/N]: " -n 1 -r
                    echo ""
                    if [[ "${REPLY:-n}" =~ ^[Yy]$ ]]; then
                        RETENTION_MODE="purge_all"
                    else
                        echo "--> Purge cancelled; keeping all data."
                        RETENTION_MODE="keep_all"
                    fi
                    ;;
                *) RETENTION_MODE="keep_all" ;;
            esac

            if [ "$RETENTION_MODE" = "keep_all" ]; then
                KEEP_DB=1
                KEEP_VAULT=1
                KEEP_BACKUPS=1
                KEEP_RECORDINGS=1
                KEEP_PACKAGES=1
                KEEP_BRANDING=1
                KEEP_ENV=1
            elif [ "$RETENTION_MODE" = "selective" ]; then
                echo ""
                read -p "  Keep SQLite database (vitrine.db*)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_DB=1
                read -p "  Keep master vault key (.vault-key.json)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_VAULT=1
                read -p "  Keep encrypted backup archives (data/backups/)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_BACKUPS=1
                read -p "  Keep WebM session recordings (data/recordings/)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_RECORDINGS=1
                read -p "  Keep uploaded packages, signed agents & macOS cache? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_PACKAGES=1
                read -p "  Keep custom branding uploads (branding/)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_BRANDING=1
                if path_check_priv -f "$RESOLVED_ENV_FILE"; then
                    read -p "  Keep .env configuration overrides? [y/N]: " -n 1 -r; echo ""
                    [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_ENV=1
                fi
            fi
        else
            RETENTION_MODE="keep_all"
            KEEP_DB=1
            KEEP_VAULT=1
            KEEP_BACKUPS=1
            KEEP_RECORDINGS=1
            KEEP_PACKAGES=1
            KEEP_BRANDING=1
            KEEP_ENV=1
        fi
    fi

    if [ "$RETENTION_MODE" = "keep_all" ]; then
        echo "--> Keeping all local data ($RESOLVED_DATA_DIR), branding, and .env configuration."
    elif [ "$RETENTION_MODE" = "purge_all" ]; then
        echo "--> Purging ALL Vitrine data, vault key, recordings, backups, caches, branding uploads, and .env..."
        safe_rm_path "$RESOLVED_DATA_DIR"
        safe_rm_path "$RESOLVED_ENV_FILE"
        cleanup_branding_dir
        echo "--> Full Vitrine data purge complete."
    elif [ "$RETENTION_MODE" = "selective" ]; then
        echo "--> Applying selective Vitrine data retention..."
        if path_check_priv -d "$RESOLVED_DATA_DIR"; then
            if [ "$KEEP_DB" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db"
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db-wal"
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db-shm"
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db-journal"
                safe_rm_path "$RESOLVED_DATA_DIR/tmp"
                safe_rm_path "$RESOLVED_DATA_DIR/install-meta.json"
            else
                echo "    [KEEP] SQLite database retained."
                if [ "$KEEP_VAULT" -eq 0 ]; then
                    echo "    [!] Note: .vault-key.json was not retained; decrypting DB secrets requires .vault-key.json or VITRINE_MASTER_KEY."
                fi
            fi

            if [ "$KEEP_VAULT" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR/.vault-key.json"
                safe_rm_path "$RESOLVED_DATA_DIR/agent-update-signing.key"
            else
                echo "    [KEEP] Master vault key (.vault-key.json) and Ed25519 agent update signing key retained."
            fi

            if [ "$KEEP_BACKUPS" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR/backups"
            else
                echo "    [KEEP] Encrypted backup archives retained in $RESOLVED_DATA_DIR/backups."
            fi

            if [ "$KEEP_RECORDINGS" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR/recordings"
            else
                echo "    [KEEP] Session recordings retained in $RESOLVED_DATA_DIR/recordings."
            fi

            if [ "$KEEP_PACKAGES" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR/packages"
                safe_rm_path "$RESOLVED_DATA_DIR/signed-agents"
                safe_rm_path "$RESOLVED_DATA_DIR/signed-agent-templates"
                safe_rm_path "$RESOLVED_DATA_DIR/signing-staging"
                safe_rm_path "$RESOLVED_DATA_DIR/agent-slots"
                safe_rm_path "$RESOLVED_DATA_DIR/file-staging"
                safe_rm_path "$RESOLVED_DATA_DIR/macos-cache"
                safe_rm_path "$RESOLVED_DATA_DIR/setup-code"
                for wd_file in "$RESOLVED_DATA_DIR"/*watchdog*; do
                    [ -e "$wd_file" ] || [ -L "$wd_file" ] || continue
                    safe_rm_path "$wd_file"
                done
            else
                echo "    [KEEP] Packages, signed agents & macOS cache retained."
            fi

            # Remove data/ itself only if nothing inside it was retained
            if [ "$KEEP_DB" -eq 0 ] && [ "$KEEP_VAULT" -eq 0 ] && [ "$KEEP_BACKUPS" -eq 0 ] && [ "$KEEP_RECORDINGS" -eq 0 ] && [ "$KEEP_PACKAGES" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR"
            fi
        fi

        if [ "$KEEP_BRANDING" -eq 0 ] && path_check_priv -d "$RESOLVED_BRANDING_DIR"; then
            cleanup_branding_dir
        elif [ "$KEEP_BRANDING" -eq 1 ]; then
            echo "    [KEEP] Branding assets retained in $RESOLVED_BRANDING_DIR."
        fi

        if [ "$KEEP_ENV" -eq 0 ]; then
            safe_rm_path "$RESOLVED_ENV_FILE"
        elif path_check_priv -f "$RESOLVED_ENV_FILE"; then
            echo "    [KEEP] Environment file retained at $RESOLVED_ENV_FILE."
        fi
    fi
fi

if path_check_priv -d "$PROJ_ROOT/dev-meshcentral" && [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
    read -p "Detected local dev-meshcentral/ directory inside $PROJ_ROOT. Delete dev-meshcentral/? [y/N]: " -n 1 -r
    echo ""
    if [[ "${REPLY:-n}" =~ ^[Yy]$ ]]; then
        safe_rm_path "$PROJ_ROOT/dev-meshcentral"
        echo "--> Removed $PROJ_ROOT/dev-meshcentral."
    else
        echo "--> Keeping $PROJ_ROOT/dev-meshcentral."
    fi
fi

# 6. Optional full installation directory removal (blocked whenever any retained artifact remains inside $PROJ_ROOT)
ANY_KEPT_IN_PROJ=0
if path_check_priv -d "$RESOLVED_DATA_DIR" && is_inside_proj "$RESOLVED_DATA_DIR"; then
    ANY_KEPT_IN_PROJ=1
fi
if path_check_priv -f "$RESOLVED_ENV_FILE" && is_inside_proj "$RESOLVED_ENV_FILE"; then
    ANY_KEPT_IN_PROJ=1
fi
if [ "$KEEP_BRANDING" -eq 1 ] && path_check_priv -d "$RESOLVED_BRANDING_DIR" && is_inside_proj "$RESOLVED_BRANDING_DIR"; then
    ANY_KEPT_IN_PROJ=1
fi
if path_check_priv -d "$PROJ_ROOT/dev-meshcentral"; then
    ANY_KEPT_IN_PROJ=1
fi

CANON_ROOT=""
SAFE_TO_REMOVE_DIR=0

if [ "$ANY_KEPT_IN_PROJ" -eq 0 ]; then
    CANON_ROOT="$(cd "$PROJ_ROOT" 2>/dev/null && pwd -P || true)"
    SAFE_TO_REMOVE_DIR=1

    if ! validate_safe_target_path "$CANON_ROOT" "installation directory"; then
        SAFE_TO_REMOVE_DIR=0
    fi
    if [ -n "$LOCAL_MS2_DIR" ]; then
        if [ "$CANON_ROOT" = "$LOCAL_MS2_DIR" ] || [[ "$CANON_ROOT" == "$LOCAL_MS2_DIR/"* ]] || [[ "$LOCAL_MS2_DIR" == "$CANON_ROOT/"* ]]; then
            SAFE_TO_REMOVE_DIR=0
        fi
    fi
    if [ ! -f "$CANON_ROOT/uninstall.sh" ] || [ ! -f "$CANON_ROOT/package.json" ] || [ ! -d "$CANON_ROOT/backend" ] || [ ! -d "$CANON_ROOT/frontend" ]; then
        SAFE_TO_REMOVE_DIR=0
    elif ! grep -q '"name":[[:space:]]*"vitrine-rmm"' "$CANON_ROOT/package.json" 2>/dev/null; then
        SAFE_TO_REMOVE_DIR=0
    fi

    if [ "$SAFE_TO_REMOVE_DIR" -eq 1 ] && [ "$REMOVE_DIR" -eq 0 ] && [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
        echo ""
        read -p "Completely remove the Vitrine RMM installation folder ($CANON_ROOT)? [y/N]: " -n 1 -r
        echo ""
        [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && REMOVE_DIR=1
    fi
elif [ "$REMOVE_DIR" -eq 1 ]; then
    echo "--> Skipping --remove-dir because retained data, branding, .env, or dev-meshcentral/ remains inside $CANON_PROJ."
fi

{
    if [ "$REMOVE_DIR" -eq 1 ] && [ "$SAFE_TO_REMOVE_DIR" -eq 1 ] && [ -n "$CANON_ROOT" ]; then
        cd /
        echo "--> Removing Vitrine RMM installation folder ($CANON_ROOT)..."
        safe_rm_path "$CANON_ROOT"
        echo "--> Completely removed $CANON_ROOT."
        echo ""
        echo "=========================================================="
        echo "Vitrine RMM has been cleanly uninstalled."
        if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
            echo "All local MeshCentral 2 services and files remain intact."
        fi
        echo "Note: If your terminal was inside that folder, run 'cd ~' to refresh your working directory."
        echo "=========================================================="
    else
        echo ""
        echo "=========================================================="
        echo "Vitrine RMM has been cleanly uninstalled."
        if [ "$ANY_KEPT_IN_PROJ" -eq 1 ]; then
            echo "Retained local artifacts remain intact for future reinstall/upgrade."
        fi
        if [ "$LOCAL_MS2_FOUND" -eq 1 ]; then
            echo "All local MeshCentral 2 services and files remain intact."
        fi
        echo "=========================================================="
    fi
    exit 0
}
