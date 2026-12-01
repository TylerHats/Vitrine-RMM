#!/usr/bin/env bash

# Exit immediately on command failure or unset variable errors
set -euo pipefail

PROJ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJ_ROOT"

RESOLVED_DATA_DIR="${DATA_DIR:-$PROJ_ROOT/data}"
RESOLVED_BRANDING_DIR="${BRANDING_DIR:-$PROJ_ROOT/branding}"
RESOLVED_ENV_FILE="${ENV_FILE:-$PROJ_ROOT/.env}"

NON_INTERACTIVE=0
EXPORT_BACKUP=0
EXPORT_BACKUP_PATH=""
REMOVE_AGENTS=0
REMOVE_DIR=0

RETENTION_MODE=""
KEEP_DB=0
KEEP_BACKUPS=0
KEEP_RECORDINGS=0
KEEP_PACKAGES=0
KEEP_BRANDING=0
KEEP_ENV=0

usage() {
    cat <<'EOF'
Vitrine RMM Uninstallation Script (v3.1.0)

Usage:
  ./uninstall.sh [OPTIONS]

Data Retention Options:
  --keep-all-data        Retain all local data/, branding/, and .env files
  --purge-all-data       Delete ALL Vitrine data, recordings, backups, branding uploads, and .env
  --keep-db              Retain SQLite database (vitrine.db*) and .vault-key.json
  --keep-backups         Retain encrypted backup archives (data/backups/)
  --keep-recordings      Retain WebM session recordings (data/recordings/)
  --keep-packages        Retain packages, signed agents, staging & macOS cache
  --keep-branding        Retain custom branding uploads (branding/)
  --keep-env             Retain .env configuration overrides

Execution Options:
  --export-backup [FILE] Export a restricted (0600) .tar.gz pre-uninstall snapshot
  --remove-agents        Queue/push Vitrine companion cleanup to connected endpoints
  --remove-dir           Delete the installation directory (only when no data is kept inside it)
  --non-interactive      Run without interactive prompts using explicit flags (default: keep all data)
  -h, --help             Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --non-interactive) NON_INTERACTIVE=1 ;;
        --keep-all-data) RETENTION_MODE="keep_all" ;;
        --purge-all-data) RETENTION_MODE="purge_all" ;;
        --keep-db) KEEP_DB=1; [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective" ;;
        --keep-backups) KEEP_BACKUPS=1; [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective" ;;
        --keep-recordings) KEEP_RECORDINGS=1; [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective" ;;
        --keep-packages) KEEP_PACKAGES=1; [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective" ;;
        --keep-branding) KEEP_BRANDING=1; [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective" ;;
        --keep-env) KEEP_ENV=1; [ -z "$RETENTION_MODE" ] && RETENTION_MODE="selective" ;;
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

if [ "$NON_INTERACTIVE" -eq 1 ] && [ -z "$RETENTION_MODE" ]; then
    RETENTION_MODE="keep_all"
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
    else
        sudo "$@"
    fi
}

safe_rm_path() {
    local target="$1"
    [ -n "$target" ] || return 0
    if [ -e "$target" ] || [ -L "$target" ]; then
        rm -rf "$target" 2>/dev/null || run_priv rm -rf "$target" || true
    fi
}

find_vitrine_pids() {
    local canon_proj pid_dir pid cmd cwd
    canon_proj="$(cd "$PROJ_ROOT" 2>/dev/null && pwd -P || printf '%s' "$PROJ_ROOT")"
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
            if [[ "$cmd" == *"$canon_proj/backend/dist/server.js"* ]] || [[ "$cmd" == *"$canon_proj/backend/src/server.ts"* ]]; then
                matches+=("$pid")
                continue
            fi
            if [[ "$cmd" == *"dist/server.js"* ]] || [[ "$cmd" == *"src/server.ts"* ]]; then
                cwd="$(readlink -f "$pid_dir/cwd" 2>/dev/null || true)"
                if [ "$cwd" = "$canon_proj" ] || [[ "$cwd" == "$canon_proj/"* ]]; then
                    matches+=("$pid")
                fi
            fi
        done
    elif command -v pgrep &> /dev/null; then
        local escaped_root
        escaped_root="$(printf '%s' "$canon_proj" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
        while IFS= read -r pid; do
            [ -n "$pid" ] && matches+=("$pid")
        done < <(pgrep -f "${escaped_root}/backend/(dist/server\\.js|src/server\\.ts)" 2>/dev/null || true)
    fi

    if [ "${#matches[@]}" -gt 0 ]; then
        printf '%s\n' "${matches[@]}"
    fi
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

# 0. Optional Vitrine-only endpoint agent cleanup (never touches MeshCentral MeshAgent)
if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ] && [ -f "$RESOLVED_DATA_DIR/vitrine.db" ] && command -v node &> /dev/null; then
    echo "Optional: Remove the Vitrine agent/companion, tray, and scheduled tasks from connected endpoints?"
    echo "  (Note: Any neighboring MeshCentral 2 MeshAgent services, certs, and tunnels remain untouched.)"
    read -p "Push Vitrine agent removal to online endpoints before uninstalling? [y/N]: " -n 1 -r
    echo ""
    if [[ "${REPLY:-n}" =~ ^[Yy]$ ]]; then
        REMOVE_AGENTS=1
    fi
fi

if [ "$REMOVE_AGENTS" -eq 1 ] && [ -f "$RESOLVED_DATA_DIR/vitrine.db" ] && [ -f "$PROJ_ROOT/backend/dist/db/index.js" ] && command -v node &> /dev/null; then
    stop_vitrine_processes
    echo "--> Checking native WSS / MeshCentral bridge for Vitrine companion/agent cleanup..."
    (
        cd "$PROJ_ROOT/backend" && \
        NODE_ENV="${NODE_ENV:-production}" \
        DATA_DIR="$RESOLVED_DATA_DIR" \
        BRANDING_DIR="$RESOLVED_BRANDING_DIR" \
        node --input-type=module -e '
          import crypto from "crypto";
          import { db, initDatabase, closeDatabase } from "./dist/db/index.js";
          let timeout = setTimeout(() => { console.error("    Endpoint cleanup timed out."); try { closeDatabase(); } catch {} process.exit(0); }, 45000);
          timeout.unref();
          try {
            try { initDatabase(); } catch {}
            const cols = new Set((db.prepare("PRAGMA table_info(devices)").all() || []).map((c) => c.name));
            const lifecycleExpr = cols.has("lifecycle_state") ? "COALESCE(lifecycle_state, '\''active'\'') = '\''active'\''" : "1=1";
            const devs = db.prepare(`SELECT id, hostname, status, mesh_node_id, agent_auth_token FROM devices WHERE ${lifecycleExpr}`).all();
            let queued = 0;
            for (const d of devs) {
              if (d.agent_auth_token) {
                try {
                  db.prepare("INSERT INTO agent_tasks (id, device_id, type, payload_json, status) VALUES (?, ?, '\''self_uninstall'\'', '\''{}'\'', '\''pending'\'')")
                    .run("utask-" + crypto.randomUUID().slice(0, 8), d.id);
                  queued++;
                } catch {}
              }
            }
            console.log("    Queued self_uninstall task(s) for " + queued + " native WSS endpoint(s).");
            try {
              const { meshBridge } = await import("./dist/services/meshcentral/index.js");
              const meshDevs = devs.filter((d) => d.mesh_node_id && (d.status === "online" || d.status === "isolated"));
              if (meshDevs.length > 0 && await meshBridge.reconnectAndWait(4500)) {
                let cleaned = 0;
                for (const md of meshDevs) {
                  const res = await meshBridge.removeVitrineCompanionOnlyOverMesh(md.id);
                  if (res.live) { cleaned++; console.log("    [OK] Cleaned Vitrine companion over MS2 on " + md.hostname); }
                }
                console.log("    MeshCentral companion cleanup completed (" + cleaned + " endpoint(s)).");
              }
            } catch {}
          } catch (err) {
            console.error("    Endpoint cleanup skipped:", err?.message || err);
          } finally {
            clearTimeout(timeout);
            try { await closeDatabase(); } catch {}
          }
          process.exit(0);
        '
    ) || true
fi

# 1. Stop and remove ONLY vitrine-rmm.service (never touch neighboring MeshCentral services)
stop_vitrine_processes

if [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    echo "--> Removing vitrine-rmm.service systemd unit..."
    run_priv systemctl disable vitrine-rmm.service || true
    run_priv rm -f /etc/systemd/system/vitrine-rmm.service
    run_priv systemctl daemon-reload
    echo "--> vitrine-rmm systemd service removed."
fi

if [ -n "$LOCAL_MS2_SERVICE" ]; then
    echo "--> Verified: Neighboring ${LOCAL_MS2_SERVICE} remains intact and untouched."
elif command -v systemctl &> /dev/null; then
    UNIT_FILES="$(systemctl list-unit-files --no-pager 2>/dev/null || true)"
    if [[ "$UNIT_FILES" == *"meshcentral"* ]]; then
        echo "--> Verified: Neighboring MeshCentral service(s) remain intact and untouched."
    fi
fi

# 2. Clean Vitrine build artifacts, dist bundles, and workspace node_modules
echo "--> Cleaning Vitrine build artifacts and dependencies..."
safe_rm_path "$PROJ_ROOT/frontend/dist"
safe_rm_path "$PROJ_ROOT/backend/dist"
safe_rm_path "$PROJ_ROOT/node_modules"
safe_rm_path "$PROJ_ROOT/backend/node_modules"
safe_rm_path "$PROJ_ROOT/frontend/node_modules"

TARGET_USER="${SUDO_USER:-$(id -un)}"
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || id -gn)"
TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || true)"
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
    TARGET_HOME="${HOME:-/tmp}"
fi
if [ "$(id -u)" -ne 0 ] && [ ! -w "$TARGET_HOME" ]; then
    TARGET_HOME="${HOME:-/tmp}"
fi
if [ ! -d "$TARGET_HOME" ] || ( [ "$(id -u)" -ne 0 ] && [ ! -w "$TARGET_HOME" ] ); then
    TARGET_HOME="/tmp"
fi

# 3. Optional pre-uninstall backup export & granular data retention selection
if [ -d "$RESOLVED_DATA_DIR" ] || [ -d "$RESOLVED_BRANDING_DIR" ] || [ -f "$RESOLVED_ENV_FILE" ]; then
    if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ] && [ "$EXPORT_BACKUP" -eq 0 ]; then
        read -p "Export a restricted pre-uninstall backup archive (.tar.gz) before deciding on data removal? [y/N]: " -n 1 -r
        echo ""
        [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && EXPORT_BACKUP=1
    fi

    if [ "$EXPORT_BACKUP" -eq 1 ]; then
        FINAL_BAK="${EXPORT_BACKUP_PATH:-${TARGET_HOME}/vitrine-rmm-final-backup-$(date +%Y%m%d-%H%M%S).tar.gz}"
        TAR_ARGS=()
        if [ -d "$RESOLVED_DATA_DIR" ]; then
            TAR_ARGS+=(-C "$(dirname "$RESOLVED_DATA_DIR")" "$(basename "$RESOLVED_DATA_DIR")")
        fi
        if [ -d "$RESOLVED_BRANDING_DIR" ]; then
            TAR_ARGS+=(-C "$(dirname "$RESOLVED_BRANDING_DIR")" "$(basename "$RESOLVED_BRANDING_DIR")")
        fi
        if [ -f "$RESOLVED_ENV_FILE" ]; then
            TAR_ARGS+=(-C "$(dirname "$RESOLVED_ENV_FILE")" "$(basename "$RESOLVED_ENV_FILE")")
        fi
        if [ "${#TAR_ARGS[@]}" -gt 0 ]; then
            mkdir -p "$(dirname "$FINAL_BAK")"
            (umask 077 && tar -czf "$FINAL_BAK" "${TAR_ARGS[@]}")
            chmod 600 "$FINAL_BAK"
            if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
                chown "$TARGET_USER:$TARGET_GROUP" "$FINAL_BAK" || true
            fi
            echo "--> Saved restricted (0600) final backup archive to: $FINAL_BAK"
            echo "    [SECURITY NOTICE] This .tar.gz archive is UNENCRYPTED and includes vitrine.db and .vault-key.json."
            echo "                      Move to encrypted offline storage or shred after migration."
        fi
    fi

    if [ -z "$RETENTION_MODE" ]; then
        if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
            echo ""
            echo "Select Vitrine RMM data retention mode:"
            echo "  [1] Keep ALL local data & configuration (data/, branding/, .env)"
            echo "  [2] Choose individually what to retain (DB/Vault, Backups, Recordings, Packages/Cache, Branding, .env)"
            echo "  [3] Purge ALL Vitrine local data, backups, recordings, branding uploads, and .env"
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

            if [ "$RETENTION_MODE" = "selective" ]; then
                echo ""
                read -p "  Keep SQLite database (vitrine.db*) & master vault key (.vault-key.json)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_DB=1
                read -p "  Keep encrypted backup archives (data/backups/)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_BACKUPS=1
                read -p "  Keep WebM session recordings (data/recordings/)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_RECORDINGS=1
                read -p "  Keep uploaded packages, signed agents & macOS cache? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_PACKAGES=1
                read -p "  Keep custom branding uploads (branding/)? [y/N]: " -n 1 -r; echo ""
                [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_BRANDING=1
                if [ -f "$RESOLVED_ENV_FILE" ]; then
                    read -p "  Keep .env configuration overrides? [y/N]: " -n 1 -r; echo ""
                    [[ "${REPLY:-n}" =~ ^[Yy]$ ]] && KEEP_ENV=1
                fi
            fi
        else
            RETENTION_MODE="keep_all"
        fi
    fi

    if [ "$RETENTION_MODE" = "keep_all" ]; then
        echo "--> Keeping all local data ($RESOLVED_DATA_DIR), branding, and .env configuration."
    elif [ "$RETENTION_MODE" = "purge_all" ]; then
        echo "--> Purging ALL Vitrine data, recordings, backups, caches, branding uploads, and .env..."
        safe_rm_path "$RESOLVED_DATA_DIR"
        safe_rm_path "$RESOLVED_ENV_FILE"
        if [ -d "$RESOLVED_BRANDING_DIR" ]; then
            if [ -d "$PROJ_ROOT/.git" ] && [ "$RESOLVED_BRANDING_DIR" = "$PROJ_ROOT/branding" ] && command -v git &> /dev/null; then
                git -C "$PROJ_ROOT" clean -fdX -- branding/ 2>/dev/null || true
                git -C "$PROJ_ROOT" clean -fd -- branding/ 2>/dev/null || true
                git -C "$PROJ_ROOT" checkout -- branding/ 2>/dev/null || true
            else
                safe_rm_path "$RESOLVED_BRANDING_DIR"
            fi
        fi
        echo "--> Full Vitrine data purge complete."
    elif [ "$RETENTION_MODE" = "selective" ]; then
        echo "--> Applying selective Vitrine data retention..."
        if [ -d "$RESOLVED_DATA_DIR" ]; then
            if [ "$KEEP_DB" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db"
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db-wal"
                safe_rm_path "$RESOLVED_DATA_DIR/vitrine.db-shm"
                safe_rm_path "$RESOLVED_DATA_DIR/.vault-key.json"
                safe_rm_path "$RESOLVED_DATA_DIR/install-meta.json"
            else
                echo "    [KEEP] Database & master vault key retained."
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
                safe_rm_path "$RESOLVED_DATA_DIR/signing-staging"
                safe_rm_path "$RESOLVED_DATA_DIR/macos-cache"
            else
                echo "    [KEEP] Packages, signed agents & macOS cache retained."
            fi

            # Remove data/ itself if nothing was retained
            if [ "$KEEP_DB" -eq 0 ] && [ "$KEEP_BACKUPS" -eq 0 ] && [ "$KEEP_RECORDINGS" -eq 0 ] && [ "$KEEP_PACKAGES" -eq 0 ]; then
                safe_rm_path "$RESOLVED_DATA_DIR"
            fi
        fi

        if [ "$KEEP_BRANDING" -eq 0 ] && [ -d "$RESOLVED_BRANDING_DIR" ]; then
            if [ -d "$PROJ_ROOT/.git" ] && [ "$RESOLVED_BRANDING_DIR" = "$PROJ_ROOT/branding" ] && command -v git &> /dev/null; then
                git -C "$PROJ_ROOT" clean -fdX -- branding/ 2>/dev/null || true
                git -C "$PROJ_ROOT" clean -fd -- branding/ 2>/dev/null || true
                git -C "$PROJ_ROOT" checkout -- branding/ 2>/dev/null || true
            else
                safe_rm_path "$RESOLVED_BRANDING_DIR"
            fi
        elif [ "$KEEP_BRANDING" -eq 1 ]; then
            echo "    [KEEP] Branding assets retained in $RESOLVED_BRANDING_DIR."
        fi

        if [ "$KEEP_ENV" -eq 0 ]; then
            safe_rm_path "$RESOLVED_ENV_FILE"
        elif [ -f "$RESOLVED_ENV_FILE" ]; then
            echo "    [KEEP] Environment file retained at $RESOLVED_ENV_FILE."
        fi
    fi
fi

if [ -d "$PROJ_ROOT/dev-meshcentral" ] && [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
    read -p "Detected local dev-meshcentral/ directory inside $PROJ_ROOT. Delete dev-meshcentral/? [y/N]: " -n 1 -r
    echo ""
    if [[ "${REPLY:-n}" =~ ^[Yy]$ ]]; then
        safe_rm_path "$PROJ_ROOT/dev-meshcentral"
        echo "--> Removed $PROJ_ROOT/dev-meshcentral."
    else
        echo "--> Keeping $PROJ_ROOT/dev-meshcentral."
    fi
fi

# 4. Optional full installation directory removal (blocked whenever any local data/ or .env remains inside $PROJ_ROOT)
ANY_KEPT_IN_PROJ=0
[ -d "$RESOLVED_DATA_DIR" ] && ANY_KEPT_IN_PROJ=1
[ "$KEEP_ENV" -eq 1 ] && [ -f "$RESOLVED_ENV_FILE" ] && ANY_KEPT_IN_PROJ=1
[ "$KEEP_BRANDING" -eq 1 ] && ANY_KEPT_IN_PROJ=1

CANON_ROOT=""
SAFE_TO_REMOVE_DIR=0

if [ "$ANY_KEPT_IN_PROJ" -eq 0 ]; then
    CANON_ROOT="$(cd "$PROJ_ROOT" 2>/dev/null && pwd -P || true)"
    SAFE_TO_REMOVE_DIR=1

    if [ -z "$CANON_ROOT" ] || [ "$CANON_ROOT" = "/" ]; then
        SAFE_TO_REMOVE_DIR=0
    fi
    if [ -n "${HOME:-}" ] && [ "$CANON_ROOT" = "${HOME%/}" ]; then
        SAFE_TO_REMOVE_DIR=0
    fi
    if [ -n "$TARGET_HOME" ] && [ "$CANON_ROOT" = "${TARGET_HOME%/}" ]; then
        SAFE_TO_REMOVE_DIR=0
    fi
    case "$CANON_ROOT" in
        /root|/home|/opt|/usr|/var|/etc|/tmp|/srv|/opt/meshcentral|/opt/meshcentral/*)
            SAFE_TO_REMOVE_DIR=0
            ;;
    esac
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
