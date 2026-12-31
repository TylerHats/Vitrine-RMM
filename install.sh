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
  HOST=<ip>                    Bind host IP (default: preserve existing/.env or 127.0.0.1)
  VITRINE_TRUST_PROXY=<bool>   Trust reverse proxy X-Forwarded-* headers (true or false, default: false)
  VITRINE_DISABLE_GIT_SELF_PULL=<bool>  Disable in-app git self-updates (true or false, default: true)
  VITRINE_SERVICE_USER=<user>  Dedicated locked system user for systemd (default: vitrine)
  VITRINE_AGENT_IMPL=<cpp|rust>  Native agent implementation to build (default: cpp; rust opt-in)
  NO_COLOR=1                   Plain output without colors (also automatic when not on a terminal)

After installing:
  sudo vitrine-setup-code show         Show the first-run setup code
  sudo vitrine-setup-code regenerate   Replace it with a new one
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

# ----------------------------------------------------------------------------
# Console UI helpers (colors turn off for NO_COLOR, TERM=dumb, or non-TTY output)
# ----------------------------------------------------------------------------
UI_COLOR=0
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
    UI_COLOR=1
fi
UI_UTF8=0
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *UTF-8*|*utf8*|*UTF8*|*utf-8*) UI_UTF8=1 ;;
esac

if [ "$UI_COLOR" -eq 1 ]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
    C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'
    C_ACCENT=$'\033[38;5;45m'; C_HL=$'\033[1;38;5;51m'
else
    C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; C_ACCENT=""; C_HL=""
fi
if [ "$UI_UTF8" -eq 1 ]; then
    G_OK="✓"; G_WARN="!"; G_ERR="✗"; G_STEP="›"; G_INFO="·"; G_RULE="─"
    G_TL="╭"; G_TR="╮"; G_BL="╰"; G_BR="╯"; G_V="│"; G_H="─"
else
    G_OK="ok"; G_WARN="!"; G_ERR="x"; G_STEP=">"; G_INFO="-"; G_RULE="-"
    G_TL="+"; G_TR="+"; G_BL="+"; G_BR="+"; G_V="|"; G_H="-"
fi

UI_SECTION_TOTAL=6
UI_SECTION_NUM=0

ui_repeat() {
    local ch="$1" n="$2" out=""
    while [ "$n" -gt 0 ]; do out="${out}${ch}"; n=$((n - 1)); done
    printf '%s' "$out"
}

ui_logo() {
    local version="$1"
    local -a art
    art=(
        "        ▒▒▒▒              ▒▒▒▒"
        "  ████   ▒▒▒▒     ████   ▒▒▒▒"
        "   ████   ▒▒▒▒   ████   ▒▒▒▒"
        "    ████   ▒▒▒▒ ████   ▒▒▒▒"
        "     ████   ▒▒▒████   ▒▒▒▒"
        "      ████   ▒████   ▒▒▒▒"
        "       ████  ████▒  ▒▒▒▒"
        "        ████████▒▒▒▒▒▒▒"
        "         ██████ ▒▒▒▒▒▒"
        "          ████   ▒▒▒▒"
    )
    if [ "$UI_UTF8" -eq 0 ]; then
        local idx
        for idx in "${!art[@]}"; do
            art[idx]="${art[idx]//█/#}"
            art[idx]="${art[idx]//▒/:}"
        done
    fi
    local -a shades=(51 51 45 45 39 33 63 99 135 141)
    local i=0 line
    echo ""
    for line in "${art[@]}"; do
        if [ "$UI_COLOR" -eq 1 ]; then
            printf '\033[38;5;%sm%s%s\n' "${shades[$i]}" "$line" "$C_RESET"
        else
            printf '%s\n' "$line"
        fi
        i=$((i + 1))
    done
    echo ""
    printf '  %sV I T R I N E   R M M%s   %sInstaller  v%s%s\n' "$C_HL" "$C_RESET" "$C_DIM" "$version" "$C_RESET"
    printf '  %sSelf-hosted remote monitoring and management%s\n' "$C_DIM" "$C_RESET"
}

ui_section() {
    UI_SECTION_NUM=$((UI_SECTION_NUM + 1))
    local title="$1"
    local label=" Step ${UI_SECTION_NUM} of ${UI_SECTION_TOTAL}  ${G_INFO}  ${title} "
    local fill=$((64 - ${#label} - 2))
    [ "$fill" -lt 3 ] && fill=3
    echo ""
    printf '%s%s%s%s%s%s%s\n' "$C_ACCENT" "$(ui_repeat "$G_RULE" 2)" "$C_RESET$C_BOLD" "$label" "$C_RESET$C_ACCENT" "$(ui_repeat "$G_RULE" "$fill")" "$C_RESET"
}

ui_step() { printf '  %s%s%s %s\n' "$C_CYAN" "$G_STEP" "$C_RESET" "$*"; }
ui_ok() { printf '  %s%s%s %s\n' "$C_GREEN" "$G_OK" "$C_RESET" "$*"; }
ui_info() { printf '  %s%s %s%s\n' "$C_DIM" "$G_INFO" "$*" "$C_RESET"; }
ui_warn() { printf '  %s%s%s %s\n' "$C_YELLOW" "$G_WARN" "$C_RESET" "$*"; }
ui_err() { printf '  %s%s Error:%s %s\n' "$C_RED$C_BOLD" "$G_ERR" "$C_RESET" "$*" >&2; }
ui_hint() { printf '    %s%s%s\n' "$C_DIM" "$*" "$C_RESET" >&2; }

ui_is_interactive() {
    [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]
}

# ui_choose RESULT_VAR "Question" DEFAULT_INDEX "Label|Description" ...
# Sets RESULT_VAR to the chosen 1-based index. Unattended runs take the default.
ui_choose() {
    local __var="$1" question="$2" def="$3"
    shift 3
    local -a opts=("$@")
    local n=${#opts[@]} i label desc answer
    echo ""
    printf '  %s%s%s\n' "$C_BOLD" "$question" "$C_RESET"
    for ((i = 1; i <= n; i++)); do
        label="${opts[$((i - 1))]%%|*}"
        desc="${opts[$((i - 1))]#*|}"
        [ "$desc" = "${opts[$((i - 1))]}" ] && desc=""
        if [ "$i" -eq "$def" ]; then
            printf '    %s%s) %s%s  %s(default)%s\n' "$C_HL" "$i" "$label" "$C_RESET" "$C_GREEN" "$C_RESET"
        else
            printf '    %s) %s\n' "$i" "$label"
        fi
        [ -n "$desc" ] && printf '       %s%s%s\n' "$C_DIM" "$desc" "$C_RESET"
    done
    if ! ui_is_interactive; then
        ui_info "Unattended run: using option ${def}."
        printf -v "$__var" '%s' "$def"
        return 0
    fi
    while true; do
        printf '  %s%s%s Choose 1-%s [%s]: ' "$C_CYAN" "$G_STEP" "$C_RESET" "$n" "$def"
        if ! IFS= read -r answer; then answer=""; echo ""; fi
        answer="${answer//[[:space:]]/}"
        [ -z "$answer" ] && answer="$def"
        if [[ "$answer" =~ ^[0-9]+$ ]] && [ "$answer" -ge 1 ] && [ "$answer" -le "$n" ]; then
            printf -v "$__var" '%s' "$answer"
            return 0
        fi
        ui_warn "Please type a number from 1 to ${n}, or press Enter for ${def}."
    done
}

# ui_input RESULT_VAR "Question" DEFAULT VALIDATOR_FN "What a valid answer looks like"
ui_input() {
    local __var="$1" question="$2" def="$3" validator="$4" hint="$5" answer
    if ! ui_is_interactive; then
        printf -v "$__var" '%s' "$def"
        return 0
    fi
    echo ""
    while true; do
        printf '  %s%s%s %s%s%s [%s%s%s]: ' "$C_CYAN" "$G_STEP" "$C_RESET" "$C_BOLD" "$question" "$C_RESET" "$C_HL" "$def" "$C_RESET"
        if ! IFS= read -r answer; then answer=""; echo ""; fi
        answer="${answer#"${answer%%[![:space:]]*}"}"
        answer="${answer%"${answer##*[![:space:]]}"}"
        [ -z "$answer" ] && answer="$def"
        if "$validator" "$answer"; then
            printf -v "$__var" '%s' "$answer"
            return 0
        fi
        ui_warn "${hint}"
    done
}

# ui_box "Title" "line" ...   (lines may be "Label|Value")
ui_box() {
    local title="$1"
    shift
    local -a lines=("$@")
    local width=${#title} l text label value
    for l in "${lines[@]}"; do
        if [[ "$l" == *"|"* ]]; then text="$(printf '%-12s %s' "${l%%|*}" "${l#*|}")"; else text="$l"; fi
        [ "${#text}" -gt "$width" ] && width=${#text}
    done
    width=$((width + 4))
    echo ""
    printf '  %s%s%s%s%s\n' "$C_ACCENT" "$G_TL" "$(ui_repeat "$G_H" "$width")" "$G_TR" "$C_RESET"
    printf '  %s%s%s  %s%-*s%s  %s%s%s\n' "$C_ACCENT" "$G_V" "$C_RESET" "$C_HL" $((width - 4)) "$title" "$C_RESET" "$C_ACCENT" "$G_V" "$C_RESET"
    printf '  %s%s%s%s%s\n' "$C_ACCENT" "$G_V" "$(ui_repeat ' ' "$width")" "$G_V" "$C_RESET"
    for l in "${lines[@]}"; do
        if [[ "$l" == *"|"* ]]; then
            label="${l%%|*}"; value="${l#*|}"
            text="$(printf '%-12s %s' "$label" "$value")"
            printf '  %s%s%s  %s%-12s%s %s%s%s%*s  %s%s%s\n' "$C_ACCENT" "$G_V" "$C_RESET" "$C_DIM" "$label" "$C_RESET" "$C_BOLD" "$value" "$C_RESET" $((width - 4 - ${#text})) "" "$C_ACCENT" "$G_V" "$C_RESET"
        else
            printf '  %s%s%s  %-*s  %s%s%s\n' "$C_ACCENT" "$G_V" "$C_RESET" $((width - 4)) "$l" "$C_ACCENT" "$G_V" "$C_RESET"
        fi
    done
    printf '  %s%s%s%s%s\n' "$C_ACCENT" "$G_BL" "$(ui_repeat "$G_H" "$width")" "$G_BR" "$C_RESET"
}

UI_PRE_VERSION="$(sed -n 's/^[[:space:]]*"version":[[:space:]]*"\([^"]*\)".*/\1/p' "$PROJ_ROOT/package.json" 2>/dev/null | head -n 1)"
ui_logo "${UI_PRE_VERSION:-3.7.0}"
ui_section "Checking requirements"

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
        ui_err "root privileges or 'sudo' are required to execute: $*"
        exit 1
    fi
}

APT_UPDATED=0
run_apt_update_once() {
    if [ "$APT_UPDATED" -eq 0 ]; then
        run_priv env DEBIAN_FRONTEND=noninteractive apt-get update -qq < /dev/null
        APT_UPDATED=1
    fi
}

apt_install_pkgs() {
    run_apt_update_once
    run_priv env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" < /dev/null
}

# 1. Ensure a self-contained or system-wide Node.js 22 LTS (>=22.13.0, <23) runtime is available
#    (avoids private /root/.nvm or incompatible major Node versions like Node 26).
is_node22_lts_bin() {
    local bin="$1"
    [ -x "$bin" ] || return 1
    local bindir
    bindir="$(dirname -- "$bin")"
    [ -x "$bindir/npm" ] || return 1
    local raw maj min
    raw="$("$bin" -v 2>/dev/null | sed 's/^v//' || true)"
    maj="$(printf '%s' "$raw" | cut -d'.' -f1)"
    min="$(printf '%s' "$raw" | cut -d'.' -f2)"
    [[ "$maj" =~ ^[0-9]+$ ]] && [[ "$min" =~ ^[0-9]+$ ]] || return 1
    [ "$maj" -eq 22 ] && [ "$min" -ge 13 ]
}

is_path_private_home() {
    local real_p
    real_p="$(readlink -f "$1" 2>/dev/null || printf '%s' "$1")"
    case "$real_p" in
        /root/*|/home/*|/run/user/*) return 0 ;;
        *) return 1 ;;
    esac
}

ensure_vitrine_node_runtime() {
    local managed_dir="$PROJ_ROOT/.node-runtime"
    local managed_node="$managed_dir/bin/node"

    # 1) Reuse previously provisioned local runtime if healthy
    if is_node22_lts_bin "$managed_node"; then
        export PATH="$managed_dir/bin:$PATH"
        return 0
    fi

    # 2) Reuse an existing system-accessible Node 22 LTS (unless forced to download)
    if [ "${VITRINE_FORCE_MANAGED_NODE:-false}" != "true" ]; then
        local cur_node=""
        cur_node="$(command -v node 2>/dev/null || true)"
        for cand in "$cur_node" /usr/local/bin/node /usr/bin/node; do
            [ -n "$cand" ] || continue
            if is_node22_lts_bin "$cand" && ! is_path_private_home "$cand"; then
                local cand_dir=""
                cand_dir="$(dirname -- "$cand")"
                export PATH="${cand_dir}:$PATH"
                return 0
            fi
        done
    fi

    # 3) Download & SHA-256 verify official Node.js 22 LTS into $PROJ_ROOT/.node-runtime
    local machine node_arch
    machine="$(uname -m)"
    case "$machine" in
        x86_64|amd64) node_arch="x64" ;;
        aarch64|arm64) node_arch="arm64" ;;
        *)
            ui_err "Unsupported CPU architecture for automatic Node.js 22 LTS install: ${machine}."
            ui_hint "Install Node.js 22.13+ LTS manually and re-run ./install.sh."
            exit 1
            ;;
    esac

    local prev_node_info="none detected"
    if command -v node &> /dev/null; then
        prev_node_info="$(node -v 2>/dev/null || echo 'unknown') at $(command -v node)"
    fi
    ui_step "Provisioning self-contained Node.js 22 LTS into ${managed_dir} (current: ${prev_node_info})..."

    # Ensure download/verify/extract utilities are available
    if ! command -v curl &> /dev/null && ! command -v wget &> /dev/null; then
        if command -v apt-get &> /dev/null; then
            apt_install_pkgs curl ca-certificates tar gzip coreutils
        else
            ui_err "Neither curl nor wget is available to download Node.js 22 LTS."
            exit 1
        fi
    elif ! command -v tar &> /dev/null || ! command -v sha256sum &> /dev/null; then
        if command -v apt-get &> /dev/null; then
            apt_install_pkgs ca-certificates tar gzip coreutils
        else
            ui_err "tar and sha256sum are required to install Node.js 22 LTS."
            exit 1
        fi
    fi

    local base_url="https://nodejs.org/dist/latest-v22.x"
    local tmp_dir=""
    tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/vitrine-node22.XXXXXX")"
    trap 'if [ -n "${tmp_dir:-}" ] && [ -d "${tmp_dir:-}" ]; then rm -rf "$tmp_dir"; fi' RETURN

    if command -v curl &> /dev/null; then
        curl -fsSL --retry 3 --retry-delay 2 "${base_url}/SHASUMS256.txt" -o "${tmp_dir}/SHASUMS256.txt"
    else
        wget -qO "${tmp_dir}/SHASUMS256.txt" "${base_url}/SHASUMS256.txt"
    fi

    local sha_line expected_sha tarball_name
    sha_line="$(grep -E "  node-v22\.[0-9]+\.[0-9]+-linux-${node_arch}\.tar\.gz$" "${tmp_dir}/SHASUMS256.txt" | head -n 1 || true)"
    expected_sha="$(printf '%s' "$sha_line" | awk '{print $1}')"
    tarball_name="$(printf '%s' "$sha_line" | awk '{print $2}')"
    if [ -z "$expected_sha" ] || [ -z "$tarball_name" ] || ! [[ "$expected_sha" =~ ^[a-fA-F0-9]{64}$ ]]; then
        ui_err "Could not parse Node.js 22 LTS tarball checksum from ${base_url}/SHASUMS256.txt."
        exit 1
    fi

    ui_info "Downloading ${tarball_name}..."
    if command -v curl &> /dev/null; then
        curl -fsSL --retry 3 --retry-delay 2 "${base_url}/${tarball_name}" -o "${tmp_dir}/${tarball_name}"
    else
        wget -qO "${tmp_dir}/${tarball_name}" "${base_url}/${tarball_name}"
    fi

    local actual_sha
    actual_sha="$(sha256sum "${tmp_dir}/${tarball_name}" | awk '{print $1}')"
    if [ "$actual_sha" != "$expected_sha" ]; then
        ui_err "SHA-256 mismatch for ${tarball_name} (expected ${expected_sha}, got ${actual_sha}). Aborting."
        exit 1
    fi
    ui_ok "Verified SHA-256 checksum for ${tarball_name}."

    local stage_dir="${PROJ_ROOT}/.node-runtime.tmp.$$"
    if [ -w "$PROJ_ROOT" ]; then
        rm -rf "$stage_dir"
        mkdir -p "$stage_dir"
        tar -xzf "${tmp_dir}/${tarball_name}" -C "$stage_dir" --strip-components=1
        if ! is_node22_lts_bin "$stage_dir/bin/node"; then
            rm -rf "$stage_dir"
            ui_err "Extracted Node.js 22 LTS runtime failed validation."
            exit 1
        fi
        rm -rf "$managed_dir"
        mv "$stage_dir" "$managed_dir"
        chmod -R a+rX "$managed_dir"
    else
        run_priv rm -rf "$stage_dir"
        run_priv mkdir -p "$stage_dir"
        run_priv tar -xzf "${tmp_dir}/${tarball_name}" -C "$stage_dir" --strip-components=1
        if ! is_node22_lts_bin "$stage_dir/bin/node"; then
            run_priv rm -rf "$stage_dir"
            ui_err "Extracted Node.js 22 LTS runtime failed validation."
            exit 1
        fi
        run_priv rm -rf "$managed_dir"
        run_priv mv "$stage_dir" "$managed_dir"
        run_priv chmod -R a+rX "$managed_dir"
    fi

    export PATH="$managed_dir/bin:$PATH"
    ui_ok "Installed Vitrine-managed Node.js $(node -v) and npm $(npm -v) at ${managed_dir}."
}

ensure_vitrine_node_runtime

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
    local sed_expr="s/^[[:space:]]*${key}=[[:space:]]*[\"']\\{0,1\\}\\([^\"'#]*\\)[\"']\\{0,1\\}[[:space:]]*\\(#.*\\)\\{0,1\\}\$/\\1/p"
    if [ -r "$env_file" ]; then
        tr -d '\r' < "$env_file" | sed -n "$sed_expr" | tail -n 1 | sed 's/[[:space:]]*$//'
    else
        run_priv cat "$env_file" | tr -d '\r' | sed -n "$sed_expr" | tail -n 1 | sed 's/[[:space:]]*$//'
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
        "$target_data/signed-agent-templates"
        "$target_data/signing-staging"
        "$target_data/agent-slots"
        "$target_data/file-staging"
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

APP_VERSION="$(node -p "try { require('./package.json').version || require('./backend/package.json').version } catch { '3.7.0' }" 2>/dev/null || echo "3.7.0")"

ui_ok "Node.js $(node -v) and npm $(npm -v) found."

ui_section "Checking this server"

# 2. Host Environment Check (ZERO writes outside $PROJ_ROOT)
ui_step "Checking host environment..."
ui_info "Ready for standalone native Vitrine RMM installation."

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
    ENV_DATA_DIR="$(sed -n 's/^Environment="DATA_DIR=\(.*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 | sed -e 's/\\"/"/g' -e 's/\\\\/\\/g' -e 's/%%/%/g' || true)"
fi
if [ -z "$ENV_BRAND_DIR" ] && [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    ENV_BRAND_DIR="$(sed -n 's/^Environment="BRANDING_DIR=\(.*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 | sed -e 's/\\"/"/g' -e 's/\\\\/\\/g' -e 's/%%/%/g' || true)"
fi
DATA_PATH="${DATA_DIR:-${ENV_DATA_DIR:-$PROJ_ROOT/data}}"
BRAND_PATH="${BRANDING_DIR:-${ENV_BRAND_DIR:-$PROJ_ROOT/branding}}"

DEFAULT_PORT=""
if [ -n "${PORT:-}" ]; then
    if ! validate_port_int "$PORT"; then
        ui_err "Invalid PORT='${PORT}'. PORT must be an integer between 1 and 65535."
        exit 1
    fi
    DEFAULT_PORT="$PORT"
    if is_port_in_use "$DEFAULT_PORT" && ! is_port_owned_by_vitrine "$DEFAULT_PORT"; then
        ui_warn "Requested PORT=${DEFAULT_PORT} is currently in use by another process; scanning 8080..8090 for an open port..."
        DEFAULT_PORT=""
    else
        ui_ok "Using requested PORT=${DEFAULT_PORT}."
    fi
elif [ -n "$EXISTING_VITRINE_PORT" ]; then
    if ! is_port_in_use "$EXISTING_VITRINE_PORT" || is_port_owned_by_vitrine "$EXISTING_VITRINE_PORT"; then
        DEFAULT_PORT="$EXISTING_VITRINE_PORT"
        ui_ok "Preserving existing Vitrine RMM service port: ${DEFAULT_PORT}"
    else
        ui_warn "Previously configured port ${EXISTING_VITRINE_PORT} is occupied by another process; scanning 8080..8090..."
    fi
fi

if [ -z "$DEFAULT_PORT" ]; then
    for candidate_port in $(seq 8080 8090); do
        if ! is_port_in_use "$candidate_port" || is_port_owned_by_vitrine "$candidate_port"; then
            DEFAULT_PORT="$candidate_port"
            if [ "$candidate_port" -eq 8080 ]; then
                ui_ok "Port ${DEFAULT_PORT} is available."
            else
                ui_ok "Auto-selected available non-conflicting port: ${DEFAULT_PORT}"
            fi
            break
        else
            ui_warn "Port ${candidate_port} is currently in use."
        fi
    done
fi

if [ -z "$DEFAULT_PORT" ]; then
    ui_err "All candidate ports 8080..8090 are currently in use. Set PORT=<free_port> and re-run install.sh."
    exit 1
fi

if [ -z "${PORT:-}" ] && ui_is_interactive; then
    port_answer_ok() {
        validate_port_int "$1" || return 1
        if [ "$1" != "$DEFAULT_PORT" ] && is_port_in_use "$1" && ! is_port_owned_by_vitrine "$1"; then
            return 1
        fi
        return 0
    }
    ui_input DEFAULT_PORT "Web console port" "$DEFAULT_PORT" port_answer_ok \
        "Enter a free port number from 1 to 65535 (or press Enter to keep ${DEFAULT_PORT})."
    ui_ok "Vitrine RMM will listen on port ${DEFAULT_PORT}."
fi

# 3b. Bind Host IP Validation & Interactive Prompt (defaults to 127.0.0.1 loopback)
validate_bind_host() {
    local h="$1"
    [ -n "$h" ] || return 1
    node -e "const net=require('net'); const h=process.argv[1]; process.exit(h==='localhost'||net.isIP(h)!==0?0:1);" "$h" 2>/dev/null
}

ENV_HOST="$(read_env_key "HOST" || true)"
EXISTING_UNIT_HOST=""
if [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    EXISTING_UNIT_HOST="$(sed -n 's/^Environment="HOST=\([^"]*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 | sed -e 's/\\"/"/g' -e 's/\\\\/\\/g' -e 's/%%/%/g' || true)"
fi

HOST_FROM_ENV="${VITRINE_HOST:-${HOST:-}}"
DEFAULT_HOST=""
if [ -n "$HOST_FROM_ENV" ]; then
    if ! validate_bind_host "$HOST_FROM_ENV"; then
        ui_err "Invalid HOST='${HOST_FROM_ENV}'. Enter a valid IPv4/IPv6 address (e.g. 127.0.0.1, 0.0.0.0, or a LAN IP) or 'localhost'."
        exit 1
    fi
    DEFAULT_HOST="$HOST_FROM_ENV"
    ui_ok "Using requested bind host: ${DEFAULT_HOST}"
elif [ -n "$ENV_HOST" ] && validate_bind_host "$ENV_HOST"; then
    DEFAULT_HOST="$ENV_HOST"
    ui_ok "Preserving existing .env bind host: ${DEFAULT_HOST}"
elif [ -n "$EXISTING_UNIT_HOST" ] && validate_bind_host "$EXISTING_UNIT_HOST"; then
    DEFAULT_HOST="$EXISTING_UNIT_HOST"
    ui_ok "Preserving existing service bind host: ${DEFAULT_HOST}"
else
    DEFAULT_HOST="127.0.0.1"
fi

if [ -z "$HOST_FROM_ENV" ] && ui_is_interactive; then
    ui_input DEFAULT_HOST "Bind host IP (127.0.0.1 for local proxy, LAN IP or 0.0.0.0 for remote proxy)" "$DEFAULT_HOST" validate_bind_host \
        "Enter a valid IPv4/IPv6 address (e.g. 127.0.0.1, 0.0.0.0, or a LAN IP) or press Enter to keep ${DEFAULT_HOST}."
fi
ui_ok "Vitrine RMM will bind to ${DEFAULT_HOST}:${DEFAULT_PORT}."

# 3c. Reverse Proxy Trust (VITRINE_TRUST_PROXY)
normalize_bool_str() {
    local v="${1,,}"
    case "$v" in
        true|1|yes|y|on) printf 'true' ;;
        false|0|no|n|off) printf 'false' ;;
        *) return 1 ;;
    esac
}

TRUST_PROXY_FROM_ENV="${VITRINE_TRUST_PROXY:-}"
ENV_TRUST_PROXY="$(read_env_key "VITRINE_TRUST_PROXY" || true)"
EXISTING_UNIT_TRUST_PROXY=""
if [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    EXISTING_UNIT_TRUST_PROXY="$(sed -n 's/^Environment="VITRINE_TRUST_PROXY=\([^"]*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 || true)"
fi

DEFAULT_TRUST_PROXY=""
if [ -n "$TRUST_PROXY_FROM_ENV" ]; then
    if ! DEFAULT_TRUST_PROXY="$(normalize_bool_str "$TRUST_PROXY_FROM_ENV")"; then
        ui_err "Invalid VITRINE_TRUST_PROXY='${TRUST_PROXY_FROM_ENV}'. Use 'true' or 'false'."
        exit 1
    fi
    ui_ok "Using requested reverse proxy trust: VITRINE_TRUST_PROXY=${DEFAULT_TRUST_PROXY}"
elif [ -n "$ENV_TRUST_PROXY" ] && DEFAULT_TRUST_PROXY="$(normalize_bool_str "$ENV_TRUST_PROXY")"; then
    ui_ok "Preserving existing .env reverse proxy trust: VITRINE_TRUST_PROXY=${DEFAULT_TRUST_PROXY}"
elif [ -n "$EXISTING_UNIT_TRUST_PROXY" ] && DEFAULT_TRUST_PROXY="$(normalize_bool_str "$EXISTING_UNIT_TRUST_PROXY")"; then
    ui_ok "Preserving existing service reverse proxy trust: VITRINE_TRUST_PROXY=${DEFAULT_TRUST_PROXY}"
else
    DEFAULT_TRUST_PROXY="false"
fi

if [ -z "$TRUST_PROXY_FROM_ENV" ] && ui_is_interactive; then
    TRUST_PROXY_DEF_IDX=2
    if [ "$DEFAULT_TRUST_PROXY" = "true" ]; then
        TRUST_PROXY_DEF_IDX=1
    fi
    ui_choose TRUST_PROXY_CHOICE "Is Vitrine RMM behind a reverse proxy (Nginx, Caddy, Traefik, Cloudflare Tunnel)?" "$TRUST_PROXY_DEF_IDX" \
        "Yes (recommended when behind an HTTPS reverse proxy)|Sets VITRINE_TRUST_PROXY=true so X-Forwarded-Proto and real client IPs work." \
        "No (direct access without a reverse proxy)|Sets VITRINE_TRUST_PROXY=false (ignores X-Forwarded-* headers)."
    if [ "$TRUST_PROXY_CHOICE" = "1" ]; then
        DEFAULT_TRUST_PROXY="true"
    else
        DEFAULT_TRUST_PROXY="false"
    fi
fi
ui_ok "Reverse proxy trust: VITRINE_TRUST_PROXY=${DEFAULT_TRUST_PROXY}"

if [ -n "$ENV_TRUST_PROXY" ]; then
    ENV_TRUST_PROXY_NORM="$(normalize_bool_str "$ENV_TRUST_PROXY" || printf '%s' "$ENV_TRUST_PROXY")"
    if [ "$ENV_TRUST_PROXY_NORM" != "$DEFAULT_TRUST_PROXY" ]; then
        ui_warn "Note: ${ENV_FILE_PATH} currently sets VITRINE_TRUST_PROXY=${ENV_TRUST_PROXY}, which overrides the systemd default. Update ${ENV_FILE_PATH} if you want ${DEFAULT_TRUST_PROXY} to take effect."
    fi
fi

# 3d. In-App Self-Updates (VITRINE_DISABLE_GIT_SELF_PULL)
SELF_PULL_DISABLE_FROM_ENV="${VITRINE_DISABLE_GIT_SELF_PULL:-}"
SELF_PULL_ENABLE_FROM_ENV="${VITRINE_ENABLE_GIT_SELF_PULL:-}"
ENV_DISABLE_SELF_PULL="$(read_env_key "VITRINE_DISABLE_GIT_SELF_PULL" || true)"
ENV_ENABLE_SELF_PULL="$(read_env_key "VITRINE_ENABLE_GIT_SELF_PULL" || true)"
EXISTING_UNIT_DISABLE_SELF_PULL=""
if [ -f /etc/systemd/system/vitrine-rmm.service ]; then
    EXISTING_UNIT_DISABLE_SELF_PULL="$(sed -n 's/^Environment="VITRINE_DISABLE_GIT_SELF_PULL=\([^"]*\)"/\1/p' /etc/systemd/system/vitrine-rmm.service | head -n 1 || true)"
fi

DEFAULT_DISABLE_SELF_PULL=""
if [ -n "$SELF_PULL_DISABLE_FROM_ENV" ]; then
    if ! DEFAULT_DISABLE_SELF_PULL="$(normalize_bool_str "$SELF_PULL_DISABLE_FROM_ENV")"; then
        ui_err "Invalid VITRINE_DISABLE_GIT_SELF_PULL='${SELF_PULL_DISABLE_FROM_ENV}'. Use 'true' or 'false'."
        exit 1
    fi
elif [ -n "$SELF_PULL_ENABLE_FROM_ENV" ]; then
    _en_norm=""
    if ! _en_norm="$(normalize_bool_str "$SELF_PULL_ENABLE_FROM_ENV")"; then
        ui_err "Invalid VITRINE_ENABLE_GIT_SELF_PULL='${SELF_PULL_ENABLE_FROM_ENV}'. Use 'true' or 'false'."
        exit 1
    fi
    if [ "$_en_norm" = "true" ]; then DEFAULT_DISABLE_SELF_PULL="false"; else DEFAULT_DISABLE_SELF_PULL="true"; fi
elif [ -n "$ENV_DISABLE_SELF_PULL" ] && DEFAULT_DISABLE_SELF_PULL="$(normalize_bool_str "$ENV_DISABLE_SELF_PULL")"; then
    ui_ok "Preserving existing .env in-app self-update setting: VITRINE_DISABLE_GIT_SELF_PULL=${DEFAULT_DISABLE_SELF_PULL}"
elif [ -n "$ENV_ENABLE_SELF_PULL" ] && _en_norm="$(normalize_bool_str "$ENV_ENABLE_SELF_PULL")"; then
    if [ "$_en_norm" = "true" ]; then DEFAULT_DISABLE_SELF_PULL="false"; else DEFAULT_DISABLE_SELF_PULL="true"; fi
    ui_ok "Preserving existing .env in-app self-update setting: VITRINE_DISABLE_GIT_SELF_PULL=${DEFAULT_DISABLE_SELF_PULL}"
elif [ -n "$EXISTING_UNIT_DISABLE_SELF_PULL" ] && DEFAULT_DISABLE_SELF_PULL="$(normalize_bool_str "$EXISTING_UNIT_DISABLE_SELF_PULL")"; then
    ui_ok "Preserving existing service in-app self-update setting: VITRINE_DISABLE_GIT_SELF_PULL=${DEFAULT_DISABLE_SELF_PULL}"
else
    DEFAULT_DISABLE_SELF_PULL="true"
fi

if [ -z "$SELF_PULL_DISABLE_FROM_ENV" ] && [ -z "$SELF_PULL_ENABLE_FROM_ENV" ] && ui_is_interactive; then
    SELF_UPD_DEF_IDX=2
    if [ "$DEFAULT_DISABLE_SELF_PULL" = "false" ]; then
        SELF_UPD_DEF_IDX=1
    fi
    ui_choose SELF_UPD_CHOICE "Allow in-app one-click updates from the Web UI (git pull + rebuild)?" "$SELF_UPD_DEF_IDX" \
        "Yes (enable Web UI self-updates)|Sets VITRINE_DISABLE_GIT_SELF_PULL=false and grants '${VITRINE_SERVICE_USER:-vitrine}' write access to ${PROJ_ROOT}." \
        "No (manual ./install.sh upgrades only)|Keeps ${PROJ_ROOT} read-only under systemd (VITRINE_DISABLE_GIT_SELF_PULL=true)."
    if [ "$SELF_UPD_CHOICE" = "1" ]; then
        DEFAULT_DISABLE_SELF_PULL="false"
    else
        DEFAULT_DISABLE_SELF_PULL="true"
    fi
fi
if [ "$DEFAULT_DISABLE_SELF_PULL" = "false" ]; then
    ui_ok "In-app Web UI self-updates: enabled (VITRINE_DISABLE_GIT_SELF_PULL=false)"
else
    ui_ok "In-app Web UI self-updates: disabled (VITRINE_DISABLE_GIT_SELF_PULL=true)"
fi

if [ -n "$ENV_DISABLE_SELF_PULL" ]; then
    ENV_DISABLE_SELF_PULL_NORM="$(normalize_bool_str "$ENV_DISABLE_SELF_PULL" || printf '%s' "$ENV_DISABLE_SELF_PULL")"
    if [ "$ENV_DISABLE_SELF_PULL_NORM" != "$DEFAULT_DISABLE_SELF_PULL" ]; then
        ui_warn "Note: ${ENV_FILE_PATH} currently sets VITRINE_DISABLE_GIT_SELF_PULL=${ENV_DISABLE_SELF_PULL}, which overrides the systemd default. Update ${ENV_FILE_PATH} if you want ${DEFAULT_DISABLE_SELF_PULL} to take effect."
    fi
fi

install_pkg_deps() {
    local pkg_dir="$1"
    cd "$pkg_dir"
    if [ -f package-lock.json ]; then
        run_as_owner npm ci --no-audit --no-fund < /dev/null
    else
        run_as_owner npm install --no-audit --no-fund < /dev/null
    fi
}

# 4. System Prerequisites & Native Compiler Toolchains
ui_section "Installing build tools"
if ! command -v python3 &> /dev/null || ! command -v make &> /dev/null || ! command -v g++ &> /dev/null; then
    if command -v apt-get &> /dev/null; then
        ui_step "Installing core native build tools (python3, make, g++)..."
        apt_install_pkgs python3 make g++
    else
        ui_err "Missing required build prerequisites (python3, make, g++)."
        ui_hint "Install them via your distribution package manager (e.g., dnf install python3 make gcc-c++, or pacman -S python make gcc) and re-run ./install.sh."
        exit 1
    fi
fi

# Ensure runtime media & TLS tools (ffmpeg, openssl, ca-certificates) are installed for WebM session recording and TLS cert generation
if ! command -v ffmpeg &> /dev/null || ! command -v openssl &> /dev/null || [ ! -d /etc/ssl/certs ]; then
    if command -v apt-get &> /dev/null; then
        ui_step "Installing runtime media & TLS prerequisites (ffmpeg, openssl, ca-certificates, osslsigncode)..."
        apt_install_pkgs ffmpeg openssl ca-certificates || true
        apt_install_pkgs osslsigncode || ui_warn "Warning: osslsigncode unavailable; Authenticode verification will use structural checks."
    elif command -v dnf &> /dev/null; then
        ui_warn "Warning: Please ensure 'ffmpeg', 'openssl', 'ca-certificates', and optionally 'osslsigncode' are installed."
    else
        ui_warn "Warning: 'ffmpeg' or 'openssl' not found on PATH; server-side .webm recording & cert generation require them."
    fi
fi

if ! command -v x86_64-w64-mingw32-g++ &> /dev/null || ! command -v x86_64-w64-mingw32-windres &> /dev/null || ! command -v clang++ &> /dev/null || ! command -v ld.lld &> /dev/null; then
    if command -v apt-get &> /dev/null; then
        ui_step "Installing Windows PE cross-compiler toolchain (mingw-w64, clang, lld)..."
        apt_install_pkgs g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64
        apt_install_pkgs clang lld || ui_warn "Warning: clang/lld unavailable on this apt suite; falling back to g++ PE pipeline."
    else
        if ! command -v x86_64-w64-mingw32-g++ &> /dev/null || ! command -v x86_64-w64-mingw32-windres &> /dev/null; then
            ui_err "Missing MinGW-w64 cross-compiler prerequisites (x86_64-w64-mingw32-g++ and x86_64-w64-mingw32-windres)."
            ui_hint "On non-Debian distributions, install mingw-w64 + clang + lld before running ./install.sh:"
            ui_hint "  - Fedora/RHEL: sudo dnf install -y mingw64-gcc-c++ mingw64-binutils clang lld"
            ui_hint "  - Arch Linux:  sudo pacman -S --needed mingw-w64-gcc clang lld"
            exit 1
        fi
        ui_warn "Warning: clang++ / ld.lld not found; falling back to mingw-w64 g++ PE pipeline."
    fi
fi

# Ensure Linux POSIX cross-compiler for companion architecture (amd64 <-> arm64) is present when available
if command -v apt-get &> /dev/null; then
    HOST_MACHINE="$(uname -m 2>/dev/null || echo unknown)"
    if [ "$HOST_MACHINE" = "x86_64" ] && ! command -v aarch64-linux-gnu-g++ &> /dev/null; then
        ui_step "Installing Linux ARM64 POSIX cross-compiler (g++-aarch64-linux-gnu)..."
        apt_install_pkgs g++-aarch64-linux-gnu || true
    elif [ "$HOST_MACHINE" = "aarch64" ] || [ "$HOST_MACHINE" = "arm64" ]; then
        if ! command -v x86_64-linux-gnu-g++ &> /dev/null; then
            ui_step "Installing Linux x86_64 POSIX cross-compiler (g++-x86-64-linux-gnu)..."
            apt_install_pkgs g++-x86-64-linux-gnu || true
        fi
    fi
fi

ui_section "Building Vitrine RMM"
# 5. Stop running vitrine-rmm.service cleanly before modifying node_modules/ or dist/ during upgrades
WAS_RUNNING_SYSTEMD=0
EXISTING_SYSTEMD_UNIT=0
if command -v systemctl &> /dev/null; then
    [ -f /etc/systemd/system/vitrine-rmm.service ] && EXISTING_SYSTEMD_UNIT=1
    if systemctl is-active --quiet vitrine-rmm.service 2>/dev/null; then
        WAS_RUNNING_SYSTEMD=1
        ui_step "Stopping active vitrine-rmm.service cleanly before updating build artifacts..."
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

ui_step "Installing Backend dependencies..."
install_pkg_deps "$PROJ_ROOT/backend"

ui_step "Installing Frontend dependencies..."
install_pkg_deps "$PROJ_ROOT/frontend"

ui_step "Building Production Frontend Assets (Vite)..."
cd "$PROJ_ROOT/frontend"
run_as_owner npm run build < /dev/null

AGENT_IMPL="${VITRINE_AGENT_IMPL:-cpp}"
case "$AGENT_IMPL" in
    cpp|rust) ;;
    *)
        ui_err "Invalid VITRINE_AGENT_IMPL='${AGENT_IMPL}'. Use 'cpp' (default) or 'rust'."
        exit 1
        ;;
esac
if [ "$AGENT_IMPL" = "rust" ] && ! command -v cargo &> /dev/null; then
    ui_err "VITRINE_AGENT_IMPL=rust requires 'cargo' (Rust toolchain) on PATH."
    ui_hint "Install Rust via https://rustup.rs or unset VITRINE_AGENT_IMPL to use the default C++ agents."
    exit 1
fi

ui_step "Building Production Backend Service (TypeScript & Native Agents, impl=${AGENT_IMPL})..."
cd "$PROJ_ROOT/backend"
run_as_owner env VITRINE_AGENT_IMPL="$AGENT_IMPL" npm run build < /dev/null

# Optional best-effort build of the napi-rs backend native accelerator (falls back to pure JS if cargo is absent)
if [ -f "$PROJ_ROOT/backend/native/vitrine-native/build.sh" ] && [ "${VITRINE_DISABLE_NATIVE:-0}" != "1" ]; then
    if command -v cargo &> /dev/null; then
        ui_step "Building optional vitrine-native backend accelerator (cargo detected)..."
        if run_as_owner bash "$PROJ_ROOT/backend/native/vitrine-native/build.sh" < /dev/null; then
            ui_ok "Built vitrine-native accelerator addon."
        else
            ui_warn "Optional vitrine-native build failed; backend will use pure-JS fallback automatically."
        fi
    else
        ui_info "cargo not found; skipping optional vitrine-native accelerator build (backend uses pure-JS fallback)."
    fi
fi

cd "$PROJ_ROOT"

# 6. Ensure persistent isolated directories exist with hardened permissions
ui_section "Preparing data folders"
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

ui_step "Vitrine RMM v${APP_VERSION} compilation completed successfully!"

# 7. Systemd Service Creation Option (Strictly isolated to vitrine-rmm.service)
ui_section "Running Vitrine RMM"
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
elif ui_is_interactive; then
    SERVICE_DEFAULT_CHOICE=2
    if command -v systemctl &> /dev/null; then
        SERVICE_DEFAULT_CHOICE=1
    fi
    ui_choose SERVICE_CHOICE "How should Vitrine RMM run on this server?" "$SERVICE_DEFAULT_CHOICE" \
        "Background service (recommended)|Starts on boot and runs as a locked-down '${VITRINE_SERVICE_USER:-vitrine}' system user on port ${DEFAULT_PORT}." \
        "Build only|Nothing is started. Run it yourself later with: cd backend && npm start"
    if [ "$SERVICE_CHOICE" = "1" ]; then
        SETUP_SERVICE="y"
    else
        SETUP_SERVICE="n"
    fi
fi

if [[ "$SETUP_SERVICE" =~ ^[Yy]$ ]]; then
    if ! command -v systemctl &> /dev/null; then
        ui_err "systemctl not found on this host; cannot configure systemd service."
        exit 1
    fi

    SERVICE_USER="${VITRINE_SERVICE_USER:-vitrine}"
    if ! [[ "$SERVICE_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || [ "$SERVICE_USER" = "root" ]; then
        ui_err "VITRINE_SERVICE_USER='${SERVICE_USER}' must be a valid non-root system account name."
        exit 1
    fi

    if ! id "$SERVICE_USER" &> /dev/null; then
        NOLOGIN_SHELL="$(command -v nologin || echo /usr/sbin/nologin)"
        [ -x "$NOLOGIN_SHELL" ] || NOLOGIN_SHELL="/bin/false"
        ui_step "Creating dedicated locked system user '${SERVICE_USER}'..."
        if command -v useradd &> /dev/null; then
            if getent group "$SERVICE_USER" >/dev/null 2>&1; then
                run_priv useradd --system --no-create-home --home-dir "$PROJ_ROOT" --shell "$NOLOGIN_SHELL" -g "$SERVICE_USER" "$SERVICE_USER"
            else
                run_priv useradd --system --no-create-home --home-dir "$PROJ_ROOT" --shell "$NOLOGIN_SHELL" --user-group "$SERVICE_USER"
            fi
        elif command -v adduser &> /dev/null; then
            run_priv adduser --system --group --no-create-home --home "$PROJ_ROOT" --shell "$NOLOGIN_SHELL" "$SERVICE_USER"
        else
            ui_err "Neither useradd nor adduser is available to create '${SERVICE_USER}'."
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
    if [ -d "$PROJ_ROOT/.node-runtime" ]; then
        run_priv chmod -R a+rX "$PROJ_ROOT/.node-runtime"
    fi
    run_priv chmod a+r "$PROJ_ROOT/package.json" "$PROJ_ROOT/backend/package.json" 2>/dev/null || true

    # Verify parent directory traversal permission for dedicated service user
    if ! run_priv su -s /bin/sh "$SERVICE_USER" -c 'test -r "$1"' _ "$SERVER_PATH" 2>/dev/null; then
        ui_err "System user '${SERVICE_USER}' cannot read '${SERVER_PATH}' (likely blocked by 0700 permissions on a parent directory such as /root or \$HOME)."
        ui_hint "Move Vitrine RMM to /opt/vitrine-rmm or grant traverse permission (e.g., chmod o+x on parent directories)."
        exit 1
    fi

    # Verify the selected node binary is executable by the dedicated service user (catches /root/.nvm)
    if ! run_priv su -s /bin/sh "$SERVICE_USER" -c 'test -x "$1"' _ "$NODE_PATH" 2>/dev/null; then
        FALLBACK_NODE=""
        for cand_node in /usr/local/bin/node /usr/bin/node; do
            if [ -x "$cand_node" ] && run_priv su -s /bin/sh "$SERVICE_USER" -c 'test -x "$1"' _ "$cand_node" 2>/dev/null; then
                cand_ver="$("$cand_node" -v 2>/dev/null | sed 's/^v//' || true)"
                cand_maj="$(printf '%s' "$cand_ver" | cut -d'.' -f1)"
                cand_min="$(printf '%s' "$cand_ver" | cut -d'.' -f2)"
                if [[ "$cand_maj" =~ ^[0-9]+$ ]] && [[ "$cand_min" =~ ^[0-9]+$ ]] && \
                   { [ "$cand_maj" -gt 22 ] || { [ "$cand_maj" -eq 22 ] && [ "$cand_min" -ge 13 ]; }; }; then
                    FALLBACK_NODE="$cand_node"
                    break
                fi
            fi
        done
        if [ -n "$FALLBACK_NODE" ]; then
            ui_warn "System user '${SERVICE_USER}' cannot execute '${NODE_PATH}' (e.g. under 0700 /root/.nvm); using '${FALLBACK_NODE}' instead."
            NODE_PATH="$FALLBACK_NODE"
            NODE_BIN_DIR="$(dirname "$NODE_PATH")"
        else
            ui_err "System user '${SERVICE_USER}' cannot execute '${NODE_PATH}' (likely inside a 0700 directory such as /root/.nvm)."
            ui_hint "Install Node.js 22 LTS system-wide (e.g. via NodeSource/apt into /usr/bin/node) or move nvm to /usr/local/nvm so '${SERVICE_USER}' can run it."
            exit 1
        fi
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

    EFF_HOST="$DEFAULT_HOST"
    EFF_TRUST_PROXY="$DEFAULT_TRUST_PROXY"
    EFF_DISABLE_SELF_PULL="$DEFAULT_DISABLE_SELF_PULL"

    GIT_SELF_PULL_DIRECTIVE="Environment=\"VITRINE_DISABLE_GIT_SELF_PULL=$(esc_systemd_quoted "$EFF_DISABLE_SELF_PULL")\""

    if [ "$EFF_DISABLE_SELF_PULL" = "false" ]; then
        RW_PATHS="${RW_PATHS} $(quote_systemd_arg "$PROJ_ROOT")"
        if [ "$WORK_DIR" != "$PROJ_ROOT" ] && [ "$WORK_DIR" != "$PROJ_ROOT/backend" ]; then
            RW_PATHS="${RW_PATHS} $(quote_systemd_arg "$WORK_DIR")"
        fi
        ui_step "Granting '${SERVICE_USER}' ownership of ${PROJ_ROOT} for in-app self-updates..."
        run_priv chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "$PROJ_ROOT"
        if path_check_priv -f "$ENV_FILE_PATH"; then
            run_priv chmod 0600 "$ENV_FILE_PATH"
        fi
    fi

    PROTECT_HOME_VAL="yes"
    for _check_p in "$PROJ_ROOT" "$DATA_PATH" "$BRAND_PATH" "$ENV_FILE_PATH" "$NODE_PATH"; do
        _real_p="$(readlink -f "$_check_p" 2>/dev/null || printf '%s' "$_check_p")"
        case "$_real_p" in
            /home/*|/root/*|/run/user/*)
                PROTECT_HOME_VAL="read-only"
                break
                ;;
        esac
    done

    ui_step "Generating sandboxed vitrine-rmm.service unit (User=${SERVICE_USER}, ProtectHome=${PROTECT_HOME_VAL})..."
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
Environment="HOST=$(esc_systemd_quoted "$EFF_HOST")"
Environment="PORT=$DEFAULT_PORT"
Environment="VITRINE_TRUST_PROXY=$(esc_systemd_quoted "$EFF_TRUST_PROXY")"
Environment="npm_config_cache=/tmp/vitrine-npm-cache"
$GIT_SELF_PULL_DIRECTIVE
# Loaded after defaults so edits to .env take effect on 'systemctl restart vitrine-rmm'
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
ProtectHome=$PROTECT_HOME_VAL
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

    ui_step "Installing service unit to systemd..."
    run_priv install -m 0644 "$TMP_UNIT" /etc/systemd/system/vitrine-rmm.service
    rm -f -- "$TMP_UNIT"
    TMP_UNIT=""
    run_priv systemctl daemon-reload
    run_priv systemctl enable vitrine-rmm.service
    run_priv systemctl restart vitrine-rmm.service

    ui_step "Waiting for Vitrine RMM health endpoint on http://127.0.0.1:${DEFAULT_PORT}/api/health ..."
    HEALTH_OK=0
    for _ in $(seq 1 20); do
        if node -e "fetch('http://127.0.0.1:' + process.argv[1] + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))" "$DEFAULT_PORT" 2>/dev/null; then
            HEALTH_OK=1
            break
        fi
        sleep 0.5
    done

    if [ "$HEALTH_OK" -ne 1 ] || ! run_priv systemctl is-active --quiet vitrine-rmm.service; then
        ui_err "vitrine-rmm.service failed health verification on port ${DEFAULT_PORT}. Check logs with: journalctl -u vitrine-rmm.service -n 50 --no-pager"
        exit 1
    fi

    ui_step "Vitrine RMM systemd service is active, healthy, and enabled on boot (User=${SERVICE_USER})!"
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
    ui_step "Skipping systemd service setup."
fi

# 8. Install the setup-code helper and show the first-run summary
SETUP_CODE_HELPER="/usr/local/bin/vitrine-setup-code"
if [[ "$SETUP_SERVICE" =~ ^[Yy]$ ]]; then
    HELPER_RUN_USER="$SERVICE_USER"
else
    HELPER_RUN_USER="$CURR_USER"
fi
HELPER_TMP="$(mktemp "${TMPDIR:-/tmp}/vitrine-setup-code.XXXXXX")"
trap 'rm -f -- "${HELPER_TMP:-}"' EXIT
cat > "$HELPER_TMP" <<HELPEREOF
#!/usr/bin/env bash
# Show or replace the Vitrine RMM first-run setup code. Generated by install.sh.
# Usage: vitrine-setup-code [show|regenerate]
set -euo pipefail
RUN_USER=$(printf '%q' "$HELPER_RUN_USER")
if [ "\$(id -un)" != "\$RUN_USER" ]; then
    if [ "\$(id -u)" -eq 0 ]; then
        if command -v runuser >/dev/null 2>&1; then
            exec runuser -u "\$RUN_USER" -- "\$0" "\$@"
        fi
        exec su -s /bin/sh "\$RUN_USER" -c 'exec "\$0" "\$@"' -- "\$0" "\$@"
    fi
    exec sudo -u "\$RUN_USER" "\$0" "\$@"
fi
ENV_F=$(printf '%q' "$ENV_FILE_PATH")
if [ -f "\$ENV_F" ]; then
    while IFS='=' read -r _k _v; do
        _k="\$(printf '%s' "\$_k" | tr -d '[:space:]\r')"
        case "\$_k" in
            DATA_DIR|BRANDING_DIR|VITRINE_SETUP_CODE)
                _v="\$(printf '%s' "\$_v" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*\$//' -e 's/^"\(.*\)"\$/\1/' -e "s/^'\(.*\)'\$/\1/")"
                export "\$_k=\$_v"
                ;;
        esac
    done < "\$ENV_F"
fi
cd $(printf '%q' "$PROJ_ROOT/backend") || exit 1
DATA_DIR="\${DATA_DIR:-$(printf '%q' "$DATA_PATH")}" BRANDING_DIR="\${BRANDING_DIR:-$(printf '%q' "$BRAND_PATH")}" NODE_ENV=production \\
    exec $(printf '%q' "$NODE_BIN") dist/cli/setupCode.js "\$@"
HELPEREOF
SETUP_CODE_HELPER_OK=0
if { [ "$(id -u)" -eq 0 ] || { command -v sudo &> /dev/null && { [ "$NON_INTERACTIVE" -eq 0 ] || sudo -n true 2>/dev/null; }; }; } && run_priv install -m 0755 "$HELPER_TMP" "$SETUP_CODE_HELPER" 2>/dev/null; then
    SETUP_CODE_HELPER_OK=1
fi
rm -f -- "$HELPER_TMP"

SETUP_CODE=""
SETUP_DONE=0
if [ "$SETUP_CODE_HELPER_OK" -eq 1 ]; then
    SETUP_CODE_OUT="$(run_priv "$SETUP_CODE_HELPER" show 2>/dev/null || true)"
else
    SETUP_CODE_OUT="$(cd "$PROJ_ROOT/backend" && run_as_owner env DATA_DIR="$DATA_PATH" BRANDING_DIR="$BRAND_PATH" "$NODE_BIN" dist/cli/setupCode.js show 2>/dev/null || true)"
fi
case "$SETUP_CODE_OUT" in
    "Setup code: "*) SETUP_CODE="${SETUP_CODE_OUT#Setup code: }" ;;
    *"already complete"*) SETUP_DONE=1 ;;
esac

if [[ "$SETUP_SERVICE" =~ ^[Yy]$ ]] && { [ "${EFF_HOST:-127.0.0.1}" = "127.0.0.1" ] || [ "${EFF_HOST:-}" = "::1" ] || [ "${EFF_HOST:-}" = "localhost" ]; }; then
    CONSOLE_URL="http://127.0.0.1:${DEFAULT_PORT}/ (loopback only; re-run ./install.sh or set HOST in .env for a remote proxy)"
elif [[ "$SETUP_SERVICE" =~ ^[Yy]$ ]] && [ "${EFF_HOST:-}" != "0.0.0.0" ] && [ "${EFF_HOST:-}" != "::" ] && [ -n "${EFF_HOST:-}" ]; then
    CONSOLE_URL="http://${EFF_HOST}:${DEFAULT_PORT}/"
else
    HOST_ADDR="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    [ -n "$HOST_ADDR" ] || HOST_ADDR="localhost"
    CONSOLE_URL="http://${HOST_ADDR}:${DEFAULT_PORT}/"
fi
if [ "$SETUP_CODE_HELPER_OK" -eq 1 ]; then
    REGEN_HINT="sudo vitrine-setup-code regenerate"
else
    REGEN_HINT="cd backend && DATA_DIR=${DATA_PATH} npm run setup-code -- regenerate"
fi

SUMMARY_LINES=("Version|v${APP_VERSION}" "Open|${CONSOLE_URL}")
if [ "${EFF_TRUST_PROXY:-$DEFAULT_TRUST_PROXY}" = "true" ]; then
    SUMMARY_LINES+=("Proxy trust|enabled (VITRINE_TRUST_PROXY=true)")
fi
if [ "${EFF_DISABLE_SELF_PULL:-$DEFAULT_DISABLE_SELF_PULL}" = "false" ]; then
    SUMMARY_LINES+=("Self-updates|enabled (Web UI in-app git pull)")
fi
if [ "$SETUP_DONE" -eq 1 ]; then
    SUMMARY_LINES+=("Sign in|Use your existing administrator account.")
elif [ -n "$SETUP_CODE" ]; then
    SUMMARY_LINES+=("Setup code|${SETUP_CODE}" "" "Enter the setup code on the first screen to create your" "administrator account. It works until setup is finished." "New code|${REGEN_HINT}")
else
    SUMMARY_LINES+=("Setup code|Run: ${REGEN_HINT%regenerate}show")
fi
if [[ "$SETUP_SERVICE" =~ ^[Yy]$ ]]; then
    SUMMARY_LINES+=("Logs|journalctl -u vitrine-rmm -f")
else
    SUMMARY_LINES+=("Start|cd backend && npm start")
fi
ui_box "Vitrine RMM is ready" "${SUMMARY_LINES[@]}"
echo ""
