#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT_DIR="$(cd "$BACKEND_DIR/.." && pwd)"
OUT_DIR="$BACKEND_DIR/dist/windows-agents"
AGENT_IMPL="${VITRINE_AGENT_IMPL:-cpp}"
JOBS="${VITRINE_BUILD_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
if ! [[ "$JOBS" =~ ^[0-9]+$ ]] || [ "$JOBS" -lt 1 ]; then JOBS=4; fi

mkdir -p "$OUT_DIR"

if [ "$AGENT_IMPL" = "rust" ]; then
  AGENTS_DIR="$ROOT_DIR/agents"
  TARGET="x86_64-pc-windows-gnullvm"
  RUST_OUT="$AGENTS_DIR/target/$TARGET/release"

  if [ ! -f "$AGENTS_DIR/Cargo.toml" ]; then
    echo "[!] ERROR: Rust workspace not found at $AGENTS_DIR/Cargo.toml" >&2
    exit 1
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    echo "[!] ERROR: cargo toolchain not found for VITRINE_AGENT_IMPL=rust" >&2
    exit 1
  fi

  echo "[INFO] Building Rust Windows PE templates (target: $TARGET, jobs: $JOBS)"
  (
    cd "$AGENTS_DIR"
    cargo build --release --jobs "$JOBS" --target "$TARGET" \
      -p vitrine-installer \
      -p vitrine-companion \
      -p vitrine-tray
  )

  for exe in \
    vitrine-installer-template.exe \
    vitrine-companion-setup-template.exe \
    vitrine-companion-template.exe \
    vitrine-tray-template.exe; do
    cp -f "$RUST_OUT/$exe" "$OUT_DIR/$exe"
  done

  echo "--> Building vitrine-quicksupport-template.exe (embedding companion + tray templates)"
  (
    cd "$AGENTS_DIR"
    VITRINE_QS_EMBED_DIR="$OUT_DIR" \
      cargo build --release --jobs "$JOBS" --target "$TARGET" -p vitrine-quicksupport
  )
  cp -f "$RUST_OUT/vitrine-quicksupport-template.exe" "$OUT_DIR/vitrine-quicksupport-template.exe"

  echo "[OK] Built all 5 Rust Windows PE templates in $OUT_DIR"
  ls -lh "$OUT_DIR"/vitrine-{installer,companion-setup,companion,tray,quicksupport}-template.exe
  exit 0
fi

if [ "$AGENT_IMPL" != "cpp" ]; then
  echo "[!] ERROR: Unknown VITRINE_AGENT_IMPL='$AGENT_IMPL' (expected 'cpp' or 'rust')" >&2
  exit 1
fi

CXX=""
WINDRES=""
for c in x86_64-w64-mingw32-g++-win32 x86_64-w64-mingw32-g++; do
  if command -v "$c" >/dev/null 2>&1; then
    CXX="$c"
    break
  fi
done
if command -v x86_64-w64-mingw32-windres >/dev/null 2>&1; then
  WINDRES="x86_64-w64-mingw32-windres"
fi

if [ -z "$CXX" ] || [ -z "$WINDRES" ]; then
  echo "[!] WARNING: x86_64-w64-mingw32 toolchain not found; skipping native Windows PE template build." >&2
  exit 1
fi

# Generate compact (~15 KB) multi-size 16/32/48 uncompressed RGBA default brand .ico
LOGO_SRC="$ROOT_DIR/branding/logo.png"
if [ ! -f "$LOGO_SRC" ]; then
  LOGO_SRC="$ROOT_DIR/frontend/public/logo.png"
fi
ICO_OUT="$SCRIPT_DIR/vitrine-default.ico"
trap 'rm -f "$ICO_OUT"' EXIT
ICON_PROC_JS="$BACKEND_DIR/dist/services/agent/iconProcessor.js"
if [ -f "$LOGO_SRC" ] && [ -f "$ICON_PROC_JS" ]; then
  node --input-type=module -e '
    import fs from "node:fs";
    import { pathToFileURL } from "node:url";
    const { imageBufferToMultiSizeIco } = await import(pathToFileURL(process.argv[3]).href);
    const png = fs.readFileSync(process.argv[1]);
    const ico = imageBufferToMultiSizeIco(png);
    if (!ico) throw new Error("Failed to convert branding PNG to multi-size ICO");
    fs.writeFileSync(process.argv[2], ico);
  ' "$LOGO_SRC" "$ICO_OUT" "$ICON_PROC_JS"
else
  # Minimal valid 16x16 32-bit RGBA fallback ICO if no PNG or compiled processor exists
  node --input-type=module -e '
    import fs from "node:fs";
    const w = 16, h = 16;
    const dib = Buffer.alloc(40 + w * h * 4 + w * h / 8, 0);
    dib.writeUInt32LE(40, 0);
    dib.writeInt32LE(w, 4);
    dib.writeInt32LE(h * 2, 8);
    dib.writeUInt16LE(1, 12);
    dib.writeUInt16LE(32, 14);
    const hdr = Buffer.alloc(22);
    hdr.writeUInt16LE(1, 2);
    hdr.writeUInt16LE(1, 4);
    hdr.writeUInt8(w, 6);
    hdr.writeUInt8(h, 7);
    hdr.writeUInt16LE(1, 10);
    hdr.writeUInt16LE(32, 12);
    hdr.writeUInt32LE(dib.length, 14);
    hdr.writeUInt32LE(22, 18);
    fs.writeFileSync(process.argv[1], Buffer.concat([hdr, dib]));
  ' "$ICO_OUT"
fi

COMMON_FLAGS=()
USE_LLVM_UCRT=0
LIBSTDCXX=""
LIBGCC=""
LIBUCRTBASE=""

if command -v clang++ >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1; then
  LIBSTDCXX="$("$CXX" -print-file-name=libstdc++.a 2>/dev/null || true)"
  LIBGCC="$("$CXX" -print-file-name=libgcc.a 2>/dev/null || true)"
  LIBUCRTBASE="$("$CXX" -print-file-name=libucrtbase.a 2>/dev/null || true)"
  if [ -n "$LIBSTDCXX" ] && [ -f "$LIBSTDCXX" ] && \
     [ -n "$LIBGCC" ] && [ -f "$LIBGCC" ] && \
     [ -n "$LIBUCRTBASE" ] && [ -f "$LIBUCRTBASE" ]; then
    USE_LLVM_UCRT=1
  fi
fi

if [ "$USE_LLVM_UCRT" -eq 1 ]; then
  echo "[INFO] Using Clang + LLD + UCRT 6-section PE pipeline"
  MINGW_SYSROOT_FLAGS=()
  LIB_DIR="$(cd "$(dirname "$LIBUCRTBASE")" && pwd)"
  MINGW_SYSROOT_FLAGS+=(-L"$LIB_DIR")
  while IFS= read -r inc_dir; do
    inc_dir="$(printf '%s' "$inc_dir" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    if [ -n "$inc_dir" ] && [ -d "$inc_dir" ]; then
      case "$inc_dir" in
        *include/c++*)
          MINGW_SYSROOT_FLAGS+=(-isystem "$inc_dir")
          ;;
        *x86_64-w64-mingw32/include)
          MINGW_SYSROOT_FLAGS+=(-idirafter "$inc_dir")
          ;;
      esac
    fi
  done < <("$CXX" -E -Wp,-v -x c++ /dev/null 2>&1 | sed -n '/#include <\.\.\.> search starts here:/,/End of search list\./p' | grep '^ ' || true)

  TRIVIAL_INIT_FLAGS=()
  if clang++ --target=x86_64-w64-mingw32 -ftrivial-auto-var-init=zero -c -x c++ /dev/null -o /dev/null 2>/dev/null; then
    TRIVIAL_INIT_FLAGS=(-ftrivial-auto-var-init=zero)
  elif clang++ --target=x86_64-w64-mingw32 -ftrivial-auto-var-init=zero -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang -c -x c++ /dev/null -o /dev/null 2>/dev/null; then
    TRIVIAL_INIT_FLAGS=(-ftrivial-auto-var-init=zero -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang)
  fi

  COMMON_FLAGS=(
    --target=x86_64-w64-mingw32
    -fuse-ld=lld
    -O2
    -s
    -std=c++17
    -fno-exceptions
    -fno-rtti
    -ffunction-sections
    -fdata-sections
    -DUNICODE
    -D_UNICODE
    -D_UCRT
    -D_UCRT_VERSION=0x0E00
    -D__USE_MINGW_ANSI_STDIO=0
    -Wall
    -Wextra
    -Wformat
    -Wformat-security
    -Wno-unused-parameter
    -fstack-protector-strong
    ${TRIVIAL_INIT_FLAGS[@]+"${TRIVIAL_INIT_FLAGS[@]}"}
    -fno-strict-overflow
    -nostdlib
    -Wl,--subsystem,windows
    -Wl,-e,wWinMainCRTStartup
    -Wl,--gc-sections
    -Wl,--nxcompat
    -Wl,--dynamicbase
    -Wl,--high-entropy-va
    -Wl,--tsaware
    "${MINGW_SYSROOT_FLAGS[@]}"
  )
else
  echo "[!] WARNING: clang++ / ld.lld or static MinGW UCRT archives not found; falling back to g++ (11-section msvcrt build). Install 'clang lld' for 6-section UCRT builds." >&2
  COMMON_FLAGS=(
    -O2
    -s
    -std=c++17
    -fno-exceptions
    -fno-rtti
    -ffunction-sections
    -fdata-sections
    -DUNICODE
    -D_UNICODE
    -municode
    -Wall
    -Wextra
    -Wformat
    -Wformat-security
    -Wno-unused-parameter
    -fstack-protector-strong
    -fno-strict-overflow
    -mwindows
    -static-libgcc
    -static-libstdc++
    -Wl,--gc-sections
    -Wl,--nxcompat
    -Wl,--dynamicbase
    -Wl,--high-entropy-va
    -Wl,--tsaware
  )
fi

build_target() {
  local name="$1"
  local cpp="$2"
  local rc="$3"
  shift 3
  local defs=()
  local libs=()
  for arg in "$@"; do
    case "$arg" in
      -D*) defs+=("$arg") ;;
      *) libs+=("$arg") ;;
    esac
  done
  local cpp_paths=()
  local one_cpp
  for one_cpp in $cpp; do cpp_paths+=("$SCRIPT_DIR/$one_cpp"); done
  local res_obj="$OUT_DIR/${name}.res.o"
  echo "--> Building Windows PE template: ${name}"
  (cd "$SCRIPT_DIR" && "$WINDRES" "$rc" -O coff -o "$res_obj")
  if [ "$USE_LLVM_UCRT" -eq 1 ]; then
    clang++ "${COMMON_FLAGS[@]}" "${defs[@]}" \
      -I"$SCRIPT_DIR" \
      "$SCRIPT_DIR/ucrt-entry.cpp" \
      "${cpp_paths[@]}" \
      "$SCRIPT_DIR/ucrt-end.cpp" \
      "$res_obj" \
      -o "$OUT_DIR/$name" \
      "${libs[@]}" \
      "$LIBSTDCXX" \
      "$LIBGCC" \
      -lucrtbase \
      -lkernel32 \
      -luser32
  else
    "$CXX" "${COMMON_FLAGS[@]}" "${defs[@]}" \
      -I"$SCRIPT_DIR" "${cpp_paths[@]}" "$res_obj" \
      -o "$OUT_DIR/$name" \
      "${libs[@]}"
  fi
  rm -f "$res_obj"
}

BUILD_PIDS=()
BUILD_FAILED=0

wait_for_slot() {
  while [ "${#BUILD_PIDS[@]}" -ge "$JOBS" ]; do
    local new_pids=()
    local reaped=0
    for pid in "${BUILD_PIDS[@]}"; do
      if kill -0 "$pid" 2>/dev/null; then
        new_pids+=("$pid")
      else
        if ! wait "$pid"; then BUILD_FAILED=1; fi
        reaped=1
      fi
    done
    BUILD_PIDS=("${new_pids[@]}")
    if [ "$reaped" -eq 0 ]; then
      sleep 0.2
    fi
  done
}

wait_all_builds() {
  for pid in "${BUILD_PIDS[@]}"; do
    if ! wait "$pid"; then BUILD_FAILED=1; fi
  done
  BUILD_PIDS=()
  if [ "$BUILD_FAILED" -ne 0 ]; then
    echo "[!] ERROR: One or more Windows PE template builds failed." >&2
    exit 1
  fi
}

echo "[INFO] Compiling 5 Windows PE templates in parallel (max jobs: $JOBS)"

wait_for_slot
build_target "vitrine-companion-template.exe" "vitrine-companion.cpp" "vitrine-companion.rc" \
  -lwinhttp -lwintrust -lcrypt32 -lnetapi32 -ladvapi32 -liphlpapi -lws2_32 -lwtsapi32 -lcomctl32 -lshell32 -luser32 -lgdi32 -lole32 -loleaut32 -luuid -lbcrypt &
BUILD_PIDS+=($!)

wait_for_slot
build_target "vitrine-tray-template.exe" "vitrine-tray.cpp" "vitrine-tray.rc" \
  -lwinhttp -ladvapi32 -liphlpapi -lws2_32 -lshell32 -luser32 -lgdi32 -lole32 -lgdiplus -lcomdlg32 &
BUILD_PIDS+=($!)

wait_for_slot
build_target "vitrine-installer-template.exe" "vitrine-installer.cpp" "vitrine-installer.rc" \
  -lwinhttp -lwintrust -lcrypt32 -lnetapi32 -ladvapi32 -liphlpapi -lws2_32 -lcomctl32 -lshell32 -luser32 -lgdi32 -lbcrypt &
BUILD_PIDS+=($!)

wait_for_slot
build_target "vitrine-companion-setup-template.exe" "vitrine-installer.cpp" "vitrine-companion-setup.rc" \
  -DVITRINE_COMPANION_ONLY_DEFAULT -lwinhttp -lwintrust -lcrypt32 -lnetapi32 -ladvapi32 -liphlpapi -lws2_32 -lcomctl32 -lshell32 -luser32 -lgdi32 -lbcrypt &
BUILD_PIDS+=($!)

wait_for_slot
# QuickSupport is one program: the launcher/toolbar plus the companion and tray code built in.
build_target "vitrine-quicksupport-template.exe" "vitrine-quicksupport.cpp qs-embed-companion.cpp qs-embed-tray.cpp" "vitrine-quicksupport.rc" \
  -lwinhttp -lwintrust -lcrypt32 -lnetapi32 -ladvapi32 -liphlpapi -lws2_32 -lwtsapi32 -lcomctl32 -lshell32 -luser32 -lgdi32 -lole32 -loleaut32 -luuid -lgdiplus -lcomdlg32 -lbcrypt &
BUILD_PIDS+=($!)

wait_all_builds

echo "[OK] Built all 5 native Windows PE templates in $OUT_DIR"
