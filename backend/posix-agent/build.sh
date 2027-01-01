#!/usr/bin/env bash
# ==============================================================================
# Vitrine RMM Combined POSIX Native Agent Builder (Linux Desktop, Headless, macOS)
# Compiles dependency-free C++17 binaries into backend/dist/posix-agents/
# using runtime dlopen() for OpenSSL/WSS with zero -lssl build requirement.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$BACKEND_DIR/dist/posix-agents"
SRC="$SCRIPT_DIR/vitrine-posix-agent.cpp"
AGENT_IMPL="${VITRINE_AGENT_IMPL:-cpp}"

mkdir -p "$OUT_DIR"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

if [ "$AGENT_IMPL" = "rust" ]; then
  AGENTS_DIR="$(cd "$BACKEND_DIR/../agents" && pwd)"
  if ! command -v cargo >/dev/null 2>&1; then
    echo "[!] ERROR: cargo not found; cannot build Rust POSIX native agents." >&2
    exit 1
  fi

  build_rust_pair() {
    local rust_target="$1"
    local arch_tag="$2"
    echo "[*] Building Rust Linux Desktop agent ($rust_target) -> vitrine-agent-linux-$arch_tag"
    (cd "$AGENTS_DIR" && cargo build --release --target "$rust_target" -p vitrine-agent-posix)
    cp "$AGENTS_DIR/target/$rust_target/release/vitrine-agent-posix" "$OUT_DIR/vitrine-agent-linux-$arch_tag"
    chmod 755 "$OUT_DIR/vitrine-agent-linux-$arch_tag"

    echo "[*] Building Rust Linux Headless agent ($rust_target) -> vitrine-agent-linux-headless-$arch_tag"
    (cd "$AGENTS_DIR" && cargo build --release --no-default-features --target "$rust_target" -p vitrine-agent-posix)
    cp "$AGENTS_DIR/target/$rust_target/release/vitrine-agent-posix" "$OUT_DIR/vitrine-agent-linux-headless-$arch_tag"
    chmod 755 "$OUT_DIR/vitrine-agent-linux-headless-$arch_tag"
  }

  if [ "$HOST_OS" = "Linux" ]; then
    build_rust_pair "x86_64-unknown-linux-gnu" "x86_64"
    if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
      build_rust_pair "aarch64-unknown-linux-gnu" "arm64"
    else
      echo "[*] Skipping Rust Linux ARM64 cross-build (aarch64-linux-gnu-gcc not found)."
    fi
  elif [ "$HOST_OS" = "Darwin" ]; then
    echo "[*] Building Rust macOS Universal native agent -> vitrine-agent-macos-universal"
    (cd "$AGENTS_DIR" && cargo build --release --target aarch64-apple-darwin -p vitrine-agent-posix)
    (cd "$AGENTS_DIR" && cargo build --release --target x86_64-apple-darwin -p vitrine-agent-posix)
    if command -v lipo >/dev/null 2>&1; then
      lipo -create \
        "$AGENTS_DIR/target/aarch64-apple-darwin/release/vitrine-agent-posix" \
        "$AGENTS_DIR/target/x86_64-apple-darwin/release/vitrine-agent-posix" \
        -output "$OUT_DIR/vitrine-agent-macos-universal"
      chmod 755 "$OUT_DIR/vitrine-agent-macos-universal"
    else
      echo "[!] ERROR: lipo not found for macOS universal binary." >&2
      exit 1
    fi
  else
    echo "[*] Rust POSIX agent builder skipped on unsupported host OS: $HOST_OS"
  fi

  ls -lh "$OUT_DIR" || true
  exit 0
fi

pick_cxx() {
  for cand in clang++ g++ c++; do
    if command -v "$cand" >/dev/null 2>&1; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

CXX_BIN="$(pick_cxx || true)"
if [ -z "$CXX_BIN" ]; then
  echo "[!] WARNING: No C++17 compiler (g++/clang++) found; cannot build POSIX native agents." >&2
  exit 1
fi

if [ "$HOST_OS" = "Linux" ]; then
  JOBS="${VITRINE_BUILD_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
  if ! [[ "$JOBS" =~ ^[0-9]+$ ]] || [ "$JOBS" -lt 1 ]; then JOBS=4; fi
  COMMON_FLAGS=(-std=c++17 -O2 -Wall -Wextra -Wno-unused-result -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -Wl,-z,noexecstack -I"$SCRIPT_DIR" -pthread -ldl)
  ARCH_TAG="x86_64"
  if [ "$HOST_ARCH" = "aarch64" ] || [ "$HOST_ARCH" = "arm64" ]; then
    ARCH_TAG="arm64"
  fi

  POSIX_PIDS=()
  POSIX_FAILED=0
  posix_wait_slot() {
    while [ "${#POSIX_PIDS[@]}" -ge "$JOBS" ]; do
      local new_pids=()
      local reaped=0
      for pid in "${POSIX_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
          new_pids+=("$pid")
        else
          if ! wait "$pid"; then POSIX_FAILED=1; fi
          reaped=1
        fi
      done
      POSIX_PIDS=("${new_pids[@]}")
      if [ "$reaped" -eq 0 ]; then
        sleep 0.2
      fi
    done
  }
  posix_wait_all() {
    for pid in "${POSIX_PIDS[@]}"; do
      if ! wait "$pid"; then POSIX_FAILED=1; fi
    done
    POSIX_PIDS=()
    if [ "$POSIX_FAILED" -ne 0 ]; then
      echo "[!] ERROR: One or more POSIX native agent builds failed." >&2
      exit 1
    fi
  }

  echo "[*] Building Linux native agents in parallel (max jobs: $JOBS, cxx: $CXX_BIN)..."
  posix_wait_slot
  "$CXX_BIN" "${COMMON_FLAGS[@]}" "$SRC" -o "$OUT_DIR/vitrine-agent-linux-$ARCH_TAG" &
  POSIX_PIDS+=($!)

  posix_wait_slot
  "$CXX_BIN" "${COMMON_FLAGS[@]}" -DVITRINE_HEADLESS_ONLY "$SRC" -o "$OUT_DIR/vitrine-agent-linux-headless-$ARCH_TAG" &
  POSIX_PIDS+=($!)

  if [ "$ARCH_TAG" = "x86_64" ] && command -v aarch64-linux-gnu-g++ >/dev/null 2>&1; then
    echo "[*] Cross-compiling Linux ARM64 native agents..."
    posix_wait_slot
    aarch64-linux-gnu-g++ "${COMMON_FLAGS[@]}" "$SRC" -o "$OUT_DIR/vitrine-agent-linux-arm64" &
    POSIX_PIDS+=($!)
    posix_wait_slot
    aarch64-linux-gnu-g++ "${COMMON_FLAGS[@]}" -DVITRINE_HEADLESS_ONLY "$SRC" -o "$OUT_DIR/vitrine-agent-linux-headless-arm64" &
    POSIX_PIDS+=($!)
  elif [ "$ARCH_TAG" = "arm64" ] && command -v x86_64-linux-gnu-g++ >/dev/null 2>&1; then
    echo "[*] Cross-compiling Linux x86_64 native agents..."
    posix_wait_slot
    x86_64-linux-gnu-g++ "${COMMON_FLAGS[@]}" "$SRC" -o "$OUT_DIR/vitrine-agent-linux-x86_64" &
    POSIX_PIDS+=($!)
    posix_wait_slot
    x86_64-linux-gnu-g++ "${COMMON_FLAGS[@]}" -DVITRINE_HEADLESS_ONLY "$SRC" -o "$OUT_DIR/vitrine-agent-linux-headless-x86_64" &
    POSIX_PIDS+=($!)
  fi

  posix_wait_all

  MAC_UNIVERSAL_OUT="$OUT_DIR/vitrine-agent-macos-universal"
  PREBUILT_MAC="$SCRIPT_DIR/prebuilt/vitrine-agent-macos-universal"
  OSX_LIPO="$(command -v lipo || command -v llvm-lipo || true)"
  if command -v oa64-clang++ >/dev/null 2>&1 && command -v o64-clang++ >/dev/null 2>&1 && [ -n "$OSX_LIPO" ]; then
    echo "[*] Cross-compiling macOS Universal native agent via osxcross..."
    MAC_FLAGS=(-std=c++17 -O2 -fno-vectorize -fno-slp-vectorize -mmacosx-version-min=12.0 -Wall -Wextra -Wno-unused-result -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -I"$SCRIPT_DIR" -pthread -ldl)
    MAC_FRAMEWORKS=(-framework CoreGraphics -framework CoreFoundation -framework ApplicationServices)
    oa64-clang++ "${MAC_FLAGS[@]}" "$SRC" "${MAC_FRAMEWORKS[@]}" -o "$OUT_DIR/.mac-arm64.tmp"
    o64-clang++ "${MAC_FLAGS[@]}" "$SRC" "${MAC_FRAMEWORKS[@]}" -o "$OUT_DIR/.mac-x86_64.tmp"
    "$OSX_LIPO" -create "$OUT_DIR/.mac-arm64.tmp" "$OUT_DIR/.mac-x86_64.tmp" -output "$MAC_UNIVERSAL_OUT"
    rm -f "$OUT_DIR/.mac-arm64.tmp" "$OUT_DIR/.mac-x86_64.tmp"
    chmod 755 "$MAC_UNIVERSAL_OUT"
  elif [ -f "$PREBUILT_MAC" ]; then
    echo "[*] Copying prebuilt macOS Universal native agent -> $MAC_UNIVERSAL_OUT"
    cp "$PREBUILT_MAC" "$MAC_UNIVERSAL_OUT"
    chmod 755 "$MAC_UNIVERSAL_OUT"
  else
    echo "[*] Skipping macOS Universal native build on Linux (requires Xcode SDK via osxcross or prebuilt $PREBUILT_MAC)."
  fi
elif [ "$HOST_OS" = "Darwin" ]; then
  COMMON_FLAGS=(-std=c++17 -O2 -fno-vectorize -fno-slp-vectorize -mmacosx-version-min=12.0 -Wall -Wextra -Wno-unused-result -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -I"$SCRIPT_DIR" -pthread -ldl)
  MAC_FRAMEWORKS=(-framework CoreGraphics -framework CoreFoundation -framework ApplicationServices)
  echo "[*] Building macOS Universal native agent -> vitrine-agent-macos-universal"
  if "$CXX_BIN" "${COMMON_FLAGS[@]}" -arch arm64 "$SRC" "${MAC_FRAMEWORKS[@]}" -o "$OUT_DIR/.mac-arm64.tmp" 2>/dev/null &&
     "$CXX_BIN" "${COMMON_FLAGS[@]}" -arch x86_64 "$SRC" "${MAC_FRAMEWORKS[@]}" -o "$OUT_DIR/.mac-x86_64.tmp" 2>/dev/null &&
     command -v lipo >/dev/null 2>&1; then
    lipo -create "$OUT_DIR/.mac-arm64.tmp" "$OUT_DIR/.mac-x86_64.tmp" -output "$OUT_DIR/vitrine-agent-macos-universal"
    rm -f "$OUT_DIR/.mac-arm64.tmp" "$OUT_DIR/.mac-x86_64.tmp"
  else
    rm -f "$OUT_DIR/.mac-arm64.tmp" "$OUT_DIR/.mac-x86_64.tmp"
    "$CXX_BIN" "${COMMON_FLAGS[@]}" "$SRC" "${MAC_FRAMEWORKS[@]}" -o "$OUT_DIR/vitrine-agent-macos-universal"
  fi
  chmod 755 "$OUT_DIR/vitrine-agent-macos-universal"

  HELPER_SRC="$BACKEND_DIR/macos-helper/VitrineHelper.swift"
  if [ -f "$HELPER_SRC" ] && command -v swiftc >/dev/null 2>&1; then
    echo "[*] Building macOS Swift Menu Bar & Capture Helper -> VitrineHelper"
    SWIFT_FRAMEWORKS=(-framework Cocoa -framework AVFoundation -framework CoreGraphics -framework CoreMedia -framework CoreVideo -framework CoreImage -framework VideoToolbox -framework ApplicationServices -framework ImageIO -Xlinker -weak_framework -Xlinker ScreenCaptureKit)
    if swiftc -O -parse-as-library -target arm64-apple-macosx12.0 "${SWIFT_FRAMEWORKS[@]}" "$HELPER_SRC" -o "$OUT_DIR/.helper-arm64.tmp" 2>/dev/null &&
       swiftc -O -parse-as-library -target x86_64-apple-macosx12.0 "${SWIFT_FRAMEWORKS[@]}" "$HELPER_SRC" -o "$OUT_DIR/.helper-x86_64.tmp" 2>/dev/null &&
       command -v lipo >/dev/null 2>&1; then
      lipo -create "$OUT_DIR/.helper-arm64.tmp" "$OUT_DIR/.helper-x86_64.tmp" -output "$OUT_DIR/VitrineHelper"
      rm -f "$OUT_DIR/.helper-arm64.tmp" "$OUT_DIR/.helper-x86_64.tmp"
    else
      rm -f "$OUT_DIR/.helper-arm64.tmp" "$OUT_DIR/.helper-x86_64.tmp"
      swiftc -O -parse-as-library -target "${HOST_ARCH}-apple-macosx12.0" "${SWIFT_FRAMEWORKS[@]}" "$HELPER_SRC" -o "$OUT_DIR/VitrineHelper"
    fi
    chmod 755 "$OUT_DIR/VitrineHelper"
  fi
else
  echo "[*] POSIX agent builder skipped on unsupported host OS: $HOST_OS"
fi

ls -lh "$OUT_DIR" || true

