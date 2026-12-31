#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

cargo build --release

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    SRC="$SCRIPT_DIR/target/release/libvitrine_native.so"
    DEST="$SCRIPT_DIR/vitrine-native.linux-x64-gnu.node"
    ;;
  Linux-aarch64|Linux-arm64)
    SRC="$SCRIPT_DIR/target/release/libvitrine_native.so"
    DEST="$SCRIPT_DIR/vitrine-native.linux-arm64-gnu.node"
    ;;
  Darwin-arm64)
    SRC="$SCRIPT_DIR/target/release/libvitrine_native.dylib"
    DEST="$SCRIPT_DIR/vitrine-native.darwin-arm64.node"
    ;;
  Darwin-x86_64)
    SRC="$SCRIPT_DIR/target/release/libvitrine_native.dylib"
    DEST="$SCRIPT_DIR/vitrine-native.darwin-x64.node"
    ;;
  *)
    echo "Unsupported platform: $(uname -s)-$(uname -m)" >&2
    exit 1
    ;;
esac

cp -f "$SRC" "$DEST"
echo "Built $DEST"
