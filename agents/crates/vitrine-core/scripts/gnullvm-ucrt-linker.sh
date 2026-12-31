#!/usr/bin/env bash
set -euo pipefail

# Cross-linker wrapper for x86_64-pc-windows-gnullvm on Debian/Ubuntu mingw-w64 hosts:
# - Maps -lmsvcrt to -lucrtbase so every PE binary and cdylib imports ucrtbase.dll (ZERO msvcrt.dll).
# - Maps -lunwind to -lgcc_eh when llvm-mingw's libunwind.a is not installed.
# - Drops GCC/clang-unsupported driver flags forwarded by rustc (-nolibc, --unwindlib=none).

MINGW_LIB="/usr/x86_64-w64-mingw32/lib"
HAS_SYS_UNWIND=0
if [ -f "$MINGW_LIB/libunwind.a" ]; then
  HAS_SYS_UNWIND=1
fi

GCC_LIB_DIR=""
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  GCC_EH_PATH="$(x86_64-w64-mingw32-gcc -print-file-name=libgcc_eh.a 2>/dev/null || true)"
  if [ -n "$GCC_EH_PATH" ] && [ -f "$GCC_EH_PATH" ]; then
    GCC_LIB_DIR="$(dirname "$GCC_EH_PATH")"
  fi
fi

ARGS=()
for arg in "$@"; do
  case "$arg" in
    -nolibc|--unwindlib=none)
      ;;
    -lmsvcrt)
      if [ -f "$MINGW_LIB/libucrtbase.a" ]; then
        ARGS+=("-lucrtbase")
      else
        ARGS+=("$arg")
      fi
      ;;
    -lunwind)
      if [ "$HAS_SYS_UNWIND" -eq 0 ] && [ -n "$GCC_LIB_DIR" ]; then
        ARGS+=("-lgcc_eh")
      else
        ARGS+=("$arg")
      fi
      ;;
    *)
      ARGS+=("$arg")
      ;;
  esac
done

EXTRA_LIBS=()
if [ -d "$MINGW_LIB" ]; then
  EXTRA_LIBS+=("-L$MINGW_LIB")
fi
if [ -n "$GCC_LIB_DIR" ]; then
  EXTRA_LIBS+=("-L$GCC_LIB_DIR")
fi

exec clang \
  --target=x86_64-w64-mingw32 \
  -fuse-ld=lld \
  -Wno-unused-command-line-argument \
  "${EXTRA_LIBS[@]}" \
  "${ARGS[@]}"
