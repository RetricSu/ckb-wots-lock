#!/usr/bin/env bash
# Build production RISC-V contract ELFs (CUSTOM_RUSTFLAGS="" / no debug-assertions, matching
# `make deploy-testnet` and the deployed Pudge Testnet wots-c-lock binary of 48,504 B).
#
# Space-path safe: uses direct cargo + llvm-objcopy instead of `make -C contracts/*` (which splits `$(TOP)` on spaces)
# and explicitly probes that clang can compile `--target=riscv64` (Apple's /usr/bin/clang cannot).
#
# Output: build/release-nodebug/{wots-c-lock,wots-plus-lock} (does not touch build/release/).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

can_compile_riscv() {
  local c="$1"
  local tmpc
  tmpc="$(mktemp /tmp/woov-clang-probe-XXXX.c)"
  echo "int woov_probe(void) { return 0; }" > "$tmpc"
  local ok=1
  if "$c" --target=riscv64 -march=rv64imac -nostdlib -c "$tmpc" -o "${tmpc%.c}.o" >/dev/null 2>&1; then
    ok=0
  fi
  rm -f "$tmpc" "${tmpc%.c}.o"
  return "$ok"
}

CLANG_BIN="${CLANG:-}"
if [ -z "$CLANG_BIN" ]; then
  BREW_PREFIX="$(brew --prefix 2>/dev/null || true)"
  CANDIDATES=()
  if [ -n "$BREW_PREFIX" ]; then
    for d in llvm@18 llvm@22 llvm@21 llvm@20 llvm llvm@19 llvm@17; do
      CANDIDATES+=("$BREW_PREFIX/opt/$d/bin/clang")
    done
  fi
  CANDIDATES+=(clang-20 clang-19 clang-18 clang-17 clang)
  for c in "${CANDIDATES[@]}"; do
    if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then
      if can_compile_riscv "$c"; then
        CLANG_BIN="$c"
        break
      fi
    fi
  done
fi

if [ -z "$CLANG_BIN" ] || ! can_compile_riscv "$CLANG_BIN"; then
  echo "error: no clang with riscv64 target support found; set CLANG=/path/to/llvm/clang" >&2
  exit 1
fi

# Resolve symlink directory so sibling llvm-objcopy / llvm-ar are found (e.g. Homebrew opt/llvm@18).
CLANG_RESOLVED="$(cd "$(dirname "$CLANG_BIN")" && pwd)/$(basename "$CLANG_BIN")"
OBJCOPY_BIN="$(dirname "$CLANG_RESOLVED")/llvm-objcopy"
if [ ! -x "$OBJCOPY_BIN" ]; then
  OBJCOPY_BIN="$(command -v llvm-objcopy || true)"
fi
if [ -z "$OBJCOPY_BIN" ]; then
  echo "error: llvm-objcopy not found" >&2
  exit 1
fi

"$CLANG_BIN" --version | head -n 1
export CLANG="$CLANG_BIN"
export TARGET_CC="$CLANG_BIN"
export TARGET_AR="$(dirname "$CLANG_RESOLVED")/llvm-ar"

# Same RUSTFLAGS as contracts/*/Makefile with CUSTOM_RUSTFLAGS="" (deploy-testnet profile).
RUSTFLAGS="-C target-feature=+zba,+zbb,+zbc,+zbs -C passes=lower-atomic" \
  CARGO_TARGET_DIR="$ROOT_DIR/target/prod-contracts" \
  cargo build --target=riscv64imac-unknown-none-elf --release -p wots-c-lock -p wots-plus-lock

mkdir -p "$ROOT_DIR/build/release-nodebug"
for b in wots-c-lock wots-plus-lock; do
  cp "$ROOT_DIR/target/prod-contracts/riscv64imac-unknown-none-elf/release/$b" "$ROOT_DIR/build/release-nodebug/$b"
  "$OBJCOPY_BIN" --strip-debug --strip-all "$ROOT_DIR/build/release-nodebug/$b"
  echo "$b: $(wc -c < "$ROOT_DIR/build/release-nodebug/$b" | tr -d ' ') bytes -> $ROOT_DIR/build/release-nodebug/$b"
done
