#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: install-mac.sh only supports macOS." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_DIR="${REPO_ROOT}/apps/wots-vault"
BUNDLE_SRC="${APP_DIR}/src-tauri/target/release/bundle/macos/WOOV.app"

if [[ -w "/Applications" ]]; then
  INSTALL_DIR="/Applications"
else
  INSTALL_DIR="${HOME}/Applications"
  mkdir -p "${INSTALL_DIR}"
fi
INSTALL_DST="${INSTALL_DIR}/WOOV.app"

echo "==> Building WOOV.app (macOS release bundle)..."
CI=true pnpm --dir "${APP_DIR}" tauri build --bundles app

if [[ ! -d "${BUNDLE_SRC}" ]]; then
  echo "Error: expected app bundle not found at ${BUNDLE_SRC}" >&2
  exit 1
fi

echo "==> Closing any running WOOV instance..."
osascript -e 'tell application "WOOV" to quit' >/dev/null 2>&1 || true
pkill -x "wots-vault" >/dev/null 2>&1 || true

echo "==> Installing WOOV.app to ${INSTALL_DST}..."
rm -rf "${INSTALL_DST}"
cp -R "${BUNDLE_SRC}" "${INSTALL_DST}"
xattr -cr "${INSTALL_DST}"

echo "==> Launching ${INSTALL_DST}..."
open "${INSTALL_DST}"
echo "Done: WOOV installed and launched from ${INSTALL_DST}"
