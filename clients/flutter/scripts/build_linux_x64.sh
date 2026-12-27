#!/usr/bin/env bash
# Builds the native Linux x86_64 IronWarden desktop bundle
# embedding libironwarden_ffi.so inside bundle/lib/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${FLUTTER_DIR}/../.." && pwd)"
OUT_TAR="${1:-${REPO_ROOT}/ironwarden-v1.4.0-linux-x64.tar.gz}"

echo "=== 1. Build Rust FFI .so for Linux x86_64 ==="
cd "${REPO_ROOT}"
cargo build --release -p iw_ffi

SO_SRC="${REPO_ROOT}/target/release/libironwarden_ffi.so"
if [ ! -f "${SO_SRC}" ]; then
  echo "ERROR: Expected shared library not found at ${SO_SRC}" >&2
  exit 1
fi
file "${SO_SRC}"

echo "=== 2. Build Flutter Linux Release App ==="
cd "${FLUTTER_DIR}"
flutter config --enable-linux-desktop
flutter pub get
flutter build linux --release

BUNDLE_DIR="${FLUTTER_DIR}/build/linux/x64/release/bundle"
if [ ! -x "${BUNDLE_DIR}/ironwarden_app" ]; then
  echo "ERROR: Expected Linux binary not found at ${BUNDLE_DIR}/ironwarden_app" >&2
  exit 1
fi

echo "=== 3. Embed libironwarden_ffi.so & Package Tarball ==="
mkdir -p "${BUNDLE_DIR}/lib"
cp -f "${SO_SRC}" "${BUNDLE_DIR}/lib/libironwarden_ffi.so"
file "${BUNDLE_DIR}/ironwarden_app"
file "${BUNDLE_DIR}/lib/libironwarden_ffi.so"

STAGE_PARENT="$(mktemp -d)"
STAGE_DIR="${STAGE_PARENT}/ironwarden-v1.4.0-linux-x64"
cp -a "${BUNDLE_DIR}" "${STAGE_DIR}"
rm -f "${OUT_TAR}"
tar -C "${STAGE_PARENT}" -czf "${OUT_TAR}" "ironwarden-v1.4.0-linux-x64"
rm -rf "${STAGE_PARENT}"

sha256sum "${OUT_TAR}"
echo "Built Linux x64 package: ${OUT_TAR}"
