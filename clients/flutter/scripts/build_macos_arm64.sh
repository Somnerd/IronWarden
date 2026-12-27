#!/usr/bin/env bash
# Builds the native Apple Silicon Mac (aarch64-apple-darwin) IronWarden desktop app bundle
# embedding libironwarden_ffi.dylib inside ironwarden_app.app/Contents/Frameworks/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${FLUTTER_DIR}/../.." && pwd)"
OUT_ZIP="${1:-${REPO_ROOT}/ironwarden-v1.4.0-macos-arm64.zip}"

echo "=== 1. Build Rust FFI dylib for aarch64-apple-darwin ==="
cd "${REPO_ROOT}"
rustup target add aarch64-apple-darwin
cargo build --release -p iw_ffi --target aarch64-apple-darwin

DYLIB_SRC="${REPO_ROOT}/target/aarch64-apple-darwin/release/libironwarden_ffi.dylib"
if [ ! -f "${DYLIB_SRC}" ]; then
  echo "ERROR: Expected dylib not found at ${DYLIB_SRC}" >&2
  exit 1
fi
file "${DYLIB_SRC}"

echo "=== 2. Build Flutter macOS Release App ==="
cd "${FLUTTER_DIR}"
flutter config --enable-macos-desktop
flutter pub get
flutter build macos --release

APP_BUNDLE="${FLUTTER_DIR}/build/macos/Build/Products/Release/ironwarden_app.app"
if [ ! -d "${APP_BUNDLE}" ]; then
  echo "ERROR: Expected macOS .app bundle not found at ${APP_BUNDLE}" >&2
  exit 1
fi

echo "=== 3. Embed libironwarden_ffi.dylib & Ad-Hoc Codesign ==="
FRAMEWORKS_DIR="${APP_BUNDLE}/Contents/Frameworks"
mkdir -p "${FRAMEWORKS_DIR}"
cp -f "${DYLIB_SRC}" "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"
install_name_tool -id "@rpath/libironwarden_ffi.dylib" "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "=== 4. Verify Mach-O Architecture & Package Zip ==="
file "${APP_BUNDLE}/Contents/MacOS/ironwarden_app"
file "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"

rm -f "${OUT_ZIP}"
ditto -c -k --sequesterRsrc --keepParent "${APP_BUNDLE}" "${OUT_ZIP}"
shasum -a 256 "${OUT_ZIP}"
echo "Built Apple Silicon Mac package: ${OUT_ZIP}"
