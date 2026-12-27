#!/usr/bin/env bash
# Builds a Universal macOS (Intel x86_64 + Apple Silicon arm64) IronWarden .app bundle
# embedding a lipo-merged Universal libironwarden_ffi.dylib inside Contents/Frameworks/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${FLUTTER_DIR}/../.." && pwd)"
OUT_ZIP="${1:-${REPO_ROOT}/ironwarden-v1.4.0-macos-universal.zip}"

export MACOSX_DEPLOYMENT_TARGET=12.0

echo "=== 1. Build Rust FFI dylib for x86_64-apple-darwin & aarch64-apple-darwin ==="
cd "${REPO_ROOT}"
rustup target add x86_64-apple-darwin aarch64-apple-darwin
cargo build --release -p iw_ffi --target x86_64-apple-darwin
cargo build --release -p iw_ffi --target aarch64-apple-darwin

DYLIB_X64="${REPO_ROOT}/target/x86_64-apple-darwin/release/libironwarden_ffi.dylib"
DYLIB_ARM64="${REPO_ROOT}/target/aarch64-apple-darwin/release/libironwarden_ffi.dylib"
if [ ! -f "${DYLIB_X64}" ] || [ ! -f "${DYLIB_ARM64}" ]; then
  echo "ERROR: Expected dylibs not found (${DYLIB_X64}, ${DYLIB_ARM64})" >&2
  exit 1
fi
file "${DYLIB_X64}"
file "${DYLIB_ARM64}"

echo "=== 2. Build Flutter macOS Release App (Universal x86_64 + arm64) ==="
cd "${FLUTTER_DIR}"
flutter config --enable-macos-desktop
flutter pub get
flutter build macos --release

APP_BUNDLE="${FLUTTER_DIR}/build/macos/Build/Products/Release/ironwarden_app.app"
if [ ! -d "${APP_BUNDLE}" ]; then
  echo "ERROR: Expected macOS .app bundle not found at ${APP_BUNDLE}" >&2
  exit 1
fi

echo "=== 3. Merge Universal libironwarden_ffi.dylib via lipo & Ad-Hoc Codesign ==="
FRAMEWORKS_DIR="${APP_BUNDLE}/Contents/Frameworks"
mkdir -p "${FRAMEWORKS_DIR}"
lipo -create "${DYLIB_X64}" "${DYLIB_ARM64}" -output "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"
install_name_tool -id "@rpath/libironwarden_ffi.dylib" "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "=== 4. Verify Universal Mach-O Architectures & Package Zip ==="
file "${APP_BUNDLE}/Contents/MacOS/ironwarden_app"
file "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"
lipo -info "${FRAMEWORKS_DIR}/libironwarden_ffi.dylib"

rm -f "${OUT_ZIP}"
ditto -c -k --sequesterRsrc --keepParent "${APP_BUNDLE}" "${OUT_ZIP}"
shasum -a 256 "${OUT_ZIP}"
echo "Built Universal macOS package: ${OUT_ZIP}"
