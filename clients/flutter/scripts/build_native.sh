#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$FLUTTER_DIR/../.." && pwd)"

cd "$REPO_ROOT"
cargo build --release -p iw_ffi

OS="$(uname -s)"
case "$OS" in
  Linux)
    echo "Built $REPO_ROOT/target/release/libironwarden_ffi.so"
    ;;
  Darwin)
    echo "Built $REPO_ROOT/target/release/libironwarden_ffi.dylib"
    ;;
  *)
    echo "Built release iw_ffi library under $REPO_ROOT/target/release/"
    ;;
esac
