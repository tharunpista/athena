#!/bin/sh
# Build athena from source and install it for the current user (Linux and macOS).
# Usage: sh install.sh            (installs to ~/.local/bin)
#        PREFIX=/opt/athena sh install.sh
set -eu

PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: Rust is not installed. Install it from https://rustup.rs, then run this again." >&2
    exit 1
fi

cd "$(dirname "$0")"
cargo build --release --locked

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
mkdir -p "$BIN_DIR"
install -m 755 "$TARGET_DIR/release/athena" "$BIN_DIR/athena"

"$BIN_DIR/athena" --version
echo "installed: $BIN_DIR/athena"

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "add this to your shell profile to use athena everywhere:"
       echo "  export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac
