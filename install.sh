#!/bin/sh
# Install athena. One command does everything: it installs missing tools (git, a C compiler,
# Rust), fetches the source, builds it and installs it for the current user.
# Run it again at any time to update: it pulls the latest source and rebuilds.
#
#   curl -fsSL https://raw.githubusercontent.com/tharunpista/athena/main/install.sh | sh
#
# Options (environment variables):
#   PREFIX=/some/dir   install to /some/dir/bin        (default: ~/.local)
#   ATHENA_SRC=/dir    where the source is kept         (default: ~/.local/src/athena)
#   ATHENA_REPO=url    repository to clone               (default: the official repository)
set -eu

REPO="${ATHENA_REPO:-https://github.com/tharunpista/athena.git}"
SRC="${ATHENA_SRC:-$HOME/.local/src/athena}"
PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
MIN_RUST="1.89"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# sudo only when we are not root; package installs need it.
as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

# Install the named system packages with whatever package manager this machine has.
# $1 = apt-style name list, $2 = dnf/zypper list, $3 = pacman list (all space separated).
system_install() {
    if have apt-get; then
        as_root apt-get update -qq
        # shellcheck disable=SC2086
        as_root apt-get install -y -qq $1
    elif have dnf; then
        # shellcheck disable=SC2086
        as_root dnf install -y $2
    elif have pacman; then
        # shellcheck disable=SC2086
        as_root pacman -S --needed --noconfirm $3
    elif have zypper; then
        # shellcheck disable=SC2086
        as_root zypper --non-interactive install $2
    else
        die "no supported package manager found. Install git, a C compiler (gcc), make, pkg-config and curl, then run this again."
    fi
}

ensure_tools() {
    case "$(uname -s)" in
        Darwin)
            if ! xcode-select -p >/dev/null 2>&1; then
                say "installing Xcode command line tools (a system dialog may open)..."
                xcode-select --install >/dev/null 2>&1 || true
                die "finish the Xcode command line tools install in the dialog, then run this command again"
            fi
            ;;
        Linux)
            missing=""
            have git || missing="$missing git"
            have cc || missing="$missing cc"
            have curl || missing="$missing curl"
            if [ -n "$missing" ]; then
                say "installing:$missing (may ask for your password once)..."
                system_install "git build-essential pkg-config curl ca-certificates" \
                               "git gcc make pkgconf-pkg-config curl" \
                               "git base-devel curl"
            fi
            ;;
        *) die "unsupported system: $(uname -s). Use install.ps1 on Windows." ;;
    esac
    have git || die "git is still missing after installation"
    have cc || die "a C compiler is still missing after installation"
    have curl || die "curl is still missing after installation"
}

# Rust >= MIN_RUST from rustup, installed for this user (no root needed).
version_ok() {
    v=$(rustc --version 2>/dev/null | awk '{print $2}')
    [ -n "$v" ] || return 1
    [ "$(printf '%s\n%s\n' "$MIN_RUST" "$v" | sort -V | head -n1)" = "$MIN_RUST" ]
}

ensure_rust() {
    [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
    if ! have cargo; then
        say "installing Rust with rustup (for your user only)..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
        . "$HOME/.cargo/env"
    fi
    if ! version_ok; then
        say "updating Rust to $MIN_RUST or newer..."
        rustup update stable
        . "$HOME/.cargo/env"
        version_ok || die "Rust $MIN_RUST or newer is required"
    fi
}

# Use the checkout this script sits in when there is one; otherwise fetch the source.
ensure_source() {
    here="$(cd "$(dirname "$0")" 2>/dev/null && pwd)" || here=""
    if [ -n "$here" ] && [ -f "$here/Cargo.toml" ] && grep -q '^name = "athena"' "$here/Cargo.toml"; then
        SRC="$here"
        say "using the source in $SRC"
        return
    fi
    if [ -d "$SRC/.git" ]; then
        say "updating the source in $SRC..."
        git -C "$SRC" pull --ff-only
    else
        say "downloading the source to $SRC..."
        mkdir -p "$(dirname "$SRC")"
        git clone --depth 1 "$REPO" "$SRC"
    fi
}

say "== 1/4 build tools"
ensure_tools
say "== 2/4 Rust"
ensure_rust
say "rust: $(rustc --version)"
say "== 3/4 source"
ensure_source

say "== 4/4 building athena (a few minutes the first time)"
cd "$SRC"
cargo build --release --locked

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
mkdir -p "$BIN_DIR"
install -m 755 "$TARGET_DIR/release/athena" "$BIN_DIR/athena"

"$BIN_DIR/athena" --version
say "installed: $BIN_DIR/athena"
say ""
say "done. Set your API key, then start athena:"
say "  athena auth login openai --from-env OPENAI_API_KEY"
say "  athena"

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) say ""
       say "$BIN_DIR is not on your PATH. Add this line to ~/.bashrc or ~/.zshrc, then open a new terminal:"
       say "  export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac
