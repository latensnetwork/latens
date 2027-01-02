#!/bin/bash
# Release build of latens without the builder's folder names in the program.
# usage: packaging/cargo_release.sh [cargo build options, e.g. --target x86_64-unknown-linux-musl]
# Rust normally writes the full path of every source file into the program (for error messages), and that path
# contains the user name. cargo's own `trim-paths` setting is not stable yet, so the paths are replaced here.
# Flags already in RUSTFLAGS (Windows: +crt-static) are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -n "${LATENS_REHEARSAL_UPDATE_KEY+x}${LATENS_REHEARSAL_BACKUP_KEY+x}" ]; then echo "STOP: a LATENS_REHEARSAL_... key is set; not a release build"; exit 1; fi
native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s\n' "$1"; fi; }
flags=(); if [ -n "${RUSTFLAGS:-}" ]; then read -r -a flags <<< "$RUSTFLAGS"; fi
cmap=""
remap() { # FOLDER NAME; the last match wins, so the most exact folders come last
  [ -n "$1" ] || return 0
  flags+=("--remap-path-prefix=$(native "$1")=$2")
  case "$1" in *" "*) ;; *) cmap="$cmap -ffile-prefix-map=$1=$2" ;; esac
}
remap "$HOME" home
remap "${RUSTUP_HOME:-$HOME/.rustup}" rustup
remap "$(rustc --print sysroot)" rust
remap "${CARGO_HOME:-$HOME/.cargo}" cargo
remap "$(pwd -P)" latens
if [ "$(pwd)" != "$(pwd -P)" ]; then remap "$(pwd)" latens; fi
if [ -n "${CARGO_TARGET_DIR:-}" ]; then remap "$CARGO_TARGET_DIR" latens/target; fi
# Joined with the unit separator, so folder names with spaces work too.
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}"); export CARGO_ENCODED_RUSTFLAGS
export MSYS2_ENV_CONV_EXCL="CARGO_ENCODED_RUSTFLAGS"   # Git Bash must not rewrite the paths in it
export CARGO_PROFILE_RELEASE_STRIP=symbols
if ! command -v cygpath >/dev/null; then export CFLAGS="${CFLAGS:-}$cmap"; fi
rustc -V; cargo -V
cargo build --release --locked "$@"
