#!/bin/bash
# Puts one wallet download together: downloads and checks the bundled programs, copies only the files that belong
# in the package, zips them and checks the finished zip.
# usage: packaging/assemble.sh PLATFORM LATENS_PROGRAM OUT_DIR [I2PD_DIR]
#   PLATFORM   linux-x64 | windows-x64 | macos
#   I2PD_DIR   output of build_i2pd_linux_static.sh or build_i2pd_macos.sh (not for Windows)
# Writes OUT_DIR/Latens-vVERSION-PLATFORM.zip and OUT_DIR/third-party-PLATFORM.txt
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/.." && pwd)
# shellcheck source=packaging/pins.env
. "$HERE/pins.env"
PLATFORM=$1; PROGRAM=$2; mkdir -p "$3"; OUT=$(cd "$3" && pwd); I2PD_DIR=${4:-}
PY=python3; command -v python3 >/dev/null || PY=python
VER=$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
L="$W/Latens"; mkdir -p "$L/network"
export THIRD_PARTY_LOG="$OUT/third-party-$PLATFORM.txt"
echo "# Programs and source from other projects in the $PLATFORM package (SHA-256, checked before use)" > "$THIRD_PARTY_LOG"

get_tor() { # NAME PINNED_SHA256 DEST_DIR
  local f="tor-expert-bundle-$1-$TOR_V.tar.gz" d="$W/tor-$1" p
  bash "$HERE/fetch_verified.sh" "$W/$f" "tor-expert-bundle-$TOR_V" "$2" \
    "https://dist.torproject.org/torbrowser/$TOR_V/$f" \
    "https://archive.torproject.org/tor-package-archive/torbrowser/$TOR_V/$f"
  mkdir -p "$d" "$3"; tar -xzf "$W/$f" -C "$d"
  for p in tor data docs; do cp -R "$d/$p" "$3/"; done   # not debug/
}
get_yggstack() { # ASSET PINNED_SHA256 DEST_FILE
  bash "$HERE/fetch_verified.sh" "$W/$1" "yggstack-$YGG_V" "$2" \
    "https://github.com/yggdrasil-network/yggstack/releases/download/$YGG_V/$1"
  mkdir -p "$(dirname "$3")"; cp "$W/$1" "$3"
}
get_i2p_certificates() {
  local src="$I2PD_DIR/i2pd-$I2PD_V-src.tar.gz"
  bash "$HERE/check_download.sh" "$src" "i2pd-$I2PD_V-source" "$I2PD_SRC_SHA"
  mkdir -p "$W/i2p-src" "$L/i2p"; tar -xzf "$src" -C "$W/i2p-src" --strip-components=1
  cp -R "$W/i2p-src/contrib/certificates" "$L/i2p/"
}

README="README-FIRST.txt"
case "$PLATFORM" in
  linux-x64)
    get_tor linux-x86_64 "$TOR_SHA_LINUX_X86_64" "$L"
    get_yggstack yggstack-linux-amd64-static "$YGG_SHA_LINUX_AMD64_STATIC" "$L/yggdrasil/yggstack"
    get_i2p_certificates; cp "$I2PD_DIR/i2pd-$I2PD_V-linux-x86_64-static" "$L/i2p/i2pd"
    cp "$PROGRAM" "$L/latens"
    cp "$HERE/launchers/start-latens.sh" "$HERE/launchers/host-network.sh" "$L/" ;;
  windows-x64)
    get_tor windows-x86_64 "$TOR_SHA_WINDOWS_X86_64" "$L"
    cp "$PROGRAM" "$L/latens.exe"; cp "$HERE/launchers/Start Latens.bat" "$L/"
    README="README-FIRST-windows.txt" ;;
  macos)
    get_tor macos-aarch64 "$TOR_SHA_MACOS_AARCH64" "$L/tor-aarch64"
    get_tor macos-x86_64 "$TOR_SHA_MACOS_X86_64" "$L/tor-x86_64"
    get_yggstack yggstack-darwin-arm64 "$YGG_SHA_DARWIN_ARM64" "$L/yggdrasil/yggstack-aarch64"
    get_yggstack yggstack-darwin-amd64 "$YGG_SHA_DARWIN_AMD64" "$L/yggdrasil/yggstack-x86_64"
    get_i2p_certificates
    echo "openssl-$OPENSSL_V-source  $OPENSSL_SHA  (compiled into i2pd)" >> "$THIRD_PARTY_LOG"
    echo "boost-$BOOST_V-source  $BOOST_SHA  (compiled into i2pd)" >> "$THIRD_PARTY_LOG"
    cp "$I2PD_DIR/i2pd-aarch64" "$I2PD_DIR/i2pd-x86_64" "$L/i2p/"
    cp "$PROGRAM" "$L/latens"
    cp "$HERE/launchers/Start Latens.command" "$HERE/launchers/Host Network.command" "$L/"
    # Apple Silicon refuses to run a program without a valid signature. Only files that have none get a local
    # ("ad-hoc") one; that changes the file, so its new hash is written down too.
    if command -v codesign >/dev/null; then
      for f in "$L"/tor-aarch64/tor/* "$L"/tor-aarch64/tor/pluggable_transports/* "$L"/yggdrasil/yggstack-aarch64 "$L"/i2p/i2pd-* "$L/latens"; do
        if [ ! -f "$f" ] || ! file "$f" | grep -q Mach-O; then continue; fi
        codesign --verify "$f" 2>/dev/null && continue
        codesign --force --sign - --identifier "$(basename "$f")" "$f"
        echo "ad-hoc signed by our build  $(shasum -a 256 < "$f" | cut -c1-64)  ${f#"$L"/}" | tee -a "$THIRD_PARTY_LOG"
      done
    fi ;;
  *) echo "STOP: unknown platform $PLATFORM"; exit 1 ;;
esac
cp "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$ROOT/COPYRIGHT" "$L/"
cp "$HERE/$README" "$L/README-FIRST.txt"
cp "$ROOT/network-mainnet/genesis.json" "$ROOT/network-mainnet/peers.txt" "$ROOT/network-mainnet/chain-snapshot.bin" "$L/network/"
THIRD_PARTY_LOG=/dev/null bash "$HERE/check_download.sh" "$L/network/genesis.json" "mainnet genesis" "$GENESIS_SHA"

ZIP="$OUT/Latens-v$VER-$PLATFORM.zip"
SOURCE_DATE_EPOCH=$(git -C "$ROOT" log -1 --format=%ct); export SOURCE_DATE_EPOCH
"$PY" -I "$HERE/package_tool.py" zip "$L" "$ZIP"
if ! "$PY" -I "$HERE/package_tool.py" check "$PLATFORM" "$ZIP"; then rm -f "$ZIP"; echo "Zip deleted."; exit 1; fi
ls -l "$OUT"
