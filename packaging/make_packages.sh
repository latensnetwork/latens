#!/bin/bash
# Builds the one-click friend packages (Windows x64, macOS universal, Linux x64 static).
# usage: packaging/make_packages.sh TOR_BUNDLE_DIR NETWORK_DIR OUT_DIR NETS_DIR
#   TOR_BUNDLE_DIR  holds tor-expert-bundle-{windows-x86_64,macos-aarch64,macos-x86_64,linux-x86_64}-16.0.1.tar.gz
#                   from https://dist.torproject.org/torbrowser/16.0.1/
#   NETWORK_DIR     network/ folder (genesis.json + peers.txt) to ship, from `latens quickstart host`
#   NETS_DIR        I2P + Yggdrasil (v0.9.5):
#                     i2pd_3.0.0_win64_mingw.zip, i2pd_3.0.0_osx.tar.gz
#                       (https://github.com/PurpleI2P/i2pd/releases/download/3.0.0/)
#                     i2pd-3.0.0-linux-x86_64-static + i2pd-3.0.0-src.tar.gz
#                       (packaging/build_i2pd_linux_static.sh; the source has the certificates)
#                     yggstack-{windows-amd64.exe,darwin-amd64,darwin-arm64,linux-amd64-static}
#                       (https://github.com/yggdrasil-network/yggstack/releases/download/1.0.6/)
# Needs: rustup targets x86_64-pc-windows-gnu x86_64-unknown-linux-musl aarch64-apple-darwin
#        x86_64-apple-darwin, mingw-w64, cargo-zigbuild + zig, zip.
set -euo pipefail
TB=$(realpath "$1"); NET=$(realpath "$2"); OUT=$(realpath -m "$3"); NETS=$(realpath "$4")
ROOT=$(cd "$(dirname "$0")/.." && pwd); L="$ROOT/packaging/launchers"
VER=$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2); TV=16.0.1
cd "$ROOT"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
cargo build --release --target x86_64-pc-windows-gnu
cargo zigbuild --release --target x86_64-unknown-linux-musl
cargo zigbuild --release --target universal2-apple-darwin
mkdir -p "$OUT"; W=$(mktemp -d)
CERTS="$W/certs"; mkdir -p "$CERTS"; tar -xzf "$NETS/i2pd-3.0.0-src.tar.gz" -C "$CERTS" --strip-components=2 i2pd-3.0.0/contrib/certificates
nets() { # $1 = dest folder, $2 = i2pd binary, $3.. = yggstack src:dest pairs
  mkdir -p "$1/i2p" "$1/yggdrasil"; cp "$2" "$1/i2p/"; cp -r "$CERTS/certificates" "$1/i2p/"
  local d=$1; shift 2; for y in "$@"; do cp "$NETS/${y%%:*}" "$d/yggdrasil/${y##*:}"; done
}
common() { # $1 = dest folder
  mkdir -p "$1/network"; cp "$NET/genesis.json" "$NET/peers.txt" "$1/network/"
  cp "$ROOT/packaging/README-FIRST.txt" "$1/"
}
# Windows
D="$W/win/Latens"; mkdir -p "$D"; tar -xzf "$TB/tor-expert-bundle-windows-x86_64-$TV.tar.gz" -C "$D"
cp target/x86_64-pc-windows-gnu/release/latens.exe "$D/"; cp "$L/Start Latens.bat" "$L/Host Network.bat" "$D/"; common "$D"
unzip -q -o "$NETS/i2pd_3.0.0_win64_mingw.zip" i2pd.exe -d "$W/i2pwin"; nets "$D" "$W/i2pwin/i2pd.exe" yggstack-windows-amd64.exe:yggstack.exe
# macOS (both CPU types; latens picks tor-<arch>)
D="$W/mac/Latens"; mkdir -p "$D/tor-aarch64" "$D/tor-x86_64"
tar -xzf "$TB/tor-expert-bundle-macos-aarch64-$TV.tar.gz" -C "$D/tor-aarch64"
tar -xzf "$TB/tor-expert-bundle-macos-x86_64-$TV.tar.gz" -C "$D/tor-x86_64"
cp target/universal2-apple-darwin/release/latens "$D/"; cp "$L/Start Latens.command" "$L/Host Network.command" "$D/"; common "$D"
# i2pd publishes an Intel-only macOS build: Apple Silicon runs it through Rosetta 2.
mkdir -p "$W/i2posx"; tar -xzf "$NETS/i2pd_3.0.0_osx.tar.gz" -C "$W/i2posx"
nets "$D" "$(find "$W/i2posx" -name i2pd -type f | head -1)" yggstack-darwin-arm64:yggstack-aarch64 yggstack-darwin-amd64:yggstack-x86_64
# Linux (static musl binary)
D="$W/linux/Latens"; mkdir -p "$D"; tar -xzf "$TB/tor-expert-bundle-linux-x86_64-$TV.tar.gz" -C "$D"; rm -rf "$D/debug"
cp target/x86_64-unknown-linux-musl/release/latens "$D/"; cp "$L/start-latens.sh" "$L/host-network.sh" "$D/"; common "$D"
mkdir -p "$W/i2plin"; cp "$NETS/i2pd-3.0.0-linux-x86_64-static" "$W/i2plin/i2pd"; nets "$D" "$W/i2plin/i2pd" yggstack-linux-amd64-static:yggstack
chmod +x "$W"/*/Latens/latens* "$W"/*/Latens/*.sh "$W"/*/Latens/*.command "$W"/*/Latens/i2p/i2pd* "$W"/*/Latens/yggdrasil/yggstack* 2>/dev/null || true
for os in win:windows-x64 mac:macos linux:linux-x64; do
  src=${os%%:*}; name=${os##*:}
  rm -f "$OUT/Latens-v$VER-$name.zip"
  (cd "$W/$src" && zip -qr -X "$OUT/Latens-v$VER-$name.zip" Latens)
done
# ---- safety scan: the public zips must never contain secrets. If anything below is found, the zips are deleted. ----
BADRE='(^|/)(host-secrets|latens-data|network-secrets)(/|$)|\.(key|wallet|pem|plain-backup)$|(^|/)(signed_slot|yggdrasil\.json|i2p-host\.dat|swap\.env|\.env)$'
FAIL=0
for z in "$OUT"/Latens-v$VER-*.zip; do
  HIT=$(unzip -Z1 "$z" | grep -E "$BADRE" || true)
  if [ -n "$HIT" ]; then echo "STOP: secret-like files inside $z:"; echo "$HIT"; FAIL=1; fi
  NETHIT=$(unzip -Z1 "$z" | grep -E '^Latens/network/' | grep -vE '^Latens/network/(genesis\.json|peers\.txt)?$' || true)
  if [ -n "$NETHIT" ]; then echo "STOP: unexpected files in network/ of $z:"; echo "$NETHIT"; FAIL=1; fi
done
if [ "$FAIL" = 1 ]; then rm -f "$OUT"/Latens-v$VER-*.zip; rm -rf "$W"; echo "Zips deleted. Fix the problem and run again."; exit 1; fi
echo "Secret scan passed: no keys, wallets or host-secrets in any zip."
rm -rf "$W"; ls -la "$OUT"
