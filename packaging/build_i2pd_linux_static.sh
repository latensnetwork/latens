#!/bin/bash
# Builds the fully static Linux x86_64 i2pd shipped in the Linux package.
# Needs Debian/Ubuntu with:
#   apt install build-essential libboost-program-options-dev libssl-dev zlib1g-dev \
#               libzstd-dev libjitterentropy3-dev
# usage: packaging/build_i2pd_linux_static.sh OUT_DIR
# The source archive is checked against packaging/pins.env before it is unpacked.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=packaging/pins.env
. "$HERE/pins.env"
OUT=$(realpath -m "$1"); V=$I2PD_V; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
SRC="$W/i2pd-$V-src.tar.gz"
bash "$HERE/fetch_verified.sh" "$SRC" "i2pd-$V-source" "$I2PD_SRC_SHA" \
  "https://github.com/PurpleI2P/i2pd/archive/refs/tags/$V.tar.gz"
cd "$W"; tar -xzf "$SRC"; cd "i2pd-$V"
make USE_STATIC=yes TORRENTS=no USE_UPNP=no -j"$(nproc)" libi2pd.a libi2pdclient.a libi2pdlang.a \
     obj/daemon/Daemon.o obj/daemon/HTTPServer.o obj/daemon/HaikuDaemon.o obj/daemon/I2PControl.o \
     obj/daemon/I2PControlHandlers.o obj/daemon/UPnP.o obj/daemon/UnixDaemon.o obj/daemon/i2pd.o
L=/usr/lib/x86_64-linux-gnu
# libcrypto.a on newer distros also needs zstd + jitterentropy; glibc is linked statically
# (glibc >= 2.34 has the files/dns resolvers built in, so reseeding works without NSS modules).
# zstd / jitterentropy only exist (and are only needed) on some distros: link them when present.
EXTRA=(); for a in libzstd.a libjitterentropy.a; do if [ -f "$L/$a" ]; then EXTRA+=("$L/$a"); fi; done
g++ -DNO_TORRENTS -static -s -o i2pd obj/daemon/*.o libi2pd.a libi2pdclient.a libi2pdlang.a \
    $L/libboost_program_options.a $L/libssl.a $L/libcrypto.a "${EXTRA[@]}" $L/libz.a -lpthread -ldl
mkdir -p "$OUT"; cp i2pd "$OUT/i2pd-$V-linux-x86_64-static"; cp "$SRC" "$OUT/i2pd-$V-src.tar.gz"
ls -la "$OUT"
