#!/bin/bash
# Builds the fully static Linux x86_64 i2pd shipped in the Linux package (i2pd publishes
# no portable Linux binary). Needs Debian/Ubuntu with:
#   apt install build-essential libboost-program-options-dev libssl-dev zlib1g-dev \
#               libzstd-dev libjitterentropy3-dev
# usage: packaging/build_i2pd_linux_static.sh OUT_DIR
#   source: https://github.com/PurpleI2P/i2pd/archive/refs/tags/3.0.0.tar.gz
set -euo pipefail
OUT=$(realpath -m "$1"); V=3.0.0; W=$(mktemp -d); cd "$W"
curl -sL -o src.tgz "https://github.com/PurpleI2P/i2pd/archive/refs/tags/$V.tar.gz"
tar -xzf src.tgz && cd "i2pd-$V"
make USE_STATIC=yes TORRENTS=no USE_UPNP=no -j"$(nproc)" libi2pd.a libi2pdclient.a libi2pdlang.a \
     obj/daemon/Daemon.o obj/daemon/HTTPServer.o obj/daemon/HaikuDaemon.o obj/daemon/I2PControl.o \
     obj/daemon/I2PControlHandlers.o obj/daemon/UPnP.o obj/daemon/UnixDaemon.o obj/daemon/i2pd.o
L=/usr/lib/x86_64-linux-gnu
# libcrypto.a on newer distros also needs zstd + jitterentropy; glibc is linked statically
# (glibc >= 2.34 has the files/dns resolvers built in, so reseeding works without NSS modules).
# zstd / jitterentropy only exist (and are only needed) on some distros: link them when present.
EXTRA=""; for a in libzstd.a libjitterentropy.a; do [ -f "$L/$a" ] && EXTRA="$EXTRA $L/$a"; done
g++ -DNO_TORRENTS -static -s -o i2pd obj/daemon/*.o libi2pd.a libi2pdclient.a libi2pdlang.a \
    $L/libboost_program_options.a $L/libssl.a $L/libcrypto.a $EXTRA $L/libz.a -lpthread -ldl
mkdir -p "$OUT"; cp i2pd "$OUT/i2pd-$V-linux-x86_64-static"; cp "../src.tgz" "$OUT/i2pd-$V-src.tar.gz"
rm -rf "$W"; ls -la "$OUT"
