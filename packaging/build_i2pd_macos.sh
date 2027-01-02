#!/bin/bash
# Builds i2pd for macOS, one program per CPU type, from pinned source: i2pd, OpenSSL and Boost.
# Why not the official file: i2pd only publishes an Intel Mac program, which Apple Silicon can run only with Rosetta.
# OpenSSL and Boost are linked in, so the program needs nothing but what macOS itself ships.
# usage: packaging/build_i2pd_macos.sh OUT_DIR CPU...      CPU = aarch64 | x86_64
#        packaging/build_i2pd_macos.sh OUT_DIR linux-test  same recipe on Linux, only to try it without a Mac
# Every archive is checked against packaging/pins.env before it is unpacked.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=packaging/pins.env
. "$HERE/pins.env"
mkdir -p "$1"; OUT=$(cd "$1" && pwd); shift
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
JOBS=$(getconf _NPROCESSORS_ONLN)
MACOS_MIN=12.0   # the same oldest macOS as the official i2pd 3.0.0 program

SRC="$W/i2pd-$I2PD_V-src.tar.gz"
bash "$HERE/fetch_verified.sh" "$SRC" "i2pd-$I2PD_V-source" "$I2PD_SRC_SHA" \
  "https://github.com/PurpleI2P/i2pd/archive/refs/tags/$I2PD_V.tar.gz"
bash "$HERE/fetch_verified.sh" "$W/openssl.tar.gz" "openssl-$OPENSSL_V-source" "$OPENSSL_SHA" \
  "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_V/openssl-$OPENSSL_V.tar.gz"
bash "$HERE/fetch_verified.sh" "$W/boost.tar.gz" "boost-$BOOST_V-source" "$BOOST_SHA" \
  "https://github.com/boostorg/boost/releases/download/boost-$BOOST_V/boost-$BOOST_V-cmake.tar.gz"

for CPU in "$@"; do
  case "$CPU" in
    aarch64)    SSL_TARGET=darwin64-arm64-cc;  FLAGS=(-arch arm64 "-mmacosx-version-min=$MACOS_MIN") ;;
    x86_64)     SSL_TARGET=darwin64-x86_64-cc; FLAGS=(-arch x86_64 "-mmacosx-version-min=$MACOS_MIN") ;;
    linux-test) SSL_TARGET=linux-x86_64;       FLAGS=() ;;
    *) echo "STOP: unknown CPU type $CPU"; exit 1 ;;
  esac
  # Everything is compiled with relative paths, so no folder name of this computer ends up in the program.
  B="$W/$CPU"; mkdir -p "$B/boost/include" "$B/i2pd" "$B/openssl"; cd "$B"
  tar -xzf "$SRC" -C i2pd --strip-components=1
  tar -xzf "$W/openssl.tar.gz" -C openssl --strip-components=1
  tar -xzf "$W/boost.tar.gz" -C boost --strip-components=1
  for d in boost/libs/*/include boost/libs/numeric/*/include; do if [ -d "$d" ]; then cp -R "$d/." boost/include/; fi; done

  # The OpenSSL target already sets the CPU type, and Configure would read "arm64" as a second target name.
  SSL_FLAGS=(); [ "$CPU" = linux-test ] || SSL_FLAGS=("-mmacosx-version-min=$MACOS_MIN")
  cd "$B/openssl"
  ./Configure "$SSL_TARGET" no-shared no-tests no-docs no-module no-apps no-autoload-config \
    --prefix=/opt/openssl --openssldir=/opt/openssl/ssl ${SSL_FLAGS[@]+"${SSL_FLAGS[@]}"} > configure.log
  make -j"$JOBS" build_libs > build.log 2>&1 || { tail -40 build.log; exit 1; }

  cd "$B/i2pd"
  CXXCMD="clang++ ${FLAGS[*]-}"; [ "$CPU" != linux-test ] || CXXCMD="g++"
  # NO_TORRENTS is given here because i2pd's macOS makefile does not pass it on.
  CXXCMD="$CXXCMD -O2 -DNO_TORRENTS -I../boost/include -I../openssl/include"
  OBJS=(); for f in daemon/*.cpp; do OBJS+=("obj/${f%.cpp}.o"); done
  make CXX="$CXXCMD" DEBUG=no USE_STATIC=yes TORRENTS=no USE_UPNP=no -j"$JOBS" \
    libi2pd.a libi2pdclient.a libi2pdlang.a "${OBJS[@]}"
  read -r -a CXX <<< "$CXXCMD"
  PO=(); for f in ../boost/libs/program_options/src/*.cpp; do
    o="obj/po-$(basename "$f" .cpp).o"; "${CXX[@]}" -std=c++20 -c -o "$o" "$f"; PO+=("$o"); done
  LINK=(-lz -lpthread); if [ "$CPU" = linux-test ]; then LINK+=(-ldl); else LINK+=("-Wl,-dead_strip"); fi
  "${CXX[@]}" -o i2pd "${OBJS[@]}" libi2pd.a libi2pdclient.a libi2pdlang.a "${PO[@]}" \
    ../openssl/libssl.a ../openssl/libcrypto.a "${LINK[@]}"
  strip i2pd
  if [ "$CPU" != linux-test ]; then
    codesign --force --sign - --identifier i2pd i2pd; codesign --verify --strict i2pd
    # Only libraries that are part of macOS may be needed.
    otool -L i2pd
    if otool -L i2pd | tail -n +2 | grep -vE '^[[:space:]]+(/usr/lib/|/System/Library/)'; then
      echo "STOP: i2pd needs a library that is not part of macOS"; exit 1; fi
  fi
  cp i2pd "$OUT/i2pd-$CPU"; cd "$W"; rm -rf "$B"
done
cp "$SRC" "$OUT/i2pd-$I2PD_V-src.tar.gz"
ls -la "$OUT"
