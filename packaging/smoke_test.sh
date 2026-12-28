#!/bin/bash
# Unpacks a finished download and starts each program in it once (no wallet is made, no payment is sent).
# usage: packaging/smoke_test.sh PLATFORM FILE.zip
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PLATFORM=$1; ZIP=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; cd "$W"; unzip -q "$ZIP"; cd Latens
case "$PLATFORM" in
  linux-x64) TOR=tor/tor; I2PD=i2p/i2pd; YGG=yggdrasil/yggstack; bash "$HERE/check_program.sh" ./latens ;;
  windows-x64) TOR=tor/tor.exe; I2PD=""; YGG=""; bash "$HERE/check_program.sh" ./latens.exe ;;
  macos)
    A=$(uname -m); if [ "$A" = arm64 ]; then A=aarch64; fi
    TOR=tor-$A/tor/tor; I2PD=i2p/i2pd-$A; YGG=yggdrasil/yggstack-$A
    codesign --verify --strict latens; lipo latens -verify_arch arm64 x86_64
    bash "$HERE/check_program.sh" ./latens ;;
  *) echo "STOP: unknown platform $PLATFORM"; exit 1 ;;
esac
LD_LIBRARY_PATH="$PWD/$(dirname "$TOR")" "./$TOR" --version | sed -n 1p
if [ -n "$YGG" ]; then "./$YGG" -genconf > "$W/ygg.conf"; echo "yggstack starts"; fi
if [ -n "$I2PD" ]; then
  "./$I2PD" --version | sed -n 1,4p
  mkdir "$W/i2p-data"
  "./$I2PD" --datadir="$W/i2p-data" --certsdir="$PWD/i2p/certificates" --log=file --logfile="$W/i2pd.log" --loglevel=info \
    --http.enabled=false --httpproxy.enabled=false --sam.enabled=false --i2cp.enabled=false \
    --socksproxy.enabled=true --socksproxy.address=127.0.0.1 --socksproxy.port=44470 &
  # Its local port only opens once it has found other routers, which a build must not depend on.
  PID=$!; sleep 10; ok=""
  if kill -0 "$PID" 2>/dev/null && grep -q "Starting NetDB" "$W/i2pd.log"; then ok=1; fi
  kill -9 "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true
  if [ -z "$ok" ]; then echo "STOP: i2pd did not start"; tail -20 "$W/i2pd.log" || true; exit 1; fi
  echo "i2pd starts"
fi
echo "Smoke test passed: $PLATFORM ($(uname -m))"
