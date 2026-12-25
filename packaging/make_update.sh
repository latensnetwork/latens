#!/bin/bash
# Makes the update folder that nodes hand out to wallets (see src/update.rs).
# usage: make_update.sh VERSION ZIP_DIR PREFIX LATENS_BIN OUT_DIR SIGNING_KEY "NOTES" [MIN_HEIGHT] [full]
#   ZIP_DIR/PREFIX-vVERSION-{macos,windows-x64,linux-x64}.zip   the finished release zips (missing ones are skipped)
#   LATENS_BIN    any latens program that runs on this computer (reads the network id from the zip's genesis.json)
#   MIN_HEIGHT    0 = older versions keep working; else the block at which they stop
#   full          the bundled Tor/I2P changed: wallets are told to get the whole download
# Then copy the contents of OUT_DIR to <data-dir>/updates/ on every node (program files first, `manifest` last).
set -euo pipefail
V=$1; Z=$2; PRE=$3; BIN=$4; OUT=$5; KEY=$6; NOTES=$7; MIN=${8:-0}; FULL=${9:-}
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-64; }
[ ! -e "$OUT" ] || { echo "STOP: $OUT already exists"; exit 1; }
mkdir -p "$OUT"; W=$(mktemp -d); echo "(working in $W)"; GID=""; FILES=""
for os in macos windows-x64 linux-x64; do
  z="$Z/$PRE-v$V-$os.zip"; [ -f "$z" ] || { echo "(no $os zip, skipped)"; continue; }
  mkdir "$W/$os"; unzip -q "$z" -d "$W/$os"
  g=$(find "$W/$os" -path '*/network/genesis.json' | head -1)
  id=$("$BIN" genesis-check --genesis "$g" | sed -n 's/.*genesis id \([0-9a-f]\{64\}\).*/\1/p')
  if [ -z "$id" ] || { [ -n "$GID" ] && [ "$GID" != "$id" ]; }; then echo "STOP: $os zip is for another network"; exit 1; fi
  GID=$id
  p=$(find "$W/$os" -maxdepth 2 -type f \( -name latens -o -name latens.exe \) | head -1); [ -n "$p" ] || { echo "STOP: no program in $z"; exit 1; }
  h=$(sha "$p"); cp "$p" "$OUT/$h"; chmod 644 "$OUT/$h"
  FILES="$FILES
file $os $(wc -c < "$p" | tr -d ' ') $h"
done
[ -n "$FILES" ] || { echo "STOP: no zips found"; exit 1; }
{ echo "latens-update-v1"; echo "genesis $GID"; echo "version $V"; echo "min_height $MIN"
  if [ "$FULL" = full ]; then echo "full yes"; fi; echo "notes $NOTES$FILES"; } > "$W/offer"
ssh-keygen -Y sign -f "$KEY" -n latens-update "$W/offer"
cat "$W/offer" "$W/offer.sig" > "$OUT/manifest"
cat "$W/offer"; ls -l "$OUT"
