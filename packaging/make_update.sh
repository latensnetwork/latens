#!/bin/bash
# Makes the update folder that nodes hand out to wallets (see src/update.rs).
# usage: make_update.sh VERSION ZIP_DIR PREFIX LATENS_BIN OUT_DIR SIGNING_KEY "NOTES" [MIN_HEIGHT] [full|tor] [PREVIOUS_ZIP_DIR]
#    or: make_update.sh refresh OLD_MANIFEST NEW_MANIFEST SIGNING_KEY
#   The offer carries today's date. Wallets (v0.9.12 and newer) show "No update news for N days, check
#   latensnetwork.com" when they have seen nothing newly signed for 60 days, so sign again about once a month
#   even when there is no new version: `refresh` changes only the date (use your own copy, not a node's).
#   ZIP_DIR/PREFIX-vVERSION-{macos,windows-x64,linux-x64}.zip   the finished release zips (missing ones are skipped)
#   LATENS_BIN    any latens program that runs on this computer (reads the network id from the zip's genesis.json)
#   MIN_HEIGHT    0 = older versions keep working; else the block at which they stop
#   full          every wallet is told to get the whole download (use it when i2pd or yggstack changed)
#   tor           the bundled Tor changed: v0.9.12 and newer replace it with the Update button;
#                 v0.9.11 is told to get the whole download
#   PREVIOUS_ZIP_DIR  (only with "tor") folder with the zips of the OLDEST release still in use, any version,
#                 PREFIX-v*-OS.zip, one per system: only Tor files that differ from it are listed. Without
#                 it all Tor files are listed; wallets never download a file they already have, so leaving it
#                 out is always safe and only makes the offer longer.
# environment:
#   REVOKE_KEY=main-key.pub   also says "never trust this main release key again". Works only when SIGNING_KEY
#                 is the BACKUP key. Permanent, and v0.9.11 wallets can't see it. Keep the line in every
#                 later offer, so that wallets that were off for a while learn it too.
# Then copy the contents of OUT_DIR to <data-dir>/updates/ on every node (program files first, `manifest` last).
set -euo pipefail
if [ "${1:-}" = refresh ]; then
  if [ $# != 4 ] || [ ! -f "$2" ] || [ -e "$3" ]; then echo "usage: make_update.sh refresh OLD_MANIFEST NEW_MANIFEST SIGNING_KEY (NEW_MANIFEST must not exist)"; exit 1; fi
  W=$(mktemp -d)
  sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' "$2" > "$W/old"; sed -n '/^-----BEGIN SSH SIGNATURE-----$/,$p' "$2" > "$W/old.sig"
  echo "release $(ssh-keygen -y -f "$4")" > "$W/signer"
  ssh-keygen -Y verify -f "$W/signer" -I release -n latens-update -s "$W/old.sig" < "$W/old" || { echo "STOP: $2 was not signed with this key, or it was changed"; exit 1; }
  awk -v d="$(date -u +%Y-%m-%d)" '$1 != "date" { print } $1 == "version" { print "date " d }' "$W/old" > "$W/offer"
  ssh-keygen -Y sign -f "$4" -n latens-update "$W/offer"
  [ "$(cat "$W/offer" "$W/offer.sig" | wc -c)" -le 16384 ] || { echo "STOP: the offer is longer than wallets accept (16 KiB)"; exit 1; }
  cat "$W/offer" "$W/offer.sig" > "$3"; cat "$W/offer"; exit 0
fi
V=$1; Z=$2; PRE=$3; BIN=$4; OUT=$5; KEY=$6; NOTES=$7; MIN=${8:-0}; FULL=${9:-}; PREV=${10:-}
case "$FULL" in ""|full|tor) ;; *) echo "STOP: \"$FULL\" must be full, tor or left out"; exit 1;; esac
if [ -n "$PREV" ]; then
  [ "$FULL" = tor ] || { echo "STOP: PREVIOUS_ZIP_DIR only goes with \"tor\""; exit 1; }
  [ -d "$PREV" ] || { echo "STOP: no folder $PREV"; exit 1; }
fi
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-64; }
blob() { awk '$1 == "ssh-ed25519" { print $2; exit }' "$1"; }
REVOKE=""
if [ -n "${REVOKE_KEY:-}" ]; then
  REVOKE=$(blob "$REVOKE_KEY"); SIGNER=$(ssh-keygen -y -f "$KEY" | awk '{ print $2 }')
  [ -n "$REVOKE" ] || { echo "STOP: $REVOKE_KEY is not an ssh-ed25519 public key"; exit 1; }
  [ "$REVOKE" != "$SIGNER" ] || { echo "STOP: a key can't revoke itself. Sign with the backup key."; exit 1; }
fi
[ ! -e "$OUT" ] || { echo "STOP: $OUT already exists"; exit 1; }
mkdir -p "$OUT"; W=$(mktemp -d); echo "(working in $W)"; GID=""; FILES=""; AUX=""

# Which files may be listed. Keep in step with `allowed` in src/swap.rs (the wallet refuses anything else).
tor_files() { # $1 = package folder, $2 = system
  local lib='tor/lib[^/]*\.so(\.[0-9.]+)?' x='' pre=''
  case $2 in windows-x64) lib='tor/[^/]*\.dll|tor/tor-gencert\.exe'; x='\.exe';; macos) lib='tor/lib[^/]*\.dylib'; pre='tor-(aarch64|x86_64)/';; esac
  # (no match is fine)
  # shellcheck disable=SC2015
  (cd "$1" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | grep -E "^$pre(tor/tor$x|$lib|tor/pluggable_transports/((lyrebird|conjure-client)$x|pt_config\.json)|data/geoip6?)\$" || true)
}
program_in() { find "$1" -maxdepth 2 -type f \( -name latens -o -name latens.exe \) | head -1; }
tree() { (cd "$1" && find i2p yggdrasil -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do echo "$(sha "$f") $f"; done); }

for os in macos windows-x64 linux-x64; do
  z="$Z/$PRE-v$V-$os.zip"; [ -f "$z" ] || { echo "(no $os zip, skipped)"; continue; }
  mkdir "$W/$os"; unzip -q "$z" -d "$W/$os"
  g=$(find "$W/$os" -path '*/network/genesis.json' | head -1)
  id=$("$BIN" genesis-check --genesis "$g" | sed -n 's/.*genesis id \([0-9a-f]\{64\}\).*/\1/p')
  if [ -z "$id" ] || { [ -n "$GID" ] && [ "$GID" != "$id" ]; }; then echo "STOP: $os zip is for another network"; exit 1; fi
  GID=$id
  p=$(program_in "$W/$os"); [ -n "$p" ] || { echo "STOP: no program in $z"; exit 1; }
  h=$(sha "$p"); cp "$p" "$OUT/$h"; chmod 644 "$OUT/$h"
  FILES="$FILES
file $os $(wc -c < "$p" | tr -d ' ') $h"
  [ "$FULL" = tor ] || continue
  new=$(dirname "$p"); old=""
  if [ -n "$PREV" ]; then
    n=$(find "$PREV" -maxdepth 1 -name "$PRE-v*-$os.zip" | wc -l | tr -d ' ')
    [ "$n" = 1 ] || { echo "STOP: $PREV must have exactly one $PRE-v*-$os.zip (found $n)"; exit 1; }
    mkdir "$W/prev-$os"; unzip -q "$(find "$PREV" -maxdepth 1 -name "$PRE-v*-$os.zip")" -d "$W/prev-$os"
    p=$(program_in "$W/prev-$os"); [ -n "$p" ] || { echo "STOP: no program in the previous $os zip"; exit 1; }
    old=$(dirname "$p")
    if [ "$(tree "$old")" != "$(tree "$new")" ]; then
      echo "NOTE: i2pd or yggstack changed on $os, so wallets there are told to get the whole download"; continue
    fi
  fi
  list=$(tor_files "$new" "$os")
  [ -n "$list" ] || { echo "STOP: no bundled Tor in $z"; exit 1; }
  extra=$( (cd "$new" && find . -type f \( -path './tor*/*' -o -path './data/*' \) | sed 's|^\./||' | grep -vE '(^|/)(docs/.*|torrc-defaults|[^/]*\.md)$' | LC_ALL=C sort) | LC_ALL=C comm -23 - <(echo "$list") || true)
  if [ -n "$extra" ]; then
    echo "NOTE: the $os package has Tor files the Update button can't replace; wallets there are told to get the whole download:"; echo "$extra"; continue
  fi
  first=1
  while IFS= read -r f; do
    # (the tor program is always listed: v0.9.12 needs at least one line to know the button is enough)
    case "$f" in */tor/tor|tor/tor|tor/tor.exe) keep=$first; first=;; *) keep="";; esac
    if [ -z "$keep" ] && [ -n "$old" ] && [ -f "$old/$f" ] && [ "$(sha "$old/$f")" = "$(sha "$new/$f")" ]; then continue; fi
    h=$(sha "$new/$f"); cp "$new/$f" "$OUT/$h"; chmod 644 "$OUT/$h"
    AUX="$AUX
aux $os $(wc -c < "$new/$f" | tr -d ' ') $h $f"
  done <<< "$list"
done
[ -n "$FILES" ] || { echo "STOP: no zips found"; exit 1; }
{ echo "latens-update-v1"; echo "genesis $GID"; echo "version $V"; echo "date $(date -u +%Y-%m-%d)"; echo "min_height $MIN"
  if [ -n "$FULL" ]; then echo "full yes"; fi
  if [ -n "$REVOKE" ]; then echo "revoke $REVOKE"; fi
  echo "notes $NOTES$FILES$AUX"; } > "$W/offer"
ssh-keygen -Y sign -f "$KEY" -n latens-update "$W/offer"
cat "$W/offer" "$W/offer.sig" > "$OUT/manifest"
[ "$(wc -c < "$OUT/manifest")" -le 16384 ] || { echo "STOP: the offer is longer than wallets accept (16 KiB)"; rm -f "$OUT/manifest"; exit 1; }
cat "$W/offer"; ls -l "$OUT"
