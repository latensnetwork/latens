#!/bin/bash
# Downloads one file and checks its hash. FILE only exists afterwards if the hash was right.
# usage: packaging/fetch_verified.sh FILE LABEL PINNED_SHA256 URL [FALLBACK_URL...]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
out=$1; label=$2; want=$3; shift 3
mkdir -p "$(dirname "$out")"; tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
part="$tmp/$(basename "$out")"; ok=""
for url in "$@"; do
  if curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 30 -o "$part" "$url"; then ok=1; break; fi
  echo "note: could not download $url"
done
[ -n "$ok" ] || { echo "STOP: could not download $label"; exit 1; }
bash "$HERE/check_download.sh" "$part" "$label" "$want"
mv "$part" "$out"
