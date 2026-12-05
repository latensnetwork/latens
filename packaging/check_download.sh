#!/bin/bash
# Records (and optionally checks) the SHA-256 of a program the build downloads from somebody else.
# usage: packaging/check_download.sh FILE LABEL [PINNED_SHA256]
# Appends "LABEL  hash  filename" to $THIRD_PARTY_LOG. If PINNED_SHA256 is given and does not match, the build stops.
set -euo pipefail
f="$1"; label="$2"; want="${3:-}"
got=$(sha256sum "$f" | cut -d' ' -f1)
echo "$label  $got  $(basename "$f")" | tee -a "${THIRD_PARTY_LOG:-/dev/null}"
if [ -n "$want" ] && [ "$got" != "$want" ]; then
  echo "STOP: $label does not match the pinned hash $want"; exit 1
fi
[ -n "$want" ] || echo "note: $label is recorded but not pinned yet"
