#!/bin/bash
# Checks the SHA-256 of a file that came from somebody else. A mismatch deletes the file and stops the build.
# usage: packaging/check_download.sh FILE LABEL PINNED_SHA256
# Appends "LABEL  hash  filename" to $THIRD_PARTY_LOG (if set) once the file has passed.
set -euo pipefail
f=$1; label=$2; want=${3:-}
if ! [[ $want =~ ^[0-9a-f]{64}$ ]]; then echo "STOP: no pinned SHA-256 for $label"; exit 1; fi
if command -v sha256sum >/dev/null; then got=$(sha256sum < "$f"); else got=$(shasum -a 256 < "$f"); fi
got=${got%% *}
if [ "$got" != "$want" ]; then
  rm -f "$f"
  echo "STOP: $label does not match its pinned hash. Deleted."; echo "  expected $want"; echo "  got      $got"; exit 1
fi
echo "$label  $got  $(basename "$f")" | tee -a "${THIRD_PARTY_LOG:-/dev/null}"
