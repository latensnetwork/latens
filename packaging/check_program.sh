#!/bin/bash
# The finished program must know the mainnet chain and have the published circuit fingerprint.
# usage: packaging/check_program.sh PROGRAM [COMMAND_PREFIX...]     e.g. ... latens arch -x86_64
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=packaging/pins.env
. "$HERE/pins.env"
P=$1; shift; G="$HERE/../network-mainnet/genesis.json"
OUT=$("$@" "$P" genesis-check --genesis "$G" 2>&1) || { echo "$OUT"; echo "STOP: genesis-check failed"; exit 1; }
grep -E "chain_id|circuit fingerprint" <<< "$OUT" || true
grep -qE "circuit fingerprint $FINGERPRINT( |\$)" <<< "$(tr -d '\r' <<< "$OUT")" || { echo "STOP: wrong circuit fingerprint"; exit 1; }
grep -qE "chain_id $CHAIN_ID( |\$)" <<< "$(tr -d '\r' <<< "$OUT")" || { echo "STOP: wrong chain_id"; exit 1; }
