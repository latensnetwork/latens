#!/bin/bash
# Copies the newest agent_payment.py and latens_api.py from this folder into ~/LatensAgent and restarts the
# background API. If this folder also holds a `latens` program that is new enough to send (v0.9.12 or newer), it is
# copied too. The agent wallet, its records and your limits file in ~/LatensAgent are not touched.
set -euo pipefail
cd "$(dirname "$0")"
DEST="$HOME/LatensAgent"
LABEL="com.latensnetwork.agent-api"
[ -d "$DEST" ] || { echo "STOP: $DEST not found (run install-agent-api.command first)"; exit 1; }
for f in agent_payment.py latens_api.py; do
  [ -f "$f" ] || { echo "STOP: $f not found here"; exit 1; }
done
for f in agent_payment.py latens_api.py; do
  [ -f "$DEST/$f" ] && cp -p "$DEST/$f" "$DEST/$f.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p "$f" "$DEST/$f"
  echo "updated $f"
done
# Only a program that says it is new enough; put in place with mv, because macOS may refuse one overwritten in place.
if [ -x latens ] && python3 -c '
import sys; sys.path.insert(0, "."); sys.dont_write_bytecode = True
import agent_payment as ap; from pathlib import Path
c = ap.Cfg(Path("latens").resolve(), Path(), Path(), Path(), "tor", None, None, "0.01")
sys.exit(0 if ap.program_version(c)[0] else 1)' 2>/dev/null; then
  [ -f "$DEST/latens" ] && cp -p "$DEST/latens" "$DEST/latens.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p latens "$DEST/latens.new" && mv -f "$DEST/latens.new" "$DEST/latens"
  echo "updated latens"
fi
launchctl kickstart -k "gui/$(id -u)/$LABEL"
sleep 4
code=$(curl -s --max-time 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/balance || true)
if [ "$code" = "401" ]; then echo "DONE: the API restarted with the new version."; else
  echo "The API did not answer yet (HTTP $code). Last lines of $DEST/api-server.log:"; tail -n 15 "$DEST/api-server.log" 2>/dev/null || true; fi
echo
echo "Settings check (your limits file $DEST/agent_payment.conf was not changed):"
if python3 "$DEST/agent_payment.py" check 2>/dev/null; then echo "Payments can be made."; else
  echo "PAYMENTS ARE STOPPED until what \"detail\" says above is done (see \"Updating from an older version\" in the README)."; fi
