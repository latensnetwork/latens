#!/bin/bash
# Copies the newest agent_payment.py and latens_api.py from this folder into ~/LatensAgent and restarts the
# background API. The agent wallet and its records in ~/LatensAgent are not touched.
set -euo pipefail
cd "$(dirname "$0")"
DEST="$HOME/LatensAgent"
LABEL="com.latensnetwork.agent-api"
[ -d "$DEST" ] || { echo "STOP: $DEST not found (run install-agent-api.command first)"; exit 1; }
for f in agent_payment.py latens_api.py; do
  [ -f "$f" ] || { echo "STOP: $f not found here"; exit 1; }
  [ -f "$DEST/$f" ] && cp -p "$DEST/$f" "$DEST/$f.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p "$f" "$DEST/$f"
  echo "updated $f"
done
launchctl kickstart -k "gui/$(id -u)/$LABEL"
sleep 4
code=$(curl -s --max-time 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/balance || true)
if [ "$code" = "401" ]; then echo "DONE: the API restarted with the new version."; else
  echo "The API did not answer yet (HTTP $code). Last lines of $DEST/api-server.log:"; tail -n 15 "$DEST/api-server.log"; fi
