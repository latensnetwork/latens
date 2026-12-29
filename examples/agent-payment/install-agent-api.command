#!/bin/bash
# Moves the Latens agent setup into ~/LatensAgent and runs latens_api.py in the background (starts at login,
# restarts if it crashes). Run it from the Latens folder AFTER stopping any uvicorn you started by hand (Ctrl+C).
set -euo pipefail
cd "$(dirname "$0")"
SRC="$(pwd)"
DEST="$HOME/LatensAgent"
LABEL="com.latensnetwork.agent-api"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
PY="$(command -v python3)"

echo "From: $SRC"
echo "To:   $DEST"

if curl -s -o /dev/null --max-time 2 http://127.0.0.1:8000/ 2>/dev/null; then
  echo "STOP: something is still running on port 8000. Press Ctrl+C in the uvicorn window, then run this again."
  exit 1
fi
if ! "$PY" -c "import fastapi, uvicorn" 2>/dev/null; then
  echo "STOP: FastAPI is not installed for $PY. Run:  $PY -m pip install --user fastapi uvicorn"
  exit 1
fi
for f in latens agent_payment.py latens_api.py agent-wallet.dat network/genesis.json network/peers.txt; do
  [ -e "$SRC/$f" ] || { echo "STOP: $f not found in $SRC"; exit 1; }
done

MOVE="agent-wallet.dat agent-wallet.chain agent-wallet.sent agent-wallet.outbox agent-wallet.invoices agent_payments.jsonl
      agent_payment.log api_token.txt agent_payment.conf"
for f in $MOVE; do
  if [ -e "$f" ] && [ -e "$DEST/$f" ]; then
    echo "STOP: $f is both here and in $DEST. Nothing was changed: installing again could replace that wallet or its"
    echo "payment records. To update the programs only, run update-agent-api.command."
    exit 1
  fi
done

mkdir -p "$DEST/network"
chmod 700 "$DEST"
# Program files: copied (the Desktop copies stay for your normal wallet app).
cp -p latens agent_payment.py latens_api.py "$DEST/"
cp -p network/genesis.json network/peers.txt "$DEST/network/"
# Agent wallet and its records: MOVED, so there is only ever one ledger (two copies could pay twice).
for f in $MOVE; do
  if [ -e "$f" ]; then mv "$f" "$DEST/"; echo "moved $f"; fi
done
rm -f agent-wallet.lock
[ -e "$DEST/agent_payment.conf" ] || printf '{"max_amount": "1", "daily_limit": "50", "payees": []}\n' > "$DEST/agent_payment.conf"
chmod 600 "$DEST"/agent-wallet.* "$DEST"/agent_payment.conf "$DEST"/api_token.txt 2>/dev/null || true

mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PY</string><string>-m</string><string>uvicorn</string><string>latens_api:app</string>
    <string>--host</string><string>127.0.0.1</string><string>--port</string><string>8000</string>
    <string>--workers</string><string>1</string>
  </array>
  <key>WorkingDirectory</key><string>$DEST</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardOutPath</key><string>$DEST/api-server.log</string>
  <key>StandardErrorPath</key><string>$DEST/api-server.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 4
if curl -s --max-time 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:8000/balance | grep -q 401; then
  echo
  echo "DONE: the Latens agent API is running in the background and starts again at every login."
  echo "Folder: $DEST   (the agent wallet now lives here)"
  echo "Token:  $DEST/api_token.txt"
  echo
  echo "Limits and approved payees: $DEST/agent_payment.conf"
  echo "Nothing can be paid until you list the addresses this agent may pay under \"payees\" in that file (see the README)."
  echo "Settings check:"
  "$PY" "$DEST/agent_payment.py" check 2>/dev/null || true
else
  echo
  echo "The API did not answer yet. Last lines of $DEST/api-server.log:"
  tail -n 15 "$DEST/api-server.log" 2>/dev/null || true
fi
