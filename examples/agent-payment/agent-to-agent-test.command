#!/bin/bash
# Live test: two AI-agent wallets pay each other on Latens mainnet.
#   Agent A = the background API (~/LatensAgent, http://127.0.0.1:8000)
#   Agent B = a second wallet in this folder (agent-b.dat), using agent_payment.py directly
# Round 1: B invoices A for 0.3 LTNS -> A pays the invoice through its API -> B confirms it was paid.
# Round 2: A invoices B for 0.1 LTNS through its API -> B pays it -> A confirms it was paid.
# Invoice ids are always fresh and random (inv-xxxxxxxxxxxx); only the issuing wallet can check them.
# Needs Tor running (Tor Browser or Start Latens.command). Spends 0.3 + 0.01 fee from A, 0.1 + 0.01 from B.
set -uo pipefail
cd "$(dirname "$0")"
API="http://127.0.0.1:8000"
TOKEN="$(cat "$HOME/LatensAgent/api_token.txt")"
AUTH="Authorization: Bearer $TOKEN"
RUN="$(date +%H%M)"
j() { python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('$1'))
except Exception: print(None)"; }

if [ ! -f agent-b.dat ]; then
  echo "== Making agent B's wallet"
  ./latens keygen wallet --out agent-b.dat >/dev/null && chmod 600 agent-b.dat
fi
A_ADDR="$(python3 "$HOME/LatensAgent/agent_payment.py" address 2>/dev/null)"
B_ADDR="$(python3 agent_payment.py address --wallet agent-b.dat 2>/dev/null)"
echo "Agent B address: ${B_ADDR:0:16}..."
# Each agent may only pay addresses its owner approved. This test never edits those files for you.
approved() { python3 -c '
import json, sys
try: c = json.load(open(sys.argv[1]))
except Exception: c = {}
sys.exit(0 if c.get("allow_any_payee") is True or sys.argv[2].lower() in [str(p).lower() for p in c.get("payees", [])] else 1)' "$1" "$2"; }
READY=1
approved "$HOME/LatensAgent/agent_payment.conf" "$B_ADDR" || { READY=0
  echo "Add this address (agent B) to \"payees\" in $HOME/LatensAgent/agent_payment.conf:"; echo "  $B_ADDR"; }
approved "$PWD/agent_payment.conf" "$A_ADDR" || { READY=0
  echo "Add this address (agent A) to \"payees\" in $PWD/agent_payment.conf:"; echo "  $A_ADDR"; }
[ "$READY" = 1 ] || { echo "STOP: do that, then run this again."; exit 1; }

echo; echo "== Round 1: B asks A for 0.3 LTNS"
B_OUT=$(python3 agent_payment.py invoice --wallet agent-b.dat --amount 0.3 --label "test round 1 $RUN" 2>/dev/null)
B_INV=$(echo "$B_OUT" | j invoice); B_ID=$(echo "$B_OUT" | j invoice_id)
echo "B's invoice: ${B_INV:0:24}...$(echo "$B_INV" | sed 's/.*?/?/')"
echo "A pays it through its API:"
curl -s -X POST "$API/send" -H "$AUTH" -H "Content-Type: application/json" -d "{\"invoice\": \"$B_INV\"}"; echo
echo "B checks until paid (up to 6 min; the first run also syncs B's wallet, about 5 min)..."
for i in $(seq 1 12); do
  R=$(python3 agent_payment.py received --wallet agent-b.dat --invoice "$B_ID" --timeout 330 2>/dev/null)
  echo "  paid=$(echo "$R" | j paid) paid_final=$(echo "$R" | j paid_final) total=$(echo "$R" | j total)"
  [ "$(echo "$R" | j paid)" = "True" ] && break
  sleep 30
done

echo; echo "== Round 2: A asks B for 0.1 LTNS"
A_OUT=$(curl -s -X POST "$API/invoice" -H "$AUTH" -H "Content-Type: application/json" -d "{\"amount\": \"0.1\", \"label\": \"test round 2 $RUN\"}")
A_INV=$(echo "$A_OUT" | j invoice); A_ID=$(echo "$A_OUT" | j invoice_id)
echo "A's invoice: ${A_INV:0:24}...$(echo "$A_INV" | sed 's/.*?/?/')"
echo "B pays it:"
python3 agent_payment.py send --wallet agent-b.dat --pay "$A_INV" 2>/dev/null; echo
echo "A checks until paid (up to 6 min)..."
for i in $(seq 1 12); do
  R=$(curl -s -H "$AUTH" "$API/received?invoice=$A_ID")
  echo "  paid=$(echo "$R" | j paid) paid_final=$(echo "$R" | j paid_final) total=$(echo "$R" | j total)"
  [ "$(echo "$R" | j paid)" = "True" ] && break
  sleep 30
done

echo; echo "== Balances"
echo "A: $(curl -s -H "$AUTH" "$API/balance" | j balance) LTNS"
echo "B: $(python3 agent_payment.py balance --wallet agent-b.dat 2>/dev/null | j balance) LTNS"
echo "Expected: A = before - 0.3 - 0.01 + 0.1 ; B = before + 0.3 - 0.1 - 0.01"
echo "paid_final turns true about 32 minutes after each payment (64 blocks); check later with:"
echo "  python3 agent_payment.py received --wallet agent-b.dat --invoice $B_ID"
echo "  curl -s -H \"Authorization: Bearer \$(cat ~/LatensAgent/api_token.txt)\" \"$API/received?invoice=$A_ID\""
