#!/bin/bash
# Double-click me. Makes a PRACTICE genesis (v0.9.6 numbers) to prove the tool works.
cd "$(dirname "$0")"
OUT="$HOME/Desktop/genesis-PRACTICE-3"
if [ -e "$OUT" ]; then echo "$OUT already exists. Move or delete it first."; read -n 1 -s -r -p "Press any key"; exit 1; fi
python3 tools/make_genesis.py --latens ./target/release/latens --out-dir "$OUT" \
  --chain-id latens-practice-3 --yes 2>&1 | tee "$HOME/Desktop/genesis-practice-3-log.txt"
echo; echo "Done. Tell Claude: practice done. (PRACTICE only; do not publish.)"
read -n 1 -s -r -p "Press any key to close"
