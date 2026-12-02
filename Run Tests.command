#!/bin/bash
# Double-click me. Runs build, tests and lint, saves everything to test-results.txt
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
OUT=test-results.txt
{
echo "== started $(date)"; cargo --version
echo "== BUILD";  cargo build --release 2>&1 | tail -60
echo "== TEST";   cargo test --release 2>&1 | tail -160
echo "== CLIPPY"; cargo clippy --all-targets 2>&1 | tail -60
echo "== DEV-INIT + GENESIS-CHECK (fresh devnet genesis with the new founder vesting field)"
T="$(mktemp -d)"; ./target/release/latens dev-init --dir "$T" 2>&1 | tail -5
./target/release/latens genesis-check --genesis "$T/genesis.json" 2>&1 | tail -12
rm -rf "$T"
echo "== INVOICE / VIEW-KEY / WATCH SMOKE (offline, empty chain)"
T2="$(mktemp -d)"; ./target/release/latens dev-init --dir "$T2" 2>&1 | tail -1
./target/release/latens invoice --key "$T2/alice.wallet" --amount 5 --id auto 2>&1 | cut -c1-40,130-
VK="$(./target/release/latens view-key --key "$T2/alice.wallet" 2>/dev/null)"
echo "view key: ${VK:0:20}..."
./target/release/latens watch --view-key "$VK" --genesis "$T2/genesis.json" --cache "$T2/watch.chain" received 2>&1 | tail -3
./target/release/latens watch --genesis "$T2/genesis.json" --cache "$T2/watch.chain" verify-receipt --proof latens-proof1:00 2>&1 | tail -1
rm -rf "$T2"
echo "== finished $(date)"
} 2>&1 | tee "$OUT"
echo; echo "Done. You can close this window and tell Claude: finished."
read -n 1 -s -r -p "Press any key to close"
