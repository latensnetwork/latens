# Multi-machine testnet + persistence (v0.9.1)

## Persistence
`latens node ... --data-dir DIR` keeps the chain in `DIR/blocks.log` (v0.9.7+: each new block is
appended and fsynced; v0.9.6 and older used `DIR/chain.bin`, which is migrated automatically).
On restart every saved block is fully re-validated before it is trusted, then the node
syncs the rest from peers. Delete `DIR` to start fresh. Wallets already had `<key>.chain`.
Without `--data-dir` nothing is saved (old behaviour).

## 3-machine testnet (machines A, B, C; each runs one validator)
Each machine needs: Rust, this project built (`cargo build --release`), and Tor (Homebrew on Mac,
`apt install tor` on Linux) with its own hidden service for port 9735:

    HiddenServiceDir /path/to/latens-tor/      # chmod 700
    HiddenServicePort 9735 127.0.0.1:9735

1. On A only: `latens dev-init --dir testnet --validators 3` (slot time defaults to 30 s; don't go below
   30 s over Tor/I2P)
2. Copy `testnet/genesis.json` to ALL machines. Copy `validator-0.key` to A, `validator-1.key` to B,
   `validator-2.key` to C (and delete the other keys from each machine). Copy alice/bob wallets
   to whichever machine you test sends from. These are test keys: anyone who sees them owns them.
3. Read each machine's onion name: `cat latens-tor/hostname`.
4. Start a node on each machine (use the OTHER machines' onion names as bootstrap), e.g. on A:

       latens node --genesis testnet/genesis.json --validator-key testnet/validator-0.key \
         --transports tor --data-dir ~/latens-data \
         --bootstrap <B>.onion:9735 --bootstrap <C>.onion:9735

5. Wallet from any machine: `--peer <any node>.onion:9735` (see README).

All three validators must be online or their slots are skipped (blocks just come slower).
Since v0.9.2 nodes follow the longest valid chain (64-block finality, optional
`--checkpoint H:HASH`) and log equivocation. Still keep clocks correct (NTP) and never run two
nodes with the same validator key: that's equivocation, and it gets flagged.

## Hybrid sync (optional, v0.9.2)
Add a non-validator sync server on any machine with a public IP:

    latens node --genesis testnet/genesis.json --transports tor --bootstrap <A>.onion:9735 \
      --clearnet-sync hybrid --listen-clearnet 0.0.0.0:9736

Wallets can then bulk-sync over clearnet, while hashes are still vouched for over Tor:
`latens wallet ... --peer <A>.onion:9735 --clearnet-sync hybrid --clearnet-peer <IP>:9736 balance`.
Validators refuse `--listen-clearnet`.
