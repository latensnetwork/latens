> [!WARNING]
> **This is the `v0.10-testnet` branch: TESTNET ONLY. Test coins have no value.**
> v0.10 adds hybrid quantum-resistant payment notes (ML-KEM-768 + X25519). It runs only on the public test network
> `latens-testnet-pq-1` (genesis and peers in `network-testnet/`); the switch to the new notes is at block 20,000.
> It is unaudited test software, and the rest of this README still describes the current Mainnet Beta release.
> The real wallet (Mainnet Beta) is on the `main` branch and under Releases.
> Downloads, faucet and bug bounty: https://latensnetwork.com/testnet
> Security problems: email support@latensnetwork.com privately first, please don't open a public issue.

# Latens v0.9.12 (Mainnet Beta, unaudited)

Developed by Ghost 👻

A shielded-payment blockchain node: Zcash-style 2-in/2-out private transactions,
a 4-tier network transport stack (I2P -> Yggdrasil -> Tor -> Bluetooth, plus an optional
LAN relay) with Dandelion++, encrypted memos, and automatic store-and-forward when
you're offline. 43% of every fee is burned.

**Proving system:** Halo2 (IPA commitments) over the Pasta curves, with Poseidon hashing.
It is **transparent: no trusted setup, no ceremony, no toxic waste.** Nobody can forge
proofs by knowing setup randomness, because there is none. The Groth16/BN254 backend and the
`ceremony` subcommands were removed in v0.8.

**Whitepaper:** [docs/latens-whitepaper.pdf](docs/latens-whitepaper.pdf) (also at https://latensnetwork.com/latens-whitepaper.pdf)

> **This is NOT production-ready.** It has never been audited. See [What remains before leaving beta](#what-remains-before-leaving-beta) below.

## Official sources

- Website: https://latensnetwork.com (including `buy.latensnetwork.com`)
- Code and downloads: https://github.com/latensnetwork
- Telegram: https://t.me/Latenscom
- Discord: https://discord.gg/2N8gCSEm7n
- Email: support@latensnetwork.com

We do not check any other copy. Wherever you got a download, always verify its hash and signature
first: [docs/VERIFY.md](docs/VERIFY.md). We never ask for your recovery phrase.

LTNS exists only on the Latens network. We have no token on Robinhood Chain or any other chain.

Found a security problem? See [SECURITY.md](SECURITY.md). What comes next: [ROADMAP.md](ROADMAP.md).

## Easiest way to try it (no Tor/I2P knowledge needed)

Release packages are named `Latens-v0.9.12-<os>.zip`. The macOS and Linux ones bundle all three
overlay networks: the official Tor Expert Bundle 16.0.4, the i2pd 3.0.0 I2P router, and
yggstack 1.0.6 (userspace Yggdrasil, no admin rights or TUN device; used for hosting, not by the
wallet). **The Windows package is Tor only** since v0.9.6, because Windows antivirus programs flag
the I2P program. Unzip, start **Start Latens**, and `latens quickstart` starts the bundled networks
the wallet uses (or a system Tor / Tor Browser that is already running), creates a wallet, probes the host node over each network in parallel, and opens the
wallet in your browser (balance / send / receive / network status). Each wallet action uses the
networks that have reached a host node. If a direct Tor connection doesn't finish, it retries
through Snowflake bridges automatically.

On macOS or Linux, a host runs **Host Network**, which starts the validator plus a v3 onion
service, an I2P server tunnel and a Yggdrasil `-remote-tcp` port, and writes the three addresses
into `network/peers.txt` (the keys live in `host-secrets/`, so the addresses never change). The
routers stop with Latens (Windows Job object, Linux PDEATHSIG, Ctrl-C/SIGTERM/SIGHUP handler).
Details: `packaging/README-FIRST.txt` (macOS, Linux) and `packaging/README-FIRST-windows.txt`.
The Windows and Linux packages are built by `.github/workflows/build-wallets.yml`.

## Your wallet is yours alone (keys and passphrase)
- Your wallet is created on YOUR computer. Nobody else ever sees your key or passphrase, including the Latens team.
- Protect the key file with a passphrase: `latens quickstart` offers it on first run, or run `latens wallet-encrypt --key FILE` any time. A new wallet made with a passphrase is written protected from the start.
- Only you can recover it. Wallets created in the wallet app since v0.9.8 have a 24-word recovery phrase that rebuilds them on any computer: write it on paper and keep it offline. Older wallets have no phrase and need a backup of `latens-data/my.wallet` (and its passphrase, if you set one). Without the phrase or a backup the coins are gone, and nobody can restore them.
- No unprotected copy is kept: the protected file is written, read back and opened, and only then replaces the plain one. Versions up to v0.9.11 did leave one, `FILE.plain-backup`, next to the wallet. If it is still there, the wallet says so at the start and offers to delete it (or run `latens wallet-encrypt --key FILE --remove-plain-backup`). It first proves that your passphrase opens the protected file and that both hold the same key, and you have to type DELETE.
- Deleting or overwriting a file does not guarantee that it is gone: SSDs, backups and other copies of the folder can still hold the unprotected key. If someone else could have got one, make a new wallet and send your coins to it.
- A passphrase does not protect you from malware on your computer while the wallet is unlocked.

## Updating (from v0.9.11 on)

The wallet app tells you when a new version is out and updates with one click. It asks the nodes it already
syncs with (over I2P/Tor, no website), accepts only a program signed with a Latens release key
(`docs/release-signing/`) for this network and newer than the running one, and changes nothing until you press
Update. Only the program file and, since v0.9.12, the bundled Tor files are replaced, together or not at all;
`latens-data/` is not touched and the old program is kept as `latens.old`. A node can at most hide an update from you. To stop the automatic check, create an empty file
`latens-data/no-update-check`. How it works: `src/update.rs`. Versions before v0.9.11 must be replaced by hand
once:
1. Quit Latens and unzip the new version. Do not start it yet.
2. Copy your `latens-data` folder into the new folder. (If there already is one with a wallet in it, stop: do not
   replace or merge them, or you can lose that wallet.)
3. Start the new version. Check that it shows your address and balance. If it offers to delete an unprotected copy
   of your key, do that.
4. Only then delete the old Latens folder. Do not keep both: the old one still has your wallet file in it, and
   possibly an unprotected copy of your key.

Why copy and then delete, not move: between two disks a move is a copy and a delete in one go, and if it stops
halfway, or replaces a folder that is already there, the wallet file can be lost. This way the original stays
until you have seen the new one work.

## Build, run, test

```bash
cargo build --release                      # transparent Halo2 (no ceremony)
cargo build --release --features bluetooth # adds the Bluetooth relay
cargo test --release
./target/release/latens                   # in-process demo
```

What was tested, how, and what has *not* been done yet: [TESTING.md](TESTING.md).

How to check the downloads (signed checksums, what is inside each zip, building it yourself): [docs/VERIFY.md](docs/VERIFY.md).

v0.9.12 builds with `cargo build --release`, and `cargo test --release` runs 191 tests (one sends real
LAN multicast, so it fails where that is blocked). The circuit fingerprint is `3c965283...dd33` (Nov 25, 2026: note tree depth 32; was `ffbeabd2...2f3c`).
See CHANGES-RENAME.md. A live devnet run exercised every tier. Every node and wallet derives the Halo2 parameters and keys at startup (a few seconds) and
prints a circuit fingerprint; all honest nodes print the same one. On Linux the Bluetooth build compiles libdbus from source
(the `vendored` feature), so no system packages are needed.

### Local devnet

```bash
# Writes genesis.json + validator/wallet key files. There are no proving keys to make or share.
latens dev-init --dir devnet
# Publish the printed circuit fingerprint next to genesis.json.

# Peers can be any mix of tiers; they are always tried I2P first, then Yggdrasil, then Tor.
latens node --genesis devnet/genesis.json --validator-key devnet/validator-0.key \
             --bootstrap <52 chars>.b32.i2p:9735 \
             --bootstrap '[200:1234:...:1]:9735' \
             --bootstrap <56 chars>.onion:9735
latens wallet --key devnet/alice.wallet --genesis devnet/genesis.json \
               --peer <..>.b32.i2p:9735 --peer <..>.onion:9735 balance
latens wallet ... send --to $(latens address --key devnet/bob.wallet) --amount 12.5 --fee 0.01
```

You need at least one of: an I2P router (i2pd or Java I2P) with its SOCKS proxy on
127.0.0.1:4447, the Yggdrasil daemon, or Tor on 127.0.0.1:9050. Clearnet is used only
for block sync, and only in opt-in hybrid mode (see below). The overlay listener binds loopback only;
publish it as a Tor hidden service and/or an I2P server tunnel, and optionally add
`--listen-yggdrasil '[your 200:: addr]:9735'`. Outbound-only nodes and wallets don't need a
hidden service at all.
Setup for each daemon is in [docs/TRANSPORTS.md](docs/TRANSPORTS.md).

## Network transport stack (`src/transport.rs`, `src/net.rs`)

| Tier | Transport | Peer form | Route | Anonymity |
|---|---|---|---|---|
| 1 | I2P | `<52 base32>.b32.i2p:<port>` (also b33, 56-60 chars) | SOCKS5 to the I2P router, `--i2p-socks 127.0.0.1:4447` | hides IP; one local I2P destination for all streams |
| 2 | Yggdrasil | `[200:...]:<port>` (200::/7) | direct TCP over the encrypted IPv6 mesh, bound to our own 200::/7 address | **encrypted, not anonymous** |
| 3 | Tor | v3 `<56 base32>.onion:<port>` | SOCKS5 to Tor, `--tor-socks 127.0.0.1:9050`, fresh SOCKS credentials per stream (circuit isolation) | hides IP; streams unlinkable |
| 4 | Bluetooth | nearby devices | `RelayStore` + `ble::push_txs` when tiers 1-3 are all down | reveals physical proximity |
| 5 (optional) | LAN | same Wi-Fi / LAN | `RelayStore` + `lan::push_txs` (UDP multicast, TTL 1) when offline, `--lan-relay on` | reveals the device to the LAN |

* **Tier order is fixed.** Whenever a node or wallet picks peers (submitting a tx, syncing,
  peer discovery, choosing the Dandelion++ stem peer, gossip fanout), it sorts them I2P,
  then Yggdrasil, then Tor, random within a tier (`MultiTransport::order_peers`).
* **Automatic fall-through.** Every connect attempt updates per-tier health. After 3
  consecutive failures a tier goes on a 60 s cooldown and moves behind the healthy tiers,
  so traffic flows to the next tier; one success restores it immediately. A wallet tries
  up to 5 peers across tiers before it treats the send as offline.
* **Bridging.** Gossip fanout always includes one peer from each available tier before
  filling by priority, so a node with peers on several overlays connects them into one
  network (otherwise a Tor-only node would only learn about I2P-side blocks by polling).
* **Offline = every enabled tier failing** for `--offline-after` seconds (default 60), or
  no peers. A success on any tier means online.
* **Yggdrasil leak guard.** Tier 2 only connects if this machine has a 200::/7 address
  (auto-detected from `/proc/net/if_inet6` on Linux, or `--yggdrasil-src` elsewhere) and binds
  the socket to it. If the daemon is down, the tier refuses instead of letting the OS try
  a 200::/7 destination through the normal IPv6 route.
* **Choose tiers** with `--transports i2p,yggdrasil,tor` (any subset; order stays fixed).
  **Wallets default to `i2p,tor` only** (the wallet app does not even start Yggdrasil), because
  Yggdrasil is encrypted but not anonymous: a host would see a stable address tied to the
  wallet, and direct Yggdrasil peers would see its real IP. **Nodes and hosts keep all three
  tiers**, so Yggdrasil is used node-to-node for reachability and resilience. A wallet can
  still opt in with `--transports i2p,yggdrasil,tor`.
* Same padded frames, Dandelion++, cover traffic, and rate limits on every tier. Peer
  addresses learned from `GetPeers` are only accepted for enabled tiers.

### Would more transports help?

Short answer: one more *offline* tier helps a lot; more *online* overlays mostly don't.
v0.9 adds the one that clearly helps (tier 5, LAN multicast) and leaves the rest as
recommendations. Details in [docs/TRANSPORTS.md](docs/TRANSPORTS.md#would-more-transports-help).

* **Added: LAN relay (tier 5).** Covers internet shutdowns and ISP outages where a Wi-Fi
  network, hotspot, or community mesh still works. Much more range and speed than BLE,
  receiving works on every OS (BLE receive is Linux-only), no new dependencies.
* **Worth adding next: Nym mixnet** for timing-analysis resistance against a global
  passive observer, which none of Tor / I2P / Yggdrasil give you. It needs a Nym client
  and a different integration model, so it's a larger change.
* **Worth considering: LoRa / Meshtastic** for kilometer-range offline relay. Very low
  bandwidth (a ~6 KiB tx is dozens of packets under duty-cycle limits), so tx-only.
* **Not worth it:** more IP overlays like Lokinet, or clearnet as a general transport. Each
  one adds attack surface, makes the node's traffic mix more distinctive, and splits peers
  across more networks, while adding little anonymity on top of I2P + Tor. Clearnet is used
  only for the narrow job of downloading public block data (hybrid mode, below).

## Addresses

An address is 128 hex characters: the owner tag and the encryption key. It has no check in it, so a typo is
almost always another valid address, and coins sent there are lost. Since v0.9.12 the same address also has a form
with typo protection: `ltnsm`, the 128 characters, and 8 check characters (the first 4 bytes of
SHA-256 of `latens mainnet address v1:` and the 128 characters). Every place that takes an address takes both.

- The wallet still shows, copies and puts in invoices the 128-character form, because wallets before v0.9.12 and
  the buy website read only that. The protected form is on the Receive tab, or `latens address --key FILE --checked`.
- It is only a way of writing: keys, files and the chain are the same as before.
- v0.10 long (quantum-resistant) addresses start with `ltnsqr` on mainnet and with `ltnsq` on the testnet. Their check
  characters are computed differently, so each network refuses the other's by name. The 128-character form is the
  same on both networks, so it can't tell them apart.

## The free claim and your privacy (`src/claim.rs`)

The one-click claim has to give the Latens website this wallet's address. Since v0.9.12 the program does that
through Tor only, on a route of its own, with the website's name looked up by Tor and its certificate checked. If
Tor isn't running the claim stops; it never uses the normal internet instead. The website still learns the address,
the time and that the request came through Tor, and a claim is public on the chain: it names the address it paid.
Up to v0.9.11 the claim went over the normal internet, so the website could see the IP address behind the wallet.

## Invoices, viewing keys and receipts (`src/receipt.rs`, `src/wallet.rs`)

Three wallet tools for shops, accountants and disputes. The chain rules changed only in one
way (below), so all of this must be in place before the real genesis.

* **Invoice (payment ID).** Every payment's encrypted memo carries a 16-byte *payment ID*
  (all zeros = none). It is inside the same fixed-length ciphertext for every payment, so the
  chain learns nothing, and only the sender and the recipient (or the recipient's viewing key)
  can read it. A shop makes a request, the customer pays it, and the shop sees which invoice
  the payment was for:

  ```
  latens invoice --key shop.wallet --amount 5 --id trade-5      # or --id auto
  latens:<address>?amount=5&id=trade-5
  latens wallet --key me.wallet ... send --pay "latens:<address>?amount=5&id=trade-5" --fee 0.001
  latens wallet --key me.wallet ... send --to <address> --amount 5 --fee 0.001 --invoice trade-5
  ```

  An ID is 1 to 16 letters, digits, `.` `_` `-` (not a command word such as `send`), or 32 hex
  characters. The wallet app has the same thing: paste a `latens:` request into *Send to*, and
  use *Receive > Make an invoice*.
* **Viewing key.** `latens view-key --key me.wallet` prints `latens-view1:...`. Whoever holds it
  can see every payment this wallet receives (amount, block, payment ID), and cannot spend. It
  cannot be revoked once shared, and it cannot see spends, so it cannot prove a current balance.
  Watch-only use:

  ```
  latens watch --view-key latens-view1:... --genesis genesis.json --cache watch.chain --peer <host> received [--invoice ID] [--json]
  ```
* **Receipts.** A payment proof (`latens-proof1:...`) shows ONE exact payment: which block and
  transaction, the amount and the recipient tag. It opens a single coin commitment and shows
  nothing about any other coin. The sender (from the record the wallet saves in `<wallet>.sent`)
  and the recipient (with the wallet or a viewing key) can both make it; anyone can check it:

  ```
  latens wallet --key me.wallet ... receipt --invoice trade-5      # or --tx HEX / --last
  latens wallet --key me.wallet ... verify-receipt --proof latens-proof1:... --to <address> --amount 5
  latens watch --genesis genesis.json ... verify-receipt --proof latens-proof1:...
  ```

  A receipt proves the payment, not who paid, and not the payment ID (the ID lives only in the
  encrypted memo). The wallet app has these under *Receipts*.
* **Chain change.** The memo plaintext grew from 40 to 56 bytes (`MEMO_LEN` 88 to 104), so
  transactions built by older software are rejected. The circuit is untouched: memos enter the
  proof only as a hash, so the circuit fingerprint does not change.

## Hybrid mode: clearnet block sync (`--clearnet-sync hybrid`, `src/clearnet.rs`)

Blocks are public data, so downloading them doesn't need an anonymity network. Hybrid mode
adds a direct-TCP lane that does **only block sync**. Everything else stays on the overlay.

| | overlay (I2P / Ygg / Tor) | clearnet lane |
|---|---|---|
| txs, Dandelion stems, cover traffic | yes | **never** |
| peer exchange, block announcements | yes | **never** |
| tip, hash list, fork resolution | yes | no |
| bulk block download | fallback | yes, only for overlay-vouched hashes |

How it stays safe:
* **Sync-only by construction.** The clearnet listener accepts only `GetTip`, `GetHashes`, and
  `GetBlocks`, and hangs up on anything else. The outbound client exposes only one call:
  `fetch_verified`.
* **The overlay decides what's true.** The node first asks overlay peers for their tips and a
  hash list (`plan_hybrid`). A second overlay peer has to agree on the last hash. Then it
  downloads exactly those blocks over clearnet. Each block's hash must match before full
  validation runs. A peer that serves anything else is benched for an hour. The last few
  blocks (`HYBRID_MIN_GAP`) and all fork resolution go over the overlay.
* **No identity linking.** Clearnet peers are never gossiped and never mixed into the overlay
  peer table, so nobody can tie an onion address to an IP. Only literal IPs are accepted,
  so there are no DNS lookups. Private and loopback addresses need `--clearnet-allow-private`.
* **Its own DoS budget.** There's a separate global token bucket (200/s) and a per-IP limiter (50/s).
  Inbound connections are capped at 64. The newest 2 blocks are withheld, so clearnet servers
  can't be used as a fast block-announcement oracle.
* **Validators can't serve clearnet.** `--validator-key` combined with `--listen-clearnet` is
  refused, because it would publish the IP of a block producer.

```bash
# public sync server (non-validator): clearnet port 9736, overlay as usual
latens node --genesis genesis.json --transports tor --bootstrap <X>.onion:9735 \
  --clearnet-sync hybrid --listen-clearnet 0.0.0.0:9736
# wallet: Tor client only (no hidden service), bulk sync from a clearnet server
latens wallet --key me.wallet --genesis genesis.json --transports tor --peer <X>.onion:9735 \
  --clearnet-sync hybrid --clearnet-peer 203.0.113.7:9736 balance
```

**Privacy cost:** a clearnet server sees your IP and knows you run Latens. It learns nothing about
your notes or txs, because every block is downloaded in full. If running Latens at all is
dangerous where you are, leave hybrid mode off (the default). Hybrid mode still needs at least
one reachable overlay peer to vouch for hashes.

Sync over the overlay is faster too. Requests now reuse one session, so a burst needs one
Tor circuit instead of one per request.

## Fork protection (`src/chain.rs`)

* **Fork choice:** the longest valid chain wins. When two chains are equally long, the tip from
  the earlier slot wins, then the lower hash (`Blockchain::wins_tie`). Every node computes the
  same answer, so forks that grow in lockstep still merge. A gossiped sibling block that wins the
  tie is adopted on the spot, with no extra round trip. `Blockchain::reorg` is atomic. It checks links first, rewinds to a
  snapshot (taken every 16 blocks), replays the new branch with full validation, and restores
  the old state if any block fails. Orphaned txs go back to the mempool.
* **Finality:** a reorg can never go deeper than `FINALITY_DEPTH` = 64 blocks.
* **Slot time:** over Tor, a fresh onion connection takes about 12 to 16 s, so a block needs
  more than a 10 s slot to reach the next proposer. `dev-init` now defaults to 30 s, and a node
  warns when the slot is under 30 s.
* **Checkpoints:** `--checkpoint HEIGHT:HASH` (node, wallet, supply) pins a block. Any chain that
  conflicts is rejected, and everything at or below it is final. `latens supply` prints the tip
  hash you can publish as a checkpoint.
* **Double-signing penalties (v0.9.4, consensus):** two validly signed headers from the same
  validator for the same slot are evidence. Nodes gossip it (`Msg::Evidence`), and the next
  proposer puts it in its block (`Block::evidence`, committed by `evidence_root` in the signed
  header, at most 8 per block). Every node applies the same penalty. There's no stake to
  slash, so the penalty is loss of block production and its rewards: a 1st offense jails the
  validator for 2,880 slots (1 day at 30 s), a 2nd for 5,760, and a 3rd removes it from the
  schedule for good. A jailed validator's slots go to the next active validator; if every
  validator is penalized the plain round-robin applies, so the chain never halts. Evidence
  is checked (both signatures strict, same slot, canonical order, at most 20,160 slots old,
  not already punished) and penalty state rewinds with the chain on reorg.
* **Slashing protection:** a validator writes the slot it's about to sign to
  `DATA-DIR/signed_slot` (fsync, before broadcasting) and never signs that slot again, so an
  honest crash-restart can't double-sign. Never run one validator key on two machines.
* **Tip quorum:** tips are compared across up to 3 overlay peers. A peer claiming a longer chain
  triggers fork resolution against it.

## Tokenomics (all enforced by consensus, in `src/chain.rs`)

| Rule | Value | Where |
|---|---|---|
| Units | 1 LTNS = 10^9 grains (9 decimals) | `GRAINS_PER_LTNS` |
| Max supply | 75,000,000 LTNS hard cap | `MAX_SUPPLY_GRAINS`, checked in `Blockchain::block_effects` |
| Genesis | exactly 950,000 LTNS circulating (treasury 750,000 + swap wallet 200,000), as public allocations in `genesis.json` | `GENESIS_CIRCULATING_GRAINS`; `Blockchain::new` rejects any other total |
| Founder vesting | 500,000 LTNS: nothing for 12 months, then 8 quarterly tranches of 62,500, minted by the chain to the founder address | `FOUNDER_VEST_GRAINS`, `Tokenomics::founder_vested_by` |
| Early-claim pool | 50,000 LTNS: first 10,000 claims x 5 LTNS, paid in 4 weekly tranches, needs a voucher signed by the key in genesis | `CLAIM_POOL_GRAINS`, `CLAIM_MAX` |
| Treasury vault | 73,500,000 LTNS locked at genesis | `TREASURY_VAULT_GRAINS` |
| Release | 500,000 LTNS per quarter to the treasury address (flat, not halving): 147 quarters, about 36.75 years | `Tokenomics::vault_released_by` / `vault_release_between` |
| Burn | **43%** of every tx fee is destroyed; the other **57%** goes to the block proposer's reward address | `Tokenomics::split_fee`, `BURN_BPS = 4_300` |

Everything locked at height 0 is 74,050,000 LTNS: 73,500,000 vault + 500,000 founder + 50,000 claim pool.
950,000 + 74,050,000 = 75,000,000. There is no block subsidy and no inflation: validators earn only the
57% share of fees, and every coin that ever exists was counted inside the 75,000,000 cap on day one.

* **Quarter** = 7,889,400 seconds (365.25 days / 4) of *block timestamp* after genesis.
  The first block whose timestamp crosses a quarter boundary **must** mint that
  release. If the chain was halted across several boundaries, the next block catches
  up. The vault empties after 147 quarters (36.75 years).
* **The vault has no key.** It's a consensus counter. A block that mints anything
  other than the exact scheduled amount, to anyone other than the genesis treasury
  address, is rejected (`BlockError::BadMints`), even when the block is validly signed.
  Releases can't be sped up or redirected without changing the consensus code. Once
  released, though, whoever controls the treasury key controls those coins. I chose a treasury
  over validator rewards to keep things simple. The treasury key is held as a 3-of-5 key
  split: any 3 of the 5 shares are needed to use it. The split is how the key is stored,
  not a multisig rule in the chain.
* **Released and reward coins are real, spendable notes.** Each block carries public
  `mints` (value + owner). Every node recomputes their note commitments
  (`zk::Note::mint`, `zk::mint_rho`) and appends them to the note tree. Wallets find
  them by owner tag (`wallet::ViewKey::scan_blocks`).
* **Supply is auditable despite the shielded pool.** Fees, burns, and releases are
  public and signed in every block header (`fees`, `burned`, `vault_released`,
  `total_released`, `total_burned`, `mint_root`). These always hold:
  `circulating = 950,000 + total_released − total_burned` and
  `circulating + vault_locked + total_burned = 75M` (`SupplyReport::is_consistent`).
  Hidden value can't be created, because the circuit enforces inputs = outputs + fee.
  Proofs need no trusted setup (Halo2).
* **Fee split** is `burned = floor(fees * 4300 / 10000)`, `reward = fees - burned`, so the
  two parts always add up to the fee exactly (e.g. 20 LTNS -> 8.6 burned, 11.4 to the
  proposer). `BURN_BPS` is hashed into the genesis id, so chains with a different burn rate
  can never accept each other's blocks. **Changing it is a consensus change: it needs a new
  genesis.** For Mainnet Beta it is 4_300.
* Burns lower the supply permanently. They don't refill the vault, so the 75M cap can
  only ever be approached from below.

## Tier 4: Bluetooth offline relay (`--features bluetooth`, `src/ble.rs`, `src/relay.rs`)

* **Automatic fallback.** The node or wallet counts as offline when no connection on any
  tier (I2P, Yggdrasil, Tor) has succeeded for `--offline-after` seconds (default 60)
  after a failure, or when it has no peers (`relay::Connectivity::is_offline`). A proxy
  or daemon being down counts as a failure. Once offline:
  * the node queues every tx it accepts (and its whole mempool, at the moment it goes
    offline) into its `RelayStore`, and every 10 s pushes the store with `ble::push_txs`
    (and `lan::push_txs` if `--lan-relay on`);
  * the wallet queues every unmined outbox tx into a `RelayStore` and pushes it on every
    offline run, so pending sends keep being offered until one gets through;
  * when any tier works again, the node drains the store into Dandelion++ (new txs) or
    re-gossips them (its own queued txs), and the wallet resubmits its outbox.
  Runtime switch: `--ble-fallback on|off` (on by default in the Bluetooth build).
* **Nearby devices store and forward.** They check the proof (an unknown anchor is
  allowed, since the relayer may be behind), then dedupe by tx hash. Limits are 6 hops,
  a 24 h TTL, 512 txs / 1 MiB, and 4 KiB per tx. Any device that's online feeds the
  txs into its normal I2P/Yggdrasil/Tor + Dandelion++ path. Blocks are not relayed over BLE.
* **Wallet offline mode.** The wallet keeps a verified chain cache (`<key>.chain`) and
  an outbox (`<key>.outbox`), so it can build a tx offline, hand it to Bluetooth, and
  resubmit it automatically next time it's online. Coins in unmined sends don't count
  toward the balance.
* **Relayed is not confirmed.** A tx sent over Bluetooth only counts once some device
  reaches the network and it's mined. Until then the sender can still spend the same
  coins somewhere else. Nullifiers prevent a double spend once one spend is mined, not
  before. An offline recipient must treat a Bluetooth payment as *pending*. An offline
  tx also has to reach the network within about 8,640 blocks of the wallet's last sync
  (`MAX_ANCHORS`, about 3 days at the 30 s slots mainnet uses), or it's rejected.
* **Privacy tradeoff.** Bluetooth reveals physical proximity. Advertising the service
  tells everyone in radio range that an Latens device is there, the BLE address can
  identify the device, and whoever pushes a brand-new tx is probably the person who
  made it. BLE links here aren't encrypted. This cuts against the rest of the design,
  which hides where nodes are, and that's why it's off unless compiled in.
* Tx/cover frames are padded to a fixed 6 KiB (same as the IP tiers), cut into identical 182-byte
  BLE writes (~35 per tx). Sending uses `btleplug` (cross-platform). Receiving uses `bluer` and only
  works on Linux.
* **Status:** it compiles, and the framing, relay store, and offline detection are
  unit-tested. It has **not been tested on real Bluetooth radios.** This build box had
  no adapter, and the node handles that cleanly by logging it and carrying on.

## Tier 5: LAN relay (optional, `--lan-relay on`, `src/lan.rs`)

* Same job as Bluetooth, over a local network: when offline, `RelayStore` txs are sent as
  the same padded relay frames, cut into the same fixed 182-byte chunks, to the multicast
  group 239.255.79.83:9736 with TTL 1 (never routed off the local link).
* Receivers accept only private / link-local IPv4 senders, reassemble with the bounded
  BLE reassembler, fully verify the proof, rate-limit, and store, exactly like BLE.
* Off by default: it tells everyone on the LAN (and the Wi-Fi operator) that this device
  runs Latens. Not encrypted. Relayed is not confirmed.
* Tested with real UDP multicast (`lan_round_trip_over_real_multicast`) and in the live
  devnet run, but not yet across separate physical machines.

## Hardening done for real-world use

* No hardcoded seeds outside tests. Validator and wallet keys load from files
  (`--validator-key`, `--key`). Secret files are written with mode 0600 and never
  overwritten. There are no proving/verifying key files: Halo2 keys are derived
  deterministically at startup.
* Genesis comes from a strict `genesis.json` (unknown fields are rejected), and a hash
  of it is chained into block 0. Nodes with different genesis files can't accept each
  other's blocks.

## What remains before leaving beta

Mainnet Beta has been live since December 2, 2026. These limits are still open. The order of work
is in [ROADMAP.md](ROADMAP.md).

1. **No outside audit.** The Halo2 circuit (Poseidon usage, range checks, membership/dummy gate,
   nullifier and rho binding), memo encryption, consensus and networking all need independent
   security and cryptography audits.
2. **One operator runs all three validators.** That operator could censor transactions or, in
   theory, rewrite recent unfinalized blocks. There is no staking and no open registration, and
   the validator set cannot change except through penalties.
3. **Not BFT finality.** Longest-chain fork choice, finality depth, checkpoints and on-chain
   penalties for double-signing resist forks by a minority of validators. A colluding majority can
   still build a longer chain within the 64-block window. There are no finality votes yet, so the
   withholding attack from the tie-break remains (bounded to one block per withheld slot). Peers
   have no sybil resistance.
4. **Benchmark under load.** v0.8.3 tuned limits to the measured 3.2 KB proof. Re-measure verify
   time on target hardware and retune `zk::K`, `MAX_TXS_PER_BLOCK`, and the `RELAY_*` limits if needed.
5. **More testing.** The network needs more time under load, adversarial testing, and longer fuzz
   runs (the longest so far is 10 minutes per target, see [TESTING.md](TESTING.md)).
6. **Performance and operations.** Block validation still holds the chain lock. Since v0.9.7 a node
   with a data folder saves the chain in an append-only block log (`src/blocklog.rs`), but it
   re-checks every saved block on restart, and the wallet re-verifies the whole chain on each run.
7. **The Bluetooth path** needs testing on real hardware, plus link encryption and
   pairing policy. The LAN relay needs testing across real machines and Wi-Fi APs.
8. **A small network.** It has three validators and one public sync node. The bundled macOS i2pd is
   Intel-only (Apple Silicon needs Rosetta 2).
9. **No Apple or Microsoft code signing.** Windows SmartScreen and macOS Gatekeeper warn on first
   run. Each release's list of hashes is signed with the Latens release key
   ([docs/VERIFY.md](docs/VERIFY.md)). Bundled third-party binaries (Tor, i2pd, yggstack) must be
   updated with each of their security releases.
10. **Hands-on testing is limited.** The macOS and Windows downloads have been run by hand on real
    computers. On Windows, v0.9.11 was tested with an existing wallet only: creating a new wallet,
    sending, and the Update button have not been tested there yet. We have no confirmed hands-on
    test of the Linux desktop download.
11. **Legal.** A privacy coin raises securities and money-transmission questions that need a
    lawyer's review.

## License

Licensed under either of the Apache License, Version 2.0 (`LICENSE-APACHE`) or the MIT license (`LICENSE-MIT`), at your option. See `COPYRIGHT` for the full notice.

Latens is Mainnet Beta software and has **not been independently audited**. It is provided "as is", without warranty. Use it at your own risk. The names "Latens", "Latens Network" and "LTNS" and the logo are marks of Latens Network LLC; the licenses cover the code, not the marks.

## Ownership

Latens is owned by Latens Network LLC. See `COPYRIGHT`.

Developed by Ghost 👻
