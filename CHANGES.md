# v0.9.9: fast first sync (Dec 13)
* Each release ships a chain snapshot (`network/chain-snapshot.bin`: final blocks only, made with the new `latens export-snapshot`). A wallet with no saved chain starts from it, checks every block exactly as if it had downloaded it, and fetches only newer blocks over I2P/Tor. Measured on mainnet: a new wallet was up to date in 45 s instead of 467 s. A wrong or damaged snapshot only costs time, never safety.
* The wallet and `watch` print how long checking the saved chain took (26,654 blocks: 1.2 s on an M-series Mac), so a lighter "assume-valid" check was not needed.
* Agent example (`examples/agent-payment`): payment requests written as `amount=.3` are read as 0.3.
* Not consensus, nodes unchanged.

# v0.9.8: 24-word recovery phrase (Dec 11)
* New wallets get a 24-word recovery phrase (standard BIP-39 English words and checksum, crate `bip39`). The first start asks: 1) create a new wallet, 2) restore from a phrase. The words are shown once, the screen is cleared, and the wallet file is only written after you type 3 of them back. The words are never stored.
* Keys come from the phrase by `Keys::from_phrase_entropy` (blake3, domain "latens wallet-phrase v1", address index 0; pinned by a test). The wallet file format is unchanged, so passphrase protection, viewing keys and the app work as before.
* `latens wallet-new --out FILE`, `latens wallet-restore --out FILE [--phrase-stdin]` (restore accepts the words a few at a time; typing hidden).
* `latens wallet ... move-all --to ADDRESS [--fee]`: moves every coin from an old (no-phrase) wallet to another wallet, one transaction per 2 notes. Old wallets keep working without it.
* Tested on mainnet: phrase wallet received 0.1 LTNS, its file was removed, it was restored from paper to the same address and balance, and move-all sent everything back.
* Not consensus, nodes unchanged: servers keep running v0.9.7.

# v0.9.7: append-only block log (Dec 9)
* Node persistence: `--data-dir DIR` now keeps the chain in `DIR/blocks.log` (new `src/blocklog.rs`). Each new block is appended and fsynced; a reorg cuts only the replaced blocks off the end. Before, the node rewrote the whole `chain.bin` (no fsync) every time the tip changed.
* Crash safety: each record carries a length and a CRC-32. On start a torn or damaged tail is cut off and those blocks are re-synced from peers. Every loaded block is still fully re-validated.
* Upgrade: on first start an existing v0.9.6 `chain.bin` is moved into `blocks.log` automatically and then left untouched as a rollback copy (v0.9.6 can still start from it and sync the rest).
* Faster node-to-node sync: `sync_from` now asks peers for up to 64 blocks per round trip (the v0.9.6 `GetBlocksMany` request) instead of 2; a v0.9.5 peer falls back to the 2-block request by itself. Reorg branch downloads (`fetch_fork`) are unchanged.
* Not consensus: block format, rules and wire messages are unchanged; v0.9.6 and v0.9.7 nodes run side by side.
* Wording: Cargo description and the CLI banner say "Mainnet Beta, unaudited" instead of "Experimental".

# Red-team review (Nov 25)
* One-button free claim: "Get my free LTNS" gets a code from the claim website (swap/claim_api.py), after an anti-bot puzzle the app solves (sha256, CLAIM_POW_BITS). One code per connection per day, daily cap, no IPs or addresses stored. Set DEFAULT_CLAIM_URL in src/ui.rs before building the release app.
* Wallet app: "Claim free LTNS" box on the Get coins tab (paste a voucher code; plain-words results; privacy tip to claim into a separate wallet).
* Minimum relay fee 0.0001 -> 0.001 LTNS (wallet app default, CLI check and help text updated). Relay policy only, not consensus.
* CONSENSUS (pre-genesis): note tree depth 20 -> 32 (~4.3 billion notes). At depth 20 an attacker could fill the tree for a few dollars of fees and halt payments and block production for good. New circuit fingerprint: publish it with genesis.json; test chains must restart.
* Proposers never pick more txs than fit in the note tree (room is kept for the block's mints), so a nearly full tree can't stop block production.
* Finality now needs a strict majority of validators building on top (plus FINALITY_DEPTH). A validator cut off by a partition or an eclipse attack can rejoin instead of being stuck on its own fork forever. Snapshots keep a sparse ladder back to MAX_UNFINAL_BLOCKS (1024).
* Privacy: wallets start the Dandelion hop counter at a random value, so the first stem node can't tell it is talking to the wallet that made the tx.
* Swap site: finished orders forget the SOL-payment <-> Latens-address link after 7 days. Buy page: removed the in-browser AI helper (third-party code from cdn.jsdelivr.net on the page that shows the deposit address); script moved to buy.js; CSP script-src 'self'.
* Board: lookalike-letter (homoglyph) impersonation blocked (skeleton matching; contact must be plain ASCII), notes can't claim official/staff/escrow, links without "://" (t.me/x, bit.ly/x) refused, more invisible characters stripped, IPv4 grouped by /24, whole-board post cap, deep-JSON crash fixed, verify-sol can require the buyer's address to have signed the payment.

# Block-checking audit + fuzzing (Nov 23)
* CONSENSUS CHANGE (pre-genesis): block signatures now cover the chain's genesis id (`BlockHeader::signed_message`). A signature made on a test network can no longer be replayed here, e.g. as double-signing evidence to jail a validator who reused a key. Old test-chain data will not load; start test chains fresh.
* Reorg: every block in a peer's branch must carry a valid validator signature BEFORE we rewind. A junk branch used to make the node re-check up to ~80 of its own blocks (all proofs, under the chain lock) first.
* Fuzzing: plain-Rust fuzz tests in tests.rs (`fuzz_decode_frame_never_panics`, `fuzz_apply_block_from_mangled_network_bytes`, `fuzz_apply_block_from_a_lying_proposer`), plus `cargo fuzz` targets in `fuzz/` (`decode_frame`, `apply_block`). `src/lib.rs` is empty unless the `fuzzing` feature is on.

# Invoices, viewing keys and receipts (Nov 19)
* Payment ID: 16 bytes inside the encrypted memo (MEMO_PLAINTEXT_LEN 40 -> 56, MEMO_LEN 88 -> 104). Fixed length, zero by default. Chain rule `memo.len() == MEMO_LEN` updated automatically; circuit unchanged.
* `latens invoice`, `send --pay / --invoice`, `latens view-key`, `latens watch`, `latens wallet ... received | receipt | verify-receipt`.
* New `src/receipt.rs`: payment requests, sent records (`<wallet>.sent`, mode 0600), payment proofs.
* Wallet app: Reference field and invoice paste on Send, Make an invoice on Receive, new Receipts tab (list, make, check, viewing key).
* Wallets default to I2P + Tor only (Yggdrasil is encrypted but not anonymous); nodes keep all three.

# Changes from v0.5 (bug fixes)

Compile errors (the original did not build)
1. `SynthesisError::AssignmentRequired` does not exist in arkworks 0.4 → `AssignmentMissing` (zk.rs).
2. `choose_multiple` missing: ark-std re-exports `rand` without `alloc`; added `rand = "0.8"` (Cargo.toml).
3. `mod tests;` declared but no file → added `src/tests.rs` with 21 new tests.

Consensus / logic
4. Liveness: proposer was chosen by block height, so one offline validator halted the chain forever (a lone validator never produced a block). Now slot-based from timestamps; skipped slots are fine; one block per slot (chain.rs `proposer_index_at`, `slot_is_open`).
5. Tokenomics didn't match the labels: "genesis supply 75M" was printed but real genesis was 140 grains; nothing capped supply; burn was 35%. Replaced with consensus-enforced 75M cap / 3M genesis / 72M vault / 500k-per-quarter / 25% burn.
6. Proposer "rewards" were an unspendable in-memory number, so 65% of fees silently vanished from supply. Now minted as real public notes the validator can spend.
7. Block headers didn't commit to fees/burns/supply; now signed and checked.
8. Block signatures used non-strict ed25519 verification (malleable → two hashes for one block); now `verify_strict`.
9. Possible "faerie gold" collision between consensus-minted notes and tx outputs, closed with a domain-separated `mint_rho`.
10. Fee overflow in `build_block` with adversarial fees could make a producer's own block fail; filtered.
11. Demo "attacks" (memo swap, fee bump) ran after the tx was already mined, so they showed `NullifierAlreadySpent` instead of proving the proof binds memos and fee. Now run before inclusion → `InvalidProof`.
12. `MAX_ANCHORS` 128 → 8640, so txs built against a slightly old tree (e.g. offline) aren't rejected after about 20 minutes.

Network input / DoS
13. Light wallet trusted any peer: blocks weren't verified, so a malicious node could show fake balances; and the download loop was unbounded. Now every block is fully validated (`net::sync_chain`), with a cap, and bad peers are dropped.
14. Unsolicited `Peers` messages from any inbound connection were added to the peer table (eclipse / table flooding). Now ignored; peers come only from replies to our own `GetPeers` (new discovery task).
15. Groth16 pairing checks ran while holding the chain mutex (one tx could stall the whole node). Now cheap checks under the lock, pairing on a blocking thread.
16. Rate limit charged every message the same; now weighted by cost (blocks and downloads cost more), plus a global budget for serving block downloads.
17. Replies to inbound requests had no write timeout (slow reader could pin a task).
18. No minimum relay fee (free spam); added `MIN_RELAY_FEE` (relay policy, not consensus).
19. `GetBlocks { from_height }` cast u64→usize unchecked; now `try_from`.
20. `now + MAX_FUTURE_DRIFT_SECS` could overflow; now saturating.

Real-world readiness
21. Hardcoded demo seeds (validators, wallets, Groth16 setup seed 0xB1A5, genesis RNG) removed or test-only; keys and genesis load from files. Secret files are 0600 and never overwritten.
22. Wallet address/amount CLI used demo names and raw integers; now hex addresses and decimal OBS.

# Changes for secure setup ceremony (v0.6.1)

23. **Trusted-setup hardening**
    - `dev-init` now requires the explicit flag `--accept-single-party-risk` and prints a
      loud warning. Single-party keys remain available only for pure local testing.
    - New multi-contributor ceremony:
      - `obscura ceremony contribute --name NAME --out FILE` writes a 32-byte OS-entropy
        contribution (mode 0600, never overwritten).
      - `obscura ceremony finalize --contrib FILE... --out-dir D` mixes the contributions
        with a domain-separated BLAKE3, runs the circuit-specific Groth16 setup from the
        mixed seed, writes `proving.key`, `verifying.key` and a public `transcript.json`,
        then deletes the contribution files.
    - Security model: if at least one independent contributor generated true entropy and
      later destroyed every copy of their contribution, no single party (including the
      person who ran finalize) can reconstruct the toxic waste and forge proofs.
    - The transcript is public so anyone can re-derive the seed hash and confirm the
      published keys match the claimed contribution list.
    - This is a practical 1-of-N entropy ceremony, not a full BGM17 phase-2 with DLEQ
      proofs. For production still prefer an external audited Powers-of-Tau + phase-2
      tool-chain (or a transparent SNARK).

# v0.8.0 — Halo2 is the only proof system (Groth16 and the ceremony removed)

NOT COMPILED: written without a Rust toolchain. Expect first-build compiler errors.

26. **Circuit rewritten (`src/zk.rs`).** The v0.7.x `zk_halo2.rs` skeleton could not have
    worked: it returned an error for the blank circuit (so key generation failed), it built
    keys from the witnessed circuit on every proof, it skipped Merkle membership with Rust
    `if` branches (circuit shape depended on witness data), its range-check result was
    discarded and never tied to the value used in commitments, value sums were computed
    outside the circuit and compared with themselves, and the first nullifier used to derive
    output rhos was a free witness. The new circuit has one fixed shape and:
    - 64-bit range checks whose final accumulator IS the value used everywhere else;
    - conservation as a gate over those same cells: in0 + in1 = out0 + out1 + fee;
    - membership-or-dummy as the gate `value * (root - anchor) = 0`;
    - nullifiers, output commitments, anchor, fee and memo copy-constrained to the instance;
    - output rho = Poseidon(first_nullifier, tag) computed from the constrained nullifier;
    - Poseidon (P128Pow5T3) for every hash, natively and in-circuit; distinct domain tags.
27. **Fully integrated**: `Fr` is `pallas::Base` everywhere (chain, wallet, net, tests);
    Merkle tree, memo commitment and notes use Poseidon; `ProofSystem` replaces
    `Groth16Verifier` and the proving/verifying key types.
28. **No keys, no ceremony.** Removed `ceremony contribute|finalize`, `--vk`, `--pk`,
    `--accept-single-party-risk`, proving.key/verifying.key. Nodes and wallets derive keys at
    startup and print a circuit fingerprint (`ProofSystem::fingerprint`) to compare.
29. **Network limits retuned for multi-KiB proofs.** Tx/stem/relay/cover frames are padded to
    a constant 12 KiB (`net::TX_FRAME_BYTES`) so real txs and cover traffic stay
    indistinguishable; `MAX_TXS_PER_BLOCK` 1000 -> 200; `BLOCKS_PER_RESPONSE` 4 -> 2;
    relay tx limit 4 KiB -> 12 KiB; relay store 1 MiB -> 8 MiB; BLE frames up to 12 KiB.
30. **Verification hardening**: proofs over 8 KiB are rejected before parsing; trailing bytes
    after a proof are rejected; `prove_spend` self-verifies before returning.
31. **New tests** (`zk.rs`): honest spend, inflation, every public input bound, note not in
    tree, dummy-only spend, output-rho binding (MockProver); real proof round trip with memo
    swap / fee bump / trailing-byte / truncation tamper checks; key determinism.

# v0.8.1 — first-compile fixes
32. `halo2_gadgets` 0.3.x is yanked on crates.io: now `halo2_gadgets = "0.4"`.
33. Fixed a stray backslash in the `usage()` text in `main.rs` that left a string literal
    unterminated and produced ~95 cascading compile errors.
34. `halo2_gadgets` 0.1-0.4 are all yanked (soundness bug GHSA-ww9q-8r59-xv46 in the ECC
    gadget, fixed in 0.5.0). Now `halo2_gadgets = "0.5"`. Obscura only uses the Poseidon
    gadget, but 0.5 is the only resolvable version anyway.

# v0.8.2 — first test run: 37 passed, 2 failed, both fixed
35. `ble_chunks_round_trip_through_padded_frames` assumed a tx is exactly 6 BLE chunks; a
    Halo2 tx is ~70. The test now pushes all chunks in scrambled order with a duplicate.
36. `wrong_public_values_are_rejected`: the memo commitment was read back FROM the instance
    column, so MockProver (which re-reads its own instance) could never see a change. Real
    proofs were already binding (the real-proof tamper test passed), but the memo is now a
    witness constrained equal to public input 6, like the nullifiers and commitments.

# v0.8.3 — limits tuned to measured sizes
37. First clean demo run at full size (tree depth 20, K=13): proof 3200 bytes, circuit
    fingerprint ffbeabd2...2f3c. Limits retuned from my 5-9 KiB estimate to the measurement:
    MAX_PROOF_BYTES 8 KiB -> 4 KiB; TX_FRAME_BYTES 12 -> 6 KiB (BLE ~35 chunks per tx);
    RELAY_MAX_TX_BYTES 12 -> 6 KiB; RELAY_MAX_BYTES 8 -> 4 MiB; MAX_TXS_PER_BLOCK 200 -> 400.
    Removed a duplicate zk banner in the demo.

# v0.9.0: 43% fee burn and the 4-tier transport stack

Built and tested with rustc 1.99: default and `--features bluetooth` builds have zero
warnings; `cargo test --release` passes 52/52 (39 existing + 13 new).

Tokenomics (CONSENSUS CHANGE, needs a new genesis)
38. `BURN_BPS` 2_500 -> 4_300. `Tokenomics::split_fee` now burns 43% of every block's fees
    (permanently destroyed) and re-mints 57% to the proposer. `burned = floor(fees * 0.43)`,
    `reward = fees - burned`, so not a single grain is created or lost. `BURN_BPS` is hashed
    into the genesis id, so v0.8 (25%) and v0.9 (43%) nodes reject each other's blocks.
    A compile-time assert pins 4300/5700. Tests updated (1000 -> 570/430, 20 OBS -> 11.4/8.6,
    rounding, conservation over a range of fees, the 1200 OBS block, the vault-cap test, and
    the e2e test where the proposer spends its 57% reward note).

Networking (new `src/transport.rs`, `src/lan.rs`; `src/net.rs`, `src/main.rs` updated)
39. `TorTransport` replaced by `MultiTransport`. Peer addresses are parsed strictly into
    `PeerAddr::{I2p, Yggdrasil, Onion}`. Anything else (clearnet IPs, hostnames, other IPv6)
    is rejected.
    - Tier 1 I2P: `<52 base32>.b32.i2p:<port>` (and 56-60 char b33). SOCKS5 to `--i2p-socks`
      (default 127.0.0.1:4447).
    - Tier 2 Yggdrasil: `[200:...]:<port>`, 200::/7 only, no zone ids. Direct TCP bound to our own
      200::/7 address (auto-detected from /proc/net/if_inet6, or `--yggdrasil-src`). It refuses to
      connect if no local Yggdrasil address exists (leak guard).
    - Tier 3 Tor: v3 `.onion:<port>`, SOCKS5 to `--tor-socks` (default 127.0.0.1:9050; `--socks`
      still works), fresh random SOCKS credentials per stream for circuit isolation.
40. Tier ordering and fall-through: `order_peers` sorts I2P > Yggdrasil > Tor, shuffled within a
    tier. A tier with 3 consecutive failures cools down for 60 s and moves to the back, and one
    success restores it. Used for wallet submit (up to 5 attempts across tiers), wallet/node sync,
    peer discovery, the Dandelion++ stem peer, and gossip fanout.
41. Gossip fanout bridges overlays: one peer from each available tier first, then by priority.
42. `--transports i2p,yggdrasil,tor` selects tiers (order stays fixed). Bootstrap, `--peer` and
    `GetPeers` replies are filtered to enabled tiers and canonicalized (dedupes `[0200::1]` vs
    `[200::1]`).
43. Optional second listener `--listen-yggdrasil` (must be in 200::/7). The main listener is still
    loopback-only, published through a Tor hidden service and/or an I2P server tunnel.
44. Offline is now "every enabled tier failing", because any tier's success feeds `Connectivity`.

Tier 4 Bluetooth, made automatic
45. Node: once offline, every tx it accepts is queued into the `RelayStore` (`fluff`), the whole
    mempool is queued at the moment it goes offline, and stem forwarding is skipped (no tier can
    carry it). The store is pushed with `ble::push_txs` every 10 s. Back online, new txs from the
    store enter Dandelion++, and our own queued txs are re-gossiped (`regossip`). Previously they
    were silently deduped by `seen_stem`.
46. Wallet: when every tier fails (including a failed submit after a successful sync), all unmined
    outbox txs are queued into a `RelayStore` and pushed on every offline run, not just the newest one.

Tier 5 LAN relay (new, optional, `--lan-relay on`, off by default)
47. `src/lan.rs`: the same padded relay frames and 182-byte chunks as BLE, sent over UDP multicast
    to 239.255.79.83:9736 with TTL 1. Receivers accept only private/link-local senders, use the
    bounded reassembler, verify proofs, rate-limit, and store. Receiving works on every OS.

New tests (13): I2P / Yggdrasil address parsing, classification and canonical form,
/proc/net/if_inet6 parsing, tier ordering, cooldown fall-through and recovery, disabled tiers,
fanout bridging, Yggdrasil leak guard, clearnet rejection, LAN source filter, LAN group scope,
and a real-socket LAN multicast round trip.

Live devnet run (1 validator, 3 s slots, local SOCKS5 test proxies standing in for i2pd and Tor):
* all tiers up: wallet synced over tier 1 only (5 I2P connects, Tor unused);
* I2P proxy stopped: tier 1 failed -> tier 2 refused (no local 200::/7, leak guard) -> tier 3 Tor
  succeeded with a distinct SOCKS credential on each of 6 streams; tx mined in block 17;
* supply after a 0.01 OBS fee: burned 0.0043 (43%), invariant ok;
* all proxies stopped: wallet went OFFLINE, saved the tx to the outbox, multicast it on the LAN;
  proxy restored -> outbox resubmitted automatically, mined in block 40;
* second node cut off: "all transports unreachable ... offline mode", accepted a wallet tx,
  queued it in the RelayStore, multicast it every 10 s; route restored -> "back online",
  re-gossiped, mined in block 94.

# v0.9.1
- `obscura node --data-dir DIR`: chain persisted to DIR/chain.bin, re-validated on load (src/main.rs, `Node::persist_loop` in src/net.rs).
- docs/TESTNET.md: 3-machine testnet steps.
- NOT COMPILED: written in a sandbox with no crates.io access. Run `cargo build --release` and report errors.

# v0.9.2: hybrid clearnet block sync and fork protection
Hybrid mode (`src/clearnet.rs`, `src/net.rs`, `src/main.rs`)
- `--clearnet-sync off|hybrid` (default off), `--clearnet-peer IP:PORT`, `--listen-clearnet IP:PORT` (node only), and `--clearnet-allow-private`. Clearnet flags without `hybrid` are an error.
- The clearnet lane is sync-only. The listener accepts only GetTip/GetHashes/GetBlocks and hangs up on anything else. It has its own budget (200/s global, 50/s per IP, 64 inbound) and withholds the newest 2 blocks.
- Blocks fetched over clearnet must match a hash list from overlay peers (a second overlay peer must agree on the last hash). A peer that mismatches is benched for 1 h. The final stretch to the tip and all fork resolution go over the overlay.
- Clearnet peers are never gossiped and never enter the overlay peer table. Only literal IPs are accepted (no DNS), and Yggdrasil, multicast and documentation ranges are excluded.
- Validators refuse `--listen-clearnet`. Hybrid mode on a validator prints a warning.
- New wire messages, appended so existing indices don't change: GetTip, Tip, GetHashes, Hashes.
- Overlay sync reuses one session per burst, so it uses one Tor circuit instead of one per request.

Fork protection (`src/chain.rs`)
- Longest-valid-chain fork choice (strictly longer only; ties keep the first-seen chain). Atomic `reorg` with snapshot rewind and full replay, restored on any failure. Orphaned txs return to the mempool.
- `FINALITY_DEPTH` = 64; `--checkpoint HEIGHT:HASH` for node/wallet/supply (`BlockError::CheckpointMismatch`).
- Equivocation detection (two strictly-verified signatures from the same validator in the same slot), logged, and the validator is flagged.
- Tips are polled from up to 3 overlay peers; a gossiped block that doesn't attach wakes sync right away.
- `obscura supply` prints the tip hash and the finalized height.

Tests: 62 passed, 0 failed (10 new): reorg_adopts_strictly_longer_branch_and_returns_orphans, failed_reorg_leaves_the_chain_untouched, finality_depth_and_checkpoints_block_deep_forks, equivocation_is_detected_with_valid_signatures_only, clearnet_parsing_is_ip_literal_and_public_only, only_sync_requests_are_allowed_on_clearnet, plus `hybrid_e2e` with real nodes behind an in-test SOCKS5 proxy (hybrid sync fetched 38 of 40 blocks over clearnet; a lying clearnet peer was benched; the listener is sync-only and lags; the wallet reorgs onto a longer branch). `cargo build --release` and `--features bluetooth` both build with zero warnings.

Live devnet (release binary, fake Tor SOCKS): the validator refused `--listen-clearnet`. A hybrid non-validator served clearnet sync. A wallet synced 54 blocks, 51 of them over clearnet, and the balance was correct. `--checkpoint` with the real hash marked the chain final up to that height. A wrong checkpoint stopped sync at the conflicting height and logged `CheckpointMismatch`.

Limits: not BFT. Longest-chain fork choice only resists a minority of validators. Equivocation evidence isn't gossiped or slashed. Clearnet sync needs at least one reachable overlay peer to vouch for hashes.

# v0.9.3: fork convergence fixes from the first live Tor testnet
Found by running 3 validators + 1 hybrid sync node on real Tor onion services (full report: docs/TOR_TESTNET_REPORT.md).
- Bug: with 10 s slots, blocks (12 to 16 s per onion hop) arrived after the next proposer's slot, so forks grew in lockstep. "Strictly longer, ties keep first-seen" never merged them; the network sat on 3 tips for 25+ minutes.
- Fork choice tie-break (`Blockchain::wins_tie`): for equal length, the earlier tip slot wins, then the lower hash. This is deterministic, so all nodes pick the same branch. `reorg`, `fetch_fork`, node `sync_from` and wallet sync handle equal-length forks.
- A gossiped sibling of our tip that wins the tie is adopted immediately (one-block reorg, no round trip) and re-gossiped.
- `dev-init` defaults to `--slot-secs 30`; a node warns below `MIN_ONION_SLOT_SECS` = 30.
- Wallet/supply sync logs rejected blocks (a `CheckpointMismatch` is called out explicitly).

Tests: 63 passed, 0 failed (new: equal_length_forks_converge_on_the_earlier_slot). Zero warnings in both builds.

Live Tor testnet with 30 s slots: converged with 0 forks; double-signing detected in 50 s by all 3 validators; a partitioned validator rejoined (dropped 3, adopted 6), and its orphaned tx was re-mined on the main chain (balances correct); a wallet on the abandoned fork reorged correctly; a lying clearnet server was benched at the first bad block; a wrong checkpoint was rejected. Hybrid sync gave no measurable speedup on a 33-block empty chain (75 s vs 77 s).

Known tradeoff: the earlier-slot tie-break lets a proposer that withholds a block orphan the next honest same-height block (bounded to one block per withheld slot). Finality votes are the proper fix.

# v0.9.4: double-signing penalties, all networks live, one-click packages
Consensus (new genesis needed: header signing domain `obscura/header-signing/v3`)
- `Block::evidence` (at most 8 `Equivocation`s per block) committed by `BlockHeader::evidence_root`. `Blockchain::verify_evidence` checks: known validator, both headers strictly signed by it, same slot, different hashes, canonical order (a.hash < b.hash), not in the future, at most `EVIDENCE_MAX_AGE_SLOTS` = 20,160 old, not already punished. A block with bad, duplicate or unpunishable evidence, or a wrong root, is `BlockError::BadEvidence`.
- `Penalties` (consensus state, kept in snapshots and rewound on reorg): 1st offense jails for `JAIL_BASE_SLOTS` = 2,880 slots, doubling per offense; `MAX_OFFENSES` = 3 removes the validator permanently. There's no stake, so the penalty is loss of block production and all fee rewards.
- `proposer_index_at` skips jailed/removed validators (the slot goes to the next active one; if all are penalized the plain round-robin applies, so the chain never halts).
- Equivocation detection finds the signer among all validators (it works when the schedule has been reassigned).

Networking
- `Msg::Evidence` (appended): verified, pooled (64), and gossiped with fanout; the producer includes pooled evidence (`build_block_with_evidence`); the pool is pruned once evidence is on-chain.
- Slashing protection: `DATA-DIR/signed_slot` is written and fsynced before a block is broadcast; the validator never signs that slot (or an earlier one) again. Without `--data-dir` it's in memory only, with a warning.
- `--yggdrasil-socks IP:PORT`: Yggdrasil tier through userspace yggstack (no TUN/admin).

Friend packages
- `obscura quickstart [host|new-network] [--tor-bridges snowflake]` (`src/quickstart.rs`), plus managed Tor (`src/managed_tor.rs`): reuse a running Tor (9050/9150/9055), otherwise start the bundled Tor Expert Bundle with a generated torrc (loopback SocksPort, own DataDirectory, `__OwningControllerProcess`, optional v3 onion service for the host, optional bridges from `bridges.txt`; Snowflake fallback if direct bootstrap stalls). Warms up a connection to a host onion before the first sync.
- `packaging/`: launchers (`Start Obscura.bat/.command`, `start-obscura.sh`, Host Network), README-FIRST.txt, and `make_packages.sh` (Windows x64 via mingw, macOS universal2 via cargo-zigbuild, static Linux musl).

Tests: 69 passed, 0 failed (6 new): evidence_on_chain_jails_the_offender_and_reassigns_its_slots, bad_evidence_is_rejected, three_offenses_remove_a_validator_permanently, reorg_rewinds_jail_state, evidence_survives_the_wire_and_slot_guard_persists, managed_tor_config_is_loopback_owned_and_publishes_the_onion. `cargo build --release` and `--features bluetooth` both build with zero warnings; the Windows, macOS and musl cross-builds have zero compiler warnings (the macOS link step prints a harmless "MacOSX.sdk not found" notice because no Xcode SDK is present).

Live (docs/LIVE_TESTNET_REPORT_v0.9.4.md): 3 validators + 1 hybrid node on real I2P (i2pd), Yggdrasil (yggstack on the public mesh) and Tor (onion services over Snowflake) at once. 74+ blocks with 0 reorgs; single-tier syncs over I2P (29.7 s), Yggdrasil (24.8 s) and Tor (33.8 s); a tx sent over I2P only was read back over Yggdrasil only. A cloned validator key double-signed: detected, gossiped, put on-chain in block 11, and the validator was jailed on every node. A restarted validator refused to re-sign its last slot. Friend package: the bundled Tor hosted an onion; a fresh friend copy received 250 OBS; the bundled tor exited with Obscura. The Windows build synced over Tor under Wine (the bundled tor.exe path is untested); the macOS build wasn't run.

Limits: still not BFT (no finality votes). The penalty is jailing/removal, not economic slashing. The packages are unsigned (SmartScreen/Gatekeeper warnings).

# v0.9.5: I2P and Yggdrasil bundled and started automatically
Friend packages now ship all three overlay networks and `quickstart` runs them by itself. No consensus or wire changes: v0.9.4 networks, genesis files and peers keep working.

Managed I2P and Yggdrasil (`src/managed_net.rs`)
- i2pd 3.0.0 (`i2p/i2pd[.exe]` + `i2p/certificates/`). The command line keeps SOCKS on 127.0.0.1 only (Obscura port 4457) and turns off the web console, HTTP proxy, SAM, BOB, I2CP, I2PControl, UPnP and the address book (`.b32.i2p` still resolves). Reseeds are verified and transit is limited to class L. An optional `i2p-reseed.su3` in obscura-data/ or network/ covers networks that block the reseed servers.
- Host: an i2pd server tunnel from the node's I2P destination to the node port. The keys live in `host-secrets/i2p-host.dat` (mode 600), so the address is stable. Its `.b32.i2p` address is computed in Obscura as base32(sha256(destination)).
- yggstack 1.0.6 (`yggdrasil/yggstack[-<arch>][.exe]`), which needs no TUN device or admin rights. The config comes from `-genconf`, then gets public peers (or `network/yggdrasil-peers.txt`), no listener, no admin socket, no multicast, and private NodeInfo. SOCKS runs on 127.0.0.1 (port 9056).
- Host: `-remote-tcp 9735:<node>` exposes the node on its Yggdrasil address. The identity is kept in `host-secrets/yggdrasil.json`.
- Lifetime: routers are spawned on the main thread and stop with Obscura:
  - Windows: Job object with KILL_ON_JOB_CLOSE (closing the window or a crash),
  - Linux: PR_SET_PDEATHSIG(SIGKILL),
  - Unix: a SIGINT/SIGTERM/SIGHUP self-pipe handler, plus normal exit.
  - Each router runs in its own process group, so Ctrl-C reaches Obscura first.
- A second Obscura on the same computer reuses the running routers (ports 4457/9056), e.g. the host's own wallet. `OBSCURA_BUNDLED_NETS=1` forces fresh ones (for testing).
- `socks5_probe` sends IPv6 literals as ATYP 4 and reads the full SOCKS reply.

Quickstart (`src/quickstart.rs`)
- Host: starts I2P, Yggdrasil and Tor, then runs the node on every tier that came up (`--transports i2p,yggdrasil,tor` plus the SOCKS ports). It writes the three addresses (new ones first, no duplicates) into `network/peers.txt`.
- Join: starts all three, then probes the host node over each network in parallel in the background, and continues as soon as one answers. Each wallet action uses the tiers that have reached a host, or all running tiers if none has yet. Tor failing is no longer fatal if I2P or Yggdrasil works. New menu item: `[4] Network status`.
- Packaging: `make_packages.sh TOR_DIR NETWORK_DIR OUT_DIR NETS_DIR` adds `i2p/` and `yggdrasil/` (on macOS, yggstack for both CPU types). New: `build_i2pd_linux_static.sh`, a fully static i2pd, since i2pd publishes no portable Linux build. The launchers chmod and un-quarantine the new binaries, and README-FIRST.txt explains the three networks, the Windows tray icon and Rosetta on Apple Silicon.

Tests: 74 passed, 0 failed. 5 new tests:
- managed_i2p_b32_address_matches_i2pd
- managed_i2pd_is_socks_only_on_loopback
- managed_yggdrasil_config_is_outbound_only
- quickstart_transport_args_and_peer_merge
- socks5_probe_sends_ipv6_literals_as_atyp4

`cargo build --release` and `--features bluetooth` have zero warnings. The Windows, macOS universal2 and musl cross-builds have zero compiler warnings (macOS only prints the usual "MacOSX.sdk not found" link notice).

Live (Linux, two separate folders, bundled binaries only, `OBSCURA_BUNDLED_NETS=1`):
- The host came up on all three networks. It printed a stable I2P address, a Yggdrasil address and the same onion as v0.9.4.
- The friend's quickstart reached the host over Yggdrasil first, and all three showed "connected" within about 2 minutes.
- The host's wallet reused the host's routers and sent 100 OBS (stem over I2P + Yggdrasil).
- The friend's wallet read the 100 OBS over I2P alone (12 s), Yggdrasil alone (7 s) and Tor alone (66 s), each from a fresh cache, including ~5 s of Halo2 key derivation.
- The friend sent 25 OBS back over all three (balance 74.9).
- Quit, SIGINT, SIGTERM, SIGHUP and SIGKILL of quickstart each left no i2pd or yggstack running.
- Found by the live run: killing a host's quickstart left the node child running (an orphan that could double-sign next to a restarted host). Fixed: node and wallet children now also die with quickstart (`managed_net::run_tied`: PDEATHSIG / Job object). Re-tested: SIGTERM on the packaged host stopped the node, i2pd, yggstack and tor.
- From the release zips:
  - A fresh unzip of the Linux package (first-run i2pd from the bundled certificates) showed I2P, Yggdrasil and Tor all "connected" and synced 94 blocks.
  - "Host Network" from a fresh Linux package plus host-secrets/ came up with the same three addresses and sent 10 OBS to that fresh friend, which received it.
  - Once, the host's own wallet sync stopped at height 84 of ~97 and caught up on the next sync (wallet sync, not new in v0.9.5).
- Windows package under Wine (headless, so under xvfb-run):
  - i2pd.exe worked, and the wallet synced 128 blocks over I2P only. Quit left nothing running.
  - Without a display, the GUI i2pd.exe exits, and Obscura reports "I2P not available" and carries on.
  - yggstack.exe started but couldn't reach public peers under Wine, and Tor was still connecting through Wine at the end. Neither has been tested on a real Windows PC yet.
- The macOS package was built but not run.

Limits: the bundled macOS i2pd is Intel-only (Rosetta 2 on Apple Silicon; without it Obscura uses Yggdrasil + Tor). The Windows i2pd is the upstream GUI build (tray icon). Bundled router versions must follow their upstream security releases. Yggdrasil hides your IP from the host but not from your public Yggdrasil peer, and is not an anonymity network.
