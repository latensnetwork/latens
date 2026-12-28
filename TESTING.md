# How Latens was tested

Latens is a **Mainnet Beta and has not been independently audited.** Everything on this
page was run by the project itself. No outside party has checked it. Nothing here is a
promise that the software is free of bugs; it is a record of what was done, so you can
judge it and repeat it.

Last updated: December 28, 2026 (current version: v0.9.11).

The results below are from the version and date given with each one, mostly v0.9.6. They have not
all been repeated on v0.9.11, which has 151 automated tests. On Windows, v0.9.11 was tested by hand
with an existing wallet only: creating a new wallet, sending, and the Update button have not been
tested there yet.

## 1. Automated tests

`cargo test --release` runs **126 tests; all pass** on v0.9.6 (0 failed, 0 skipped).
They cover:

- the chain rules: block validation, double-spend (nullifier) checks, anchors, fees, the
  fee burn, the supply cap and the supply invariant (circulating + locked + burned = cap)
- the vault and the founder and claim-pool schedules
- finality, validator rotation, jailing and double-sign evidence
- shielded transfers, receipts and viewing keys
- wallet key encryption and the network protocol (frames, padding, rate limits, sync,
  including the batched block request added in v0.9.6)

Run them yourself:

```bash
cargo test --release
```

## 2. Fuzzing

There are two fuzz targets in [`fuzz/`](fuzz/), run with `cargo-fuzz` (libFuzzer):

| Target | What it feeds in | What must never happen |
| --- | --- | --- |
| `decode_frame` | random bytes, as if a peer sent them | a crash |
| `apply_block` | damaged copies of a real block | a crash, a changed block being accepted, or the chain being left half-updated |

What was done:

- The fuzzers were first run on November 23 and 24, 2026, and run again on the v0.9.6 code on
  December 5, 2026, on the maintainer's Mac. The December 5 run: `decode_frame` for 10 minutes
  (42,742,672 inputs) and `apply_block` for 10 minutes (3,470,137 inputs), plus the plain fuzz
  tests at 200,000 rounds each. Log: [`docs/test-logs/`](docs/test-logs/).
- **No failing input was found, in either run.** The `fuzz/artifacts/` folder, where cargo-fuzz
  saves crashes, is empty.
- The inputs libFuzzer kept as interesting are in [`fuzz/corpus/`](fuzz/corpus/): 402
  damaged-block inputs and 6 frame inputs.
- Lighter versions of the same checks run inside every `cargo test`: 20,000 random inputs
  for the frame decoder and 5,000 each for two kinds of damaged block. You can raise that
  with `LATENS_FUZZ_ITERS=200000 cargo test --release fuzz_ -- --nocapture`.

What this does **not** tell you:

- The November runs were not logged, so we make no claim about their length. The December 5
  run is logged, with the counts above.
- The fuzz harness replaces the zero-knowledge proof check with "accept everything", so it
  exercises the block rules and the decoder, not the proof system.
- Ten minutes per target is a short run. It is a sanity check, not proof that the code
  cannot crash.

Run them yourself (needs the Rust nightly toolchain; see [`fuzz/README.md`](fuzz/README.md)):

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run decode_frame -- -max_total_time=600
cargo +nightly fuzz run apply_block -- -max_total_time=600
```

## 3. Internal red-team reviews

These were reviews of our own code, written up as we went. They are not an outside audit.

- **November 25, 2026.** A red-team pass led to: note tree depth set to 32, block finality
  changed to a strict majority of validators, a minimum relay fee of 0.001 LTNS, and
  hardening of the buy page and offer board. Because the proof circuit changed, the
  circuit fingerprint changed too; the current one is
  `3c9652832311768d839be91ec95e414e45f6dfe13265e205bfa9bd83d8bcdd33`.
- **November 27, 2026.** A second pass over the code changed since then (the 0.001 fee,
  the claim box, the wallet-pay button) found no exploitable issues: no shell injection,
  and the pool, owner and voucher limits are enforced by the chain itself, so a stolen
  claim key can move at most the 50,000 LTNS claim pool. It found one documentation error
  about where a signing key must be kept, which was corrected.

- **December 5, 2026.** The red-team check script was re-run on v0.9.6: all 126 tests passed,
  the full-size (depth 32) proof circuit was built, and a demo with real proofs verified.
  In the demo these scripted attacks were all rejected: swapping encrypted memos, bumping a
  fee, a validator proposing out of turn, a proposer minting 1,000,000 coins from the vault,
  replaying a transaction, and re-applying an old block. This is a check of known attacks by
  the project itself, not a new review. Log: [`docs/test-logs/`](docs/test-logs/).

## 4. Practice network and live checks

- Before launch, a practice network ran with two validators on two different hosting
  providers. Blocks flowed in both directions, and one validator correctly adopted the
  other's longer chain. A payout test of the buy page, on Solana's test network, passed.
  A free-claim test passed.
- On the live network, anyone can check the supply and the invariant themselves. On
  December 3, 2026 the chain was at height 2,183 (final up to 2,119) and reported
  `invariant ok: true`. The command is in the README (`latens supply`).
- A fresh v0.9.6 wallet on a Mac downloaded and verified the whole chain in about 2
  minutes, through I2P.
- The Windows download connects over Tor only (it leaves out the I2P program, which Windows
  antivirus programs flag). On December 3, 2026 it was downloaded from the project website to a
  Windows 10/11 PC, unzipped, started with `Start Latens.bat`, and synced to the live chain in a few
  minutes (block 3,602). This was one run on one machine; the sync time was not measured precisely,
  and antivirus behavior on other PCs may differ.

## 5. What has not been done yet

- No independent security audit. A package of the full source is ready to give to an
  auditor.
- A long (hours or days) fuzz run. The longest so far is 10 minutes per target.
- Hands-on testing of the Linux download. It is built automatically by GitHub; only the Mac
  and Windows downloads have been tested by hand.
- The three validators are run by one operator, so the network is centralized for now.

## Found a problem?

Please report it to support@latensnetwork.com. Reports are welcome. We will never ask for
your wallet file.
