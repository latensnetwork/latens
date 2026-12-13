# Latens wallet v0.10 scope: encrypted wallet file + fresh addresses

Written 2026-11-22; updated 2026-12-06. Scoping doc: item A was built after it was written and shipped in v0.9.6; B, C and D are still plans. Items A and B touch neither the chain, the
circuit nor the fingerprint (3c965283...dd33 since Nov 25, 2026), so they can ship as wallet updates without
a new genesis. Item C (added 2026-12-06) changes the memo length that chain.rs enforces, so it needs a
coordinated validator upgrade, but still no circuit change and no new genesis.
Cargo was not available where this was written, so every item below needs a build and test on the Mac
(Run Tests.command) before it is trusted.

## A. Passphrase-encrypted wallet file  (DONE: shipped in v0.9.6, src/keystore.rs)

Status (2026-12-06). Built and published: `latens-wallet-enc1:` format, Argon2id + ChaCha20-Poly1305,
`latens wallet-encrypt`, and a passphrase prompt in `latens quickstart`. The text below is the original
plan from Nov 22 and is kept for the design record; it is not outstanding work. Still open: plain files for
unattended validators (by design), and a Windows file lock.

Problem (as of Nov 22; solved by v0.9.6). The wallet key was a plain hex file (mode 0600 on Mac/Linux, no lock on Windows).
Anyone who gets the disk, a backup or a synced folder gets the coins.

Design.
- New file format, one line of text: `latens-wallet-enc1:` + hex(salt 16 B | argon2 settings | nonce 12 B | ciphertext of the 64 key bytes + 16 B tag).
- Passphrase -> key with Argon2id (memory-hard; start at 64 MiB, 3 passes, 1 lane; stored in the file so it can be raised later).
- Encrypt with ChaCha20-Poly1305 (already a dependency). A wrong passphrase fails the tag check: no partial key is ever shown.
- Old plain files still open (with a warning) so nothing breaks. New wallets are created encrypted by default.
- New command `latens wallet-encrypt --key me.wallet`: writes the encrypted copy next to the original, decrypts it again to prove it round-trips, then keeps the plain file as `.plain.bak` until the user deletes it (the user decides, we never delete a key file).
- `latens wallet-decrypt`, and `latens wallet-passwd` to change the passphrase.

The hard part is the app, not the file. The app starts a child `latens wallet ...` process again and again
(balance refresh every 2 minutes, each send). Plan: the app asks for the passphrase once in the terminal
window before the browser opens, keeps it in memory only, and hands it to each child on a pipe
(`--passphrase-stdin`). Never in an environment variable, a command-line argument or a log. Key bytes are
wiped from memory after use (zeroize crate). No "remember passphrase", no recovery: a lost passphrase is lost
coins, and the setup text must say so, and tell people to write it down offline.

Needs. New crates: argon2, zeroize (and a no-echo terminal prompt, for example rpassword). Touches
genesis.rs (read/write secret file), main.rs (key loading, new commands), quickstart.rs (prompt + pipe), ui.rs (a clear
"locked" message if the child cannot open the key).

Tests to write. Round trip; wrong passphrase refused; tampered file refused; old plain file still loads;
passphrase never appears in argv/env/log; migration keeps the original; file mode 0600; empty passphrase refused.

Does not protect against. Malware running while the wallet is unlocked, a keylogger, a weak passphrase. Say so
in the app (suggest 5+ random words).

Effort. About one focused day of coding plus a day of testing on all three systems. Risk: medium (it is the
money path), contained (no consensus change).

## B. Fresh address for every payment  (recommended AFTER launch, v0.10 or later)

What the code allows. Good news: the proof circuit binds each INPUT to its own secret key nk
(`owner = H(nk, OWNER_TAG)`, nullifier `H(nk, rho)`, one nk per input), so one transaction can spend notes that
belong to different addresses. That means fresh addresses do not need a circuit change.

What it buys. On-chain, payments are already hidden. A fresh address stops two people who were both given
your one address from comparing notes and concluding they paid the same wallet. Invoices/payment IDs already
separate payments inside the memo; fresh addresses separate them OUTSIDE it, where shops, friends and the
board would otherwise see the same address.

What it costs.
- Key derivation. Today the wallet is one random key with no seed. Fresh addresses need a seed and
  `nk_i`, `view_i` derived from it by index i, so a backup of the seed restores everything. (Owner tags
  are hashes of nk, so a view-only holder cannot compute them: view keys must be exported per address.)
- Scanning. The wallet must check incoming blocks against every address it has handed out.
- Spending. Note selection must remember which key owns each note and supply the right nk per input.
  The wallet code today assumes a single key (`Keys`).
- Restore. Recovering from a seed means re-scanning the chain for the first N addresses (a "gap limit").
- Change. Change outputs should also go to a fresh address.
- New backup rules: seed = everything, so this should arrive together with A.

Effort. About a week with tests; risk: higher than A (note selection, scanning, restore all touch money).
Do not rush it into the launch build.

Interim. Until B exists: use a different invoice/payment ID for every customer or trade (already built:
`latens invoice --id trade-5` and the Receipts tab), and, if two parties must not be linkable, make a
separate wallet file for each purpose.

## C. Hybrid post-quantum note encryption: X25519 + ML-KEM-768  (PROPOSAL, not started)

Added 2026-12-06. Design proposal only: no code was changed, nothing here was built or tested.

Problem. Today each output carries an ephemeral X25519 key and a ChaCha20-Poly1305 memo
(`encrypt_memo` / `decrypt_memo` in src/wallet.rs). Every memo stays on-chain forever. Someone can record
them now and decrypt them later if X25519 is ever broken, which would reveal the value and blinding factor
of every note ("harvest now, decrypt later"). ChaCha20-Poly1305 itself is fine; only the key exchange is exposed.
The sooner a hybrid ships, the less history is exposed, and the chain is still very young.

Design.
- Address v2 carries the owner tag, the X25519 key AND an ML-KEM-768 encapsulation key.
- Sender: X25519 DH with an ephemeral key, plus ML-KEM-768 Encaps to the recipient key. Both shared secrets
  go into one KDF (HKDF-SHA256 or the existing BLAKE-based memo_key) together with both public values and the
  KEM ciphertext, the same way `memo_key` already binds epk and the recipient key today. The memo is secure
  if EITHER X25519 or ML-KEM holds.
- Symmetric part unchanged (ChaCha20-Poly1305, same payload: value, blind, payment id).
- ML-KEM keys come from the wallet seed (ML-KEM keygen takes a 64-byte seed), so this belongs with the seed
  work in item B and the wallet-file work in item A. One address-format change, one migration for users.

Cost.
- Per output: +1,088 bytes (ML-KEM-768 ciphertext). Memo grows from 80 + payment-id bytes to roughly 1.2 KB.
- Per address: +1,184 bytes (encapsulation key). Addresses go from 64 bytes (128 hex) to about 1.25 KB
  (about 2.5k hex characters). This is the bigger usability cost: pasting, QR codes, the buy page and swap
  payouts all need a plan (for example base64/bech32m-style encoding, a copy button, a QR for the file).
  Do not solve it by publishing keys in a directory: that would leak who is being paid.
- Bigger blocks and sync downloads; fine at today's volume, worth measuring before launch of v2.

Versioning. This is a CONSENSUS change, not just a wallet update: chain.rs rejects any transaction whose
memo length is not exactly MEMO_LEN (chain.rs, check on tx.memos). It does not touch the circuit or the
genesis fingerprint, but all validators must upgrade together, from a stated block height.
- Mixed v1/v2 memos would differ in length and split the anonymity set, so do NOT let both coexist
  indefinitely. Plan: from the cutover height only v2-length memos are valid (a single fixed length again);
  v1 wallets keep working only until that height. Mainnet Beta is the cheapest moment to do this.
- Put an explicit version byte in the memo, authenticated by the AEAD, so a later change is not a guessing game.

Library and risk. Use a maintained ML-KEM implementation (for example the RustCrypto `ml-kem` crate or
liboqs bindings), pin the exact version, check its audit status before relying on it, and test against
the official NIST known-answer vectors. A new primitive adds attack surface to an already unaudited beta.

Tests to write. Round trip; wrong key fails; tampered KEM ciphertext fails; each half of the hybrid alone
cannot decrypt; known-answer vectors for ML-KEM; all memos fixed length; v1 memo rejected after the cutover
height; address v2 encode/decode round trip; fuzz the new memo parser.

Does NOT make Latens quantum-safe. Halo2 proofs, spend authorization and signatures are still
elliptic-curve based. Honest wording for the site and docs: "hybrid post-quantum note encryption", never
"quantum-proof".

Effort. A few days of coding plus testing, mostly in wallet.rs, chain.rs and address handling. Risk: medium-high
(consensus change plus a new dependency). Decision still open: do it with B in v0.10, or earlier.

## D. Post-quantum validator signatures and the proof system  (LONG-TERM PLAN, not started)

Added 2026-12-06. Planning note only: no code was changed, nothing here was built or tested.

Where Ed25519 is used today. Validator block signatures (chain.rs: block header signature, equivocation
evidence) and the one-time genesis claim vouchers. User transactions carry NO Ed25519 signature: spending is
proven inside the Halo2 proof through the secret key nk. So a "both signatures on every transaction" rule has
nothing to attach to; the dual-signature idea fits validator block signing.

D1. Hybrid validator signatures (cheap, later).
- A block header is valid only if it carries a valid Ed25519 signature AND a valid post-quantum signature
  (AND-composition: an attacker must break both).
- Prefer ML-DSA (FIPS 204, final standard, simpler to implement safely). Falcon / FN-DSA needs careful
  floating-point Gaussian sampling and its standard is still being finalized. SLH-DSA (hash-based) is the most
  conservative but has large, slow signatures. Size per block is small (about 2.4 to 3.3 KB with ML-DSA).
- Validator keys are fixed in genesis, so this is a coordinated validator-set / consensus upgrade, like C.
  Do it together with C if a cutover height is already being set.
- Nearer validator risk is not quantum: three validators run by one operator. Decentralising the set
  matters more than the signature scheme.

D2. The proof system is the real long-term quantum exposure.
- Halo2 over the Pasta curves relies on elliptic-curve hardness. A large quantum computer could forge proofs,
  meaning counterfeit coins, which is worse than the memo leak that C addresses.
- Fixing it means replacing the proof system, not adding a signature.
- Hash-based STARKs are the mature post-quantum option, but proofs are larger (tens to hundreds of KB).
- Lattice-based SNARKs may give smaller proofs but are research-stage: few implementations, parameters still
  debated. Do not build on one for a chain that holds value.
- Action now: none beyond tracking the research. Revisit when a production-grade option exists.

How soon is the threat? (as of 2026-12-06, from public sources; estimates move fast)
- No machine today can do it. Google's Willow chip has 105 qubits. The largest neutral-atom array reported
  is about 6,100 qubits and had not been used for computation.
- Resource estimates keep falling. A Google Quantum AI paper puts breaking 256-bit elliptic-curve crypto at
  under 1,200 to 1,450 logical qubits, under 500,000 physical qubits, and minutes of run time. A separate,
  not peer-reviewed estimate (Oratomic) claims about 10,000 to 26,000 neutral-atom qubits could do it.
  Both depend on hardware that does not exist yet.
- Google has set an internal 2029 deadline to migrate its systems to post-quantum crypto.
- Realistic reading: not months; years. Nobody can give a reliable date, and the trend is toward sooner.
  Treat 2030 as a planning horizon, not a prediction.
- Why act on C early anyway: memos are on-chain forever, so anything recorded today can be decrypted later
  ("harvest now, decrypt later"). Signatures and proofs only matter at the moment a quantum computer exists,
  which is why D can wait and C should not.

Sources: https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/
and https://physicsworld.com/a/new-findings-shorten-the-road-to-cryptographically-relevant-quantum-computers/

## Recommendation
1. (Done) Launched Mainnet Beta with passphrase-protected wallet files (A, v0.9.6).
2. A is already shipped (v0.9.6). Skip it.
3. Build B after the beta has real users, reusing A's seed work.
4. Build C together with B (one address-format change, seed-derived ML-KEM keys), with a stated cutover height. Not before the 0.9.7 release-trust items.
5. D (post-quantum validator signatures, proof-system replacement) is a long-term plan: ML-DSA hybrid signatures alongside C's cutover if convenient; track proof-system research.
