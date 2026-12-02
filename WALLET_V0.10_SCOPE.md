# Latens wallet v0.10 scope: encrypted wallet file + fresh addresses

Written 2026-11-22. Scoping only: no wallet code was changed. Nothing here touches the chain, the
circuit or the fingerprint ffbeabd2...2f3c, so it can ship as a wallet update without a new genesis.
Cargo was not available where this was written, so every item below needs a build and test on the Mac
(Run Tests.command) before it is trusted.

## A. Passphrase-encrypted wallet file  (recommended BEFORE launch)

Problem. Today the wallet key is a plain hex file (mode 0600 on Mac/Linux, no lock on Windows).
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

## Recommendation
1. Launch Mainnet Beta with the current wallet plus the documented warning that the key file is not encrypted.
2. Build A first (v0.9.7 or v0.10-a), because it protects against the most likely real loss: a stolen laptop or backup.
3. Build B after the beta has real users, reusing A's seed work.
