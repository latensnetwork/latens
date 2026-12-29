//! Wallet layer: keys, addresses, encrypted note delivery, scanning, and sending.
//!
//! Key roles
//!   * spending key `nk`   : spend notes (computes nullifiers). Never leaves the wallet.
//!   * viewing key         : decrypts incoming memos => sees amounts you RECEIVE.
//!                           Cannot spend, and cannot tell which notes were later spent.
//!                           Safe to hand to an auditor or run on a watch-only device.
//!   * address             : (owner tag, X25519 public key). Share freely; it never
//!                           appears on-chain.
//!
//! Delivery: the sender encrypts (value, blind) to the recipient with an ephemeral
//! X25519 key + ChaCha20-Poly1305. Every output carries a memo of identical length,
//! and recipients find theirs by trial decryption, so the chain learns nothing about
//! who was paid. The recipient re-derives the note and checks it against the on-chain
//! commitment, so a malicious sender can't hand over a note that doesn't exist.
//!
//! Wallets scan blocks LOCALLY. Never ask a node "what's my balance / Merkle path":
//! that would tell the node which notes are yours.

use crate::chain::{build_transfer, Block, Blockchain, Hash, MerkleTree, SpendError, ZKTransaction};
use crate::zk::{fr_from_bytes, fr_from_uniform, fr_to_bytes, owner_of, random_fr, Fr, Note, ProofSystem, N_IN, N_OUT};
use rand::{CryptoRng, RngCore};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use std::collections::HashSet;
use x25519_dalek::{PublicKey, StaticSecret};

/// Payment ID (invoice reference): 16 bytes inside the ENCRYPTED memo. All zeros = none.
/// Only the sender and the recipient (or the recipient's viewing key) can read it; the chain
/// sees the same fixed-length ciphertext for every payment.
pub const PAYMENT_ID_LEN: usize = 16;
pub type PaymentId = [u8; PAYMENT_ID_LEN];
pub const NO_PAYMENT_ID: PaymentId = [0u8; PAYMENT_ID_LEN];

pub const MEMO_PLAINTEXT_LEN: usize = 8 + 32 + PAYMENT_ID_LEN; // value (u64 LE) + blind + payment id
pub const MEMO_LEN: usize = 32 + MEMO_PLAINTEXT_LEN + 16; // ephemeral pk + ciphertext + tag

/// Words the wallet command line uses as actions: refused as payment IDs so a flag value can
/// never be mistaken for an action.
const RESERVED_IDS: [&str; 7] = ["balance", "send", "claim", "received", "receipt", "verify-receipt", "move-all"];

fn is_id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
}

/// "trade-5" (1..=16 letters, digits, `.` `_` `-`, starting with a letter or digit so it can never
/// look like a command-line flag) or exactly 32 hex characters.
pub fn parse_payment_id(s: &str) -> Option<PaymentId> {
    let s = s.trim();
    let mut id = NO_PAYMENT_ID;
    if s.len() == 2 * PAYMENT_ID_LEN && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        id.copy_from_slice(&hex::decode(s).ok()?);
    } else if !s.is_empty() && s.len() <= PAYMENT_ID_LEN && s.bytes().all(is_id_char)
        && s.as_bytes()[0].is_ascii_alphanumeric() && !RESERVED_IDS.contains(&s)
    {
        id[..s.len()].copy_from_slice(s.as_bytes());
    } else {
        return None;
    }
    (id != NO_PAYMENT_ID).then_some(id)
}

/// Text when the ID is plain text ("trade-5") that parse_payment_id reads back as the same ID,
/// 32 hex characters otherwise, "" for none.
pub fn format_payment_id(id: &PaymentId) -> String {
    if *id == NO_PAYMENT_ID {
        return String::new();
    }
    let end = id.iter().position(|b| *b == 0).unwrap_or(PAYMENT_ID_LEN);
    if end > 0
        && id[end..].iter().all(|b| *b == 0)
        && id[..end].iter().all(|b| is_id_char(*b))
        && id[0].is_ascii_alphanumeric()
        && !RESERVED_IDS.contains(&std::str::from_utf8(&id[..end]).unwrap_or(""))
    {
        String::from_utf8_lossy(&id[..end]).into_owned()
    } else {
        hex::encode(id)
    }
}

// ------------------------------------------------------------
// Encrypted memos
// ------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Address {
    pub owner: Fr,
    pub enc_pk: [u8; 32],
}

impl Address {
    /// 128 hex chars: owner tag (32 bytes) || X25519 encryption key (32 bytes).
    pub fn to_hex(&self) -> String {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&fr_to_bytes(&self.owner));
        b[32..].copy_from_slice(&self.enc_pk);
        hex::encode(b)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let b = hex::decode(s.trim()).ok()?;
        if b.len() != 64 {
            return None;
        }
        let owner = fr_from_bytes(b[..32].try_into().ok()?)?;
        let enc_pk: [u8; 32] = b[32..].try_into().ok()?;
        if !enc_pk_ok(&enc_pk) {
            return None;
        }
        Some(Self { owner, enc_pk })
    }

    /// The same address with typo protection, for people to share: `ltnsm`, the 128 hex characters of
    /// `to_hex`, then 8 more that depend on all of them. Only text: nothing on the chain or on disk uses it.
    /// Programs from before v0.9.12 and the buy website only read the 128-hex form.
    pub fn to_checked(&self) -> String {
        let h = self.to_hex();
        let c = address_check(&h);
        format!("{CHECKED_PREFIX}{h}{c}")
    }

    /// Reads an address a person typed or pasted: the checked form, or the plain 128-hex one (which has no typo
    /// protection). `true` = it was the checked form. Capital letters are fine.
    pub fn parse(s: &str) -> Result<(Self, bool), &'static str> {
        let s = s.trim().to_ascii_lowercase();
        if s.starts_with(TESTNET_PREFIX) {
            return Err("this is a Latens TESTNET address; this wallet is for mainnet. Ask for their mainnet address");
        }
        let Some(body) = s.strip_prefix(CHECKED_PREFIX) else {
            return Self::from_hex(&s).map(|a| (a, false)).ok_or("this is not a complete Latens address. Copy all of it again");
        };
        if body.len() != 136 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("this address is not complete. Copy all of it again");
        }
        let (hex, check) = body.split_at(128);
        if address_check(hex) != check {
            return Err("this address has a typo: its check characters don't match. Copy all of it again");
        }
        Self::from_hex(hex).map(|a| (a, true)).ok_or("this is not a valid Latens address")
    }
}

/// Start of a checked mainnet address ("m" for mainnet).
pub const CHECKED_PREFIX: &str = "ltnsm";
/// Start of the long addresses of the v0.10 testnet. A mainnet wallet must not pay one.
const TESTNET_PREFIX: &str = "ltnsq";

/// First 4 bytes of SHA-256("latens mainnet address v1:" + the 128 lowercase hex characters), as hex. SHA-256 of
/// plain text, so that scripts (see examples/agent-payment) can check it too.
fn address_check(hex128: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::new().chain_update("latens mainnet address v1:").chain_update(hex128).finalize();
    hex::encode(&d[..4])
}

/// False for the low-order X25519 points (all-zero shared secret): a memo to such a key could be
/// read by anyone, and no real wallet has one. Checked when an address is read.
pub fn enc_pk_ok(pk: &[u8; 32]) -> bool {
    StaticSecret::from([0x42u8; 32]).diffie_hellman(&PublicKey::from(*pk)).was_contributory()
}

fn memo_key(shared: &[u8; 32], epk: &[u8; 32], recipient_pk: &[u8; 32]) -> [u8; 32] {
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(shared);
    material.extend_from_slice(epk);
    material.extend_from_slice(recipient_pk);
    blake3::derive_key("latens memo v1", &material)
}

/// The key is unique per ephemeral secret, so a fixed nonce is safe here.
const ZERO_NONCE: [u8; 12] = [0u8; 12];

pub fn encrypt_memo<R: RngCore + CryptoRng>(
    rng: &mut R,
    to: &Address,
    value: u64,
    blind: &Fr,
    payment_id: &PaymentId,
) -> Vec<u8> {
    let mut eb = [0u8; 32];
    rng.fill_bytes(&mut eb);
    let esk = StaticSecret::from(eb);
    let epk = PublicKey::from(&esk).to_bytes();
    let shared = esk.diffie_hellman(&PublicKey::from(to.enc_pk));
    let key = memo_key(shared.as_bytes(), &epk, &to.enc_pk);

    let mut pt = Vec::with_capacity(MEMO_PLAINTEXT_LEN);
    pt.extend_from_slice(&value.to_le_bytes());
    pt.extend_from_slice(&fr_to_bytes(blind));
    pt.extend_from_slice(payment_id);

    let ct = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(Nonce::from_slice(&ZERO_NONCE), pt.as_ref())
        .expect("encryption cannot fail");

    let mut out = Vec::with_capacity(MEMO_LEN);
    out.extend_from_slice(&epk);
    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), MEMO_LEN);
    out
}

pub fn decrypt_memo(view: &StaticSecret, my_pk: &[u8; 32], memo: &[u8]) -> Option<(u64, Fr, PaymentId)> {
    if memo.len() != MEMO_LEN {
        return None;
    }
    let epk: [u8; 32] = memo[..32].try_into().ok()?;
    let shared = view.diffie_hellman(&PublicKey::from(epk));
    if !shared.was_contributory() {
        return None;
    }
    let key = memo_key(shared.as_bytes(), &epk, my_pk);
    let pt = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(Nonce::from_slice(&ZERO_NONCE), &memo[32..])
        .ok()?;
    if pt.len() != MEMO_PLAINTEXT_LEN {
        return None;
    }
    let value = u64::from_le_bytes(pt[..8].try_into().ok()?);
    let blind = fr_from_bytes(pt[8..40].try_into().ok()?)?;
    let payment_id: PaymentId = pt[40..40 + PAYMENT_ID_LEN].try_into().ok()?;
    Some((value, blind, payment_id))
}

// ------------------------------------------------------------
// Keys
// ------------------------------------------------------------
#[derive(Clone)]
pub struct Keys {
    pub(crate) nk: Fr,
    view: StaticSecret,
}

impl Keys {
    pub fn generate<R: RngCore>(rng: &mut R) -> Self {
        let mut vb = [0u8; 32];
        rng.fill_bytes(&mut vb);
        Self { nk: random_fr(rng), view: StaticSecret::from(vb) }
    }

    /// TESTS ONLY: keys derived from a public label. Never use for real funds.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn from_seed(label: &str) -> Self {
        let seed = blake3::derive_key("latens test keys", label.as_bytes());
        use rand::{rngs::StdRng, SeedableRng};
        Self::generate(&mut StdRng::from_seed(seed))
    }

    /// Keys of address number `index` of a recovery-phrase wallet (v0.9.8), from the phrase's 32 bytes.
    /// NEVER change this: every phrase wallet would restore to a different address (see phrase.rs tests).
    pub fn from_phrase_entropy(entropy: &[u8; 32], index: u32) -> Self {
        use zeroize::Zeroize;
        let mut input = [0u8; 36];
        input[..32].copy_from_slice(entropy);
        input[32..].copy_from_slice(&index.to_le_bytes());
        let mut wide = [0u8; 64];
        blake3::Hasher::new_derive_key("latens wallet-phrase v1 nk").update(&input).finalize_xof().fill(&mut wide);
        let nk = fr_from_uniform(&wide);
        let vb = blake3::derive_key("latens wallet-phrase v1 view", &input);
        input.zeroize();
        wide.zeroize();
        Self { nk, view: StaticSecret::from(vb) }
    }

    /// Secret key file contents: nk (32 bytes) || X25519 view secret (32 bytes).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&fr_to_bytes(&self.nk));
        b[32..].copy_from_slice(&self.view.to_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 64 {
            return None;
        }
        let nk = fr_from_bytes(b[..32].try_into().ok()?)?;
        let vb: [u8; 32] = b[32..].try_into().ok()?;
        Some(Self { nk, view: StaticSecret::from(vb) })
    }

    pub fn address(&self) -> Address {
        Address { owner: owner_of(self.nk), enc_pk: PublicKey::from(&self.view).to_bytes() }
    }

    pub fn view_key(&self) -> ViewKey {
        ViewKey { view: self.view.clone(), address: self.address() }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct IncomingNote {
    pub note: Note,
    pub leaf_index: usize,
    /// Reference the sender attached (all zeros when none, and for genesis / mint notes).
    #[allow(dead_code)] // read by wallet front ends; `Wallet` itself only needs the note
    pub payment_id: PaymentId,
}

/// One payment found by a viewing key, with where it sits on the chain.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    pub note: Note,
    pub block_number: u64,
    pub tx_index: usize,
    pub output: usize,
    pub tx_id: Hash,
    pub payment_id: PaymentId,
    /// The nullifiers of the transaction that carried it (used to tell change from payments).
    pub tx_nullifiers: [Hash; 2],
}

const VIEW_KEY_PREFIX: &str = "latens-view1:";

/// Watch-only capability: sees incoming payments (amounts included), can't spend.
#[derive(Clone)]
pub struct ViewKey {
    view: StaticSecret,
    address: Address,
}

impl ViewKey {
    /// Shareable text form: `latens-view1:` + hex(view secret || owner tag). It lets whoever
    /// holds it SEE every payment ever received by this wallet. It cannot spend, and it cannot
    /// be revoked once shared.
    pub fn to_text(&self) -> String {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&self.view.to_bytes());
        b[32..].copy_from_slice(&fr_to_bytes(&self.address.owner));
        format!("{VIEW_KEY_PREFIX}{}", hex::encode(b))
    }

    pub fn from_text(s: &str) -> Option<Self> {
        let h = s.trim().strip_prefix(VIEW_KEY_PREFIX)?;
        let b = hex::decode(h).ok()?;
        if b.len() != 64 {
            return None;
        }
        let vb: [u8; 32] = b[..32].try_into().ok()?;
        let owner = fr_from_bytes(b[32..].try_into().ok()?)?;
        let view = StaticSecret::from(vb);
        let enc_pk = PublicKey::from(&view).to_bytes();
        Some(Self { view, address: Address { owner, enc_pk } })
    }

    /// Outputs of one tx that belong to this key: (output index, note, payment id).
    fn open_outputs(&self, tx: &ZKTransaction) -> Vec<(usize, Note, PaymentId)> {
        let mut found = Vec::new();
        let Some(nf0) = fr_from_bytes(&tx.nullifiers[0]) else {
            return found;
        };
        for j in 0..N_OUT {
            let Some((value, blind, payment_id)) =
                decrypt_memo(&self.view, &self.address.enc_pk, &tx.memos[j])
            else {
                continue;
            };
            let note = Note::output(value, self.address.owner, blind, nf0, j);
            // Reject notes that don't match the chain (malicious or buggy sender).
            if fr_to_bytes(&note.commitment()) == tx.output_commitments[j] {
                found.push((j, note, payment_id));
            }
        }
        found
    }

    pub fn scan_tx(&self, tx: &ZKTransaction, first_leaf: usize) -> Vec<IncomingNote> {
        self.open_outputs(tx)
            .into_iter()
            .map(|(j, note, payment_id)| IncomingNote { note, leaf_index: first_leaf + j, payment_id })
            .collect()
    }

    /// Every shielded payment to this key in `blocks` (the blocks AFTER genesis, in order),
    /// with its block number, position and payment ID. Genesis allocations and mints are not
    /// payments and are not listed here.
    pub fn received(&self, blocks: &[Block]) -> Vec<Received> {
        let mut out = Vec::new();
        for block in blocks {
            for (tx_index, tx) in block.transactions.iter().enumerate() {
                for (output, note, payment_id) in self.open_outputs(tx) {
                    out.push(Received {
                        note,
                        block_number: block.header.block_number,
                        tx_index,
                        output,
                        tx_id: tx.id(),
                        payment_id,
                        tx_nullifiers: tx.nullifiers,
                    });
                }
            }
        }
        out
    }

    pub fn scan_chain(&self, chain: &Blockchain) -> Vec<IncomingNote> {
        self.scan_blocks(&chain.genesis_notes, &chain.blocks[1..])
    }

    /// Public genesis allocations and per-block mints (vault releases, fee rewards)
    /// are recognised by owner tag; shielded outputs by trial-decrypting memos.
    /// `blocks` are the blocks AFTER genesis, in order.
    pub fn scan_blocks(&self, genesis_notes: &[Note], blocks: &[Block]) -> Vec<IncomingNote> {
        let mut out: Vec<IncomingNote> = genesis_notes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.owner == self.address.owner)
            .map(|(i, n)| IncomingNote { note: *n, leaf_index: i, payment_id: NO_PAYMENT_ID })
            .collect();
        let mut leaf = genesis_notes.len();
        let me = fr_to_bytes(&self.address.owner);
        for block in blocks {
            for tx in &block.transactions {
                out.extend(self.scan_tx(tx, leaf));
                leaf += N_OUT;
            }
            for (i, m) in block.mints.iter().enumerate() {
                if m.owner == me {
                    let note = Note::mint(m.value, self.address.owner, block.header.block_number, i as u64);
                    out.push(IncomingNote { note, leaf_index: leaf, payment_id: NO_PAYMENT_ID });
                }
                leaf += 1;
            }
        }
        out
    }
}

// ------------------------------------------------------------
// Wallet
// ------------------------------------------------------------
#[derive(Debug, PartialEq, Eq)]
pub enum WalletError {
    InsufficientFunds,
    AmountTooLarge,
    Spend(SpendError),
}

pub struct Wallet {
    pub(crate) keys: Keys,
    notes: Vec<IncomingNote>,
    seen_nullifiers: HashSet<Hash>,
    /// Nullifiers of our own txs that were sent (or relayed offline) but aren't mined.
    /// Excluded from the balance so we don't double-spend ourselves while offline.
    pending_nullifiers: HashSet<Hash>,
}

impl Wallet {
    pub fn new(keys: Keys) -> Self {
        Self { keys, notes: Vec::new(), seen_nullifiers: HashSet::new(), pending_nullifiers: HashSet::new() }
    }

    pub fn set_pending(&mut self, nullifiers: HashSet<Hash>) {
        self.pending_nullifiers = nullifiers;
    }

    pub fn address(&self) -> Address {
        self.keys.address()
    }

    pub fn view_key(&self) -> ViewKey {
        self.keys.view_key()
    }

    /// Local rescan against a (fully verified) chain object.
    pub fn sync(&mut self, chain: &Blockchain) {
        self.sync_blocks(&chain.genesis_notes, &chain.blocks[1..]);
    }

    /// Local rescan from raw blocks (post-genesis): finds incoming notes and marks spent
    /// ones by watching nullifiers.
    pub fn sync_blocks(&mut self, genesis_notes: &[Note], blocks: &[Block]) {
        self.notes = self.view_key().scan_blocks(genesis_notes, blocks);
        self.seen_nullifiers.clear();
        for block in blocks {
            for tx in &block.transactions {
                self.seen_nullifiers.extend(tx.nullifiers.iter().copied());
            }
        }
    }

    pub fn unspent(&self) -> Vec<IncomingNote> {
        self.notes
            .iter()
            .filter(|n| {
                let nf = fr_to_bytes(&n.note.nullifier(self.keys.nk));
                !self.seen_nullifiers.contains(&nf) && !self.pending_nullifiers.contains(&nf)
            })
            .copied()
            .collect()
    }

    pub fn balance(&self) -> u128 {
        self.unspent().iter().map(|n| n.note.value as u128).sum()
    }

    /// Pay `amount` to `to` (change returns to this wallet). Uses at most 2 notes.
    pub fn send<R: RngCore + CryptoRng>(
        &self,
        ps: &ProofSystem,
        tree: &MerkleTree,
        to: &Address,
        amount: u64,
        fee: u64,
        rng: &mut R,
    ) -> Result<ZKTransaction, WalletError> {
        self.send_with_id(ps, tree, to, amount, fee, &NO_PAYMENT_ID, rng).map(|(tx, _)| tx)
    }

    /// Like `send`, with a payment ID (invoice reference) for the recipient, and it also
    /// returns the two output notes as the sender knows them (the first is the payment): the
    /// sender needs the payment's blind to prove it later.
    #[allow(clippy::too_many_arguments)]
    pub fn send_with_id<R: RngCore + CryptoRng>(
        &self,
        ps: &ProofSystem,
        tree: &MerkleTree,
        to: &Address,
        amount: u64,
        fee: u64,
        payment_id: &PaymentId,
        rng: &mut R,
    ) -> Result<(ZKTransaction, [Note; N_OUT]), WalletError> {
        let mut notes = self.unspent();
        notes.sort_by(|a, b| b.note.value.cmp(&a.note.value));
        let need = amount as u128 + fee as u128;

        let picked: Vec<IncomingNote> = match notes.as_slice() {
            [a, ..] if a.note.value as u128 >= need => vec![*a],
            [a, b, ..] if a.note.value as u128 + b.note.value as u128 >= need => vec![*a, *b],
            _ => return Err(WalletError::InsufficientFunds),
        };
        let total: u128 = picked.iter().map(|n| n.note.value as u128).sum();
        let change = u64::try_from(total - need).map_err(|_| WalletError::AmountTooLarge)?;

        let spends: Vec<(Note, Fr, usize)> =
            picked.iter().map(|n| (n.note, self.keys.nk, n.leaf_index)).collect();
        let me = self.keys.address();
        build_transfer(ps, tree, &spends, [(amount, to), (change, &me)], fee, payment_id, rng)
            .map_err(WalletError::Spend)
    }

    /// Moves EVERYTHING to `to` (v0.9.8: e.g. from an old wallet to a new recovery-phrase wallet).
    /// A transaction spends at most N_IN notes, so this makes one transaction per pair of notes
    /// (biggest first). Each pays (its notes - fee) to `to`; the change output is zero. Notes whose
    /// value can't cover the fee are left behind (dust). Returns each tx with the amount it moves
    /// and its payment note (for the sent record).
    pub fn move_all<R: RngCore + CryptoRng>(
        &self,
        ps: &ProofSystem,
        tree: &MerkleTree,
        to: &Address,
        fee: u64,
        rng: &mut R,
    ) -> Result<Vec<(ZKTransaction, u64, Note)>, WalletError> {
        let mut notes = self.unspent();
        notes.sort_by(|a, b| b.note.value.cmp(&a.note.value));
        let me = self.keys.address();
        let mut out = Vec::new();
        for group in notes.chunks(N_IN) {
            let total: u128 = group.iter().map(|n| n.note.value as u128).sum();
            if total <= fee as u128 {
                continue; // dust: moving it would cost more than it is worth
            }
            let amount = u64::try_from(total - fee as u128).map_err(|_| WalletError::AmountTooLarge)?;
            let spends: Vec<(Note, Fr, usize)> = group.iter().map(|n| (n.note, self.keys.nk, n.leaf_index)).collect();
            let (tx, notes_out) = build_transfer(ps, tree, &spends, [(amount, to), (0, &me)], fee, &NO_PAYMENT_ID, rng)
                .map_err(WalletError::Spend)?;
            out.push((tx, amount, notes_out[0]));
        }
        if out.is_empty() {
            return Err(WalletError::InsufficientFunds);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod low_findings_tests {
    use super::*;

    #[test]
    fn flag_shaped_and_reserved_payment_ids() {
        for bad in ["--json", "-x", ".hidden", "_a", "balance", "move-all"] {
            assert!(parse_payment_id(bad).is_none(), "{bad} accepted");
        }
        assert!(parse_payment_id("trade-5").is_some());
        // a 32-hex id that spells a reserved word is printed as hex, so it reads back the same
        for h in ["62616c616e6365000000000000000000", "2d2d6a736f6e00000000000000000000"] {
            let id = parse_payment_id(h).unwrap();
            assert_eq!(format_payment_id(&id), h);
            assert_eq!(parse_payment_id(&format_payment_id(&id)), Some(id));
        }
    }

    #[test]
    fn low_order_x25519_addresses_are_refused() {
        let a = Keys::from_seed("low-order test").address();
        let mut forged = a;
        forged.enc_pk = [0u8; 32];
        assert!(!enc_pk_ok(&forged.enc_pk) && enc_pk_ok(&a.enc_pk));
        assert!(Address::from_hex(&forged.to_hex()).is_none());
        assert!(Address::from_hex(&a.to_hex()).is_some());
    }
    #[test]
    fn checked_addresses_catch_every_single_typo_and_plain_ones_do_not() {
        let a = Keys::from_seed("checked address test").address();
        let c = a.to_checked();
        assert_eq!((c.len(), &c[..5], &c[5..133]), (141, "ltnsm", a.to_hex().as_str()));
        assert_eq!(Address::parse(&c), Ok((a, true)));
        assert_eq!(Address::parse(&format!(" {}\n", c.to_uppercase())), Ok((a, true)));
        assert_eq!(Address::parse(&a.to_hex()), Ok((a, false)), "old addresses still work");
        // every one-character change, and every swap of neighbours
        let b = c.as_bytes();
        for i in 5..b.len() {
            for r in b"0123456789abcdef".iter().filter(|r| **r != b[i]) {
                let mut t = b.to_vec();
                t[i] = *r;
                assert!(Address::parse(std::str::from_utf8(&t).unwrap()).is_err(), "typo at {i}");
            }
            if i + 1 < b.len() && b[i] != b[i + 1] {
                let mut t = b.to_vec();
                t.swap(i, i + 1);
                assert!(Address::parse(std::str::from_utf8(&t).unwrap()).unwrap_err().contains("typo"), "swap at {i}");
            }
        }
        // why it is needed: almost every typo in a plain address is another valid address
        let h = a.to_hex();
        let missed = (0..128)
            .filter(|i| {
                let mut t = h.clone().into_bytes();
                t[*i] = if t[*i] == b'0' { b'1' } else { b'0' };
                Address::from_hex(std::str::from_utf8(&t).unwrap()).is_some_and(|x| x != a)
            })
            .count();
        assert!(missed >= 126, "{missed}");
        // cut off, or without its prefix
        for bad in [&c[..140], &c[5..], &c[..133], "ltnsm", "", &h[..127]] {
            assert!(Address::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checked_address_vector_and_networks() {
        // The same vector is in examples/agent-payment/test_addresses.py.
        let h = "faa12d6ec721bea2ac519475bb312941e59c68c5ec6e367ff1ccf39046447a18ed225e095a3bca7534cfd5aece657d9d2c8493eeea8491657fe0b060729eaf14";
        let a = Address::from_hex(h).unwrap();
        assert_eq!(a.to_checked(), format!("ltnsm{h}00480e15"));
        // a testnet address (ltnsq...) is refused by name, and a checked mainnet one is no 128-hex address
        assert!(Address::parse("ltnsq2vXkT9").unwrap_err().contains("TESTNET"));
        assert!(Address::parse(&a.to_checked().replace("ltnsm", "ltnsq")).unwrap_err().contains("TESTNET"));
        assert!(Address::from_hex(&a.to_checked()).is_none());
        // forged low-order key with a right check: still refused
        let mut f = a;
        f.enc_pk = [0u8; 32];
        assert!(Address::parse(&f.to_checked()).is_err());
    }
}
