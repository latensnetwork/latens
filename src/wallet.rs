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
//!
//! Post-quantum memos (v0.10). X25519 alone can be broken by a future quantum computer, and
//! the chain is public forever, so an attacker could record memos today and read amounts
//! later ("harvest now, decrypt later"). From the chain's activation height
//! (`Blockchain::memo_format_at`) every memo is the longer `MemoFormat::Hybrid` (1192 bytes):
//! the key comes from BOTH an X25519 exchange and an ML-KEM-768 encapsulation (FIPS 203), so
//! reading it needs both broken. Every wallet has an ML-KEM key derived from its spending key
//! `nk` (never from the X25519 secret, which a quantum computer could recover from the
//! address). Addresses with that key ("long" addresses) get hybrid memos; old 128-hex
//! addresses stay payable with the X25519 part only, their ML-KEM slot filled with a
//! ciphertext for a throwaway key so all memos still look alike.

use crate::chain::{build_transfer, Block, Blockchain, Hash, MerkleTree, SpendError, ZKTransaction};
use crate::zk::{fr_from_bytes, fr_from_uniform, fr_to_bytes, owner_of, random_fr, Fr, Note, ProofSystem, N_IN, N_OUT};
use rand::{CryptoRng, RngCore};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use ml_kem::{Decapsulate, Encapsulate, FromSeed, Kem, KeyExport, MlKem768, TryKeyInit};
use std::collections::HashSet;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Payment ID (invoice reference): 16 bytes inside the ENCRYPTED memo. All zeros = none.
/// Only the sender and the recipient (or the recipient's viewing key) can read it; the chain
/// sees the same fixed-length ciphertext for every payment.
pub const PAYMENT_ID_LEN: usize = 16;
pub type PaymentId = [u8; PAYMENT_ID_LEN];
pub const NO_PAYMENT_ID: PaymentId = [0u8; PAYMENT_ID_LEN];

pub const MEMO_PLAINTEXT_LEN: usize = 8 + 32 + PAYMENT_ID_LEN; // value (u64 LE) + blind + payment id
/// Classic memo (before the activation height): ephemeral X25519 pk + ciphertext + tag = 120 bytes.
pub const MEMO_LEN: usize = 32 + MEMO_PLAINTEXT_LEN + 16;
pub const MEMO_LEN_V1: usize = MEMO_LEN;
/// ML-KEM-768 sizes (FIPS 203).
pub const KEM_PK_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;
pub const KEM_SEED_LEN: usize = 64;
/// Hybrid memo (from the activation height): ephemeral X25519 pk + ML-KEM ciphertext +
/// ciphertext + tag = 1192 bytes.
pub const MEMO_LEN_V2: usize = 32 + KEM_CT_LEN + MEMO_PLAINTEXT_LEN + 16;

/// The wallet prints this and the wallet page looks for it.
pub const CANCELLED_AT_SWITCH: &str =
    "payment(s) you sent just before the quantum-safe switch were not mined in time and were cancelled";

/// Which memo layout a transaction must use. The chain decides by block height; every memo in
/// a block has the same length, so a memo never shows what kind of address was paid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemoFormat {
    #[default]
    Classic,
    Hybrid,
}

impl MemoFormat {
    pub fn memo_len(self) -> usize {
        match self {
            MemoFormat::Classic => MEMO_LEN_V1,
            MemoFormat::Hybrid => MEMO_LEN_V2,
        }
    }
}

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
    /// ML-KEM-768 public key (v0.10 "long" address). None for an old 128-hex address: payments
    /// to it use X25519 only.
    pub kem_pk: Option<[u8; KEM_PK_LEN]>,
}

impl Address {
    /// Same wallet (same owner tag and X25519 key), whether written long or short.
    pub fn same_wallet(&self, other: &Address) -> bool {
        self.owner == other.owner && self.enc_pk == other.enc_pk
    }

    /// The short (pre-v0.10) form of this address: no ML-KEM key.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn short(&self) -> Address {
        Address { kem_pk: None, ..*self }
    }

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
        Some(Self { owner, enc_pk, kem_pk: None })
    }

    /// The text people share: the long form when the address has an ML-KEM key, else the
    /// 128-hex short form.
    pub fn to_text(&self) -> String {
        match &self.kem_pk {
            Some(pk) => {
                let mut b = Vec::with_capacity(LONG_ADDRESS_BYTES + 4);
                b.extend_from_slice(&fr_to_bytes(&self.owner));
                b.extend_from_slice(&self.enc_pk);
                b.extend_from_slice(pk);
                let net = LongNet::ours();
                let check = net.checksum(&b);
                b.extend_from_slice(&check);
                format!("{}{}", net.prefix(), base58_encode(&b))
            }
            None => self.to_hex(),
        }
    }

    /// Reads a long address of our network. One of the other network is named as such and refused: a wallet has the
    /// same keys on both, but the coins of a mistaken payment would be on the wrong one.
    fn parse_long(s: &str, net: LongNet) -> Result<Self, &'static str> {
        // `ltnsqr` also starts with `ltnsq` ('r' is a base58 character), so the prefix alone does not settle it:
        // the check characters do, they are computed differently on the two networks.
        let ours = s.strip_prefix(net.prefix()).map(|body| Self::parse_long_body(body, net));
        match ours {
            Some(Ok(a)) => return Ok(a),
            _ if s.strip_prefix(net.other().prefix()).is_some_and(|body| Self::parse_long_body(body, net.other()).is_ok()) => {
                return Err(match net {
                    LongNet::Mainnet => "this is a Latens TESTNET address; this wallet is for mainnet. Ask for their mainnet address",
                    LongNet::Testnet => "this is a Latens mainnet address; this wallet is for the test network. Ask for their testnet address",
                });
            }
            _ => {}
        }
        match ours {
            Some(r) => r,
            // (on mainnet: starts with ltnsq, but not with ltnsqr, and is no whole testnet address either)
            None => Err("this is not a complete Latens address. Mainnet long addresses start with ltnsqr. Copy all of it again"),
        }
    }

    fn parse_long_body(body: &str, net: LongNet) -> Result<Self, &'static str> {
        const CUT: &str = "this long address is not complete. Copy all of it again (about 1,700 characters)";
        // 1,256 bytes are about 1,715 base58 characters; refuse anything far longer before the
        // (quadratic) decode, so a pasted giant "address" can't hang the wallet.
        if body.len() > LONG_ADDRESS_MAX_CHARS {
            return Err(CUT);
        }
        let b = base58_decode(body).filter(|b| b.len() == LONG_ADDRESS_BYTES + 4).ok_or(CUT)?;
        let (payload, check) = b.split_at(LONG_ADDRESS_BYTES);
        if net.checksum(payload)[..] != check[..] {
            return Err("this address has a typo: its check characters don't match. Copy all of it again");
        }
        let keys = || {
            let owner = fr_from_bytes(payload[..32].try_into().ok()?)?;
            let enc_pk: [u8; 32] = payload[32..64].try_into().ok()?;
            let kem_pk: [u8; KEM_PK_LEN] = payload[64..].try_into().ok()?;
            (enc_pk_ok(&enc_pk) && kem_pk_is_valid(&kem_pk)).then_some(Self { owner, enc_pk, kem_pk: Some(kem_pk) })
        };
        keys().ok_or("this is not a valid Latens address")
    }

    /// 16 characters (shown as 4 groups of 4) that identify this exact address, so two people
    /// can check a long address over the phone. Short addresses get one too.
    pub fn fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("latens address fingerprint v1");
        h.update(&fr_to_bytes(&self.owner));
        h.update(&self.enc_pk);
        if let Some(pk) = &self.kem_pk {
            h.update(pk);
        }
        let d = h.finalize();
        let s = base32_lower(&d.as_bytes()[..10]);
        format!("{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16])
    }

    /// The same address with typo protection, for people to share: `ltnsm`, the 128 hex characters of
    /// `to_hex`, then 8 more that depend on all of them. Only text: nothing on the chain or on disk uses it.
    /// Programs from before v0.9.12 and the buy website only read the 128-hex form.
    pub fn to_checked(&self) -> String {
        let h = self.to_hex();
        let c = address_check(&h);
        format!("{CHECKED_PREFIX}{h}{c}")
    }

    /// Reads an address a person typed or pasted: the long quantum-safe form (`ltnsqr`, on the
    /// testnet `ltnsq`), the checked short form
    /// (`ltnsm`), or the plain 128-hex one (which has no typo protection). `true` = a typo would have been noticed.
    /// Capital letters are fine in the two short forms; the long form is case-sensitive.
    pub fn parse(s: &str) -> Result<(Self, bool), &'static str> {
        if s.trim().starts_with(LongNet::Testnet.prefix()) {
            return Self::parse_long(s.trim(), LongNet::ours()).map(|a| (a, true));
        }
        let s = s.trim().to_ascii_lowercase();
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

/// First 4 bytes of SHA-256("latens mainnet address v1:" + the 128 lowercase hex characters), as hex. SHA-256 of
/// plain text, so that scripts (see examples/agent-payment) can check it too.
fn address_check(hex128: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::new().chain_update("latens mainnet address v1:").chain_update(hex128).finalize();
    hex::encode(&d[..4])
}

/// Mainnet long addresses start with this ("qr" for quantum-resistant), then base58 (no 0, O, I or l).
pub const LONG_ADDRESS_PREFIX: &str = "ltnsqr";
/// owner tag + X25519 key + ML-KEM key.
const LONG_ADDRESS_BYTES: usize = 32 + 32 + KEM_PK_LEN;
/// Longest base58 body Address::parse will try to decode.
const LONG_ADDRESS_MAX_CHARS: usize = 1800;

/// False for the low-order X25519 points (all-zero shared secret): a memo to such a key could be
/// read by anyone, and no real wallet has one. Checked when an address is read.
pub fn enc_pk_ok(pk: &[u8; 32]) -> bool {
    StaticSecret::from([0x42u8; 32]).diffie_hellman(&PublicKey::from(*pk)).was_contributory()
}

/// Which network's long addresses this program writes and accepts. Mainnet unless `set_network` said otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongNet {
    Mainnet,
    /// The public testnet and every practice chain.
    Testnet,
}

static TEST_CHAIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Call once the network file is read, before any address is read or shown.
pub fn set_network(chain_id: &str) {
    TEST_CHAIN.store(chain_id != crate::chain::MAINNET_CHAIN_ID, std::sync::atomic::Ordering::SeqCst);
}

impl LongNet {
    fn ours() -> Self {
        if TEST_CHAIN.load(std::sync::atomic::Ordering::SeqCst) { Self::Testnet } else { Self::Mainnet }
    }
    fn other(self) -> Self {
        if self == Self::Mainnet { Self::Testnet } else { Self::Mainnet }
    }
    /// "qr" for quantum-resistant.
    pub fn prefix(self) -> &'static str {
        if self == Self::Mainnet { LONG_ADDRESS_PREFIX } else { "ltnsq" }
    }
    fn checksum(self, payload: &[u8]) -> [u8; 4] {
        // the testnet's string is the one it has used since December 2026
        let domain = if self == Self::Mainnet { "latens mainnet long address checksum v1" } else { "latens long address checksum v1" };
        let d = blake3::derive_key(domain, payload);
        [d[0], d[1], d[2], d[3]]
    }
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Bitcoin-alphabet base58 (leading zero bytes become '1').
pub fn base58_encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|b| **b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1); // little-endian base-58
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat('1').take(zeros));
    out.extend(digits.iter().rev().map(|d| B58[*d as usize] as char));
    out
}

pub fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let zeros = s.bytes().take_while(|c| *c == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len() * 733 / 1000 + 1); // little-endian base-256
    for c in s.bytes().skip(zeros) {
        let mut carry = B58.iter().position(|x| *x == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

/// RFC 4648 base32, lowercase, no padding.
fn base32_lower(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// True if `pk` is a valid ML-KEM-768 public key (FIPS 203 input check).
pub fn kem_pk_is_valid(pk: &[u8; KEM_PK_LEN]) -> bool {
    <MlKem768 as Kem>::EncapsulationKey::new_from_slice(pk).is_ok()
}

/// A wallet's ML-KEM-768 secret. Only the 64-byte seed is secret material we store or share
/// (inside a v2 viewing key); the decapsulation key is rebuilt from it.
pub struct KemSecret {
    seed: [u8; KEM_SEED_LEN],
    dk: <MlKem768 as Kem>::DecapsulationKey,
    pk: [u8; KEM_PK_LEN],
}

impl KemSecret {
    pub fn from_seed(seed: [u8; KEM_SEED_LEN]) -> Self {
        let (dk, ek) = MlKem768::from_seed(&seed.into());
        let mut pk = [0u8; KEM_PK_LEN];
        pk.copy_from_slice(&ek.to_bytes()[..]);
        Self { seed, dk, pk }
    }

    /// The wallet's ML-KEM seed from its spending key. Deliberately NOT from the X25519 view
    /// secret: a quantum computer could recover that from the address, and then this key too.
    pub fn from_nk(nk: &Fr) -> Self {
        let mut seed = [0u8; KEM_SEED_LEN];
        blake3::Hasher::new_derive_key("latens wallet kem-seed v1")
            .update(&fr_to_bytes(nk))
            .finalize_xof()
            .fill(&mut seed);
        let s = Self::from_seed(seed);
        seed.zeroize();
        s
    }

    pub fn public_key(&self) -> [u8; KEM_PK_LEN] {
        self.pk
    }

    fn decapsulate(&self, ct: &[u8]) -> Option<[u8; 32]> {
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct).ok()?;
        let ss = self.dk.decapsulate(&ct);
        let mut out = [0u8; 32];
        out.copy_from_slice(&ss[..]);
        Some(out)
    }
}

impl Clone for KemSecret {
    fn clone(&self) -> Self {
        Self::from_seed(self.seed)
    }
}

impl Drop for KemSecret {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// (ciphertext, shared secret) for `pk`, or None if `pk` is not a valid ML-KEM-768 key.
fn kem_encapsulate(pk: &[u8; KEM_PK_LEN]) -> Option<(Vec<u8>, [u8; 32])> {
    let ek = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(pk).ok()?;
    let (ct, ss) = ek.encapsulate();
    let mut s = [0u8; 32];
    s.copy_from_slice(&ss[..]);
    Some((ct[..].to_vec(), s))
}

fn memo_key(shared: &[u8; 32], epk: &[u8; 32], recipient_pk: &[u8; 32]) -> [u8; 32] {
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(shared);
    material.extend_from_slice(epk);
    material.extend_from_slice(recipient_pk);
    blake3::derive_key("latens memo v1", &material)
}

/// Hybrid memo key (v0.10). Binds both shared secrets and every public value of the exchange.
/// With `kem` = None it is the key for an old short address (X25519 only); a different domain
/// string keeps the two kinds of key apart.
fn memo_key_v2(
    x_shared: &[u8; 32],
    kem: Option<(&[u8; 32], &[u8; KEM_PK_LEN])>,
    epk: &[u8; 32],
    kem_ct: &[u8],
    recipient_pk: &[u8; 32],
) -> [u8; 32] {
    let domain = if kem.is_some() { "latens memo v2 hybrid" } else { "latens memo v2 x25519-only" };
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(x_shared);
    if let Some((ss, _)) = kem {
        h.update(ss);
    }
    h.update(epk);
    h.update(kem_ct);
    h.update(recipient_pk);
    if let Some((_, pk)) = kem {
        h.update(pk);
    }
    *h.finalize().as_bytes()
}

/// The key is unique per ephemeral secret, so a fixed nonce is safe here.
const ZERO_NONCE: [u8; 12] = [0u8; 12];

/// Encrypts (value, blind, payment id) for `to` in `format`. None if `to` carries an invalid
/// ML-KEM key or a low-order X25519 key (addresses are checked when read, so this means a bug
/// or a hand-built address).
pub fn encrypt_memo<R: RngCore + CryptoRng>(
    rng: &mut R,
    to: &Address,
    value: u64,
    blind: &Fr,
    payment_id: &PaymentId,
    format: MemoFormat,
) -> Option<Vec<u8>> {
    let mut eb = [0u8; 32];
    rng.fill_bytes(&mut eb);
    let esk = StaticSecret::from(eb);
    eb.zeroize();
    let epk = PublicKey::from(&esk).to_bytes();
    let shared = esk.diffie_hellman(&PublicKey::from(to.enc_pk));
    if !shared.was_contributory() {
        return None; // low-order key: the memo would be readable by anyone
    }

    let mut out = Vec::with_capacity(format.memo_len());
    out.extend_from_slice(&epk);
    let mut key = match format {
        MemoFormat::Classic => memo_key(shared.as_bytes(), &epk, &to.enc_pk),
        MemoFormat::Hybrid => match &to.kem_pk {
            Some(pk) => {
                let (kem_ct, mut ss) = kem_encapsulate(pk)?;
                out.extend_from_slice(&kem_ct);
                let k = memo_key_v2(shared.as_bytes(), Some((&ss, pk)), &epk, &kem_ct, &to.enc_pk);
                ss.zeroize();
                k
            }
            None => {
                // Old short address: a real ML-KEM ciphertext, made for a throwaway key nobody has. Plain random
                // bytes would not do: a real ciphertext is not uniform (see the test
                // a_memo_does_not_show_what_kind_of_address_was_paid), so anyone could tell the two apart.
                let mut seed = [0u8; KEM_SEED_LEN];
                rng.fill_bytes(&mut seed);
                let (filler, mut unused) = kem_encapsulate(&KemSecret::from_seed(seed).pk)?;
                seed.zeroize();
                unused.zeroize();
                out.extend_from_slice(&filler);
                memo_key_v2(shared.as_bytes(), None, &epk, &filler, &to.enc_pk)
            }
        },
    };

    let mut pt = Vec::with_capacity(MEMO_PLAINTEXT_LEN);
    pt.extend_from_slice(&value.to_le_bytes());
    pt.extend_from_slice(&fr_to_bytes(blind));
    pt.extend_from_slice(payment_id);

    let ct = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(Nonce::from_slice(&ZERO_NONCE), pt.as_ref())
        .expect("encryption cannot fail");
    key.zeroize();
    pt.zeroize();

    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), format.memo_len());
    Some(out)
}

fn open_memo(key: &[u8; 32], body: &[u8]) -> Option<(u64, Fr, PaymentId)> {
    let pt = ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(Nonce::from_slice(&ZERO_NONCE), body)
        .ok()?;
    if pt.len() != MEMO_PLAINTEXT_LEN {
        return None;
    }
    let value = u64::from_le_bytes(pt[..8].try_into().ok()?);
    let blind = fr_from_bytes(pt[8..40].try_into().ok()?)?;
    let payment_id: PaymentId = pt[40..40 + PAYMENT_ID_LEN].try_into().ok()?;
    Some((value, blind, payment_id))
}

/// Trial-decrypts one memo of either format. A hybrid memo is tried with the ML-KEM key (if
/// `kem` is given) and then as a payment to the wallet's old short address.
pub fn decrypt_memo(
    view: &StaticSecret,
    my_pk: &[u8; 32],
    kem: Option<&KemSecret>,
    memo: &[u8],
) -> Option<(u64, Fr, PaymentId)> {
    if memo.len() != MEMO_LEN_V1 && memo.len() != MEMO_LEN_V2 {
        return None;
    }
    let epk: [u8; 32] = memo[..32].try_into().ok()?;
    let shared = view.diffie_hellman(&PublicKey::from(epk));
    if !shared.was_contributory() {
        return None;
    }
    if memo.len() == MEMO_LEN_V1 {
        return open_memo(&memo_key(shared.as_bytes(), &epk, my_pk), &memo[32..]);
    }
    let kem_ct = &memo[32..32 + KEM_CT_LEN];
    let body = &memo[32 + KEM_CT_LEN..];
    if let Some(k) = kem {
        if let Some(mut ss) = k.decapsulate(kem_ct) {
            let key = memo_key_v2(shared.as_bytes(), Some((&ss, &k.pk)), &epk, kem_ct, my_pk);
            ss.zeroize();
            if let Some(found) = open_memo(&key, body) {
                return Some(found);
            }
        }
    }
    open_memo(&memo_key_v2(shared.as_bytes(), None, &epk, kem_ct, my_pk), body)
}

#[cfg(test)]
pub fn decrypt_memo_for_test(keys: &Keys, memo: &[u8]) -> Option<(u64, Fr, PaymentId)> {
    keys.view_key().open_memo_for_test(memo)
}

// ------------------------------------------------------------
// Keys
// ------------------------------------------------------------
#[derive(Clone)]
pub struct Keys {
    pub(crate) nk: Fr,
    view: StaticSecret,
    /// ML-KEM-768 key (v0.10), always derived from `nk`, so wallet files and recovery
    /// phrases did not change.
    kem: KemSecret,
}

impl Keys {
    fn assemble(nk: Fr, view: StaticSecret) -> Self {
        let kem = KemSecret::from_nk(&nk);
        Self { nk, view, kem }
    }

    pub fn generate<R: RngCore>(rng: &mut R) -> Self {
        let mut vb = [0u8; 32];
        rng.fill_bytes(&mut vb);
        let nk = random_fr(rng);
        Self::assemble(nk, StaticSecret::from(vb))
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
        let mut input = [0u8; 36];
        input[..32].copy_from_slice(entropy);
        input[32..].copy_from_slice(&index.to_le_bytes());
        let mut wide = [0u8; 64];
        blake3::Hasher::new_derive_key("latens wallet-phrase v1 nk").update(&input).finalize_xof().fill(&mut wide);
        let nk = fr_from_uniform(&wide);
        let vb = blake3::derive_key("latens wallet-phrase v1 view", &input);
        input.zeroize();
        wide.zeroize();
        Self::assemble(nk, StaticSecret::from(vb))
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
        Some(Self::assemble(nk, StaticSecret::from(vb)))
    }

    /// The full (v0.10 "long") address, with the ML-KEM key. `.short()` gives the old form.
    pub fn address(&self) -> Address {
        Address {
            owner: owner_of(self.nk),
            enc_pk: PublicKey::from(&self.view).to_bytes(),
            kem_pk: Some(self.kem.public_key()),
        }
    }

    pub fn view_key(&self) -> ViewKey {
        ViewKey { view: self.view.clone(), address: self.address(), kem: Some(self.kem.clone()) }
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
/// v0.10 viewing key: also carries the ML-KEM seed, so it can read hybrid (post-quantum) memos.
const VIEW_KEY_V2_PREFIX: &str = "latens-view2:";

/// Watch-only capability: sees incoming payments (amounts included), can't spend.
#[derive(Clone)]
pub struct ViewKey {
    view: StaticSecret,
    address: Address,
    /// None for an old `latens-view1:` key: it can't open payments made to the long address.
    kem: Option<KemSecret>,
}

impl ViewKey {
    /// False for a `latens-view1:` key from before v0.10.
    pub fn sees_long_address_payments(&self) -> bool {
        self.kem.is_some()
    }

    /// Shareable text form: `latens-view2:` + hex(view secret || owner tag || ML-KEM seed)
    /// (`latens-view1:` without the seed for old keys). It lets whoever holds it SEE every
    /// payment ever received by this wallet. It cannot spend, and it cannot be revoked once
    /// shared.
    pub fn to_text(&self) -> String {
        let mut b = Vec::with_capacity(64 + KEM_SEED_LEN);
        b.extend_from_slice(&self.view.to_bytes());
        b.extend_from_slice(&fr_to_bytes(&self.address.owner));
        let text = match &self.kem {
            Some(k) => {
                b.extend_from_slice(&k.seed);
                format!("{VIEW_KEY_V2_PREFIX}{}", hex::encode(&b))
            }
            None => format!("{VIEW_KEY_PREFIX}{}", hex::encode(&b)),
        };
        b.zeroize();
        text
    }

    pub fn from_text(s: &str) -> Option<Self> {
        let s = s.trim();
        let (h, want) = match (s.strip_prefix(VIEW_KEY_V2_PREFIX), s.strip_prefix(VIEW_KEY_PREFIX)) {
            (Some(h), _) => (h, 64 + KEM_SEED_LEN),
            (_, Some(h)) => (h, 64),
            _ => return None,
        };
        let mut b = hex::decode(h).ok()?;
        if b.len() != want {
            b.zeroize();
            return None;
        }
        let vb: [u8; 32] = b[..32].try_into().ok()?;
        let owner = fr_from_bytes(b[32..64].try_into().ok()?)?;
        let kem = (want > 64).then(|| {
            let mut seed = [0u8; KEM_SEED_LEN];
            seed.copy_from_slice(&b[64..]);
            let k = KemSecret::from_seed(seed);
            seed.zeroize();
            k
        });
        b.zeroize();
        let view = StaticSecret::from(vb);
        let enc_pk = PublicKey::from(&view).to_bytes();
        let kem_pk = kem.as_ref().map(|k| k.public_key());
        Some(Self { view, address: Address { owner, enc_pk, kem_pk }, kem })
    }

    #[cfg(test)]
    pub fn open_memo_for_test(&self, memo: &[u8]) -> Option<(u64, Fr, PaymentId)> {
        decrypt_memo(&self.view, &self.address.enc_pk, self.kem.as_ref(), memo)
    }

    /// Outputs of one tx that belong to this key: (output index, note, payment id).
    fn open_outputs(&self, tx: &ZKTransaction) -> Vec<(usize, Note, PaymentId)> {
        let mut found = Vec::new();
        let Some(nf0) = fr_from_bytes(&tx.nullifiers[0]) else {
            return found;
        };
        for j in 0..N_OUT {
            let Some((value, blind, payment_id)) =
                decrypt_memo(&self.view, &self.address.enc_pk, self.kem.as_ref(), &tx.memos[j])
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
    /// Memo layout for the next transaction (the chain's rule for the next block height).
    /// `sync` keeps it current.
    memo_format: MemoFormat,
}

impl Wallet {
    pub fn new(keys: Keys) -> Self {
        Self {
            keys,
            notes: Vec::new(),
            seen_nullifiers: HashSet::new(),
            pending_nullifiers: HashSet::new(),
            memo_format: MemoFormat::Classic,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_memo_format(&mut self, format: MemoFormat) {
        self.memo_format = format;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn memo_format(&self) -> MemoFormat {
        self.memo_format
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
        self.memo_format = chain.next_memo_format();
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
        build_transfer(ps, tree, &spends, [(amount, to), (change, &me)], fee, payment_id, self.memo_format, rng)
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
            let (tx, notes_out) = build_transfer(ps, tree, &spends, [(amount, to), (0, &me)], fee, &NO_PAYMENT_ID, self.memo_format, rng)
                .map_err(WalletError::Spend)?;
            out.push((tx, amount, notes_out[0]));
        }
        if out.is_empty() {
            return Err(WalletError::InsufficientFunds);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------
// Security review (Dec 2026) regression tests (v0.10 pre-bounty review). Throwaway keys only.
// ---------------------------------------------------------------------------------------
#[cfg(test)]
mod rt1_poc {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    fn rng() -> StdRng {
        StdRng::from_seed([7u8; 32])
    }


    /// RT1-SOUND: hybrid round trip, each half alone fails, tampering fails, KEM-pk substitution
    /// is caught by the fingerprint, short form gives x25519-only fallback.
    #[test]
    fn rt1_hybrid_sound_properties() {
        let k = Keys::from_seed("rt1-hybrid");
        let a = k.address();
        let vk = k.view_key();
        let blind = random_fr(&mut rng());
        let id = parse_payment_id("trade-5").unwrap();
        let m = encrypt_memo(&mut rng(), &a, 42, &blind, &id, MemoFormat::Hybrid).unwrap();
        assert_eq!(m.len(), MEMO_LEN_V2);
        assert_eq!(vk.open_memo_for_test(&m).map(|x| (x.0, x.2)), Some((42, id)));
        // view1-style key (no KEM) cannot read a hybrid memo to the long address
        let v1 = ViewKey { kem: None, ..vk.clone() };
        assert!(v1.open_memo_for_test(&m).is_none());
        // tamper KEM ciphertext / body / epk
        for pos in [0usize, 40, 32 + KEM_CT_LEN - 1, 32 + KEM_CT_LEN + 3, MEMO_LEN_V2 - 1] {
            let mut t = m.clone();
            t[pos] ^= 1;
            assert!(vk.open_memo_for_test(&t).is_none(), "tamper at {pos}");
        }
        // swap the KEM key in the address: different fingerprint, and the owner cannot read it
        let other = Keys::from_seed("rt1-other").address();
        let forged = Address { kem_pk: other.kem_pk, ..a };
        assert_ne!(forged.fingerprint(), a.fingerprint());
        let m2 = encrypt_memo(&mut rng(), &forged, 1, &blind, &id, MemoFormat::Hybrid).unwrap();
        assert!(vk.open_memo_for_test(&m2).is_none());
        // short form: same length, x25519-only, still readable; fingerprint differs from long
        let m3 = encrypt_memo(&mut rng(), &a.short(), 9, &blind, &id, MemoFormat::Hybrid).unwrap();
        assert_eq!(m3.len(), MEMO_LEN_V2);
        assert_eq!(vk.open_memo_for_test(&m3).map(|x| x.0), Some(9));
        assert_ne!(a.short().fingerprint(), a.fingerprint());
        // hex case variants: same address, same fingerprint
        let h = a.short().to_hex();
        assert_eq!(Address::parse(&h.to_uppercase()).unwrap().0.fingerprint(), a.short().fingerprint());
        // long address: any 1-char change or case flip is refused (checksum)
        let t = a.to_text();
        let mut flipped = 0;
        for i in (5..t.len()).step_by(97) {
            let c = t.as_bytes()[i] as char;
            let alt = if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else if c.is_ascii_uppercase() { c.to_ascii_lowercase() } else { continue };
            let s = format!("{}{}{}", &t[..i], alt, &t[i + 1..]);
            assert!(Address::parse(&s).is_err(), "case flip at {i} accepted");
            flipped += 1;
        }
        assert!(flipped > 3);
        // leading/trailing junk, extra '1', unicode look-alikes
        assert!(Address::parse(&format!("ltnsqr1{}", &t[6..])).is_err());
        assert!(Address::parse(&t.replacen('A', "\u{0391}", 1)).is_err());
        // view2 round trip
        let vt = vk.to_text();
        assert!(vt.starts_with("latens-view2:"));
        assert_eq!(ViewKey::from_text(&vt).unwrap().address, a);
    }

    /// RT1-SOUND: ML-KEM key check (FIPS 203 modulus check) rejects non-canonical keys.
    #[test]
    fn rt1_kem_pk_modulus_check() {
        let mut pk = Keys::from_seed("rt1-kem").address().kem_pk.unwrap();
        assert!(kem_pk_is_valid(&pk));
        pk[0] = 0xff;
        pk[1] |= 0x0f; // first 12-bit coefficient = 4095 >= q
        assert!(!kem_pk_is_valid(&pk), "non-canonical ML-KEM key accepted");
    }

}

#[cfg(test)]
mod low_findings_tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    fn rng() -> StdRng {
        StdRng::from_seed([9u8; 32])
    }

    #[test]
    fn flag_shaped_and_reserved_payment_ids() {
        for bad in ["--json", "-x", ".hidden", "_a", "balance", "move-all"] {
            assert!(parse_payment_id(bad).is_none(), "{bad} accepted");
        }
        assert!(parse_payment_id("trade-5").is_some());
        // a 32-hex id that spells a reserved word is printed as hex, so it reads back the same
        let id = parse_payment_id("62616c616e6365000000000000000000").unwrap();
        let shown = format_payment_id(&id);
        assert_eq!(shown, "62616c616e6365000000000000000000");
        assert_eq!(parse_payment_id(&shown), Some(id));
        let dash = parse_payment_id("2d2d6a736f6e00000000000000000000").unwrap(); // "--json"
        assert_eq!(parse_payment_id(&format_payment_id(&dash)), Some(dash));
    }

    #[test]
    fn low_order_x25519_keys_are_refused() {
        let a = Keys::from_seed("low-order test").address();
        let mut forged = a;
        forged.enc_pk = [0u8; 32];
        assert!(!enc_pk_ok(&forged.enc_pk) && enc_pk_ok(&a.enc_pk));
        assert!(Address::from_hex(&forged.to_hex()).is_none(), "short form accepted");
        assert!(Address::parse(&forged.to_text()).is_err(), "long form accepted");
        let blind = Fr::from(5u64);
        assert!(encrypt_memo(&mut rng(), &forged, 1, &blind, &NO_PAYMENT_ID, MemoFormat::Classic).is_none());
        assert!(Address::parse(&a.to_text()).is_ok());
    }

    /// The two networks' long addresses are never mixed up, also when a testnet one happens to start like a
    /// mainnet one (`ltnsq` + `r...`).
    #[test]
    fn long_addresses_belong_to_one_network() {
        let on = |a: &Address, net: LongNet| {
            let mut b = Vec::new();
            b.extend_from_slice(&fr_to_bytes(&a.owner));
            b.extend_from_slice(&a.enc_pk);
            b.extend_from_slice(&a.kem_pk.unwrap());
            let c = net.checksum(&b);
            b.extend_from_slice(&c);
            format!("{}{}", net.prefix(), base58_encode(&b))
        };
        let mut looks_like_mainnet = 0;
        for i in 0..300 {
            let a = Keys::from_seed(&format!("net {i}")).address();
            let (main, test) = (on(&a, LongNet::Mainnet), on(&a, LongNet::Testnet));
            looks_like_mainnet += test.starts_with("ltnsqr") as u32;
            assert_eq!(a.to_text(), main, "mainnet unless told otherwise");
            assert_eq!(Address::parse_long(&main, LongNet::Mainnet), Ok(a));
            assert_eq!(Address::parse_long(&test, LongNet::Testnet), Ok(a), "today's testnet addresses still work");
            assert!(Address::parse_long(&test, LongNet::Mainnet).unwrap_err().contains("TESTNET address"));
            assert!(Address::parse_long(&main, LongNet::Testnet).unwrap_err().contains("mainnet address"));
            // changing only the start does not turn one into the other
            assert!(Address::parse_long(&format!("ltnsqr{}", &test[5..]), LongNet::Mainnet).is_err());
            assert!(Address::parse_long(&format!("ltnsq{}", &main[6..]), LongNet::Testnet).is_err());
        }
        println!("{looks_like_mainnet} of 300 testnet addresses start with ltnsqr");
    }

    /// How much one memo's ML-KEM slot looks like a real ciphertext (above 0) or like plain random bytes
    /// (below 0). ML-KEM-768 packs 768 numbers below 3329 into 10 bits each, so 257 of the 1,024 values come
    /// up 4/3 as often as the rest. Random bytes don't do that.
    fn looks_like_a_ciphertext(memo: &[u8]) -> f64 {
        let twice: HashSet<u16> = {
            let mut n = [0u8; 1024];
            (0..3329u32).for_each(|x| n[((x * 1024 + 1664) / 3329 % 1024) as usize] += 1);
            (0..1024u16).filter(|i| n[*i as usize] == 4).collect()
        };
        assert_eq!(twice.len(), 257);
        let u = &memo[32..32 + 960]; // three polynomials, 256 x 10 bits each
        (0..768)
            .map(|i| {
                let v = (0..10).fold(0u16, |v, b| v | ((u[(i * 10 + b) / 8] >> ((i * 10 + b) % 8)) as u16 & 1) << b);
                (if twice.contains(&v) { 4.0f64 } else { 3.0 } * 1024.0 / 3329.0).ln()
            })
            .sum()
    }

    /// Anyone can read the memos on the chain. They must not show whether an old short address or a long one
    /// was paid (that would also single out the payment from the change).
    #[test]
    fn a_memo_does_not_show_what_kind_of_address_was_paid() {
        let mut rng = crate::net::os_rng();
        let to = Keys::from_seed("which address").address();
        let blind = random_fr(&mut rng);
        let share = |to: &Address, rng: &mut _| {
            let n = (0..300).filter(|_| looks_like_a_ciphertext(&encrypt_memo(rng, to, 5, &blind, &NO_PAYMENT_ID, MemoFormat::Hybrid).unwrap()) > 0.0).count();
            n as f64 / 300.0
        };
        let (long, short) = (share(&to, &mut rng), share(&to.short(), &mut rng));
        println!("look like a real ciphertext: long {long:.3}, short {short:.3}");
        assert!(long > 0.9 && short > 0.9, "long {long:.3}, short {short:.3}: a reader of the chain can tell them apart");
    }

    #[test]
    fn giant_long_address_is_refused_quickly() {
        let t0 = std::time::Instant::now();
        let s = format!("{LONG_ADDRESS_PREFIX}{}", "z".repeat(64 * 1024));
        assert!(Address::parse(&s).is_err());
        assert!(t0.elapsed() < std::time::Duration::from_millis(50));
    }
    #[test]
    fn checked_addresses_catch_every_single_typo_and_plain_ones_do_not() {
        let a = Keys::from_seed("checked address test").address().short();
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
        assert!(Address::parse("ltnsq2vXkT9").unwrap_err().contains("not a complete"));
        assert!(Address::parse(&a.to_checked().replace("ltnsm", "ltnsq")).is_err());
        assert!(Address::from_hex(&a.to_checked()).is_none());
        // forged low-order key with a right check: still refused
        let mut f = a;
        f.enc_pk = [0u8; 32];
        assert!(Address::parse(&f.to_checked()).is_err());
    }
}
