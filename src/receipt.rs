//! Invoices, sent-payment records and payment proofs ("receipts").
//!
//! * **Payment request (invoice).** A one-line text a shop gives a customer:
//!   `latens:<address>?amount=5&id=trade-5`. The customer's wallet fills in the address, the
//!   amount and the payment ID from it. The ID travels inside the encrypted memo, so the shop
//!   can match "trade-5" to the payment with its viewing key. Nothing about it is on-chain.
//! * **Sent record.** When a wallet sends a payment it saves, next to the wallet file, what it
//!   needs to prove that payment later (the amount, the recipient tag and the blind it chose).
//! * **Payment proof.** `latens-proof1:...` shows that ONE exact output exists on the chain:
//!   which block, which transaction, the amount and the recipient tag. It opens one coin
//!   commitment and reveals nothing about any other coin in the wallet. Anyone can check it
//!   against their own synced chain. It proves the payment, not who paid and not the payment
//!   ID (the ID is only inside the encrypted memo).

use crate::chain::{fmt_ltns, parse_ltns, Blockchain, Hash};
use crate::wallet::{format_payment_id, parse_payment_id, Address, PaymentId, Received};
use crate::zk::{fr_from_bytes, fr_to_bytes, Fr, Note, N_OUT};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;
use std::io::Write;
use std::path::Path;

// ------------------------------------------------------------------------------------
// Payment request (invoice)
// ------------------------------------------------------------------------------------

const REQUEST_PREFIX: &str = "latens:";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PayRequest {
    pub to: Address,
    /// Amount in grains; None = the payer chooses.
    pub amount: Option<u64>,
    pub id: Option<PaymentId>,
}

pub fn format_request(to: &Address, amount: Option<u64>, id: Option<&PaymentId>) -> String {
    let mut q = Vec::new();
    if let Some(a) = amount {
        q.push(format!("amount={}", fmt_ltns(a)));
    }
    if let Some(i) = id {
        q.push(format!("id={}", format_payment_id(i)));
    }
    if q.is_empty() {
        format!("{REQUEST_PREFIX}{}", to.to_text())
    } else {
        format!("{REQUEST_PREFIX}{}?{}", to.to_text(), q.join("&"))
    }
}

pub fn parse_request(s: &str) -> Option<PayRequest> {
    let rest = s.trim().strip_prefix(REQUEST_PREFIX)?;
    let (addr, query) = rest.split_once('?').unwrap_or((rest, ""));
    let to = Address::parse(addr).ok()?.0;
    let mut amount = None;
    let mut id = None;
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=')?;
        match k {
            "amount" => {
                let g = parse_ltns(v).filter(|g| *g > 0)?;
                if amount.replace(g).is_some() {
                    return None;
                }
            }
            "id" => {
                if id.replace(parse_payment_id(v)?).is_some() {
                    return None;
                }
            }
            _ => {} // unknown fields are ignored (forward compatible)
        }
    }
    Some(PayRequest { to, amount, id })
}

// ------------------------------------------------------------------------------------
// Sent records (what the sender needs to prove a payment later)
// ------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SentRecord {
    pub tx_id: Hash,
    pub value: u64,
    pub owner: Fr,
    pub blind: Fr,
    pub payment_id: PaymentId,
}

impl SentRecord {
    pub fn to_line(&self) -> String {
        format!(
            "{} {} {} {} {}",
            hex::encode(self.tx_id),
            self.value,
            hex::encode(fr_to_bytes(&self.owner)),
            hex::encode(fr_to_bytes(&self.blind)),
            hex::encode(self.payment_id)
        )
    }

    pub fn from_line(line: &str) -> Option<Self> {
        let mut it = line.split_whitespace();
        let tx_id: Hash = hex::decode(it.next()?).ok()?.try_into().ok()?;
        let value: u64 = it.next()?.parse().ok()?;
        let owner_b: [u8; 32] = hex::decode(it.next()?).ok()?.try_into().ok()?;
        let blind_b: [u8; 32] = hex::decode(it.next()?).ok()?.try_into().ok()?;
        let payment_id: PaymentId = hex::decode(it.next()?).ok()?.try_into().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some(Self { tx_id, value, owner: fr_from_bytes(&owner_b)?, blind: fr_from_bytes(&blind_b)?, payment_id })
    }
}

/// A sealed sent record is "<tx id> s1:<sealed rest>": the tx id is public (it is on the chain)
/// and stays readable for tools that only need it; the amount, recipient tag, blind and payment ID
/// are sealed. Older plain lines are still read.
const SEALED_PREFIX: &str = "s1:";

/// Key that seals this wallet's sent records (derived from the spending key, so only the wallet
/// that made the payments can read its own history, even from a copied disk or backup).
pub fn sent_key(nk: &Fr) -> [u8; 32] {
    blake3::derive_key("latens sent-records v1", &fr_to_bytes(nk))
}

fn seal_line(key: &[u8; 32], r: &SentRecord) -> String {
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut k = *key;
    for (a, b) in k.iter_mut().zip(blake3::derive_key("latens sent-record tx", &r.tx_id)) {
        *a ^= b; // bind each sealed line to its tx id
    }
    let ct = ChaCha20Poly1305::new(Key::from_slice(&k))
        .encrypt(Nonce::from_slice(&nonce), r.to_line().as_bytes())
        .expect("encryption cannot fail");
    let mut b = nonce.to_vec();
    b.extend_from_slice(&ct);
    format!("{} {SEALED_PREFIX}{}", hex::encode(r.tx_id), hex::encode(b))
}

fn open_line(key: &[u8; 32], line: &str) -> Option<SentRecord> {
    let mut it = line.split_whitespace();
    let tx_id: Hash = hex::decode(it.next()?).ok()?.try_into().ok()?;
    let b = hex::decode(it.next()?.strip_prefix(SEALED_PREFIX)?).ok()?;
    if it.next().is_some() || b.len() < 12 + 16 {
        return None;
    }
    let mut k = *key;
    for (a, x) in k.iter_mut().zip(blake3::derive_key("latens sent-record tx", &tx_id)) {
        *a ^= x;
    }
    let pt = ChaCha20Poly1305::new(Key::from_slice(&k)).decrypt(Nonce::from_slice(&b[..12]), &b[12..]).ok()?;
    let r = SentRecord::from_line(std::str::from_utf8(&pt).ok()?)?;
    (r.tx_id == tx_id).then_some(r)
}

/// Appends one record, sealed with `key` (the file is also private to the user: mode 0600 on Unix).
pub fn append_sent(path: &Path, r: &SentRecord, key: &[u8; 32]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    writeln!(f, "{}", seal_line(key, r))
}

/// Records are listed oldest first; sealed lines are opened with `key`, plain lines from older
/// versions are read as they are, and unreadable lines are skipped.
pub fn read_sent(path: &Path, key: &[u8; 32]) -> Vec<SentRecord> {
    std::fs::read_to_string(path)
        .map(|t| {
            t.lines()
                .filter_map(|l| match l.contains(SEALED_PREFIX) {
                    true => open_line(key, l),
                    false => SentRecord::from_line(l),
                })
                .collect()
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------------------------------
// Payment proof
// ------------------------------------------------------------------------------------

const PROOF_PREFIX: &str = "latens-proof1:";
const PROOF_BYTES: usize = 8 + 32 + 4 + 1 + 8 + 32 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentProof {
    pub block_number: u64,
    pub block_hash: Hash,
    pub tx_index: u32,
    pub output: u8,
    pub value: u64,
    /// Recipient tag (the first 64 hex characters of the recipient's address).
    pub owner: [u8; 32],
    pub blind: [u8; 32],
}

/// What a successful check tells you.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub value: u64,
    pub owner: [u8; 32],
    pub block_number: u64,
    /// True when the block can no longer be reorganised away.
    pub is_final: bool,
}

impl PaymentProof {
    pub fn to_text(&self) -> String {
        let mut b = Vec::with_capacity(PROOF_BYTES);
        b.extend_from_slice(&self.block_number.to_le_bytes());
        b.extend_from_slice(&self.block_hash);
        b.extend_from_slice(&self.tx_index.to_le_bytes());
        b.push(self.output);
        b.extend_from_slice(&self.value.to_le_bytes());
        b.extend_from_slice(&self.owner);
        b.extend_from_slice(&self.blind);
        format!("{PROOF_PREFIX}{}", hex::encode(b))
    }

    pub fn from_text(s: &str) -> Option<Self> {
        let b = hex::decode(s.trim().strip_prefix(PROOF_PREFIX)?).ok()?;
        if b.len() != PROOF_BYTES {
            return None;
        }
        Some(Self {
            block_number: u64::from_le_bytes(b[0..8].try_into().ok()?),
            block_hash: b[8..40].try_into().ok()?,
            tx_index: u32::from_le_bytes(b[40..44].try_into().ok()?),
            output: b[44],
            value: u64::from_le_bytes(b[45..53].try_into().ok()?),
            owner: b[53..85].try_into().ok()?,
            blind: b[85..117].try_into().ok()?,
        })
    }

    /// A proof of a payment found with a viewing key.
    pub fn from_received(chain: &Blockchain, r: &Received) -> Option<Self> {
        Some(Self {
            block_number: r.block_number,
            block_hash: chain.hash_at(r.block_number)?,
            tx_index: u32::try_from(r.tx_index).ok()?,
            output: u8::try_from(r.output).ok()?,
            value: r.note.value,
            owner: fr_to_bytes(&r.note.owner),
            blind: fr_to_bytes(&r.note.blind),
        })
    }

    /// A proof of a payment this wallet sent (the record gives the amount and the blind;
    /// the chain gives the block). None while the transaction is not in a block yet.
    pub fn from_sent(chain: &Blockchain, rec: &SentRecord) -> Option<Self> {
        for block in chain.blocks.iter().skip(1) {
            for (i, tx) in block.transactions.iter().enumerate() {
                if tx.id() == rec.tx_id {
                    return Some(Self {
                        block_number: block.header.block_number,
                        block_hash: block.header.block_hash(),
                        tx_index: u32::try_from(i).ok()?,
                        output: 0, // the payment is always output 0 (output 1 is the change)
                        value: rec.value,
                        owner: fr_to_bytes(&rec.owner),
                        blind: fr_to_bytes(&rec.blind),
                    });
                }
            }
        }
        None
    }

    /// Checks the proof against a synced chain: the block must be the same block, and the
    /// opened coin must be exactly the commitment that block's transaction published.
    pub fn verify(&self, chain: &Blockchain) -> Result<Verified, String> {
        let height = usize::try_from(self.block_number).map_err(|_| "bad block number".to_string())?;
        let block = chain
            .blocks
            .get(height)
            .ok_or_else(|| "that block is not in your chain yet: sync to the latest block and try again".to_string())?;
        if block.header.block_hash() != self.block_hash {
            return Err("the block at that height is a different block: the proof is for another chain or a fork".into());
        }
        let tx = block
            .transactions
            .get(self.tx_index as usize)
            .ok_or_else(|| "that block has no such transaction".to_string())?;
        let j = self.output as usize;
        if j >= N_OUT {
            return Err("bad output number".into());
        }
        let owner = fr_from_bytes(&self.owner).ok_or_else(|| "bad recipient tag".to_string())?;
        let blind = fr_from_bytes(&self.blind).ok_or_else(|| "bad blind".to_string())?;
        let nf0 = fr_from_bytes(&tx.nullifiers[0]).ok_or_else(|| "bad transaction".to_string())?;
        let note = Note::output(self.value, owner, blind, nf0, j);
        if fr_to_bytes(&note.commitment()) != tx.output_commitments[j] {
            return Err("this proof does NOT match the chain: the amount or the recipient is not what the block recorded".into());
        }
        Ok(Verified {
            value: self.value,
            owner: self.owner,
            block_number: self.block_number,
            is_final: self.block_number <= chain.finalized_height(),
        })
    }
}

#[cfg(test)]
mod sent_tests {
    use super::*;

    #[test]
    fn sent_records_are_sealed_but_old_plain_lines_still_read() {
        let d = std::env::temp_dir().join(format!("latens-sent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("w.sent");
        let key = sent_key(&Fr::from(7u64));
        let old = SentRecord { tx_id: [1u8; 32], value: 5, owner: Fr::from(3u64), blind: Fr::from(4u64), payment_id: [0u8; 16] };
        std::fs::write(&p, format!("{}\n", old.to_line())).unwrap();
        let new = SentRecord { tx_id: [9u8; 32], value: 777_000_000, owner: Fr::from(11u64), blind: Fr::from(12u64), payment_id: [b'x'; 16] };
        append_sent(&p, &new, &key).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let last = text.lines().last().unwrap();
        assert!(last.starts_with(&hex::encode([9u8; 32])), "tx id stays readable");
        assert!(!last.contains(&hex::encode(fr_to_bytes(&new.blind))) && !last.contains("777000000"), "secrets are sealed");
        assert_eq!(read_sent(&p, &key), vec![old, new]);
        assert_eq!(read_sent(&p, &sent_key(&Fr::from(8u64))), vec![old], "another wallet can't open it");
        let swapped = last.replacen(&hex::encode([9u8; 32]), &hex::encode([8u8; 32]), 1);
        assert!(open_line(&key, &swapped).is_none(), "a sealed line moved to another tx id is refused");
        let _ = std::fs::remove_dir_all(&d);
    }
}
