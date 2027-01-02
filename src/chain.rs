use crate::wallet::{encrypt_memo, Address, MemoFormat, PaymentId, MEMO_LEN_V1, NO_PAYMENT_ID};
use crate::zk::{
    self, fr_from_bytes, fr_from_uniform, fr_to_bytes, hash2, leaf_hash, owner_of, random_fr, Fr,
    InputWitness, Note, OutputWitness, ProofSystem, N_IN, N_OUT, TREE_DEPTH,
};
use ff::Field;
use rand::{CryptoRng, RngCore};
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type Hash = [u8; 32];

fn hash_with_domain(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Hasher::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

// ============================================================
// 1. DATA DEFINITIONS
//    Every tx is 2-in / 2-out. Amounts, owners and spent positions are hidden;
//    only the fee is public (validators need it).
// ============================================================
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ZKTransaction {
    pub anchor: Hash,
    pub nullifiers: [Hash; N_IN],
    pub output_commitments: [Hash; N_OUT],
    /// One encrypted note per output (fixed length, bound into the proof).
    pub memos: [Vec<u8>; N_OUT],
    pub serialized_proof: Vec<u8>,
    pub priority_fee: u64,
}

impl ZKTransaction {
    pub fn id(&self) -> Hash {
        hash_with_domain(
            b"latens/tx/v3",
            &[
                &self.anchor,
                &self.nullifiers[0],
                &self.nullifiers[1],
                &self.output_commitments[0],
                &self.output_commitments[1],
                &(self.memos[0].len() as u64).to_le_bytes(),
                &self.memos[0],
                &self.memos[1],
                &(self.serialized_proof.len() as u64).to_le_bytes(),
                &self.serialized_proof,
                &self.priority_fee.to_le_bytes(),
            ],
        )
    }
}

/// A consensus-created, fully public note (vault release or fee reward). Its commitment
/// is `Note::mint(value, owner, block_number, index)`, which every node recomputes.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintKind {
    VaultRelease,
    FeeReward,
    /// Founder vesting tranche (public note to `founder_owner`). Appended LAST so the
    /// numeric tags of the older kinds (hashed into the mint root) never change.
    FounderVest,
    /// Early-claim payout tranche (public note to the claimant). Appended after
    /// `FounderVest` so older tags never change.
    ClaimRelease,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MintOutput {
    pub kind: MintKind,
    pub value: u64,
    /// Canonical field encoding of the recipient's owner tag.
    pub owner: Hash,
}

pub fn compute_mint_root(mints: &[MintOutput]) -> Hash {
    let mut h = Hasher::new();
    h.update(b"latens/mint-root/v1");
    h.update(&(mints.len() as u64).to_le_bytes());
    for m in mints {
        h.update(&[m.kind as u8]);
        h.update(&m.value.to_le_bytes());
        h.update(&m.owner);
    }
    *h.finalize().as_bytes()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockHeader {
    pub block_number: u64,
    pub parent_hash: Hash,
    pub state_root: Hash,
    pub tx_root: Hash,
    pub timestamp: u64,
    /// Public supply accounting (all checked by consensus, all signed):
    /// total public fees in this block, the 43% of them burned, and the vault release.
    pub fees: u64,
    pub burned: u64,
    pub vault_released: u64,
    /// Running totals since genesis.
    pub total_released: u64,
    pub total_burned: u64,
    pub mint_root: Hash,
    /// Commits to `Block::evidence` (double-signing proofs this block punishes).
    pub evidence_root: Hash,
    /// Commits to `Block::claims` (early free-claim vouchers redeemed in this block).
    pub claims_root: Hash,
    /// ed25519 signature (64 bytes) over `signed_message(genesis id)`, i.e. `signing_hash()` bound to this chain.
    pub validator_signature: Vec<u8>,
}

impl BlockHeader {
    /// What the validator signs: every field EXCEPT the signature.
    pub fn signing_hash(&self) -> Hash {
        hash_with_domain(
            b"latens/header-signing/v4",
            &[
                &self.block_number.to_le_bytes(),
                &self.parent_hash,
                &self.state_root,
                &self.tx_root,
                &self.timestamp.to_le_bytes(),
                &self.fees.to_le_bytes(),
                &self.burned.to_le_bytes(),
                &self.vault_released.to_le_bytes(),
                &self.total_released.to_le_bytes(),
                &self.total_burned.to_le_bytes(),
                &self.mint_root,
                &self.evidence_root,
                &self.claims_root,
            ],
        )
    }

    /// What the proposer actually signs: the header bound to ONE chain (its genesis id).
    /// Without this, a validator who reuses its key on a test network could have two
    /// test-network blocks replayed here as "double-signing evidence" and be jailed.
    pub fn signed_message(&self, genesis_id: &Hash) -> Hash {
        hash_with_domain(b"latens/header-sig/v5", &[genesis_id, &self.signing_hash()])
    }

    pub fn block_hash(&self) -> Hash {
        hash_with_domain(
            b"latens/block/v1",
            &[&self.signing_hash(), &self.validator_signature],
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<ZKTransaction>,
    /// Consensus-mandated mints, appended to the note tree after the tx outputs.
    pub mints: Vec<MintOutput>,
    /// Double-signing evidence. Each valid item jails the offending validator.
    pub evidence: Vec<Equivocation>,
    /// Early free claims redeemed in this block (each carries an issuer-signed voucher).
    pub claims: Vec<Claim>,
}

pub fn compute_evidence_root(ev: &[Equivocation]) -> Hash {
    let mut h = Hasher::new();
    h.update(b"latens/evidence-root/v1");
    h.update(&(ev.len() as u64).to_le_bytes());
    for e in ev {
        h.update(&e.validator);
        h.update(&e.slot.to_le_bytes());
        h.update(&e.a.block_hash());
        h.update(&e.b.block_hash());
    }
    *h.finalize().as_bytes()
}

pub fn compute_tx_root(txs: &[ZKTransaction]) -> Hash {
    let mut h = Hasher::new();
    h.update(b"latens/tx-root/v1");
    h.update(&(txs.len() as u64).to_le_bytes());
    for tx in txs {
        h.update(&tx.id());
    }
    *h.finalize().as_bytes()
}

// ============================================================
// 2. RATE LIMITER (privacy-preserving: never logs a raw IP)
// ============================================================
pub struct NetworkBouncer {
    tracker: HashMap<IpAddr, (u32, Instant)>,
    banned_until: HashMap<IpAddr, Instant>,
    max_requests_per_second: u32,
    ban_duration: Duration,
    log_salt: [u8; 32], // per-process random salt; logs can't be reversed to IPs
}

impl NetworkBouncer {
    pub const MAX_TRACKED: usize = 50_000;

    pub fn new(limit: u32, ban_duration: Duration, log_salt: [u8; 32]) -> Self {
        Self {
            tracker: HashMap::new(),
            banned_until: HashMap::new(),
            max_requests_per_second: limit,
            ban_duration,
            log_salt,
        }
    }

    /// Short salted tag, enough to correlate log lines within one run and nothing more.
    fn ip_tag(&self, ip: IpAddr) -> String {
        let h = hash_with_domain(b"latens/ip-log", &[&self.log_salt, ip.to_string().as_bytes()]);
        hex::encode(&h[..4])
    }

    /// The key a peer is counted under: an IPv4 address, or a whole IPv6 /64 (one home
    /// connection usually controls billions of IPv6 addresses, which would bypass the limit).
    pub fn peer_key(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
            v4 => v4,
        }
    }

    pub fn check_request(&mut self, ip: IpAddr) -> bool {
        let ip = Self::peer_key(ip);
        // keep memory bounded even if nobody calls prune(): forget idle entries when the maps grow
        if self.tracker.len() + self.banned_until.len() > Self::MAX_TRACKED {
            self.prune();
        }
        let now = Instant::now();
        if let Some(&until) = self.banned_until.get(&ip) {
            if now < until {
                return false;
            }
            self.banned_until.remove(&ip);
        }
        let entry = self.tracker.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) > Duration::from_secs(1) {
            *entry = (1, now);
            return true;
        }
        entry.0 += 1;
        if entry.0 > self.max_requests_per_second {
            self.banned_until.insert(ip, now + self.ban_duration);
            self.tracker.remove(&ip);
            println!("[SECURITY] peer #{} banned for {:?}", self.ip_tag(ip), self.ban_duration);
            return false;
        }
        true
    }

    /// How many peers are being tracked right now (rate counters plus bans).
    pub fn tracked(&self) -> usize {
        self.tracker.len() + self.banned_until.len()
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.tracker
            .retain(|_, (_, start)| now.duration_since(*start) <= Duration::from_secs(1));
        self.banned_until.retain(|_, until| now < *until);
    }
}

// ============================================================
// 3. INCREMENTAL MERKLE TREE (Poseidon, matches the circuit)
// ============================================================
#[derive(Clone)]
pub struct MerkleTree {
    leaves: Vec<Fr>,
    zeros: [Fr; TREE_DEPTH + 1],
    filled: [Fr; TREE_DEPTH],
    root: Fr,
}

impl MerkleTree {
    pub const CAPACITY: usize = 1 << TREE_DEPTH;

    pub fn new() -> Self {
        let mut zeros = [Fr::ZERO; TREE_DEPTH + 1];
        for i in 0..TREE_DEPTH {
            zeros[i + 1] = hash2(zeros[i], zeros[i]);
        }
        let mut filled = [Fr::ZERO; TREE_DEPTH];
        filled.copy_from_slice(&zeros[..TREE_DEPTH]);
        Self { leaves: Vec::new(), root: zeros[TREE_DEPTH], zeros, filled }
    }

    pub fn root(&self) -> Fr {
        self.root
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn append(&mut self, commitment: Fr) -> Option<usize> {
        if self.leaves.len() >= Self::CAPACITY {
            return None;
        }
        let leaf = leaf_hash(commitment);
        let index = self.leaves.len();
        self.leaves.push(leaf);

        let mut idx = index;
        let mut cur = leaf;
        for level in 0..TREE_DEPTH {
            if idx & 1 == 0 {
                self.filled[level] = cur;
                cur = hash2(cur, self.zeros[level]);
            } else {
                cur = hash2(self.filled[level], cur);
            }
            idx >>= 1;
        }
        self.root = cur;
        Some(index)
    }

    pub fn prove(&self, index: usize) -> Option<Vec<Fr>> {
        if index >= self.leaves.len() {
            return None;
        }
        let mut level = self.leaves.clone();
        let mut idx = index;
        let mut path = Vec::with_capacity(TREE_DEPTH);
        for lvl in 0..TREE_DEPTH {
            path.push(level.get(idx ^ 1).copied().unwrap_or(self.zeros[lvl]));
            level = level
                .chunks(2)
                .map(|pair| hash2(pair[0], pair.get(1).copied().unwrap_or(self.zeros[lvl])))
                .collect();
            idx >>= 1;
        }
        Some(path)
    }

    pub fn verify_proof(root: &Fr, commitment: &Fr, index: usize, path: &[Fr]) -> bool {
        if path.len() != TREE_DEPTH {
            return false;
        }
        let mut cur = leaf_hash(*commitment);
        let mut idx = index;
        for sib in path {
            cur = if idx & 1 == 0 { hash2(cur, *sib) } else { hash2(*sib, cur) };
            idx >>= 1;
        }
        cur == *root
    }
}

// ============================================================
// 4. CHAIN STATE
// ============================================================
/// Binds the encrypted memos into the proof's public inputs.
pub fn memo_commitment(memos: &[Vec<u8>; N_OUT]) -> Fr {
    let mut h = Hasher::new();
    h.update(b"latens/memo-commit/v1");
    for m in memos {
        h.update(&(m.len() as u64).to_le_bytes());
        h.update(m);
    }
    let mut wide = [0u8; 64];
    h.finalize_xof().fill(&mut wide);
    fr_from_uniform(&wide)
}

pub trait ProofVerifier {
    fn verify(&self, tx: &ZKTransaction) -> bool;
}

fn parse_pair(x: &[Hash; 2]) -> Option<[Fr; 2]> {
    Some([fr_from_bytes(&x[0])?, fr_from_bytes(&x[1])?])
}

impl ProofVerifier for ProofSystem {
    fn verify(&self, tx: &ZKTransaction) -> bool {
        let (Some(a), Some(n), Some(c)) = (
            fr_from_bytes(&tx.anchor),
            parse_pair(&tx.nullifiers),
            parse_pair(&tx.output_commitments),
        ) else {
            return false;
        };
        self.verify_spend(
            &a,
            &n,
            &c,
            tx.priority_fee,
            &memo_commitment(&tx.memos),
            &tx.serialized_proof,
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TxError {
    BadMemoLength,
    NonCanonicalField,
    RepeatedNullifier,
    InvalidProof,
    UnknownAnchor,
    NullifierAlreadySpent,
    DuplicateNullifierInBlock,
    FeeOverflow,
    TreeFull,
}

/// How many recent tree roots a tx may anchor to. Raised from 128 so a wallet that
/// built a tx offline (Bluetooth relay) still has it accepted later: 8640 blocks is
/// one day at 10-second slots (longer if slots are skipped).
pub const MAX_ANCHORS: usize = 8640;

#[derive(Clone)]
pub struct ChainState {
    pub tree: MerkleTree,
    nullifiers: HashSet<Hash>,
    anchors: HashSet<Hash>,
    anchor_order: VecDeque<Hash>,
    verifier: Arc<dyn ProofVerifier + Send + Sync>,
    /// Memo length every tx must have: set by `Blockchain` for the block being applied, and
    /// for the NEXT block otherwise (mempool checks). See `Blockchain::memo_format_at`.
    pub(crate) memo_len: usize,
}

impl ChainState {
    pub fn new(verifier: Arc<dyn ProofVerifier + Send + Sync>, genesis_commitments: &[Fr]) -> Self {
        let mut tree = MerkleTree::new();
        for c in genesis_commitments {
            tree.append(*c).expect("genesis fits in tree");
        }
        let mut s = Self {
            tree,
            nullifiers: HashSet::new(),
            anchors: HashSet::new(),
            anchor_order: VecDeque::new(),
            verifier,
            memo_len: MEMO_LEN_V1,
        };
        s.seal();
        s
    }

    pub fn state_root(&self) -> Hash {
        fr_to_bytes(&self.tree.root())
    }

    pub fn is_spent(&self, nullifier: &Hash) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Shared handle to the proof verifier, so callers can run the expensive pairing
    /// check without holding a lock on the chain.
    pub fn verifier(&self) -> Arc<dyn ProofVerifier + Send + Sync> {
        self.verifier.clone()
    }

    fn record_anchor(&mut self, root: Hash) {
        if self.anchors.insert(root) {
            self.anchor_order.push_back(root);
            if self.anchor_order.len() > MAX_ANCHORS {
                if let Some(old) = self.anchor_order.pop_front() {
                    self.anchors.remove(&old);
                }
            }
        }
    }

    /// Everything except the pairing check (fast, safe to run under a lock).
    pub fn validate_tx_cheap(&self, tx: &ZKTransaction) -> Result<(), TxError> {
        if tx.memos.iter().any(|m| m.len() != self.memo_len) {
            return Err(TxError::BadMemoLength);
        }
        let canonical = fr_from_bytes(&tx.anchor).is_some()
            && parse_pair(&tx.nullifiers).is_some()
            && parse_pair(&tx.output_commitments).is_some();
        if !canonical {
            return Err(TxError::NonCanonicalField);
        }
        if tx.nullifiers[0] == tx.nullifiers[1] {
            return Err(TxError::RepeatedNullifier);
        }
        if !self.anchors.contains(&tx.anchor) {
            return Err(TxError::UnknownAnchor);
        }
        if tx.nullifiers.iter().any(|n| self.nullifiers.contains(n)) {
            return Err(TxError::NullifierAlreadySpent);
        }
        Ok(())
    }

    /// Cheap checks first, the pairing check last.
    pub fn validate_tx(&self, tx: &ZKTransaction) -> Result<(), TxError> {
        self.validate_tx_cheap(tx)?;
        if !self.verifier.verify(tx) {
            return Err(TxError::InvalidProof);
        }
        Ok(())
    }

    /// Atomic. Returns total public fees collected. Does NOT seal the block: the
    /// caller appends mints and then calls `seal()`.
    pub fn apply_block_txs(&mut self, txs: &[ZKTransaction]) -> Result<u64, TxError> {
        let mut seen = HashSet::new();
        let mut total_fees: u64 = 0;
        for tx in txs {
            self.validate_tx(tx)?;
            for n in &tx.nullifiers {
                if !seen.insert(*n) {
                    return Err(TxError::DuplicateNullifierInBlock);
                }
            }
            total_fees = total_fees.checked_add(tx.priority_fee).ok_or(TxError::FeeOverflow)?;
        }
        if self.tree.len() + txs.len() * N_OUT > MerkleTree::CAPACITY {
            return Err(TxError::TreeFull);
        }
        for tx in txs {
            for n in &tx.nullifiers {
                self.nullifiers.insert(*n);
            }
            for cm in &tx.output_commitments {
                let cm = fr_from_bytes(cm).expect("validated above");
                self.tree.append(cm).expect("capacity checked above");
            }
        }
        Ok(total_fees)
    }

    /// Append the block's public mint notes to the tree.
    pub fn apply_mints(&mut self, height: u64, mints: &[MintOutput]) -> Result<(), TxError> {
        if self.tree.len() + mints.len() > MerkleTree::CAPACITY {
            return Err(TxError::TreeFull);
        }
        for (i, m) in mints.iter().enumerate() {
            let owner = fr_from_bytes(&m.owner).ok_or(TxError::NonCanonicalField)?;
            let cm = Note::mint(m.value, owner, height, i as u64).commitment();
            self.tree.append(cm).ok_or(TxError::TreeFull)?;
        }
        Ok(())
    }

    /// Make the current tree root a valid anchor for future spends.
    pub fn seal(&mut self) {
        self.record_anchor(self.state_root());
    }
}

// ============================================================
// 4b. WALLET-SIDE TRANSFER BUILDER
// ============================================================
#[derive(Debug, PartialEq, Eq)]
pub enum SpendError {
    NoInputs,
    TooManyInputs,
    DuplicateInput,
    NotOwner,
    NotInTree,
    ValueMismatch,
    ProveFailed,
    /// A recipient's ML-KEM key is not valid (addresses are checked when read: a bug).
    BadRecipientKey,
}

/// Spend 1..=2 real notes `(note, nk, leaf_index)` into exactly 2 outputs `(value, recipient)`.
/// Unused input slots are zero-value dummies so every tx looks identical. Each output gets an
/// encrypted memo for its recipient (output 0 also carries `payment_id`). Returns the tx plus the output notes as the sender sees them.
pub fn build_transfer<R: RngCore + CryptoRng>(
    ps: &ProofSystem,
    tree: &MerkleTree,
    spends: &[(Note, Fr, usize)],
    outs: [(u64, &Address); N_OUT],
    fee: u64,
    payment_id: &PaymentId,
    memo_format: MemoFormat,
    rng: &mut R,
) -> Result<(ZKTransaction, [Note; N_OUT]), SpendError> {
    if spends.is_empty() {
        return Err(SpendError::NoInputs);
    }
    if spends.len() > N_IN {
        return Err(SpendError::TooManyInputs);
    }

    let anchor = tree.root();
    let mut inputs: Vec<InputWitness> = Vec::with_capacity(N_IN);
    let mut sum_in: u128 = 0;
    for (note, nk, idx) in spends {
        if owner_of(*nk) != note.owner {
            return Err(SpendError::NotOwner);
        }
        let path = tree.prove(*idx).ok_or(SpendError::NotInTree)?;
        if !MerkleTree::verify_proof(&anchor, &note.commitment(), *idx, &path) {
            return Err(SpendError::NotInTree);
        }
        sum_in += note.value as u128;
        inputs.push(InputWitness::real(*note, *nk, *idx, path));
    }
    while inputs.len() < N_IN {
        inputs.push(InputWitness::dummy(rng));
    }
    let inputs: [InputWitness; N_IN] = inputs.try_into().map_err(|_| SpendError::NoInputs)?;

    let sum_out: u128 = outs.iter().map(|o| o.0 as u128).sum::<u128>() + fee as u128;
    if sum_in != sum_out {
        return Err(SpendError::ValueMismatch);
    }

    let nullifiers = [inputs[0].nullifier(), inputs[1].nullifier()];
    if nullifiers[0] == nullifiers[1] {
        return Err(SpendError::DuplicateInput);
    }

    let blinds = [random_fr(rng), random_fr(rng)];
    let out_notes = [
        Note::output(outs[0].0, outs[0].1.owner, blinds[0], nullifiers[0], 0),
        Note::output(outs[1].0, outs[1].1.owner, blinds[1], nullifiers[0], 1),
    ];
    let out_cms = [out_notes[0].commitment(), out_notes[1].commitment()];
    let outputs = [
        OutputWitness { value: outs[0].0, owner: outs[0].1.owner, blind: blinds[0] },
        OutputWitness { value: outs[1].0, owner: outs[1].1.owner, blind: blinds[1] },
    ];
    let memos = [
        // The payment ID rides on output 0 (the payment); the change output carries none.
        encrypt_memo(rng, outs[0].1, outs[0].0, &blinds[0], payment_id, memo_format).ok_or(SpendError::BadRecipientKey)?,
        encrypt_memo(rng, outs[1].1, outs[1].0, &blinds[1], &NO_PAYMENT_ID, memo_format).ok_or(SpendError::BadRecipientKey)?,
    ];
    let memo_c = memo_commitment(&memos);

    let proof =
        zk::prove_spend(ps, inputs, outputs, anchor, nullifiers, out_cms, fee, memo_c, rng)
            .ok_or(SpendError::ProveFailed)?;

    let tx = ZKTransaction {
        anchor: fr_to_bytes(&anchor),
        nullifiers: [fr_to_bytes(&nullifiers[0]), fr_to_bytes(&nullifiers[1])],
        output_commitments: [fr_to_bytes(&out_cms[0]), fr_to_bytes(&out_cms[1])],
        memos,
        serialized_proof: proof,
        priority_fee: fee,
    };
    Ok((tx, out_notes))
}

// ============================================================
// 5. MEMPOOL
// ============================================================
#[derive(Debug, PartialEq, Eq)]
pub enum MempoolError {
    DuplicateNullifier,
    PoolFullFeeTooLow,
    ZeroCapacity,
}

pub struct Mempool {
    txs: BTreeMap<(Reverse<u64>, u64), ZKTransaction>,
    nullifiers: HashSet<Hash>,
    next_seq: u64,
    max_size: usize,
}

impl Mempool {
    pub fn new(max_size: usize) -> Self {
        Self { txs: BTreeMap::new(), nullifiers: HashSet::new(), next_seq: 0, max_size }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.txs.len()
    }

    #[cfg_attr(not(feature = "bluetooth"), allow(dead_code))]
    pub fn snapshot(&self) -> Vec<ZKTransaction> {
        self.txs.values().cloned().collect()
    }

    fn forget(&mut self, tx: &ZKTransaction) {
        for n in &tx.nullifiers {
            self.nullifiers.remove(n);
        }
    }

    pub fn submit(&mut self, tx: ZKTransaction) -> Result<Option<ZKTransaction>, MempoolError> {
        if self.max_size == 0 {
            return Err(MempoolError::ZeroCapacity);
        }
        if tx.nullifiers.iter().any(|n| self.nullifiers.contains(n)) {
            return Err(MempoolError::DuplicateNullifier);
        }
        let mut evicted = None;
        if self.txs.len() >= self.max_size {
            let lowest_fee = self.txs.last_key_value().map(|(k, _)| k.0 .0).unwrap_or(0);
            if tx.priority_fee <= lowest_fee {
                return Err(MempoolError::PoolFullFeeTooLow);
            }
            if let Some((_, old)) = self.txs.pop_last() {
                self.forget(&old);
                evicted = Some(old);
            }
        }
        for n in &tx.nullifiers {
            self.nullifiers.insert(*n);
        }
        self.txs.insert((Reverse(tx.priority_fee), self.next_seq), tx);
        self.next_seq += 1;
        Ok(evicted)
    }

    /// Drop pending txs whose nullifiers were spent by a block we just applied.
    pub fn purge_spent(&mut self, is_spent: impl Fn(&Hash) -> bool) {
        let dead: Vec<(Reverse<u64>, u64)> = self
            .txs
            .iter()
            .filter(|(_, tx)| tx.nullifiers.iter().any(|n| is_spent(n)))
            .map(|(k, _)| *k)
            .collect();
        for k in dead {
            if let Some(tx) = self.txs.remove(&k) {
                self.forget(&tx);
            }
        }
    }

    pub fn pull_highest_fee(&mut self, batch_size: usize) -> Vec<ZKTransaction> {
        let mut out = Vec::with_capacity(batch_size.min(self.txs.len()));
        while out.len() < batch_size {
            match self.txs.pop_first() {
                Some((_, tx)) => {
                    self.forget(&tx);
                    out.push(tx);
                }
                None => break,
            }
        }
        out
    }
}

// ============================================================
// 6. TOKENOMICS
//
// Units: 1 LTNS = 10^9 grains (9 decimals). All amounts on-chain are u64 grains.
//   * Max supply            75,000,000 LTNS (hard cap, checked in consensus)
//   * Genesis circulating      950,000 LTNS (public genesis allocations: treasury 750,000
//                           + swap wallet 200,000)
//   * Founder vesting          500,000 LTNS, locked at genesis: NOT a shielded note
//                           (a validator can't see which shielded note a spend uses, so a
//                           per-note time lock would need a circuit change). Instead the
//                           chain MINTS it to `founder_owner` on a schedule, exactly like
//                           the vault: nothing for 4 quarters, then 62,500 LTNS at each of
//                           the next 8 quarter boundaries (quarters 5..=12, fully vested
//                           at month 36). Until a tranche is minted it does not exist.
//   * Claim pool                50,000 LTNS, carved out of the treasury's 800,000 and locked
//                           at genesis. The first 10,000 claimants (an issuer-signed
//                           voucher each) get 5 LTNS, unlocked in weekly tranches over 28 days.
//   * Vault                 73,500,000 LTNS, locked at genesis. Nobody holds a key to it:
//                           the vault is just a consensus counter, and the ONLY way
//                           tokens leave it is the schedule below.
//   * Release               500,000 LTNS per quarter. A "quarter" is QUARTER_SECS of
//                           block-timestamp time after genesis (365.25 days / 4). The
//                           first block whose timestamp crosses a quarter boundary MUST
//                           mint that release to the treasury; if the chain was halted
//                           across several boundaries, the next block catches up.
//                           73.5M / 0.5M = 147 quarters = ~36.75 years until the vault is empty.
//   * Burn                  43% of every public tx fee is destroyed (BURN_BPS = 4_300).
//                           The other 57% is re-minted to the block proposer as a
//                           public reward note.
//
// Public supply invariant (verifiable from block headers alone, despite the shielded pool):
//   circulating = GENESIS + total_released - total_burned
//   circulating + vault_locked + total_burned == MAX_SUPPLY
// The pool can only grow through public mints, and the circuit enforces
// inputs == outputs + fee for every shielded tx, so hidden value can't be created
// (the Halo2 proof system needs no trusted setup, see launch blockers).
// ============================================================
pub const GRAINS_PER_LTNS: u64 = 1_000_000_000;
pub const MAX_SUPPLY_GRAINS: u64 = 75_000_000 * GRAINS_PER_LTNS;
/// Public genesis notes: treasury 750,000 + swap wallet 200,000. (The treasury's full
/// 800,000 = these 750,000 + the 50,000 early-claim pool below.)
pub const GENESIS_CIRCULATING_GRAINS: u64 = 950_000 * GRAINS_PER_LTNS;
/// Founder allocation, released by schedule (12-month cliff, then 8 quarterly tranches),
/// never at genesis.
pub const FOUNDER_VEST_GRAINS: u64 = 500_000 * GRAINS_PER_LTNS;
/// Early free-claim pool, carved out of the treasury's 800,000 LTNS. Locked at genesis and
/// paid out only by claims (never newly created supply: it is part of the 75M cap).
pub const CLAIM_POOL_GRAINS: u64 = 50_000 * GRAINS_PER_LTNS;
/// Each claim is worth at most 5 LTNS, for the first 10,000 claimants.
pub const CLAIM_GRAINS: u64 = 5 * GRAINS_PER_LTNS;
pub const CLAIM_MAX: u32 = 10_000;
/// A claim unlocks over 28 days, in weekly tranches (4 x 1.25 LTNS). Weekly rather than
/// daily on purpose: every tranche is a note in the shared Merkle tree and a note in the
/// claimant's wallet (txs spend 2 notes at a time), so 4 tranches keeps both small.
pub const CLAIM_DAYS: u64 = 28;
pub const DAY_SECS: u64 = 86_400;
pub const CLAIM_TRANCHE_SECS: u64 = 7 * DAY_SECS;
pub const CLAIM_TRANCHES: u64 = 4;
/// Bounds the work a block can be asked to do for claims.
pub const MAX_CLAIMS_PER_BLOCK: usize = 64;
/// The part of the locked supply that goes to the treasury, 500,000 LTNS per quarter.
pub const TREASURY_VAULT_GRAINS: u64 = 73_500_000 * GRAINS_PER_LTNS;
/// Everything locked at genesis (treasury vault + founder vesting + claim pool). `supply()` reports this.
pub const VAULT_GRAINS: u64 = MAX_SUPPLY_GRAINS - GENESIS_CIRCULATING_GRAINS;
pub const QUARTERLY_RELEASE_GRAINS: u64 = 500_000 * GRAINS_PER_LTNS;
/// Founder cliff: 4 quarters (12 months) with nothing released.
pub const FOUNDER_CLIFF_QUARTERS: u64 = 4;
/// Then 8 equal quarterly tranches (finishing at month 36).
pub const FOUNDER_TRANCHES: u64 = 8;
pub const FOUNDER_TRANCHE_GRAINS: u64 = FOUNDER_VEST_GRAINS / FOUNDER_TRANCHES;
/// 365.25 days / 4 = 91.3125 days.
pub const QUARTER_SECS: u64 = 7_889_400;
pub const BURN_BPS: u64 = 4_300; // 43% burned, 57% to the proposer
pub const BPS_DENOMINATOR: u64 = 10_000;

const _: () = assert!(TREASURY_VAULT_GRAINS % QUARTERLY_RELEASE_GRAINS == 0);
const _: () = assert!(VAULT_GRAINS == TREASURY_VAULT_GRAINS + FOUNDER_VEST_GRAINS + CLAIM_POOL_GRAINS);
const _: () = assert!(
    GENESIS_CIRCULATING_GRAINS + FOUNDER_VEST_GRAINS + CLAIM_POOL_GRAINS + TREASURY_VAULT_GRAINS == MAX_SUPPLY_GRAINS
);
const _: () = assert!(FOUNDER_VEST_GRAINS % FOUNDER_TRANCHES == 0);
const _: () = assert!(FOUNDER_VEST_GRAINS == 500_000 * GRAINS_PER_LTNS);
const _: () = assert!(FOUNDER_TRANCHE_GRAINS == 62_500 * GRAINS_PER_LTNS);
// 10,000 claims x 5 LTNS exactly drains the 50,000 LTNS pool: the pool can never be overspent.
const _: () = assert!(CLAIM_MAX as u64 * CLAIM_GRAINS == CLAIM_POOL_GRAINS);
const _: () = assert!(CLAIM_TRANCHES * CLAIM_TRANCHE_SECS == CLAIM_DAYS * DAY_SECS);
const _: () = assert!(CLAIM_GRAINS % CLAIM_TRANCHES == 0); // equal tranches, no dust
// Treasury total at genesis = 750,000 liquid + 50,000 claim pool = 800,000.
const _: () = assert!(CLAIM_POOL_GRAINS + 750_000 * GRAINS_PER_LTNS == 800_000 * GRAINS_PER_LTNS);
const _: () = assert!(BURN_BPS <= BPS_DENOMINATOR);
const _: () = assert!(BURN_BPS == 4_300 && BPS_DENOMINATOR - BURN_BPS == 5_700);

pub struct Tokenomics;

impl Tokenomics {
    /// Splits a block's fees: 43% burned (permanently destroyed), 57% proposer reward.
    /// Returns (proposer_reward, burned). Burn rounds down, so tiny fees may burn 0 and
    /// reward + burned == total_fees always (no grain is created or lost).
    pub fn split_fee(total_fees: u64) -> (u64, u64) {
        let burned = ((total_fees as u128 * BURN_BPS as u128) / BPS_DENOMINATOR as u128) as u64;
        (total_fees - burned, burned)
    }

    /// Cumulative tokens the treasury vault must have released by `timestamp`.
    pub fn vault_released_by(genesis_time: u64, timestamp: u64) -> u64 {
        let quarters = timestamp.saturating_sub(genesis_time) / QUARTER_SECS;
        quarters.saturating_mul(QUARTERLY_RELEASE_GRAINS).min(TREASURY_VAULT_GRAINS)
    }

    /// Cumulative founder tokens that must have vested by `timestamp`: 0 for the first
    /// 4 quarters, then one tranche per quarter boundary, capped at 8 tranches.
    pub fn founder_vested_by(genesis_time: u64, timestamp: u64) -> u64 {
        let quarters = timestamp.saturating_sub(genesis_time) / QUARTER_SECS;
        let tranches = quarters.saturating_sub(FOUNDER_CLIFF_QUARTERS).min(FOUNDER_TRANCHES);
        tranches * FOUNDER_TRANCHE_GRAINS
    }

    /// Whole claim tranches (0..=4) unlocked for a claim accepted at `start`: one per week.
    pub fn claim_tranches_elapsed(start: u64, timestamp: u64) -> u64 {
        (timestamp.saturating_sub(start) / CLAIM_TRANCHE_SECS).min(CLAIM_TRANCHES)
    }

    /// Cumulative grains unlocked after `tranches` tranches. Integer maths on the CUMULATIVE
    /// amount, so the last tranche always lands exactly on CLAIM_GRAINS.
    pub fn claim_vested(tranches: u64) -> u64 {
        ((CLAIM_GRAINS as u128 * tranches.min(CLAIM_TRANCHES) as u128) / CLAIM_TRANCHES as u128) as u64
    }

    /// What a block at `timestamp` must vest to the founder, given the parent's timestamp.
    pub fn founder_vest_between(genesis_time: u64, parent_ts: u64, timestamp: u64) -> u64 {
        Self::founder_vested_by(genesis_time, timestamp)
            .saturating_sub(Self::founder_vested_by(genesis_time, parent_ts))
    }

    /// What a block at `timestamp` must release, given the parent's timestamp.
    pub fn vault_release_between(genesis_time: u64, parent_ts: u64, timestamp: u64) -> u64 {
        Self::vault_released_by(genesis_time, timestamp)
            .saturating_sub(Self::vault_released_by(genesis_time, parent_ts))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupplyReport {
    pub max_supply: u64,
    pub genesis: u64,
    pub total_released: u64,
    pub total_burned: u64,
    pub vault_locked: u64,
    pub circulating: u64,
}

impl SupplyReport {
    pub fn is_consistent(&self) -> bool {
        self.circulating as u128 + self.vault_locked as u128 + self.total_burned as u128
            == self.max_supply as u128
            && self.genesis as u128 + self.total_released as u128 <= self.max_supply as u128
    }
}

pub fn fmt_ltns(grains: u64) -> String {
    let whole = grains / GRAINS_PER_LTNS;
    let frac = grains % GRAINS_PER_LTNS;
    if frac == 0 {
        format!("{whole}")
    } else {
        let f = format!("{frac:09}");
        format!("{whole}.{}", f.trim_end_matches('0'))
    }
}

/// Parses "12", "12.5", "0.000000001" into grains. Rejects more than 9 decimals.
pub fn parse_ltns(s: &str) -> Option<u64> {
    let (w, f) = s.split_once('.').unwrap_or((s, ""));
    if w.is_empty() && f.is_empty() || f.len() > 9 || !w.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = if w.is_empty() { 0 } else { w.parse().ok()? };
    let frac: u64 = if f.is_empty() { 0 } else { format!("{f:0<9}").parse().ok()? };
    whole.checked_mul(GRAINS_PER_LTNS)?.checked_add(frac)
}

// ============================================================
// 7. GENESIS + BLOCKCHAIN
//
// Consensus: a fixed validator set from the genesis file signs blocks in round-robin
// SLOTS of `slot_secs` (proposer = validators[slot % n], slot from the block timestamp).
// Slots, not heights, decide the proposer, so one offline validator only skips its
// slots instead of halting the chain forever (bug in v0.5).
// There is no fork choice / finality gadget: see launch blockers.
// ============================================================
/// Halo2 proofs are several KiB, so blocks hold fewer txs than a Groth16 chain would:
/// 400 * ~3.8 KiB (measured proof ~3.2 KB + memos + fields) = ~1.5 MiB with classic memos,
/// 400 * ~6.0 KiB = ~2.4 MiB (worst case ~2.7 MiB) with hybrid memos (v0.10). One block per
/// download response (net::BLOCKS_PER_RESPONSE) stays under net::MAX_FRAME either way.
pub const MAX_TXS_PER_BLOCK: usize = 400;
pub const MAX_FUTURE_DRIFT_SECS: u64 = 15;
pub const MAX_GENESIS_ALLOCATIONS: usize = 10_000;

/// See `Blockchain::validator_sig_check`.
#[derive(Clone)]
pub struct ValidatorSigCheck {
    gid: Hash,
    keys: Vec<VerifyingKey>,
}

impl ValidatorSigCheck {
    pub fn signed(&self, h: &BlockHeader) -> bool {
        let Ok(sig) = Signature::from_slice(&h.validator_signature) else {
            return false;
        };
        let msg = h.signed_message(&self.gid);
        self.keys.iter().any(|k| k.verify_strict(&msg, &sig).is_ok())
    }
}

#[derive(Clone)]
pub struct Validator {
    pub key: VerifyingKey,
    /// Owner tag that receives this validator's 57% fee rewards.
    pub reward_owner: Fr,
}

#[derive(Clone)]
pub struct GenesisSpec {
    pub chain_id: String,
    pub genesis_time: u64,
    pub slot_secs: u64,
    pub validators: Vec<Validator>,
    /// Owner tag that receives the quarterly vault releases.
    pub treasury_owner: Fr,
    /// Owner tag that receives the vested founder tranches (500,000 LTNS over 36 months).
    pub founder_owner: Fr,
    /// Public genesis allocations (owner tag, grains). Must sum to exactly 950,000 LTNS.
    pub allocations: Vec<(Fr, u64)>,
    /// Issuer key: early free claims are valid only with a voucher signed by this key.
    pub voucher_key: VerifyingKey,
}

impl GenesisSpec {
    /// Commits to every genesis parameter; used as block 0's parent hash, so nodes with
    /// different genesis files can never accept each other's blocks.
    pub fn id(&self) -> Hash {
        let mut h = Hasher::new();
        h.update(b"latens/genesis/v1");
        h.update(&(self.chain_id.len() as u64).to_le_bytes());
        h.update(self.chain_id.as_bytes());
        h.update(&self.genesis_time.to_le_bytes());
        h.update(&self.slot_secs.to_le_bytes());
        h.update(&(self.validators.len() as u64).to_le_bytes());
        for v in &self.validators {
            h.update(v.key.as_bytes());
            h.update(&fr_to_bytes(&v.reward_owner));
        }
        h.update(&fr_to_bytes(&self.treasury_owner));
        h.update(&fr_to_bytes(&self.founder_owner));
        h.update(self.voucher_key.as_bytes());
        h.update(&(self.allocations.len() as u64).to_le_bytes());
        for (o, v) in &self.allocations {
            h.update(&fr_to_bytes(o));
            h.update(&v.to_le_bytes());
        }
        for c in [
            MAX_SUPPLY_GRAINS,
            GENESIS_CIRCULATING_GRAINS,
            QUARTERLY_RELEASE_GRAINS,
            QUARTER_SECS,
            BURN_BPS,
            FOUNDER_VEST_GRAINS,
            FOUNDER_CLIFF_QUARTERS,
            FOUNDER_TRANCHES,
            CLAIM_POOL_GRAINS,
            CLAIM_GRAINS,
            CLAIM_MAX as u64,
            CLAIM_DAYS,
            CLAIM_TRANCHES,
        ] {
            h.update(&c.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum GenesisError {
    NoValidators,
    DuplicateValidator,
    ZeroSlot,
    ZeroAllocation,
    TooManyAllocations,
    WrongGenesisSupply { expected: u64, got: u128 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum BlockError {
    WrongHeight { expected: u64, got: u64 },
    WrongParent,
    BadTimestamp,
    SlotAlreadyUsed,
    TooManyTxs,
    BadTxRoot,
    BadSignature,
    StateRootMismatch,
    NotScheduledProposer,
    /// The block's mints differ from what the release schedule / fee split require.
    BadMints,
    /// Header supply fields (fees, burned, released, totals, mint root) don't match.
    BadSupplyAccounting,
    SupplyCapExceeded,
    /// The block sits at a checkpointed height but has a different hash (fork protection).
    CheckpointMismatch,
    /// Evidence list invalid: bad/duplicate/stale double-signing proof, too many, or root mismatch.
    BadEvidence,
    /// Claims list invalid: bad voucher signature, reused voucher/owner, pool exhausted,
    /// too many, or root mismatch.
    BadClaims,
    Tx(TxError),
}

// ============================================================
// FORK PROTECTION (v0.9.2)
// ============================================================
/// Blocks this deep under the tip are FINAL: no reorg may ever remove them. This stops
/// long-range rewrites (e.g. with old, leaked validator keys) and bounds the work a peer can
/// make us do with a competing branch. 64 blocks is ~11 min at 10 s slots.
pub const FINALITY_DEPTH: u64 = 64;
/// A state snapshot is kept every SNAPSHOT_EVERY heights so a reorg only has to replay a
/// few blocks instead of re-validating from genesis.
pub const SNAPSHOT_EVERY: u64 = 16;
/// Every snapshot this close to the tip is kept (covers any reorg inside FINALITY_DEPTH).
const SNAPSHOT_RECENT_SPAN: u64 = FINALITY_DEPTH + 2 * SNAPSHOT_EVERY;
/// Older snapshots are thinned to one per this many heights, back to MAX_UNFINAL_BLOCKS.
const SNAPSHOT_SPARSE_EVERY: u64 = 256;
/// Depth alone is not finality: blocks only become final once a strict MAJORITY of the
/// validators have built on top of them. A validator cut off from the others (a network
/// partition, or an attacker eclipsing it) keeps extending its own branch, but that branch
/// never finalizes, so it can still switch to the majority's chain when it reconnects instead
/// of being stuck on its own fork forever. Past this many blocks the depth rule applies anyway
/// (bounds the work; a partition longer than this needs an operator).
pub const MAX_UNFINAL_BLOCKS: u64 = 1024;

// ---------------- double-signing penalties (consensus) ----------------
// There's no stake to slash, so the penalty is loss of block production (and with it, all
// fee rewards): the offender's slots go to the next active validator.
pub const MAX_EVIDENCE_PER_BLOCK: usize = 8;
/// Evidence older than this many slots is invalid (bounds what nodes must remember).
pub const EVIDENCE_MAX_AGE_SLOTS: u64 = 20_160; // 7 days at 30 s
/// First offense: jailed this many slots. Doubles per repeat offense.
pub const JAIL_BASE_SLOTS: u64 = 2_880; // 1 day at 30 s
/// This many offenses removes the validator from the schedule permanently.
pub const MAX_OFFENSES: u32 = 3;

/// Consensus penalty state (rewound with the chain on reorg).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Penalties {
    /// validator index -> first slot it may propose again.
    pub jailed_until: BTreeMap<u16, u64>,
    pub offenses: BTreeMap<u16, u32>,
    pub removed: BTreeSet<u16>,
    /// (validator, slot) already punished: the same double-sign can't be punished twice.
    punished: BTreeSet<(u16, u64)>,
}

impl Penalties {
    pub fn is_active(&self, idx: u16, slot: u64) -> bool {
        !self.removed.contains(&idx) && self.jailed_until.get(&idx).map_or(true, |u| slot >= *u)
    }

    fn punish(&mut self, idx: u16, offense_slot: u64, at_slot: u64) {
        self.punished.insert((idx, offense_slot));
        let n = self.offenses.entry(idx).or_insert(0);
        *n += 1;
        if *n >= MAX_OFFENSES {
            self.removed.insert(idx);
            self.jailed_until.remove(&idx);
        } else {
            let until = at_slot.saturating_add(JAIL_BASE_SLOTS << (*n - 1));
            let e = self.jailed_until.entry(idx).or_insert(0);
            *e = (*e).max(until);
        }
        // Evidence older than the max age is invalid anyway, so it can be forgotten.
        let horizon = at_slot.saturating_sub(EVIDENCE_MAX_AGE_SLOTS);
        self.punished.retain(|(_, s)| *s >= horizon);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EvidenceError {
    UnknownValidator,
    SameBlock,
    SlotMismatch,
    BadSignature,
    TooOld,
    FromTheFuture,
    AlreadyPunished,
    NotCanonical,
}

// ---------------- early free claims (consensus) ----------------
/// One redeemed voucher. The issuer signs (genesis id, owner, voucher id), so a voucher is
/// bound to ONE recipient and ONE chain: nobody can redirect or replay it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Recipient's owner tag (canonical field encoding): where the 5 LTNS are minted to.
    pub owner: Hash,
    /// Unique voucher id chosen by the issuer; each id can be redeemed once.
    pub voucher_id: Hash,
    /// ed25519 signature (64 bytes) by the genesis `voucher_key` over `claim_voucher_hash`.
    pub signature: Vec<u8>,
}

/// What the issuer signs.
pub fn claim_voucher_hash(genesis_id: &Hash, owner: &Hash, voucher_id: &Hash) -> Hash {
    hash_with_domain(b"latens/claim-voucher/v1", &[genesis_id, owner, voucher_id])
}

pub fn compute_claims_root(claims: &[Claim]) -> Hash {
    let mut h = Hasher::new();
    h.update(b"latens/claims-root/v1");
    h.update(&(claims.len() as u64).to_le_bytes());
    for c in claims {
        h.update(&c.owner);
        h.update(&c.voucher_id);
        h.update(&(c.signature.len() as u64).to_le_bytes());
        h.update(&c.signature);
    }
    *h.finalize().as_bytes()
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClaimError {
    BadSignature,
    NonCanonicalOwner,
    VoucherUsed,
    OwnerAlreadyClaimed,
    PoolExhausted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveClaim {
    owner: Hash,
    /// Block timestamp at which the claim was accepted; tranche 1 unlocks one week later.
    start: u64,
    paid: u64,
}

/// Consensus claim state (rewound with the chain on reorg, like `Penalties`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Claims {
    /// Voucher ids already redeemed.
    vouchers: BTreeSet<Hash>,
    /// Owners that already claimed: one claim per address.
    owners: BTreeSet<Hash>,
    /// Claims still unlocking, in acceptance order (deterministic mint order).
    active: Vec<ActiveClaim>,
    accepted: u32,
    released: u64,
}

impl Claims {
    /// How many claims have been accepted so far (max CLAIM_MAX).
    pub fn accepted(&self) -> u32 {
        self.accepted
    }

    /// Total grains already paid out to claimants.
    pub fn released(&self) -> u64 {
        self.released
    }

    fn check(&self, genesis_id: &Hash, key: &VerifyingKey, c: &Claim) -> Result<(), ClaimError> {
        if self.accepted >= CLAIM_MAX {
            return Err(ClaimError::PoolExhausted);
        }
        if fr_from_bytes(&c.owner).is_none() {
            return Err(ClaimError::NonCanonicalOwner);
        }
        if self.vouchers.contains(&c.voucher_id) {
            return Err(ClaimError::VoucherUsed);
        }
        if self.owners.contains(&c.owner) {
            return Err(ClaimError::OwnerAlreadyClaimed);
        }
        let sig = Signature::from_slice(&c.signature).map_err(|_| ClaimError::BadSignature)?;
        key.verify_strict(&claim_voucher_hash(genesis_id, &c.owner, &c.voucher_id), &sig)
            .map_err(|_| ClaimError::BadSignature)
    }

    /// Records an already-checked claim accepted at block time `ts`.
    fn admit(&mut self, c: &Claim, ts: u64) {
        self.vouchers.insert(c.voucher_id);
        self.owners.insert(c.owner);
        self.active.push(ActiveClaim { owner: c.owner, start: ts, paid: 0 });
        self.accepted += 1;
    }

    /// Mints every tranche that has come due by `ts`; finished claims are dropped.
    fn pay(&mut self, ts: u64) -> Vec<MintOutput> {
        let mut out = Vec::new();
        for a in &mut self.active {
            let done = Tokenomics::claim_tranches_elapsed(a.start, ts);
            if done > a.paid {
                let due = Tokenomics::claim_vested(done) - Tokenomics::claim_vested(a.paid);
                a.paid = done;
                if due > 0 {
                    self.released += due;
                    out.push(MintOutput { kind: MintKind::ClaimRelease, value: due, owner: a.owner });
                }
            }
        }
        self.active.retain(|a| a.paid < CLAIM_TRANCHES);
        out
    }
}

#[derive(Clone)]
struct Snapshot {
    height: u64,
    state: ChainState,
    total_released: u64,
    total_burned: u64,
    penalties: Penalties,
    claims: Claims,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReorgError {
    /// No competing blocks supplied.
    Empty,
    /// The competing branch is shorter than ours, or equally long and loses the tie-break
    /// (see `Blockchain::wins_tie`).
    NotLonger,
    /// The fork point is below the finality depth.
    BeyondFinality { depth: u64 },
    /// The branch doesn't attach to our block at the claimed fork height.
    ForkPointUnknown,
    /// Heights / parent links inside the branch are inconsistent.
    BrokenBranch,
    /// No snapshot at or below the fork point (should not happen within FINALITY_DEPTH).
    NoSnapshot,
    /// A block in the branch failed full validation. Our chain is left unchanged.
    InvalidBlock { height: u64, err: BlockError },
}

/// Two different blocks, both validly signed by the scheduled proposer for the SAME slot.
/// That's only possible if a validator key signed twice (a misbehaving or duplicated
/// validator). Self-contained: anyone with the genesis can verify it.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Equivocation {
    pub validator: [u8; 32],
    pub slot: u64,
    pub a: BlockHeader,
    pub b: BlockHeader,
}

impl Equivocation {
    /// Canonical order (a.hash < b.hash), so the same double-sign has one encoding.
    pub fn new(validator: [u8; 32], slot: u64, x: BlockHeader, y: BlockHeader) -> Self {
        let (a, b) = if x.block_hash() <= y.block_hash() { (x, y) } else { (y, x) };
        Self { validator, slot, a, b }
    }
}

struct Effects {
    fees: u64,
    burned: u64,
    release: u64,
    total_released: u64,
    total_burned: u64,
    mints: Vec<MintOutput>,
    claims: Claims,
}

/// v0.10 post-quantum memos: the chain id of mainnet and the height from which its memos must
/// be hybrid (X25519 + ML-KEM-768). u64::MAX = not scheduled yet. Changing it is a consensus
/// change: every validator must run the same value before that height.
pub const MAINNET_CHAIN_ID: &str = "latens-mainnet-beta-1";
pub const MAINNET_HYBRID_MEMO_HEIGHT: u64 = u64::MAX;
/// The public v0.10 test network ("Cross the Switch"): hybrid memos from block 20,000, about a
/// week after launch at 30-second blocks, so testers use it before AND after the switch.
pub const TESTNET_CHAIN_ID: &str = "latens-testnet-pq-1";
pub const TESTNET_HYBRID_MEMO_HEIGHT: u64 = 20_000;

/// Set when this process's chain requires hybrid memos for its next block: the network layer
/// then pads every tx-sized frame (txs and cover traffic) to the larger size, so the two still
/// look alike. Before that, frames stay exactly as in v0.9 (older peers accept them).
pub static HYBRID_MEMOS_NEXT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The activation height a chain starts with: mainnet's constant, the public testnet's constant,
/// never for any other chain (local test chains choose theirs with `set_hybrid_memo_height`).
pub fn default_hybrid_memo_height(chain_id: &str) -> u64 {
    match chain_id {
        MAINNET_CHAIN_ID => MAINNET_HYBRID_MEMO_HEIGHT,
        TESTNET_CHAIN_ID => TESTNET_HYBRID_MEMO_HEIGHT,
        _ => u64::MAX,
    }
}

pub struct Blockchain {
    pub state: ChainState,
    pub blocks: Vec<Block>,
    spec: GenesisSpec,
    /// Public genesis notes; wallets recognise theirs by owner tag.
    pub genesis_notes: Vec<Note>,
    pub total_released: u64,
    pub total_burned: u64,
    /// Operator-pinned (height -> block hash). A block at a checkpointed height with any
    /// other hash is rejected, so no peer (overlay or clearnet) can sync us onto a fork
    /// below the checkpoint.
    checkpoints: BTreeMap<u64, Hash>,
    /// Recent state snapshots for bounded reorgs (newest last).
    snapshots: VecDeque<Snapshot>,
    /// Double-signing penalties in force (consensus state).
    penalties: Penalties,
    /// Early free-claim state (consensus state, rewound on reorg).
    claims: Claims,
    /// First block height whose memos must be hybrid (v0.10). u64::MAX = never.
    hybrid_memo_height: u64,
}

impl Blockchain {
    // ---------------- memo format (v0.10) ----------------

    /// The memo layout a block at `height` must use.
    pub fn memo_format_at(&self, height: u64) -> MemoFormat {
        if height >= self.hybrid_memo_height {
            MemoFormat::Hybrid
        } else {
            MemoFormat::Classic
        }
    }

    /// The memo layout for a transaction sent now (it goes into the next block).
    pub fn next_memo_format(&self) -> MemoFormat {
        self.memo_format_at(self.tip_height() + 1)
    }

    pub fn hybrid_memo_height(&self) -> u64 {
        self.hybrid_memo_height
    }

    /// Test chains only: choose the activation height. Refused on mainnet, whose height is the
    /// constant MAINNET_HYBRID_MEMO_HEIGHT that every node must agree on.
    pub fn set_hybrid_memo_height(&mut self, height: u64) -> Result<(), &'static str> {
        if self.spec.chain_id == MAINNET_CHAIN_ID || self.spec.chain_id == TESTNET_CHAIN_ID {
            // Nodes of one public network must agree on the switch height, or they split.
            return Err("this network's activation height is fixed in the code");
        }
        self.hybrid_memo_height = height;
        self.refresh_memo_len();
        Ok(())
    }

    /// Mempool checks use the rule of the NEXT block.
    fn refresh_memo_len(&mut self) {
        let next = self.next_memo_format();
        self.state.memo_len = next.memo_len();
        // (both ways: a reorg can put the tip back before the switch)
        HYBRID_MEMOS_NEXT.store(next == MemoFormat::Hybrid, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn new(
        verifier: Arc<dyn ProofVerifier + Send + Sync>,
        spec: GenesisSpec,
    ) -> Result<Self, GenesisError> {
        if spec.validators.is_empty() {
            return Err(GenesisError::NoValidators);
        }
        let keys: HashSet<[u8; 32]> = spec.validators.iter().map(|v| v.key.to_bytes()).collect();
        if keys.len() != spec.validators.len() {
            return Err(GenesisError::DuplicateValidator);
        }
        if spec.slot_secs == 0 {
            return Err(GenesisError::ZeroSlot);
        }
        if spec.allocations.len() > MAX_GENESIS_ALLOCATIONS {
            return Err(GenesisError::TooManyAllocations);
        }
        if spec.allocations.iter().any(|(_, v)| *v == 0) {
            return Err(GenesisError::ZeroAllocation);
        }
        let total: u128 = spec.allocations.iter().map(|(_, v)| *v as u128).sum();
        if total != GENESIS_CIRCULATING_GRAINS as u128 {
            return Err(GenesisError::WrongGenesisSupply { expected: GENESIS_CIRCULATING_GRAINS, got: total });
        }
        let genesis_notes: Vec<Note> = spec
            .allocations
            .iter()
            .enumerate()
            .map(|(i, (owner, v))| Note::mint(*v, *owner, 0, i as u64))
            .collect();
        let cms: Vec<Fr> = genesis_notes.iter().map(|n| n.commitment()).collect();
        let state = ChainState::new(verifier, &cms);
        let genesis = Block {
            header: BlockHeader {
                block_number: 0,
                parent_hash: spec.id(),
                state_root: state.state_root(),
                tx_root: compute_tx_root(&[]),
                timestamp: spec.genesis_time,
                fees: 0,
                burned: 0,
                vault_released: 0,
                total_released: 0,
                total_burned: 0,
                mint_root: compute_mint_root(&[]),
                evidence_root: compute_evidence_root(&[]),
                claims_root: compute_claims_root(&[]),
                validator_signature: Vec::new(),
            },
            transactions: Vec::new(),
            mints: Vec::new(),
            evidence: Vec::new(),
            claims: Vec::new(),
        };
        let hybrid_memo_height = default_hybrid_memo_height(&spec.chain_id);
        let mut chain = Self {
            blocks: vec![genesis],
            genesis_notes,
            snapshots: VecDeque::from([Snapshot {
                height: 0,
                state: state.clone(),
                total_released: 0,
                total_burned: 0,
                penalties: Penalties::default(),
                claims: Claims::default(),
            }]),
            state,
            spec,
            total_released: 0,
            total_burned: 0,
            checkpoints: BTreeMap::new(),
            penalties: Penalties::default(),
            claims: Claims::default(),
            hybrid_memo_height,
        };
        chain.refresh_memo_len();
        Ok(chain)
    }

    // ---------------- fork protection ----------------

    pub fn tip_height(&self) -> u64 {
        self.tip().header.block_number
    }

    pub fn tip_hash(&self) -> Hash {
        self.tip().header.block_hash()
    }

    /// Highest height `f` with at least FINALITY_DEPTH blocks above it that were proposed by a
    /// strict majority of the validators (see MAX_UNFINAL_BLOCKS).
    fn majority_final_height(&self) -> u64 {
        let tip = self.tip_height();
        let need = self.spec.validators.len() / 2 + 1;
        let floor = tip.saturating_sub(MAX_UNFINAL_BLOCKS);
        let gid = self.spec.id();
        let mut seen = HashSet::new();
        let mut h = tip;
        while h > floor {
            if let Some(i) = self.proposer_of(&self.blocks[h as usize].header, &gid) {
                seen.insert(i);
            }
            // blocks h..=tip are above candidate f = h - 1
            if tip - (h - 1) >= FINALITY_DEPTH && seen.len() >= need {
                return h - 1;
            }
            h -= 1;
        }
        floor
    }

    /// Which validator signed this header (scheduled proposer tried first).
    fn proposer_of(&self, h: &BlockHeader, gid: &Hash) -> Option<usize> {
        let sig = Signature::from_slice(&h.validator_signature).ok()?;
        let msg = h.signed_message(gid);
        std::iter::once(self.proposer_index_at(h.timestamp))
            .chain(0..self.spec.validators.len())
            .find(|&i| self.spec.validators[i].key.verify_strict(&msg, &sig).is_ok())
    }

    pub fn hash_at(&self, height: u64) -> Option<Hash> {
        let i = usize::try_from(height).ok()?;
        self.blocks.get(i).map(|b| b.header.block_hash())
    }

    /// Highest height that can never be reorganised away.
    pub fn finalized_height(&self) -> u64 {
        let by_depth = self.majority_final_height();
        let by_checkpoint = self
            .checkpoints
            .range(..=self.tip_height())
            .next_back()
            .map_or(0, |(h, _)| *h);
        by_depth.max(by_checkpoint)
    }

    /// Pins `height` to `hash`. Fails if we already hold a different block there.
    pub fn add_checkpoint(&mut self, height: u64, hash: Hash) -> Result<(), BlockError> {
        if let Some(have) = self.hash_at(height) {
            if have != hash {
                return Err(BlockError::CheckpointMismatch);
            }
        }
        self.checkpoints.insert(height, hash);
        Ok(())
    }

    pub fn checkpoints(&self) -> &BTreeMap<u64, Hash> {
        &self.checkpoints
    }

    fn check_checkpoint(&self, header: &BlockHeader) -> Result<(), BlockError> {
        match self.checkpoints.get(&header.block_number) {
            Some(want) if *want != header.block_hash() => Err(BlockError::CheckpointMismatch),
            _ => Ok(()),
        }
    }

    fn take_snapshot_if_due(&mut self) {
        let h = self.tip_height();
        if h % SNAPSHOT_EVERY == 0 && self.snapshots.back().map_or(true, |s| s.height < h) {
            self.snapshots.push_back(Snapshot {
                height: h,
                state: self.state.clone(),
                total_released: self.total_released,
                total_burned: self.total_burned,
                penalties: self.penalties.clone(),
                claims: self.claims.clone(),
            });
            // Recent snapshots stay; older ones thin out to a sparse ladder (always including
            // genesis while it is within reach), so a reorg back to any non-final height finds one.
            self.snapshots.retain(|s| {
                let age = h - s.height;
                age <= SNAPSHOT_RECENT_SPAN
                    || (s.height % SNAPSHOT_SPARSE_EVERY == 0
                        && age <= MAX_UNFINAL_BLOCKS + SNAPSHOT_SPARSE_EVERY)
            });
        }
    }

    /// If `header` is a validly signed block for a slot where we already hold a DIFFERENT
    /// block, returns the evidence. Cheap (one signature check), safe to call under a lock.
    pub fn detect_equivocation(&self, header: &BlockHeader) -> Option<Equivocation> {
        if header.block_number == 0 || header.timestamp <= self.spec.genesis_time {
            return None;
        }
        let slot = self.slot_of(header.timestamp);
        // Timestamps (and slots) strictly increase along the chain, so binary search works.
        let idx = self.blocks[1..]
            .binary_search_by_key(&slot, |b| self.slot_of(b.header.timestamp))
            .ok()?
            + 1;
        let ours = &self.blocks[idx].header;
        if ours.block_hash() == header.block_hash() {
            return None;
        }
        // The key that signed OUR block for that slot (scheduled one first, cheap path).
        let gid = self.spec.id();
        let sig_ours = Signature::from_slice(&ours.validator_signature).ok()?;
        let sched = self.scheduled_proposer_at(ours.timestamp);
        let key = std::iter::once(sched)
            .chain(self.spec.validators.iter().map(|v| v.key))
            .find(|k| k.verify_strict(&ours.signed_message(&gid), &sig_ours).is_ok())?;
        let sig = Signature::from_slice(&header.validator_signature).ok()?;
        key.verify_strict(&header.signed_message(&gid), &sig).ok()?;
        Some(Equivocation::new(key.to_bytes(), slot, ours.clone(), header.clone()))
    }

    /// Fork choice: switch to `branch` (blocks fork_height+1, fork_height+2, ...) if it
    /// attaches to our block at `fork_height`, is STRICTLY longer than our chain, every block
    /// in it fully validates, and the fork point is not below `finalized_height()`.
    /// On any failure our chain is left exactly as it was. On success returns the orphaned
    /// blocks (so their txs can go back to the mempool).
    ///
    /// With slot-based proposers each validator can only fill its own slots, so the longer
    /// branch is the one more of the validator set built on. A minority of validators can
    /// fork, but can't out-grow the majority's branch.
    pub fn reorg(&mut self, fork_height: u64, branch: &[Block], now: u64) -> Result<Vec<Block>, ReorgError> {
        let tip_h = self.tip_height();
        if branch.is_empty() {
            return Err(ReorgError::Empty);
        }
        if fork_height > tip_h {
            return Err(ReorgError::ForkPointUnknown);
        }
        let new_h = fork_height + branch.len() as u64;
        if new_h < tip_h || (new_h == tip_h && !self.wins_tie(&branch[branch.len() - 1].header)) {
            return Err(ReorgError::NotLonger);
        }
        // Cheap structural checks before any expensive validation.
        let mut prev = self.hash_at(fork_height).ok_or(ReorgError::ForkPointUnknown)?;
        for (i, b) in branch.iter().enumerate() {
            if b.header.block_number != fork_height + 1 + i as u64 {
                return Err(ReorgError::BrokenBranch);
            }
            if b.header.parent_hash != prev {
                return Err(if i == 0 { ReorgError::ForkPointUnknown } else { ReorgError::BrokenBranch });
            }
            if self.check_checkpoint(&b.header).is_err() {
                return Err(ReorgError::InvalidBlock { height: b.header.block_number, err: BlockError::CheckpointMismatch });
            }
            prev = b.header.block_hash();
        }
        // Cheap gate before the expensive part: every block in the branch must at least be
        // signed by SOME validator of this chain. Without it, anyone could send a junk branch
        // and make us rewind and re-check up to ~80 of our own blocks (every proof in them,
        // while holding the chain lock) before noticing the first bad signature.
        // apply_block still does the exact "right proposer for this slot" check later.
        let gid = self.spec.id();
        for b in branch {
            if !self.signed_by_a_validator(&b.header, &gid) {
                return Err(ReorgError::InvalidBlock { height: b.header.block_number, err: BlockError::BadSignature });
            }
        }
        // Finality is checked only now: computing it verifies up to MAX_UNFINAL_BLOCKS
        // signatures, which an unsigned junk branch must not be able to trigger.
        if fork_height < self.finalized_height() {
            return Err(ReorgError::BeyondFinality { depth: tip_h - fork_height });
        }
        if fork_height == tip_h {
            // Plain extension (all or nothing, like the rewind path).
            let backup = (self.state.clone(), self.total_released, self.total_burned, self.snapshots.clone(), self.penalties.clone(), self.claims.clone());
            for b in branch {
                if let Err(err) = self.apply_block(b, now) {
                    self.blocks.truncate(tip_h as usize + 1);
                    (self.state, self.total_released, self.total_burned, self.snapshots, self.penalties, self.claims) = backup;
                    self.refresh_memo_len();
                    return Err(ReorgError::InvalidBlock { height: b.header.block_number, err });
                }
            }
            return Ok(Vec::new());
        }
        let snap = self
            .snapshots
            .iter()
            .rev()
            .find(|s| s.height <= fork_height)
            .cloned()
            .ok_or(ReorgError::NoSnapshot)?;

        // Back up, rewind to the snapshot, replay our blocks up to the fork, apply the branch.
        let backup = (self.state.clone(), self.total_released, self.total_burned, self.snapshots.clone(), self.penalties.clone(), self.claims.clone());
        let tail = self.blocks.split_off(snap.height as usize + 1);
        self.state = snap.state.clone();
        self.total_released = snap.total_released;
        self.total_burned = snap.total_burned;
        self.penalties = snap.penalties.clone();
        self.claims = snap.claims.clone();
        self.snapshots.retain(|s| s.height <= snap.height);
        let keep = (fork_height - snap.height) as usize;
        let result = (|| {
            for b in tail[..keep].iter().chain(branch.iter()) {
                self.apply_block(b, now)
                    .map_err(|err| ReorgError::InvalidBlock { height: b.header.block_number, err })?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(tail[keep..].to_vec()),
            Err(e) => {
                self.blocks.truncate(snap.height as usize + 1);
                self.blocks.extend(tail);
                (self.state, self.total_released, self.total_burned, self.snapshots, self.penalties, self.claims) = backup;
                self.refresh_memo_len();
                Err(e)
            }
        }
    }

    pub fn spec(&self) -> &GenesisSpec {
        &self.spec
    }

    pub fn tip(&self) -> &Block {
        self.blocks.last().expect("genesis always present")
    }

    pub fn slot_of(&self, timestamp: u64) -> u64 {
        timestamp.saturating_sub(self.spec.genesis_time) / self.spec.slot_secs
    }

    /// Index of the validator allowed to propose a block stamped `timestamp`.
    /// Round-robin by slot; a jailed or removed validator's slot goes to the next active one.
    /// If every validator is penalized, the plain round-robin applies (the chain never halts).
    pub fn proposer_index_at(&self, timestamp: u64) -> usize {
        let n = self.spec.validators.len();
        let slot = self.slot_of(timestamp);
        let base = (slot % n as u64) as usize;
        (0..n)
            .map(|k| (base + k) % n)
            .find(|&i| self.penalties.is_active(i as u16, slot))
            .unwrap_or(base)
    }

    pub fn penalties(&self) -> &Penalties {
        &self.penalties
    }

    /// Early free-claim state: how many were accepted and how much has been paid out.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// Checks one claim against the CURRENT chain state (signature, unused voucher, unused
    /// owner, pool not exhausted). Cheap; used by nodes before pooling or gossiping a claim.
    pub fn verify_claim(&self, c: &Claim) -> Result<(), ClaimError> {
        self.claims.check(&self.spec.id(), &self.spec.voucher_key, c)
    }

    /// Checks double-signing evidence against the current chain (as of a block at `slot`).
    /// Returns the offender's validator index.
    pub fn verify_evidence(&self, e: &Equivocation, slot: u64) -> Result<u16, EvidenceError> {
        let idx = self
            .spec
            .validators
            .iter()
            .position(|v| v.key.to_bytes() == e.validator)
            .ok_or(EvidenceError::UnknownValidator)? as u16;
        let (ha, hb) = (e.a.block_hash(), e.b.block_hash());
        if ha == hb {
            return Err(EvidenceError::SameBlock);
        }
        if ha > hb {
            return Err(EvidenceError::NotCanonical);
        }
        if e.a.block_number == 0
            || e.b.block_number == 0
            || self.slot_of(e.a.timestamp) != e.slot
            || self.slot_of(e.b.timestamp) != e.slot
            || e.a.timestamp <= self.spec.genesis_time
            || e.b.timestamp <= self.spec.genesis_time
        {
            return Err(EvidenceError::SlotMismatch);
        }
        if e.slot > slot {
            return Err(EvidenceError::FromTheFuture);
        }
        if slot - e.slot > EVIDENCE_MAX_AGE_SLOTS {
            return Err(EvidenceError::TooOld);
        }
        if self.penalties.punished.contains(&(idx, e.slot)) {
            return Err(EvidenceError::AlreadyPunished);
        }
        let key = self.spec.validators[idx as usize].key;
        let gid = self.spec.id();
        for h in [&e.a, &e.b] {
            let sig = Signature::from_slice(&h.validator_signature).map_err(|_| EvidenceError::BadSignature)?;
            key.verify_strict(&h.signed_message(&gid), &sig).map_err(|_| EvidenceError::BadSignature)?;
        }
        Ok(idx)
    }

    /// Validates a block's evidence list; returns the penalty state after applying it.
    fn staged_penalties(&self, evidence: &[Equivocation], block_slot: u64) -> Result<Penalties, BlockError> {
        if evidence.len() > MAX_EVIDENCE_PER_BLOCK {
            return Err(BlockError::BadEvidence);
        }
        let mut p = self.penalties.clone();
        let mut seen = HashSet::new();
        for e in evidence {
            let idx = self.verify_evidence(e, block_slot).map_err(|_| BlockError::BadEvidence)?;
            if !seen.insert((idx, e.slot)) {
                return Err(BlockError::BadEvidence);
            }
            p.punish(idx, e.slot, block_slot);
        }
        Ok(p)
    }

    /// True if `h` carries a valid signature (for this chain) from any validator in the set.
    /// The scheduled proposer is tried first, so the honest case costs one check.
    /// A small, lock-free copy of "is this header signed by one of our validators?", for
    /// checking blocks as they arrive from a peer before keeping their bodies.
    pub fn validator_sig_check(&self) -> ValidatorSigCheck {
        ValidatorSigCheck { gid: self.spec.id(), keys: self.spec.validators.iter().map(|v| v.key).collect() }
    }

    fn signed_by_a_validator(&self, h: &BlockHeader, gid: &Hash) -> bool {
        let Ok(sig) = Signature::from_slice(&h.validator_signature) else {
            return false;
        };
        let msg = h.signed_message(gid);
        std::iter::once(self.scheduled_proposer_at(h.timestamp))
            .chain(self.spec.validators.iter().map(|v| v.key))
            .any(|k| k.verify_strict(&msg, &sig).is_ok())
    }

    pub fn scheduled_proposer_at(&self, timestamp: u64) -> VerifyingKey {
        self.spec.validators[self.proposer_index_at(timestamp)].key
    }

    /// True if a block stamped `timestamp` could extend the current tip (slot is free).
    /// Fork choice between two equally long chains: the tip from the EARLIER slot wins, then
    /// the lower hash. Every honest node computes the same answer, so lockstep forks (each
    /// validator extending its own branch because blocks propagate slower than a slot, e.g.
    /// over Tor) converge instead of staying split under a first-seen rule. The earlier slot
    /// was produced first in time; a proposer can't pick an earlier slot than its own, and
    /// equal slots at equal height mean equivocation, which is flagged separately.
    pub fn wins_tie(&self, their_tip: &BlockHeader) -> bool {
        let ours = &self.tip().header;
        let key = |h: &BlockHeader| (self.slot_of(h.timestamp), h.block_hash());
        their_tip.block_number == ours.block_number && key(their_tip) < key(ours)
    }

    pub fn slot_is_open(&self, timestamp: u64) -> bool {
        let tip_ts = self.tip().header.timestamp;
        timestamp > tip_ts && self.slot_of(timestamp) > self.slot_of(tip_ts)
    }

    pub fn supply(&self) -> SupplyReport {
        let circulating = (GENESIS_CIRCULATING_GRAINS + self.total_released).saturating_sub(self.total_burned);
        SupplyReport {
            max_supply: MAX_SUPPLY_GRAINS,
            genesis: GENESIS_CIRCULATING_GRAINS,
            total_released: self.total_released,
            total_burned: self.total_burned,
            vault_locked: VAULT_GRAINS - self.total_released,
            circulating,
        }
    }

    /// The single source of truth for what a block does to supply. Used by both
    /// `build_block` and `apply_block`, so producers and validators can't disagree.
    fn block_effects(
        &self,
        staged: &mut ChainState,
        txs: &[ZKTransaction],
        new_claims: &[Claim],
        height: u64,
        timestamp: u64,
        proposer: usize,
    ) -> Result<Effects, BlockError> {
        staged.memo_len = self.memo_format_at(height).memo_len();
        let fees = staged.apply_block_txs(txs).map_err(BlockError::Tx)?;
        let (reward, burned) = Tokenomics::split_fee(fees);
        let parent_ts = self.tip().header.timestamp;
        let vault_release = Tokenomics::vault_release_between(self.spec.genesis_time, parent_ts, timestamp);
        let founder_vest = Tokenomics::founder_vest_between(self.spec.genesis_time, parent_ts, timestamp);
        // Early free claims: pay the tranches now due, then admit this block's new claims
        // (their first weekly tranche unlocks one week after this block's timestamp).
        let mut claims = self.claims.clone();
        let claim_mints = claims.pay(timestamp);
        let claim_release = claim_mints.iter().try_fold(0u64, |a, m| a.checked_add(m.value)).ok_or(BlockError::SupplyCapExceeded)?;
        let genesis_id = self.spec.id();
        for c in new_claims {
            claims.check(&genesis_id, &self.spec.voucher_key, c).map_err(|_| BlockError::BadClaims)?;
            claims.admit(c, timestamp);
        }
        // `release` = everything the chain mints out of the locked supply this block.
        let release = vault_release
            .checked_add(founder_vest)
            .and_then(|r| r.checked_add(claim_release))
            .ok_or(BlockError::SupplyCapExceeded)?;
        let total_released =
            self.total_released.checked_add(release).ok_or(BlockError::SupplyCapExceeded)?;
        let total_burned =
            self.total_burned.checked_add(burned).ok_or(BlockError::SupplyCapExceeded)?;
        // Hard cap: nothing can ever be minted past 75M (burns only lower the total).
        if total_released > VAULT_GRAINS
            || GENESIS_CIRCULATING_GRAINS as u128 + total_released as u128 > MAX_SUPPLY_GRAINS as u128
        {
            return Err(BlockError::SupplyCapExceeded);
        }
        let mut mints = Vec::new();
        if vault_release > 0 {
            mints.push(MintOutput {
                kind: MintKind::VaultRelease,
                value: vault_release,
                owner: fr_to_bytes(&self.spec.treasury_owner),
            });
        }
        if founder_vest > 0 {
            mints.push(MintOutput {
                kind: MintKind::FounderVest,
                value: founder_vest,
                owner: fr_to_bytes(&self.spec.founder_owner),
            });
        }
        mints.extend(claim_mints);
        if reward > 0 {
            mints.push(MintOutput {
                kind: MintKind::FeeReward,
                value: reward,
                owner: fr_to_bytes(&self.spec.validators[proposer].reward_owner),
            });
        }
        staged.apply_mints(height, &mints).map_err(BlockError::Tx)?;
        staged.seal();
        Ok(Effects { fees, burned, release, total_released, total_burned, mints, claims })
    }

    pub fn apply_block(&mut self, block: &Block, now: u64) -> Result<(), BlockError> {
        let h = &block.header;
        let tip = self.tip();

        let expected = tip.header.block_number + 1;
        if h.block_number != expected {
            return Err(BlockError::WrongHeight { expected, got: h.block_number });
        }
        if h.parent_hash != tip.header.block_hash() {
            return Err(BlockError::WrongParent);
        }
        if h.timestamp <= tip.header.timestamp
            || h.timestamp > now.saturating_add(MAX_FUTURE_DRIFT_SECS)
        {
            return Err(BlockError::BadTimestamp);
        }
        if !self.slot_is_open(h.timestamp) {
            return Err(BlockError::SlotAlreadyUsed);
        }
        if block.transactions.len() > MAX_TXS_PER_BLOCK {
            return Err(BlockError::TooManyTxs);
        }
        if compute_tx_root(&block.transactions) != h.tx_root {
            return Err(BlockError::BadTxRoot);
        }
        self.check_checkpoint(h)?;

        let proposer_idx = self.proposer_index_at(h.timestamp);
        let proposer = self.spec.validators[proposer_idx].key;
        let sig = Signature::from_slice(&h.validator_signature)
            .map_err(|_| BlockError::BadSignature)?;
        // verify_strict rejects malleable signatures, so a relayer can't re-encode the
        // signature and produce a second block hash for the same block.
        proposer
            .verify_strict(&h.signed_message(&self.spec.id()), &sig)
            .map_err(|_| BlockError::BadSignature)?;

        if compute_evidence_root(&block.evidence) != h.evidence_root {
            return Err(BlockError::BadEvidence);
        }
        let penalties = self.staged_penalties(&block.evidence, self.slot_of(h.timestamp))?;
        if block.claims.len() > MAX_CLAIMS_PER_BLOCK || compute_claims_root(&block.claims) != h.claims_root {
            return Err(BlockError::BadClaims);
        }

        let mut staged = self.state.clone();
        let fx = self.block_effects(&mut staged, &block.transactions, &block.claims, h.block_number, h.timestamp, proposer_idx)?;
        if block.mints != fx.mints {
            return Err(BlockError::BadMints);
        }
        if h.fees != fx.fees
            || h.burned != fx.burned
            || h.vault_released != fx.release
            || h.total_released != fx.total_released
            || h.total_burned != fx.total_burned
            || h.mint_root != compute_mint_root(&block.mints)
        {
            return Err(BlockError::BadSupplyAccounting);
        }
        if staged.state_root() != h.state_root {
            return Err(BlockError::StateRootMismatch);
        }

        self.total_released = fx.total_released;
        self.total_burned = fx.total_burned;
        self.state = staged;
        self.penalties = penalties;
        self.claims = fx.claims;
        self.blocks.push(block.clone());
        self.refresh_memo_len();
        self.take_snapshot_if_due();
        debug_assert!(self.supply().is_consistent());
        Ok(())
    }

    pub fn build_block(
        &self,
        signer: &SigningKey,
        candidates: Vec<ZKTransaction>,
        timestamp: u64,
    ) -> Result<Block, BlockError> {
        self.build_block_with_evidence(signer, candidates, Vec::new(), timestamp)
    }

    /// Like `build_block`, also including whatever of `evidence` is valid (deduplicated, at
    /// most MAX_EVIDENCE_PER_BLOCK).
    pub fn build_block_with_evidence(
        &self,
        signer: &SigningKey,
        candidates: Vec<ZKTransaction>,
        evidence: Vec<Equivocation>,
        timestamp: u64,
    ) -> Result<Block, BlockError> {
        self.build_block_full(signer, candidates, evidence, Vec::new(), timestamp)
    }

    /// Like `build_block_with_evidence`, also including whatever of `claims` is valid
    /// (deduplicated against each other and the chain, at most MAX_CLAIMS_PER_BLOCK).
    pub fn build_block_full(
        &self,
        signer: &SigningKey,
        candidates: Vec<ZKTransaction>,
        evidence: Vec<Equivocation>,
        claims: Vec<Claim>,
        timestamp: u64,
    ) -> Result<Block, BlockError> {
        let slot = self.slot_of(timestamp);
        let mut seen = HashSet::new();
        let evidence: Vec<Equivocation> = evidence
            .into_iter()
            .filter(|e| match self.verify_evidence(e, slot) {
                Ok(idx) => seen.insert((idx, e.slot)),
                Err(_) => false,
            })
            .take(MAX_EVIDENCE_PER_BLOCK)
            .collect();
        let tip = self.tip();
        let number = tip.header.block_number + 1;
        if !self.slot_is_open(timestamp) {
            return Err(BlockError::SlotAlreadyUsed);
        }
        let proposer_idx = self.proposer_index_at(timestamp);
        if signer.verifying_key() != self.spec.validators[proposer_idx].key {
            return Err(BlockError::NotScheduledProposer);
        }

        let mut seen: HashSet<Hash> = HashSet::new();
        let mut picked = Vec::new();
        // Leave room in the note tree for this block's mints (vault, founder, fee reward and
        // every claim payout), so a nearly full tree can never stop block production.
        let mint_room = 3 + self.claims.active.len() + MAX_CLAIMS_PER_BLOCK;
        let tx_room = MerkleTree::CAPACITY.saturating_sub(self.state.tree.len() + mint_room) / N_OUT;
        for tx in candidates {
            if picked.len() >= MAX_TXS_PER_BLOCK.min(tx_room) {
                break;
            }
            let conflicts = tx.nullifiers.iter().any(|n| seen.contains(n));
            if !conflicts && self.state.validate_tx(&tx).is_ok() {
                seen.extend(tx.nullifiers.iter().copied());
                picked.push(tx);
            }
        }
        // Keep fee total in range even with adversarial fees.
        let mut total: u64 = 0;
        picked.retain(|tx| match total.checked_add(tx.priority_fee) {
            Some(t) => {
                total = t;
                true
            }
            None => false,
        });

        let genesis_id = self.spec.id();
        let mut trial = self.claims.clone();
        let mut picked_claims: Vec<Claim> = Vec::new();
        for c in claims {
            if picked_claims.len() >= MAX_CLAIMS_PER_BLOCK {
                break;
            }
            if trial.check(&genesis_id, &self.spec.voucher_key, &c).is_ok() {
                trial.admit(&c, timestamp);
                picked_claims.push(c);
            }
        }

        let mut staged = self.state.clone();
        let fx = self.block_effects(&mut staged, &picked, &picked_claims, number, timestamp, proposer_idx)?;

        let mut header = BlockHeader {
            block_number: number,
            parent_hash: tip.header.block_hash(),
            state_root: staged.state_root(),
            tx_root: compute_tx_root(&picked),
            timestamp,
            fees: fx.fees,
            burned: fx.burned,
            vault_released: fx.release,
            total_released: fx.total_released,
            total_burned: fx.total_burned,
            mint_root: compute_mint_root(&fx.mints),
            evidence_root: compute_evidence_root(&evidence),
            claims_root: compute_claims_root(&picked_claims),
            validator_signature: Vec::new(),
        };
        header.validator_signature = signer.sign(&header.signed_message(&self.spec.id())).to_bytes().to_vec();
        Ok(Block { header, transactions: picked, mints: fx.mints, evidence, claims: picked_claims })
    }
}
