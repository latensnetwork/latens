//! Helpers for the `cargo fuzz` targets in fuzz/. Compiled only with `--features fuzzing`
//! (through src/lib.rs); never part of the node binary.
//!
//! The setup mirrors the unit tests: a 3-validator test chain whose proof checker accepts
//! everything, so the fuzzer spends its time on block rules, not on zk maths.

use crate::chain::*;
use crate::net::{decode_frame, encode_frame, Msg};
use crate::wallet::{Keys, MEMO_LEN};
use crate::zk::{fr_to_bytes, Fr};
use ed25519_dalek::SigningKey;
use std::sync::{Arc, Mutex, OnceLock};

const LTNS: u64 = GRAINS_PER_LTNS;
const G0: u64 = 1_700_000_000;
const SLOT: u64 = 10;

struct AcceptAll;
impl ProofVerifier for AcceptAll {
    fn verify(&self, _: &ZKTransaction) -> bool {
        true
    }
}

fn fake_tx(chain: &Blockchain, seed: u64, fee: u64) -> ZKTransaction {
    ZKTransaction {
        anchor: chain.state.state_root(),
        nullifiers: [fr_to_bytes(&Fr::from(seed * 4 + 1)), fr_to_bytes(&Fr::from(seed * 4 + 2))],
        output_commitments: [fr_to_bytes(&Fr::from(seed * 4 + 3)), fr_to_bytes(&Fr::from(seed * 4 + 4))],
        memos: [vec![0u8; MEMO_LEN], vec![0u8; MEMO_LEN]],
        serialized_proof: vec![0u8; 128],
        priority_fee: fee,
    }
}

struct Fixture {
    chain: Blockchain,
    good_bytes: Vec<u8>,
    frame: Vec<u8>,
    body_end: usize,
    tip: Hash,
    ts: u64,
}

impl Fixture {
    fn new() -> Self {
        let signers: Vec<SigningKey> =
            (0..3u8).map(|i| SigningKey::from_bytes(&blake3::derive_key("latens test validator", &[i]))).collect();
        let rewards: Vec<Keys> = (0..3).map(|i| Keys::from_seed(&format!("reward{i}"))).collect();
        let treasury = Keys::from_seed("treasury");
        let founder = Keys::from_seed("founder");
        let alice = Keys::from_seed("alice");
        let bob = Keys::from_seed("bob");
        let voucher = SigningKey::from_bytes(&blake3::derive_key("latens test voucher", &[0]));
        let spec = GenesisSpec {
            chain_id: "fuzz".into(),
            genesis_time: G0,
            slot_secs: SLOT,
            validators: signers
                .iter()
                .zip(&rewards)
                .map(|(s, r)| Validator { key: s.verifying_key(), reward_owner: r.address().owner })
                .collect(),
            treasury_owner: treasury.address().owner,
            founder_owner: founder.address().owner,
            allocations: vec![
                (treasury.address().owner, 949_000 * LTNS),
                (alice.address().owner, 600 * LTNS),
                (bob.address().owner, 400 * LTNS),
            ],
            voucher_key: voucher.verifying_key(),
        };
        let mut chain = Blockchain::new(Arc::new(AcceptAll), spec).expect("fuzz genesis");
        for i in 1..=3u64 {
            let ts = G0 + SLOT * i;
            let tx = fake_tx(&chain, i, LTNS);
            let b = chain.build_block(&signers[chain.proposer_index_at(ts)], vec![tx], ts).expect("build");
            chain.apply_block(&b, ts).expect("apply");
        }
        // The block under attack: txs, a fee reward and a vault release (crosses a quarter).
        let ts = G0 + QUARTER_SECS;
        let txs = vec![fake_tx(&chain, 9, 2 * LTNS), fake_tx(&chain, 10, LTNS)];
        let good = chain.build_block(&signers[chain.proposer_index_at(ts)], txs, ts).expect("build");
        let frame = encode_frame(&Msg::Block(good.clone())).expect("encode");
        let body_end = 8 + u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        let tip = chain.tip_hash();
        Fixture { good_bytes: bincode::serialize(&good).expect("ser"), chain, frame, body_end, tip, ts }
    }
}

/// Fuzz target body for `decode_frame`: must never panic, and whatever parses must survive
/// a re-encode / re-decode round trip.
pub fn decode_frame_input(data: &[u8]) {
    if let Ok((msg, total)) = decode_frame(data) {
        assert!(4 + total <= data.len(), "frame claims more bytes than it was given");
        let again = encode_frame(&msg).expect("re-encode what we just decoded");
        decode_frame(&again).expect("round trip");
    }
}

/// Fuzz target body for `apply_block`. First input byte picks the mode:
///   even = patch a real, valid block frame (each 3 bytes: little-endian u16 position, new byte),
///   odd  = the rest of the input IS the frame.
/// Rules checked: never panic; a rejected block leaves the chain untouched; the only block that
/// may ever be accepted is the exact valid one (which is skipped, so: none).
pub fn apply_block_input(data: &[u8]) {
    static FIX: OnceLock<Mutex<Fixture>> = OnceLock::new();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut f = FIX.get_or_init(|| Mutex::new(Fixture::new())).lock().unwrap_or_else(|e| e.into_inner());
    let bytes: Vec<u8> = if mode & 1 == 0 {
        let mut b = f.frame.clone();
        for ch in rest.chunks_exact(3) {
            let pos = u16::from_le_bytes([ch[0], ch[1]]) as usize % f.body_end;
            b[pos] = ch[2];
        }
        b
    } else {
        rest.to_vec()
    };
    let Ok((Msg::Block(block), _)) = decode_frame(&bytes) else {
        return;
    };
    // The untouched block is known-good. Skip it: accepting it would mean rebuilding the whole
    // test chain, which is very slow under the fuzzer (that's what the "slow-unit" files were).
    if bincode::serialize(&block).expect("ser") == f.good_bytes {
        return;
    }
    let ts = f.ts;
    match f.chain.apply_block(&block, ts) {
        Err(_) => assert_eq!(f.chain.tip_hash(), f.tip, "a rejected block changed the chain"),
        Ok(()) => panic!("accepted a CHANGED block"),
    }
}
