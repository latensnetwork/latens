//! Crate-level tests: tokenomics + consensus rules, end-to-end shielded spends with real
//! Halo2 proofs (tree depth 8 under test), offline relay logic, BLE framing, key files.

use crate::chain::*;
use crate::genesis::{self, AllocationEntry, GenesisFile, ValidatorEntry};
use crate::keystore;
use crate::net::{decode_frame, encode_frame, Msg};
use crate::relay::*;
use crate::wallet::{Address, Keys, Wallet, MEMO_LEN};
use crate::zk::{fr_to_bytes, Fr, Note, ProofSystem};
use ed25519_dalek::SigningKey;
use std::sync::{Arc, OnceLock};

const LTNS: u64 = GRAINS_PER_LTNS;
const G0: u64 = 1_700_000_000;
const SLOT: u64 = 10;

/// Accepts every proof: lets consensus/tokenomics tests use synthetic txs.
struct AcceptAll;
impl ProofVerifier for AcceptAll {
    fn verify(&self, _: &ZKTransaction) -> bool {
        true
    }
}

fn vkey(i: u8) -> SigningKey {
    SigningKey::from_bytes(&blake3::derive_key("latens test validator", &[i]))
}

struct World {
    signers: Vec<SigningKey>,
    rewards: Vec<Keys>,
    treasury: Keys,
    founder: Keys,
    alice: Keys,
    bob: Keys,
    voucher: SigningKey,
    spec: GenesisSpec,
}

fn world() -> World {
    let signers: Vec<SigningKey> = (0..3).map(vkey).collect();
    let rewards: Vec<Keys> = (0..3).map(|i| Keys::from_seed(&format!("reward{i}"))).collect();
    let treasury = Keys::from_seed("treasury");
    let founder = Keys::from_seed("founder");
    let alice = Keys::from_seed("alice");
    let bob = Keys::from_seed("bob");
    let voucher = SigningKey::from_bytes(&blake3::derive_key("latens test voucher", &[0]));
    let spec = GenesisSpec {
        chain_id: "test".into(),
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
    World { signers, rewards, treasury, founder, alice, bob, voucher, spec }
}

fn mock_chain(w: &World) -> Blockchain {
    Blockchain::new(Arc::new(AcceptAll), w.spec.clone()).unwrap()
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

/// Build + apply a block at `ts` by whoever owns that slot.
fn step(w: &World, c: &mut Blockchain, txs: Vec<ZKTransaction>, ts: u64) -> Block {
    let s = &w.signers[c.proposer_index_at(ts)];
    let b = c.build_block(s, txs, ts).expect("build");
    c.apply_block(&b, ts).expect("apply");
    b
}

fn resign(w: &World, c: &Blockchain, b: &mut Block) {
    use ed25519_dalek::Signer;
    let s = &w.signers[c.proposer_index_at(b.header.timestamp)];
    b.header.validator_signature = s.sign(&b.header.signed_message(&c.spec().id())).to_bytes().to_vec();
}

// ---------------- tokenomics ----------------

#[test]
fn supply_constants() {
    assert_eq!(MAX_SUPPLY_GRAINS, 75_000_000 * LTNS);
    // Genesis: treasury 750,000 + swap wallet 200,000 public; founder 500,000 locked on a
    // schedule; the treasury's other 50,000 is the claim pool (treasury total 800,000).
    assert_eq!(GENESIS_CIRCULATING_GRAINS, 950_000 * LTNS);
    assert_eq!(FOUNDER_VEST_GRAINS, 500_000 * LTNS);
    assert_eq!(CLAIM_POOL_GRAINS, 50_000 * LTNS);
    assert_eq!(TREASURY_VAULT_GRAINS, 73_500_000 * LTNS);
    assert_eq!(VAULT_GRAINS, 74_050_000 * LTNS); // everything locked at genesis
    assert_eq!(FOUNDER_TRANCHE_GRAINS, 62_500 * LTNS);
    assert_eq!(
        GENESIS_CIRCULATING_GRAINS + FOUNDER_VEST_GRAINS + CLAIM_POOL_GRAINS + TREASURY_VAULT_GRAINS,
        MAX_SUPPLY_GRAINS
    );
    // Total handed out at start (founder + treasury + swap wallet) = 1,500,000.
    assert_eq!(FOUNDER_VEST_GRAINS + GENESIS_CIRCULATING_GRAINS + CLAIM_POOL_GRAINS, 1_500_000 * LTNS);
    assert_eq!(QUARTERLY_RELEASE_GRAINS, 500_000 * LTNS);
    assert_eq!(BURN_BPS, 4_300);
}

#[test]
fn release_schedule_is_quarterly_and_capped() {
    let r = |t| Tokenomics::vault_released_by(G0, t);
    assert_eq!(r(G0), 0);
    assert_eq!(r(G0 + QUARTER_SECS - 1), 0);
    assert_eq!(r(G0 + QUARTER_SECS), 500_000 * LTNS);
    assert_eq!(r(G0 + 3 * QUARTER_SECS + 5), 1_500_000 * LTNS);
    assert_eq!(r(G0 + 147 * QUARTER_SECS), TREASURY_VAULT_GRAINS);
    assert!(r(G0 + 146 * QUARTER_SECS) < TREASURY_VAULT_GRAINS);
    assert_eq!(r(G0 + 10_000 * QUARTER_SECS), TREASURY_VAULT_GRAINS);
    assert_eq!(r(u64::MAX), TREASURY_VAULT_GRAINS);
    assert_eq!(r(0), 0); // before genesis
    assert_eq!(Tokenomics::vault_release_between(G0, G0 + 5, G0 + QUARTER_SECS + 1), 500_000 * LTNS);
    assert_eq!(Tokenomics::vault_release_between(G0, G0 + QUARTER_SECS, G0 + QUARTER_SECS + 99), 0);
}

#[test]
fn founder_vesting_has_a_12_month_cliff_then_8_quarterly_tranches() {
    let v = |q: u64| Tokenomics::founder_vested_by(G0, G0 + q * QUARTER_SECS);
    assert_eq!(v(0), 0);
    for q in 0..=4 {
        assert_eq!(v(q), 0, "nothing is spendable in the first 12 months (quarter {q})");
    }
    assert_eq!(Tokenomics::founder_vested_by(G0, G0 + 5 * QUARTER_SECS - 1), 0, "one second early");
    assert_eq!(v(5), 62_500 * LTNS);
    assert_eq!(v(6), 2 * 62_500 * LTNS);
    assert_eq!(v(11), 7 * 62_500 * LTNS);
    assert_eq!(v(12), FOUNDER_VEST_GRAINS, "fully vested at month 36");
    assert_eq!(v(13), FOUNDER_VEST_GRAINS);
    assert_eq!(v(10_000), FOUNDER_VEST_GRAINS);
    assert_eq!(Tokenomics::founder_vested_by(G0, u64::MAX), FOUNDER_VEST_GRAINS);
    assert_eq!(Tokenomics::founder_vested_by(G0, 0), 0);
    // The schedule never goes backwards, and the pieces add up to the whole 500,000.
    let mut last = 0;
    let mut sum = 0;
    for q in 0..40 {
        let a = Tokenomics::founder_vest_between(G0, G0 + q * QUARTER_SECS, G0 + (q + 1) * QUARTER_SECS);
        sum += a;
        assert!(v(q + 1) >= last);
        last = v(q + 1);
    }
    assert_eq!(sum, FOUNDER_VEST_GRAINS);
}

#[test]
fn founder_tranches_are_minted_to_the_founder_only_when_due() {
    let w = world();
    let mut c = mock_chain(&w);
    let b = step(&w, &mut c, vec![], G0 + 4 * QUARTER_SECS + 10);
    assert!(b.mints.iter().all(|m| m.kind != MintKind::FounderVest), "still inside the cliff");
    let mut f = Wallet::new(w.founder.clone());
    f.sync(&c);
    assert_eq!(f.balance(), 0);
    let b = step(&w, &mut c, vec![], G0 + 5 * QUARTER_SECS);
    let m = b.mints.iter().find(|m| m.kind == MintKind::FounderVest).expect("first tranche");
    assert_eq!(m.value, 62_500 * LTNS);
    assert_eq!(m.owner, fr_to_bytes(&w.founder.address().owner));
    f.sync(&c);
    assert_eq!(f.balance(), (62_500 * LTNS) as u128);
    // A block that claims an early tranche is rejected.
    let ts = G0 + 6 * QUARTER_SECS - 5;
    let mut bad = c.build_block(&w.signers[c.proposer_index_at(ts)], vec![], ts).unwrap();
    bad.mints.push(MintOutput { kind: MintKind::FounderVest, value: 62_500 * LTNS, owner: fr_to_bytes(&w.founder.address().owner) });
    assert!(c.apply_block(&bad, ts).is_err());
    // Everything out by month 36 and the supply invariant still holds.
    step(&w, &mut c, vec![], G0 + 13 * QUARTER_SECS);
    f.sync(&c);
    assert_eq!(f.balance(), FOUNDER_VEST_GRAINS as u128);
    assert!(c.supply().is_consistent());
}

#[test]
fn burn_is_43_percent_and_never_overflows() {
    // (proposer_reward, burned): 57% / 43%
    assert_eq!(Tokenomics::split_fee(1000), (570, 430));
    assert_eq!(Tokenomics::split_fee(10_000), (5_700, 4_300));
    assert_eq!(Tokenomics::split_fee(20 * LTNS), (11_400_000_000, 8_600_000_000)); // 11.4 / 8.6 LTNS
    assert_eq!(Tokenomics::split_fee(3), (2, 1)); // 1.29 burned rounds down to 1
    assert_eq!(Tokenomics::split_fee(2), (2, 0)); // 0.86 burned rounds down to 0
    assert_eq!(Tokenomics::split_fee(0), (0, 0));
    for fee in [1u64, 7, 99, 12_345_679, 1_000_003, u64::MAX / 3] {
        let (r, b) = Tokenomics::split_fee(fee);
        assert_eq!(r + b, fee, "conserves every grain");
        assert!(b as u128 * 10_000 <= fee as u128 * 4_300, "never burns more than 43%");
        assert!((b as u128 + 1) * 10_000 > fee as u128 * 4_300, "burns floor(43%)");
    }
    let (r, b) = Tokenomics::split_fee(u64::MAX);
    assert_eq!(r as u128 + b as u128, u64::MAX as u128);
}

#[test]
fn ltns_amount_parsing() {
    assert_eq!(parse_ltns("1"), Some(LTNS));
    assert_eq!(parse_ltns("0.5"), Some(LTNS / 2));
    assert_eq!(parse_ltns("0.000000001"), Some(1));
    assert_eq!(parse_ltns("0.0000000001"), None);
    assert_eq!(parse_ltns("1e5"), None);
    assert_eq!(parse_ltns(""), None);
    assert_eq!(parse_ltns("99999999999999999999"), None);
    assert_eq!(fmt_ltns(3_499_993_750_000_000), "3499993.75");
}

// ---------------- genesis ----------------

#[test]
fn genesis_must_allocate_exactly_950k() {
    let w = world();
    let mut s = w.spec.clone();
    s.allocations[0].1 += 1;
    assert!(matches!(Blockchain::new(Arc::new(AcceptAll), s).err(), Some(GenesisError::WrongGenesisSupply { .. })));
    let mut s = w.spec.clone();
    s.allocations.push((w.bob.address().owner, 0));
    assert_eq!(Blockchain::new(Arc::new(AcceptAll), s).err(), Some(GenesisError::ZeroAllocation));
    let mut s = w.spec.clone();
    s.validators.clear();
    assert_eq!(Blockchain::new(Arc::new(AcceptAll), s).err(), Some(GenesisError::NoValidators));
    let mut s = w.spec.clone();
    s.validators.push(s.validators[0].clone());
    assert_eq!(Blockchain::new(Arc::new(AcceptAll), s).err(), Some(GenesisError::DuplicateValidator));
    let c = mock_chain(&w);
    let s = c.supply();
    assert_eq!((s.circulating, s.vault_locked, s.total_burned), (GENESIS_CIRCULATING_GRAINS, VAULT_GRAINS, 0));
    assert!(s.is_consistent());
}

#[test]
fn genesis_file_round_trip() {
    let w = world();
    let g = GenesisFile {
        chain_id: "test".into(),
        genesis_time: G0,
        slot_secs: SLOT,
        validators: w
            .signers
            .iter()
            .zip(&w.rewards)
            .map(|(s, r)| ValidatorEntry {
                public_key: hex::encode(s.verifying_key().as_bytes()),
                reward_address: r.address().to_hex(),
            })
            .collect(),
        treasury_address: w.treasury.address().to_hex(),
        founder_address: w.founder.address().to_hex(),
        voucher_public_key: hex::encode(w.voucher.verifying_key().as_bytes()),
        allocations: vec![
            AllocationEntry { address: w.treasury.address().to_hex(), amount_ltns: "949000".into() },
            AllocationEntry { address: w.alice.address().to_hex(), amount_ltns: "600".into() },
            AllocationEntry { address: w.bob.address().to_hex(), amount_ltns: "400".into() },
        ],
    };
    let dir = std::env::temp_dir().join(format!("latens-genesis-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("genesis.json");
    g.save(&path).unwrap();
    let spec = GenesisFile::load(&path).unwrap().to_spec().unwrap();
    assert_eq!(spec.id(), w.spec.id(), "file and in-memory genesis must be identical");
    std::fs::write(&path, "{\"chain_id\":\"x\",\"evil\":1}").unwrap();
    assert!(GenesisFile::load(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protected_key_file_opens_only_with_its_passphrase() {
    let dir = std::env::temp_dir().join(format!("latens-protected-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("p.wallet");
    let k = Keys::from_seed("protected");
    genesis::write_secret_file(&p, &k.to_bytes()).unwrap();
    keystore::protect_file(&p, "a long test passphrase").unwrap();
    assert!(keystore::plain_leftover(&p).is_none(), "no plain copy is kept");
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(keystore::is_encrypted(&text));
    assert!(!text.contains(&hex::encode(k.to_bytes())), "the key must not appear in the protected file");
    keystore::set_passphrase("a long test passphrase");
    let back = genesis::load_wallet_keys(&p).unwrap();
    assert_eq!(back.address().to_hex(), k.address().to_hex());
    keystore::set_passphrase("not the passphrase");
    assert!(genesis::load_wallet_keys(&p).is_err(), "wrong passphrase must fail");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn key_files_are_private_and_not_overwritten() {
    let dir = std::env::temp_dir().join(format!("latens-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("a.wallet");
    let k = Keys::from_seed("x");
    genesis::write_secret_file(&p, &k.to_bytes()).unwrap();
    assert!(genesis::write_secret_file(&p, &[0; 64]).is_err(), "must not overwrite");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let back = genesis::load_wallet_keys(&p).unwrap();
    assert_eq!(back.address().to_hex(), k.address().to_hex());
    assert_eq!(Address::from_hex(&k.address().to_hex()).unwrap().owner, k.address().owner);
    assert!(Address::from_hex(&"ff".repeat(64)).is_none(), "non-canonical owner rejected");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------- consensus ----------------

#[test]
fn fees_are_burned_and_rewarded_with_exact_accounting() {
    let w = world();
    let mut c = mock_chain(&w);
    let ts = G0 + SLOT;
    let txs = vec![fake_tx(&c, 1, 1000 * LTNS), fake_tx(&c, 2, 200 * LTNS)];
    let b = step(&w, &mut c, txs, ts);
    assert_eq!(b.header.fees, 1200 * LTNS);
    assert_eq!(b.header.burned, 516 * LTNS); // 43% of 1200
    assert_eq!(b.mints.len(), 1);
    assert_eq!(b.mints[0].kind, MintKind::FeeReward);
    assert_eq!(b.mints[0].value, 684 * LTNS); // 57% of 1200
    let proposer = c.proposer_index_at(ts);
    assert_eq!(b.mints[0].owner, fr_to_bytes(&w.rewards[proposer].address().owner));
    let s = c.supply();
    assert_eq!(s.circulating, GENESIS_CIRCULATING_GRAINS - 516 * LTNS);
    assert!(s.is_consistent());
    // The reward note is visible to the validator's wallet.
    let mut vw = Wallet::new(w.rewards[proposer].clone());
    vw.sync(&c);
    assert_eq!(vw.balance(), 684 * LTNS as u128);
}

#[test]
fn vault_releases_each_quarter_with_catch_up_and_never_past_cap() {
    let w = world();
    let mut c = mock_chain(&w);
    let b = step(&w, &mut c, vec![], G0 + SLOT);
    assert_eq!(b.header.vault_released, 0);
    let b = step(&w, &mut c, vec![], G0 + QUARTER_SECS);
    assert_eq!(b.header.vault_released, 500_000 * LTNS);
    assert_eq!(b.mints[0].kind, MintKind::VaultRelease);
    assert_eq!(b.mints[0].owner, fr_to_bytes(&w.treasury.address().owner));
    let b = step(&w, &mut c, vec![], G0 + QUARTER_SECS + SLOT);
    assert_eq!(b.header.vault_released, 0, "only once per quarter");
    // Chain halted for two quarters: the next block catches up.
    let b = step(&w, &mut c, vec![], G0 + 3 * QUARTER_SECS + 1);
    assert_eq!(b.header.vault_released, 1_000_000 * LTNS);
    // Far future: whole vault out, then nothing more, ever.
    let b = step(&w, &mut c, vec![], G0 + 500 * QUARTER_SECS);
    // Treasury vault + founder are fully out; the 50,000 claim pool stays locked until claimed.
    assert_eq!(b.header.total_released, VAULT_GRAINS - CLAIM_POOL_GRAINS);
    let txs = vec![fake_tx(&c, 9, 4 * LTNS)];
    let b = step(&w, &mut c, txs, G0 + 501 * QUARTER_SECS);
    assert_eq!(b.header.vault_released, 0);
    let s = c.supply();
    assert_eq!(s.vault_locked, CLAIM_POOL_GRAINS);
    assert_eq!(s.circulating, MAX_SUPPLY_GRAINS - CLAIM_POOL_GRAINS - 4 * LTNS * 43 / 100); // 43% of the 4 LTNS fee burned
    assert!(s.circulating + s.total_burned <= MAX_SUPPLY_GRAINS);
    assert!(s.is_consistent());
    let mut t = Wallet::new(w.treasury.clone());
    t.sync(&c);
    assert_eq!(t.balance(), (949_000 * LTNS + TREASURY_VAULT_GRAINS) as u128);
}

#[test]
fn consensus_rejects_supply_tampering() {
    let w = world();
    let mut c = mock_chain(&w);
    step(&w, &mut c, vec![], G0 + SLOT);
    let ts = G0 + QUARTER_SECS;
    let good = c.build_block(&w.signers[c.proposer_index_at(ts)], vec![fake_tx(&c, 1, 100 * LTNS)], ts).unwrap();

    let try_it = |c: &mut Blockchain, f: &dyn Fn(&mut Block)| {
        let mut b = good.clone();
        f(&mut b);
        resign(&w, c, &mut b); // even a validly-signed block must be rejected
        c.apply_block(&b, ts).err()
    };
    assert_eq!(try_it(&mut c, &|b| b.mints[0].value += 1), Some(BlockError::BadMints));
    assert_eq!(try_it(&mut c, &|b| { b.mints.pop(); }), Some(BlockError::BadMints));
    assert_eq!(try_it(&mut c, &|b| b.mints.push(b.mints[0].clone())), Some(BlockError::BadMints));
    assert_eq!(
        try_it(&mut c, &|b| b.mints[0].owner = fr_to_bytes(&w.alice.address().owner)),
        Some(BlockError::BadMints)
    );
    assert_eq!(try_it(&mut c, &|b| b.header.vault_released = 0), Some(BlockError::BadSupplyAccounting));
    assert_eq!(try_it(&mut c, &|b| b.header.total_burned = 0), Some(BlockError::BadSupplyAccounting));
    assert_eq!(try_it(&mut c, &|b| b.header.fees += 1), Some(BlockError::BadSupplyAccounting));
    assert_eq!(try_it(&mut c, &|b| b.header.mint_root = [0; 32]), Some(BlockError::BadSupplyAccounting));
    assert_eq!(c.apply_block(&good, ts), Ok(()));
}

#[test]
fn slot_schedule_keeps_chain_alive_and_rejects_bad_blocks() {
    let w = world();
    let mut c = mock_chain(&w);
    // v0.5 bug: a lone validator could never extend the chain. Now validator k just
    // waits for its own slot.
    for k in 0..3usize {
        let ts = (1..100).map(|i| G0 + i * SLOT).find(|t| c.slot_is_open(*t) && c.proposer_index_at(*t) == k).unwrap();
        let b = c.build_block(&w.signers[k], vec![], ts).unwrap();
        c.apply_block(&b, ts).unwrap();
    }
    let ts = c.tip().header.timestamp + SLOT;
    let wrong = &w.signers[(c.proposer_index_at(ts) + 1) % 3];
    assert_eq!(c.build_block(wrong, vec![], ts).err(), Some(BlockError::NotScheduledProposer));
    // Wrong proposer forging the signature slot -> BadSignature.
    let mut b = c.build_block(&w.signers[c.proposer_index_at(ts)], vec![], ts).unwrap();
    b.header.validator_signature[5] ^= 1;
    assert_eq!(c.apply_block(&b, ts), Err(BlockError::BadSignature));
    // Two blocks in one slot.
    let b = c.build_block(&w.signers[c.proposer_index_at(ts)], vec![], ts).unwrap();
    c.apply_block(&b, ts).unwrap();
    let mut b2 = c.build_block(&w.signers[c.proposer_index_at(ts + 20)], vec![], ts + 20).unwrap();
    b2.header.timestamp = ts + 1;
    resign(&w, &c, &mut b2);
    assert_eq!(c.apply_block(&b2, ts + 1), Err(BlockError::SlotAlreadyUsed));
    // Too far in the future.
    let far = ts + 1000;
    let b3 = c.build_block(&w.signers[c.proposer_index_at(far)], vec![], far).unwrap();
    assert_eq!(c.apply_block(&b3, ts + 30), Err(BlockError::BadTimestamp));
}

#[test]
fn many_blocks_keep_the_public_supply_invariant() {
    let w = world();
    let mut c = mock_chain(&w);
    let mut ts = G0;
    let mut burned = 0u64;
    for i in 1..=40u64 {
        ts += QUARTER_SECS / 7;
        let fee = i * 12_345_679;
        burned += Tokenomics::split_fee(fee).1;
        let txs = vec![fake_tx(&c, i, fee)];
        step(&w, &mut c, txs, ts);
        let s = c.supply();
        assert!(s.is_consistent());
        assert_eq!(s.total_burned, burned);
        assert_eq!(
            s.total_released,
            Tokenomics::vault_released_by(G0, ts) + Tokenomics::founder_vested_by(G0, ts)
        );
        // Header totals alone are enough to audit supply.
        let h = &c.tip().header;
        assert_eq!(GENESIS_CIRCULATING_GRAINS + h.total_released - h.total_burned, s.circulating);
    }
}

#[test]
fn mint_rho_is_disjoint_from_output_rho() {
    use crate::zk::{derive_rho, hash2, mint_rho};
    // The griefing construction: a dummy input with nk = MINT_TAG, rho = height makes
    // nf0 equal mint_rho's inner hash. Its outputs must still not collide.
    let h = 7u64;
    let nf0 = hash2(Fr::from(3u64), Fr::from(h));
    for j in 0..2 {
        for i in 0..4 {
            assert_ne!(derive_rho(nf0, j), mint_rho(h, i));
        }
    }
    assert_ne!(mint_rho(1, 0), mint_rho(0, 1));
}

// ---------------- end to end with real Halo2 proofs ----------------

fn real_ps() -> Arc<ProofSystem> {
    static PS: OnceLock<Arc<ProofSystem>> = OnceLock::new();
    PS.get_or_init(|| Arc::new(ProofSystem::new().expect("halo2 keygen"))).clone()
}

#[test]
fn e2e_shielded_spend_and_spending_minted_notes() {
    let ps = real_ps();
    let w = world();
    let mut c = Blockchain::new(ps.clone(), w.spec.clone()).unwrap();
    let mut rng = crate::net::os_rng();
    let mut alice = Wallet::new(w.alice.clone());
    let mut bob = Wallet::new(w.bob.clone());
    alice.sync(&c);
    assert_eq!(alice.balance(), 600 * LTNS as u128);

    let tx = alice.send(&ps, &c.state.tree, &bob.address(), 100 * LTNS, LTNS, &mut rng).unwrap();
    let mut tampered = tx.clone();
    tampered.priority_fee = 0;
    assert_eq!(c.state.validate_tx(&tampered), Err(TxError::InvalidProof));
    let ts1 = G0 + QUARTER_SECS; // also a vault release
    let b = step(&w, &mut c, vec![tx], ts1);
    assert_eq!(b.mints.len(), 2);
    alice.sync(&c);
    bob.sync(&c);
    assert_eq!(alice.balance(), 499 * LTNS as u128);
    assert_eq!(bob.balance(), 500 * LTNS as u128);

    // The proposer spends its (public) fee-reward note with a real proof.
    let p = c.proposer_index_at(ts1);
    let mut vw = Wallet::new(w.rewards[p].clone());
    vw.sync(&c);
    assert_eq!(vw.balance(), (LTNS * 57 / 100) as u128, "57% of the 1 LTNS fee");
    let tx_r = vw.send(&ps, &c.state.tree, &bob.address(), LTNS / 2, LTNS / 20, &mut rng).unwrap();
    // The treasury spends its vault-release note.
    let mut tw = Wallet::new(w.treasury.clone());
    tw.sync(&c);
    assert_eq!(tw.balance(), (949_000 * LTNS + 500_000 * LTNS) as u128);
    let tx_t = tw.send(&ps, &c.state.tree, &w.alice.address(), 1_000 * LTNS, LTNS, &mut rng).unwrap();
    step(&w, &mut c, vec![tx_r, tx_t], ts1 + SLOT);
    bob.sync(&c);
    alice.sync(&c);
    assert_eq!(bob.balance(), (500 * LTNS + LTNS / 2) as u128);
    assert_eq!(alice.balance(), 1_499 * LTNS as u128);
    assert!(c.supply().is_consistent());
}

#[test]
fn pending_offline_sends_are_excluded_from_balance() {
    let ps = real_ps();
    let w = world();
    let c = Blockchain::new(ps.clone(), w.spec.clone()).unwrap();
    let mut alice = Wallet::new(w.alice.clone());
    alice.sync(&c);
    let tx = alice.send(&ps, &c.state.tree, &w.bob.address(), LTNS, LTNS / 1000, &mut crate::net::os_rng()).unwrap();
    alice.set_pending(tx.nullifiers.iter().copied().collect());
    assert_eq!(alice.balance(), 0, "the only note is pending in an unmined tx");
}

#[test]
fn move_all_sends_every_note_to_a_phrase_wallet() {
    let ps = real_ps();
    let w = world();
    let mut c = Blockchain::new(ps.clone(), w.spec.clone()).unwrap();
    let mut rng = crate::net::os_rng();
    // An 'old' wallet with three notes (one tx can spend at most two, so moving them needs two txs).
    let old_keys = crate::wallet::Keys::from_seed("move-all old wallet");
    let mut alice = Wallet::new(w.alice.clone());
    alice.sync(&c);
    let tx1 = alice.send(&ps, &c.state.tree, &old_keys.address(), 10 * LTNS, LTNS / 1000, &mut rng).unwrap();
    step(&w, &mut c, vec![tx1], G0 + SLOT);
    for (i, amt) in [20 * LTNS, 30 * LTNS].into_iter().enumerate() {
        alice.sync(&c);
        let tx = alice.send(&ps, &c.state.tree, &old_keys.address(), amt, LTNS / 1000, &mut rng).unwrap();
        step(&w, &mut c, vec![tx], G0 + SLOT * (2 + i as u64));
    }
    let mut bob = Wallet::new(old_keys.clone());
    bob.sync(&c);
    assert_eq!(bob.balance(), 60 * LTNS as u128);
    let new_keys = crate::phrase::keys_from_entropy(&[9u8; 32]);
    let fee = crate::net::MIN_RELAY_FEE;
    let txs = bob.move_all(&ps, &c.state.tree, &new_keys.address(), fee, &mut rng).unwrap();
    assert_eq!(txs.len(), 2, "3 notes -> 2 transactions");
    step(&w, &mut c, txs.iter().map(|t| t.0.clone()).collect(), G0 + SLOT * 5);
    bob.sync(&c);
    let mut fresh = Wallet::new(new_keys);
    fresh.sync(&c);
    assert_eq!(bob.balance(), 0, "old wallet is empty");
    assert_eq!(fresh.balance(), 60 * LTNS as u128 - 2 * fee as u128, "everything arrived, minus one fee per tx");
    // and the phrase wallet can spend what it received
    let back = fresh.send(&ps, &c.state.tree, &w.alice.address(), LTNS, fee, &mut rng).unwrap();
    step(&w, &mut c, vec![back], G0 + SLOT * 6);
    assert!(c.supply().is_consistent());
}

// ---------------- offline relay ----------------

fn relay_tx(seed: u64) -> ZKTransaction {
    let w = world();
    fake_tx(&mock_chain(&w), seed, 5_000)
}

#[test]
fn relay_store_dedups_limits_hops_and_expires() {
    let mut s = RelayStore::new();
    let t = relay_tx(1);
    assert_eq!(s.insert(t.clone(), 0, 100), RelayInsert::Stored);
    assert_eq!(s.insert(t.clone(), 1, 101), RelayInsert::Duplicate);
    assert_eq!(s.insert(relay_tx(2), MAX_RELAY_HOPS + 1, 100), RelayInsert::TooManyHops);
    let mut big = relay_tx(3);
    big.serialized_proof = vec![0; RELAY_MAX_TX_BYTES];
    assert_eq!(s.insert(big, 0, 100), RelayInsert::TooLarge);
    // Hop count goes up by one when forwarded; entries at the limit aren't forwarded.
    assert_eq!(s.insert(relay_tx(4), MAX_RELAY_HOPS, 100), RelayInsert::Stored);
    let out = s.for_broadcast();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].1, 1);
    s.expire(100 + RELAY_TTL_SECS + 1);
    assert!(s.is_empty());
    // Still deduped after it left the store (stops ping-pong between devices).
    assert_eq!(s.insert(t, 0, 200), RelayInsert::Duplicate);
}

#[test]
fn relay_store_is_bounded_and_drains_for_submission() {
    let mut s = RelayStore::new();
    for i in 0..(RELAY_MAX_ENTRIES as u64 + 50) {
        assert_eq!(s.insert(relay_tx(i + 10), 0, 1), RelayInsert::Stored);
    }
    assert_eq!(s.len(), RELAY_MAX_ENTRIES);
    assert!(s.bytes() <= RELAY_MAX_BYTES);
    let drained = s.drain();
    assert_eq!(drained.len(), RELAY_MAX_ENTRIES);
    assert_eq!(drained[0].id(), relay_tx(60).id(), "oldest entries evicted first");
    assert!(s.is_empty() && s.bytes() == 0);
}

#[test]
fn connectivity_detects_offline_and_recovers() {
    let mut c = Connectivity::new(60, 1000);
    assert!(!c.is_offline(1000, true));
    assert!(c.is_offline(1000, false), "no peers = offline");
    c.record_failure();
    assert!(!c.is_offline(1059, true), "not yet: grace period");
    assert!(c.is_offline(1060, true));
    c.record_success(1061);
    assert!(!c.is_offline(5000, true), "no failures since the last success");
    c.record_failure();
    assert!(!c.is_offline(1100, true));
    assert!(c.is_offline(1121, true));
}

#[test]
fn ble_chunks_round_trip_through_padded_frames() {
    let tx = relay_tx(77);
    // Another test may switch the padding to the hybrid size (once) while this runs: retry.
    let (mut frame, mut cover) = (Vec::new(), Vec::new());
    for _ in 0..3 {
        frame = encode_frame(&Msg::Relay { tx: tx.clone(), hops: 2 }).unwrap();
        cover = encode_frame(&Msg::Cover(vec![0u8; 400])).unwrap();
        if frame.len() == cover.len() {
            break;
        }
    }
    assert!(
        frame.len() == 4 + crate::net::TX_FRAME_BYTES || frame.len() == 4 + crate::net::TX_FRAME_BYTES_HYBRID,
        "tx frames use the same fixed size as Tor"
    );
    let chunks = chunk_frame(&frame, 0xdead_beef).unwrap();
    assert_eq!(chunks.len(), (frame.len() + BLE_PAYLOAD - 1) / BLE_PAYLOAD);
    assert_eq!(chunk_frame(&cover, 1).unwrap().len(), chunks.len(), "cover looks the same on the air");

    let mut r = Reassembler::new();
    // Out of order, with duplicates and junk mixed in.
    assert!(r.push(&[1, 2, 3], 0).is_none());
    // Every chunk but one, in reverse order, with one early duplicate. Halo2 txs are ~35
    // chunks, so this scales with the chunk count instead of assuming 6.
    let n = chunks.len();
    let mut order: Vec<usize> = (0..n).rev().collect();
    order.insert(3, order[0]);
    let (last, rest) = order.split_last().unwrap();
    for &i in rest {
        assert!(r.push(&chunks[i], 0).is_none());
    }
    let got = r.push(&chunks[*last], 0).expect("complete");
    match decode_frame(&got).unwrap().0 {
        Msg::Relay { tx: t, hops } => {
            assert_eq!(hops, 2);
            assert_eq!(t.id(), tx.id());
        }
        _ => panic!("wrong message"),
    }
}

#[test]
fn ble_reassembler_rejects_bad_input() {
    let mut r = Reassembler::new();
    let mut c = [0u8; BLE_CHUNK];
    c[5] = 0; // count 0
    assert!(r.push(&c, 0).is_none());
    c[4] = 9;
    c[5] = 3; // seq >= count
    assert!(r.push(&c, 0).is_none());
    c[5] = 255; // too many chunks
    c[4] = 0;
    assert!(r.push(&c, 0).is_none());
    assert!(chunk_frame(&vec![0u8; MAX_BLE_FRAME + 1], 1).is_none(), "big frames stay off BLE");
    // Partials are bounded and time out.
    for id in 0..1000u32 {
        let mut c = [0u8; BLE_CHUNK];
        c[..4].copy_from_slice(&id.to_le_bytes());
        c[5] = 2;
        r.push(&c, 0);
    }
    // A complete single-chunk frame of garbage decodes as an error, not a panic.
    let mut one = [0u8; BLE_CHUNK];
    one[5] = 1;
    one[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    let f = r.push(&one, 100).unwrap();
    assert!(decode_frame(&f).is_err());
}

#[test]
fn genesis_notes_are_public_and_recomputable() {
    let w = world();
    let c = mock_chain(&w);
    for (i, (owner, v)) in w.spec.allocations.iter().enumerate() {
        assert_eq!(c.genesis_notes[i].commitment(), Note::mint(*v, *owner, 0, i as u64).commitment());
    }
}

// ---------------- fork protection (v0.9.2) ----------------

/// Build + apply an empty block in the first open slot at or after `ts`; returns it.
fn step_at(w: &World, c: &mut Blockchain, ts: u64) -> Block {
    let mut t = ts;
    while !c.slot_is_open(t) {
        t += SLOT;
    }
    step(w, c, vec![], t)
}

/// Two chains sharing `prefix` blocks; returns (a, b, shared blocks).
fn forked_pair(w: &World, prefix: usize) -> (Blockchain, Blockchain, Vec<Block>) {
    let mut a = mock_chain(w);
    let mut b = mock_chain(w);
    let mut shared = Vec::new();
    for i in 1..=prefix as u64 {
        let blk = step(w, &mut a, vec![], G0 + i * SLOT);
        b.apply_block(&blk, G0 + i * SLOT).unwrap();
        shared.push(blk);
    }
    (a, b, shared)
}

fn far_future() -> u64 {
    G0 + 10_000_000
}

#[test]
fn reorg_adopts_strictly_longer_branch_and_returns_orphans() {
    let w = world();
    let (mut a, mut b, _) = forked_pair(&w, 5);
    let base = a.tip().header.timestamp;
    // A: one block in slot +1. B: two blocks in slots +2 and +3 (different slots, so no equivocation).
    let a1 = step_at(&w, &mut a, base + SLOT);
    let b1 = step_at(&w, &mut b, base + 2 * SLOT);
    let b2 = step_at(&w, &mut b, base + 3 * SLOT);
    // Equal length is NOT enough: first-seen wins ties.
    assert_eq!(a.reorg(5, &[b1.clone()], far_future()).err(), Some(ReorgError::NotLonger));
    let orphaned = a.reorg(5, &[b1.clone(), b2.clone()], far_future()).unwrap();
    assert_eq!(orphaned.len(), 1);
    assert_eq!(orphaned[0].header.block_hash(), a1.header.block_hash());
    assert_eq!(a.tip_hash(), b.tip_hash());
    assert_eq!(a.state.state_root(), b.state.state_root());
    assert!(a.supply().is_consistent());
    // And A can keep extending on the new branch.
    let next = step_at(&w, &mut a, b2.header.timestamp + SLOT);
    b.apply_block(&next, far_future()).unwrap();
}

#[test]
fn equal_length_forks_converge_on_the_earlier_slot() {
    // Lockstep forks (each validator extends its own branch because blocks cross Tor slower
    // than a slot): every node must pick the SAME branch, or they never merge.
    let w = world();
    let (mut a, mut b, _) = forked_pair(&w, 5);
    let base = a.tip().header.timestamp;
    let a1 = step_at(&w, &mut a, base + SLOT); // earlier slot
    let b1 = step_at(&w, &mut b, base + 2 * SLOT);
    assert!(b.wins_tie(&a1.header) && !a.wins_tie(&b1.header));
    // A keeps its tip; B switches to A's. Both end on a1.
    assert_eq!(a.reorg(5, &[b1.clone()], far_future()).err(), Some(ReorgError::NotLonger));
    let orphaned = b.reorg(5, &[a1.clone()], far_future()).unwrap();
    assert_eq!(orphaned[0].header.block_hash(), b1.header.block_hash());
    assert_eq!(a.tip_hash(), b.tip_hash());
    assert_eq!(a.state.state_root(), b.state.state_root());
    // Shorter never wins, whatever its slot.
    assert!(!a.wins_tie(&a.blocks[3].header));
}

#[test]
fn failed_reorg_leaves_the_chain_untouched() {
    let w = world();
    let (mut a, b, _) = forked_pair(&w, 20); // crosses a snapshot boundary (16)
    let base = a.tip().header.timestamp;
    step_at(&w, &mut a, base + SLOT);
    let before = (a.tip_hash(), a.state.state_root(), a.blocks.len(), a.total_released, a.total_burned);
    // Fork at 18 (below the tip, above the 16-snapshot): replays 17..18 then the branch.
    let mut b_fork = mock_chain(&w);
    for blk in &b.blocks[1..=18] {
        b_fork.apply_block(blk, far_future()).unwrap();
    }
    let x1 = step_at(&w, &mut b_fork, b.blocks[18].header.timestamp + 5 * SLOT);
    let x2 = step_at(&w, &mut b_fork, x1.header.timestamp + SLOT);
    let mut x3 = step_at(&w, &mut b_fork, x2.header.timestamp + SLOT);
    let mut x4 = step_at(&w, &mut b_fork, x3.header.timestamp + SLOT);
    let (x3_good, x4_good) = (x3.clone(), x4.clone());
    // Corrupt the last block (keeps links intact, fails full validation).
    x4.header.fees += 1;
    resign(&w, &b_fork, &mut x4);
    let err = a.reorg(18, &[x1.clone(), x2.clone(), x3.clone(), x4], far_future()).unwrap_err();
    assert!(matches!(err, ReorgError::InvalidBlock { .. }), "{err:?}");
    assert_eq!(before, (a.tip_hash(), a.state.state_root(), a.blocks.len(), a.total_released, a.total_burned));
    // Broken parent links are refused before any expensive validation.
    x3.header.parent_hash = [9; 32];
    assert_eq!(
        a.reorg(18, &[x1.clone(), x2.clone(), x3, x4_good.clone()], far_future()).err(),
        Some(ReorgError::BrokenBranch)
    );
    // A valid, longer branch from 18 succeeds (rewinds to the height-16 snapshot, replays
    // 17..18, applies the branch) and ends in exactly b_fork's state.
    let orphaned = a.reorg(18, &[x1, x2, x3_good, x4_good], far_future()).unwrap();
    assert_eq!(orphaned.len(), 3, "our 19, 20, 21");
    assert_eq!(a.tip_hash(), b_fork.tip_hash());
    assert_eq!(a.state.state_root(), b_fork.state.state_root());
}

#[test]
fn unsigned_junk_branch_is_refused_before_any_finality_work() {
    // Regression for FUZZ2 F1: an unsigned branch forking below our finalized height must be
    // refused by the cheap signature gate, before `finalized_height()` (up to 1,024 signature
    // checks under the chain lock) is computed. Seeing BadSignature, not BeyondFinality,
    // proves the order.
    let w = world();
    let mut a = mock_chain(&w);
    let mut ts = G0;
    for _ in 0..(FINALITY_DEPTH + 10) {
        ts = step_at(&w, &mut a, ts + SLOT).header.timestamp;
    }
    let fork = 3u64;
    assert!(fork < a.finalized_height());
    let mut prev = a.hash_at(fork).unwrap();
    let mut branch = Vec::new();
    for h in (fork + 1)..=(a.tip_height() + 1) {
        let mut b = a.blocks[1].clone();
        b.header.block_number = h;
        b.header.parent_hash = prev;
        b.header.validator_signature = vec![7u8; 64];
        prev = b.header.block_hash();
        branch.push(b);
    }
    let before = (a.tip_hash(), a.state.state_root(), a.blocks.len());
    let err = a.reorg(fork, &branch, far_future()).unwrap_err();
    assert_eq!(err, ReorgError::InvalidBlock { height: fork + 1, err: BlockError::BadSignature });
    assert_eq!(before, (a.tip_hash(), a.state.state_root(), a.blocks.len()));
}

#[test]
fn plain_extension_reorg_is_all_or_nothing() {
    // Regression for FUZZ2 F2: a "reorg" that only extends our tip must leave the chain
    // unchanged when a later block of the branch is invalid.
    let w = world();
    let mut a = mock_chain(&w);
    let mut ts0 = G0;
    for _ in 0..5 {
        ts0 = step_at(&w, &mut a, ts0 + SLOT).header.timestamp;
    }
    let mut b = mock_chain(&w);
    for blk in &a.blocks[1..] {
        b.apply_block(blk, far_future()).unwrap();
    }
    let ts = a.tip().header.timestamp;
    let x1 = step_at(&w, &mut b, ts + SLOT);
    let mut x2 = step_at(&w, &mut b, x1.header.timestamp + SLOT);
    x2.header.fees += 1;
    resign(&w, &b, &mut x2);
    let before = (a.tip_hash(), a.state.state_root(), a.blocks.len(), a.total_released, a.total_burned);
    let tip = a.tip_height();
    assert!(matches!(a.reorg(tip, &[x1, x2], far_future()), Err(ReorgError::InvalidBlock { .. })));
    assert_eq!(before, (a.tip_hash(), a.state.state_root(), a.blocks.len(), a.total_released, a.total_burned));
}

#[test]
fn finality_depth_and_checkpoints_block_deep_forks() {
    let w = world();
    let (mut a, mut b, shared) = forked_pair(&w, 3);
    // A grows far past the finality depth.
    let mut ts = a.tip().header.timestamp;
    for _ in 0..(FINALITY_DEPTH + 10) {
        ts = step_at(&w, &mut a, ts + SLOT).header.timestamp;
    }
    // B forks at 3 and is MUCH longer, but the fork point is below a's finalized height.
    let mut tsb = b.tip().header.timestamp + 1;
    let mut branch = Vec::new();
    for _ in 0..(FINALITY_DEPTH * 2 + 20) {
        let blk = step_at(&w, &mut b, tsb + SLOT);
        tsb = blk.header.timestamp;
        branch.push(blk);
    }
    assert!(a.finalized_height() > 3);
    assert!(matches!(a.reorg(3, &branch, far_future()), Err(ReorgError::BeyondFinality { .. })));

    // Checkpoints: a fresh node pinned to A's block 5 refuses B's branch at height 5.
    let mut fresh = mock_chain(&w);
    fresh.add_checkpoint(5, a.hash_at(5).unwrap()).unwrap();
    for blk in &shared {
        fresh.apply_block(blk, far_future()).unwrap();
    }
    fresh.apply_block(&branch[0], far_future()).unwrap(); // height 4: not pinned
    assert_eq!(fresh.apply_block(&branch[1], far_future()), Err(BlockError::CheckpointMismatch));
    assert_eq!(fresh.finalized_height(), 0, "checkpoint above tip doesn't finalize yet");
    // A checkpoint that contradicts what we already hold is refused.
    assert_eq!(a.add_checkpoint(5, [1; 32]), Err(BlockError::CheckpointMismatch));
    assert!(a.add_checkpoint(5, a.hash_at(5).unwrap()).is_ok());
}

#[test]
fn equivocation_is_detected_with_valid_signatures_only() {
    let w = world();
    let (mut a, mut b, _) = forked_pair(&w, 4);
    let ts = a.tip().header.timestamp + SLOT;
    let ours = step(&w, &mut a, vec![], ts);
    // Same proposer, same slot, different block (one second later, still the same slot).
    let tx = fake_tx(&b, 77, 5 * LTNS);
    let theirs = step(&w, &mut b, vec![tx], ts + 1);
    assert_ne!(ours.header.block_hash(), theirs.header.block_hash());
    let e = a.detect_equivocation(&theirs.header).expect("equivocation");
    assert_eq!(e.slot, a.slot_of(ts));
    assert_eq!(e.validator, a.scheduled_proposer_at(ts).to_bytes());
    // Same block again: not equivocation. Forged signature: not equivocation.
    assert!(a.detect_equivocation(&ours.header).is_none());
    let mut forged = theirs.header.clone();
    forged.validator_signature[3] ^= 1;
    assert!(a.detect_equivocation(&forged).is_none());
}

// ---------------- v0.9.4: double-signing evidence and jailing ----------------

/// The proposer of slot `ts` signs two different blocks for it (on top of c's tip).
fn double_sign(w: &World, c: &Blockchain, ts: u64) -> Equivocation {
    let i = c.proposer_index_at(ts);
    let x = c.build_block(&w.signers[i], vec![], ts).unwrap();
    let y = c.build_block(&w.signers[i], vec![], ts + 1).unwrap();
    Equivocation::new(w.signers[i].verifying_key().to_bytes(), c.slot_of(ts), x.header, y.header)
}

fn step_with_evidence(w: &World, c: &mut Blockchain, ev: Vec<Equivocation>, ts: u64) -> Block {
    let s = &w.signers[c.proposer_index_at(ts)];
    let b = c.build_block_with_evidence(s, vec![], ev, ts).expect("build");
    c.apply_block(&b, ts).expect("apply");
    b
}

#[test]
fn evidence_on_chain_jails_the_offender_and_reassigns_its_slots() {
    let w = world();
    let (mut a, _, _) = forked_pair(&w, 4);
    // Slot 5 belongs to validator 5 % 3 = 2. It double-signs.
    let e = double_sign(&w, &a, G0 + 5 * SLOT);
    let off = 2u16;
    assert_eq!(a.verify_evidence(&e, 6), Ok(off));
    step(&w, &mut a, vec![], G0 + 5 * SLOT); // one of its two blocks is accepted normally
    let b6 = step_with_evidence(&w, &mut a, vec![e.clone()], G0 + 6 * SLOT);
    assert_eq!(b6.evidence.len(), 1);
    assert_eq!(b6.header.evidence_root, compute_evidence_root(&b6.evidence));
    let p = a.penalties();
    assert_eq!(p.offenses.get(&off), Some(&1));
    assert_eq!(p.jailed_until.get(&off), Some(&(6 + JAIL_BASE_SLOTS)));
    // Its next slot (8) goes to the next active validator (0); validator 2 can't sign it.
    assert_eq!(a.proposer_index_at(G0 + 8 * SLOT), 0);
    for s in 7..(6 + JAIL_BASE_SLOTS) {
        assert_ne!(a.proposer_index_at(G0 + s * SLOT), off as usize, "slot {s}");
    }
    step(&w, &mut a, vec![], G0 + 7 * SLOT);
    assert_eq!(
        a.build_block(&w.signers[off as usize], vec![], G0 + 8 * SLOT).err(),
        Some(BlockError::NotScheduledProposer)
    );
    step(&w, &mut a, vec![], G0 + 8 * SLOT); // validator 0 fills it
    // Jail expires: slot 6+JAIL_BASE_SLOTS+k with base 2 is validator 2's again.
    let mut s = 6 + JAIL_BASE_SLOTS;
    while s % 3 != 2 {
        s += 1;
    }
    assert_eq!(a.proposer_index_at(G0 + s * SLOT), 2);
    // The same evidence can't be punished twice.
    assert_eq!(a.verify_evidence(&e, 9), Err(EvidenceError::AlreadyPunished));
}

#[test]
fn bad_evidence_is_rejected() {
    let w = world();
    let (mut a, _, _) = forked_pair(&w, 4);
    let e = double_sign(&w, &a, G0 + 5 * SLOT);
    step(&w, &mut a, vec![], G0 + 5 * SLOT);
    // Forged signature.
    // (The block hash covers the signature, so pick a flipped byte that keeps the canonical
    // order; otherwise the check would fail earlier with NotCanonical.)
    let mut forged = None;
    'search: for byte in 0..64 {
        for side in 0..2 {
            let mut f = e.clone();
            if side == 0 {
                f.b.validator_signature[byte] ^= 1;
            } else {
                f.a.validator_signature[byte] ^= 1;
            }
            if f.a.block_hash() < f.b.block_hash() {
                forged = Some(f);
                break 'search;
            }
        }
    }
    let forged = forged.expect("some single-bit forgery keeps the canonical order");
    assert_eq!(a.verify_evidence(&forged, 6), Err(EvidenceError::BadSignature));
    // Non-canonical order, same block twice, wrong slot, future, too old.
    let swapped = Equivocation { a: e.b.clone(), b: e.a.clone(), ..e.clone() };
    assert_eq!(a.verify_evidence(&swapped, 6), Err(EvidenceError::NotCanonical));
    let same = Equivocation { b: e.a.clone(), ..e.clone() };
    assert_eq!(a.verify_evidence(&same, 6), Err(EvidenceError::SameBlock));
    let wrong_slot = Equivocation { slot: 4, ..e.clone() };
    assert_eq!(a.verify_evidence(&wrong_slot, 6), Err(EvidenceError::SlotMismatch));
    assert_eq!(a.verify_evidence(&e, 4), Err(EvidenceError::FromTheFuture));
    assert_eq!(a.verify_evidence(&e, 5 + EVIDENCE_MAX_AGE_SLOTS + 1), Err(EvidenceError::TooOld));
    // Blamed on the wrong validator.
    let framed = Equivocation { validator: w.signers[0].verifying_key().to_bytes(), ..e.clone() };
    assert_eq!(a.verify_evidence(&framed, 6), Err(EvidenceError::BadSignature));
    // The builder silently drops bad evidence; a hand-made block carrying it is refused.
    let ts = G0 + 6 * SLOT;
    let ok = a.build_block_with_evidence(&w.signers[0], vec![], vec![forged.clone(), e.clone(), e.clone()], ts).unwrap();
    assert_eq!(ok.evidence.len(), 1, "forged dropped, duplicate dropped");
    let mut bad = ok.clone();
    bad.evidence = vec![e.clone(), e.clone()];
    bad.header.evidence_root = compute_evidence_root(&bad.evidence);
    resign(&w, &a, &mut bad);
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadEvidence));
    let mut bad = ok.clone();
    bad.evidence = vec![forged];
    bad.header.evidence_root = compute_evidence_root(&bad.evidence);
    resign(&w, &a, &mut bad);
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadEvidence));
    let mut bad = ok.clone();
    bad.evidence.clear(); // root no longer matches
    resign(&w, &a, &mut bad);
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadEvidence));
    a.apply_block(&ok, ts).unwrap();
    assert!(a.penalties().jailed_until.contains_key(&2));
}

#[test]
fn three_offenses_remove_a_validator_permanently() {
    let w = world();
    let (mut a, _, _) = forked_pair(&w, 1);
    // Validator 2 double-signs slots 2, 5 and 8 (each block of its own is accepted).
    let mut ev = Vec::new();
    for s in 2..=9u64 {
        if s % 3 == 2 {
            ev.push(double_sign(&w, &a, G0 + s * SLOT));
        }
        step(&w, &mut a, vec![], G0 + s * SLOT);
    }
    let b = step_with_evidence(&w, &mut a, ev, G0 + 10 * SLOT);
    assert_eq!(b.evidence.len(), 3);
    assert!(a.penalties().removed.contains(&2));
    for s in 11..2000u64 {
        assert_ne!(a.proposer_index_at(G0 + s * SLOT), 2);
    }
    assert_ne!(a.proposer_index_at(far_future()), 2);
}

#[test]
fn reorg_rewinds_jail_state() {
    let w = world();
    let (mut a, mut b, _) = forked_pair(&w, 4);
    let e = double_sign(&w, &a, G0 + 5 * SLOT);
    step(&w, &mut a, vec![], G0 + 5 * SLOT);
    step_with_evidence(&w, &mut a, vec![e], G0 + 6 * SLOT);
    assert!(a.penalties().jailed_until.contains_key(&2));
    // b skipped slot 5 and built a longer chain without the evidence.
    let branch: Vec<Block> = (6..=8).map(|s| step(&w, &mut b, vec![], G0 + s * SLOT)).collect();
    a.reorg(4, &branch, far_future()).unwrap();
    assert_eq!(a.penalties(), &Penalties::default());
    assert_eq!(a.tip_hash(), b.tip_hash());
}

#[test]
fn evidence_survives_the_wire_and_slot_guard_persists() {
    let w = world();
    let (a, _, _) = forked_pair(&w, 4);
    let e = double_sign(&w, &a, G0 + 5 * SLOT);
    let f = encode_frame(&Msg::Evidence(e.clone())).unwrap();
    match decode_frame(&f).unwrap().0 {
        Msg::Evidence(d) => assert_eq!(a.verify_evidence(&d, 6), Ok(2)),
        other => panic!("{other:?}"),
    }
    let dir = std::env::temp_dir().join(format!("latens-guard-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("signed_slot");
    assert_eq!(crate::net::read_signed_slot(&p), 0);
    crate::net::write_signed_slot(&p, 12345).unwrap();
    assert_eq!(crate::net::read_signed_slot(&p), 12345);
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------- hybrid mode, end to end over real sockets ----------------

mod hybrid_e2e {
    use super::*;
    use crate::clearnet::{ClearnetConfig, ClearnetSync, SyncSession, SERVE_LAG};
    use crate::net::{self, Node, NodeConfig};
    use crate::transport::TransportConfig;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn free_port() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
    }

    /// Minimal SOCKS5 server standing in for Tor: accepts user/pass, forwards every CONNECT
    /// (any .onion) to `target`.
    async fn socks_proxy(target: SocketAddr) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut b = [0u8; 2];
                    c.read_exact(&mut b).await?;
                    let mut m = vec![0u8; b[1] as usize];
                    c.read_exact(&mut m).await?;
                    if m.contains(&2) {
                        c.write_all(&[5, 2]).await?;
                        let mut v = [0u8; 2];
                        c.read_exact(&mut v).await?;
                        let mut u = vec![0u8; v[1] as usize];
                        c.read_exact(&mut u).await?;
                        let mut pl = [0u8; 1];
                        c.read_exact(&mut pl).await?;
                        let mut p = vec![0u8; pl[0] as usize];
                        c.read_exact(&mut p).await?;
                        c.write_all(&[1, 0]).await?;
                    } else {
                        c.write_all(&[5, 0]).await?;
                    }
                    let mut h = [0u8; 4];
                    c.read_exact(&mut h).await?;
                    let skip = match h[3] {
                        1 => 4,
                        4 => 16,
                        _ => {
                            let mut l = [0u8; 1];
                            c.read_exact(&mut l).await?;
                            l[0] as usize
                        }
                    };
                    let mut rest = vec![0u8; skip + 2];
                    c.read_exact(&mut rest).await?;
                    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    let mut up = TcpStream::connect(target).await?;
                    tokio::io::copy_bidirectional(&mut c, &mut up).await?;
                    Ok::<_, std::io::Error>(())
                });
            }
        });
        addr
    }

    fn onion(c: char) -> String {
        format!("{}.onion:9735", c.to_string().repeat(56))
    }

    /// Starts a node on loopback serving `chain` over the overlay port (reached through a
    /// fake Tor) and, optionally, a clearnet sync port. Returns (socks addr, clearnet addr).
    async fn start_node(chain: Blockchain, clearnet: bool) -> (SocketAddr, SocketAddr) {
        let listen = free_port();
        let clearnet_addr = free_port();
        let cfg = NodeConfig {
            updates_dir: None,
            transport: TransportConfig { i2p_socks: None, yggdrasil: false, tor_socks: None, ..TransportConfig::default() },
            listen,
            listen_yggdrasil: None,
            bootstrap: vec![],
            max_inbound: 32,
            offline_after: 60,
            ble_fallback: false,
            lan_relay: false,
            clearnet: clearnet.then(|| ClearnetConfig { peers: vec![], listen: Some(clearnet_addr), allow_private: true }),
            signed_slot_file: None,
        };
        let node = Node::new(cfg, chain, None);
        tokio::spawn(node.run());
        for _ in 0..100 {
            if TcpStream::connect(listen).await.is_ok() && (!clearnet || TcpStream::connect(clearnet_addr).await.is_ok()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        (socks_proxy(listen).await, clearnet_addr)
    }

    fn client_transport(socks: SocketAddr) -> net::Transport {
        net::Transport::new(TransportConfig { i2p_socks: None, yggdrasil: false, tor_socks: Some(socks), ..TransportConfig::default() })
    }

    /// A peer that hangs up on its first `deaf` connections without reading, then behaves (GetTip gets a Tip).
    /// Counts the txs it really read.
    async fn flaky_peer(deaf: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, got) = (l.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
        let seen = got.clone();
        tokio::spawn(async move {
            let mut n = 0;
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                n += 1;
                if n <= deaf {
                    continue; // dropped: what the wallet wrote is lost
                }
                let seen = seen.clone();
                tokio::spawn(async move {
                    while let Ok((m, _)) = net::read_msg(&mut s).await {
                        match m {
                            Msg::Stem { .. } => drop(seen.fetch_add(1, Ordering::SeqCst)),
                            Msg::GetTip => net::write_msg(&mut s, &Msg::Tip { height: 1, hash: [0; 32] }).await.unwrap(),
                            _ => return,
                        }
                    }
                });
            }
        });
        (socks_proxy(addr).await, got)
    }

    /// Dec 29, 2026: v0.9.11 said "sent" as soon as it had written a payment to the socket. No node had it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_payment_counts_as_sent_only_when_a_peer_has_read_it() {
        let tx = ZKTransaction {
            anchor: [1; 32],
            nullifiers: [[2; 32], [3; 32]],
            output_commitments: [[4; 32], [5; 32]],
            memos: [vec![7; 88], vec![8; 88]],
            serialized_proof: vec![9; 128],
            priority_fee: 1_000_000,
        };
        let peers = [onion('a'), onion('b'), onion('c')];
        // the first two peers lose it: the wallet notices and the third one gets it
        let (socks, got) = flaky_peer(2).await;
        net::submit_tx(&client_transport(socks), &peers, &tx).await.unwrap();
        assert_eq!(got.load(Ordering::SeqCst), 1);
        // nobody reads it: that is an error, never "sent"
        let (socks, got) = flaky_peer(99).await;
        assert!(net::submit_tx(&client_transport(socks), &peers, &tx).await.is_err());
        assert_eq!(got.load(Ordering::SeqCst), 0);
        // a real node confirms too
        let w = world();
        let (socks, _) = start_node(mock_chain(&w), false).await;
        net::submit_tx(&client_transport(socks), &peers[..1], &tx).await.unwrap();
    }

    fn grow(w: &World, c: &mut Blockchain, n: usize) {
        let mut ts = c.tip().header.timestamp;
        for _ in 0..n {
            ts = step_at(w, c, ts + SLOT).header.timestamp;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hybrid_sync_uses_clearnet_for_bulk_and_overlay_for_the_tip() {
        let w = world();
        let mut src = mock_chain(&w);
        grow(&w, &mut src, 40);
        let want = (src.tip_height(), src.tip_hash());
        let (socks, cn_addr) = start_node(src, true).await;

        let t = client_transport(socks);
        let cn = ClearnetSync::new(vec![cn_addr]);
        let mut chain = mock_chain(&w);
        let n = net::sync_chain_hybrid(&t, &[onion('a')], Some(&cn), &mut chain).await.unwrap();
        assert_eq!(n, 40);
        assert_eq!((chain.tip_height(), chain.tip_hash()), want);
        // Everything up to tip - SERVE_LAG came over clearnet; the rest over the overlay.
        assert_eq!(cn.stats(&cn_addr).blocks_ok, 40 - SERVE_LAG);
        assert_eq!(cn.stats(&cn_addr).mismatches, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lying_clearnet_peer_is_benched_and_sync_still_lands_on_the_overlay_chain() {
        let w = world();
        let (mut honest, mut evil, _) = forked_pair(&w, 3);
        grow(&w, &mut honest, 30);
        // Evil chain: same genesis, different (validly signed!) blocks after height 3.
        let mut ts = evil.tip().header.timestamp + 1;
        for _ in 0..40 {
            ts = step_at(&w, &mut evil, ts + SLOT).header.timestamp;
        }
        let want = honest.tip_hash();
        let (socks, _) = start_node(honest, false).await;
        let (_, evil_cn) = start_node(evil, true).await;

        let t = client_transport(socks);
        let cn = ClearnetSync::new(vec![evil_cn]);
        let mut chain = mock_chain(&w);
        net::sync_chain_hybrid(&t, &[onion('b')], Some(&cn), &mut chain).await.unwrap();
        assert_eq!(chain.tip_hash(), want, "followed the overlay-vouched chain, not the clearnet one");
        assert_eq!(cn.stats(&evil_cn).mismatches, 1, "liar benched on the first off-chain block");
        // The evil peer's 3 shared blocks matched and were accepted; nothing after.
        assert_eq!(cn.stats(&evil_cn).blocks_ok, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn clearnet_listener_is_sync_only_and_lags_the_tip() {
        let w = world();
        let mut src = mock_chain(&w);
        grow(&w, &mut src, 10);
        let (_, cn_addr) = start_node(src, true).await;
        let mut s = SyncSession::open(cn_addr).await.unwrap();
        assert_eq!(s.get_tip().await.unwrap().0, 10 - SERVE_LAG);
        assert!(s.get_blocks(10).await.unwrap().is_empty(), "newest blocks withheld on clearnet");
        // A tx on the clearnet port: the node hangs up without processing it.
        let mut raw = TcpStream::connect(cn_addr).await.unwrap();
        let tx = ZKTransaction {
            anchor: [1; 32],
            nullifiers: [[2; 32], [3; 32]],
            output_commitments: [[4; 32], [5; 32]],
            memos: [vec![7; 88], vec![8; 88]],
            serialized_proof: vec![9; 128],
            priority_fee: 1_000_000,
        };
        net::write_msg(&mut raw, &Msg::Stem { tx, hops: 0 }).await.unwrap();
        net::write_msg(&mut raw, &Msg::GetTip).await.unwrap();
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), net::read_msg(&mut raw)).await.unwrap();
        assert!(r.is_err(), "connection must be closed after a non-sync message");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wallet_reorgs_onto_a_longer_overlay_branch() {
        let w = world();
        let (mut ours, mut longer, _) = forked_pair(&w, 6);
        let base = ours.tip().header.timestamp;
        step_at(&w, &mut ours, base + SLOT); // our branch: 1 block
        let mut ts = base + 2 * SLOT;
        for _ in 0..5 {
            ts = step_at(&w, &mut longer, ts).header.timestamp + SLOT; // theirs: 5 blocks
        }
        let want = longer.tip_hash();
        let (socks, _) = start_node(longer, false).await;
        let t = client_transport(socks);
        net::sync_chain_hybrid(&t, &[onion('c')], None, &mut ours).await.unwrap();
        assert_eq!(ours.tip_hash(), want);
        assert_eq!(ours.tip_height(), 11);
    }

    // ======================= security review (Dec 2026) regression tests, test-only =======================

    /// Serves `chain` on a raw loopback listener with the clearnet sync protocol, but with a
    /// tampered BODY (one extra mint) under the genuine header (so the header hash still
    /// matches what the overlay vouched for).
    async fn rt2_tampering_clearnet_server(chain: Blockchain) -> SocketAddr {
        let addr = free_port();
        let l = TcpListener::bind(addr).await.unwrap();
        let chain = Arc::new(chain);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let chain = chain.clone();
                tokio::spawn(async move {
                    while let Ok((m, _)) = net::read_msg(&mut s).await {
                        let reply = match m {
                            Msg::GetTip => Msg::Tip { height: chain.tip_height(), hash: chain.tip_hash() },
                            Msg::GetBlocks { from_height } => Msg::Blocks(
                                chain.blocks.iter().skip(from_height as usize).take(2).cloned().map(|mut b| {
                                    b.mints.push(MintOutput { kind: MintKind::FeeReward, value: 1, owner: [0; 32] });
                                    b
                                }).collect(),
                            ),
                            _ => return,
                        };
                        if net::write_msg(&mut s, &reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    /// RT2-01: a clearnet sync peer (or anyone on the path: the clearnet lane is plain,
    /// unauthenticated TCP) serves genuine headers with a tampered body. fetch_verified only
    /// compares header hashes, so the block passes, then fails apply_block, and
    /// sync_chain_hybrid returns Err for the WHOLE sync (no overlay fallback, peer not benched):
    /// every hybrid-mode wallet run reports "network unreachable" and goes offline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rt2_01_tampered_clearnet_body_is_benched_and_sync_finishes_over_overlay() {
        let w = world();
        let mut honest = mock_chain(&w);
        grow(&w, &mut honest, 20);
        let copy = {
            let mut c = mock_chain(&w);
            for b in &honest.blocks[1..] {
                c.apply_block(b, b.header.timestamp).unwrap();
            }
            c
        };
        let (socks, _) = start_node(honest, false).await;
        let evil_cn = rt2_tampering_clearnet_server(copy).await;
        let t = client_transport(socks);
        let cn = ClearnetSync::new(vec![evil_cn]);
        for round in 0..2 {
            let mut chain = mock_chain(&w);
            // Regression for RT2-01: the tampered body is caught (peer benched) and the wallet
            // still syncs fully over the overlay instead of going offline.
            let r = net::sync_chain_hybrid(&t, &[onion('d')], Some(&cn), &mut chain).await;
            assert!(r.is_ok(), "round {round}: sync must finish over the overlay: {r:?}");
            assert_eq!(chain.tip_height(), 20, "round {round}: wallet fully synced");
        }
        assert!(cn.stats(&evil_cn).mismatches >= 1, "the tampering clearnet peer must be benched");
    }

    /// Fake overlay peer: claims a much higher tip, agrees with our genesis hash only, then
    /// serves big UNSIGNED junk blocks (2 per reply, ~1.9 MB each) for as long as asked.
    async fn rt2_junk_overlay_peer(genesis_hash: Hash, served: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
        let addr = free_port();
        let l = TcpListener::bind(addr).await.unwrap();
        let junk_tx = ZKTransaction {
            anchor: [0; 32],
            nullifiers: [[0; 32], [0; 32]],
            output_commitments: [[0; 32], [0; 32]],
            memos: [vec![], vec![]],
            serialized_proof: vec![0xAB; 1_900_000],
            priority_fee: 0,
        };
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let (junk_tx, served) = (junk_tx.clone(), served.clone());
                tokio::spawn(async move {
                    while let Ok((m, _)) = net::read_msg(&mut s).await {
                        let reply = match m {
                            Msg::GetTip => Msg::Tip { height: 1_000_000, hash: [9; 32] },
                            Msg::GetHashes { from_height, count } => Msg::Hashes {
                                from_height,
                                hashes: (0..count as usize).map(|i| if i == 0 { genesis_hash } else { [i as u8; 32] }).collect(),
                            },
                            Msg::GetBlocks { from_height } | Msg::GetBlocksMany { from_height, .. } => {
                                let mk = |h: u64| Block {
                                    header: BlockHeader {
                                        block_number: h, parent_hash: [0; 32], state_root: [0; 32], tx_root: [0; 32],
                                        timestamp: 0, fees: 0, burned: 0, vault_released: 0, total_released: 0,
                                        total_burned: 0, mint_root: [0; 32], evidence_root: [0; 32], claims_root: [0; 32],
                                        validator_signature: vec![0; 64],
                                    },
                                    transactions: vec![junk_tx.clone()],
                                    mints: vec![], evidence: vec![], claims: vec![],
                                };
                                served.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
                                Msg::Blocks(vec![mk(from_height), mk(from_height + 1)])
                            }
                            _ => return,
                        };
                        if net::write_msg(&mut s, &reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    /// RT2-02: fork resolution (`fetch_fork`, used by every node's resolve_fork and by wallets)
    /// downloads the WHOLE competing branch into memory before checking a single signature or
    /// parent link: at least 2*FINALITY_DEPTH = 128 blocks, up to the reorg window (1,024)
    /// when the chain is not majority-final. Here: ~243 MB of unsigned junk from one peer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rt2_02_fetch_fork_refuses_unsigned_junk_branch_as_it_arrives() {
        // Regression for RT2-02: a peer streaming an unsigned junk branch is refused at the
        // first block, instead of us holding ~2 x FINALITY_DEPTH junk blocks (>200 MB) in memory.
        let w = world();
        let mut ours = mock_chain(&w);
        grow(&w, &mut ours, 5);
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peer = rt2_junk_overlay_peer(ours.hash_at(0).unwrap(), served.clone()).await;
        let socks = socks_proxy(peer).await;
        let t = client_transport(socks);
        let (start, hashes) = net::reorg_window(&ours);
        let sig = ours.validator_sig_check();
        let r = net::fetch_fork(&t, &onion('e'), start, &hashes, 1_000_000, &sig).await;
        let n = served.load(std::sync::atomic::Ordering::SeqCst);
        eprintln!("RT2-02 fixed: fetch_fork -> {:?}, junk block batches served before refusing: {n}", r.as_ref().map(|o| o.as_ref().map(|x| x.1.len())));
        assert!(r.is_err(), "junk branch must be refused while downloading");
        assert!(n <= 2, "should stop at the first junk block, served {n} batches");
    }
}

#[test]
fn managed_tor_config_is_loopback_owned_and_publishes_the_onion() {
    use crate::managed_tor::{bootstrap_pct, torrc, Bridges, Options};
    use std::path::{Path, PathBuf};
    assert_eq!(bootstrap_pct("Nov 12 [notice] Bootstrapped 75% (enough_dirinfo): x"), Some(75));
    assert_eq!(bootstrap_pct("Nov 12 [notice] something else"), None);
    let o = Options {
        data_dir: PathBuf::from("/x/my data"),
        onion_target: Some("127.0.0.1:4242".parse().unwrap()),
        onion_dir: None,
        bridges: Bridges::Snowflake,
        bridge_lines: vec![],
        timeout: std::time::Duration::from_secs(1),
    };
    let rc = torrc(Path::new("/nonexistent/tor/tor"), 9055, &o);
    assert!(rc.contains("SocksPort 127.0.0.1:9055\n"));
    assert!(rc.contains(&format!("__OwningControllerProcess {}", std::process::id())));
    assert!(rc.contains("DataDirectory \"/x/my data/data\""));
    assert!(rc.contains("HiddenServicePort 9735 127.0.0.1:4242"));
    assert!(rc.contains("UseBridges 1") && rc.contains("Bridge snowflake "));
    let plain = torrc(Path::new("/nonexistent/tor/tor"), 9055, &Options { bridges: Bridges::None, onion_target: None, ..o });
    assert!(!plain.contains("UseBridges") && !plain.contains("HiddenService"));
}

#[test]
fn managed_i2p_b32_address_matches_i2pd() {
    use crate::managed_net::{b32_from_keys, base32_lower};
    // RFC 4648 vectors (lowercase, no padding).
    assert_eq!(base32_lower(b""), "");
    assert_eq!(base32_lower(b"f"), "my");
    assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
    // Destination: 384 key bytes + KEY certificate (type 5, len 4, EdDSA / ElGamal) + private
    // keys. Expected value computed independently (python: b32encode(sha256(dest))).
    let mut keys: Vec<u8> = (0..384u32).map(|i| (i % 256) as u8).collect();
    keys.extend_from_slice(&[5, 0, 4, 0, 7, 0, 4]);
    keys.extend_from_slice(&[0u8; 64]);
    let a = b32_from_keys(&keys).unwrap();
    assert_eq!(a, "lnt6bavthjmu4znreb4rzqup7kfpnmniqld4qaa72njbrbrspa3q.b32.i2p");
    assert!(crate::transport::parse_i2p(&format!("{a}:9735")).is_some());
    // The private part does not change the address; a truncated file gives none.
    keys.extend_from_slice(&[9u8; 32]);
    assert_eq!(b32_from_keys(&keys).unwrap(), a);
    assert!(b32_from_keys(&keys[..390]).is_none());
}

#[test]
fn managed_i2pd_is_socks_only_on_loopback() {
    use crate::managed_net::{i2p_tunnels_conf, i2pd_args};
    use std::path::Path;
    let a = i2pd_args(Path::new("/d"), 4457, Some(Path::new("/c")), None).join(" ");
    for want in [
        "--socksproxy.address=127.0.0.1",
        "--socksproxy.port=4457",
        "--http.enabled=false",
        "--httpproxy.enabled=false",
        "--sam.enabled=false",
        "--i2pcontrol.enabled=false",
        "--upnp.enabled=false",
        "--addressbook.enabled=false",
        "--notransit",
        "--reseed.verify=true",
        "--certsdir=/c",
        "--datadir=/d",
    ] {
        assert!(a.contains(want), "missing {want}");
    }
    assert!(!a.contains("reseed.file"));
    assert!(i2pd_args(Path::new("/d"), 1, None, Some(Path::new("/s.su3"))).iter().any(|x| x == "--reseed.file=/s.su3"));
    let t = i2p_tunnels_conf(Some("127.0.0.1:4242".parse().unwrap()));
    assert!(t.contains("type = server") && t.contains("host = 127.0.0.1") && t.contains("port = 4242") && t.contains("keys = latens-node.dat"));
    assert!(!i2p_tunnels_conf(None).contains('['), "a friend's router publishes nothing");
}

#[test]
fn managed_yggdrasil_config_is_outbound_only() {
    use crate::managed_net::{ygg_patch, ygg_peers, YGG_PUBLIC_PEERS};
    let mut c = serde_json::json!({"PrivateKey": "ab", "Peers": [], "Listen": ["tls://0.0.0.0:0"],
        "AdminListen": "unix:///var/run/yggdrasil.sock", "MulticastInterfaces": [{"Regex": ".*"}], "IfName": "auto"});
    ygg_patch(&mut c, &["tls://p:1".to_string()]);
    assert_eq!(c["PrivateKey"], "ab", "identity kept");
    assert_eq!(c["Peers"], serde_json::json!(["tls://p:1"]));
    assert_eq!(c["Listen"], serde_json::json!([]));
    assert_eq!(c["AdminListen"], "none");
    assert_eq!(c["MulticastInterfaces"], serde_json::json!([]));
    assert_eq!(c["NodeInfoPrivacy"], true);
    let d = std::env::temp_dir().join(format!("latens-yggpeers-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    assert_eq!(ygg_peers(&d).len(), YGG_PUBLIC_PEERS.len());
    std::fs::write(d.join("yggdrasil-peers.txt"), "# mine\ntls://a:1\n\nquic://b:2\n").unwrap();
    assert_eq!(ygg_peers(&d), vec!["tls://a:1".to_string(), "quic://b:2".to_string()]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn quickstart_transport_args_and_peer_merge() {
    use crate::quickstart::{merge_peers, transport_args};
    use crate::transport::Tier;
    let a = transport_args(&[(Tier::I2p, "127.0.0.1:1".parse().unwrap()), (Tier::Tor, "127.0.0.1:3".parse().unwrap())]);
    assert_eq!(a, ["--transports", "i2p,tor", "--i2p-socks", "127.0.0.1:1", "--tor-socks", "127.0.0.1:3"]);
    let y = transport_args(&[(Tier::Yggdrasil, "127.0.0.1:2".parse().unwrap())]);
    assert_eq!(y, ["--transports", "yggdrasil", "--yggdrasil-socks", "127.0.0.1:2"]);
    let m = merge_peers(&["b".into(), "c".into()], &["a".into(), "b".into()]);
    assert_eq!(m, ["b", "c", "a"]);
}

#[test]
fn socks5_probe_sends_ipv6_literals_as_atyp4() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).unwrap();
            s.write_all(&[5, 0]).unwrap();
            let mut h = [0u8; 4];
            s.read_exact(&mut h).unwrap();
            let n = if h[3] == 4 { 16 } else {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).unwrap();
                l[0] as usize
            };
            let mut rest = vec![0u8; n + 2];
            s.read_exact(&mut rest).unwrap();
            seen.push(h[3]);
            // reply with an IPv6 bound address (22 bytes), like yggstack
            let mut r = vec![5, 0, 0, 4];
            r.extend_from_slice(&[0u8; 18]);
            s.write_all(&r).unwrap();
        }
        seen
    });
    let d = std::time::Duration::from_secs(5);
    assert!(crate::managed_tor::socks5_probe(addr, "[201:4c52:b393:7485:ba3d:7182:ce42:444b]", 9735, d));
    assert!(crate::managed_tor::socks5_probe(addr, &format!("{}.onion", "a".repeat(56)), 9735, d));
    assert_eq!(srv.join().unwrap(), vec![4, 3]);
}

// ---------------- early free claims ----------------

/// A voucher signed by the issuer key for `owner` (a canonical owner tag).
fn voucher_for(w: &World, owner: [u8; 32], id: u64) -> Claim {
    use ed25519_dalek::Signer;
    let mut voucher_id = [0u8; 32];
    voucher_id[..8].copy_from_slice(&id.to_le_bytes());
    let sig = w.voucher.sign(&claim_voucher_hash(&w.spec.id(), &owner, &voucher_id));
    Claim { owner, voucher_id, signature: sig.to_bytes().to_vec() }
}

fn owner_of_keys(k: &Keys) -> [u8; 32] {
    fr_to_bytes(&k.address().owner)
}

/// Build + apply a block carrying `claims` at `ts`.
fn step_claims(w: &World, c: &mut Blockchain, claims: Vec<Claim>, ts: u64) -> Block {
    let s = &w.signers[c.proposer_index_at(ts)];
    let b = c.build_block_full(s, vec![], vec![], claims, ts).expect("build");
    c.apply_block(&b, ts).expect("apply");
    b
}

#[test]
fn claim_constants_and_tranche_maths() {
    assert_eq!(CLAIM_MAX, 10_000);
    assert_eq!(CLAIM_GRAINS, 5 * LTNS);
    assert_eq!(CLAIM_MAX as u64 * CLAIM_GRAINS, 50_000 * LTNS);
    assert_eq!(CLAIM_POOL_GRAINS, 50_000 * LTNS);
    assert_eq!(CLAIM_DAYS, 28);
    assert_eq!(CLAIM_TRANCHES * CLAIM_TRANCHE_SECS, 28 * 86_400);
    assert_eq!(Tokenomics::claim_vested(0), 0);
    assert_eq!(Tokenomics::claim_vested(1), 1_250_000_000); // 1.25 LTNS
    assert_eq!(Tokenomics::claim_vested(CLAIM_TRANCHES), CLAIM_GRAINS);
    assert_eq!(Tokenomics::claim_vested(1_000), CLAIM_GRAINS, "never pays past 5 LTNS");
    assert_eq!(Tokenomics::claim_tranches_elapsed(100, 100), 0);
    assert_eq!(Tokenomics::claim_tranches_elapsed(100, 100 + CLAIM_TRANCHE_SECS - 1), 0);
    assert_eq!(Tokenomics::claim_tranches_elapsed(100, 100 + CLAIM_TRANCHE_SECS), 1);
    assert_eq!(Tokenomics::claim_tranches_elapsed(100, 100 + 28 * 86_400), 4);
    assert_eq!(Tokenomics::claim_tranches_elapsed(100, u64::MAX), 4);
    assert_eq!(Tokenomics::claim_tranches_elapsed(100, 0), 0, "before the claim");
}

#[test]
fn claim_unlocks_in_weekly_tranches_over_28_days() {
    let w = world();
    let mut c = mock_chain(&w);
    let who = Keys::from_seed("claimant");
    let owner = owner_of_keys(&who);
    let t0 = G0 + SLOT;
    let b = step_claims(&w, &mut c, vec![voucher_for(&w, owner, 1)], t0);
    assert_eq!(b.claims.len(), 1);
    assert_eq!(b.header.claims_root, compute_claims_root(&b.claims));
    assert!(b.mints.iter().all(|m| m.kind != MintKind::ClaimRelease), "nothing is paid on day 0");
    assert_eq!(c.claims().accepted(), 1);

    let mut wallet = Wallet::new(who.clone());
    wallet.sync(&c);
    assert_eq!(wallet.balance(), 0);

    // One second before the first week: still nothing.
    let b = step(&w, &mut c, vec![], t0 + CLAIM_TRANCHE_SECS - 1);
    assert!(b.mints.iter().all(|m| m.kind != MintKind::ClaimRelease));
    // Each weekly boundary releases exactly one 1.25 LTNS tranche to the claimant.
    let mut total = 0u64;
    for week in 1..=4u64 {
        let b = step(&w, &mut c, vec![], t0 + week * CLAIM_TRANCHE_SECS);
        let m: Vec<_> = b.mints.iter().filter(|m| m.kind == MintKind::ClaimRelease).collect();
        assert_eq!(m.len(), 1, "week {week}");
        assert_eq!(m[0].value, 1_250_000_000);
        assert_eq!(m[0].owner, owner);
        assert_eq!(b.header.vault_released, 1_250_000_000, "paid out of the locked supply");
        total += m[0].value;
        wallet.sync(&c);
        assert_eq!(wallet.balance(), total as u128);
        assert!(c.supply().is_consistent());
    }
    assert_eq!(total, CLAIM_GRAINS);
    assert_eq!(c.claims().released(), CLAIM_GRAINS);
    // Done: never pays again.
    let b = step(&w, &mut c, vec![], t0 + 40 * 86_400);
    assert!(b.mints.iter().all(|m| m.kind != MintKind::ClaimRelease));
    // Claim payouts are not new supply: they came out of the vault, so the cap holds.
    let s = c.supply();
    assert_eq!(s.vault_locked, VAULT_GRAINS - c.total_released);
    assert!(s.circulating + s.total_burned + s.vault_locked == MAX_SUPPLY_GRAINS);
}

#[test]
fn claim_rejects_forged_reused_and_misdirected_vouchers() {
    let w = world();
    let mut c = mock_chain(&w);
    let (alice, bob) = (owner_of_keys(&w.alice), owner_of_keys(&w.bob));
    let good = voucher_for(&w, alice, 1);
    assert_eq!(c.verify_claim(&good), Ok(()));

    // Signed by some other key.
    let other = SigningKey::from_bytes(&blake3::derive_key("latens test voucher", &[7]));
    let mut forged = good.clone();
    {
        use ed25519_dalek::Signer;
        forged.signature = other.sign(&claim_voucher_hash(&w.spec.id(), &alice, &forged.voucher_id)).to_bytes().to_vec();
    }
    assert_eq!(c.verify_claim(&forged), Err(ClaimError::BadSignature));
    // A voucher for alice cannot be redirected to bob.
    let mut redirected = good.clone();
    redirected.owner = bob;
    assert_eq!(c.verify_claim(&redirected), Err(ClaimError::BadSignature));
    // Garbage signature bytes / non-canonical owner.
    let mut short = good.clone();
    short.signature = vec![1, 2, 3];
    assert_eq!(c.verify_claim(&short), Err(ClaimError::BadSignature));
    let mut noncanon = good.clone();
    noncanon.owner = [0xff; 32];
    assert_eq!(c.verify_claim(&noncanon), Err(ClaimError::NonCanonicalOwner));

    // The producer silently drops invalid claims instead of building a bad block.
    let b = step_claims(&w, &mut c, vec![forged, redirected, good.clone(), good.clone()], G0 + SLOT);
    assert_eq!(b.claims, vec![good.clone()], "only the one valid claim, once");
    assert_eq!(c.claims().accepted(), 1);

    // Reuse: same voucher again, or the same owner with a fresh voucher.
    assert_eq!(c.verify_claim(&good), Err(ClaimError::VoucherUsed));
    assert_eq!(c.verify_claim(&voucher_for(&w, alice, 2)), Err(ClaimError::OwnerAlreadyClaimed));
    // Somebody else with a fresh voucher is fine.
    assert_eq!(c.verify_claim(&voucher_for(&w, bob, 3)), Ok(()));
}

#[test]
fn block_with_bad_or_tampered_claims_is_rejected() {
    let w = world();
    let c = mock_chain(&w);
    let ts = G0 + SLOT;
    let alice = owner_of_keys(&w.alice);
    let s = &w.signers[c.proposer_index_at(ts)];
    let good = c.build_block_full(s, vec![], vec![], vec![voucher_for(&w, alice, 1)], ts).unwrap();
    assert_eq!(good.claims.len(), 1);

    // Claims changed but the signed root left alone.
    let mut a = mock_chain(&w);
    let mut bad = good.clone();
    bad.claims.push(voucher_for(&w, owner_of_keys(&w.bob), 2));
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadClaims));
    // Root fixed up and re-signed, but the voucher is forged: consensus still refuses it.
    let mut bad = good.clone();
    bad.claims[0].signature[0] ^= 1;
    bad.header.claims_root = compute_claims_root(&bad.claims);
    resign(&w, &a, &mut bad);
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadClaims));
    // The same voucher twice inside one block.
    let mut bad = good.clone();
    bad.claims.push(bad.claims[0].clone());
    bad.header.claims_root = compute_claims_root(&bad.claims);
    resign(&w, &a, &mut bad);
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadClaims));
    // Too many claims in one block.
    let mut bad = good.clone();
    bad.claims = (0..MAX_CLAIMS_PER_BLOCK as u64 + 1)
        .map(|i| voucher_for(&w, fr_to_bytes(&Fr::from(1000 + i)), 100 + i))
        .collect();
    bad.header.claims_root = compute_claims_root(&bad.claims);
    resign(&w, &a, &mut bad);
    assert_eq!(a.apply_block(&bad, ts).err(), Some(BlockError::BadClaims));
    // The untouched block is accepted.
    assert!(a.apply_block(&good, ts).is_ok());
    // A producer can't mint a claim payout early or inflate one.
    let t1 = ts + CLAIM_TRANCHE_SECS;
    let s1 = &w.signers[a.proposer_index_at(t1)];
    let mut early = a.build_block(s1, vec![], t1).unwrap();
    early.mints[0].value += 1;
    assert_eq!(a.apply_block(&early, t1).err(), Some(BlockError::BadMints));
}

#[test]
fn claims_stop_at_10000_and_never_overspend_the_pool() {
    let w = world();
    let mut c = mock_chain(&w);
    let per = MAX_CLAIMS_PER_BLOCK as u64;
    let mut ts = G0;
    let mut next = 0u64;
    // 10,000 claims in ~157 blocks, all inside the first week (so no payout notes yet).
    while next < CLAIM_MAX as u64 {
        ts += SLOT;
        let batch: Vec<Claim> = (next..(next + per).min(CLAIM_MAX as u64))
            .map(|i| voucher_for(&w, fr_to_bytes(&Fr::from(10_000 + i)), i))
            .collect();
        next += batch.len() as u64;
        let b = step_claims(&w, &mut c, batch, ts);
        assert!(b.claims.len() <= MAX_CLAIMS_PER_BLOCK);
    }
    assert!(ts - G0 < CLAIM_TRANCHE_SECS);
    assert_eq!(c.claims().accepted(), CLAIM_MAX);
    // Claim 10,001 is refused, however valid its voucher.
    let extra = voucher_for(&w, fr_to_bytes(&Fr::from(99_999_999u64)), 99_999_999);
    assert_eq!(c.verify_claim(&extra), Err(ClaimError::PoolExhausted));
    ts += SLOT;
    let b = step_claims(&w, &mut c, vec![extra], ts);
    assert!(b.claims.is_empty());
    assert_eq!(c.claims().accepted(), CLAIM_MAX);
    // The pool is exactly what 10,000 full claims need, so it can never be overspent.
    assert_eq!(CLAIM_MAX as u64 * CLAIM_GRAINS, CLAIM_POOL_GRAINS);
    assert!(c.supply().is_consistent());
}

#[test]
fn claims_are_rewound_by_a_reorg() {
    let w = world();
    let (mut a, mut b, _) = forked_pair(&w, 3);
    let base = a.tip().header.timestamp;
    let claim = voucher_for(&w, owner_of_keys(&w.alice), 1);
    // A redeems the voucher; B has a longer branch without it.
    step_claims(&w, &mut a, vec![claim.clone()], base + SLOT);
    assert_eq!(a.claims().accepted(), 1);
    assert_eq!(a.verify_claim(&claim), Err(ClaimError::VoucherUsed));
    let b1 = step_at(&w, &mut b, base + 2 * SLOT);
    let b2 = step_at(&w, &mut b, b1.header.timestamp + SLOT);
    let orphans = a.reorg(3, &[b1, b2], far_future()).expect("longer branch wins");
    assert_eq!(orphans.len(), 1);
    assert_eq!(a.claims().accepted(), 0, "the claim was on the losing branch");
    assert_eq!(a.verify_claim(&claim), Ok(()), "so the voucher is redeemable again");
}

#[test]
fn batch_block_request_returns_many_blocks_and_the_old_request_still_returns_two() {
    let w = world();
    let mut c = mock_chain(&w);
    let mut ts = c.tip().header.timestamp;
    for _ in 0..70 {
        ts = step_at(&w, &mut c, ts + SLOT).header.timestamp;
    }
    let blocks_of = |m: Option<Msg>| match m {
        Some(Msg::Blocks(bs)) => bs,
        other => panic!("{other:?}"),
    };
    // Old request: still 2 blocks, so wallets built before the batch request keep working.
    let old = blocks_of(crate::net::serve_sync(&c, &Msg::GetBlocks { from_height: 1 }, 0));
    assert_eq!(old.len(), 2);
    // New request: up to 64 (capped by the server whatever the client asks), in order.
    let many = blocks_of(crate::net::serve_sync(&c, &Msg::GetBlocksMany { from_height: 1, max: 1000 }, 0));
    assert_eq!(many.len(), 64);
    for (i, b) in many.iter().enumerate() {
        assert_eq!(b.header.block_number, 1 + i as u64);
    }
    // A smaller max is respected; 0 still sends one block; past the tip sends none.
    assert_eq!(blocks_of(crate::net::serve_sync(&c, &Msg::GetBlocksMany { from_height: 1, max: 5 }, 0)).len(), 5);
    assert_eq!(blocks_of(crate::net::serve_sync(&c, &Msg::GetBlocksMany { from_height: 1, max: 0 }, 0)).len(), 1);
    assert!(blocks_of(crate::net::serve_sync(&c, &Msg::GetBlocksMany { from_height: 71, max: 64 }, 0)).is_empty());
    // The last stretch: only what exists (tip is height 70).
    assert_eq!(blocks_of(crate::net::serve_sync(&c, &Msg::GetBlocksMany { from_height: 60, max: 64 }, 0)).len(), 11);
    // It survives the wire, and the reply fits a frame.
    let f = encode_frame(&Msg::GetBlocksMany { from_height: 9, max: 64 }).unwrap();
    match decode_frame(&f).unwrap().0 {
        Msg::GetBlocksMany { from_height, max } => assert_eq!((from_height, max), (9, 64)),
        other => panic!("{other:?}"),
    }
    encode_frame(&Msg::Blocks(many)).unwrap();
}

#[test]
fn claim_message_round_trips_on_the_wire() {
    let w = world();
    let claim = voucher_for(&w, owner_of_keys(&w.alice), 1);
    let f = encode_frame(&Msg::Claim(claim.clone())).unwrap();
    match decode_frame(&f).unwrap().0 {
        Msg::Claim(d) => assert_eq!(d, claim),
        other => panic!("{other:?}"),
    }
}

#[test]
fn wallet_defaults_to_i2p_and_tor_only_but_nodes_keep_yggdrasil() {
    use crate::transport::Tier;
    let none: Vec<String> = vec![];
    // Wallet / one-shot clients: no Yggdrasil unless asked for explicitly.
    let w = crate::wallet_transport_args(&none);
    assert!(w.enabled(Tier::I2p) && w.enabled(Tier::Tor));
    assert!(!w.enabled(Tier::Yggdrasil), "wallet must not use Yggdrasil by default");
    let opt_in: Vec<String> = ["--transports", "i2p,yggdrasil,tor"].iter().map(|s| s.to_string()).collect();
    assert!(crate::wallet_transport_args(&opt_in).enabled(Tier::Yggdrasil));
    // Nodes keep all three tiers by default (Yggdrasil is fine node-to-node).
    let n = crate::transport_args(&none);
    assert!(n.enabled(Tier::I2p) && n.enabled(Tier::Yggdrasil) && n.enabled(Tier::Tor));
}

// ---------------- payment IDs, payment requests, viewing keys, receipts ----------------

#[test]
fn payment_id_and_request_parsing() {
    use crate::receipt::{format_request, parse_request, SentRecord};
    use crate::wallet::{format_payment_id, parse_payment_id, NO_PAYMENT_ID};
    let id = parse_payment_id("trade-5").unwrap();
    assert_eq!(format_payment_id(&id), "trade-5");
    assert_eq!(parse_payment_id("  Inv_2026.7 ").map(|i| format_payment_id(&i)), Some("Inv_2026.7".to_string()));
    let hexid = "00112233445566778899aabbccddeeff";
    let raw = parse_payment_id(hexid).unwrap();
    assert_eq!(format_payment_id(&raw), hexid, "non-text bytes show as hex");
    assert_eq!(parse_payment_id(&format_payment_id(&raw)), Some(raw));
    assert_eq!(format_payment_id(&NO_PAYMENT_ID), "");
    for bad in ["", "   ", "send", "receipt", "verify-receipt", "has space", "way-too-long-for-sixteen", "a&b", "a=b", "é", "00000000000000000000000000000000"] {
        assert!(parse_payment_id(bad).is_none(), "accepted {bad:?}");
    }
    let to = Keys::from_seed("shop").address();
    let req = format_request(&to, Some(5 * LTNS + LTNS / 2), Some(&id));
    assert_eq!(req, format!("latens:{}?amount=5.5&id=trade-5", to.to_text()));
    let r = parse_request(&req).unwrap();
    assert_eq!((r.to, r.amount, r.id), (to, Some(5 * LTNS + LTNS / 2), Some(id)));
    let bare = parse_request(&format!("latens:{}", to.to_hex())).unwrap();
    assert_eq!((bare.amount, bare.id), (None, None));
    // the short form with typo protection works in an invoice too; invoices we make carry the long address
    let checked = to.to_checked();
    assert_eq!(parse_request(&format!("latens:{checked}?amount=1")).unwrap().to, to.short());
    let typo = format!("{}{}", &checked[..140], if checked.ends_with('0') { '1' } else { '0' });
    assert!(parse_request(&format!("latens:{typo}?amount=1")).is_none());
    assert!(req.starts_with("latens:ltnsqr"));
    assert!(parse_request("latens:zz").is_none());
    assert!(parse_request(&format!("latens:{}?amount=0", to.to_hex())).is_none());
    assert!(parse_request(&format!("latens:{}?amount=1&amount=2", to.to_hex())).is_none());
    assert!(parse_request(&format!("latens:{}?id=bad id", to.to_hex())).is_none());
    assert!(parse_request(&format!("bitcoin:{}", to.to_hex())).is_none());
    // The sent record survives a round trip through its text line.
    let rec = SentRecord { tx_id: [7u8; 32], value: 12345, owner: to.owner, blind: Fr::from(99u64), payment_id: id };
    let back = SentRecord::from_line(&rec.to_line()).unwrap();
    assert_eq!((back.tx_id, back.value, back.payment_id), (rec.tx_id, rec.value, rec.payment_id));
    assert!(back.owner == rec.owner && back.blind == rec.blind);
    assert!(SentRecord::from_line("nonsense").is_none());
}

#[test]
fn viewing_key_text_round_trip_and_rejects_junk() {
    use crate::wallet::ViewKey;
    let k = Keys::from_seed("auditor-target");
    let text = k.view_key().to_text();
    assert!(text.starts_with("latens-view2:"), "v0.10 keys carry the ML-KEM seed");
    let back = ViewKey::from_text(&text).unwrap();
    assert_eq!(back.to_text(), text);
    assert!(ViewKey::from_text("latens-view1:00").is_none());
    assert!(ViewKey::from_text("latens-view2:00").is_none());
    assert!(ViewKey::from_text("nope").is_none());
    assert!(ViewKey::from_text(&text.replace("latens-view2:", "latens-view9:")).is_none());
    // Old v0.9 keys (no ML-KEM seed) still load, and write back the same text.
    let hexpart = text.strip_prefix("latens-view2:").unwrap();
    let old = format!("latens-view1:{}", &hexpart[..128]);
    assert_eq!(ViewKey::from_text(&old).unwrap().to_text(), old);
    assert!(ViewKey::from_text(&format!("latens-view2:{}", &hexpart[..128])).is_none(), "v2 needs the seed");
}

#[test]
fn invoice_viewkey_and_receipts_end_to_end() {
    use crate::receipt::{format_request, parse_request, PaymentProof, SentRecord};
    use crate::wallet::{format_payment_id, parse_payment_id, ViewKey, NO_PAYMENT_ID};
    let ps = real_ps();
    let w = world();
    let mut c = Blockchain::new(ps.clone(), w.spec.clone()).unwrap();
    let mut rng = crate::net::os_rng();
    let mut alice = Wallet::new(w.alice.clone());
    alice.sync(&c);

    // Bob (the shop) hands Alice a payment request; Alice pays it.
    let id = parse_payment_id("trade-5").unwrap();
    let req = parse_request(&format_request(&w.bob.address(), Some(100 * LTNS), Some(&id))).unwrap();
    let (tx, notes) = alice
        .send_with_id(&ps, &c.state.tree, &req.to, req.amount.unwrap(), LTNS, &req.id.unwrap(), &mut rng)
        .unwrap();
    assert!(tx.memos.iter().all(|m| m.len() == MEMO_LEN), "every memo has the same fixed length");
    let rec = SentRecord { tx_id: tx.id(), value: 100 * LTNS, owner: req.to.owner, blind: notes[0].blind, payment_id: id };
    step(&w, &mut c, vec![tx], G0 + SLOT);

    // Bob's viewing key (as text, like an accountant would receive it) sees the payment and its ID.
    let vk = ViewKey::from_text(&w.bob.view_key().to_text()).unwrap();
    let got = vk.received(&c.blocks[1..]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].note.value, 100 * LTNS);
    assert_eq!(format_payment_id(&got[0].payment_id), "trade-5");
    assert_eq!((got[0].block_number, got[0].tx_index, got[0].output), (1, 0, 0));
    // Alice's own key only sees her change, which carries no ID.
    let mine = w.alice.view_key().received(&c.blocks[1..]);
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].payment_id, NO_PAYMENT_ID);
    assert_eq!(mine[0].output, 1);
    // A stranger's key sees nothing.
    assert!(Keys::from_seed("stranger").view_key().received(&c.blocks[1..]).is_empty());

    // The receipt made by the recipient and the one made by the sender are the same proof.
    let from_recv = PaymentProof::from_received(&c, &got[0]).unwrap();
    let from_sent = PaymentProof::from_sent(&c, &rec).unwrap();
    assert_eq!(from_recv, from_sent);
    let v = from_recv.verify(&c).unwrap();
    assert_eq!((v.value, v.owner, v.block_number), (100 * LTNS, fr_to_bytes(&w.bob.address().owner), 1));
    assert_eq!(PaymentProof::from_text(&from_recv.to_text()), Some(from_recv));
    assert!(PaymentProof::from_text("latens-proof1:00").is_none());

    // Any change to the proof is caught.
    let tweaks: Vec<(&str, PaymentProof)> = vec![
        ("amount", PaymentProof { value: from_recv.value + 1, ..from_recv }),
        ("recipient", PaymentProof { owner: fr_to_bytes(&w.alice.address().owner), ..from_recv }),
        ("blind", PaymentProof { blind: fr_to_bytes(&Fr::from(5u64)), ..from_recv }),
        ("block hash", PaymentProof { block_hash: [1u8; 32], ..from_recv }),
        ("output", PaymentProof { output: 1, ..from_recv }),
        ("output out of range", PaymentProof { output: 9, ..from_recv }),
        ("tx index", PaymentProof { tx_index: 3, ..from_recv }),
        ("block number", PaymentProof { block_number: 9, ..from_recv }),
    ];
    for (what, p) in tweaks {
        assert!(p.verify(&c).is_err(), "a proof with a changed {what} was accepted");
    }
    // A payment that is not in a block yet cannot be proven.
    let lonely = SentRecord { tx_id: [9u8; 32], ..rec };
    assert!(PaymentProof::from_sent(&c, &lonely).is_none());
}

// ---------------- audit fixes (chain-bound signatures, cheap reorg gate) ----------------

#[test]
fn signatures_from_another_chain_never_count_here() {
    // Same validator keys, different chain (think: a test network). A real double-sign
    // THERE is valid evidence there, but must be worthless HERE.
    let w = world();
    let c = mock_chain(&w);
    let mut other_spec = w.spec.clone();
    other_spec.chain_id = "some-test-network".into();
    let x1 = Blockchain::new(Arc::new(AcceptAll), other_spec.clone()).unwrap();
    let x2 = Blockchain::new(Arc::new(AcceptAll), other_spec).unwrap();
    let ts = G0 + SLOT;
    let s = &w.signers[x1.proposer_index_at(ts)];
    let tx = fake_tx(&x2, 1, LTNS);
    let a = x1.build_block(s, vec![], ts).unwrap();
    let b = x2.build_block(s, vec![tx], ts).unwrap();
    let slot = x1.slot_of(ts);
    let e = Equivocation::new(s.verifying_key().to_bytes(), slot, a.header.clone(), b.header.clone());
    assert!(x1.verify_evidence(&e, slot).is_ok(), "valid evidence on its own chain");
    assert_eq!(c.verify_evidence(&e, slot), Err(EvidenceError::BadSignature));
}

#[test]
fn junk_reorg_branch_is_refused_before_any_rewind() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counting(Arc<AtomicUsize>);
    impl ProofVerifier for Counting {
        fn verify(&self, _: &ZKTransaction) -> bool {
            self.0.fetch_add(1, Ordering::SeqCst);
            true
        }
    }
    let w = world();
    let checks = Arc::new(AtomicUsize::new(0));
    let mut a = Blockchain::new(Arc::new(Counting(checks.clone())), w.spec.clone()).unwrap();
    for i in 1..=20u64 {
        let tx = fake_tx(&a, i, LTNS);
        step(&w, &mut a, vec![tx], G0 + SLOT * i);
    }
    // A competing branch from height 17 (our snapshot is at 16, so a real reorg would
    // replay our block 17 and its proof first).
    let mut b = mock_chain(&w);
    for blk in &a.blocks[1..=17] {
        b.apply_block(blk, far_future()).unwrap();
    }
    let mut branch = Vec::new();
    for k in 1..=4u64 {
        let ts = G0 + SLOT * (100 + k);
        branch.push(step(&w, &mut b, vec![], ts));
    }
    // Junk signature on the LAST block: links stay intact, so only a signature check notices.
    branch[3].header.validator_signature[0] ^= 1;
    let before = (a.tip_hash(), a.state.state_root(), a.blocks.len());
    let used = checks.load(Ordering::SeqCst);
    let err = a.reorg(17, &branch, far_future()).unwrap_err();
    assert_eq!(err, ReorgError::InvalidBlock { height: 21, err: BlockError::BadSignature });
    assert_eq!(checks.load(Ordering::SeqCst), used, "no proof was re-checked for a junk branch");
    assert_eq!(before, (a.tip_hash(), a.state.state_root(), a.blocks.len()));
    // A branch signed by an outsider (not a validator) is refused the same way.
    let outsider = vkey(200);
    let mut forged = branch.clone();
    {
        use ed25519_dalek::Signer;
        let gid = a.spec().id();
        forged[3].header.validator_signature =
            outsider.sign(&forged[3].header.signed_message(&gid)).to_bytes().to_vec();
    }
    assert!(matches!(a.reorg(17, &forged, far_future()), Err(ReorgError::InvalidBlock { height: 21, .. })));
    assert_eq!(checks.load(Ordering::SeqCst), used);
}

// ---------------- fuzzing (plain Rust; no extra tools needed) ----------------
// Quick run happens with every `cargo test`. To hammer harder:
//   LATENS_FUZZ_ITERS=200000 cargo test --release fuzz_ -- --nocapture
// Use a different LATENS_FUZZ_SEED to explore different inputs; a failure prints the seed.

fn fuzz_iters(default: usize) -> usize {
    std::env::var("LATENS_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn fuzz_rng() -> rand_chacha::ChaCha20Rng {
    use rand::SeedableRng;
    let seed: u64 = std::env::var("LATENS_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    println!("fuzz seed = {seed} (re-run a failure with LATENS_FUZZ_SEED={seed})");
    rand_chacha::ChaCha20Rng::seed_from_u64(seed)
}

/// A few random edits: bit flips, byte overwrites, "interesting" values, inserts, deletes.
/// Only positions below `limit` are touched (so we hit the real message, not the padding).
fn fuzz_mutate(rng: &mut rand_chacha::ChaCha20Rng, data: &mut Vec<u8>, limit: usize, resize: bool) {
    use rand::Rng;
    let edits = rng.gen_range(1..=8);
    for _ in 0..edits {
        let lim = limit.min(data.len());
        if lim == 0 {
            data.push(rng.gen());
            continue;
        }
        let i = rng.gen_range(0..lim);
        match rng.gen_range(0..7) {
            0 => data[i] ^= 1u8 << rng.gen_range(0..8),
            1 => data[i] = rng.gen(),
            2 => data[i] = [0u8, 1, 0x7f, 0x80, 0xff][rng.gen_range(0..5)],
            3 => {
                // Big length-like values (u32/u64 boundaries).
                for k in 0..rng.gen_range(1..=8) {
                    if i + k < data.len() {
                        data[i + k] = 0xff;
                    }
                }
            }
            4 if resize => data.insert(i, rng.gen()),
            5 if resize => {
                data.remove(i);
            }
            _ => data[i] = data[rng.gen_range(0..lim)],
        }
    }
}

#[test]
fn fuzz_decode_frame_never_panics() {
    use rand::Rng;
    let w = world();
    let mut c = mock_chain(&w);
    let tx = fake_tx(&c, 1, LTNS);
    let b1 = step(&w, &mut c, vec![tx.clone()], G0 + SLOT);
    let seeds: Vec<Vec<u8>> = vec![
        Msg::GetPeers,
        Msg::Peers(vec!["abcdefghijklmnop.b32.i2p:0".into(), "[200::1]:9000".into()]),
        Msg::GetBlocks { from_height: 7 },
        Msg::Block(b1.clone()),
        Msg::Blocks(vec![b1.clone(), b1.clone()]),
        Msg::Tx(tx.clone()),
        Msg::Stem { tx: tx.clone(), hops: 3 },
        Msg::Relay { tx, hops: 1 },
        Msg::Cover(vec![7; 100]),
    ]
    .iter()
    .map(|m| encode_frame(m).expect("encode"))
    .collect();
    let mut rng = fuzz_rng();
    for i in 0..fuzz_iters(20_000) {
        let mut data: Vec<u8> = if i % 5 == 0 {
            let len = rng.gen_range(0..4096);
            (0..len).map(|_| rng.gen()).collect()
        } else {
            seeds[rng.gen_range(0..seeds.len())].clone()
        };
        let limit = if data.len() >= 8 && rng.gen_bool(0.8) {
            // Mostly aim at the header + body, not the zero padding.
            8 + u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize
        } else {
            data.len()
        };
        fuzz_mutate(&mut rng, &mut data, limit, true);
        // Must never panic. A successful parse must stay inside the input and survive a
        // re-encode / re-decode round trip.
        if let Ok((msg, total)) = decode_frame(&data) {
            assert!(4 + total <= data.len(), "frame claims more bytes than it was given");
            let again = encode_frame(&msg).expect("re-encode what we just decoded");
            decode_frame(&again).expect("round trip");
        }
    }
}

/// The chain + the next valid block (with txs, a fee reward and a vault release).
fn fuzz_fixture(w: &World) -> (Blockchain, Block, u64) {
    let mut c = mock_chain(w);
    for i in 1..=3u64 {
        let tx = fake_tx(&c, i, LTNS);
        step(w, &mut c, vec![tx], G0 + SLOT * i);
    }
    let ts = G0 + QUARTER_SECS; // crosses a quarter: the block must mint a vault release
    let txs = vec![fake_tx(&c, 9, 2 * LTNS), fake_tx(&c, 10, LTNS)];
    let good = c.build_block(&w.signers[c.proposer_index_at(ts)], txs, ts).unwrap();
    (c, good, ts)
}

#[test]
fn fuzz_apply_block_from_mangled_network_bytes() {
    // An outsider's view: random damage to a real block as it travels over the wire.
    let w = world();
    let (mut c, good, ts) = fuzz_fixture(&w);
    let good_bytes = bincode::serialize(&good).unwrap();
    let frame = encode_frame(&Msg::Block(good.clone())).unwrap();
    let body_end = 8 + u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
    let tip = c.tip_hash();
    let mut rng = fuzz_rng();
    let mut parsed = 0usize;
    for _ in 0..fuzz_iters(5_000) {
        let mut data = frame.clone();
        fuzz_mutate(&mut rng, &mut data, body_end, false);
        let Ok((Msg::Block(b), _)) = decode_frame(&data) else { continue };
        parsed += 1;
        match c.apply_block(&b, ts) {
            Err(_) => assert_eq!(c.tip_hash(), tip, "a rejected block must leave the chain untouched"),
            Ok(()) => {
                assert_eq!(bincode::serialize(&b).unwrap(), good_bytes, "accepted a CHANGED block");
                assert!(c.supply().is_consistent());
                c = fuzz_fixture(&w).0;
            }
        }
    }
    println!("{parsed} mangled frames still parsed as a block; none was wrongly accepted");
}

#[test]
fn fuzz_apply_block_from_a_lying_proposer() {
    // An insider's view: the scheduled proposer edits its own block, fixes up the roots and
    // signs it properly. Every edit that breaks the money rules must be caught.
    use rand::Rng;
    let w = world();
    let (mut c, good, ts) = fuzz_fixture(&w);
    let good_bytes = bincode::serialize(&good).unwrap();
    let tip = c.tip_hash();
    let mut rng = fuzz_rng();
    for _ in 0..fuzz_iters(5_000) {
        let mut b = good.clone();
        let delta = [1u64, u64::MAX, 1 << 63, LTNS, rng.gen()][rng.gen_range(0..5)];
        // Some edits are honestly valid: a timestamp nudge inside the same slot, or a
        // different nullifier (in real life the zk proof pins it; this mock verifier doesn't).
        let mut may_be_valid = false;
        match rng.gen_range(0..14) {
            0 => b.header.fees = b.header.fees.wrapping_add(delta),
            1 => b.header.burned = b.header.burned.wrapping_add(delta),
            2 => b.header.vault_released = b.header.vault_released.wrapping_add(delta),
            3 => b.header.total_released = b.header.total_released.wrapping_add(delta),
            4 => b.header.total_burned = b.header.total_burned.wrapping_add(delta),
            5 => b.header.state_root[rng.gen_range(0..32)] ^= 1 << rng.gen_range(0..8),
            6 => {
                let i = rng.gen_range(0..b.mints.len());
                b.mints[i].value = b.mints[i].value.wrapping_add(delta);
            }
            7 => {
                let i = rng.gen_range(0..b.mints.len());
                b.mints[i].owner[rng.gen_range(0..32)] ^= 1;
            }
            8 => {
                let (i, j) = (rng.gen_range(0..b.mints.len()), rng.gen_range(0..b.mints.len()));
                match rng.gen_range(0..3) {
                    0 => b.mints.swap(i, j),
                    1 => {
                        b.mints.remove(i);
                    }
                    _ => b.mints.push(b.mints[i].clone()),
                }
            }
            9 => {
                let i = rng.gen_range(0..b.transactions.len());
                match rng.gen_range(0..3) {
                    0 => {
                        b.transactions.remove(i);
                    }
                    1 => b.transactions.push(b.transactions[i].clone()),
                    _ => b.transactions[i].priority_fee = b.transactions[i].priority_fee.wrapping_add(delta),
                }
            }
            10 => {
                let i = rng.gen_range(0..b.transactions.len());
                b.transactions[i].nullifiers[rng.gen_range(0..2)][rng.gen_range(0..32)] ^= 1;
                may_be_valid = true;
            }
            11 => b.header.block_number = b.header.block_number.wrapping_add(delta),
            12 => b.header.parent_hash[rng.gen_range(0..32)] ^= 1,
            _ => {
                b.header.timestamp = b.header.timestamp.wrapping_add(delta);
                may_be_valid = true;
            }
        }
        if rng.gen_bool(0.8) {
            b.header.tx_root = compute_tx_root(&b.transactions);
            b.header.mint_root = compute_mint_root(&b.mints);
        }
        resign(&w, &c, &mut b);
        match c.apply_block(&b, ts) {
            Err(_) => assert_eq!(c.tip_hash(), tip, "a rejected block must leave the chain untouched"),
            Ok(()) => {
                assert!(
                    may_be_valid || bincode::serialize(&b).unwrap() == good_bytes,
                    "accepted a changed block"
                );
                assert!(c.supply().is_consistent());
                c = fuzz_fixture(&w).0;
            }
        }
    }
}

// ---------------- red-team fixes (Nov 25 2026) ----------------

#[test]
fn isolated_validator_rejoins_the_majority_after_a_long_partition() {
    // A network split: validator 2 is cut off and keeps building alone (its slots only), while
    // validators 0 and 1 keep building together. Long enough that the lone branch is far past
    // FINALITY_DEPTH. Depth alone used to make it final, so it could never rejoin: a permanent split.
    let w = world();
    let mut lone = mock_chain(&w);
    let mut majority = mock_chain(&w);
    let mut s = 1u64;
    while lone.tip_height() < 100 {
        let ts = G0 + s * SLOT;
        if s % 3 == 2 {
            step(&w, &mut lone, vec![], ts);
        } else {
            step(&w, &mut majority, vec![], ts);
        }
        s += 1;
    }
    assert!(majority.tip_height() > lone.tip_height());
    assert_eq!(lone.finalized_height(), 0, "one validator alone can never finalize");
    assert_eq!(majority.finalized_height(), majority.tip_height() - FINALITY_DEPTH);
    let orphaned = lone.reorg(0, &majority.blocks[1..], far_future()).expect("rejoins the majority");
    assert_eq!(orphaned.len(), 100);
    assert_eq!(lone.tip_hash(), majority.tip_hash());
    assert_eq!(lone.state.state_root(), majority.state.state_root());
    // ...while a normal, fully shared chain still finalizes exactly at FINALITY_DEPTH.
    let mut full = mock_chain(&w);
    for i in 1..=(FINALITY_DEPTH + 10) {
        step(&w, &mut full, vec![], G0 + i * SLOT);
    }
    assert_eq!(full.finalized_height(), 10);
}

#[test]
fn a_nearly_full_note_tree_never_stops_block_production() {
    // Under test the tree holds only 2^8 = 256 notes, so it is easy to fill. A proposer used to pick
    // txs without checking the room left, the block then failed with TreeFull, and no block could be
    // made again: the chain halted for good.
    let w = world();
    let mut c = mock_chain(&w);
    let mut seed = 1u64;
    let mut ts = G0;
    while c.state.tree.len() < 150 {
        ts += SLOT;
        let txs: Vec<_> = (0..10)
            .map(|_| {
                seed += 1;
                fake_tx(&c, seed, LTNS)
            })
            .collect();
        step(&w, &mut c, txs, ts);
    }
    let before = c.state.tree.len();
    let room = (MerkleTree::CAPACITY - (before + 3 + MAX_CLAIMS_PER_BLOCK)) / 2;
    let cands: Vec<_> = (0..50)
        .map(|_| {
            seed += 1;
            fake_tx(&c, seed, LTNS)
        })
        .collect();
    let q = G0 + QUARTER_SECS; // crosses a quarter: this block must also mint a vault release
    let b = c.build_block(&w.signers[c.proposer_index_at(q)], cands, q).expect("still builds");
    assert_eq!(b.transactions.len(), room);
    c.apply_block(&b, q).unwrap();
    // No room for txs at all now, but blocks (and the next vault release) keep coming.
    for k in 1..=3u64 {
        let t = q + k * QUARTER_SECS;
        seed += 1;
        let tx = fake_tx(&c, seed, LTNS);
        let b = c.build_block(&w.signers[c.proposer_index_at(t)], vec![tx], t).expect("still builds");
        assert!(b.transactions.is_empty());
        c.apply_block(&b, t).unwrap();
    }
}

// ---------------- v0.10: post-quantum (hybrid X25519 + ML-KEM-768) memos ----------------

#[test]
fn base58_and_fingerprint_basics() {
    use crate::wallet::{base58_decode, base58_encode};
    assert_eq!(base58_encode(b""), "");
    assert_eq!(base58_encode(&[0]), "1");
    assert_eq!(base58_encode(&[0, 0, 1]), "112");
    assert_eq!(base58_encode(b"hello world"), "StV1DL6CwTryKyV");
    assert_eq!(base58_encode(b"Hello World!"), "2NEpo7TZRRrLZSi2U");
    for data in [&b""[..], &[0, 0, 0, 7][..], &[255; 40][..], b"latens"] {
        assert_eq!(base58_decode(&base58_encode(data)).unwrap(), data);
    }
    assert!(base58_decode("0OIl").is_none(), "letters outside the alphabet are refused");
    let a = Keys::from_seed("fp").address();
    let fp = a.fingerprint();
    assert_eq!(fp.len(), 19);
    assert_eq!(fp.matches('-').count(), 3);
    assert_eq!(fp, Keys::from_seed("fp").address().fingerprint(), "stable");
    assert_ne!(fp, a.short().fingerprint(), "long and short forms have different fingerprints");
}

#[test]
fn long_address_round_trip_and_checks() {
    use crate::wallet::{KEM_PK_LEN, LONG_ADDRESS_PREFIX};
    let k = Keys::from_seed("long address");
    let a = k.address();
    assert!(a.kem_pk.is_some());
    let text = a.to_text();
    assert!(text.starts_with(LONG_ADDRESS_PREFIX));
    assert!((1650..1760).contains(&text.len()), "about 1,700 characters, got {}", text.len());
    assert_eq!(Address::parse(&text), Ok((a, true)));
    assert_eq!(Address::parse(&format!("  {text}\n")), Ok((a, true)), "spaces around are fine");
    // Short form still works and is the same wallet.
    let short = Address::parse(&a.to_hex()).unwrap().0;
    assert!(short.kem_pk.is_none() && short.same_wallet(&a) && short == a.short());
    // Any changed character fails the checksum (or the alphabet).
    for i in [LONG_ADDRESS_PREFIX.len(), text.len() / 2, text.len() - 1] {
        let mut b = text.clone().into_bytes();
        b[i] = if b[i] == b'2' { b'3' } else { b'2' };
        assert!(Address::parse(std::str::from_utf8(&b).unwrap()).is_err(), "typo at {i} accepted");
    }
    assert!(Address::parse(&text[..text.len() - 5]).is_err(), "cut short");
    assert!(Address::parse("ltnsq").is_err());
    // A payload with a correct checksum but a bad ML-KEM key is refused too.
    let mut payload = Vec::new();
    payload.extend_from_slice(&fr_to_bytes(&a.owner));
    payload.extend_from_slice(&a.enc_pk);
    payload.extend_from_slice(&[0xffu8; KEM_PK_LEN]);
    let d = blake3::derive_key("latens long address checksum v1", &payload);
    payload.extend_from_slice(&d[..4]);
    let forged = format!("{LONG_ADDRESS_PREFIX}{}", crate::wallet::base58_encode(&payload));
    assert!(Address::parse(&forged).is_err(), "invalid ML-KEM key refused");
}

#[test]
fn kem_key_comes_from_the_spending_key_and_survives_files_and_phrases() {
    let k = Keys::from_seed("kem file");
    let again = Keys::from_bytes(&k.to_bytes()).unwrap();
    assert_eq!(again.address(), k.address(), "wallet file (unchanged format) restores the ML-KEM key");
    let p1 = crate::phrase::keys_from_entropy(&[3u8; 32]);
    let p2 = crate::phrase::keys_from_entropy(&[3u8; 32]);
    assert_eq!(p1.address().to_text(), p2.address().to_text(), "the 24 words restore the long address");
    assert_ne!(Keys::from_seed("a").address().kem_pk, Keys::from_seed("b").address().kem_pk);
}

#[test]
fn memos_of_both_formats_open_only_for_their_owner() {
    use crate::wallet::{decrypt_memo_for_test, encrypt_memo, MemoFormat, MEMO_LEN_V1, MEMO_LEN_V2};
    let mut rng = crate::net::os_rng();
    let bob = Keys::from_seed("memo bob");
    let eve = Keys::from_seed("memo eve");
    let blind = Fr::from(77u64);
    let id = crate::wallet::parse_payment_id("inv-9").unwrap();
    for format in [MemoFormat::Classic, MemoFormat::Hybrid] {
        for to in [bob.address(), bob.address().short()] {
            let m = encrypt_memo(&mut rng, &to, 1234, &blind, &id, format).unwrap();
            assert_eq!(m.len(), if format == MemoFormat::Hybrid { MEMO_LEN_V2 } else { MEMO_LEN_V1 });
            let got = decrypt_memo_for_test(&bob, &m).expect("owner opens it");
            assert_eq!(got.0, 1234);
            assert!(got.1 == blind && got.2 == id);
            assert!(decrypt_memo_for_test(&eve, &m).is_none(), "someone else can't");
            let mut bad = m.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(decrypt_memo_for_test(&bob, &bad).is_none(), "tampering is caught");
        }
    }
    // A hybrid memo to the LONG address needs the ML-KEM key: an old v1 viewing key can't open it.
    let m = encrypt_memo(&mut rng, &bob.address(), 5, &blind, &id, MemoFormat::Hybrid).unwrap();
    let v1_text = {
        let t = bob.view_key().to_text();
        format!("latens-view1:{}", &t.strip_prefix("latens-view2:").unwrap()[..128])
    };
    let v1 = crate::wallet::ViewKey::from_text(&v1_text).unwrap();
    assert!(v1.open_memo_for_test(&m).is_none());
    assert!(bob.view_key().open_memo_for_test(&m).is_some());
}

/// A chain that switches to hybrid memos at block 3: classic txs before, hybrid after; old
/// short addresses, long addresses and viewing keys all keep working.
#[test]
fn hybrid_memos_activate_at_the_chosen_height() {
    use crate::wallet::{MemoFormat, MEMO_LEN_V1, MEMO_LEN_V2};
    let ps = real_ps();
    let w = world();
    let mut c = Blockchain::new(ps.clone(), w.spec.clone()).unwrap();
    assert_eq!(c.hybrid_memo_height(), u64::MAX, "test chains start without it");
    c.set_hybrid_memo_height(3).unwrap();
    let mut rng = crate::net::os_rng();
    let carol = Keys::from_seed("pq carol");
    let mut alice = Wallet::new(w.alice.clone());

    // Block 1: classic.
    alice.sync(&c);
    assert_eq!(alice.memo_format(), MemoFormat::Classic);
    let tx1 = alice.send(&ps, &c.state.tree, &carol.address(), 10 * LTNS, LTNS / 1000, &mut rng).unwrap();
    assert!(tx1.memos.iter().all(|m| m.len() == MEMO_LEN_V1));
    step(&w, &mut c, vec![tx1], G0 + SLOT);

    // Block 2: a classic tx built now would be fine; keep one aside to try after the switch.
    // (an old payment that arrived stays in the outbox; remember it for the check after the switch)
    let arrived = c.blocks[1].transactions[0].clone();
    alice.sync(&c);
    let late_classic = alice.send(&ps, &c.state.tree, &carol.address(), LTNS, LTNS / 1000, &mut rng).unwrap();
    step(&w, &mut c, vec![], G0 + SLOT * 2);

    // Block 3 needs hybrid memos: the mempool rule already says so, and the old tx is refused.
    assert_eq!(c.next_memo_format(), MemoFormat::Hybrid);
    assert!(matches!(c.state.validate_tx_cheap(&late_classic), Err(TxError::BadMemoLength)));
    // The wallet says "cancelled, send it again" only about the one that never arrived. (Both have the old
    // memo length; telling people to repeat a payment that did arrive would make them pay twice.)
    for online in [true, false] {
        assert_eq!(crate::sent_tx_fate(&c.state, &arrived, online), crate::SentTx::Finished);
        assert_eq!(crate::sent_tx_fate(&c.state, &late_classic, online), crate::SentTx::CancelledAtSwitch);
    }
    alice.sync(&c);
    assert_eq!(alice.memo_format(), MemoFormat::Hybrid);
    let to_long = alice.send(&ps, &c.state.tree, &carol.address(), 20 * LTNS, LTNS / 1000, &mut rng).unwrap();
    assert!(to_long.memos.iter().all(|m| m.len() == MEMO_LEN_V2));
    // A block that sneaks in a classic tx at height 3 is invalid for every node.
    {
        let mut other = Blockchain::new(ps.clone(), w.spec.clone()).unwrap();
        other.set_hybrid_memo_height(3).unwrap();
        for b in &c.blocks[1..] {
            other.apply_block(b, b.header.timestamp).unwrap();
        }
        let mut cheat = Blockchain::new(ps.clone(), w.spec.clone()).unwrap(); // no activation
        for b in &c.blocks[1..] {
            cheat.apply_block(b, b.header.timestamp).unwrap();
        }
        let ts = G0 + SLOT * 3;
        let bad = cheat.build_block(&w.signers[cheat.proposer_index_at(ts)], vec![late_classic.clone()], ts).unwrap();
        assert_eq!(bad.transactions.len(), 1);
        assert!(other.apply_block(&bad, ts).is_err(), "classic memos after the height are refused");
    }
    step(&w, &mut c, vec![to_long], G0 + SLOT * 3);

    // Block 4: pay carol's OLD short address (hybrid length, X25519 only).
    alice.sync(&c);
    let to_short = alice.send(&ps, &c.state.tree, &carol.address().short(), 30 * LTNS, LTNS / 1000, &mut rng).unwrap();
    assert!(to_short.memos.iter().all(|m| m.len() == MEMO_LEN_V2), "same length whatever the address");
    step(&w, &mut c, vec![to_short], G0 + SLOT * 4);

    let mut cw = Wallet::new(carol.clone());
    cw.sync(&c);
    assert_eq!(cw.balance(), 60 * LTNS as u128, "classic + hybrid(long) + hybrid(short) all arrive");
    // Her new viewing key sees all three; an old v1 key misses only the long-address one.
    let vk2 = crate::wallet::ViewKey::from_text(&carol.view_key().to_text()).unwrap();
    assert_eq!(vk2.received(&c.blocks[1..]).len(), 3);
    let t = carol.view_key().to_text();
    let vk1 = crate::wallet::ViewKey::from_text(&format!("latens-view1:{}", &t.strip_prefix("latens-view2:").unwrap()[..128])).unwrap();
    assert_eq!(vk1.received(&c.blocks[1..]).len(), 2);
    // Carol spends a hybrid-era note; alice's change notes keep working too.
    let back = cw.send(&ps, &c.state.tree, &w.alice.address(), 5 * LTNS, LTNS / 1000, &mut rng).unwrap();
    step(&w, &mut c, vec![back], G0 + SLOT * 5);
    alice.sync(&c);
    assert!(alice.balance() > 0);
    assert!(c.supply().is_consistent());
    // A hybrid tx still fits one padded tx frame.
    let frame = encode_frame(&Msg::Tx(c.blocks[5].transactions[0].clone())).unwrap();
    assert!(frame.len() <= 4 + 8 * 1024, "hybrid tx frame {} bytes", frame.len());
}

#[test]
fn mainnet_activation_height_cannot_be_overridden() {
    let mut w = world();
    w.spec.chain_id = MAINNET_CHAIN_ID.into();
    let mut c = mock_chain(&w);
    assert_eq!(c.hybrid_memo_height(), MAINNET_HYBRID_MEMO_HEIGHT);
    assert!(c.set_hybrid_memo_height(1).is_err());
    assert_eq!(default_hybrid_memo_height("anything-else"), u64::MAX);
    assert_eq!(default_hybrid_memo_height(TESTNET_CHAIN_ID), TESTNET_HYBRID_MEMO_HEIGHT);
}

// ======================= security review (Dec 2026) regression tests, test-only =======================

fn rt2_tx(chain: &Blockchain, seed: u64, memo_len: usize) -> ZKTransaction {
    let mut t = fake_tx(chain, seed, LTNS / 1000);
    t.memos = [vec![0u8; memo_len], vec![0u8; memo_len]];
    t
}


/// RT2 (SOUND check): reorgs across the hybrid activation height use each block's own memo
/// rule; a failed reorg restores the mempool memo rule; a successful one sets it for the tip.
#[test]
fn rt2_sound_reorg_across_hybrid_activation_height() {
    use crate::wallet::{MEMO_LEN_V1, MEMO_LEN_V2};
    let w = world();
    let (mut a, mut b, _) = forked_pair(&w, 2);
    a.set_hybrid_memo_height(4).unwrap();
    b.set_hybrid_memo_height(4).unwrap();
    let base = a.tip().header.timestamp;
    // A: block 3 (classic tx). Its next block (4) needs hybrid.
    let t1 = rt2_tx(&a, 1, MEMO_LEN_V1);
    step(&w, &mut a, vec![t1], base + SLOT);
    assert_eq!(a.state.memo_len, MEMO_LEN_V2);
    // B: blocks 3 (classic), 4, 5 (hybrid) in later slots.
    let mut ts = base + 2 * SLOT;
    let mut branch = vec![];
    for (i, len) in [MEMO_LEN_V1, MEMO_LEN_V2, MEMO_LEN_V2].into_iter().enumerate() {
        let t = rt2_tx(&b, 10 + i as u64, len);
        let blk = step(&w, &mut b, vec![t], ts);
        assert_eq!(blk.transactions.len(), 1);
        branch.push(blk);
        ts += SLOT;
    }
    // A bad branch: same as B but block 4 carries a CLASSIC tx (built by a node without activation).
    let mut cheat = mock_chain(&w);
    for blk in &b.blocks[1..=3] {
        cheat.apply_block(blk, blk.header.timestamp).unwrap();
    }
    let t50 = rt2_tx(&cheat, 50, MEMO_LEN_V1);
    let bad4 = step(&w, &mut cheat, vec![t50], branch[1].header.timestamp);
    assert_eq!(bad4.transactions.len(), 1);
    let bad5 = step(&w, &mut cheat, vec![], branch[2].header.timestamp);
    let before = (a.tip_hash(), a.state.state_root(), a.state.memo_len);
    let r = a.reorg(2, &[branch[0].clone(), bad4, bad5], far_future());
    assert!(matches!(r, Err(ReorgError::InvalidBlock { height: 4, err: BlockError::Tx(TxError::BadMemoLength) })), "{r:?}");
    assert_eq!((a.tip_hash(), a.state.state_root(), a.state.memo_len), before, "failed reorg leaves A untouched");
    // The good branch is adopted and A ends exactly where B is.
    a.reorg(2, &branch, far_future()).unwrap();
    assert_eq!(a.tip_hash(), b.tip_hash());
    assert_eq!(a.state.state_root(), b.state.state_root());
    assert_eq!(a.state.memo_len, MEMO_LEN_V2);
    assert!(a.supply().is_consistent());
}

