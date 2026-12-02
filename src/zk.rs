//! Zero-knowledge layer: Halo2 (inner-product-argument commitments) over the Pasta curves.
//!
//! TRANSPARENT: there is no trusted setup, no ceremony and no toxic waste. The public
//! parameters are a deterministic function of the circuit size `K`, and the proving /
//! verifying keys are a deterministic function of (parameters, circuit). Every node derives
//! the same keys at startup; `ProofSystem::fingerprint` lets operators compare them.
//!
//! The statement proven by every transaction (2 inputs, 2 outputs, fixed shape):
//!   * each input note is bound to a secret key `nk` (owner = H(nk, OWNER_TAG));
//!   * its nullifier is H(nk, rho) and equals the public nullifier;
//!   * it is a member of the Merkle tree with the public anchor, OR has value 0 (a dummy);
//!   * output rho is forced: H(first_nullifier, RHO_TAG + j), so output rhos never collide;
//!   * output commitments equal the public commitments;
//!   * every value is a 64-bit integer and  sum(inputs) = sum(outputs) + fee  (no wrap-around);
//!   * the memo commitment is a public input, so a relayer cannot swap encrypted memos.
//!
//! Hash: Poseidon (P128Pow5T3, width 3, rate 2, ConstantLength<2>) over Pallas::Base,
//! both natively and in-circuit. The circuit has ONE fixed shape for every witness: dummy
//! inputs are handled with an arithmetic gate (`value * (root - anchor) = 0`), never with
//! Rust-side branching on witness data.
//!
//! STATUS: unaudited. See README.md.

use ff::{Field, FromUniformBytes, PrimeField};
use halo2_gadgets::poseidon::{
    primitives::{self as poseidon, ConstantLength, P128Pow5T3},
    Hash as PoseidonHash, Pow5Chip, Pow5Config,
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    pasta::{pallas, EqAffine},
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error, Expression, Fixed, Instance, ProvingKey, Selector,
        SingleVerifier,
    },
    poly::{commitment::Params, Rotation},
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use rand::{CryptoRng, RngCore};

// ------------------------------------------------------------
// Parameters
// ------------------------------------------------------------
pub type Fr = pallas::Base;

pub const N_IN: usize = 2;
pub const N_OUT: usize = 2;
/// 2^32 (~4.3 billion) note slots. It was 20 (~1 million): at the minimum relay fee an attacker
/// could fill that for a few dollars of LTNS, and a full tree stops all payments for good.
pub const TREE_DEPTH: usize = if cfg!(test) { 8 } else { 32 };

/// log2(rows). ~84 Poseidon permutations (~70 rows each) plus 4 range checks need about
/// 6.3k rows at depth 32; 2^13 = 8192 still leaves headroom. If keygen reports `NotEnoughRowsAvailable`
/// after a circuit change, raise this by one.
pub const K: u32 = if cfg!(test) { 12 } else { 13 };

/// Upper bound on a serialized proof. Verification rejects anything larger before parsing.
/// Measured: ~3.2 KB at full size (depth 20, K=13). 4 KiB leaves ~25% headroom.
pub const MAX_PROOF_BYTES: usize = 4096;

/// Number of public inputs: anchor, 2 nullifiers, 2 output commitments, fee, memo commitment.
pub const N_PUBLIC: usize = 7;

// Domain tags. All distinct, so no two hash uses can ever be confused for each other.
const LEAF_TAG: u64 = 1;
const OWNER_TAG: u64 = 2;
const MINT_TAG: u64 = 3;
/// Output `j` uses tag RHO_TAG_BASE + j  (4 and 5).
const RHO_TAG_BASE: u64 = 4;

pub fn fr_to_bytes(x: &Fr) -> [u8; 32] {
    x.to_repr()
}

/// Canonical decoding only: values >= the field modulus are rejected.
pub fn fr_from_bytes(b: &[u8; 32]) -> Option<Fr> {
    Option::from(Fr::from_repr(*b))
}

pub fn random_fr<R: RngCore>(rng: &mut R) -> Fr {
    Fr::random(rng)
}

/// Wide reduction of 64 uniform bytes (used to turn a hash into a field element).
pub fn fr_from_uniform(wide: &[u8; 64]) -> Fr {
    Fr::from_uniform_bytes(wide)
}

// ------------------------------------------------------------
// Native Poseidon + tree helpers
// ------------------------------------------------------------
pub fn hash2(a: Fr, b: Fr) -> Fr {
    poseidon::Hash::<_, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([a, b])
}

pub fn leaf_hash(commitment: Fr) -> Fr {
    hash2(commitment, Fr::from(LEAF_TAG))
}

// ------------------------------------------------------------
// Keys & notes
//   nk     : secret spending key. Needed to compute nullifiers => needed to spend.
//   owner  : public tag H(nk, OWNER_TAG). Part of an address; the circuit binds notes to it.
// A payer only ever learns `owner`, never `nk`, so a payer cannot spend the note they sent,
// and cannot recognise when the recipient spends it.
// ------------------------------------------------------------
pub fn owner_of(nk: Fr) -> Fr {
    hash2(nk, Fr::from(OWNER_TAG))
}

/// rho of output `j` is forced by the circuit: H(first_nullifier, RHO_TAG_BASE + j).
/// Every accepted tx has a globally unique first nullifier, so output rhos never collide.
pub fn derive_rho(first_nullifier: Fr, j: usize) -> Fr {
    hash2(first_nullifier, Fr::from(RHO_TAG_BASE + j as u64))
}

/// Mint indices are offset far away from the small tags used by `derive_rho`. Without the
/// offset a prover could pick a dummy input with nk = MINT_TAG, rho = height, making its
/// nullifier equal the inner hash below, and then mint an output whose rho collides with a
/// public mint note ("faerie gold" griefing).
const MINT_INDEX_OFFSET: u64 = 1 << 32;

/// rho for consensus-created notes (genesis allocations at height 0, and per-block vault
/// releases / fee rewards). Unique per (height, index) and disjoint from `derive_rho`.
pub fn mint_rho(height: u64, index: u64) -> Fr {
    hash2(hash2(Fr::from(MINT_TAG), Fr::from(height)), Fr::from(MINT_INDEX_OFFSET + index))
}

#[derive(Clone, Copy, Debug)]
pub struct Note {
    pub value: u64,
    pub owner: Fr,
    pub rho: Fr,
    /// Sender-chosen randomness that hides the commitment (rho is publicly derivable).
    pub blind: Fr,
}

impl Note {
    /// A fresh note (e.g. a genesis allocation) with random rho and blind.
    pub fn new<R: RngCore>(value: u64, owner: Fr, rng: &mut R) -> Self {
        Self { value, owner, rho: random_fr(rng), blind: random_fr(rng) }
    }

    /// A public, consensus-created note: value and owner are public, blind is zero.
    /// Anyone can recompute its commitment, so supply stays auditable.
    pub fn mint(value: u64, owner: Fr, height: u64, index: u64) -> Self {
        Self { value, owner, rho: mint_rho(height, index), blind: Fr::ZERO }
    }

    /// An output note exactly as the circuit constructs it.
    pub fn output(value: u64, owner: Fr, blind: Fr, first_nullifier: Fr, j: usize) -> Self {
        Self { value, owner, rho: derive_rho(first_nullifier, j), blind }
    }

    pub fn commitment(&self) -> Fr {
        hash2(hash2(Fr::from(self.value), self.owner), hash2(self.rho, self.blind))
    }

    /// Only the holder of `nk` can compute this.
    pub fn nullifier(&self, nk: Fr) -> Fr {
        hash2(nk, self.rho)
    }
}

// ------------------------------------------------------------
// Witnesses
// ------------------------------------------------------------
#[derive(Clone)]
pub struct InputWitness {
    pub note: Note,
    pub nk: Fr,
    pub path: Vec<Fr>,
    pub index_bits: Vec<bool>,
}

impl InputWitness {
    pub fn real(note: Note, nk: Fr, index: usize, path: Vec<Fr>) -> Self {
        assert_eq!(path.len(), TREE_DEPTH);
        Self {
            note,
            nk,
            path,
            index_bits: (0..TREE_DEPTH).map(|i| (index >> i) & 1 == 1).collect(),
        }
    }

    /// Zero-value filler with its own throwaway key. Membership is waived for value 0.
    pub fn dummy<R: RngCore>(rng: &mut R) -> Self {
        let nk = random_fr(rng);
        let note = Note::new(0, owner_of(nk), rng);
        Self { note, nk, path: vec![Fr::ZERO; TREE_DEPTH], index_bits: vec![false; TREE_DEPTH] }
    }

    pub fn nullifier(&self) -> Fr {
        self.note.nullifier(self.nk)
    }
}

#[derive(Clone, Copy)]
pub struct OutputWitness {
    pub value: u64,
    pub owner: Fr,
    pub blind: Fr,
}

/// Public inputs in circuit/instance order.
pub fn public_inputs(
    anchor: &Fr,
    nullifiers: &[Fr; N_IN],
    out_cms: &[Fr; N_OUT],
    fee: u64,
    memo_commit: &Fr,
) -> [Fr; N_PUBLIC] {
    [
        *anchor,
        nullifiers[0],
        nullifiers[1],
        out_cms[0],
        out_cms[1],
        Fr::from(fee),
        *memo_commit,
    ]
}

// ------------------------------------------------------------
// Circuit
// ------------------------------------------------------------
#[derive(Clone)]
pub struct SpendConfig {
    adv: [Column<Advice>; 5],
    instance: Column<Instance>,
    s_swap: Selector,
    s_bit: Selector,
    s_sum: Selector,
    s_mem: Selector,
    poseidon: Pow5Config<Fr, 3, 2>,
}

/// `None` witnesses = the blank circuit used for key generation. The synthesized SHAPE is
/// identical either way: only assigned values differ.
#[derive(Clone, Default)]
pub struct SpendCircuit {
    pub inputs: Option<[InputWitness; N_IN]>,
    pub outputs: Option<[OutputWitness; N_OUT]>,
    /// The memo commitment. It is loaded as a witness and then constrained equal to public
    /// input 6, exactly like the nullifiers and output commitments, so a changed memo is
    /// rejected by both the MockProver tests and real verification.
    pub memo_commit: Option<Fr>,
}

impl SpendCircuit {
    pub fn blank() -> Self {
        Self::default()
    }
}

fn opt<T>(o: Option<T>) -> Value<T> {
    o.map_or_else(Value::unknown, Value::known)
}

type Cell = AssignedCell<Fr, Fr>;

/// Poseidon(a, b) in-circuit. Inputs are copy-constrained into the sponge.
fn hash_gadget(
    cfg: &SpendConfig,
    mut layouter: impl Layouter<Fr>,
    a: &Cell,
    b: &Cell,
) -> Result<Cell, Error> {
    let chip = Pow5Chip::construct(cfg.poseidon.clone());
    let hasher = PoseidonHash::<_, _, P128Pow5T3, ConstantLength<2>, 3, 2>::init(
        chip,
        layouter.namespace(|| "poseidon init"),
    )?;
    hasher.hash(layouter.namespace(|| "poseidon hash"), [a.clone(), b.clone()])
}

/// cm = H( H(value, owner), H(rho, blind) )
fn commitment_gadget(
    cfg: &SpendConfig,
    mut layouter: impl Layouter<Fr>,
    value: &Cell,
    owner: &Cell,
    rho: &Cell,
    blind: &Cell,
) -> Result<Cell, Error> {
    let vo = hash_gadget(cfg, layouter.namespace(|| "H(value, owner)"), value, owner)?;
    let rb = hash_gadget(cfg, layouter.namespace(|| "H(rho, blind)"), rho, blind)?;
    hash_gadget(cfg, layouter.namespace(|| "H(vo, rb)"), &vo, &rb)
}

/// Load up to 5 private field elements into one row (adv[0..n]).
fn assign_private(
    cfg: &SpendConfig,
    mut layouter: impl Layouter<Fr>,
    vals: &[Value<Fr>],
) -> Result<Vec<Cell>, Error> {
    layouter.assign_region(
        || "private witnesses",
        |mut region| {
            vals.iter()
                .enumerate()
                .map(|(i, v)| region.assign_advice(|| "w", cfg.adv[i], 0, || *v))
                .collect()
        },
    )
}

/// A witness constrained to be a 64-bit integer. Bits are decomposed MSB-first with a
/// Horner accumulator: acc_{i+1} = 2 * acc_i + bit_i. The RETURNED cell is the final
/// accumulator itself, so the value used everywhere else IS the range-checked value.
fn alloc_u64(
    cfg: &SpendConfig,
    mut layouter: impl Layouter<Fr>,
    v: Value<u64>,
) -> Result<Cell, Error> {
    layouter.assign_region(
        || "u64 range check",
        |mut region| {
            let mut acc = region.assign_advice_from_constant(|| "acc0", cfg.adv[0], 0, Fr::ZERO)?;
            for i in 0..64usize {
                cfg.s_bit.enable(&mut region, i)?;
                let bit = v.map(|x| (x >> (63 - i)) & 1);
                region.assign_advice(|| "bit", cfg.adv[1], i, || bit.map(Fr::from))?;
                let next = acc.value().copied().zip(bit).map(|(a, b)| a.double() + Fr::from(b));
                acc = region.assign_advice(|| "acc", cfg.adv[0], i + 1, || next)?;
            }
            Ok(acc)
        },
    )
}

/// One Merkle level: (left, right) = bit ? (sib, cur) : (cur, sib), with `bit` boolean.
fn swap_gadget(
    cfg: &SpendConfig,
    mut layouter: impl Layouter<Fr>,
    cur: &Cell,
    sib: Value<Fr>,
    bit: Value<bool>,
) -> Result<(Cell, Cell), Error> {
    layouter.assign_region(
        || "merkle swap",
        |mut region| {
            cfg.s_swap.enable(&mut region, 0)?;
            cur.copy_advice(|| "cur", &mut region, cfg.adv[0], 0)?;
            region.assign_advice(|| "sib", cfg.adv[1], 0, || sib)?;
            region.assign_advice(|| "bit", cfg.adv[2], 0, || bit.map(|b| Fr::from(b as u64)))?;
            let cv = cur.value().copied();
            let left = region.assign_advice(
                || "left",
                cfg.adv[3],
                0,
                || cv.zip(sib).zip(bit).map(|((c, s), b)| if b { s } else { c }),
            )?;
            let right = region.assign_advice(
                || "right",
                cfg.adv[4],
                0,
                || cv.zip(sib).zip(bit).map(|((c, s), b)| if b { c } else { s }),
            )?;
            Ok((left, right))
        },
    )
}

/// value * (root - anchor) = 0  : a real note must be in the tree; a zero-value note need not.
fn membership_gadget(
    cfg: &SpendConfig,
    mut layouter: impl Layouter<Fr>,
    value: &Cell,
    root: &Cell,
    anchor: &Cell,
) -> Result<(), Error> {
    layouter.assign_region(
        || "membership or dummy",
        |mut region| {
            cfg.s_mem.enable(&mut region, 0)?;
            value.copy_advice(|| "value", &mut region, cfg.adv[0], 0)?;
            root.copy_advice(|| "root", &mut region, cfg.adv[1], 0)?;
            anchor.copy_advice(|| "anchor", &mut region, cfg.adv[2], 0)?;
            Ok(())
        },
    )
}

impl Circuit<Fr> for SpendCircuit {
    type Config = SpendConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::blank()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> SpendConfig {
        let adv: [Column<Advice>; 5] = std::array::from_fn(|_| meta.advice_column());
        for c in adv {
            meta.enable_equality(c);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        // Poseidon columns.
        let state: [Column<Advice>; 3] = std::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a: [Column<Fixed>; 3] = std::array::from_fn(|_| meta.fixed_column());
        let rc_b: [Column<Fixed>; 3] = std::array::from_fn(|_| meta.fixed_column());
        // Needed both by Pow5Chip and by `assign_advice_from_constant` below.
        meta.enable_constant(rc_b[0]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial_sbox, rc_a, rc_b);

        let s_swap = meta.selector();
        let s_bit = meta.selector();
        let s_sum = meta.selector();
        let s_mem = meta.selector();

        // Merkle level: bit is boolean; (left, right) is (cur, sib) or (sib, cur).
        meta.create_gate("merkle swap", |meta| {
            let s = meta.query_selector(s_swap);
            let cur = meta.query_advice(adv[0], Rotation::cur());
            let sib = meta.query_advice(adv[1], Rotation::cur());
            let bit = meta.query_advice(adv[2], Rotation::cur());
            let left = meta.query_advice(adv[3], Rotation::cur());
            let right = meta.query_advice(adv[4], Rotation::cur());
            let one = Expression::Constant(Fr::ONE);
            vec![
                s.clone() * bit.clone() * (one - bit.clone()),
                s.clone() * (left.clone() - (cur.clone() + bit * (sib.clone() - cur.clone()))),
                s * (right - (sib + cur - left)),
            ]
        });

        // Range check: each row consumes one bit. acc_next = 2 * acc + bit, bit boolean.
        meta.create_gate("u64 bit accumulate", |meta| {
            let s = meta.query_selector(s_bit);
            let acc = meta.query_advice(adv[0], Rotation::cur());
            let bit = meta.query_advice(adv[1], Rotation::cur());
            let next = meta.query_advice(adv[0], Rotation::next());
            let one = Expression::Constant(Fr::ONE);
            vec![
                s.clone() * bit.clone() * (one - bit.clone()),
                s * (next - (acc.clone() + acc + bit)),
            ]
        });

        // Conservation: in0 + in1 = out0 + out1 + fee   (all terms are < 2^64, so no wrap).
        meta.create_gate("conservation", |meta| {
            let s = meta.query_selector(s_sum);
            let in0 = meta.query_advice(adv[0], Rotation::cur());
            let in1 = meta.query_advice(adv[1], Rotation::cur());
            let out0 = meta.query_advice(adv[2], Rotation::cur());
            let out1 = meta.query_advice(adv[3], Rotation::cur());
            let fee = meta.query_advice(adv[4], Rotation::cur());
            vec![s * (in0 + in1 - out0 - out1 - fee)]
        });

        // Membership-or-dummy: value * (root - anchor) = 0.
        meta.create_gate("membership or dummy", |meta| {
            let s = meta.query_selector(s_mem);
            let value = meta.query_advice(adv[0], Rotation::cur());
            let root = meta.query_advice(adv[1], Rotation::cur());
            let anchor = meta.query_advice(adv[2], Rotation::cur());
            vec![s * value * (root - anchor)]
        });

        SpendConfig { adv, instance, s_swap, s_bit, s_sum, s_mem, poseidon }
    }

    fn synthesize(&self, cfg: SpendConfig, mut layouter: impl Layouter<Fr>) -> Result<(), Error> {
        let inputs = self.inputs.as_ref();
        let outputs = self.outputs.as_ref();

        // Constants (copy-constrained to fixed cells, so a prover cannot change them).
        let tags = layouter.assign_region(
            || "domain tags",
            |mut region| {
                [LEAF_TAG, OWNER_TAG, RHO_TAG_BASE, RHO_TAG_BASE + 1]
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        region.assign_advice_from_constant(|| "tag", cfg.adv[i], 0, Fr::from(*t))
                    })
                    .collect::<Result<Vec<_>, _>>()
            },
        )?;
        let (leaf_tag, owner_tag) = (tags[0].clone(), tags[1].clone());

        // Public values that gates need, pulled out of the instance column.
        // Instance layout: [anchor, nf0, nf1, cm0, cm1, fee, memo].
        let (anchor, fee) = layouter.assign_region(
            || "public inputs",
            |mut region| {
                let anchor =
                    region.assign_advice_from_instance(|| "anchor", cfg.instance, 0, cfg.adv[0], 0)?;
                let fee =
                    region.assign_advice_from_instance(|| "fee", cfg.instance, 5, cfg.adv[1], 0)?;
                Ok((anchor, fee))
            },
        )?;

        // Memo commitment: witness constrained equal to public input 6.
        let memo = assign_private(&cfg, layouter.namespace(|| "memo"), &[opt(self.memo_commit)])?;
        layouter.constrain_instance(memo[0].cell(), cfg.instance, 6)?;

        // ---- inputs ----
        let mut in_values: Vec<Cell> = Vec::with_capacity(N_IN);
        let mut first_nf: Option<Cell> = None;
        for i in 0..N_IN {
            let value = alloc_u64(
                &cfg,
                layouter.namespace(|| format!("input {i} value")),
                opt(inputs.map(|w| w[i].note.value)),
            )?;
            let sec = assign_private(
                &cfg,
                layouter.namespace(|| format!("input {i} secrets")),
                &[
                    opt(inputs.map(|w| w[i].nk)),
                    opt(inputs.map(|w| w[i].note.rho)),
                    opt(inputs.map(|w| w[i].note.blind)),
                ],
            )?;
            let (nk, rho, blind) = (&sec[0], &sec[1], &sec[2]);

            // The note's owner is derived from the secret key we prove knowledge of.
            let owner =
                hash_gadget(&cfg, layouter.namespace(|| format!("input {i} owner")), nk, &owner_tag)?;
            let cm = commitment_gadget(
                &cfg,
                layouter.namespace(|| format!("input {i} commitment")),
                &value,
                &owner,
                rho,
                blind,
            )?;
            let nf = hash_gadget(&cfg, layouter.namespace(|| format!("input {i} nullifier")), nk, rho)?;
            layouter.constrain_instance(nf.cell(), cfg.instance, 1 + i)?;

            let mut cur =
                hash_gadget(&cfg, layouter.namespace(|| format!("input {i} leaf")), &cm, &leaf_tag)?;
            for lvl in 0..TREE_DEPTH {
                let (left, right) = swap_gadget(
                    &cfg,
                    layouter.namespace(|| format!("input {i} swap {lvl}")),
                    &cur,
                    opt(inputs.map(|w| w[i].path[lvl])),
                    opt(inputs.map(|w| w[i].index_bits[lvl])),
                )?;
                cur = hash_gadget(
                    &cfg,
                    layouter.namespace(|| format!("input {i} merkle {lvl}")),
                    &left,
                    &right,
                )?;
            }
            membership_gadget(
                &cfg,
                layouter.namespace(|| format!("input {i} membership")),
                &value,
                &cur,
                &anchor,
            )?;

            if i == 0 {
                first_nf = Some(nf);
            }
            in_values.push(value);
        }
        let first_nf = first_nf.expect("N_IN > 0");

        // ---- outputs ----
        let mut out_values: Vec<Cell> = Vec::with_capacity(N_OUT);
        for j in 0..N_OUT {
            let value = alloc_u64(
                &cfg,
                layouter.namespace(|| format!("output {j} value")),
                opt(outputs.map(|w| w[j].value)),
            )?;
            let sec = assign_private(
                &cfg,
                layouter.namespace(|| format!("output {j} secrets")),
                &[opt(outputs.map(|w| w[j].owner)), opt(outputs.map(|w| w[j].blind))],
            )?;
            // rho is not a free choice: it is derived from the (public) first nullifier.
            let rho = hash_gadget(
                &cfg,
                layouter.namespace(|| format!("output {j} rho")),
                &first_nf,
                &tags[2 + j],
            )?;
            let cm = commitment_gadget(
                &cfg,
                layouter.namespace(|| format!("output {j} commitment")),
                &value,
                &sec[0],
                &rho,
                &sec[1],
            )?;
            layouter.constrain_instance(cm.cell(), cfg.instance, 3 + j)?;
            out_values.push(value);
        }

        // ---- conservation ----
        layouter.assign_region(
            || "conservation",
            |mut region| {
                cfg.s_sum.enable(&mut region, 0)?;
                in_values[0].copy_advice(|| "in0", &mut region, cfg.adv[0], 0)?;
                in_values[1].copy_advice(|| "in1", &mut region, cfg.adv[1], 0)?;
                out_values[0].copy_advice(|| "out0", &mut region, cfg.adv[2], 0)?;
                out_values[1].copy_advice(|| "out1", &mut region, cfg.adv[3], 0)?;
                fee.copy_advice(|| "fee", &mut region, cfg.adv[4], 0)?;
                Ok(())
            },
        )?;
        Ok(())
    }
}

// ------------------------------------------------------------
// Proof system: transparent parameters + keys, prove, verify
// ------------------------------------------------------------
pub struct ProofSystem {
    params: Params<EqAffine>,
    pk: ProvingKey<EqAffine>,
}

impl ProofSystem {
    /// Deterministic: no randomness, no secrets. Takes a few seconds (it is key generation
    /// for a ~2^K-row circuit). Every node and wallet runs this at startup.
    pub fn new() -> Result<Self, Error> {
        let params = Params::<EqAffine>::new(K);
        let blank = SpendCircuit::blank();
        let vk = keygen_vk(&params, &blank)?;
        let pk = keygen_pk(&params, vk, &blank)?;
        Ok(Self { params, pk })
    }

    /// Hash of the verifying key's pinned form. Every honest node derives the same value;
    /// publish it with the genesis file so operators can confirm they run the same circuit.
    pub fn fingerprint(&self) -> [u8; 32] {
        let s = format!("{:?}", self.pk.get_vk().pinned());
        *blake3::hash(s.as_bytes()).as_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_spend(
        &self,
        anchor: &Fr,
        nullifiers: &[Fr; N_IN],
        out_cms: &[Fr; N_OUT],
        fee: u64,
        memo_commit: &Fr,
        proof_bytes: &[u8],
    ) -> bool {
        if proof_bytes.is_empty() || proof_bytes.len() > MAX_PROOF_BYTES {
            return false;
        }
        let inst = public_inputs(anchor, nullifiers, out_cms, fee, memo_commit);
        let mut cursor = std::io::Cursor::new(proof_bytes);
        let ok = {
            let mut transcript = Blake2bRead::<_, EqAffine, Challenge255<_>>::init(&mut cursor);
            verify_proof(
                &self.params,
                self.pk.get_vk(),
                SingleVerifier::new(&self.params),
                &[&[&inst[..]]],
                &mut transcript,
            )
            .is_ok()
        };
        // One proof, one encoding: reject trailing garbage.
        ok && cursor.position() as usize == proof_bytes.len()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn prove_spend<R: RngCore + CryptoRng>(
    ps: &ProofSystem,
    inputs: [InputWitness; N_IN],
    outputs: [OutputWitness; N_OUT],
    anchor: Fr,
    nullifiers: [Fr; N_IN],
    out_cms: [Fr; N_OUT],
    fee: u64,
    memo_commit: Fr,
    rng: &mut R,
) -> Option<Vec<u8>> {
    let circuit =
        SpendCircuit { inputs: Some(inputs), outputs: Some(outputs), memo_commit: Some(memo_commit) };
    let inst = public_inputs(&anchor, &nullifiers, &out_cms, fee, &memo_commit);
    let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<_>>::init(vec![]);
    create_proof(&ps.params, &ps.pk, &[circuit], &[&[&inst[..]]], &mut *rng, &mut transcript)
        .ok()?;
    let proof = transcript.finalize();
    // create_proof does not check the witness; a wrong witness yields a proof that fails
    // here instead of one that gets broadcast and rejected by every node.
    if !ps.verify_spend(&anchor, &nullifiers, &out_cms, fee, &memo_commit, &proof) {
        return None;
    }
    Some(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{memo_commitment, MerkleTree};
    use halo2_proofs::dev::MockProver;
    use std::sync::OnceLock;

    #[test]
    fn non_canonical_field_bytes_rejected() {
        assert!(fr_from_bytes(&[0xff; 32]).is_none());
        let x = Fr::from(123456789u64);
        assert_eq!(fr_from_bytes(&fr_to_bytes(&x)), Some(x));
    }

    #[test]
    fn hash_is_not_symmetric() {
        let (a, b) = (Fr::from(1u64), Fr::from(2u64));
        assert_ne!(hash2(a, b), hash2(b, a));
    }

    /// A spend of one real note (index 1 of a 2-leaf tree) plus one dummy input.
    struct Scenario {
        circuit: SpendCircuit,
        inst: [Fr; N_PUBLIC],
        inputs: [InputWitness; N_IN],
        outputs: [OutputWitness; N_OUT],
        anchor: Fr,
        nullifiers: [Fr; N_IN],
        out_cms: [Fr; N_OUT],
        fee: u64,
        memo: Fr,
    }

    fn scenario(in_value: u64, out_values: [u64; 2], fee: u64, in_tree: bool) -> Scenario {
        let mut rng = rand::rngs::OsRng;
        let nk = random_fr(&mut rng);
        let note = Note::new(in_value, owner_of(nk), &mut rng);
        let mut tree = MerkleTree::new();
        tree.append(Note::new(5, owner_of(random_fr(&mut rng)), &mut rng).commitment());
        tree.append(if in_tree {
            note.commitment()
        } else {
            Note::new(7, owner_of(random_fr(&mut rng)), &mut rng).commitment()
        });
        let path = tree.prove(1).unwrap();
        let inputs = [InputWitness::real(note, nk, 1, path), InputWitness::dummy(&mut rng)];
        let anchor = tree.root();
        let nullifiers = [inputs[0].nullifier(), inputs[1].nullifier()];
        let recipients = [owner_of(random_fr(&mut rng)), owner_of(random_fr(&mut rng))];
        let blinds = [random_fr(&mut rng), random_fr(&mut rng)];
        let out_notes = [
            Note::output(out_values[0], recipients[0], blinds[0], nullifiers[0], 0),
            Note::output(out_values[1], recipients[1], blinds[1], nullifiers[0], 1),
        ];
        let out_cms = [out_notes[0].commitment(), out_notes[1].commitment()];
        let outputs = [
            OutputWitness { value: out_values[0], owner: recipients[0], blind: blinds[0] },
            OutputWitness { value: out_values[1], owner: recipients[1], blind: blinds[1] },
        ];
        let memo = memo_commitment(&[vec![1u8; 88], vec![2u8; 88]]);
        let inst = public_inputs(&anchor, &nullifiers, &out_cms, fee, &memo);
        Scenario {
            circuit: SpendCircuit {
                inputs: Some(inputs.clone()),
                outputs: Some(outputs),
                memo_commit: Some(memo),
            },
            inst,
            inputs,
            outputs,
            anchor,
            nullifiers,
            out_cms,
            fee,
            memo,
        }
    }

    fn satisfied(c: &SpendCircuit, inst: &[Fr; N_PUBLIC]) -> bool {
        MockProver::run(K, c, vec![inst.to_vec()]).unwrap().verify().is_ok()
    }

    #[test]
    fn honest_spend_satisfies_the_circuit() {
        let s = scenario(100, [60, 39], 1, true);
        assert!(satisfied(&s.circuit, &s.inst));
    }

    #[test]
    fn inflation_is_rejected() {
        // 100 in, 120 out, consistent commitments: only the conservation gate can stop it.
        let s = scenario(100, [60, 60], 0, true);
        assert!(!satisfied(&s.circuit, &s.inst));
    }

    #[test]
    fn wrong_public_values_are_rejected() {
        let s = scenario(100, [60, 39], 1, true);
        for idx in 0..N_PUBLIC {
            let mut bad = s.inst;
            bad[idx] += Fr::ONE;
            assert!(!satisfied(&s.circuit, &bad), "public input {idx} is not bound");
        }
    }

    #[test]
    fn note_not_in_tree_is_rejected() {
        let s = scenario(100, [60, 39], 1, false);
        assert!(!satisfied(&s.circuit, &s.inst));
    }

    #[test]
    fn zero_value_input_needs_no_membership() {
        // Both inputs are dummies; outputs are zero. Valid and uses the waiver.
        let mut rng = rand::rngs::OsRng;
        let tree = MerkleTree::new();
        let inputs = [InputWitness::dummy(&mut rng), InputWitness::dummy(&mut rng)];
        let nullifiers = [inputs[0].nullifier(), inputs[1].nullifier()];
        let owners = [owner_of(random_fr(&mut rng)), owner_of(random_fr(&mut rng))];
        let blinds = [random_fr(&mut rng), random_fr(&mut rng)];
        let cms = [
            Note::output(0, owners[0], blinds[0], nullifiers[0], 0).commitment(),
            Note::output(0, owners[1], blinds[1], nullifiers[0], 1).commitment(),
        ];
        let outputs = [
            OutputWitness { value: 0, owner: owners[0], blind: blinds[0] },
            OutputWitness { value: 0, owner: owners[1], blind: blinds[1] },
        ];
        let memo = Fr::from(9u64);
        let inst = public_inputs(&tree.root(), &nullifiers, &cms, 0, &memo);
        let c = SpendCircuit { inputs: Some(inputs), outputs: Some(outputs), memo_commit: Some(memo) };
        assert!(satisfied(&c, &inst));
    }

    #[test]
    fn output_rho_is_bound_to_the_first_nullifier() {
        // Commit the output to a rho that is NOT H(first_nullifier, tag): must fail.
        let mut s = scenario(100, [60, 39], 1, true);
        let bad = Note { value: 60, owner: s.outputs[0].owner, rho: Fr::from(42u64), blind: s.outputs[0].blind };
        s.out_cms[0] = bad.commitment();
        s.inst = public_inputs(&s.anchor, &s.nullifiers, &s.out_cms, s.fee, &s.memo);
        assert!(!satisfied(&s.circuit, &s.inst));
    }

    fn ps() -> &'static ProofSystem {
        static PS: OnceLock<ProofSystem> = OnceLock::new();
        PS.get_or_init(|| ProofSystem::new().expect("keygen"))
    }

    #[test]
    fn real_proof_round_trip_and_tamper() {
        let s = scenario(100, [60, 39], 1, true);
        let mut rng = rand::rngs::OsRng;
        let proof = prove_spend(
            ps(),
            s.inputs.clone(),
            s.outputs,
            s.anchor,
            s.nullifiers,
            s.out_cms,
            s.fee,
            s.memo,
            &mut rng,
        )
        .expect("prove");
        println!("halo2 proof: {} bytes", proof.len());
        assert!(proof.len() <= MAX_PROOF_BYTES);
        assert!(ps().verify_spend(&s.anchor, &s.nullifiers, &s.out_cms, s.fee, &s.memo, &proof));
        // fee bump, memo swap, trailing garbage, truncation
        assert!(!ps().verify_spend(&s.anchor, &s.nullifiers, &s.out_cms, 0, &s.memo, &proof));
        assert!(!ps().verify_spend(&s.anchor, &s.nullifiers, &s.out_cms, s.fee, &Fr::from(1u64), &proof));
        let mut longer = proof.clone();
        longer.push(0);
        assert!(!ps().verify_spend(&s.anchor, &s.nullifiers, &s.out_cms, s.fee, &s.memo, &longer));
        assert!(!ps().verify_spend(&s.anchor, &s.nullifiers, &s.out_cms, s.fee, &s.memo, &proof[..proof.len() - 1]));
    }

    #[test]
    fn keys_are_deterministic() {
        let other = ProofSystem::new().expect("keygen");
        assert_eq!(ps().fingerprint(), other.fingerprint());
    }
}
