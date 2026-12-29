//! Genesis file and key files: how a real deployment feeds keys into the node instead of
//! the hardcoded demo seeds v0.5 used.
//!
//! * `genesis.json`  public chain parameters (validators, treasury, allocations)
//! * `*.key`         validator ed25519 secret seed, hex, file mode 0600
//! * `*.wallet`      wallet secret (spending key nk + viewing key), hex, file mode 0600
//!
//! There are NO proving/verifying key files: the Halo2 proof system is transparent. Every
//! node and wallet derives the same parameters and keys deterministically at startup.

use crate::chain::{parse_ltns, GenesisSpec, Validator};
use crate::wallet::{Address, Keys};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

fn bad<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ValidatorEntry {
    /// ed25519 public key, 64 hex chars.
    pub public_key: String,
    /// Wallet address (128 hex chars) that receives this validator's fee rewards.
    pub reward_address: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AllocationEntry {
    pub address: String,
    /// Decimal LTNS amount, e.g. "740000" or "0.5". Must total exactly 950,000 (treasury
    /// 750,000 + swap wallet 200,000; the treasury's other 50,000 is the claim pool, which
    /// the chain holds itself).
    #[serde(alias = "amount_obs")] // old (pre-rename) genesis files still load
    pub amount_ltns: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct GenesisFile {
    pub chain_id: String,
    /// Unix seconds.
    pub genesis_time: u64,
    pub slot_secs: u64,
    pub validators: Vec<ValidatorEntry>,
    /// Receives the 500,000 LTNS quarterly vault releases.
    pub treasury_address: String,
    /// Receives the 500,000 LTNS founder allocation, vested over 36 months by the chain
    /// itself (4-quarter cliff, then 8 quarterly tranches of 62,500 LTNS).
    pub founder_address: String,
    /// ed25519 public key (64 hex chars) of the voucher issuer. Early free claims are valid
    /// only with a voucher signed by this key. Keep its SECRET key off the validators.
    pub voucher_public_key: String,
    pub allocations: Vec<AllocationEntry>,
}

impl GenesisFile {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        serde_json::from_str(&text).map_err(|e| bad(format!("{}: {e}", path.display())))
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        std::fs::write(path, serde_json::to_string_pretty(self).map_err(bad)?)
    }

    pub fn to_spec(&self) -> io::Result<GenesisSpec> {
        let addr = |s: &str| Address::from_hex(s).ok_or_else(|| bad(format!("bad address {s}")));
        let validators = self
            .validators
            .iter()
            .map(|v| {
                let pk: [u8; 32] = hex::decode(&v.public_key)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("validator public_key must be 32 bytes hex"))?;
                let key = VerifyingKey::from_bytes(&pk).map_err(bad)?;
                if key.is_weak() {
                    return Err(bad("weak validator key"));
                }
                Ok(Validator { key, reward_owner: addr(&v.reward_address)?.owner })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let allocations = self
            .allocations
            .iter()
            .map(|a| {
                let v = parse_ltns(&a.amount_ltns).ok_or_else(|| bad(format!("bad amount {}", a.amount_ltns)))?;
                Ok((addr(&a.address)?.owner, v))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let voucher_key = {
            let pk: [u8; 32] = hex::decode(&self.voucher_public_key)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| bad("voucher_public_key must be 32 bytes hex"))?;
            let key = VerifyingKey::from_bytes(&pk).map_err(bad)?;
            if key.is_weak() {
                return Err(bad("weak voucher key"));
            }
            key
        };
        Ok(GenesisSpec {
            chain_id: self.chain_id.clone(),
            genesis_time: self.genesis_time,
            slot_secs: self.slot_secs,
            validators,
            treasury_owner: addr(&self.treasury_address)?.owner,
            founder_owner: addr(&self.founder_address)?.owner,
            allocations,
            voucher_key,
        })
    }
}

/// Writes a secret as hex. Refuses to overwrite, and is owner-read/write only on Unix.
pub fn write_secret_file(path: &Path, secret: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(hex::encode(secret).as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

pub fn read_secret_file(path: &Path) -> io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: {} is readable by other users (mode {:o}); run chmod 600",
                path.display(),
                mode & 0o777
            );
        }
    }
    let text = std::fs::read_to_string(path)?;
    if crate::keystore::is_encrypted(&text) {
        let pass = crate::keystore::passphrase_for(path, &text)?;
        return crate::keystore::decrypt(&text, &pass).map_err(|e| bad(format!("{}: {e}", path.display())));
    }
    hex::decode(text.trim()).map_err(|e| bad(format!("{}: {e}", path.display())))
}

pub fn load_validator_key(path: &Path) -> io::Result<SigningKey> {
    let b: [u8; 32] = read_secret_file(path)?
        .try_into()
        .map_err(|_| bad("validator key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&b))
}

pub fn load_wallet_keys(path: &Path) -> io::Result<Keys> {
    Keys::from_bytes(&read_secret_file(path)?).ok_or_else(|| bad("invalid wallet key file"))
}
