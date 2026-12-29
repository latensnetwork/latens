//! Library view of the node's code, built ONLY for fuzzing.
//!
//! `cargo +nightly fuzz run ...` turns on the `fuzzing` feature (see fuzz/README.md) so the
//! fuzz targets can call `net::decode_frame` and `chain::Blockchain::apply_block` directly.
//! Every normal build (`cargo build`, `cargo test`, the release binary) sees an EMPTY
//! library and runs main.rs exactly as before.
#![cfg(feature = "fuzzing")]
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]

pub mod ai;
pub mod blocklog;
pub mod chain;
pub mod claim;
pub mod clearnet;
pub mod genesis;
pub mod keystore;
pub mod lan;
pub mod managed_net;
pub mod managed_tor;
pub mod net;
pub mod phrase;
pub mod quickstart;
pub mod receipt;
pub mod relay;
pub mod swap;
pub mod transport;
pub mod ui;
pub mod update;
pub mod wallet;
pub mod zk;
#[cfg(feature = "bluetooth")]
pub mod ble;

pub mod fuzz_support;

/// Same as the helpers in main.rs (net.rs uses them). Keep them in step.
pub(crate) fn encode_block(b: &chain::Block) -> Vec<u8> {
    use bincode::Options;
    bincode::DefaultOptions::new().serialize(b).expect("a block always encodes")
}

/// Same as the helper in main.rs. Keep the two in step.
fn write_bincode<T: serde::Serialize>(path: &std::path::Path, v: &T) {
    use bincode::Options;
    if let Ok(b) = bincode::DefaultOptions::new().serialize(v) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(tmp, path);
        }
    }
}
