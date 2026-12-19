//! Offline store-and-forward relay (transport-independent logic, always compiled).
//!
//! When the node or wallet cannot reach ANY IP tier (I2P, Yggdrasil, Tor), signed and
//! proven transactions are queued here and handed to nearby devices over Bluetooth (tier
//! 4, see `ble.rs`, feature `bluetooth`) and optionally the LAN (tier 5, `lan.rs`).
//! Every device keeps them in a bounded [`RelayStore`] and passes them on. Whichever
//! device gets back online first submits them to the network.
//!
//! IMPORTANT: relaying is NOT confirmation. An offline-relayed tx is final only after a
//! device reaches the network and the tx is mined. Until then the sender could spend the
//! same notes in a different tx, and whichever reaches a block first wins. Nullifiers stop
//! a double spend ONCE MINED, not before. An offline recipient must not treat a
//! relayed payment as received.
//!
//! This module also holds:
//!  * [`Connectivity`], which decides "we are offline" (no successful connection on any
//!    tier for `offline_after` seconds after at least one failure, or no peers at all), and
//!  * the BLE chunk framing: padded 1 KiB frames (same as Tor) cut into fixed-size
//!    BLE writes, so every write on the air has the same length.

// Most of this is only reachable from the Bluetooth transport; it is still compiled
// (and unit-tested) in the default build.
#![cfg_attr(not(feature = "bluetooth"), allow(dead_code))]

use crate::chain::{Hash, ZKTransaction};
use std::collections::{HashMap, HashSet, VecDeque};

// ------------------------------------------------------------
// Connectivity monitor
// ------------------------------------------------------------
pub const DEFAULT_OFFLINE_AFTER_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct Connectivity {
    offline_after: u64,
    started: u64,
    last_success: Option<u64>,
    failures_since_success: u32,
}

impl Connectivity {
    pub fn new(offline_after: u64, now: u64) -> Self {
        Self { offline_after, started: now, last_success: None, failures_since_success: 0 }
    }
    pub fn record_success(&mut self, now: u64) {
        self.last_success = Some(now);
        self.failures_since_success = 0;
    }
    pub fn record_failure(&mut self) {
        self.failures_since_success = self.failures_since_success.saturating_add(1);
    }
    /// Offline = no peers configured, OR connections keep failing and nothing has
    /// succeeded for `offline_after` seconds.
    pub fn is_offline(&self, now: u64, has_peers: bool) -> bool {
        if !has_peers {
            return true;
        }
        let since = self.last_success.unwrap_or(self.started);
        self.failures_since_success > 0 && now.saturating_sub(since) >= self.offline_after
    }
}

// ------------------------------------------------------------
// Store-and-forward queue
// ------------------------------------------------------------
pub const MAX_RELAY_HOPS: u8 = 6;
pub const RELAY_TTL_SECS: u64 = 24 * 3600;
pub const RELAY_MAX_ENTRIES: usize = 512;
pub const RELAY_MAX_BYTES: usize = 4 << 20;
/// A Halo2 tx is ~3.8 KiB (~6.6 KiB at most with v0.10 hybrid memos); anything bigger than
/// this is not a legitimate tx.
pub const RELAY_MAX_TX_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct RelayEntry {
    pub tx: ZKTransaction,
    pub hops: u8,
    pub received_at: u64,
    bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelayInsert {
    Stored,
    /// Failed validation (bad proof, already spent, fee too low...).
    Rejected,
    Duplicate,
    TooManyHops,
    TooLarge,
}

pub fn tx_wire_size(tx: &ZKTransaction) -> usize {
    32 * 5 + tx.memos.iter().map(|m| m.len()).sum::<usize>() + tx.serialized_proof.len() + 8
}

pub struct RelayStore {
    entries: HashMap<Hash, RelayEntry>,
    order: VecDeque<Hash>,
    bytes: usize,
    /// Ids we've already handled (stored, submitted or dropped). Bounded. Stops loops when
    /// the same tx bounces between nearby devices.
    seen: HashSet<Hash>,
    seen_order: VecDeque<Hash>,
}

impl Default for RelayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayStore {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[allow(dead_code)]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    fn mark_seen(&mut self, id: Hash) {
        if self.seen.insert(id) {
            self.seen_order.push_back(id);
            if self.seen_order.len() > RELAY_MAX_ENTRIES * 8 {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }

    /// `hops` = how many devices the tx has already crossed.
    pub fn insert(&mut self, tx: ZKTransaction, hops: u8, now: u64) -> RelayInsert {
        let id = tx.id();
        if self.seen.contains(&id) {
            return RelayInsert::Duplicate;
        }
        if hops > MAX_RELAY_HOPS {
            return RelayInsert::TooManyHops;
        }
        let bytes = tx_wire_size(&tx);
        if bytes > RELAY_MAX_TX_BYTES {
            return RelayInsert::TooLarge;
        }
        self.mark_seen(id);
        // Evict oldest until the new entry fits both caps.
        while self.entries.len() >= RELAY_MAX_ENTRIES || self.bytes + bytes > RELAY_MAX_BYTES {
            match self.order.pop_front() {
                Some(old) => self.drop_entry(&old),
                None => break,
            }
        }
        self.entries.insert(id, RelayEntry { tx, hops, received_at: now, bytes });
        self.order.push_back(id);
        self.bytes += bytes;
        RelayInsert::Stored
    }

    fn drop_entry(&mut self, id: &Hash) {
        if let Some(e) = self.entries.remove(id) {
            self.bytes -= e.bytes;
        }
    }

    pub fn remove(&mut self, id: &Hash) {
        self.drop_entry(id);
        self.order.retain(|h| h != id);
    }

    pub fn expire(&mut self, now: u64) {
        let dead: Vec<Hash> = self
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_sub(e.received_at) > RELAY_TTL_SECS)
            .map(|(h, _)| *h)
            .collect();
        for h in dead {
            self.remove(&h);
        }
    }

    /// What to push to nearby devices: each entry with its hop count + 1, skipping
    /// entries that would exceed the hop limit.
    pub fn for_broadcast(&self) -> Vec<(ZKTransaction, u8)> {
        self.order
            .iter()
            .filter_map(|h| self.entries.get(h))
            .filter(|e| e.hops < MAX_RELAY_HOPS)
            .map(|e| (e.tx.clone(), e.hops + 1))
            .collect()
    }

    /// Hand everything to the network submitter (store is emptied; ids stay "seen").
    pub fn drain(&mut self) -> Vec<ZKTransaction> {
        let out = self.order.iter().filter_map(|h| self.entries.get(h)).map(|e| e.tx.clone()).collect();
        self.entries.clear();
        self.order.clear();
        self.bytes = 0;
        out
    }
}

// ------------------------------------------------------------
// BLE chunk framing
//   chunk = [msg_id u32 LE][seq u8][count u8][payload; BLE_PAYLOAD]  (always BLE_CHUNK bytes)
// A 1 KiB-padded frame (4 + 1024 bytes) becomes 6 chunks. Fits a 185-byte ATT MTU.
// ------------------------------------------------------------
pub const BLE_CHUNK: usize = 182;
const BLE_HDR: usize = 6;
pub const BLE_PAYLOAD: usize = BLE_CHUNK - BLE_HDR;
/// Only tx-sized frames go over BLE (8 KiB once hybrid memos are active, v0.10).
pub const MAX_BLE_FRAME: usize = 4 + 8 * 1024;
const MAX_BLE_CHUNKS: usize = (MAX_BLE_FRAME + BLE_PAYLOAD - 1) / BLE_PAYLOAD;
const MAX_PARTIAL: usize = 32;
const PARTIAL_TIMEOUT_SECS: u64 = 30;

pub fn chunk_frame(frame: &[u8], msg_id: u32) -> Option<Vec<[u8; BLE_CHUNK]>> {
    if frame.is_empty() || frame.len() > MAX_BLE_FRAME {
        return None;
    }
    let count = (frame.len() + BLE_PAYLOAD - 1) / BLE_PAYLOAD;
    Some(
        frame
            .chunks(BLE_PAYLOAD)
            .enumerate()
            .map(|(i, part)| {
                let mut c = [0u8; BLE_CHUNK];
                c[..4].copy_from_slice(&msg_id.to_le_bytes());
                c[4] = i as u8;
                c[5] = count as u8;
                c[BLE_HDR..BLE_HDR + part.len()].copy_from_slice(part);
                c
            })
            .collect(),
    )
}

struct Partial {
    count: usize,
    parts: Vec<Option<[u8; BLE_PAYLOAD]>>,
    started: u64,
}

/// Reassembles chunks into padded frames. Bounded: at most MAX_PARTIAL frames in flight,
/// stale partials time out. Junk is dropped without panicking.
#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<u32, Partial>,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the frame bytes (still padded; parse with `net::decode_frame`).
    pub fn push(&mut self, chunk: &[u8], now: u64) -> Option<Vec<u8>> {
        self.partial.retain(|_, p| now.saturating_sub(p.started) <= PARTIAL_TIMEOUT_SECS);
        if chunk.len() != BLE_CHUNK {
            return None;
        }
        let id = u32::from_le_bytes(chunk[..4].try_into().ok()?);
        let seq = chunk[4] as usize;
        let count = chunk[5] as usize;
        if count == 0 || count > MAX_BLE_CHUNKS || seq >= count {
            return None;
        }
        if !self.partial.contains_key(&id) && self.partial.len() >= MAX_PARTIAL {
            // Evict the oldest partial.
            let oldest = self.partial.iter().min_by_key(|(_, p)| p.started).map(|(k, _)| *k)?;
            self.partial.remove(&oldest);
        }
        let p = self
            .partial
            .entry(id)
            .or_insert_with(|| Partial { count, parts: vec![None; count], started: now });
        if p.count != count {
            self.partial.remove(&id);
            return None;
        }
        let mut payload = [0u8; BLE_PAYLOAD];
        payload.copy_from_slice(&chunk[BLE_HDR..]);
        p.parts[seq] = Some(payload);
        if p.parts.iter().all(|x| x.is_some()) {
            let p = self.partial.remove(&id)?;
            let mut frame = Vec::with_capacity(p.count * BLE_PAYLOAD);
            for part in p.parts.into_iter().flatten() {
                frame.extend_from_slice(&part);
            }
            return Some(frame);
        }
        None
    }
}
