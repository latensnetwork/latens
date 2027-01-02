//! Network layer: 4-tier multi-transport (I2P -> Yggdrasil -> Tor -> Bluetooth, plus an
//! optional LAN relay), padded frames, Dandelion++ relay, cover traffic, and automatic
//! store-and-forward when every IP tier is down.
//!
//! Threat model: a network observer or malicious peer must not learn WHO originated a
//! transaction, WHICH notes a wallet owns, or WHERE a node lives.
//!
//!  * Outbound: every connection goes through `transport::MultiTransport`, which only
//!    knows three overlay networks, tried in tier order:
//!      1. I2P       `.b32.i2p:<port>`  via the I2P router's SOCKS5 (127.0.0.1:4447)
//!      2. Yggdrasil `[200:...]:<port>` direct TCP over the encrypted IPv6 mesh, bound to
//!                   our own 200::/7 address (refuses to connect if we don't have one)
//!      3. Tor       v3 `.onion:<port>`  via Tor SOCKS5 (127.0.0.1:9050), fresh SOCKS
//!                   credentials per connection = per-stream circuit isolation
//!    There is no clearnet code path; any other address form is rejected. Tiers that keep
//!    failing go on a short cooldown so traffic falls through to the next tier.
//!  * Inbound: the node binds loopback only. Publish it as a Tor hidden service and/or an
//!    I2P server tunnel that forwards to the loopback port. Optionally, a second listener
//!    can bind a 200::/7 Yggdrasil address (`--listen-yggdrasil`); nothing else is allowed.
//!    Rate limits are per connection and per expensive operation, weighted by message cost.
//!  * Fixed-size frames: every message is padded to a multiple of 1 KiB, so sizes don't
//!    distinguish a tx from cover traffic. Same frames on every transport.
//!  * Dandelion++: a new tx first travels a random "stem" (one peer at a time), then is
//!    "fluffed" (broadcast). Embargo timers guarantee delivery if a stem node dies.
//!  * Cover traffic: nodes send tx-sized dummy messages at random intervals.
//!  * Light wallets download blocks, VERIFY them (signatures, proofs, supply rules) and
//!    scan LOCALLY; they never ask a node about their notes, balances, or Merkle paths.
//!  * Tier 4, offline fallback: when ALL of tiers 1-3 are failing (relay::Connectivity::
//!    is_offline), every tx we accept is queued into the RelayStore and pushed to nearby
//!    devices with ble::push_txs (feature `bluetooth`, runtime `--ble-fallback on|off`), and
//!    optionally over the LAN (lan.rs, `--lan-relay on`). When any tier is reachable again,
//!    the store is drained into the normal Dandelion++ path.
//!
//!  * Hybrid mode (v0.9.2, `--clearnet-sync hybrid`): bulk BLOCK download may also use plain
//!    TCP to `--clearnet-peer`s, and a node may serve block sync on `--listen-clearnet`. That
//!    lane is sync-only and overlay-anchored; see clearnet.rs. Txs, stems, cover traffic,
//!    peer exchange and block announcements never touch it.
//!  * Fork protection (v0.9.2): checkpoints, a finality depth, bounded longest-chain reorgs
//!    and equivocation detection (chain.rs), driven here by `GetTip` / `GetHashes`.
//!
//! Not provided here: Tor / I2P / Yggdrasil themselves, proof-of-work/anti-sybil for peer
//! admission, BFT finality, and mixnet-grade timing protection.

use crate::chain::{
    Block, Blockchain, Claim, Equivocation, Hash, Mempool, NetworkBouncer, ReorgError, ValidatorSigCheck, ZKTransaction,
    FINALITY_DEPTH, MAX_TXS_PER_BLOCK,
};
use crate::clearnet::{self, ClearnetConfig, ClearnetSync};
use crate::relay::{RelayInsert, RelayStore};
use crate::transport::{is_yggdrasil_ip, MultiTransport, PeerAddr, Tier, TransportConfig};
use rand::{rngs::StdRng, Rng, SeedableRng};
use bincode::Options;
use ed25519_dalek::SigningKey;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::time::{sleep, timeout};

// ------------------------------------------------------------
// Constants
// ------------------------------------------------------------
pub(crate) const BUCKET: usize = 1024; // all frames are padded to a multiple of this
const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Every tx / stem / relay / cover frame is padded to exactly this many bytes, so a network
/// observer cannot tell a real transaction from cover traffic by size. A Halo2 tx is ~3.8 KiB
/// (measured proof ~3.2 KB, capped at zk::MAX_PROOF_BYTES = 4 KiB, + 2 memos + 5 field
/// elements), so 6 KiB fits every legitimate tx with headroom.
pub(crate) const TX_FRAME_BYTES: usize = 6 * 1024;
/// v0.10: with hybrid (post-quantum) memos a tx is ~6.0 KiB (at most ~6.6 KiB), so once the
/// chain's next block needs them (chain::HYBRID_MEMOS_NEXT) these frames are padded to 8 KiB.
pub(crate) const TX_FRAME_BYTES_HYBRID: usize = 8 * 1024;
const MAX_TX_FRAME: usize = TX_FRAME_BYTES_HYBRID; // a tx/stem message never legitimately exceeds this

/// The size every tx-sized frame is padded to right now.
pub(crate) fn tx_frame_bytes() -> usize {
    if crate::chain::HYBRID_MEMOS_NEXT.load(std::sync::atomic::Ordering::Relaxed) {
        TX_FRAME_BYTES_HYBRID
    } else {
        TX_FRAME_BYTES
    }
}
const MAX_PEERS: usize = 256;
/// At most 2 blocks per `GetBlocks` reply (older peers refuse more). Two full blocks of
/// hybrid-memo txs (v0.10, up to ~2.7 MiB each) would pass MAX_FRAME, so the reply stops at
/// BATCH_BYTE_BUDGET like a batch reply (the first block is always sent).
const BLOCKS_PER_RESPONSE: usize = 2;
/// Blocks per `GetBlocksMany` reply. Most blocks are small or empty, so a first sync over a
/// slow overlay needs ~30x fewer round trips than with BLOCKS_PER_RESPONSE.
const MAX_BLOCKS_PER_BATCH: usize = 64;
/// A `GetBlocksMany` reply stops adding blocks once its encoded size would pass this (the
/// first block is always sent, and one block is at most ~2.7 MiB). Under MAX_FRAME.
const BATCH_BYTE_BUDGET: usize = 3 * 1024 * 1024;
const FANOUT: usize = 8;
/// Below this slot time, blocks routinely take longer than a slot to cross Tor/I2P
/// (measured ~12-16 s per fresh onion connection), so validators extend stale tips.
pub const MIN_ONION_SLOT_SECS: u64 = 30;
const COVER_PAYLOAD: usize = 400; // padded up to TX_FRAME_BYTES, same as a real tx
/// Mempool admission floor (relay policy, not consensus): 0.001 LTNS (1,000,000 grains).
/// Raised from 0.0001 on Nov 25 2026: every junk tx now costs 10x more to spam.
/// Raising or lowering it needs no new genesis; the wallet starts every send at this minimum.
pub const MIN_RELAY_FEE: u64 = 1_000_000;
/// A light wallet refuses to download more than this many blocks in one sync.
pub const MAX_WALLET_SYNC_BLOCKS: usize = 5_000_000;

pub const STEM_FLUFF_PROB: f64 = 0.1;
pub const MAX_STEM_HOPS: u8 = 12;
const STEM_EPOCH: Duration = Duration::from_secs(600);
const EMBARGO_SECS: (u64, u64) = (30, 60);
const MAX_JITTER_MS: u64 = 2000;
const COVER_INTERVAL_SECS: (u64, u64) = (20, 40);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Max hashes in one `Hashes` reply (32 B each: 64 KiB).
pub const MAX_HASHES_PER_RESPONSE: usize = 2048;
/// Hybrid mode only uses the clearnet lane when we're at least this far behind.
pub const HYBRID_MIN_GAP: u64 = 8;
/// Clearnet blocks are fetched and applied in windows of this many (bounds memory).
const HYBRID_WINDOW: usize = 64;
/// Overlay peers asked for their tip each sync round.
const TIP_QUORUM: usize = 3;
/// Once one peer has told us its tip, the others get this much longer to answer.
const TIP_GRACE: Duration = Duration::from_secs(8);
/// Validators keep a connection open to each peer they gossip to (see `link_task`): a new I2P or
/// Tor connection costs seconds for every block. Checked this often while idle; the other side
/// hangs up after IO_TIMEOUT (30 s) without a message.
const LINK_PING: Duration = Duration::from_secs(15);
const LINK_REPLY: Duration = Duration::from_secs(20);
/// At most this many open links; further peers get one connection per message, as before.
const MAX_LINKS: usize = 16;

// ------------------------------------------------------------
// Messages and framing
// ------------------------------------------------------------
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Msg {
    Cover(Vec<u8>),
    GetPeers,
    Peers(Vec<String>),
    GetBlocks { from_height: u64 },
    Blocks(Vec<Block>),
    /// Dandelion stem phase: forward to ONE peer.
    Stem { tx: ZKTransaction, hops: u8 },
    /// Fluff phase: normal gossip.
    Tx(ZKTransaction),
    Block(Block),
    /// Offline store-and-forward (Bluetooth only; ignored over Tor).
    Relay { tx: ZKTransaction, hops: u8 },
    // ---- v0.9.2 (appended so older variants keep their wire tags) ----
    /// Ask for the peer's tip.
    GetTip,
    Tip { height: u64, hash: Hash },
    /// Ask for up to `count` block hashes starting at `from_height` (fork detection and
    /// overlay vouching for the clearnet lane).
    GetHashes { from_height: u64, count: u32 },
    Hashes { from_height: u64, hashes: Vec<Hash> },
    // ---- v0.9.4 ----
    /// Double-signing evidence, gossiped so the next proposer puts it on-chain (jailing the
    /// offender by consensus).
    Evidence(Equivocation),
    // ---- v0.9.6 ----
    /// An early free claim (issuer-signed voucher), gossiped so a proposer puts it on-chain.
    Claim(Claim),
    // ---- v0.9.6, network only (not consensus; appended so older tags stay the same) ----
    /// Like `GetBlocks`, but the reply may hold up to `max` blocks (capped by
    /// MAX_BLOCKS_PER_BATCH and a byte budget). Older nodes don't know it and hang up; the
    /// client then falls back to `GetBlocks` (see `Session::get_blocks_batch`).
    GetBlocksMany { from_height: u64, max: u32 },
    // ---- v0.9.11, network only: signed wallet updates (see update.rs) ----
    /// Part of the update offer (`item` all zero) or of the program file with that SHA-256.
    GetUpdate { item: [u8; 32], offset: u64 },
    /// `total` 0 = we have no such thing.
    UpdateData { total: u64, data: Vec<u8> },
}

fn invalid<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn codec() -> impl bincode::Options {
    bincode::DefaultOptions::new().with_limit(MAX_FRAME as u64)
}

fn bucket_for(n: usize) -> usize {
    ((n + BUCKET - 1) / BUCKET).max(1) * BUCKET
}

/// Wire format: [u32 BE total][u32 LE real_len][bincode body][zero padding]
/// where `total` is a multiple of BUCKET and covers real_len + body + padding.
pub fn encode_frame(msg: &Msg) -> io::Result<Vec<u8>> {
    let body = codec().serialize(msg).map_err(invalid)?;
    let mut total = bucket_for(4 + body.len());
    if matches!(msg, Msg::Cover(_) | Msg::Stem { .. } | Msg::Tx(_) | Msg::Relay { .. }) {
        total = total.max(tx_frame_bytes());
    }
    if total > MAX_FRAME {
        return Err(invalid("message too large"));
    }
    let mut frame = Vec::with_capacity(4 + total);
    frame.extend_from_slice(&(total as u32).to_be_bytes());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    frame.resize(4 + total, 0);
    Ok(frame)
}

fn check_total(total: usize) -> io::Result<()> {
    if total < BUCKET || total > MAX_FRAME || total % BUCKET != 0 {
        return Err(invalid("bad frame length"));
    }
    Ok(())
}

fn decode_body(buf: &[u8]) -> io::Result<Msg> {
    let real = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if real > buf.len() - 4 {
        return Err(invalid("bad body length"));
    }
    codec().deserialize(&buf[4..4 + real]).map_err(invalid)
}

/// Parses one frame from a byte buffer (trailing bytes, e.g. BLE chunk padding, ignored).
#[cfg_attr(not(feature = "bluetooth"), allow(dead_code))]
pub fn decode_frame(bytes: &[u8]) -> io::Result<(Msg, usize)> {
    if bytes.len() < 4 {
        return Err(invalid("short frame"));
    }
    let total = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    check_total(total)?;
    let buf = bytes.get(4..4 + total).ok_or_else(|| invalid("truncated frame"))?;
    Ok((decode_body(buf)?, total))
}

pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &Msg) -> io::Result<()> {
    let frame = encode_frame(msg)?;
    w.write_all(&frame).await?;
    w.flush().await
}

/// Returns the message and its padded frame size.
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(Msg, usize)> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let total = u32::from_be_bytes(len) as usize;
    check_total(total)?;
    // Grow the buffer only as bytes really arrive: a peer that announces a 4 MB frame and then
    // sends nothing must not make us reserve 4 MB (256 such connections would be ~1 GB).
    let mut buf = Vec::with_capacity(total.min(64 * 1024));
    let mut limited = r.take(total as u64);
    limited.read_to_end(&mut buf).await?;
    if buf.len() != total {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short frame"));
    }
    Ok((decode_body(&buf)?, total))
}

// ------------------------------------------------------------
// Helpers
// ------------------------------------------------------------
pub fn os_rng() -> StdRng {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("os randomness");
    StdRng::from_seed(seed)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Accepts only `<56 base32 chars>.onion:<port>` (Tor v3 hidden services).
pub fn parse_onion(addr: &str) -> Option<(String, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    let label = host.strip_suffix(".onion")?;
    if label.len() != 56 || !label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
        return None;
    }
    Some((host.to_string(), port))
}

/// Reads `<hs_dir>/hostname` (written by tor) and returns `host.onion:port`.
#[allow(dead_code)] // for operators wiring up a hidden service; covered by tests
pub fn read_onion_address(hs_dir: &Path, virtual_port: u16) -> Option<String> {
    let host = std::fs::read_to_string(hs_dir.join("hostname")).ok()?;
    let addr = format!("{}:{}", host.trim(), virtual_port);
    parse_onion(&addr).map(|_| addr)
}

pub(crate) struct SeenSet {
    set: HashSet<Hash>,
    order: VecDeque<Hash>,
    cap: usize,
}

impl SeenSet {
    pub(crate) fn new(cap: usize) -> Self {
        Self { set: HashSet::new(), order: VecDeque::new(), cap }
    }
    /// True if newly inserted.
    pub(crate) fn insert(&mut self, h: Hash) -> bool {
        if !self.set.insert(h) {
            return false;
        }
        self.order.push_back(h);
        if self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
    pub(crate) fn contains(&self, h: &Hash) -> bool {
        self.set.contains(h)
    }
    /// Takes `h` out again (e.g. a tx that failed verification only because we were behind),
    /// so a later copy of it is looked at instead of ignored for good.
    pub(crate) fn forget(&mut self, h: &Hash) {
        if self.set.remove(h) {
            if let Some(i) = self.order.iter().rposition(|x| x == h) {
                self.order.remove(i);
            }
        }
    }
}

pub(crate) struct TokenBucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    cap: f64,
}

impl TokenBucket {
    pub(crate) fn new(rate: f64, cap: f64) -> Self {
        Self { tokens: cap, last: Instant::now(), rate, cap }
    }
    pub(crate) fn allow(&mut self) -> bool {
        self.allow_cost(1.0)
    }
    pub(crate) fn allow_cost(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate)
            .min(self.cap);
        self.last = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Per-connection budget cost of each message (cheap things cost 1).
pub(crate) fn msg_cost(m: &Msg) -> f64 {
    match m {
        Msg::Cover(_) => 1.0,
        Msg::GetPeers => 2.0,
        Msg::GetBlocks { .. } | Msg::GetBlocksMany { .. } => 4.0,
        Msg::Stem { .. } | Msg::Tx(_) => 3.0,
        Msg::Block(_) => 10.0,
        Msg::Peers(_) | Msg::Blocks(_) | Msg::Relay { .. } => 1.0,
        Msg::GetTip => 1.0,
        Msg::GetHashes { .. } => 3.0,
        Msg::Tip { .. } | Msg::Hashes { .. } => 1.0,
        Msg::Evidence(_) => 6.0,
        Msg::Claim(_) => 6.0,
        Msg::GetUpdate { .. } | Msg::UpdateData { .. } => 1.0,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum StemAction {
    Fluff,
    Forward,
}

/// Dandelion++ decision for a tx that arrived in the stem phase.
pub fn stem_decision(hops: u8, has_stem_peer: bool, roll: f64) -> StemAction {
    if !has_stem_peer || hops >= MAX_STEM_HOPS || roll < STEM_FLUFF_PROB {
        StemAction::Fluff
    } else {
        StemAction::Forward
    }
}

// ------------------------------------------------------------
// Request helpers on top of the multi-transport (see transport.rs for the tiers)
// ------------------------------------------------------------
pub type Transport = MultiTransport;

impl MultiTransport {
    /// One message on a connection of its own. Ok = the peer has read it (`deliver`). Up to v0.9.11 this wrote
    /// and hung up at once, and a Tor or I2P stream closed that early can lose what was still on its way: a
    /// payment was called "sent" that no node ever got. Nodes and wallets, txs and cover traffic all do the
    /// same, so the extra question does not tell them apart.
    pub async fn send_once(&self, peer: &str, msg: &Msg) -> io::Result<()> {
        let mut s = self.connect(peer).await?;
        deliver(&mut s, Some(msg)).await
    }

    pub async fn request(&self, peer: &str, msg: &Msg) -> io::Result<Msg> {
        let mut s = self.session(peer).await?;
        s.request(msg).await
    }

    /// One overlay connection reused for several requests (sync bursts). Over Tor this is
    /// one circuit for the burst instead of one per request, which makes overlay sync much
    /// faster too. Only used for public, non-identifying requests (blocks, hashes, tip).
    pub async fn session(&self, peer: &str) -> io::Result<Session> {
        let stream = self.connect(peer).await?;
        Ok(Session { t: self.clone(), peer: peer.to_string(), stream: Some(stream), legacy: false })
    }
}

/// A reusable overlay connection. If the peer hangs up (e.g. its per-connection rate
/// limit), the next request reconnects once and continues.
pub struct Session {
    t: Transport,
    peer: String,
    stream: Option<TcpStream>,
    /// Set once the peer failed a `GetBlocksMany` (an older node): use `GetBlocks` from then on.
    legacy: bool,
}

async fn exchange(stream: &mut TcpStream, msg: &Msg) -> io::Result<Msg> {
    timeout(IO_TIMEOUT, write_msg(stream, msg))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
    let (reply, _) = timeout(IO_TIMEOUT, read_msg(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read timed out"))??;
    Ok(reply)
}

/// Sends `msg` (if any) and GetTip, and waits for the Tip: proof that the other side is there and
/// has read everything before it. Old versions answer GetTip too (since v0.9.2).
async fn deliver(stream: &mut TcpStream, msg: Option<&Msg>) -> io::Result<()> {
    timeout(LINK_REPLY, async {
        if let Some(m) = msg {
            write_msg(stream, m).await?;
        }
        write_msg(stream, &Msg::GetTip).await?;
        match read_msg(stream).await? {
            (Msg::Tip { .. }, _) => Ok(()),
            _ => Err(invalid("unexpected reply on a link")),
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer on the link"))?
}

impl Session {
    pub async fn request(&mut self, msg: &Msg) -> io::Result<Msg> {
        let mut retried = false;
        loop {
            let stream = match self.stream.as_mut() {
                Some(s) => s,
                None => self.stream.insert(self.t.connect(&self.peer).await?),
            };
            match exchange(stream, msg).await {
                Ok(r) => return Ok(r),
                Err(e) => {
                    self.stream = None;
                    if retried {
                        return Err(e);
                    }
                    retried = true;
                }
            }
        }
    }

    /// Like `request`, without the second try (an older node hangs up on what it doesn't know).
    pub async fn request_once(&mut self, msg: &Msg) -> io::Result<Msg> {
        let stream = match self.stream.as_mut() {
            Some(s) => s,
            None => self.stream.insert(self.t.connect(&self.peer).await?),
        };
        let r = exchange(stream, msg).await;
        if r.is_err() {
            self.stream = None;
        }
        r
    }

    pub async fn get_tip(&mut self) -> io::Result<(u64, Hash)> {
        match self.request(&Msg::GetTip).await? {
            Msg::Tip { height, hash } => Ok((height, hash)),
            _ => Err(invalid("unexpected reply to GetTip")),
        }
    }

    pub async fn get_hashes(&mut self, from_height: u64, count: u32) -> io::Result<Vec<Hash>> {
        match self.request(&Msg::GetHashes { from_height, count }).await? {
            Msg::Hashes { from_height: f, hashes } if f == from_height && hashes.len() <= count as usize => Ok(hashes),
            _ => Err(invalid("unexpected reply to GetHashes")),
        }
    }

    pub async fn get_blocks(&mut self, from_height: u64) -> io::Result<Vec<Block>> {
        match self.request(&Msg::GetBlocks { from_height }).await? {
            Msg::Blocks(bs) if bs.len() <= BLOCKS_PER_RESPONSE => Ok(bs),
            _ => Err(invalid("unexpected reply to GetBlocks")),
        }
    }

    /// Up to MAX_BLOCKS_PER_BATCH blocks from `from_height` in ONE round trip. If the peer is
    /// an older node that doesn't know the request, falls back to the 2-block `get_blocks`.
    pub async fn get_blocks_batch(&mut self, from_height: u64) -> io::Result<Vec<Block>> {
        if !self.legacy {
            let req = Msg::GetBlocksMany { from_height, max: MAX_BLOCKS_PER_BATCH as u32 };
            match self.request(&req).await {
                Ok(Msg::Blocks(bs)) if bs.len() <= MAX_BLOCKS_PER_BATCH => return Ok(bs),
                Ok(_) => return Err(invalid("unexpected reply to GetBlocksMany")),
                Err(_) => {
                    self.legacy = true;
                    self.stream = None;
                }
            }
        }
        self.get_blocks(from_height).await
    }
}

// ------------------------------------------------------------
// Serving sync requests (shared by the overlay and clearnet listeners)
// ------------------------------------------------------------

/// Answers GetTip / GetHashes / GetBlocks from `chain`, pretending the tip is `lag`
/// blocks lower (0 on the overlay, clearnet::SERVE_LAG on clearnet).
pub(crate) fn serve_sync(chain: &Blockchain, msg: &Msg, lag: u64) -> Option<Msg> {
    let visible = chain.tip_height().saturating_sub(lag);
    match msg {
        Msg::GetTip => Some(Msg::Tip { height: visible, hash: chain.hash_at(visible)? }),
        Msg::GetHashes { from_height, count } => {
            let n = (*count as usize).min(MAX_HASHES_PER_RESPONSE);
            let hashes = (*from_height..=visible).take(n).filter_map(|h| chain.hash_at(h)).collect();
            Some(Msg::Hashes { from_height: *from_height, hashes })
        }
        Msg::GetBlocks { from_height } => {
            let start = usize::try_from(*from_height).unwrap_or(usize::MAX);
            let end = usize::try_from(visible).unwrap_or(usize::MAX).saturating_add(1);
            let take = end.saturating_sub(start).min(BLOCKS_PER_RESPONSE);
            Some(Msg::Blocks(blocks_within_budget(chain, start, take)))
        }
        Msg::GetBlocksMany { from_height, max } => {
            let start = usize::try_from(*from_height).unwrap_or(usize::MAX);
            let end = usize::try_from(visible).unwrap_or(usize::MAX).saturating_add(1);
            let cap = (*max as usize).clamp(1, MAX_BLOCKS_PER_BATCH);
            let take = end.saturating_sub(start).min(cap);
            Some(Msg::Blocks(blocks_within_budget(chain, start, take)))
        }
        _ => None,
    }
}

/// Up to `take` blocks from `start`, stopping before the reply passes BATCH_BYTE_BUDGET (the
/// first block is always included, and one block always fits in MAX_FRAME).
fn blocks_within_budget(chain: &Blockchain, start: usize, take: usize) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    let mut bytes = 0usize;
    for b in chain.blocks.iter().skip(start).take(take) {
        let n = codec().serialized_size(b).unwrap_or(u64::MAX) as usize;
        if !out.is_empty() && bytes.saturating_add(n) > BATCH_BYTE_BUDGET {
            break;
        }
        bytes = bytes.saturating_add(n);
        out.push(b.clone());
    }
    out
}

// ------------------------------------------------------------
// Fork protection + hybrid sync (used by both the node and the light wallet)
// ------------------------------------------------------------

/// What one overlay peer says its chain looks like.
#[derive(Clone, Debug)]
pub struct PeerTip {
    pub peer: String,
    pub height: u64,
    pub hash: Hash,
}

/// Asks up to `n` overlay peers (tier order) for their tip.
pub async fn overlay_tips(t: &Transport, peers: &[String], n: usize) -> Vec<PeerTip> {
    overlay_sessions(t, peers, n).await.into_iter().map(|(tip, _)| tip).collect()
}

/// Same, and keeps the connections, so the caller can go on with them instead of opening new
/// ones. All `n` are asked at once (a peer that can't be reached is replaced by the next one), so
/// one slow or dead peer no longer holds up the rest.
pub async fn overlay_sessions(t: &Transport, peers: &[String], n: usize) -> Vec<(PeerTip, Session)> {
    let mut rest = t.order_peers(peers).into_iter().take(n * 2);
    let mut asking = tokio::task::JoinSet::new();
    let ask = |t: Transport, peer: String| async move {
        let mut s = t.session(&peer).await.ok()?;
        let (height, hash) = s.get_tip().await.ok()?;
        Some((PeerTip { peer, height, hash }, s))
    };
    for peer in rest.by_ref().take(n) {
        asking.spawn(ask(t.clone(), peer));
    }
    let mut out: Vec<(PeerTip, Session)> = Vec::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    while out.len() < n {
        let next = match deadline {
            None => asking.join_next().await,
            Some(d) => match tokio::time::timeout_at(d, asking.join_next()).await {
                Ok(r) => r,
                Err(_) => break, // the slow ones have had their time
            },
        };
        match next {
            None => break,
            Some(Ok(Some(found))) => {
                out.push(found);
                deadline.get_or_insert_with(|| tokio::time::Instant::now() + TIP_GRACE);
            }
            Some(_) => {
                if let Some(peer) = rest.next() {
                    asking.spawn(ask(t.clone(), peer));
                }
            }
        }
    }
    out // dropping `asking` stops the rest
}

/// An overlay-vouched download plan for the clearnet lane: blocks `from_height ..` must
/// have exactly these hashes.
#[derive(Clone, Debug)]
pub struct HybridPlan {
    pub from_height: u64,
    pub expected: Vec<Hash>,
    pub vouched_by: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Overlay peers disagree about the chain we'd download: possible fork or eclipse
    /// attempt. Clearnet is skipped; fork resolution runs over the overlay.
    OverlayDisagrees,
    /// The vouched hashes don't start on our tip (we're on a different branch).
    NotOnOurChain,
}

/// Builds a HybridPlan from overlay tips, or None if we're close enough to the tip that
/// the overlay can do it. The hash list comes from the best overlay peer; if a second
/// overlay peer reports a tip at least as high, it must agree on the last planned hash.
pub async fn plan_hybrid(
    t: &Transport,
    tips: &[PeerTip],
    our_height: u64,
    our_tip_hash: Hash,
) -> Result<Option<HybridPlan>, PlanError> {
    let Some(best) = tips.iter().max_by_key(|p| p.height) else { return Ok(None) };
    if best.height < our_height + HYBRID_MIN_GAP {
        return Ok(None);
    }
    // Hashes from our tip (inclusive, as a link check) up to MAX_HASHES_PER_RESPONSE.
    let count = (best.height - our_height + 1).min(MAX_HASHES_PER_RESPONSE as u64) as u32;
    let mut s = t.session(&best.peer).await.map_err(|_| PlanError::OverlayDisagrees)?;
    let hashes = s.get_hashes(our_height, count).await.map_err(|_| PlanError::OverlayDisagrees)?;
    if hashes.len() < 2 {
        return Ok(None);
    }
    if hashes[0] != our_tip_hash {
        return Err(PlanError::NotOnOurChain);
    }
    let last_h = our_height + hashes.len() as u64 - 1;
    let last = *hashes.last().expect("len >= 2");
    let mut vouched_by = 1;
    for other in tips.iter().filter(|p| p.peer != best.peer && p.height >= last_h) {
        let ok = match t.session(&other.peer).await {
            Ok(mut s2) => matches!(s2.get_hashes(last_h, 1).await, Ok(h) if h.first() == Some(&last)),
            Err(_) => continue, // unreachable: not a disagreement
        };
        if !ok {
            return Err(PlanError::OverlayDisagrees);
        }
        vouched_by += 1;
        break; // one independent confirmation is enough per round
    }
    Ok(Some(HybridPlan { from_height: our_height + 1, expected: hashes[1..].to_vec(), vouched_by }))
}

/// Finds where `peer`'s chain leaves ours and downloads its branch, if the peer is on a
/// fork that is (a) newer than our finality depth and (b) strictly longer than ours.
/// `our_hashes` are our hashes for heights `start ..= our_tip`.
/// Returns (fork_height, branch). Ok(None) = peer is not on a better fork.
pub async fn fetch_fork(
    t: &Transport,
    peer: &str,
    start: u64,
    our_hashes: &[Hash],
    peer_height: u64,
    sig: &ValidatorSigCheck,
) -> io::Result<Option<(u64, Vec<Block>)>> {
    let our_tip = start + our_hashes.len() as u64 - 1;
    if peer_height < our_tip {
        return Ok(None); // shorter: never; equal length is decided by `Blockchain::wins_tie`
    }
    let mut s = t.session(peer).await?;
    let theirs = s.get_hashes(start, our_hashes.len() as u32).await?;
    let common = our_hashes.iter().zip(&theirs).take_while(|(a, b)| a == b).count();
    if common == 0 {
        return Err(invalid(format!(
            "peer's chain forks below our finalized height {start}; refusing (finality / checkpoint)"
        )));
    }
    let fork_height = start + common as u64 - 1;
    // Download the branch: just enough to be strictly longer, plus whatever the peer has
    // within a bound (the rest is ordinary extension afterwards).
    if common == our_hashes.len() && peer_height == our_tip {
        return Ok(None); // same chain
    }
    let want = (our_tip - fork_height).max(1);
    let limit = (FINALITY_DEPTH * 2).max(want);
    // Check every block as it arrives (height, parent link, signed by one of our validators)
    // and cap the total size, so a peer can't make us hold a big junk branch in memory before
    // `Blockchain::reorg` gets to look at it. Full validation still happens in `reorg`.
    let mut branch: Vec<Block> = Vec::new();
    let mut prev = our_hashes[common - 1];
    let mut bytes: u64 = 0;
    while (branch.len() as u64) < limit {
        let bs = s.get_blocks(fork_height + 1 + branch.len() as u64).await?;
        if bs.is_empty() {
            break;
        }
        for b in bs {
            if b.header.block_number != fork_height + 1 + branch.len() as u64 || b.header.parent_hash != prev {
                return Err(invalid("peer's branch is not linked; refusing it"));
            }
            if !sig.signed(&b.header) {
                return Err(invalid("peer's branch has a block not signed by a validator; refusing it"));
            }
            bytes = bytes.saturating_add(codec().serialized_size(&b).unwrap_or(u64::MAX));
            if bytes > MAX_FORK_BRANCH_BYTES {
                return Err(invalid("peer's branch is too large; refusing it"));
            }
            prev = b.header.block_hash();
            branch.push(b);
            if branch.len() as u64 >= limit {
                break;
            }
        }
    }
    if (branch.len() as u64) < want {
        return Ok(None);
    }
    Ok(Some((fork_height, branch)))
}

/// Most a competing branch may weigh while it is downloaded for fork choice (about 90 full
/// hybrid blocks; ordinary blocks are far smaller).
pub const MAX_FORK_BRANCH_BYTES: u64 = 256 << 20;

/// Our hashes from `max(finalized, tip - FINALITY_DEPTH)` to the tip (the reorg-able window).
pub fn reorg_window(chain: &Blockchain) -> (u64, Vec<Hash>) {
    let start = chain.finalized_height();
    let hashes = (start..=chain.tip_height()).filter_map(|h| chain.hash_at(h)).collect();
    (start, hashes)
}

pub fn log_equivocation(e: &Equivocation) {
    eprintln!(
        "[fork] EQUIVOCATION: validator {} signed two different blocks for slot {} ({} at height {} and {} at height {}). \
         That key is compromised or run twice; evidence gossiped for on-chain jailing.",
        hex::encode(&e.validator[..8]),
        e.slot,
        hex::encode(&e.a.block_hash()[..6]),
        e.a.block_number,
        hex::encode(&e.b.block_hash()[..6]),
        e.b.block_number,
    );
}

// ------------------------------------------------------------
// Light-client calls (what a wallet uses)
// ------------------------------------------------------------

/// How many peers a wallet tries before giving up on submitting (across all tiers).
const SUBMIT_ATTEMPTS: usize = 5;

/// Submit a tx into the Dandelion stem via ONE peer, picked in tier order (I2P first, then
/// Yggdrasil, then Tor, random within a tier). Falls through to the next peer / tier on
/// failure, up to SUBMIT_ATTEMPTS.
pub async fn submit_tx(t: &Transport, peers: &[String], tx: &ZKTransaction) -> io::Result<()> {
    let order = t.order_peers(peers);
    let mut last = None;
    for p in order.iter().take(SUBMIT_ATTEMPTS) {
        // Start the hop counter at a random value: with a fixed 0, the first node on the stem
        // would know the connection it came from is the wallet that MADE the transaction.
        let hops = os_rng().gen_range(0..=MAX_STEM_HOPS / 2);
        match t.send_once(p, &Msg::Stem { tx: tx.clone(), hops }).await {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| invalid("no peers configured")))
}

/// Submit an early free claim to the first reachable peer (tier order). The node checks the
/// voucher, gossips the claim, and the next proposer puts it on-chain.
pub async fn submit_claim(t: &Transport, peers: &[String], claim: &Claim) -> io::Result<()> {
    let order = t.order_peers(peers);
    let mut last = None;
    for p in order.iter().take(SUBMIT_ATTEMPTS) {
        match t.send_once(p, &Msg::Claim(claim.clone())).await {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| invalid("no peers configured")))
}

/// Download blocks after `chain`'s tip and APPLY them (full validation: signatures,
/// proofs, supply rules). A peer serving an invalid block is abandoned and the next peer
/// is tried. Returns the number of new blocks. v0.5 trusted whatever a peer sent.
#[allow(dead_code)] // kept for callers that don't use hybrid mode
pub async fn sync_chain(t: &Transport, peers: &[String], chain: &mut Blockchain) -> io::Result<usize> {
    sync_chain_hybrid(t, peers, None, chain).await
}

/// Light-wallet / one-shot sync with optional clearnet bulk download and fork protection:
///  1. ask overlay peers for their tips;
///  2. hybrid: download the overlay-vouched range over clearnet, verify hashes, validate;
///  3. finish over the overlay; if a peer is on a strictly longer branch that forks above
///     our finality depth, reorganise onto it.
pub async fn sync_chain_hybrid(
    t: &Transport,
    peers: &[String],
    clearnet: Option<&ClearnetSync>,
    chain: &mut Blockchain,
) -> io::Result<usize> {
    let mut added = 0usize;
    let (tips, open): (Vec<PeerTip>, Vec<Session>) = overlay_sessions(t, peers, TIP_QUORUM).await.into_iter().unzip();
    let mut open: HashMap<String, Session> = open.into_iter().map(|s| (s.peer.clone(), s)).collect();
    if let Some(cn) = clearnet.filter(|c| c.has_peers()) {
        'clearnet: loop {
            if added >= MAX_WALLET_SYNC_BLOCKS {
                return Err(invalid("sync limit reached"));
            }
            let plan = match plan_hybrid(t, &tips, chain.tip_height(), chain.tip_hash()).await {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    eprintln!("[sync] clearnet skipped: {e:?}; syncing over the overlay");
                    break;
                }
            };
            let mut progressed = false;
            for (w, window) in plan.expected.chunks(HYBRID_WINDOW).enumerate() {
                let from = plan.from_height + (w * HYBRID_WINDOW) as u64;
                let Ok(blocks) = cn.fetch_verified(from, window).await else { break };
                for b in &blocks {
                    // A bad clearnet block must not take the wallet offline: stop the clearnet
                    // lane and finish over the overlay, which validates everything itself.
                    if let Err(e) = chain.apply_block(b, now_secs()) {
                        eprintln!(
                            "[sync] clearnet block {} is invalid ({e:?}); finishing over the overlay",
                            b.header.block_number
                        );
                        break 'clearnet;
                    }
                    added += 1;
                    progressed = true;
                }
                if blocks.len() < window.len() {
                    break;
                }
            }
            if !progressed {
                break;
            }
        }
        if added > 0 {
            println!("[sync] {added} block(s) over clearnet, vouched by the overlay");
        }
    }

    let mut order: Vec<String> = tips.iter().map(|p| p.peer.clone()).collect();
    for p in t.order_peers(peers) {
        if !order.contains(&p) {
            order.push(p);
        }
    }
    let mut last_err = None;
    let mut reached = false;
    let mut caught_up = false;
    'peers: for peer in &order {
        if caught_up {
            // Already caught up with one peer: only bother peers that claim a longer chain
            // (that's how we notice a better fork).
            let longer = tips.iter().any(|p| {
                &p.peer == peer && (p.height > chain.tip_height() || (p.height == chain.tip_height() && p.hash != chain.tip_hash()))
            });
            if !longer {
                continue;
            }
        }
        let mut s = match open.remove(peer) {
            Some(s) => s, // still connected from asking for its tip (reconnects by itself if not)
            None => match t.session(peer).await {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            },
        };
        loop {
            if added >= MAX_WALLET_SYNC_BLOCKS {
                return Err(invalid("sync limit reached"));
            }
            let from_height = chain.tip_height() + 1;
            let bs = match s.get_blocks_batch(from_height).await {
                Ok(bs) => bs,
                Err(e) => {
                    last_err = Some(e);
                    continue 'peers;
                }
            };
            reached = true;
            if bs.is_empty() {
                caught_up = true;
                // Equal-length fork with this peer: let the tie-break decide.
                let tied = tips.iter().find(|p| &p.peer == peer && p.height == chain.tip_height() && p.hash != chain.tip_hash());
                if let Some(tp) = tied {
                    let (start, ours) = reorg_window(chain);
                    let sig = chain.validator_sig_check();
                    if let Ok(Some((fork_h, branch))) = fetch_fork(t, peer, start, &ours, tp.height, &sig).await {
                        if let Ok(orphaned) = chain.reorg(fork_h, &branch, now_secs()) {
                            println!("[fork] tie-break at height {fork_h}: dropped {} block(s), adopted {}", orphaned.len(), branch.len());
                            added += branch.len();
                        }
                    }
                }
                break;
            }
            if bs[0].header.parent_hash != chain.tip_hash() {
                // Different branch: fork choice.
                if let Some(eq) = chain.detect_equivocation(&bs[0].header) {
                    log_equivocation(&eq);
                }
                let peer_h = match s.get_tip().await {
                    Ok((h, _)) => h,
                    Err(e) => {
                        last_err = Some(e);
                        continue 'peers;
                    }
                };
                let (start, ours) = reorg_window(chain);
                let sig = chain.validator_sig_check();
                match fetch_fork(t, peer, start, &ours, peer_h, &sig).await {
                    Ok(Some((fork_h, branch))) => match chain.reorg(fork_h, &branch, now_secs()) {
                        Ok(orphaned) => {
                            println!(
                                "[fork] reorg at height {fork_h}: dropped {} block(s), adopted {}",
                                orphaned.len(),
                                branch.len()
                            );
                            added += branch.len();
                            continue; // keep extending from this peer
                        }
                        Err(e) => last_err = Some(invalid(format!("fork rejected: {e:?}"))),
                    },
                    Ok(None) => {}
                    Err(e) => last_err = Some(e),
                }
                continue 'peers;
            }
            for b in &bs {
                if let Err(e) = chain.apply_block(b, now_secs()) {
                    eprintln!(
                        "[sync] rejected block {} from {}: {e:?}{}",
                        b.header.block_number,
                        peer,
                        if matches!(e, crate::chain::BlockError::CheckpointMismatch) { " (conflicts with a --checkpoint: wrong chain)" } else { "" }
                    );
                    last_err = Some(invalid(format!("peer served invalid block: {e:?}")));
                    continue 'peers;
                }
                added += 1;
            }
        }
    }
    if reached || added > 0 {
        return Ok(added);
    }
    Err(last_err.unwrap_or_else(|| invalid("no peers configured")))
}

// ------------------------------------------------------------
// Node
// ------------------------------------------------------------
pub struct NodeConfig {
    /// Signed wallet updates to hand out, if this folder exists (see update.rs).
    pub updates_dir: Option<std::path::PathBuf>,
    /// Which tiers are enabled and where their proxies are.
    pub transport: TransportConfig,
    /// Must be loopback; expose it only through a Tor hidden service / I2P server tunnel.
    pub listen: SocketAddr,
    /// Optional second listener on our own Yggdrasil address (must be in 200::/7).
    pub listen_yggdrasil: Option<SocketAddr>,
    pub bootstrap: Vec<String>,
    pub max_inbound: usize,
    /// Seconds without a successful Tor connection (after a failure) before we call
    /// ourselves offline.
    pub offline_after: u64,
    /// Runtime switch for the Bluetooth fallback (only has an effect when the crate is
    /// built with `--features bluetooth`; defaults to on in that build).
    pub ble_fallback: bool,
    /// Tier 5: LAN multicast store-and-forward when offline (`--lan-relay on`). Off by default.
    pub lan_relay: bool,
    /// Hybrid mode: clearnet block-sync lane (`--clearnet-sync hybrid`). None = off.
    pub clearnet: Option<ClearnetConfig>,
    /// Slashing protection: the last slot this validator signed is persisted here BEFORE the
    /// block is broadcast, and the node refuses to sign that slot again (so a crash-restart
    /// can't double-sign and get jailed). None = in memory only.
    pub signed_slot_file: Option<PathBuf>,
}

/// Reads the slashing-protection file (missing/garbled = 0).
pub fn read_signed_slot(p: &Path) -> u64 {
    std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

/// Durably records `slot` as signed (write tmp, fsync, rename).
pub fn write_signed_slot(p: &Path, slot: u64) -> io::Result<()> {
    use std::io::Write;
    let tmp = p.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(slot.to_string().as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)
}

struct NodeState {
    chain: Blockchain,
    mempool: Mempool,
    peers: Vec<String>,
    seen_stem: SeenSet,
    seen_fluff: SeenSet,
    /// Checked txs we passed on in the stem phase. One that comes back has gone round in a circle.
    stemmed: SeenSet,
    stem_peer: Option<(String, Instant)>,
    relay: RelayStore,
    was_offline: bool,
    /// Equivocation evidence seen so far (bounded) and the validators it implicates.
    equivocations: Vec<Equivocation>,
    flagged_validators: HashSet<[u8; 32]>,
    /// Valid early-claim submissions waiting for a proposer (bounded).
    claim_pool: Vec<Claim>,
}

pub struct Node {
    cfg: NodeConfig,
    transport: Transport,
    state: Mutex<NodeState>,
    /// Bounds concurrent pairing checks (the expensive part of validation).
    verify_budget: Semaphore,
    /// Global budget for serving block downloads (bandwidth amplification guard).
    serve_budget: Mutex<TokenBucket>,
    /// Global budget for handing out wallet updates (at most 1 MB/s; never starves block serving).
    update_budget: Mutex<TokenBucket>,
    signer: Option<SigningKey>,
    /// Outbound clearnet sync lane (hybrid mode only).
    clearnet: Option<ClearnetSync>,
    /// Separate global budget + per-IP limiter for the clearnet listener, so clearnet
    /// downloaders can never starve overlay peers.
    clearnet_serve_budget: Mutex<TokenBucket>,
    clearnet_bouncer: Mutex<NetworkBouncer>,
    /// Wakes the sync task early (e.g. a gossiped block didn't attach: we're behind or forked).
    sync_now: Notify,
    /// Open connections to gossip peers (validators only), one task each.
    links: Mutex<HashMap<String, mpsc::Sender<Msg>>>,
}

impl Node {
    /// Locks the node state. A poisoned lock means an earlier panic may have left the state
    /// half-updated, so the process stops; systemd (Restart=always) restarts it from the saved
    /// chain. Without this, every later lock would panic and the node would hang on, alive but
    /// no longer producing blocks.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, NodeState> {
        self.state.lock().unwrap_or_else(|_| {
            eprintln!("[node] internal error (poisoned state lock); restarting");
            std::process::exit(70)
        })
    }

    pub fn new(cfg: NodeConfig, chain: Blockchain, signer: Option<SigningKey>) -> Arc<Self> {
        let mut tcfg = cfg.transport.clone();
        tcfg.offline_after = cfg.offline_after;
        let transport = MultiTransport::new(tcfg);
        let mut peers: Vec<String> = Vec::new();
        for p in &cfg.bootstrap {
            match transport.accept_peer(p) {
                Some(c) if !peers.contains(&c) => peers.push(c),
                Some(_) => {}
                None => eprintln!("[node] ignoring bootstrap peer {p} (bad address or its transport is disabled)"),
            }
        }
        Arc::new(Self {
            transport,
            state: Mutex::new(NodeState {
                chain,
                mempool: Mempool::new(5000),
                peers,
                seen_stem: SeenSet::new(20_000),
                seen_fluff: SeenSet::new(20_000),
                stemmed: SeenSet::new(20_000),
                stem_peer: None,
                relay: RelayStore::new(),
                was_offline: false,
                equivocations: Vec::new(),
                flagged_validators: HashSet::new(),
                claim_pool: Vec::new(),
            }),
            verify_budget: Semaphore::new(4),
            serve_budget: Mutex::new(TokenBucket::new(20.0, 40.0)),
            update_budget: Mutex::new(TokenBucket::new(8.0, 40.0)),
            signer,
            clearnet: cfg.clearnet.as_ref().map(|c| ClearnetSync::new(c.peers.clone())),
            clearnet_serve_budget: Mutex::new(TokenBucket::new(200.0, 400.0)),
            clearnet_bouncer: Mutex::new(NetworkBouncer::new(50, Duration::from_secs(60), {
                let mut salt = [0u8; 32];
                getrandom::getrandom(&mut salt).expect("os randomness");
                salt
            })),
            sync_now: Notify::new(),
            links: Mutex::new(HashMap::new()),
            cfg,
        })
    }

    pub fn tip(&self) -> (u64, Hash) {
        let st = self.lock_state();
        (st.chain.tip_height(), st.chain.tip_hash())
    }

    #[allow(dead_code)] // used by tests and operators' tooling
    pub fn equivocations(&self) -> Vec<Equivocation> {
        self.lock_state().equivocations.clone()
    }

    /// Keeps new, valid evidence in the pool and gossips it. Returns true if it was new.
    fn record_equivocation(self: &Arc<Self>, e: Equivocation) -> bool {
        let targets = {
            let mut st = self.lock_state();
            let dup = st.equivocations.iter().any(|x| x.slot == e.slot && x.validator == e.validator);
            if dup {
                return false;
            }
            let slot = st.chain.slot_of(now_secs());
            if st.chain.verify_evidence(&e, slot).is_err() {
                return false; // invalid, stale, or already punished on-chain
            }
            log_equivocation(&e);
            st.flagged_validators.insert(e.validator);
            eprintln!("[fork] {} validator key(s) flagged for equivocation so far", st.flagged_validators.len());
            if st.equivocations.len() >= 64 {
                st.equivocations.remove(0);
            }
            st.equivocations.push(e.clone());
            self.transport.pick_fanout(&st.peers, FANOUT)
        };
        for p in targets {
            self.send_to(p, Msg::Evidence(e.clone()));
        }
        true
    }

    /// Keeps a new, valid claim in the pool and gossips it. Returns true if it was new.
    fn record_claim(self: &Arc<Self>, c: Claim) -> bool {
        let targets = {
            let mut st = self.lock_state();
            if st.claim_pool.iter().any(|x| x.voucher_id == c.voucher_id || x.owner == c.owner) {
                return false;
            }
            if st.chain.verify_claim(&c).is_err() {
                return false; // bad voucher, already redeemed, or the pool is exhausted
            }
            if st.claim_pool.len() >= 256 {
                Self::prune_claims(&mut st); // non-validators never build blocks: drop redeemed ones here
                if st.claim_pool.len() >= 256 {
                    return false;
                }
            }
            st.claim_pool.push(c.clone());
            self.transport.pick_fanout(&st.peers, FANOUT)
        };
        for p in targets {
            self.send_to(p, Msg::Claim(c.clone()));
        }
        true
    }

    /// Drops claims the chain no longer accepts (redeemed on-chain, or pool exhausted).
    fn prune_claims(st: &mut NodeState) {
        let NodeState { chain, claim_pool, .. } = st;
        claim_pool.retain(|c| chain.verify_claim(c).is_ok());
    }

    /// Drops pool entries the chain no longer accepts (already punished, or too old).
    fn prune_evidence(st: &mut NodeState) {
        let slot = st.chain.slot_of(now_secs());
        let NodeState { chain, equivocations, .. } = st;
        equivocations.retain(|e| chain.verify_evidence(e, slot).is_ok());
    }

    pub fn height(&self) -> u64 {
        self.lock_state().chain.tip().header.block_number
    }

    /// Keeps `log` (DIR/blocks.log) equal to our chain, without genesis. `saved[i]` is the hash
    /// of the block stored as record i (height i + 1). Each round only the new blocks are
    /// appended; after a reorg the replaced blocks are cut from the end first. Every write is
    /// fsynced. The log is re-validated block by block on load, so it is never trusted.
    pub async fn persist_loop(self: Arc<Self>, mut log: crate::blocklog::BlockLog, mut saved: Vec<Hash>) {
        loop {
            sleep(Duration::from_secs(2)).await;
            let (keep, new_blocks): (usize, Vec<Block>) = {
                let st = self.lock_state();
                let c = &st.chain;
                let tip = c.tip_height() as usize;
                // Highest stored height that still matches the chain. Blocks link by parent
                // hash, so everything below a matching block matches too.
                let mut keep = saved.len().min(tip);
                while keep > 0 && c.hash_at(keep as u64) != Some(saved[keep - 1]) {
                    keep -= 1;
                }
                if keep == saved.len() && keep == tip {
                    continue;
                }
                (keep, c.blocks[keep + 1..].to_vec())
            };
            if let Err(e) = log.truncate(keep) {
                eprintln!("[node] can't save the chain (truncate): {e}");
                continue;
            }
            saved.truncate(keep);
            let enc: Vec<Vec<u8>> = new_blocks.iter().map(crate::encode_block).collect();
            match log.append_batch(&enc) {
                Ok(()) => saved.extend(new_blocks.iter().map(|b| b.header.block_hash())),
                Err(e) => eprintln!("[node] can't save the chain (append): {e}"),
            }
        }
    }

    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        if !self.cfg.listen.ip().is_loopback() {
            return Err(invalid(
                "refusing to listen on a non-loopback address; publish a Tor hidden service instead",
            ));
        }
        let listener = TcpListener::bind(self.cfg.listen).await?;
        println!(
            "[node] listening on {} (loopback; expose via Tor hidden service / I2P server tunnel)",
            self.cfg.listen
        );
        println!(
            "[node] transports in tier order: {}; offline relay: bluetooth {}, lan {}",
            self.transport.config().enabled_names().join(" -> "),
            if cfg!(feature = "bluetooth") && self.cfg.ble_fallback { "on" } else { "off" },
            if self.cfg.lan_relay { "on" } else { "off" },
        );
        let inbound = Arc::new(Semaphore::new(self.cfg.max_inbound));
        if let Some(addr) = self.cfg.listen_yggdrasil {
            let ok = matches!(addr, SocketAddr::V6(v6) if is_yggdrasil_ip(v6.ip()));
            if !ok {
                return Err(invalid("--listen-yggdrasil must be an address in 200::/7"));
            }
            let ylist = TcpListener::bind(addr).await?;
            println!("[node] also listening on Yggdrasil {addr} (encrypted, NOT anonymous)");
            tokio::spawn(self.clone().accept_loop(ylist, inbound.clone()));
        }
        if let Some(cn) = &self.cfg.clearnet {
            println!(
                "[node] hybrid mode: clearnet lane is BLOCK SYNC ONLY ({} clearnet sync peer(s)); txs, stems, cover traffic and peer exchange stay on {}",
                cn.peers.len(),
                self.transport.config().enabled_names().join(" / ")
            );
            if let Some(addr) = cn.listen {
                if !clearnet::ip_ok(&addr.ip(), cn.allow_private) && !addr.ip().is_unspecified() {
                    return Err(invalid("--listen-clearnet: address not allowed (private? add --clearnet-allow-private)"));
                }
                let clist = TcpListener::bind(addr).await?;
                println!(
                    "[node] serving block sync on clearnet {addr} (public: this IP is visible as a Latens node; newest {} block(s) withheld)",
                    clearnet::SERVE_LAG
                );
                tokio::spawn(self.clone().clearnet_accept_loop(clist));
            }
        }

        tokio::spawn(self.clone().sync_task());
        tokio::spawn(self.clone().producer_task());
        tokio::spawn(self.clone().cover_task());
        tokio::spawn(self.clone().offline_task());
        #[cfg(feature = "bluetooth")]
        if self.cfg.ble_fallback {
            tokio::spawn(self.clone().ble_receive_task());
        }
        if self.cfg.lan_relay {
            tokio::spawn(self.clone().lan_receive_task());
        }
        self.accept_loop(listener, inbound).await
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener, inbound: Arc<Semaphore>) -> io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let Ok(permit) = inbound.clone().try_acquire_owned() else {
                continue; // at capacity: drop
            };
            let node = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = node.handle_conn(stream).await;
            });
        }
    }

    // ---- clearnet (sync-only) inbound ----
    async fn clearnet_accept_loop(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let slots = Arc::new(Semaphore::new(clearnet::MAX_INBOUND_CLEARNET));
        loop {
            let (stream, from) = listener.accept().await?;
            if !self.clearnet_bouncer.lock().unwrap().check_request(from.ip()) {
                continue;
            }
            let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
            let node = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = node.handle_clearnet_conn(stream, from).await;
            });
        }
    }

    /// Answers GetTip / GetHashes / GetBlocks only (lagged by SERVE_LAG). Anything else,
    /// a tx included, closes the connection: nothing enters the node over clearnet.
    async fn handle_clearnet_conn(self: Arc<Self>, mut stream: TcpStream, from: SocketAddr) -> io::Result<()> {
        let mut bucket = TokenBucket::new(40.0, 80.0);
        loop {
            let (msg, _) = timeout(IO_TIMEOUT, read_msg(&mut stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
            if !clearnet::is_sync_request(&msg) {
                return Ok(()); // not a sync request: hang up, never process it
            }
            if !bucket.allow_cost(msg_cost(&msg)) || !self.clearnet_bouncer.lock().unwrap().check_request(from.ip()) {
                return Ok(());
            }
            if matches!(msg, Msg::GetBlocks { .. }) && !self.clearnet_serve_budget.lock().unwrap().allow() {
                // Out of serving budget: hang up rather than answer "no blocks", so the client
                // tries another source instead of believing it is caught up.
                return Ok(());
            }
            let reply = {
                let st = self.lock_state();
                match serve_sync(&st.chain, &msg, clearnet::SERVE_LAG) {
                    Some(r) => r,
                    None => return Ok(()),
                }
            };
            timeout(IO_TIMEOUT, write_msg(&mut stream, &reply))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
        }
    }

    // ---- inbound ----
    async fn handle_conn(self: Arc<Self>, mut stream: TcpStream) -> io::Result<()> {
        let mut bucket = TokenBucket::new(5.0, 20.0);
        loop {
            let (msg, frame_len) = timeout(IO_TIMEOUT, read_msg(&mut stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
            if !bucket.allow_cost(msg_cost(&msg)) {
                return Ok(()); // over budget: hang up
            }
            if matches!(msg, Msg::GetBlocks { .. } | Msg::GetBlocksMany { .. }) && !self.serve_budget.lock().unwrap().allow() {
                // The node's block-serving budget is spent (one busy peer can use it up): hang up
                // rather than answer "no blocks", so the asker moves on to another peer instead of
                // believing it is caught up.
                return Ok(());
            }
            if matches!(msg, Msg::GetUpdate { .. }) && !self.update_budget.lock().unwrap().allow() {
                return Ok(()); // wallet downloads get their own small share; the wallet waits and goes on
            }
            if let Some(reply) = self.handle_msg(msg, frame_len).await {
                timeout(IO_TIMEOUT, write_msg(&mut stream, &reply))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
            }
        }
    }

    async fn handle_msg(self: &Arc<Self>, msg: Msg, frame_len: usize) -> Option<Msg> {
        match msg {
            Msg::Cover(_) => None,
            Msg::GetPeers => {
                let st = self.lock_state();
                Some(Msg::Peers(st.peers.choose_multiple(&mut os_rng(), 16).cloned().collect()))
            }
            // Unsolicited peer lists are ignored: accepting them let any inbound
            // connection flood the peer table with attacker onions (eclipse attack).
            // We only learn peers from replies to our own GetPeers (sync_task).
            Msg::Peers(_) => None,
            Msg::GetBlocks { .. } | Msg::GetBlocksMany { .. } => {
                // (the serving budget is checked in handle_conn, which hangs up when it is spent)
                let st = self.lock_state();
                serve_sync(&st.chain, &msg, 0)
            }
            Msg::GetTip | Msg::GetHashes { .. } => {
                let st = self.lock_state();
                serve_sync(&st.chain, &msg, 0)
            }
            Msg::Tip { .. } | Msg::Hashes { .. } => None,
            Msg::Stem { tx, hops } => {
                if frame_len <= MAX_TX_FRAME {
                    self.on_stem(tx, hops).await;
                }
                None
            }
            Msg::Tx(tx) => {
                if frame_len <= MAX_TX_FRAME {
                    self.on_tx(tx).await;
                }
                None
            }
            Msg::Block(b) => {
                self.on_block(b).await;
                None
            }
            Msg::Evidence(e) => {
                if self.record_equivocation(e) {
                    eprintln!("[fork] evidence received from a peer; will be included on-chain");
                }
                None
            }
            Msg::Claim(c) => {
                if frame_len <= MAX_TX_FRAME {
                    self.record_claim(c);
                }
                None
            }
            // Relay frames belong to the Bluetooth path only.
            Msg::Blocks(_) | Msg::Relay { .. } => None,
            // (budget: handle_conn)
            Msg::GetUpdate { item, offset } => {
                let dir = self.cfg.updates_dir.clone()?;
                let (total, data) = tokio::task::spawn_blocking(move || crate::update::serve(&dir, &item, offset)).await.ok()?;
                Some(Msg::UpdateData { total, data })
            }
            Msg::UpdateData { .. } => None,
        }
    }

    /// Cheap checks under the lock, pairing check on a blocking thread WITHOUT the lock
    /// (v0.5 ran the pairing check while holding the chain mutex, stalling the node).
    async fn verify_tx(self: &Arc<Self>, tx: &ZKTransaction, for_relay: bool) -> bool {
        if tx.priority_fee < MIN_RELAY_FEE {
            return false;
        }
        // Transactions never wait for a verifier slot: when all are busy the tx is dropped (peers
        // resend). Queueing would let a tx flood keep every core busy and starve block production.
        // Blocks (on_block) still wait their turn.
        let Ok(_permit) = self.verify_budget.try_acquire() else {
            return false;
        };
        let verifier = {
            let st = self.lock_state();
            match st.chain.state.validate_tx_cheap(tx) {
                Ok(()) => {}
                Err(crate::chain::TxError::UnknownAnchor) if for_relay => {}
                Err(_) => return false,
            }
            st.chain.state.verifier()
        };
        let tx2 = tx.clone();
        tokio::task::spawn_blocking(move || verifier.verify(&tx2)).await.unwrap_or(false)
    }

    // ---- Dandelion++ ----
    async fn on_stem(self: &Arc<Self>, tx: ZKTransaction, hops: u8) {
        let id = tx.id();
        // Marked seen while it is checked (so copies arriving meanwhile aren't verified twice),
        // but forgotten again if the check fails: a valid tx we couldn't check yet (we were a
        // block behind, or every verifier slot was busy) must not be ignored for good.
        let looped = {
            let mut st = self.lock_state();
            if st.seen_stem.insert(id) {
                None
            } else {
                Some(st.stemmed.contains(&id) && !st.seen_fluff.contains(&id))
            }
        };
        match looped {
            None => {}
            // We already checked it and passed it on (the id covers the whole tx, proof included),
            // and it came back: the stem has gone round in a circle, which on a small network is
            // the usual case. Announce it now. Dropping it here (before v0.9.11) left the payment
            // waiting for a 30-60 s embargo timer.
            Some(true) => return self.fluff(tx),
            Some(false) => return,
        }
        if !self.verify_tx(&tx, false).await {
            self.lock_state().seen_stem.forget(&id);
            return;
        }
        let decision = {
            let mut st = self.lock_state();
            if st.chain.state.validate_tx_cheap(&tx).is_err() {
                None // state moved on while we verified
            } else {
                // Offline: no tier can carry the stem, so fluff locally; fluff() queues
                // the tx for the Bluetooth / LAN relay and for resubmission later.
                let peer = if st.was_offline { None } else { self.stem_peer(&mut st) };
                let action = stem_decision(hops, peer.is_some(), os_rng().gen::<f64>());
                Some((action, peer))
            }
        };
        match decision {
            None => {}
            Some((StemAction::Forward, Some(peer))) => {
                self.lock_state().stemmed.insert(id);
                self.send_to(peer, Msg::Stem { tx: tx.clone(), hops: hops.saturating_add(1) });
                self.clone().embargo(tx);
            }
            Some(_) => self.fluff(tx),
        }
    }

    /// Every node on the stem arms a timer; if the tx hasn't been fluffed by then
    /// (a stem node died or is malicious), it fluffs the tx itself.
    fn embargo(self: Arc<Self>, tx: ZKTransaction) {
        tokio::spawn(async move {
            let secs = os_rng().gen_range(EMBARGO_SECS.0..=EMBARGO_SECS.1);
            sleep(Duration::from_secs(secs)).await;
            let fluffed = self.lock_state().seen_fluff.contains(&tx.id());
            if !fluffed {
                self.fluff(tx);
            }
        });
    }

    async fn on_tx(self: &Arc<Self>, tx: ZKTransaction) {
        let id = tx.id();
        if self.lock_state().seen_fluff.contains(&id) {
            return;
        }
        if self.verify_tx(&tx, false).await {
            self.fluff(tx);
        }
    }

    /// Enter the mempool and gossip to a random subset of peers.
    fn fluff(self: &Arc<Self>, tx: ZKTransaction) {
        let targets = {
            let mut st = self.lock_state();
            if !st.seen_fluff.insert(tx.id()) {
                return;
            }
            let _ = st.mempool.submit(tx.clone());
            if st.was_offline {
                // Tier 4: queue for Bluetooth / LAN store-and-forward (offline_task pushes it).
                let _ = st.relay.insert(tx.clone(), 0, now_secs());
            }
            self.transport.pick_fanout(&st.peers, FANOUT)
        };
        for p in targets {
            self.send_to(p, Msg::Tx(tx.clone()));
        }
    }

    /// Re-gossip a tx we already accepted (used when coming back online: these were
    /// queued while offline, so `fluff` would dedupe them).
    fn regossip(self: &Arc<Self>, tx: ZKTransaction) {
        let targets = {
            let st = self.lock_state();
            if st.chain.state.validate_tx_cheap(&tx).is_err() {
                return; // mined or invalid by now
            }
            self.transport.pick_fanout(&st.peers, FANOUT)
        };
        for p in targets {
            self.send_to(p, Msg::Tx(tx.clone()));
        }
    }

    /// Dandelion stem peer for this epoch: a random peer from the best healthy tier.
    fn stem_peer(&self, st: &mut NodeState) -> Option<String> {
        let expired = st.stem_peer.as_ref().map_or(true, |(_, t)| t.elapsed() > STEM_EPOCH);
        if expired {
            st.stem_peer = self.transport.order_peers(&st.peers).into_iter().next().map(|p| (p, Instant::now()));
        }
        st.stem_peer.as_ref().map(|(p, _)| p.clone())
    }

    // ---- blocks ----
    async fn on_block(self: &Arc<Self>, block: Block) {
        let Ok(_permit) = self.verify_budget.acquire().await else {
            return;
        };
        let node = self.clone();
        let b2 = block.clone();
        let applied = tokio::task::spawn_blocking(move || node.try_apply(&b2)).await.unwrap_or(false);
        if !applied {
            // Commonest lockstep fork: a sibling of our tip that wins the tie-break. Switch
            // locally, no Tor round trip needed.
            let sibling = {
                let st = self.lock_state();
                let h = st.chain.tip_height();
                h > 0
                    && block.header.block_number == h
                    && st.chain.hash_at(h - 1) == Some(block.header.parent_hash)
                    && st.chain.wins_tie(&block.header)
                    && st.chain.detect_equivocation(&block.header).is_none()
            };
            if sibling {
                let h = block.header.block_number;
                if self.adopt_branch("gossip", h - 1, vec![block.clone()]).await {
                    let targets = {
                        let st = self.lock_state();
                        self.transport.pick_fanout(&st.peers, FANOUT)
                    };
                    for p in targets {
                        self.send_to(p, Msg::Block(block.clone()));
                    }
                }
                return;
            }
            let (eq, ahead_or_forked) = {
                let st = self.lock_state();
                let tip_h = st.chain.tip_height();
                let eq = st.chain.detect_equivocation(&block.header);
                let ahead = block.header.block_number > tip_h;
                let forked = (block.header.block_number == tip_h + 1 && block.header.parent_hash != st.chain.tip_hash())
                    || st.chain.wins_tie(&block.header); // sibling of our tip that would win the tie
                (eq, ahead || forked)
            };
            if let Some(e) = eq {
                self.record_equivocation(e); // never re-gossip either block
            } else if ahead_or_forked {
                self.sync_now.notify_one(); // behind or on a different branch: sync now
            }
            return;
        }
        {
            let targets = {
                let st = self.lock_state();
                self.transport.pick_fanout(&st.peers, FANOUT)
            };
            for p in targets {
                self.send_to(p, Msg::Block(block.clone()));
            }
        }
    }

    fn try_apply(&self, block: &Block) -> bool {
        self.apply_inner(block, true)
    }

    /// Same, without a log line per block (bulk clearnet sync).
    fn try_apply_quiet(&self, block: &Block) -> bool {
        self.apply_inner(block, false)
    }

    fn apply_inner(&self, block: &Block, log: bool) -> bool {
        let mut st = self.lock_state();
        let NodeState { chain, mempool, .. } = &mut *st;
        // A panic while applying a block could leave the chain half-applied, so it must not be
        // swallowed: stop and let systemd restart the node from the saved chain.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| chain.apply_block(block, now_secs()))) {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return false,
            Err(_) => {
                eprintln!("[node] a block caused an internal error; restarting from the saved chain");
                std::process::exit(70)
            }
        }
        mempool.purge_spent(|n| chain.state.is_spent(n));
        let h = chain.tip_height();
        if log || h % 1000 == 0 {
            println!("[node] height {h} {}", hex::encode(&chain.tip_hash()[..6]));
        }
        true
    }

    // ---- background tasks ----
    async fn sync_task(self: Arc<Self>) {
        loop {
            self.discover_peers().await;
            self.sync_once().await;
            tokio::select! {
                _ = sleep(Duration::from_secs(60)) => {}
                _ = self.sync_now.notified() => sleep(Duration::from_secs(2)).await,
            }
        }
    }

    /// Peers in tier order (I2P, Yggdrasil, Tor; cooling-down tiers last).
    fn ordered_peers(&self) -> Vec<String> {
        let peers = self.lock_state().peers.clone();
        self.transport.order_peers(&peers)
    }

    async fn discover_peers(self: &Arc<Self>) {
        for peer in self.ordered_peers().into_iter().take(3) {
            if let Ok(Msg::Peers(list)) = self.transport.request(&peer, &Msg::GetPeers).await {
                let mut st = self.lock_state();
                for p in list.into_iter().take(16) {
                    if st.peers.len() >= MAX_PEERS {
                        break;
                    }
                    if let Some(c) = self.transport.accept_peer(&p) {
                        if !st.peers.contains(&c) {
                            st.peers.push(c);
                        }
                    }
                }
                return;
            }
        }
    }

    /// One sync round:
    ///  1. ask up to TIP_QUORUM overlay peers for their tip;
    ///  2. hybrid mode + far behind: bulk-download the overlay-vouched range over clearnet;
    ///  3. finish over the overlay from the best peer, with fork choice (bounded reorg).
    async fn sync_once(self: &Arc<Self>) {
        let peers = self.lock_state().peers.clone();
        let tips = overlay_tips(&self.transport, &peers, TIP_QUORUM).await;
        if let Some(cn) = self.clearnet.clone().filter(|c| c.has_peers()) {
            self.clearnet_catch_up(&cn, &tips).await;
        }
        let (our_h, our_hash) = self.tip();
        // Best tip first; peers on our tip are fine to skip.
        let mut by_height = tips.clone();
        by_height.sort_by(|a, b| b.height.cmp(&a.height));
        for tp in by_height.iter().filter(|p| p.height > our_h || (p.height == our_h && p.hash != our_hash)) {
            if self.sync_from(&tp.peer, tp.height, Some(tp.hash)).await {
                return;
            }
        }
        if tips.is_empty() {
            // Peers that don't speak GetTip yet (v0.9.1): plain extension.
            for peer in self.ordered_peers().into_iter().take(3) {
                if self.sync_from(&peer, 0, None).await {
                    return;
                }
            }
        }
    }

    /// Hybrid mode: download what the overlay vouches for from clearnet peers, in windows,
    /// fully validating every block. Stops on any disagreement and leaves it to the overlay.
    async fn clearnet_catch_up(self: &Arc<Self>, cn: &ClearnetSync, tips: &[PeerTip]) {
        let started = Instant::now();
        let mut added = 0u64;
        loop {
            let (h, hash) = self.tip();
            let plan = match plan_hybrid(&self.transport, tips, h, hash).await {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    eprintln!("[clearnet] skipped this round: {e:?}; syncing over the overlay instead");
                    break;
                }
            };
            if plan.vouched_by < 2 && tips.len() < 2 {
                eprintln!("[clearnet] only one overlay peer vouches for this range; add more --bootstrap peers for stronger fork protection");
            }
            let mut progressed = false;
            for (w, window) in plan.expected.chunks(HYBRID_WINDOW).enumerate() {
                let from = plan.from_height + (w * HYBRID_WINDOW) as u64;
                let blocks = match cn.fetch_verified(from, window).await {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("[clearnet] {e}; falling back to the overlay");
                        break;
                    }
                };
                let n = blocks.len();
                for b in blocks {
                    let node = self.clone();
                    let ok = tokio::task::spawn_blocking(move || node.try_apply_quiet(&b)).await.unwrap_or(false);
                    if !ok {
                        eprintln!("[clearnet] an overlay-vouched block failed validation; stopping clearnet sync");
                        return;
                    }
                    added += 1;
                    progressed = true;
                }
                if n < window.len() {
                    break;
                }
            }
            if !progressed {
                break;
            }
        }
        if added > 0 {
            println!(
                "[clearnet] synced {added} block(s) in {:.1}s, every one matched the overlay-vouched hash; height {}",
                started.elapsed().as_secs_f64(),
                self.height()
            );
        }
    }

    /// Extends from `peer` over one reused overlay session. If the peer's next block doesn't
    /// attach to our tip, runs fork choice against it. Returns false if the peer couldn't be
    /// reached at all (try the next one).
    async fn sync_from(self: &Arc<Self>, peer: &str, peer_height: u64, peer_hash: Option<Hash>) -> bool {
        let Ok(mut s) = self.transport.session(peer).await else { return false };
        let mut reached = false;
        loop {
            let (h, tip_hash) = self.tip();
            // v0.9.6 batch request (up to MAX_BLOCKS_PER_BATCH blocks per round trip); an older peer
            // makes the session fall back to the 2-block request by itself.
            let bs = match s.get_blocks_batch(h + 1).await {
                Ok(bs) => bs,
                Err(_) => return reached,
            };
            reached = true;
            let Some(first) = bs.first() else {
                // Same height, different tip: equal-length fork, settled by the tie-break.
                if peer_height == h && peer_hash.is_some_and(|ph| ph != tip_hash) {
                    self.resolve_fork(peer, peer_height).await;
                }
                return true;
            };
            if first.header.parent_hash != tip_hash {
                self.resolve_fork(peer, peer_height.max(first.header.block_number)).await;
                return true;
            }
            for b in bs {
                let node = self.clone();
                let ok = tokio::task::spawn_blocking(move || node.try_apply(&b)).await.unwrap_or(false);
                if !ok {
                    return true;
                }
            }
        }
    }

    /// Fork choice against one overlay peer: find the fork point inside our reorg window,
    /// download the peer's branch, and switch only if it is strictly longer and fully valid.
    /// Orphaned txs go back into the mempool.
    async fn resolve_fork(self: &Arc<Self>, peer: &str, peer_height: u64) {
        let (start, ours, sig) = {
            let st = self.lock_state();
            let (start, ours) = reorg_window(&st.chain);
            (start, ours, st.chain.validator_sig_check())
        };
        let (fork_h, branch) = match fetch_fork(&self.transport, peer, start, &ours, peer_height, &sig).await {
            Ok(Some(x)) => x,
            Ok(None) => return,
            Err(e) => {
                eprintln!("[fork] {e}");
                return;
            }
        };
        // Equivocation evidence from the competing branch (same slot, different block).
        let evidence: Vec<Equivocation> = {
            let st = self.lock_state();
            branch.iter().filter_map(|b| st.chain.detect_equivocation(&b.header)).collect()
        };
        for e in evidence {
            self.record_equivocation(e);
        }
        self.adopt_branch(peer, fork_h, branch).await;
    }

    /// Atomic reorg onto `branch` (validation on a blocking thread); orphaned txs go back to
    /// the mempool. Returns true if the branch was adopted.
    async fn adopt_branch(self: &Arc<Self>, _from: &str, fork_h: u64, branch: Vec<Block>) -> bool {
        // the peer's address is deliberately not logged (privacy): logs only say "a peer"
        let node = self.clone();
        let n_branch = branch.len();
        let res = tokio::task::spawn_blocking(move || {
            let mut st = node.lock_state();
            let NodeState { chain, mempool, .. } = &mut *st;
            let out = chain.reorg(fork_h, &branch, now_secs());
            if let Ok(orphaned) = &out {
                for tx in orphaned.iter().flat_map(|b| b.transactions.iter()) {
                    if chain.state.validate_tx_cheap(tx).is_ok() {
                        let _ = mempool.submit(tx.clone());
                    }
                }
                mempool.purge_spent(|n| chain.state.is_spent(n));
            }
            out.map(|o| (o, chain.tip_height()))
        })
        .await;
        match res {
            Ok(Ok((orphaned, h))) => {
                println!(
                    "[fork] reorg at height {fork_h}: dropped {} block(s), adopted {n_branch} (longer branch or tie-break winner); height {h}",
                    orphaned.len()
                );
                true
            }
            Ok(Err(ReorgError::NotLonger)) => false,
            Ok(Err(e)) => {
                eprintln!("[fork] rejected a competing branch from a peer: {e:?}");
                false
            }
            Err(_) => false,
        }
    }

    /// Proposes whenever the current slot is ours and still empty. Slots come from the
    /// genesis file, so every validator agrees on the schedule.
    async fn producer_task(self: Arc<Self>) {
        let Some(signer) = self.signer.clone() else { return };
        let guard = self.cfg.signed_slot_file.clone();
        let mut last_signed = guard.as_deref().map(read_signed_slot).unwrap_or(0);
        if last_signed > 0 {
            println!("[node] slashing protection: will not sign slot {last_signed} or earlier");
        }
        let mut jailed_logged = false;
        loop {
            sleep(Duration::from_secs(1)).await;
            let made = {
                let mut st = self.lock_state();
                Self::prune_evidence(&mut st);
                Self::prune_claims(&mut st);
                let NodeState { chain, mempool, equivocations, claim_pool, .. } = &mut *st;
                let now = now_secs();
                let slot = chain.slot_of(now);
                let me = chain.spec().validators.iter().position(|v| v.key == signer.verifying_key());
                if let Some(i) = me {
                    let active = chain.penalties().is_active(i as u16, slot);
                    if !active && !jailed_logged {
                        eprintln!("[node] this validator is JAILED for double-signing; its slots go to other validators");
                    }
                    jailed_logged = !active;
                }
                if !chain.slot_is_open(now) || signer.verifying_key() != chain.scheduled_proposer_at(now) || slot <= last_signed {
                    None
                } else {
                    let cands = mempool.pull_highest_fee(MAX_TXS_PER_BLOCK);
                    match chain.build_block_full(&signer, cands, equivocations.clone(), claim_pool.clone(), now) {
                        Ok(b) => {
                            // Persist "signed this slot" before anyone can see the signature.
                            let durable = guard.as_deref().map_or(Ok(()), |p| write_signed_slot(p, slot));
                            match durable {
                                Err(e) => {
                                    eprintln!("[node] slashing-protection write failed ({e}); not publishing");
                                    None
                                }
                                Ok(()) => {
                                    last_signed = slot;
                                    if chain.apply_block(&b, now).is_ok() { Some(b) } else { None }
                                }
                            }
                        }
                        Err(_) => None,
                    }
                }
            };
            if let Some(b) = made {
                println!(
                    "[node] produced block {} ({} tx, {} mints, {} evidence, {} claims)",
                    b.header.block_number,
                    b.transactions.len(),
                    b.mints.len(),
                    b.evidence.len(),
                    b.claims.len()
                );
                let targets = {
                    let st = self.lock_state();
                    self.transport.pick_fanout(&st.peers, FANOUT)
                };
                for p in targets {
                    self.send_to(p, Msg::Block(b.clone()));
                }
            }
        }
    }

    /// Tx-sized dummy messages at random intervals, so real traffic isn't the only traffic.
    async fn cover_task(self: Arc<Self>) {
        loop {
            let secs = os_rng().gen_range(COVER_INTERVAL_SECS.0..=COVER_INTERVAL_SECS.1);
            sleep(Duration::from_secs(secs)).await;
            let peer = self.lock_state().peers.choose(&mut os_rng()).cloned();
            if let Some(p) = peer {
                self.send_to(p, Msg::Cover(vec![0u8; COVER_PAYLOAD]));
            }
        }
    }

    /// Fire-and-forget send. Validators use the peer's open link when that gives nothing away:
    /// blocks (their maker is public anyway) on every tier, and txs over I2P and Yggdrasil, where the
    /// peer can already tell that two connections come from the same node. Everything else gets a
    /// fresh connection (a fresh Tor circuit for .onion). Txs always wait a random moment first.
    fn send_to(self: &Arc<Self>, peer: String, msg: Msg) {
        let is_block = matches!(msg, Msg::Block(_));
        let linkable = PeerAddr::parse(&peer).is_some_and(|a| a.tier() != Tier::Tor);
        let use_link = self.signer.is_some() && (is_block || (linkable && matches!(msg, Msg::Tx(_) | Msg::Stem { .. })));
        let node = self.clone();
        tokio::spawn(async move {
            if !(use_link && is_block) {
                let jitter = os_rng().gen_range(0..=MAX_JITTER_MS);
                sleep(Duration::from_millis(jitter)).await;
            }
            let msg = match use_link.then(|| node.link(&peer)).flatten() {
                Some(l) => match l.try_send(msg) {
                    Ok(()) => return,
                    Err(e) => e.into_inner(), // link busy (reconnecting): send it on its own
                },
                None => msg,
            };
            let _ = node.transport.send_once(&peer, &msg).await;
        });
    }

    /// The open link to `peer`, started if there is room for one more.
    fn link(self: &Arc<Self>, peer: &str) -> Option<mpsc::Sender<Msg>> {
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = links.get(peer) {
            return Some(l.clone());
        }
        if links.len() >= MAX_LINKS {
            return None;
        }
        let (tx, rx) = mpsc::channel(2);
        links.insert(peer.to_string(), tx.clone());
        tokio::spawn(self.clone().link_task(peer.to_string(), rx));
        Some(tx)
    }

    /// Keeps one connection to `peer` open and sends on it. Every message is followed by GetTip:
    /// the answer proves the peer got it (writing to a dead I2P/Tor stream "succeeds"). No answer:
    /// once more on a new connection. A dropped connection is reopened in the quiet time between
    /// blocks, not when the next block has to go out.
    async fn link_task(self: Arc<Self>, peer: String, mut rx: mpsc::Receiver<Msg>) {
        let mut stream: Option<TcpStream> = None;
        loop {
            match timeout(LINK_PING, rx.recv()).await {
                Ok(None) => return,
                Ok(Some(msg)) => {
                    let sent = match stream.as_mut() {
                        Some(s) => deliver(s, Some(&msg)).await.is_ok(),
                        None => false,
                    };
                    if !sent {
                        stream = match self.transport.connect(&peer).await {
                            Ok(mut s) => deliver(&mut s, Some(&msg)).await.is_ok().then_some(s),
                            Err(_) => None,
                        };
                    }
                }
                Err(_) => {
                    let alive = match stream.as_mut() {
                        Some(s) => deliver(s, None).await.is_ok(),
                        None => false,
                    };
                    if !alive {
                        stream = self.transport.connect(&peer).await.ok();
                    }
                }
            }
        }
    }

    // ---- offline store-and-forward ----

    /// A tx that arrived from a nearby device (Bluetooth). Checked (proof included, anchor
    /// may be unknown while we're behind), stored for further relay, and submitted to the
    /// network as soon as we're online.
    #[cfg_attr(not(feature = "bluetooth"), allow(dead_code))]
    pub async fn accept_relayed_tx(self: &Arc<Self>, tx: ZKTransaction, hops: u8) -> RelayInsert {
        if !self.verify_tx(&tx, true).await {
            return RelayInsert::Rejected;
        }
        let res = self.lock_state().relay.insert(tx, hops, now_secs());
        res
    }

    /// Offline = no peers, or every enabled tier (I2P, Yggdrasil, Tor) has kept failing
    /// for `offline_after` seconds. Any single tier succeeding means online.
    fn offline_now(&self) -> bool {
        let has_peers = !self.lock_state().peers.is_empty();
        self.transport.is_offline(has_peers)
    }

    async fn offline_task(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs(10)).await;
            let offline = self.offline_now();
            let (pending, changed) = {
                let mut st = self.lock_state();
                st.relay.expire(now_secs());
                let changed = st.was_offline != offline;
                st.was_offline = offline;
                if offline && changed {
                    // Tier 4 entry: queue everything still pending in our mempool so it
                    // gets pushed to nearby devices (and resubmitted when we're back).
                    let now = now_secs();
                    let NodeState { mempool, relay, .. } = &mut *st;
                    for tx in mempool.snapshot() {
                        let _ = relay.insert(tx, 0, now);
                    }
                }
                let pending = if offline { Vec::new() } else { st.relay.drain() };
                (pending, changed)
            };
            if changed {
                if offline {
                    println!(
                        "[node] all transports unreachable ({}): offline mode{}",
                        self.transport.config().enabled_names().join(", "),
                        offline_note(self.cfg.ble_fallback, self.cfg.lan_relay)
                    );
                } else {
                    println!("[node] back online");
                }
            }
            // Gateway role: relayed txs go into our own Dandelion stem (full validation).
            // Txs we had already accepted ourselves are re-gossiped instead.
            for tx in pending {
                let known = {
                    let st = self.lock_state();
                    st.seen_stem.contains(&tx.id()) || st.seen_fluff.contains(&tx.id())
                };
                if known {
                    self.regossip(tx);
                } else {
                    self.on_stem(tx, 0).await;
                }
            }
            if offline {
                let items = {
                    let mut v = self.lock_state().relay.for_broadcast();
                    v.truncate(64);
                    v
                };
                if !items.is_empty() {
                    #[cfg(feature = "bluetooth")]
                    if self.cfg.ble_fallback {
                        match crate::ble::push_txs(&items, Duration::from_secs(5)).await {
                            Ok(n) => println!("[ble] pushed {} tx(s) to {n} nearby device(s)", items.len()),
                            Err(e) => eprintln!("[ble] broadcast failed: {e}"),
                        }
                    }
                    if self.cfg.lan_relay {
                        match crate::lan::push_txs(&items).await {
                            Ok(n) => println!("[lan] multicast {n} tx(s) on the local network"),
                            Err(e) => eprintln!("[lan] broadcast failed: {e}"),
                        }
                    }
                }
            }
        }
    }

    async fn lan_receive_task(self: Arc<Self>) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(ZKTransaction, u8)>(256);
        tokio::spawn(async move {
            if let Err(e) = crate::lan::run_receiver(tx).await {
                eprintln!("[lan] receiver unavailable ({e}); LAN relay is send-only");
            }
        });
        println!(
            "[lan] listening for relayed txs on {}:{} (devices on this network can see this node)",
            crate::lan::LAN_GROUP,
            crate::lan::LAN_PORT
        );
        let mut bucket = TokenBucket::new(4.0, 64.0);
        while let Some((t, hops)) = rx.recv().await {
            if !bucket.allow() {
                continue;
            }
            if self.accept_relayed_tx(t, hops).await == RelayInsert::Stored {
                println!("[lan] stored a relayed tx (hop {hops})");
            }
        }
    }

    #[cfg(feature = "bluetooth")]
    async fn ble_receive_task(self: Arc<Self>) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(ZKTransaction, u8)>(256);
        let _guard = match crate::ble::start_receiver(tx).await {
            Ok(g) => g,
            Err(e) => {
                eprintln!("[ble] receiver unavailable ({e}); Bluetooth relay is send-only");
                return;
            }
        };
        println!("[ble] advertising relay service (nearby devices can see this device)");
        let mut bucket = TokenBucket::new(2.0, 32.0);
        while let Some((t, hops)) = rx.recv().await {
            if !bucket.allow() {
                continue;
            }
            if self.accept_relayed_tx(t, hops).await == RelayInsert::Stored {
                println!("[ble] stored a relayed tx (hop {hops})");
            }
        }
    }
}

fn offline_note(ble: bool, lan: bool) -> String {
    let ble_part = if cfg!(feature = "bluetooth") && ble {
        "switching to Bluetooth relay (tier 4)"
    } else if cfg!(feature = "bluetooth") {
        "Bluetooth fallback disabled by --ble-fallback off"
    } else {
        "built without the `bluetooth` feature"
    };
    let lan_part = if lan { "; LAN relay on (tier 5)" } else { "" };
    format!(". Txs are queued in the relay store; {ble_part}{lan_part}")
}

// ------------------------------------------------------------
// Tests (no Tor needed: framing runs over an in-memory duplex pipe)
// ------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn onion(c: char) -> String {
        format!("{}.onion:9735", c.to_string().repeat(56))
    }

    fn dummy_tx() -> ZKTransaction {
        ZKTransaction {
            anchor: [1; 32],
            nullifiers: [[2; 32], [3; 32]],
            output_commitments: [[4; 32], [5; 32]],
            memos: [vec![7; 88], vec![8; 88]],
            serialized_proof: vec![9; 128],
            priority_fee: 1_000_000,
        }
    }

    #[test]
    fn onion_parsing_is_strict() {
        assert!(parse_onion(&onion('a')).is_some());
        assert!(parse_onion(&onion('7')).is_some());
        let label = "a".repeat(56);
        let bad: Vec<String> = vec![
            "example.com:80".into(),
            "127.0.0.1:9735".into(),
            "abc.onion:9735".into(),
            format!("{label}.onion"),                       // no port
            format!("{label}.onion:0"),                     // port 0
            format!("{label}.onion:99999"),                 // port overflow
            format!("{}.onion:9735", "A".repeat(56)),       // uppercase
            format!("{}.onion:9735", "1".repeat(56)),       // '1' is not base32
            format!("{}.onion:9735", "a".repeat(16)),       // v2-length label
            format!("{label}.onion.evil.com:9735"),         // onion as a subdomain
        ];
        for b in &bad {
            assert!(parse_onion(b).is_none(), "accepted {b}");
        }
    }

    #[tokio::test]
    async fn frames_round_trip_and_pad() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let msg = Msg::Stem { tx: dummy_tx(), hops: 3 };
        write_msg(&mut a, &msg).await.unwrap();
        let (got, len) = read_msg(&mut b).await.unwrap();
        assert_eq!(len % BUCKET, 0);
        match got {
            Msg::Stem { tx, hops } => {
                assert_eq!(hops, 3);
                assert_eq!(tx.id(), dummy_tx().id());
            }
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn cover_traffic_is_the_same_size_as_a_tx() {
        async fn wire_len(msg: &Msg) -> usize {
            let (mut a, mut b) = tokio::io::duplex(1 << 20);
            write_msg(&mut a, msg).await.unwrap();
            drop(a);
            let mut buf = Vec::new();
            b.read_to_end(&mut buf).await.unwrap();
            buf.len()
        }
        // Another test in this process may switch the padding to the hybrid size at any
        // moment (it only ever switches once), so measure again if it moved mid-way.
        let mut sizes = (0, 1, 2);
        for _ in 0..3 {
            let cover = wire_len(&Msg::Cover(vec![0u8; COVER_PAYLOAD])).await;
            let stem = wire_len(&Msg::Stem { tx: dummy_tx(), hops: 0 }).await;
            let tx = wire_len(&Msg::Tx(dummy_tx())).await;
            sizes = (cover, stem, tx);
            if cover == stem && cover == tx {
                break;
            }
        }
        let (cover, stem, tx) = sizes;
        assert_eq!(cover, stem);
        assert_eq!(cover, tx);
        assert!(cover == 4 + TX_FRAME_BYTES || cover == 4 + TX_FRAME_BYTES_HYBRID, "cover frame {cover}");
    }

    #[tokio::test]
    async fn malformed_frames_are_rejected() {
        for bad_len in [0u32, 1, 1000, 1025, (MAX_FRAME as u32) + 1024] {
            let (mut a, mut b) = tokio::io::duplex(1 << 16);
            a.write_all(&bad_len.to_be_bytes()).await.unwrap();
            assert!(read_msg(&mut b).await.is_err(), "accepted length {bad_len}");
        }
        // real_len larger than the frame body
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let mut frame = vec![0u8; 4 + BUCKET];
        frame[..4].copy_from_slice(&(BUCKET as u32).to_be_bytes());
        frame[4..8].copy_from_slice(&(BUCKET as u32).to_le_bytes());
        a.write_all(&frame).await.unwrap();
        assert!(read_msg(&mut b).await.is_err());
    }

    // R1: a peer that announces a big frame and then stops (or hangs up) gets an error, and we
    // never reserve the announced size up front.
    #[tokio::test]
    async fn announced_but_unsent_frame_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let total = (MAX_FRAME / BUCKET) * BUCKET; // the largest legal announcement
        a.write_all(&(total as u32).to_be_bytes()).await.unwrap();
        a.write_all(&[0u8; 100]).await.unwrap();
        drop(a); // hang up after 100 of ~4 MB
        let err = read_msg(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    // R1: the incremental read still returns exactly the frame it was sent.
    #[tokio::test]
    async fn incremental_read_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        write_msg(&mut a, &Msg::GetTip).await.unwrap();
        write_msg(&mut a, &Msg::GetPeers).await.unwrap();
        assert!(matches!(read_msg(&mut b).await.unwrap().0, Msg::GetTip));
        assert!(matches!(read_msg(&mut b).await.unwrap().0, Msg::GetPeers));
    }

    // R4: every address in one IPv6 /64 counts as the same peer; IPv4 is unchanged.
    #[test]
    fn bouncer_groups_ipv6_by_64_and_stays_bounded() {
        use crate::chain::NetworkBouncer;
        use std::net::IpAddr;
        let mut b = NetworkBouncer::new(3, Duration::from_secs(60), [7u8; 32]);
        let ips: Vec<IpAddr> = ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3", "2001:db8:1:2::4"]
            .iter().map(|x| x.parse().unwrap()).collect();
        let ok: Vec<bool> = ips.iter().map(|ip| b.check_request(*ip)).collect();
        assert_eq!(ok, vec![true, true, true, false], "the 4th request from the same /64 must be refused");
        assert!(b.check_request("2001:db8:1:3::1".parse().unwrap()), "another /64 is another peer");
        assert!(b.check_request("192.0.2.1".parse().unwrap()));
        assert_eq!(NetworkBouncer::peer_key("192.0.2.1".parse().unwrap()), "192.0.2.1".parse::<IpAddr>().unwrap());
        // many one-off addresses: once the map is over the cap, the next request forgets every
        // entry that has gone idle (older than the 1 s window), so memory stays bounded.
        let mut b = NetworkBouncer::new(3, Duration::from_secs(60), [7u8; 32]);
        for i in 0..(NetworkBouncer::MAX_TRACKED as u32 + 10) {
            b.check_request(IpAddr::V4(std::net::Ipv4Addr::from(i)));
        }
        std::thread::sleep(Duration::from_millis(1100));
        b.check_request("198.51.100.9".parse().unwrap());
        assert!(b.tracked() <= 2, "idle entries were not forgotten: {}", b.tracked());
    }

    #[test]
    fn dandelion_decisions() {
        assert_eq!(stem_decision(0, true, 0.99), StemAction::Forward);
        assert_eq!(stem_decision(0, true, 0.05), StemAction::Fluff); // coin flip says fluff
        assert_eq!(stem_decision(0, false, 0.99), StemAction::Fluff); // nobody to forward to
        assert_eq!(stem_decision(MAX_STEM_HOPS, true, 0.99), StemAction::Fluff); // hop limit
    }

    #[test]
    fn seen_set_is_bounded_and_dedupes() {
        let mut s = SeenSet::new(3);
        assert!(s.insert([1; 32]));
        assert!(!s.insert([1; 32]));
        for i in 2..=5u8 {
            assert!(s.insert([i; 32]));
        }
        assert!(!s.contains(&[1; 32]), "oldest entry should be evicted");
        assert!(s.contains(&[5; 32]));
    }

    #[test]
    fn token_bucket_limits_bursts() {
        let mut b = TokenBucket::new(5.0, 20.0);
        let allowed = (0..100).filter(|_| b.allow()).count();
        assert!((20..=22).contains(&allowed), "allowed {allowed}");
    }

    #[test]
    fn hidden_service_hostname_file_is_validated() {
        let dir = std::env::temp_dir().join(format!("latens-hs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hostname"), format!("{}.onion\n", "b".repeat(56))).unwrap();
        assert_eq!(
            read_onion_address(&dir, 9735),
            Some(format!("{}.onion:9735", "b".repeat(56)))
        );
        std::fs::write(dir.join("hostname"), "not-an-onion\n").unwrap();
        assert_eq!(read_onion_address(&dir, 9735), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ======================= security review (Dec 2026) regression tests, test-only =======================
#[cfg(test)]
mod rt2_poc_net {
    use super::*;
    use crate::chain::{
        GenesisSpec, ProofVerifier, Validator, ZKTransaction, GENESIS_CIRCULATING_GRAINS,
    };
    use crate::transport::TransportConfig;
    use crate::zk::{fr_to_bytes, Fr};

    struct AcceptAll;
    impl ProofVerifier for AcceptAll {
        fn verify(&self, _: &ZKTransaction) -> bool {
            true
        }
    }
    const G0: u64 = 1_700_000_000;
    const SLOT: u64 = 10;

    fn keys() -> Vec<SigningKey> {
        (0..3u8).map(|i| SigningKey::from_bytes(&blake3::derive_key("rt2 throwaway validator", &[i]))).collect()
    }
    fn spec(k: &[SigningKey]) -> GenesisSpec {
        GenesisSpec {
            chain_id: "rt2-local".into(),
            genesis_time: G0,
            slot_secs: SLOT,
            validators: k.iter().enumerate().map(|(i, s)| Validator { key: s.verifying_key(), reward_owner: Fr::from(100 + i as u64) }).collect(),
            treasury_owner: Fr::from(7),
            founder_owner: Fr::from(8),
            allocations: vec![(Fr::from(9), GENESIS_CIRCULATING_GRAINS)],
            voucher_key: SigningKey::from_bytes(&[42; 32]).verifying_key(),
        }
    }
    fn chain(k: &[SigningKey]) -> Blockchain {
        Blockchain::new(Arc::new(AcceptAll), spec(k)).unwrap()
    }
    fn node(c: Blockchain) -> Arc<Node> {
        let cfg = NodeConfig {
            updates_dir: None,
            transport: TransportConfig { i2p_socks: None, yggdrasil: false, tor_socks: None, ..TransportConfig::default() },
            listen: "127.0.0.1:1".parse().unwrap(),
            listen_yggdrasil: None,
            bootstrap: vec![],
            max_inbound: 8,
            offline_after: 60,
            ble_fallback: false,
            lan_relay: false,
            clearnet: None,
            signed_slot_file: None,
        };
        Node::new(cfg, c, None)
    }
    fn tx_on(c: &Blockchain, seed: u64) -> ZKTransaction {
        ZKTransaction {
            anchor: c.state.state_root(),
            nullifiers: [fr_to_bytes(&Fr::from(seed * 4 + 1)), fr_to_bytes(&Fr::from(seed * 4 + 2))],
            output_commitments: [fr_to_bytes(&Fr::from(seed * 4 + 3)), fr_to_bytes(&Fr::from(seed * 4 + 4))],
            memos: [vec![0u8; crate::wallet::MEMO_LEN_V1], vec![0u8; crate::wallet::MEMO_LEN_V1]],
            serialized_proof: vec![0u8; 128],
            priority_fee: MIN_RELAY_FEE,
        }
    }

    /// RT2-03: a stem tx that arrives while this node is one block behind the wallet (unknown
    /// anchor) — or while all 4 verifier slots are busy — is marked "seen" BEFORE it is checked,
    /// so the same valid tx is ignored by this node forever after (until 20,000 other stems).
    #[tokio::test]
    async fn rt2_03_stem_tx_rejected_while_behind_is_accepted_on_resend() {
        let k = keys();
        let mut wallet_view = chain(&k);
        // block 1 carries one tx so the note-tree root (the anchor) changes
        let ts = G0 + SLOT;
        let t0 = tx_on(&wallet_view, 0);
        let b1 = wallet_view.build_block(&k[wallet_view.proposer_index_at(ts)], vec![t0], ts).unwrap();
        assert_eq!(b1.transactions.len(), 1);
        wallet_view.apply_block(&b1, ts).unwrap();
        let tx = tx_on(&wallet_view, 1); // anchored at the root after block 1

        let n = node(chain(&k)); // node still at genesis (one block behind the wallet)
        n.on_stem(tx.clone(), 0).await;
        assert_eq!(n.lock_state().mempool.len(), 0, "unknown anchor: rejected (expected)");

        // The node catches up; the tx is now fully valid for it.
        {
            let mut st = n.lock_state();
            st.chain.apply_block(&b1, G0 + SLOT).unwrap();
            assert!(st.chain.state.validate_tx(&tx).is_ok(), "tx is valid now");
        }
        // Wallet resubmits the very same tx (outbox resend) to this node: now accepted
        // (regression for RT2-03: it used to be marked seen before verification and dropped).
        n.on_stem(tx.clone(), 0).await;
        assert_eq!(n.lock_state().mempool.len(), 1, "valid resend must be accepted after a failed first check");

        // Control: a node that was already caught up accepts it.
        let ok = node(wallet_view);
        ok.on_stem(tx, 0).await;
        assert_eq!(ok.lock_state().mempool.len(), 1);
    }

    /// A stem tx that comes back to a node that already passed it on is announced at once (it used
    /// to be dropped, leaving the payment to a 30-60 s embargo timer).
    #[tokio::test]
    async fn stem_loop_is_announced_at_once() {
        let k = keys();
        let c = chain(&k);
        let tx = tx_on(&c, 0);
        let mut passed_on = 0;
        for _ in 0..20 {
            let n = node(chain(&k));
            n.lock_state().stem_peer = Some((format!("{}.onion:9735", "a".repeat(56)), Instant::now()));
            n.on_stem(tx.clone(), 0).await;
            if n.lock_state().mempool.len() == 1 {
                continue; // the 10% case: announced straight away
            }
            passed_on += 1;
            assert!(n.lock_state().stemmed.contains(&tx.id()));
            n.on_stem(tx.clone(), 3).await;
            assert_eq!(n.lock_state().mempool.len(), 1, "looped tx must enter the mempool now");
            n.on_stem(tx.clone(), 5).await; // later copies change nothing
            assert_eq!(n.lock_state().mempool.len(), 1);
        }
        assert!(passed_on > 0);
    }
}
