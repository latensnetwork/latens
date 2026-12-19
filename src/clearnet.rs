//! Clearnet block-sync lane ("hybrid mode", v0.9.2). BLOCK SYNC ONLY, by design.
//!
//! Why: downloading history over Tor/I2P is slow (every request is a multi-hop circuit) and
//! running a hidden service / I2P server tunnel is the hardest part of operating a node.
//! Block data is public and identical for everyone, so fetching it over plain TCP costs no
//! transaction privacy, as long as NOTHING ELSE ever goes over this lane.
//!
//! What this lane can do (enforced by the API, not by convention):
//!   * outbound: `GetTip`, `GetHashes`, `GetBlocks` only. `ClearnetSync` has no generic
//!     "send a message" method, so there is no code path that could put a tx, a Dandelion
//!     stem, cover traffic, a peer list or a block announcement on clearnet.
//!   * inbound (`--listen-clearnet`): the node answers only those three requests
//!     (`is_sync_request`) and hangs up on anything else. A tx can't ENTER the node over
//!     clearnet either, so no clearnet observer ever sees who originated one.
//!   * clearnet peers come only from `--clearnet-peer`. They are never gossiped, never mixed
//!     into the overlay peer table, and never handed out in `Peers` replies (that would link
//!     an onion / I2P identity to an IP).
//!
//! Fork protection for this lane: a clearnet peer is NEVER trusted for which chain to follow.
//! Before downloading, the node asks its overlay peers (I2P / Yggdrasil / Tor) for their tip
//! and for the list of block hashes it is about to fetch (`net::plan_hybrid`); when two overlay
//! peers are available they must agree. Every clearnet block is then checked against that
//! overlay-vouched hash list BEFORE full validation (cheap, so a lying peer only wastes its own
//! bandwidth) and is fully validated after. A peer that serves a mismatching block is benched.
//! Clearnet download stops at the overlay-vouched height; the last stretch to the live tip,
//! and any fork resolution, always runs over the overlay.
//!
//! Privacy cost (README "Hybrid mode"): an outbound clearnet sync shows clearnet peers that
//! your IP runs Latens, and when. It does not reveal your notes (blocks are downloaded in
//! full and scanned locally) or your txs (they never use this lane). A `--listen-clearnet`
//! node publishes its IP as an Latens node; validators are refused (main.rs), and served
//! data lags the tip by `SERVE_LAG` blocks to make timing correlation with the node's overlay
//! identity harder. Don't enable either if the fact that you run Latens must stay hidden.

use crate::chain::{Block, Hash};
use crate::net::{read_msg, write_msg, Msg};
use rand::seq::SliceRandom;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const DEFAULT_CLEARNET_PORT: u16 = 9736;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// A peer that served a block not matching the overlay-vouched hash is skipped this long.
const BENCH_SECS: u64 = 3600;
/// The clearnet listener never serves the newest SERVE_LAG blocks (and reports tip - lag).
pub const SERVE_LAG: u64 = 2;
/// Upper bound on blocks requested per GetBlocks over clearnet (the reply is still capped
/// by the server's BLOCKS_PER_RESPONSE and MAX_FRAME).
pub const MAX_INBOUND_CLEARNET: usize = 64;

fn invalid<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// The only requests allowed on the clearnet lane, in either direction.
pub fn is_sync_request(m: &Msg) -> bool {
    matches!(m, Msg::GetTip | Msg::GetHashes { .. } | Msg::GetBlocks { .. })
}

/// True for addresses that are fine to dial or listen on as "clearnet": real unicast IPs
/// that are not Yggdrasil (200::/7 must go through tier 2 and its leak guard).
/// Loopback / private / link-local / CGNAT / ULA only with `allow_private` (LAN testnets).
pub fn ip_ok(ip: &IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_documentation() {
                return false;
            }
            let o = v4.octets();
            let private = v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
                || o[0] == 0;
            allow_private || !private
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_ok(&IpAddr::V4(v4), allow_private);
            }
            let seg0 = v6.segments()[0];
            if v6.is_unspecified() || v6.is_multicast() || crate::transport::is_yggdrasil_ip(v6) {
                return false;
            }
            if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
                return false; // documentation
            }
            let private = v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80;
            allow_private || !private
        }
    }
}

/// `IP:port` or `[IPv6]:port`, literal IPs only (no hostnames: no DNS lookups, no DNS leaks).
pub fn parse_clearnet(s: &str, allow_private: bool) -> Option<SocketAddr> {
    let sa: SocketAddr = s.trim().parse().ok()?;
    if sa.port() == 0 {
        return None;
    }
    if let SocketAddr::V6(v6) = &sa {
        if v6.scope_id() != 0 || v6.flowinfo() != 0 {
            return None;
        }
    }
    ip_ok(&sa.ip(), allow_private).then_some(sa)
}

#[derive(Clone, Debug)]
pub struct ClearnetConfig {
    pub peers: Vec<SocketAddr>,
    /// Optional public listener that serves block sync requests (node only).
    pub listen: Option<SocketAddr>,
    pub allow_private: bool,
}

/// One TCP connection reused for many sync requests (no per-request handshake).
pub struct SyncSession {
    stream: TcpStream,
}

impl SyncSession {
    pub async fn open(addr: SocketAddr) -> io::Result<Self> {
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clearnet connect timed out"))??;
        let _ = stream.set_nodelay(true);
        Ok(Self { stream })
    }

    async fn request(&mut self, msg: &Msg) -> io::Result<Msg> {
        debug_assert!(is_sync_request(msg), "clearnet lane is sync-only");
        timeout(IO_TIMEOUT, write_msg(&mut self.stream, msg))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
        let (reply, _) = timeout(IO_TIMEOUT, read_msg(&mut self.stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read timed out"))??;
        Ok(reply)
    }

    pub async fn get_blocks(&mut self, from_height: u64) -> io::Result<Vec<Block>> {
        match self.request(&Msg::GetBlocks { from_height }).await? {
            Msg::Blocks(bs) => Ok(bs),
            _ => Err(invalid("unexpected reply")),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn get_tip(&mut self) -> io::Result<(u64, Hash)> {
        match self.request(&Msg::GetTip).await? {
            Msg::Tip { height, hash } => Ok((height, hash)),
            _ => Err(invalid("unexpected reply")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PeerStats {
    pub blocks_ok: u64,
    pub mismatches: u64,
    pub failures: u64,
    benched_until: Option<Instant>,
}

/// Outbound clearnet sync client. Deliberately exposes only verified block download.
#[derive(Clone)]
pub struct ClearnetSync {
    peers: Arc<Vec<SocketAddr>>,
    stats: Arc<Mutex<HashMap<SocketAddr, PeerStats>>>,
}

impl ClearnetSync {
    pub fn new(peers: Vec<SocketAddr>) -> Self {
        let mut p = peers;
        p.sort();
        p.dedup();
        Self { peers: Arc::new(p), stats: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn has_peers(&self) -> bool {
        !self.peers.is_empty()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn stats(&self, peer: &SocketAddr) -> PeerStats {
        self.stats.lock().unwrap().get(peer).copied().unwrap_or_default()
    }

    pub fn total_blocks(&self) -> u64 {
        self.stats.lock().unwrap().values().map(|s| s.blocks_ok).sum()
    }

    fn usable_peers(&self) -> Vec<SocketAddr> {
        let now = Instant::now();
        let st = self.stats.lock().unwrap();
        let mut v: Vec<SocketAddr> = self
            .peers
            .iter()
            .copied()
            .filter(|p| st.get(p).and_then(|s| s.benched_until).map_or(true, |t| now >= t))
            .collect();
        v.shuffle(&mut crate::net::os_rng());
        v
    }

    fn note(&self, peer: SocketAddr, f: impl FnOnce(&mut PeerStats)) {
        f(self.stats.lock().unwrap().entry(peer).or_default());
    }

    /// Downloads blocks `from_height ..` whose hashes MUST equal `expected` (in order),
    /// trying clearnet peers one after another. Each block's hash is compared with the
    /// overlay-vouched value before it is returned; a peer that serves anything else is
    /// benched and the next peer continues where it stopped. Returns the verified prefix
    /// (possibly shorter than `expected` if every peer failed); the caller still fully
    /// validates each block.
    pub async fn fetch_verified(&self, from_height: u64, expected: &[Hash]) -> io::Result<Vec<Block>> {
        let mut out: Vec<Block> = Vec::with_capacity(expected.len());
        let mut last_err: Option<io::Error> = None;
        for peer in self.usable_peers() {
            if out.len() == expected.len() {
                break;
            }
            let mut sess = match SyncSession::open(peer).await {
                Ok(s) => s,
                Err(e) => {
                    self.note(peer, |s| s.failures += 1);
                    last_err = Some(e);
                    continue;
                }
            };
            'this_peer: while out.len() < expected.len() {
                let h = from_height + out.len() as u64;
                let bs = match sess.get_blocks(h).await {
                    Ok(bs) if !bs.is_empty() => bs,
                    Ok(_) => break 'this_peer, // peer is behind (or lagging): try another
                    Err(e) => {
                        self.note(peer, |s| s.failures += 1);
                        last_err = Some(e);
                        break 'this_peer;
                    }
                };
                for b in bs {
                    let i = out.len();
                    if i == expected.len() {
                        break;
                    }
                    // The header hash alone doesn't cover the body: also check that the txs,
                    // mints, evidence and claims are the ones the signed header commits to, so a
                    // peer (or anyone on this plain-TCP path) can't swap in a different body.
                    let body_ok = crate::chain::compute_tx_root(&b.transactions) == b.header.tx_root
                        && crate::chain::compute_mint_root(&b.mints) == b.header.mint_root
                        && crate::chain::compute_evidence_root(&b.evidence) == b.header.evidence_root
                        && crate::chain::compute_claims_root(&b.claims) == b.header.claims_root;
                    if b.header.block_number != from_height + i as u64 || b.header.block_hash() != expected[i] || !body_ok {
                        eprintln!(
                            "[clearnet] {peer} served block {} that doesn't match the overlay-vouched chain; benched for {BENCH_SECS}s",
                            b.header.block_number
                        );
                        self.note(peer, |s| {
                            s.mismatches += 1;
                            s.benched_until = Some(Instant::now() + Duration::from_secs(BENCH_SECS));
                        });
                        last_err = Some(invalid("clearnet peer served a block off the vouched chain"));
                        break 'this_peer;
                    }
                    out.push(b);
                    self.note(peer, |s| s.blocks_ok += 1);
                }
            }
        }
        if out.is_empty() && !expected.is_empty() {
            return Err(last_err.unwrap_or_else(|| invalid("no usable clearnet sync peers")));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearnet_parsing_is_ip_literal_and_public_only() {
        assert!(parse_clearnet("93.184.216.34:9736", false).is_some());
        assert!(parse_clearnet("[2606:4700::1111]:9736", false).is_some());
        for bad in [
            "example.com:9736",       // hostnames: no DNS
            "93.184.216.34",          // no port
            "93.184.216.34:0",
            "0.0.0.0:9736",
            "224.0.0.1:9736",
            "255.255.255.255:9736",
            "192.0.2.1:9736",         // documentation
            "[2001:db8::1]:9736",     // documentation
            "[200::1]:9736",          // Yggdrasil must use tier 2
            "[ff02::1]:9736",
            "[fe80::1%2]:9736",
        ] {
            assert!(parse_clearnet(bad, true).is_none(), "accepted {bad}");
        }
        for private in ["127.0.0.1:9736", "10.1.2.3:9736", "192.168.1.5:9736", "100.64.0.1:9736", "[::1]:9736", "[fd00::1]:9736"] {
            assert!(parse_clearnet(private, false).is_none(), "accepted {private} without allow_private");
            assert!(parse_clearnet(private, true).is_some(), "rejected {private} with allow_private");
        }
        assert!(parse_clearnet("[::ffff:10.0.0.1]:9736", false).is_none(), "v4-mapped private");
    }

    #[test]
    fn only_sync_requests_are_allowed_on_clearnet() {
        assert!(is_sync_request(&Msg::GetTip));
        assert!(is_sync_request(&Msg::GetBlocks { from_height: 1 }));
        assert!(is_sync_request(&Msg::GetHashes { from_height: 1, count: 4 }));
        assert!(!is_sync_request(&Msg::GetPeers));
        assert!(!is_sync_request(&Msg::Cover(vec![])));
        assert!(!is_sync_request(&Msg::Peers(vec![])));
    }
}
