//! Multi-transport stack (v0.9). Four tiers, tried in this fixed order:
//!
//! | Tier | Transport | Peer address form          | How we reach it                         |
//! |------|-----------|----------------------------|-----------------------------------------|
//! | 1    | I2P       | `<52 base32>.b32.i2p:<port>` | SOCKS5 at the I2P router (127.0.0.1:4447) |
//! | 2    | Yggdrasil | `[200:...]:<port>` (200::/7) | direct TCP over the Yggdrasil tun mesh  |
//! | 3    | Tor       | `<56 base32>.onion:<port>`   | SOCKS5 at Tor (127.0.0.1:9050), per-stream credential isolation |
//! | 4    | Bluetooth | (nearby devices)             | store-and-forward when tiers 1-3 are all down (relay.rs, ble.rs) |
//! | 5    | LAN (opt) | (same link / Wi-Fi)          | multicast store-and-forward when offline (lan.rs) |
//!
//! "Tried in order" means: whenever the node or wallet has to pick peers (submitting a
//! tx, syncing, choosing a Dandelion stem peer, gossip fanout), peers are sorted I2P first,
//! then Yggdrasil, then Tor, shuffled inside each tier. A tier that keeps failing is put
//! on a short cooldown and moved to the back, so traffic falls through to the next tier
//! automatically, and it is retried once the cooldown ends.
//!
//! There is still NO clearnet code path. Every outbound connection is one of:
//!   * a SOCKS5 connection to a local I2P router or a local Tor daemon, or
//!   * a TCP connection to a 200::/7 address, *bound to our own local 200::/7 address*.
//!     If no local Yggdrasil address exists (the daemon isn't running), tier 2 refuses to
//!     connect, so a 200::/7 packet can never be sent with our real IPv6 source address.
//!
//! Privacy differences between tiers (also in README.md):
//!   * I2P and Tor hide our IP from the peer. Tor streams are isolated per connection
//!     (fresh SOCKS credentials each time). The I2P SOCKS tunnel uses one local I2P
//!     destination for all streams, so a peer can link connections that came from the
//!     same node (it still doesn't learn the IP).
//!   * Yggdrasil is ENCRYPTED but NOT ANONYMOUS. The peer sees our Yggdrasil address, which
//!     is a stable identifier derived from our Yggdrasil public key, and our direct
//!     Yggdrasil peers see our real IP. Use it for reachability/resilience, not anonymity.
//!     Disable it with `--transports i2p,tor` if that tradeoff is unacceptable.

use crate::net::{now_secs, os_rng, parse_onion};
use crate::relay::{Connectivity, DEFAULT_OFFLINE_AFTER_SECS};
use rand::seq::SliceRandom;
use rand::RngCore;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_socks::tcp::Socks5Stream;

pub const DEFAULT_I2P_SOCKS: &str = "127.0.0.1:4447";
pub const DEFAULT_TOR_SOCKS: &str = "127.0.0.1:9050";

/// I2P tunnels and Tor rendezvous (esp. through Snowflake bridges) can take minutes to warm
/// up (v0.9.4 live test timed out at 60 s), so they get 180 s. Yggdrasil is direct.
const I2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(180);
const YGG_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(180);
/// Once a tier has worked in this process its tunnels are up, so a peer that doesn't answer in this
/// time is most likely down: give up sooner and try the next one.
const WARM_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Consecutive failures before a tier is put on cooldown (moved behind healthy tiers).
const TIER_FAILS_BEFORE_COOLDOWN: u32 = 3;
const TIER_COOLDOWN_SECS: u64 = 60;

fn invalid<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

// ------------------------------------------------------------
// Tiers and peer addresses
// ------------------------------------------------------------

/// IP-overlay tiers, in priority order. (Bluetooth / LAN are not peer-addressable; they
/// are the offline fallback and live in relay.rs / ble.rs / lan.rs.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    I2p = 0,
    Yggdrasil = 1,
    Tor = 2,
}

impl Tier {
    pub const ALL: [Tier; 3] = [Tier::I2p, Tier::Yggdrasil, Tier::Tor];

    pub fn name(self) -> &'static str {
        match self {
            Tier::I2p => "i2p",
            Tier::Yggdrasil => "yggdrasil",
            Tier::Tor => "tor",
        }
    }

    /// Human tier number (1-based) as used in the docs.
    pub fn number(self) -> u8 {
        self as u8 + 1
    }

    pub fn from_name(s: &str) -> Option<Tier> {
        match s.trim().to_ascii_lowercase().as_str() {
            "i2p" => Some(Tier::I2p),
            "yggdrasil" | "ygg" => Some(Tier::Yggdrasil),
            "tor" => Some(Tier::Tor),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PeerAddr {
    /// `<label>.b32.i2p` and port.
    I2p { host: String, port: u16 },
    /// A 200::/7 Yggdrasil address (node address 200::/8 or subnet 300::/8).
    Yggdrasil(SocketAddrV6),
    /// A v3 `.onion` and port.
    Onion { host: String, port: u16 },
}

fn is_base32_lower(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

/// Accepts `<52 base32 chars>.b32.i2p:<port>` (standard b32 address of a 32-byte hash) and
/// the longer "b33" form for encrypted lease sets (56..=60 chars). Lowercase only.
pub fn parse_i2p(addr: &str) -> Option<(String, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    let label = host.strip_suffix(".b32.i2p")?;
    let len_ok = label.len() == 52 || (56..=60).contains(&label.len());
    if !len_ok || !is_base32_lower(label) {
        return None;
    }
    Some((host.to_string(), port))
}

/// True for 200::/7 (Yggdrasil node addresses 0200::/8 and subnets 0300::/8).
pub fn is_yggdrasil_ip(ip: &Ipv6Addr) -> bool {
    ip.segments()[0] & 0xfe00 == 0x0200
}

/// Accepts `[200:...]:<port>` / `[3xx:...]:<port>` only. No zone ids, no port 0.
pub fn parse_yggdrasil(addr: &str) -> Option<SocketAddrV6> {
    if !addr.starts_with('[') {
        return None;
    }
    let sa: SocketAddrV6 = addr.parse().ok()?;
    if sa.port() == 0 || sa.scope_id() != 0 || sa.flowinfo() != 0 || !is_yggdrasil_ip(sa.ip()) {
        return None;
    }
    Some(sa)
}

impl PeerAddr {
    pub fn parse(s: &str) -> Option<PeerAddr> {
        if let Some((host, port)) = parse_i2p(s) {
            return Some(PeerAddr::I2p { host, port });
        }
        if let Some(sa) = parse_yggdrasil(s) {
            return Some(PeerAddr::Yggdrasil(sa));
        }
        if let Some((host, port)) = parse_onion(s) {
            return Some(PeerAddr::Onion { host, port });
        }
        None
    }

    pub fn tier(&self) -> Tier {
        match self {
            PeerAddr::I2p { .. } => Tier::I2p,
            PeerAddr::Yggdrasil(_) => Tier::Yggdrasil,
            PeerAddr::Onion { .. } => Tier::Tor,
        }
    }
}

impl std::fmt::Display for PeerAddr {
    /// Canonical form, used to dedupe the peer table (`[0200:0:..]` and `[200::]` agree).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerAddr::I2p { host, port } | PeerAddr::Onion { host, port } => write!(f, "{host}:{port}"),
            PeerAddr::Yggdrasil(sa) => write!(f, "[{}]:{}", sa.ip(), sa.port()),
        }
    }
}

// ------------------------------------------------------------
// Yggdrasil local address detection
// ------------------------------------------------------------

/// Finds our own 200::/7 address. Linux: /proc/net/if_inet6. Elsewhere use
/// `--yggdrasil-src`. Returns None if the Yggdrasil daemon isn't up.
pub fn detect_yggdrasil_source() -> Option<Ipv6Addr> {
    let text = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    parse_if_inet6(&text).into_iter().find(is_yggdrasil_ip)
}

/// Parses /proc/net/if_inet6 lines: `<32 hex> <ifindex> <plen> <scope> <flags> <name>`.
pub fn parse_if_inet6(text: &str) -> Vec<Ipv6Addr> {
    text.lines()
        .filter_map(|line| {
            let hex32 = line.split_whitespace().next()?;
            if hex32.len() != 32 {
                return None;
            }
            let bytes = hex::decode(hex32).ok()?;
            let arr: [u8; 16] = bytes.try_into().ok()?;
            Some(Ipv6Addr::from(arr))
        })
        .collect()
}

// ------------------------------------------------------------
// Per-tier health (drives fall-through between tiers)
// ------------------------------------------------------------
#[derive(Clone, Copy, Debug, Default)]
pub struct TierHealth {
    consecutive_failures: u32,
    cooldown_until: u64,
    pub successes: u64,
    pub failures: u64,
}

impl TierHealth {
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.cooldown_until = 0;
        self.successes += 1;
    }
    pub fn record_failure(&mut self, now: u64) {
        self.failures += 1;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= TIER_FAILS_BEFORE_COOLDOWN {
            self.cooldown_until = now.saturating_add(TIER_COOLDOWN_SECS);
        }
    }
    pub fn healthy(&self, now: u64) -> bool {
        now >= self.cooldown_until
    }
}

// ------------------------------------------------------------
// The transport itself
// ------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct TransportConfig {
    /// Tier 1. None = disabled.
    pub i2p_socks: Option<SocketAddr>,
    /// Tier 2 enabled?
    pub yggdrasil: bool,
    /// Override the local Yggdrasil source address (otherwise auto-detected per connect).
    pub yggdrasil_src: Option<Ipv6Addr>,
    /// Userspace Yggdrasil (e.g. yggstack `-socks`): dial 200::/7 peers through this SOCKS5
    /// proxy instead of the kernel tun. Needs no admin rights / TUN device.
    pub yggdrasil_socks: Option<SocketAddr>,
    /// Tier 3. None = disabled.
    pub tor_socks: Option<SocketAddr>,
    pub offline_after: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            i2p_socks: Some(DEFAULT_I2P_SOCKS.parse().expect("const addr")),
            yggdrasil: true,
            yggdrasil_src: None,
            yggdrasil_socks: None,
            tor_socks: Some(DEFAULT_TOR_SOCKS.parse().expect("const addr")),
            offline_after: DEFAULT_OFFLINE_AFTER_SECS,
        }
    }
}

impl TransportConfig {
    pub fn enabled(&self, t: Tier) -> bool {
        match t {
            Tier::I2p => self.i2p_socks.is_some(),
            Tier::Yggdrasil => self.yggdrasil,
            Tier::Tor => self.tor_socks.is_some(),
        }
    }

    pub fn enabled_names(&self) -> Vec<&'static str> {
        Tier::ALL.iter().filter(|t| self.enabled(**t)).map(|t| t.name()).collect()
    }
}

/// The one way this crate opens outbound IP connections. Cheap to clone.
#[derive(Clone)]
pub struct MultiTransport {
    cfg: Arc<TransportConfig>,
    /// Fed by EVERY tier: we count as offline only when all of them keep failing.
    pub connectivity: Arc<Mutex<Connectivity>>,
    health: Arc<Mutex<[TierHealth; 3]>>,
}

impl MultiTransport {
    pub fn new(cfg: TransportConfig) -> Self {
        let conn = Connectivity::new(cfg.offline_after, now_secs());
        Self {
            cfg: Arc::new(cfg),
            connectivity: Arc::new(Mutex::new(conn)),
            health: Arc::new(Mutex::new([TierHealth::default(); 3])),
        }
    }

    pub fn config(&self) -> &TransportConfig {
        &self.cfg
    }

    pub fn is_offline(&self, has_peers: bool) -> bool {
        self.connectivity.lock().unwrap().is_offline(now_secs(), has_peers)
    }

    pub fn health(&self, t: Tier) -> TierHealth {
        self.health.lock().unwrap()[t as usize]
    }

    /// Parses `s` and returns its canonical form if it's a valid address for an ENABLED
    /// tier. Used for bootstrap lists, `--peer`, and peer gossip.
    pub fn accept_peer(&self, s: &str) -> Option<String> {
        let p = PeerAddr::parse(s)?;
        self.cfg.enabled(p.tier()).then(|| p.to_string())
    }

    /// Sorts peers by tier priority (I2P, Yggdrasil, Tor), shuffled within a tier, with
    /// tiers on cooldown moved behind healthy ones. Unparseable / disabled peers dropped.
    pub fn order_peers(&self, peers: &[String]) -> Vec<String> {
        let health = *self.health.lock().unwrap();
        order_peers_with(peers, &self.cfg, &health, now_secs(), &mut os_rng())
    }

    /// Picks up to `n` peers for gossip: one from each available tier first (so this node
    /// bridges I2P, Yggdrasil and Tor; otherwise a Tor-only node would only hear about our
    /// blocks by polling), then the rest by tier priority.
    pub fn pick_fanout(&self, peers: &[String], n: usize) -> Vec<String> {
        let ordered = self.order_peers(peers);
        pick_fanout_from(&ordered, n)
    }

    fn record(&self, t: Tier, ok: bool) {
        let now = now_secs();
        {
            let mut h = self.health.lock().unwrap();
            if ok {
                h[t as usize].record_success();
            } else {
                h[t as usize].record_failure(now);
            }
        }
        let mut c = self.connectivity.lock().unwrap();
        if ok {
            c.record_success(now);
        } else {
            c.record_failure();
        }
    }

    pub async fn connect(&self, peer: &str) -> io::Result<TcpStream> {
        let addr = PeerAddr::parse(peer)
            .ok_or_else(|| invalid("peer must be .b32.i2p, Yggdrasil [200::/7] or v3 .onion"))?;
        let tier = addr.tier();
        if !self.cfg.enabled(tier) {
            return Err(invalid(format!("transport {} is disabled", tier.name())));
        }
        let res = match &addr {
            PeerAddr::I2p { host, port } => self.connect_i2p(host, *port).await,
            PeerAddr::Yggdrasil(sa) => self.connect_yggdrasil(*sa).await,
            PeerAddr::Onion { host, port } => self.connect_tor(host, *port).await,
        };
        self.record(tier, res.is_ok());
        res
    }

    fn connect_limit(&self, t: Tier, cold: Duration) -> Duration {
        if self.health(t).successes > 0 { WARM_CONNECT_TIMEOUT.min(cold) } else { cold }
    }

    async fn connect_i2p(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let socks = self.cfg.i2p_socks.ok_or_else(|| invalid("i2p disabled"))?;
        match timeout(self.connect_limit(Tier::I2p, I2P_CONNECT_TIMEOUT), Socks5Stream::connect(socks, (host, port))).await {
            Ok(Ok(s)) => Ok(s.into_inner()),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::Other, format!("i2p: {e}"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "i2p connect timed out")),
        }
    }

    async fn connect_yggdrasil(&self, dst: SocketAddrV6) -> io::Result<TcpStream> {
        if let Some(socks) = self.cfg.yggdrasil_socks {
            // Userspace Yggdrasil: the proxy owns the 200::/7 address; target is an IP literal,
            // so there's no name resolution anywhere.
            return match timeout(YGG_CONNECT_TIMEOUT, Socks5Stream::connect(socks, SocketAddr::V6(dst))).await {
                Ok(Ok(s)) => Ok(s.into_inner()),
                Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::Other, format!("yggdrasil (socks): {e}"))),
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "yggdrasil connect timed out")),
            };
        }
        // Leak guard: only connect when we HAVE a local 200::/7 address and bind to it.
        // Without the Yggdrasil daemon there's no 200::/7 route via its tun, and the OS
        // might otherwise try to send the packet out of the default IPv6 route.
        let src = self
            .cfg
            .yggdrasil_src
            .filter(is_yggdrasil_ip)
            .or_else(detect_yggdrasil_source)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "yggdrasil: no local 200::/7 address (daemon not running?)"))?;
        let sock = TcpSocket::new_v6()?;
        sock.bind(SocketAddr::V6(SocketAddrV6::new(src, 0, 0, 0)))?;
        match timeout(YGG_CONNECT_TIMEOUT, sock.connect(SocketAddr::V6(dst))).await {
            Ok(r) => r.map_err(|e| io::Error::new(e.kind(), format!("yggdrasil: {e}"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "yggdrasil connect timed out")),
        }
    }

    async fn connect_tor(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let socks = self.cfg.tor_socks.ok_or_else(|| invalid("tor disabled"))?;
        // Unique credentials => Tor isolates this stream on its own circuit.
        let mut tok = [0u8; 16];
        os_rng().fill_bytes(&mut tok);
        let user = hex::encode(tok);
        match timeout(
            self.connect_limit(Tier::Tor, TOR_CONNECT_TIMEOUT),
            Socks5Stream::connect_with_password(socks, (host, port), &user, "latens"),
        )
        .await
        {
            Ok(Ok(s)) => Ok(s.into_inner()),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::Other, format!("tor: {e}"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "tor connect timed out")),
        }
    }
}

/// Pure ordering logic (unit-tested).
pub fn order_peers_with<R: rand::Rng>(
    peers: &[String],
    cfg: &TransportConfig,
    health: &[TierHealth; 3],
    now: u64,
    rng: &mut R,
) -> Vec<String> {
    let mut buckets: [Vec<String>; 3] = Default::default();
    for p in peers {
        if let Some(a) = PeerAddr::parse(p) {
            if cfg.enabled(a.tier()) {
                buckets[a.tier() as usize].push(a.to_string());
            }
        }
    }
    let mut healthy = Vec::new();
    let mut cooling = Vec::new();
    for t in Tier::ALL {
        let mut b = std::mem::take(&mut buckets[t as usize]);
        b.sort();
        b.dedup();
        b.shuffle(rng);
        if health[t as usize].healthy(now) {
            healthy.extend(b);
        } else {
            cooling.extend(b);
        }
    }
    healthy.extend(cooling);
    healthy
}

/// From an already-ordered list: first peer of each tier, then the rest in order.
pub fn pick_fanout_from(ordered: &[String], n: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen_tiers = Vec::new();
    for p in ordered {
        if out.len() >= n {
            break;
        }
        if let Some(t) = PeerAddr::parse(p).map(|a| a.tier()) {
            if !seen_tiers.contains(&t) {
                seen_tiers.push(t);
                out.push(p.clone());
            }
        }
    }
    for p in ordered {
        if out.len() >= n {
            break;
        }
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn i2p(c: char) -> String {
        format!("{}.b32.i2p:9735", c.to_string().repeat(52))
    }
    fn onion(c: char) -> String {
        format!("{}.onion:9735", c.to_string().repeat(56))
    }

    #[test]
    fn i2p_parsing_is_strict() {
        assert!(parse_i2p(&i2p('a')).is_some());
        assert!(parse_i2p(&format!("{}.b32.i2p:1", "q".repeat(56))).is_some(), "b33 form");
        for bad in [
            format!("{}.b32.i2p:9735", "a".repeat(51)),
            format!("{}.b32.i2p:9735", "a".repeat(53)),
            format!("{}.b32.i2p:9735", "A".repeat(52)),
            format!("{}.b32.i2p:9735", "1".repeat(52)),
            format!("{}.b32.i2p:0", "a".repeat(52)),
            format!("{}.b32.i2p", "a".repeat(52)),
            format!("{}.i2p:9735", "a".repeat(52)),
            format!("{}.b32.i2p.evil.com:9735", "a".repeat(52)),
            "example.i2p:80".into(),
        ] {
            assert!(parse_i2p(&bad).is_none(), "accepted {bad}");
        }
    }

    #[test]
    fn yggdrasil_parsing_only_accepts_200_slash_7() {
        assert!(parse_yggdrasil("[200:1234:5678::1]:9735").is_some());
        assert!(parse_yggdrasil("[201:ffff::abcd]:9735").is_some());
        assert!(parse_yggdrasil("[300:aaaa:bbbb:cccc::1]:9735").is_some(), "subnet range");
        assert!(parse_yggdrasil("[3ff:ffff::1]:1").is_some());
        for bad in [
            "[2001:db8::1]:9735", // global unicast
            "[400::1]:9735",
            "[1ff::1]:9735",
            "[::1]:9735",
            "[fe80::1]:9735",
            "[200::1%2]:9735", // zone id
            "[200::1]:0",
            "200::1:9735",     // no brackets
            "[200::1]",
            "127.0.0.1:9735",
        ] {
            assert!(parse_yggdrasil(bad).is_none(), "accepted {bad}");
        }
    }

    #[test]
    fn peer_addr_classifies_and_canonicalises() {
        assert_eq!(PeerAddr::parse(&i2p('b')).unwrap().tier(), Tier::I2p);
        assert_eq!(PeerAddr::parse(&onion('c')).unwrap().tier(), Tier::Tor);
        let y = PeerAddr::parse("[0200:0000:0000::0001]:9735").unwrap();
        assert_eq!(y.tier(), Tier::Yggdrasil);
        assert_eq!(y.to_string(), "[200::1]:9735");
        assert!(PeerAddr::parse("example.com:80").is_none());
        assert!(PeerAddr::parse("10.0.0.1:9735").is_none(), "no clearnet");
    }

    #[test]
    fn if_inet6_parsing_finds_yggdrasil() {
        let text = "00000000000000000000000000000001 01 80 10 80       lo\n\
                    fe800000000000000000000000000001 02 40 20 80     eth0\n\
                    0200abcd000000000000000000000001 05 07 00 80     tun0\n";
        let addrs = parse_if_inet6(text);
        assert_eq!(addrs.len(), 3);
        let y: Vec<_> = addrs.into_iter().filter(is_yggdrasil_ip).collect();
        assert_eq!(y, vec!["200:abcd::1".parse::<Ipv6Addr>().unwrap()]);
    }

    #[test]
    fn peers_are_ordered_i2p_then_yggdrasil_then_tor() {
        let cfg = TransportConfig::default();
        let peers = vec![onion('a'), "[200::7]:9735".to_string(), i2p('b'), onion('c'), i2p('d'), "junk".into()];
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let out = order_peers_with(&peers, &cfg, &[TierHealth::default(); 3], 100, &mut rng);
        let tiers: Vec<Tier> = out.iter().map(|p| PeerAddr::parse(p).unwrap().tier()).collect();
        assert_eq!(tiers, vec![Tier::I2p, Tier::I2p, Tier::Yggdrasil, Tier::Tor, Tier::Tor]);
    }

    #[test]
    fn failing_tier_falls_through_to_the_next() {
        let cfg = TransportConfig::default();
        let peers = vec![i2p('a'), "[200::7]:9735".to_string(), onion('b')];
        let mut h = [TierHealth::default(); 3];
        for _ in 0..TIER_FAILS_BEFORE_COOLDOWN {
            h[Tier::I2p as usize].record_failure(1000);
        }
        let mut rng = rand::rngs::StdRng::seed_from_u64(2);
        let out = order_peers_with(&peers, &cfg, &h, 1001, &mut rng);
        let tiers: Vec<Tier> = out.iter().map(|p| PeerAddr::parse(p).unwrap().tier()).collect();
        assert_eq!(tiers, vec![Tier::Yggdrasil, Tier::Tor, Tier::I2p], "I2P on cooldown goes last");
        // Cooldown ends: I2P is first again.
        let out = order_peers_with(&peers, &cfg, &h, 1000 + TIER_COOLDOWN_SECS, &mut rng);
        assert_eq!(PeerAddr::parse(&out[0]).unwrap().tier(), Tier::I2p);
        // A success clears the cooldown immediately.
        h[Tier::I2p as usize].record_success();
        assert!(h[Tier::I2p as usize].healthy(1001));
    }

    #[test]
    fn disabled_tiers_are_dropped() {
        let cfg = TransportConfig { yggdrasil: false, i2p_socks: None, ..TransportConfig::default() };
        let peers = vec![i2p('a'), "[200::7]:9735".to_string(), onion('b')];
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let out = order_peers_with(&peers, &cfg, &[TierHealth::default(); 3], 0, &mut rng);
        assert_eq!(out, vec![onion('b')]);
        let t = MultiTransport::new(cfg);
        assert!(t.accept_peer(&i2p('a')).is_none());
        assert!(t.accept_peer(&onion('b')).is_some());
    }

    #[test]
    fn fanout_bridges_every_tier() {
        let ordered = vec![i2p('a'), i2p('b'), i2p('c'), "[200::1]:1".to_string(), onion('d'), onion('e')];
        let out = pick_fanout_from(&ordered, 3);
        let tiers: Vec<Tier> = out.iter().map(|p| PeerAddr::parse(p).unwrap().tier()).collect();
        assert_eq!(tiers, vec![Tier::I2p, Tier::Yggdrasil, Tier::Tor]);
        let out = pick_fanout_from(&ordered, 5);
        assert_eq!(out.len(), 5);
        assert_eq!(&out[3], &i2p('b'), "then fill by priority");
    }

    #[tokio::test]
    async fn yggdrasil_refuses_without_a_local_200_address() {
        // An explicit non-ygg override is ignored; detection on this box may or may not
        // find one, so only assert when it doesn't.
        if detect_yggdrasil_source().is_some() {
            return;
        }
        let t = MultiTransport::new(TransportConfig {
            yggdrasil_src: Some("2001:db8::1".parse().unwrap()),
            ..TransportConfig::default()
        });
        let err = t.connect("[200::1]:9735").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert_eq!(t.health(Tier::Yggdrasil).failures, 1);
    }

    #[tokio::test]
    async fn clearnet_is_rejected() {
        let t = MultiTransport::new(TransportConfig::default());
        assert!(t.connect("93.184.216.34:80").await.is_err());
        assert!(t.connect("[2001:db8::1]:80").await.is_err());
    }
}
