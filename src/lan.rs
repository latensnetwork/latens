//! Tier 5 (optional, runtime `--lan-relay on`, OFF by default): LAN multicast
//! store-and-forward. Same job as the Bluetooth relay (tier 4), for when the internet is
//! down but a local network still works: shared Wi-Fi, a phone hotspot, a building or
//! community mesh, or an ISP outage.
//!
//! Why it helps on top of Bluetooth:
//!   * range: a whole LAN / Wi-Fi network instead of ~10-100 m of radio;
//!   * speed: a 6 KiB tx is ~35 small datagrams, delivered in milliseconds;
//!   * receiving works on every OS (the BLE receiver is Linux-only);
//!   * no extra dependencies and no radio hardware.
//!
//! Wire format: the exact same padded `Msg::Relay` frames as BLE, cut into the same
//! fixed 182-byte chunks (`relay::chunk_frame`), sent to an administratively scoped IPv4
//! multicast group with TTL 1 (never leaves the local link). Receivers reassemble with
//! the same bounded `relay::Reassembler`, then the node fully verifies the proof and puts
//! the tx in its `RelayStore`, exactly like a Bluetooth-relayed tx.
//!
//! Privacy tradeoff: everyone on the LAN (and the Wi-Fi operator) can see that this
//! device runs Latens, its LAN IP / MAC, and that it was first to push a given tx. Not
//! encrypted. Same "relayed is NOT confirmed" caveat as Bluetooth.

use crate::chain::ZKTransaction;
use crate::net::{decode_frame, encode_frame, now_secs, os_rng, Msg};
use crate::relay::{chunk_frame, Reassembler, BLE_CHUNK};
use rand::Rng;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::sleep;

/// 239.255.0.0/16 is the IPv4 organization-local scope (RFC 2365). "O"=79, "S"=83.
pub const LAN_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 79, 83);
pub const LAN_PORT: u16 = 9736;
const MAX_TXS_PER_PUSH: usize = 64;
/// Small gap between datagrams so cheap Wi-Fi APs don't drop bursts.
const CHUNK_GAP: Duration = Duration::from_millis(1);

/// Only datagrams from private / link-local senders are accepted (the socket also
/// receives unicast, which must not open a path from the internet).
pub fn lan_source_ok(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

/// Multicasts each `(tx, hops)` as a relay frame. Returns how many txs were sent.
pub async fn push_txs(items: &[(ZKTransaction, u8)]) -> io::Result<usize> {
    push_txs_inner(items, false).await
}

/// `loopback` = also deliver to receivers on this host (tests only).
async fn push_txs_inner(items: &[(ZKTransaction, u8)], loopback: bool) -> io::Result<usize> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.set_multicast_ttl_v4(1)?;
    sock.set_multicast_loop_v4(loopback)?;
    let dst = SocketAddrV4::new(LAN_GROUP, LAN_PORT);
    let mut rng = os_rng();
    let mut sent = 0;
    for (tx, hops) in items.iter().take(MAX_TXS_PER_PUSH) {
        let frame = encode_frame(&Msg::Relay { tx: tx.clone(), hops: *hops })?;
        let Some(chunks) = chunk_frame(&frame, rng.gen()) else { continue };
        for c in &chunks {
            sock.send_to(c, dst).await?;
            sleep(CHUNK_GAP).await;
        }
        sent += 1;
    }
    Ok(sent)
}

/// Listens on the multicast group and delivers every reassembled `Msg::Relay` to `out`.
/// Runs until the socket errors.
pub async fn run_receiver(out: mpsc::Sender<(ZKTransaction, u8)>) -> io::Result<()> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, LAN_PORT)).await?;
    sock.join_multicast_v4(LAN_GROUP, Ipv4Addr::UNSPECIFIED)?;
    let mut buf = [0u8; 512];
    let mut reasm = Reassembler::new();
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        if n != BLE_CHUNK || !lan_source_ok(from.ip()) {
            continue;
        }
        if let Some(frame) = reasm.push(&buf[..n], now_secs()) {
            if let Ok((Msg::Relay { tx, hops }, _)) = decode_frame(&frame) {
                let _ = out.try_send((tx, hops)); // full queue => drop
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lan_sources_are_accepted() {
        assert!(lan_source_ok("192.168.1.20".parse().unwrap()));
        assert!(lan_source_ok("10.0.0.5".parse().unwrap()));
        assert!(lan_source_ok("172.16.3.4".parse().unwrap()));
        assert!(lan_source_ok("169.254.10.10".parse().unwrap()));
        assert!(!lan_source_ok("8.8.8.8".parse().unwrap()));
        assert!(!lan_source_ok("2001:db8::1".parse().unwrap()));
    }

    /// Real sockets: multicast a tx and receive it back through the reassembler. Skips
    /// (passes) only if this machine has no IPv4 multicast route at all.
    #[tokio::test]
    async fn lan_round_trip_over_real_multicast() {
        use crate::chain::ZKTransaction;
        let tx = ZKTransaction {
            anchor: [1; 32],
            nullifiers: [[2; 32], [3; 32]],
            output_commitments: [[4; 32], [5; 32]],
            memos: [vec![7; 88], vec![8; 88]],
            serialized_proof: vec![9; 3200],
            priority_fee: 1_000_000,
        };
        let (out, mut rx) = mpsc::channel(4);
        let recv = tokio::spawn(run_receiver(out));
        sleep(Duration::from_millis(200)).await;
        if recv.is_finished() {
            eprintln!("skipping: cannot bind/join {LAN_GROUP}:{LAN_PORT} here");
            return;
        }
        match push_txs_inner(&[(tx.clone(), 3)], true).await {
            Ok(n) => assert_eq!(n, 1),
            Err(e) => {
                eprintln!("skipping: no multicast route ({e})");
                return;
            }
        }
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        recv.abort();
        let (rtx, hops) = got.expect("multicast tx not received").expect("channel open");
        assert_eq!(hops, 3);
        assert_eq!(rtx.id(), tx.id());
    }

    #[test]
    fn group_is_organization_local_scope() {
        assert!(LAN_GROUP.is_multicast());
        assert_eq!(LAN_GROUP.octets()[..2], [239, 255]);
    }
}
