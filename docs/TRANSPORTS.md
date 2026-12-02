# Transport setup (v0.9)

Latens only connects over these networks. Run at least one daemon. Running all three
gives the most resilience. Tiers are always tried in this order:

```
tier 1  I2P        <52 base32>.b32.i2p:<port>   SOCKS5 127.0.0.1:4447
tier 2  Yggdrasil  [200:...]:<port>             direct TCP over the mesh (200::/7)
tier 3  Tor        <56 base32>.onion:<port>     SOCKS5 127.0.0.1:9050, isolated streams
tier 4  Bluetooth  nearby devices               store-and-forward when 1-3 are all down
tier 5  LAN        same Wi-Fi / LAN (optional)  store-and-forward when offline
```

Every node listens on loopback (`--listen 127.0.0.1:9735`). Inbound reachability comes
from the daemons forwarding to that port.

## Tier 1: I2P (i2pd)

Outbound: i2pd's SOCKS proxy is on `127.0.0.1:4447` by default. Check `i2pd.conf`:

```ini
[socksproxy]
enabled = true
address = 127.0.0.1
port = 4447
```

Inbound: add a server tunnel in `tunnels.conf` that forwards to the node:

```ini
[latens]
type = server
host = 127.0.0.1
port = 9735
inport = 9735
keys = latens.dat
```

Restart i2pd, then read your address from the web console (http://127.0.0.1:7070 ->
I2P tunnels -> Server tunnels). Publish it as `<52 chars>.b32.i2p:9735`.

Java I2P: create a "Standard" server tunnel to 127.0.0.1:9735 in the Hidden Services
Manager, and a SOCKS 4/4a/5 client tunnel on 127.0.0.1:4447.

Notes:
* I2P tunnels take a minute or two to build after the router starts. Until they're up,
  tier 1 connects fail and traffic falls through to tiers 2 and 3.
* All outbound streams share the SOCKS tunnel's local destination, so a peer can tell
  that two connections came from the same node. It still can't learn your IP. For
  per-stream separation, use Tor (tier 3).

## Tier 2: Yggdrasil

Install and start the daemon (https://yggdrasil-network.github.io/). It creates a tun
interface with an address in 200::/7 and a route for 200::/7. Find yours with
`yggdrasilctl getSelf`.

* Outbound: nothing to configure on Linux. Latens detects your 200::/7 address from
  `/proc/net/if_inet6` on every connect and binds to it. On macOS / Windows pass
  `--yggdrasil-src 200:xxxx:...`.
* Inbound: `--listen-yggdrasil '[200:xxxx:...]:9735'` (the node refuses any address
  outside 200::/7). Publish `[200:xxxx:...]:9735`. Firewall the port to the tun interface.

**Privacy:** Yggdrasil traffic is end-to-end encrypted, but it is not anonymous. Your
200:: address is a stable ID derived from your Yggdrasil key, the peer sees it, and your
direct Yggdrasil peers see your real IP. Use it for reachability and resilience. If you
need anonymity, run `--transports i2p,tor`.

**Leak guard:** if no local 200::/7 address exists (daemon stopped), tier 2 refuses to
connect (error `NotConnected`) instead of letting the OS try the 200::/7 destination over
your normal IPv6 route.

## Tier 3: Tor

`torrc`:

```
SocksPort 127.0.0.1:9050 IsolateSOCKSAuth
HiddenServiceDir /var/lib/tor/latens/
HiddenServicePort 9735 127.0.0.1:9735
```

`IsolateSOCKSAuth` is Tor's default, so the fresh random username/password Latens sends
on every connection gets each stream its own circuit. Publish
`$(cat /var/lib/tor/latens/hostname):9735`.

## Tier 4: Bluetooth

Build with `--features bluetooth`. On by default in that build (`--ble-fallback off` to
disable). Sending works on Linux / macOS / Windows (btleplug). Receiving needs Linux with
BlueZ. See the README for the privacy tradeoff.

## Tier 5: LAN relay (optional)

`--lan-relay on` on the node and/or wallet. Uses UDP multicast group 239.255.79.83 port
9736 with TTL 1. Allow inbound UDP 9736 from the LAN in your firewall. Off by default
because it announces the device to everyone on the network.

## Selecting tiers

```
--transports i2p,yggdrasil,tor   # node default: all three, always in this order
                                 # (wallet default is i2p,tor: see the privacy note above)
--transports i2p,tor             # anonymity only, no Yggdrasil
--transports tor                 # v0.8 behaviour
--i2p-socks 127.0.0.1:4447 --tor-socks 127.0.0.1:9050   (--socks still works for Tor)
--offline-after 60               # seconds of all-tier failure before tier 4/5 kick in
```

Peer addresses for a disabled tier are ignored, with a warning.

## Would more transports help?

The goal decides the answer. Here is how the options compare for Latens's threat model
(hide who sent a tx, and where a node is):

| Candidate | Helps with | Cost / risk | Verdict |
|---|---|---|---|
| **LAN multicast** | internet shutdowns and outages with a working local network; cross-platform receive; much more range and speed than BLE | announces the device to the LAN | **added in v0.9 as tier 5 (opt-in)** |
| **Nym mixnet** | timing / traffic-correlation attacks by a global passive adversary (cover traffic + mixing), which Tor, I2P and Yggdrasil don't defend against | needs a Nym client and service-provider setup; higher latency; different integration model | best next addition if you face nation-state observers |
| **LoRa / Meshtastic** | kilometer-range offline relay with no infrastructure | tiny bandwidth and duty-cycle limits (a ~6 KiB tx is dozens of packets); extra hardware | worth it for disaster / censorship scenarios, tx-only |
| **Wi-Fi Direct / Wi-Fi Aware** | phone-to-phone offline relay at Wi-Fi speeds | platform-specific APIs (Android mostly) | good for a mobile wallet later |
| **Satellite broadcast (receive-only)** | syncing blocks during a total internet shutdown | downlink only; needs a dish and a broadcaster | niche; useful for block sync, not tx submission |
| **Lokinet** | another onion-routed overlay | small network, adds little over I2P + Tor | not worth it |
| **Clearnet TCP** | reachability and fast bulk block sync | exposes that the IP runs Latens | **sync-only hybrid lane in v0.9.2 (opt-in)**. Never used for txs, stems, cover traffic or peer exchange; blocks must match overlay-vouched hashes |

General rule: each extra **online** overlay adds code to audit, makes the node's traffic
mix more distinctive (fingerprintable), and splits peers across more networks. That
partition makes eclipse attacks easier, and the anonymity gain is small. Extra
**offline** tiers are different: they only activate when everything else has failed, and
they make it more likely a tx gets out at all. That's why v0.9 adds LAN and stops there.
