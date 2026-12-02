#!/usr/bin/env python3
"""
Latens LoRa gateway bridge  (phase 2, UNTESTED ON REAL RADIOS)

What it does
------------
Sits next to a Latens node that runs with `--lan-relay on` (tier 5). It:

  LAN -> radio : listens for the node's LAN relay multicast (239.255.79.83:9736), reassembles
                 the relay frame, strips the zero padding, and sends it over Reticulum
                 (LoRa via an RNode) to the other gateways it has heard.
  radio -> LAN : receives frames from other gateways, restores the padding, bumps the hop
                 counter by one, cuts the frame into the node's 182-byte chunks, and
                 multicasts them on the LAN. The NODE then fully verifies the proof and
                 stores the tx, exactly like a Bluetooth- or LAN-relayed tx.

The bridge never parses or trusts transaction contents: it only forwards frames whose first
body byte is the `Msg::Relay` tag. A forged or junk frame is rejected by the node's proof
check, so the worst a bad radio neighbour can do is waste airtime, which the rate limiter
bounds.

Wire format it must match (from relay.rs / net.rs, v0.9.x)
  frame  = [u32 BE total][u32 LE real_len][bincode body][zero padding]   (len = 4 + total)
  chunk  = [u32 LE msg_id][u8 seq][u8 count][176 payload bytes]          (always 182 bytes)
  body   = bincode(Msg::Relay { tx, hops: u8 })  -> body[0] == 8 (enum tag), body[-1] == hops

Over the radio we send the COMPACT frame (8-byte header + body), about 40% smaller than the
padded 6 KiB frame. Padding exists to hide real txs among cover traffic; cover traffic is not
sent over LoRa, so the padding would only cost airtime.

Privacy: radio transmissions are visible and locatable by anyone nearby, and they are not
anonymous. "Relayed" is NOT "confirmed": a tx only counts once it reaches an online node.

Usage
-----
  python3 lora_bridge.py --selftest                 # no radio, no Reticulum needed
  python3 lora_bridge.py --dry-run --lan-iface 192.168.1.50   # log only, never transmit
  python3 lora_bridge.py --lan-iface 192.168.1.50   # real: needs `pip install rns` + RNode

See LORA_BRIDGE_README.md for the bench-test plan.
"""

import argparse
import hashlib
import ipaddress
import logging
import os
import random
import socket
import struct
import sys
import threading
import time
from collections import OrderedDict

LOG = logging.getLogger("lora-bridge")

# ---- constants that MUST match the Rust node -------------------------------------------
LAN_GROUP = "239.255.79.83"
LAN_PORT = 9736
CHUNK = 182
HDR = 6
PAYLOAD = CHUNK - HDR  # 176
BUCKET = 1024
MAX_TOTAL = 6 * 1024  # net::TX_FRAME_BYTES: relay frames are exactly this size
MAX_FRAME = 4 + MAX_TOTAL
MAX_COMPACT = MAX_FRAME  # compact frame can never exceed the padded frame
RELAY_TAG = 8  # bincode variant index of Msg::Relay (Cover=0 ... Block=7, Relay=8)
MAX_HOPS = 6  # relay::MAX_RELAY_HOPS
PARTIAL_TIMEOUT = 120.0
MAX_PARTIAL = 32
DEDUP_TTL = 3600.0
DEDUP_MAX = 4096
APP_NAME = "latens"
APP_ASPECT = "relay"
APP_DATA = b"latens-lora/1"


# ---- frame helpers ----------------------------------------------------------------------
def _valid_total(total):
    return BUCKET <= total <= MAX_TOTAL and total % BUCKET == 0


def parse_padded(frame):
    """Padded frame (as the node chunks it) -> (total, body) or None if not a relay frame."""
    if len(frame) < 9:
        return None
    total = struct.unpack(">I", frame[:4])[0]
    if not _valid_total(total) or len(frame) < 4 + total:
        return None
    real = struct.unpack("<I", frame[4:8])[0]
    if real < 2 or real > total - 4:
        return None
    body = frame[8:8 + real]
    if body[0] != RELAY_TAG:
        return None
    return total, body


def to_compact(frame):
    """Strip padding. None if the frame is not a well-formed relay frame."""
    parsed = parse_padded(frame)
    if parsed is None:
        return None
    _, body = parsed
    return frame[:8 + len(body)]


def from_compact(data):
    """Restore padding. Returns the padded frame or None if `data` is not a valid compact frame."""
    if len(data) < 10 or len(data) > MAX_COMPACT:
        return None
    total = struct.unpack(">I", data[:4])[0]
    if not _valid_total(total):
        return None
    real = struct.unpack("<I", data[4:8])[0]
    if real < 2 or real > total - 4 or 8 + real != len(data):
        return None
    if data[8] != RELAY_TAG:
        return None
    return data + b"\x00" * (4 + total - len(data))


def hops_of(data):
    """Hop counter of a compact frame (the last body byte)."""
    return data[-1]


def with_hops(data, hops):
    return data[:-1] + bytes([hops & 0xFF])


def dedup_key(data):
    """Same tx => same key whatever its hop count (hops is the last byte of the body)."""
    return hashlib.sha256(data[8:-1]).digest()


# ---- chunking, same layout as relay::chunk_frame / Reassembler --------------------------
def chunk_frame(frame, msg_id):
    if not frame or len(frame) > MAX_FRAME:
        return None
    count = (len(frame) + PAYLOAD - 1) // PAYLOAD
    if count > 255:
        return None
    out = []
    for i in range(count):
        part = frame[i * PAYLOAD:(i + 1) * PAYLOAD]
        c = struct.pack("<IBB", msg_id & 0xFFFFFFFF, i, count) + part
        out.append(c.ljust(CHUNK, b"\x00"))
    return out


class Reassembler:
    """Bounded: at most MAX_PARTIAL frames in flight, stale partials expire."""

    def __init__(self):
        self.partial = {}

    def push(self, chunk, src, now):
        for k in [k for k, p in self.partial.items() if now - p["t"] > PARTIAL_TIMEOUT]:
            del self.partial[k]
        if len(chunk) != CHUNK:
            return None
        msg_id, seq, count = struct.unpack("<IBB", chunk[:HDR])
        max_chunks = (MAX_FRAME + PAYLOAD - 1) // PAYLOAD
        if count == 0 or count > max_chunks or seq >= count:
            return None
        key = (src, msg_id)
        if key not in self.partial and len(self.partial) >= MAX_PARTIAL:
            oldest = min(self.partial, key=lambda k: self.partial[k]["t"])
            del self.partial[oldest]
        p = self.partial.setdefault(key, {"count": count, "parts": {}, "t": now})
        if p["count"] != count:
            del self.partial[key]
            return None
        p["parts"][seq] = chunk[HDR:]
        if len(p["parts"]) == count:
            del self.partial[key]
            return b"".join(p["parts"][i] for i in range(count))
        return None


# ---- small utilities --------------------------------------------------------------------
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]


def lan_source_ok(ip):
    """Mirror lan::lan_source_ok: only private / link-local IPv4 senders."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in _PRIVATE)


class TokenBucket:
    """`per_minute` events per minute, burst of `burst`."""

    def __init__(self, per_minute, burst=None):
        self.rate = per_minute / 60.0
        self.cap = float(burst if burst is not None else max(1, per_minute))
        self.tokens = self.cap
        self.t = time.monotonic()

    def allow(self, now=None):
        now = time.monotonic() if now is None else now
        self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class Dedup:
    def __init__(self):
        self.seen = OrderedDict()

    def _expire(self, now):
        while self.seen and (now - next(iter(self.seen.values())) > DEDUP_TTL or len(self.seen) > DEDUP_MAX):
            self.seen.popitem(last=False)

    def is_new(self, key, now):
        self._expire(now)
        return key not in self.seen

    def add(self, key, now):
        self.seen[key] = now


# ---- the bridge logic (transport-independent, so it can be tested without hardware) -------
class Bridge:
    def __init__(self, send_lan, send_radio, lan_per_min=60, radio_per_min=6):
        self.send_lan = send_lan  # callable(list_of_182_byte_chunks)
        self.send_radio = send_radio  # callable(compact_bytes)
        self.reasm = Reassembler()
        self.dedup = Dedup()
        self.to_radio_limit = TokenBucket(radio_per_min)
        self.to_lan_limit = TokenBucket(lan_per_min)
        self.lock = threading.Lock()
        self.stats = {"lan_in": 0, "radio_out": 0, "radio_in": 0, "lan_out": 0, "dropped": 0}

    def on_lan_chunk(self, chunk, src_ip, now=None):
        now = time.time() if now is None else now
        if not lan_source_ok(src_ip):
            return
        with self.lock:
            frame = self.reasm.push(chunk, src_ip, now)
            if frame is None:
                return
            data = to_compact(frame)
            if data is None:
                self.stats["dropped"] += 1
                return
            if hops_of(data) >= MAX_HOPS:
                LOG.info("drop: hop limit reached")
                self.stats["dropped"] += 1
                return
            key = dedup_key(data)
            if not self.dedup.is_new(key, now):
                return  # seen already (e.g. our own injected multicast looping back)
            if not self.to_radio_limit.allow():
                LOG.warning("drop: radio rate limit (frame may be pushed again later)")
                self.stats["dropped"] += 1
                return
            self.dedup.add(key, now)
            self.stats["lan_in"] += 1
        LOG.info("LAN -> radio: %d bytes (hops %d)", len(data), hops_of(data))
        self.send_radio(data)
        with self.lock:
            self.stats["radio_out"] += 1

    def on_radio_data(self, data, now=None):
        now = time.time() if now is None else now
        with self.lock:
            if from_compact(data) is None:
                LOG.warning("drop: malformed radio frame (%d bytes)", len(data))
                self.stats["dropped"] += 1
                return
            self.stats["radio_in"] += 1
            key = dedup_key(data)
            if not self.dedup.is_new(key, now):
                return
            hops = hops_of(data) + 1  # one radio crossing = one hop
            if hops > MAX_HOPS:
                LOG.info("drop: hop limit reached after radio crossing")
                self.stats["dropped"] += 1
                return
            if not self.to_lan_limit.allow():
                LOG.warning("drop: LAN rate limit")
                self.stats["dropped"] += 1
                return
            self.dedup.add(key, now)
            frame = from_compact(with_hops(data, hops))
            chunks = chunk_frame(frame, random.getrandbits(32))
            if chunks is None:
                self.stats["dropped"] += 1
                return
        LOG.info("radio -> LAN: %d chunks (hops %d)", len(chunks), hops)
        self.send_lan(chunks)
        with self.lock:
            self.stats["lan_out"] += 1


# ---- LAN sockets --------------------------------------------------------------------------
def open_lan_receiver(iface_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.bind(("", LAN_PORT))
    mreq = socket.inet_aton(LAN_GROUP) + socket.inet_aton(iface_ip)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    s.settimeout(1.0)
    return s


def make_lan_sender(iface_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)  # never leaves the local link
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)  # a node on this host must hear us
    if iface_ip != "0.0.0.0":
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface_ip))

    def send(chunks):
        for c in chunks:
            s.sendto(c, (LAN_GROUP, LAN_PORT))
            time.sleep(0.001)  # same 1 ms gap as the Rust sender

    return send


# ---- radio side ---------------------------------------------------------------------------
class DryRunRadio:
    """Logs instead of transmitting. Use this first."""

    def __init__(self):
        self.on_data = None

    def send(self, data):
        LOG.info("[dry-run] would transmit %d bytes over LoRa", len(data))

    def start(self):
        LOG.info("[dry-run] radio disabled")

    def maintain(self):
        pass


class ReticulumRadio:
    """Reticulum over LoRa (RNode). Each gateway announces one `latens.relay` destination;
    frames go to every gateway heard, over an encrypted Link, as a reliable RNS.Resource.

    The Reticulum API calls below follow its documented examples, but this class has never
    run against real hardware: expect to adjust small details on the bench."""

    def __init__(self, config_dir, storage_dir, announce_secs, max_peers):
        import RNS  # imported lazily so --selftest/--dry-run work without Reticulum

        self.RNS = RNS
        self.on_data = None
        self.announce_secs = announce_secs
        self.max_peers = max_peers
        self.peers = {}  # destination hash -> {"dest":..., "link":..., "pending":[...]}
        self.lock = threading.Lock()
        self.last_announce = 0.0
        self.reticulum = RNS.Reticulum(config_dir)
        os.makedirs(storage_dir, exist_ok=True)
        id_path = os.path.join(storage_dir, "identity")
        if os.path.exists(id_path):
            self.identity = RNS.Identity.from_file(id_path)
        else:
            self.identity = RNS.Identity()
            self.identity.to_file(id_path)
        self.dest = RNS.Destination(
            self.identity, RNS.Destination.IN, RNS.Destination.SINGLE, APP_NAME, APP_ASPECT
        )
        self.dest.set_link_established_callback(self._incoming_link)

        outer = self

        class Handler:
            aspect_filter = "%s.%s" % (APP_NAME, APP_ASPECT)

            def received_announce(self, destination_hash, announced_identity, app_data, announce_packet_hash=None):
                outer._heard(destination_hash, announced_identity, app_data)

        RNS.Transport.register_announce_handler(Handler())

    # -- discovery
    def _heard(self, destination_hash, identity, app_data):
        if destination_hash == self.dest.hash or app_data != APP_DATA:
            return
        with self.lock:
            if destination_hash in self.peers or len(self.peers) >= self.max_peers:
                return
            out = self.RNS.Destination(
                identity, self.RNS.Destination.OUT, self.RNS.Destination.SINGLE, APP_NAME, APP_ASPECT
            )
            self.peers[destination_hash] = {"dest": out, "link": None, "pending": [], "connecting": False}
        LOG.info("heard gateway %s", self.RNS.prettyhexrep(destination_hash))

    # -- sending
    def send(self, data):
        with self.lock:
            peers = list(self.peers.values())
        if not peers:
            LOG.warning("no gateways heard yet; frame not sent")
            return
        for p in peers:
            self._send_to(p, data)

    def _send_to(self, p, data):
        RNS = self.RNS
        with self.lock:
            link = p["link"]
            if link is not None and link.status == RNS.Link.ACTIVE:
                RNS.Resource(data, link, auto_compress=False)
                return
            p["pending"].append(data)
            if p["connecting"]:
                return
            p["connecting"] = True

        def established(l):
            with self.lock:
                p["link"] = l
                p["connecting"] = False
                pending, p["pending"] = p["pending"], []
            for d in pending:
                RNS.Resource(d, l, auto_compress=False)

        def closed(l):
            with self.lock:
                p["link"] = None
                p["connecting"] = False

        link = RNS.Link(p["dest"])
        link.set_link_established_callback(established)
        link.set_link_closed_callback(closed)

    # -- receiving
    def _incoming_link(self, link):
        RNS = self.RNS
        link.set_resource_strategy(RNS.Link.ACCEPT_APP)
        link.set_resource_callback(self._resource_filter)
        link.set_resource_concluded_callback(self._resource_done)

    def _resource_filter(self, resource):
        size = getattr(resource, "total_size", None) or getattr(resource, "size", 0)
        return 0 < size <= MAX_COMPACT

    def _resource_done(self, resource):
        RNS = self.RNS
        if resource.status != RNS.Resource.COMPLETE:
            return
        try:
            f = resource.data
            data = f.read() if hasattr(f, "read") else bytes(f)
        except Exception as e:  # noqa: BLE001
            LOG.warning("could not read resource: %s", e)
            return
        if self.on_data:
            self.on_data(data)

    def start(self):
        self.maintain()

    def maintain(self):
        now = time.time()
        if now - self.last_announce >= self.announce_secs:
            self.dest.announce(app_data=APP_DATA)
            self.last_announce = now
            LOG.info("announced gateway destination")


# ---- self test (no radio, no Reticulum, no network) -------------------------------------
def _make_frame(body_extra=b"x" * 3600, hops=0, total=MAX_TOTAL):
    body = bytes([RELAY_TAG]) + body_extra + bytes([hops])
    frame = struct.pack(">I", total) + struct.pack("<I", len(body)) + body
    return frame + b"\x00" * (4 + total - len(frame))


def selftest():
    # 1. frame helpers
    frame = _make_frame(hops=2)
    compact = to_compact(frame)
    assert compact is not None and len(compact) == 8 + 1 + 3600 + 1
    assert from_compact(compact) == frame, "padding round trip"
    assert hops_of(compact) == 2
    assert dedup_key(with_hops(compact, 5)) == dedup_key(compact), "dedup ignores hops"
    other = to_compact(_make_frame(body_extra=b"y" * 3600))
    assert dedup_key(other) != dedup_key(compact)

    # 2. rejects
    bad_tag = bytearray(frame)
    bad_tag[8] = 6  # Msg::Tx, not Relay
    assert to_compact(bytes(bad_tag)) is None
    assert from_compact(compact[:-1]) is None, "length mismatch"
    assert from_compact(b"\x00" * 20) is None
    huge = struct.pack(">I", MAX_TOTAL + BUCKET) + compact[4:]
    assert from_compact(huge) is None
    assert to_compact(b"") is None

    # 3. chunking matches the Rust layout, and reassembly is order-independent
    chunks = chunk_frame(frame, 0xDEADBEEF)
    assert all(len(c) == CHUNK for c in chunks)
    assert len(chunks) == (len(frame) + PAYLOAD - 1) // PAYLOAD == 35
    assert struct.unpack("<IBB", chunks[3][:6]) == (0xDEADBEEF, 3, 35)
    r = Reassembler()
    order = list(range(35))[::-1]
    order.insert(3, order[0])  # one duplicate
    done = None
    for i in order:
        got = r.push(chunks[i], "192.168.1.5", 0.0)
        if got is not None:
            done = got
    assert done is not None and done[:len(frame)] == frame and len(done) == 35 * PAYLOAD
    # junk is dropped quietly
    assert r.push(b"\x01" * 10, "192.168.1.5", 0.0) is None
    assert r.push(struct.pack("<IBB", 1, 9, 3) + b"\0" * PAYLOAD, "192.168.1.5", 0.0) is None

    # 4. two bridges joined by a fake radio, no LAN needed
    lan_a, lan_b, radio_a_to_b = [], [], []
    a = Bridge(send_lan=lambda cs: lan_a.append(cs), send_radio=lambda d: radio_a_to_b.append(d))
    b = Bridge(send_lan=lambda cs: lan_b.append(cs), send_radio=lambda d: None)
    t0 = 1000.0
    for c in chunk_frame(_make_frame(hops=1), 42):  # node A pushes a relay frame on its LAN
        a.on_lan_chunk(c, "192.168.1.5", now=t0)
    assert len(radio_a_to_b) == 1 and a.stats["radio_out"] == 1
    assert len(radio_a_to_b[0]) < MAX_FRAME * 0.7, "padding stripped"
    b.on_radio_data(radio_a_to_b[0], now=t0)
    assert len(lan_b) == 1
    re = Reassembler()
    out = None
    for c in lan_b[0]:
        out = re.push(c, "192.168.1.9", t0) or out
    assert hops_of(to_compact(out)) == 2, "radio crossing adds one hop"
    # same frame again (e.g. echoed back) is ignored
    b.on_radio_data(radio_a_to_b[0], now=t0 + 1)
    assert len(lan_b) == 1
    # non-LAN sender is ignored
    a.on_lan_chunk(chunks[0], "8.8.8.8", now=t0)
    # hop limit
    a2 = Bridge(send_lan=lambda cs: None, send_radio=lambda d: radio_a_to_b.append(d))
    n = len(radio_a_to_b)
    for c in chunk_frame(_make_frame(hops=MAX_HOPS), 7):
        a2.on_lan_chunk(c, "10.0.0.2", now=t0)
    assert len(radio_a_to_b) == n, "frames at the hop limit are not forwarded"
    b.on_radio_data(with_hops(to_compact(_make_frame(body_extra=b"z" * 100)), MAX_HOPS), now=t0)
    assert len(lan_b) == 1, "a radio crossing past the hop limit is dropped"

    # 5. rate limiter bounds airtime
    tb = TokenBucket(6)
    assert sum(tb.allow(now=tb.t) for _ in range(20)) == 6

    # 5b. a frame dropped by the rate limiter is not remembered, so a later push still goes out
    sent = []
    c = Bridge(send_lan=lambda cs: None, send_radio=lambda d: sent.append(d), radio_per_min=1)
    fa, fb = _make_frame(body_extra=b"a" * 200), _make_frame(body_extra=b"b" * 200)
    for fr, t in ((fa, 5000.0), (fb, 5000.0)):
        for ch in chunk_frame(fr, random.getrandbits(32)):
            c.on_lan_chunk(ch, "10.0.0.2", now=t)
    assert len(sent) == 1, "second frame was rate limited"
    c.to_radio_limit.tokens = 1.0
    for ch in chunk_frame(fb, random.getrandbits(32)):
        c.on_lan_chunk(ch, "10.0.0.2", now=5100.0)
    assert len(sent) == 2, "rate-limited frame can be sent later"

    # 6. LAN source filter mirrors the Rust one
    for ok in ("192.168.1.20", "10.0.0.5", "172.16.3.4", "169.254.10.10"):
        assert lan_source_ok(ok)
    for no in ("8.8.8.8", "127.0.0.1", "2001:db8::1", "nonsense"):
        assert not lan_source_ok(no)
    print("selftest ok")


# ---- main ---------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Latens LoRa gateway bridge")
    ap.add_argument("--selftest", action="store_true", help="run offline tests and exit")
    ap.add_argument("--dry-run", action="store_true", help="never transmit; log only")
    ap.add_argument("--lan-iface", default="0.0.0.0", help="IPv4 of the LAN interface the node uses")
    ap.add_argument("--rns-config", default=None, help="Reticulum config dir (default ~/.reticulum)")
    ap.add_argument("--state-dir", default=os.path.expanduser("~/.latens-lora"))
    ap.add_argument("--announce-secs", type=int, default=900)
    ap.add_argument("--max-peers", type=int, default=8)
    ap.add_argument("--radio-per-min", type=int, default=6, help="max frames sent to radio per minute")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if args.selftest:
        selftest()
        return 0

    radio = DryRunRadio() if args.dry_run else ReticulumRadio(
        args.rns_config, args.state_dir, args.announce_secs, args.max_peers)
    bridge = Bridge(make_lan_sender(args.lan_iface), radio.send, radio_per_min=args.radio_per_min)
    radio.on_data = bridge.on_radio_data
    radio.start()
    rx = open_lan_receiver(args.lan_iface)
    LOG.info("bridge running (%s); listening on %s:%d", "dry-run" if args.dry_run else "radio", LAN_GROUP, LAN_PORT)
    last_stats = time.time()
    try:
        while True:
            try:
                chunk, (ip, _) = rx.recvfrom(2048)
                bridge.on_lan_chunk(chunk, ip)
            except socket.timeout:
                pass
            radio.maintain()
            if time.time() - last_stats > 300:
                LOG.info("stats %s", bridge.stats)
                last_stats = time.time()
    except KeyboardInterrupt:
        LOG.info("stopping")
    return 0


if __name__ == "__main__":
    sys.exit(main())
