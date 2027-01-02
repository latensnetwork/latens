//! Latens: a private-payments chain (node and wallet). Mainnet Beta, live since December 2, 2026.
//! NOT independently audited yet: see README.md and ROADMAP.md for what is still open.

mod ai;
mod blocklog;
mod chain;
mod claim;
mod clearnet;
mod genesis;
mod keystore;
mod lan;
mod managed_net;
mod managed_tor;
mod net;
mod phrase;
mod quickstart;
mod receipt;
mod relay;
mod swap;
mod transport;
mod ui;
mod update;
mod wallet;
mod zk;
#[cfg(feature = "bluetooth")]
mod ble;

#[cfg(test)]
mod tests;

use chain::*;
use ed25519_dalek::SigningKey;
use genesis::{AllocationEntry, GenesisFile, ValidatorEntry};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use wallet::{Address, Keys, Wallet};
use zk::ProofSystem;

fn short(h: &Hash) -> String {
    hex::encode(&h[..6])
}

// ------------------------------------------------------------
// CLI helpers
// ------------------------------------------------------------
fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn flags(args: &[String], name: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn need(args: &[String], name: &str) -> String {
    flag(args, name).unwrap_or_else(|| {
        eprintln!("missing {name}");
        usage()
    })
}

fn usage() -> ! {
    eprintln!(
        "latens {ver}  (Mainnet Beta, unaudited; see README.md)

  latens [demo]                       in-process demo, no network
  latens quickstart [host|new-network] [--tor-bridges snowflake] [--text] [--no-browser]
                                       One-click mode for the release packages: starts the
                                       bundled Tor, then the wallet app in your browser (or
                                       hosts the network). --text = old text menu.
  latens dev-init --dir D [--validators 3] [--slot-secs 30] [--chain-id latens-devnet]
                                       Write a devnet genesis.json plus validator / wallet
                                       key files. No proving keys: Halo2 is transparent.
  latens keygen wallet|validator --out FILE
  latens keygen voucher --out FILE    (the issuer key for early free claims; keep it OFF the validators)
  latens export-snapshot --genesis G --cache FILE --out FILE
                                       write a release chain snapshot (final blocks only, all re-validated)
  latens wallet-new --out FILE        new wallet with a 24-word recovery phrase (shown once; you type 3 words back
                                       before the file is written)
  latens wallet-restore --out FILE [--phrase-stdin]
                                       rebuild a wallet file from its 24 words (hidden typing)
  latens wallet-encrypt --key FILE [--remove-plain-backup]
                                       protect a wallet key file with a passphrase (asks twice; the protected file
                                       takes the plain one's place, no plain copy is kept; commands then ask for the
                                       passphrase, or read one line from standard input with --passphrase-stdin).
                                       --remove-plain-backup: for a file that is already protected, delete the
                                       FILE.plain-backup an older version left (checks first, then asks)
  latens address --key WALLET_FILE [--long | --checked | --all] [--genesis G]
                                       Your address. --long = the quantum-safe one (ltnsqr..., v0.10; on the testnet
                                       ltnsq...), best to share.
                                       Without it: the short one (128 hex characters, no typo check), for older
                                       wallets, free claims and the buy website; --checked = the short one with typo
                                       protection (ltnsm..., v0.9.12 and newer). Everywhere below, ADDRESS can be
                                       any of them
  latens invoice (--key WALLET_FILE | --to ADDRESS) [--amount 5] [--id trade-5|auto] [--genesis G]
                                       Prints a payment request: latens:ADDRESS?amount=5&id=trade-5
                                       (the id rides inside the encrypted memo; 1-16 letters/digits . _ -)
  latens view-key --key WALLET_FILE   Prints the viewing key: sees INCOMING payments only, cannot spend
  latens watch --view-key KEY_OR_FILE --genesis G [--cache C] [--peer ..] received|receipt|verify-receipt ...
                                       Watch-only: list payments to that wallet (received [--invoice ID]
                                       [--json]), make a receipt for one (receipt --invoice ID | --tx HEX |
                                       --last), or check a receipt (verify-receipt --proof ... [--to ADDR]
                                       [--amount X]). `latens wallet ... received|receipt|verify-receipt`
                                       does the same with a full wallet key.
  latens voucher --key VOUCHER_KEY_FILE --genesis genesis.json --owner <address hex>
                                       Issuer tool: prints a one-time claim voucher (ID:SIGNATURE)
                                       for that wallet address. First 10,000 claims get 5 LTNS each,
                                       unlocked weekly over 28 days, from the treasury claim pool.
  latens node --genesis genesis.json [--validator-key FILE]
               [--listen 127.0.0.1:9735] [--listen-yggdrasil [200:..]:9735]
               [--data-dir DIR]   (keep the chain on disk across restarts)
               [--bootstrap <peer>]... [--offline-after 60]
               [TRANSPORT FLAGS] [HYBRID FLAGS] [--checkpoint H:HASH]...
               [--ble-fallback on|off] [--lan-relay on|off]
  latens wallet --key FILE --genesis genesis.json [--cache FILE]
               [--peer <peer>]... [TRANSPORT FLAGS] [HYBRID FLAGS] [--checkpoint H:HASH]...
               [--ble-fallback on|off] [--lan-relay on|off]
               balance | send --to <address hex> --amount LTNS --fee LTNS
               claim --voucher ID:SIGNATURE      redeem an early-claim voucher (5 LTNS, 28-day unlock)
               move-all --to <address hex> [--fee LTNS]   send EVERY coin to another wallet (e.g. your new
                                       recovery-phrase wallet); one tx per 2 notes, a fee each
  latens supply --genesis genesis.json --peer <peer>... [TRANSPORT FLAGS] [HYBRID FLAGS]
                                       (also prints the tip hash, for --checkpoint)
  latens genesis-check --genesis genesis.json
                                       Validates a genesis file offline and prints the genesis
                                       id, the supply and the Halo2 circuit fingerprint.
                                       Publish all three with the release.
  latens version                      This program's version and the release keys built into it (compare
                                       them with latensnetwork.com). Same as `latens update-keys`.
  latens ask <question>               Ask the optional local AI helper (Ollama on THIS computer,
                                       127.0.0.1 only; see ai.rs). It can never move coins.

TRANSPORT FLAGS (tiers are always tried in this order; disabled tiers are skipped):
  --transports i2p,yggdrasil,tor   enabled IP tiers (node default: all three; wallet default:
                                       i2p,tor only, because Yggdrasil is encrypted but NOT anonymous)
  --i2p-socks 127.0.0.1:4447       tier 1: I2P router SOCKS5 (i2pd / Java I2P)
  --yggdrasil-src 200:...          tier 2: our own Yggdrasil address (auto-detected on Linux)
  --yggdrasil-socks IP:PORT        tier 2 via userspace Yggdrasil (yggstack -socks); no TUN/admin needed
  --tor-socks 127.0.0.1:9050       tier 3: Tor SOCKS5 (--socks is an alias)
  tier 4: Bluetooth store-and-forward when tiers 1-3 are all down (--features bluetooth)
  tier 5: optional LAN multicast store-and-forward when offline (--lan-relay on)

HYBRID FLAGS (clearnet lane, BLOCK SYNC ONLY; off by default):
  --clearnet-sync off|hybrid       hybrid = bulk block download may use plain TCP
  --clearnet-peer IP:PORT          a clearnet sync peer (repeatable; IP literals only)
  --listen-clearnet IP:PORT        node only: serve block sync on clearnet (default port {cport});
                                   refused for validators
  --clearnet-allow-private         allow loopback / private IPs (LAN testnets)
  Txs, Dandelion stems, cover traffic, peer exchange and block announcements never use
  clearnet. Clearnet blocks must match hashes vouched for by overlay peers.

FORK PROTECTION (always on): blocks deeper than {fin} are final; a competing branch is
  adopted only if it is strictly longer, forks above the finalized height and fully
  validates. Double-signing evidence is gossiped and put on-chain: the offender is jailed
  (skipped in the schedule, no rewards) for 2880 slots, doubling per offense; 3 offenses
  remove it. Validators keep DATA-DIR/signed_slot so a restart never re-signs a slot.
  --checkpoint HEIGHT:HASH         pin a block hash (repeatable; get it from `latens supply`)

A <peer> is one of:  <52 base32>.b32.i2p:<port>   [200:...]:<port>   <56 base32>.onion:<port>
Amounts are decimal LTNS (1 LTNS = 10^9 grains). Txs only travel over the overlays: run at
least one of an I2P router, the Yggdrasil daemon, or Tor (outbound only is enough in
hybrid mode; no hidden service needed).

SECURITY: proofs are Halo2 over the Pasta curves: transparent, no trusted setup and no
toxic waste. The code is still UNAUDITED; do not put real value on it before an
independent review of the circuit, consensus and network layers.",
        ver = env!("CARGO_PKG_VERSION"),
        cport = clearnet::DEFAULT_CLEARNET_PORT,
        fin = chain::FINALITY_DEPTH,
    );
    std::process::exit(2)
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime")
}

fn addr_flag(args: &[String], names: &[&str], default: &str) -> SocketAddr {
    names
        .iter()
        .find_map(|n| flag(args, n))
        .unwrap_or_else(|| default.into())
        .parse()
        .unwrap_or_else(|_| usage())
}

/// `--transports`, `--i2p-socks`, `--yggdrasil-src`, `--tor-socks` (alias `--socks`).
/// Nodes default to all three tiers (Yggdrasil is fine node-to-node).
fn transport_args(args: &[String]) -> transport::TransportConfig {
    transport_args_default(args, &transport::Tier::ALL)
}

/// Wallets (anything that SENDS a user's transaction or queries a balance) default to I2P and
/// Tor only: Yggdrasil is encrypted but not anonymous (a stable address tied to the wallet's
/// Yggdrasil key, and direct Yggdrasil peers see the real IP). `--transports i2p,yggdrasil,tor`
/// still opts back in explicitly.
fn wallet_transport_args(args: &[String]) -> transport::TransportConfig {
    transport_args_default(args, &[transport::Tier::I2p, transport::Tier::Tor])
}

fn transport_args_default(args: &[String], default: &[transport::Tier]) -> transport::TransportConfig {
    use transport::Tier;
    let enabled: Vec<Tier> = match flag(args, "--transports") {
        None => default.to_vec(),
        Some(list) => list
            .split(',')
            .map(|t| Tier::from_name(t).unwrap_or_else(|| die(format!("unknown transport {t:?} (use i2p, yggdrasil, tor)"))))
            .collect(),
    };
    if enabled.is_empty() {
        die("--transports needs at least one of i2p, yggdrasil, tor");
    }
    let yggdrasil_src = flag(args, "--yggdrasil-src").map(|s| {
        let ip: std::net::Ipv6Addr = s.parse().unwrap_or_else(|_| die("bad --yggdrasil-src"));
        if !transport::is_yggdrasil_ip(&ip) {
            die("--yggdrasil-src must be in 200::/7");
        }
        ip
    });
    transport::TransportConfig {
        i2p_socks: enabled
            .contains(&Tier::I2p)
            .then(|| addr_flag(args, &["--i2p-socks"], transport::DEFAULT_I2P_SOCKS)),
        yggdrasil: enabled.contains(&Tier::Yggdrasil),
        yggdrasil_src,
        yggdrasil_socks: flag(args, "--yggdrasil-socks").map(|s| s.parse().unwrap_or_else(|_| die("bad --yggdrasil-socks (IP:PORT)"))),
        tor_socks: enabled
            .contains(&Tier::Tor)
            .then(|| addr_flag(args, &["--tor-socks", "--socks"], transport::DEFAULT_TOR_SOCKS)),
        offline_after: flag(args, "--offline-after")
            .and_then(|s| s.parse().ok())
            .unwrap_or(relay::DEFAULT_OFFLINE_AFTER_SECS),
    }
}

/// `--clearnet-sync off|hybrid`, `--clearnet-peer`, `--listen-clearnet`, `--clearnet-allow-private`.
fn clearnet_args(args: &[String], is_node: bool) -> Option<clearnet::ClearnetConfig> {
    let hybrid = match flag(args, "--clearnet-sync").as_deref() {
        None | Some("off") => false,
        Some("hybrid") => true,
        Some(other) => die(format!("--clearnet-sync {other:?}: use off or hybrid")),
    };
    let raw_peers = flags(args, "--clearnet-peer");
    let listen_raw = flag(args, "--listen-clearnet");
    if !hybrid {
        if !raw_peers.is_empty() || listen_raw.is_some() {
            die("--clearnet-peer / --listen-clearnet need --clearnet-sync hybrid");
        }
        return None;
    }
    let allow_private = args.iter().any(|a| a == "--clearnet-allow-private");
    let peers = raw_peers
        .iter()
        .map(|p| {
            clearnet::parse_clearnet(p, allow_private).unwrap_or_else(|| {
                die(format!("bad --clearnet-peer {p}: need a literal IP:PORT (public, unless --clearnet-allow-private)"))
            })
        })
        .collect();
    let listen = listen_raw.map(|l| {
        if !is_node {
            die("--listen-clearnet is a node option");
        }
        let sa: SocketAddr = l.parse().unwrap_or_else(|_| die(format!("bad --listen-clearnet {l}")));
        if !sa.ip().is_unspecified() && !clearnet::ip_ok(&sa.ip(), allow_private) {
            die("--listen-clearnet: address not allowed (private? add --clearnet-allow-private)");
        }
        sa
    });
    Some(clearnet::ClearnetConfig { peers, listen, allow_private })
}

/// `--checkpoint HEIGHT:HASH` (repeatable).
fn apply_checkpoints(args: &[String], chain: &mut Blockchain) {
    for c in flags(args, "--checkpoint") {
        let (h, hx) = c.split_once(':').unwrap_or_else(|| die(format!("bad --checkpoint {c}: use HEIGHT:HASH")));
        let height: u64 = h.parse().unwrap_or_else(|_| die(format!("bad --checkpoint height {h}")));
        let bytes = hex::decode(hx).ok().filter(|b| b.len() == 32).unwrap_or_else(|| die("bad --checkpoint hash (64 hex chars)"));
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        chain
            .add_checkpoint(height, hash)
            .unwrap_or_else(|_| die(format!("--checkpoint {height}: conflicts with the chain already loaded")));
    }
}

/// `--lan-relay on|off`; off by default (it announces the node to the whole LAN).
fn lan_relay_arg(args: &[String]) -> bool {
    match flag(args, "--lan-relay").as_deref() {
        None | Some("off") => false,
        Some("on") => true,
        _ => usage(),
    }
}

/// `--ble-fallback on|off`; defaults to on when built with the `bluetooth` feature.
fn ble_fallback_arg(args: &[String]) -> bool {
    match flag(args, "--ble-fallback").as_deref() {
        None => cfg!(feature = "bluetooth"),
        Some("on") => {
            if !cfg!(feature = "bluetooth") {
                eprintln!("warning: built without the `bluetooth` feature; --ble-fallback has no effect");
            }
            true
        }
        Some("off") => false,
        _ => usage(),
    }
}

/// Derive the (transparent, deterministic) Halo2 parameters and keys. A few seconds.
fn proof_system() -> Arc<ProofSystem> {
    eprintln!("[zk] deriving Halo2 parameters and keys (transparent: no setup, no secrets)...");
    let ps = ProofSystem::new().unwrap_or_else(|e| die(format!("halo2 keygen failed: {e:?}")));
    eprintln!("[zk] circuit fingerprint {}", hex::encode(ps.fingerprint()));
    Arc::new(ps)
}

fn load_chain(genesis: &Path, ps: &Arc<ProofSystem>) -> Blockchain {
    let spec = GenesisFile::load(genesis).and_then(|g| g.to_spec()).unwrap_or_else(|e| die(e));
    wallet::set_network(&spec.chain_id);
    let mut chain = Blockchain::new(ps.clone(), spec).unwrap_or_else(|e| die(format!("bad genesis: {e:?}")));
    // v0.10 test chains only: the height from which memos must be hybrid (post-quantum).
    // Mainnet and the public testnet refuse this; their heights are fixed in the code.
    if let Ok(v) = std::env::var("LATENS_HYBRID_MEMO_HEIGHT") {
        let h: u64 = v.trim().parse().unwrap_or_else(|_| die("LATENS_HYBRID_MEMO_HEIGHT must be a block height"));
        chain.set_hybrid_memo_height(h).unwrap_or_else(|e| die(e));
        eprintln!("[chain] test chain: hybrid (post-quantum) memos from block {h}");
    }
    chain
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    keystore::init_from_stdin_if_requested(&args);
    match args.first().map(String::as_str) {
        None | Some("demo") => demo(),
        Some("dev-init") => dev_init(&args[1..]),
        Some("keygen") => keygen(&args[1..]),
        Some("wallet-encrypt") => wallet_encrypt(&args[1..]),
        Some("export-snapshot") => export_snapshot(&args[1..]),
        Some("wallet-new") => phrase::cli_new(&args[1..]).unwrap_or_else(|e| die(e)),
        Some("wallet-restore") => phrase::cli_restore(&args[1..]).unwrap_or_else(|e| die(e)),
        Some("voucher") => voucher_cli(&args[1..]),
        Some("address") => {
            network_for_addresses(&args);
            let k = genesis::load_wallet_keys(Path::new(&need(&args, "--key"))).unwrap_or_else(|e| die(e));
            // Short (128 hex) by default, as before: claims and older wallets use it.
            // `--long` prints the v0.10 quantum-safe address (fingerprint on stderr);
            // `--all` prints "short ..", "long .." and "fingerprint .." lines (for the app).
            let a = k.address();
            if args.iter().any(|x| x == "--all") {
                println!("short {}\nlong {}\nfingerprint {}", a.to_hex(), a.to_text(), a.fingerprint());
            } else if args.iter().any(|x| x == "--long") {
                println!("{}", a.to_text());
                eprintln!("fingerprint {}", a.fingerprint());
            } else if args.iter().any(|x| x == "--checked") {
                println!("{}", a.to_checked());
            } else {
                println!("{}", a.to_hex());
                eprintln!(
                    "note: this is the SHORT address (no typo check, payments to it are not quantum-safe). \
                     For people paying you, give the long one: latens address --key ... --long"
                );
            }
        }
        Some("node") => run_node(&args[1..]),
        Some("wallet") => run_wallet(&args[1..]),
        Some("update") => run_update(&args[1..]),
        Some("version" | "--version" | "update-keys") => println!("latens {}\n{}", env!("CARGO_PKG_VERSION"), update::describe_keys()),
        Some("supply") => run_supply(&args[1..]),
        Some("invoice") => invoice_cli(&args[1..]),
        Some("view-key") => {
            let k = genesis::load_wallet_keys(Path::new(&need(&args, "--key"))).unwrap_or_else(|e| die(e));
            eprintln!(
                "This viewing key lets whoever holds it SEE every payment this wallet has received (amounts and\n\
                 references). It cannot spend, and it cannot be taken back once shared. Share it only with someone\n\
                 you trust to see your incoming payments."
            );
            println!("{}", k.view_key().to_text());
        }
        Some("watch") => run_watch(&args[1..]),
        Some("quickstart") => quickstart::run(&args[1..]),
        Some("genesis-check") => genesis_check(&args[1..]),
        Some("ask") => ask_cli(&args[1..]),
        _ => usage(),
    }
}

fn genesis_check(args: &[String]) {
    let ps = proof_system();
    let chain = load_chain(Path::new(&need(args, "--genesis")), &ps);
    let s = chain.spec();
    println!(
        "chain_id {} | genesis id {} | genesis_time {} | slot {}s | {} validator(s)",
        s.chain_id,
        hex::encode(s.id()),
        s.genesis_time,
        s.slot_secs,
        s.validators.len()
    );
    println!("circuit fingerprint {}", hex::encode(ps.fingerprint()));
    println!(
        "early claims: issuer key {} | up to {} claims x {} LTNS (pool {} LTNS), unlocked weekly over {} days",
        hex::encode(s.voucher_key.as_bytes()),
        CLAIM_MAX,
        fmt_ltns(CLAIM_GRAINS),
        fmt_ltns(CLAIM_POOL_GRAINS),
        CLAIM_DAYS
    );
    print_supply(&chain);
}

/// Issuer tool: signs a one-time claim voucher for one wallet address.
fn voucher_cli(args: &[String]) {
    use ed25519_dalek::Signer;
    let sk = genesis::load_validator_key(Path::new(&need(args, "--key"))).unwrap_or_else(|e| die(e));
    let spec = GenesisFile::load(Path::new(&need(args, "--genesis"))).and_then(|g| g.to_spec()).unwrap_or_else(|e| die(e));
    wallet::set_network(&spec.chain_id);
    if sk.verifying_key() != spec.voucher_key {
        die("--key is not the voucher key in this genesis file");
    }
    let owner = Address::parse(&need(args, "--owner")).unwrap_or_else(|e| die(format!("bad --owner address: {e}"))).0;
    let owner_bytes = zk::fr_to_bytes(&owner.owner);
    let mut id = [0u8; 32];
    getrandom::getrandom(&mut id).expect("os randomness");
    let sig = sk.sign(&claim_voucher_hash(&spec.id(), &owner_bytes, &id));
    println!("{}:{}", hex::encode(id), hex::encode(sig.to_bytes()));
}

fn ask_cli(args: &[String]) {
    match ai::Ai::from_env().ask(&args.join(" ")) {
        Ok(t) => println!("{t}"),
        Err(e) => die(e),
    }
}

// ------------------------------------------------------------
// Keys and dev network
// ------------------------------------------------------------
fn new_wallet_file(path: &Path) -> Address {
    let k = Keys::generate(&mut net::os_rng());
    genesis::write_secret_file(path, &k.to_bytes()).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
    k.address()
}

fn new_validator_file(path: &Path) -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("os randomness");
    genesis::write_secret_file(path, &seed).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
    SigningKey::from_bytes(&seed)
}

/// `latens wallet-encrypt --key FILE`: protect a plain wallet key file with a passphrase (asked twice).
fn wallet_encrypt(args: &[String]) {
    let key = PathBuf::from(need(args, "--key"));
    let text = std::fs::read_to_string(&key).unwrap_or_else(|e| die(format!("{}: {e}", key.display())));
    if args.iter().any(|a| a == "--remove-plain-backup") {
        if !keystore::is_encrypted(&text) {
            die("this wallet file has no passphrase yet: run wallet-encrypt without --remove-plain-backup first");
        }
        let pass = keystore::passphrase_for(&key, &text).unwrap_or_else(|e| die(e));
        if keystore::plain_leftover(&key).is_none() {
            println!("No {} here. Nothing to do.", keystore::plain_backup_path(&key).display());
            return;
        }
        if !keystore::offer_leftover_removal(&key, &pass, quickstart::ask) {
            std::process::exit(1);
        }
        return;
    }
    if keystore::is_encrypted(&text) {
        die("this wallet file already has a passphrase");
    }
    let pass = keystore::prompt_new_passphrase().unwrap_or_else(|e| die(e));
    match keystore::protect_file(&key, &pass) {
        Ok(()) => println!(
            "\nDone. {} now needs your passphrase to open, and no unprotected copy was kept.\n{}\nTest your passphrase now (for example `latens address --key {}`), and write it down offline.",
            key.display(),
            keystore::ERASE_NOTE,
            key.display()
        ),
        Err(e) => die(e),
    }
}

fn keygen(args: &[String]) {
    let out = PathBuf::from(need(args, "--out"));
    match args.first().map(String::as_str) {
        Some("wallet") => println!("address {}", new_wallet_file(&out).to_hex()),
        Some("validator") => println!("public_key {}", hex::encode(new_validator_file(&out).verifying_key().as_bytes())),
        Some("voucher") => println!("voucher_public_key {}", hex::encode(new_validator_file(&out).verifying_key().as_bytes())),
        _ => usage(),
    }
}

fn dev_init(args: &[String]) {
    let dir = PathBuf::from(need(args, "--dir"));
    let n: usize = flag(args, "--validators").and_then(|s| s.parse().ok()).unwrap_or(3);
    let slot_secs: u64 = flag(args, "--slot-secs").and_then(|s| s.parse().ok()).unwrap_or(30);
    // Default stays the local devnet; the public v0.10 testnet uses --chain-id latens-testnet-pq-1.
    let chain_id = flag(args, "--chain-id").unwrap_or_else(|| "latens-devnet".to_string());
    if chain_id == crate::chain::MAINNET_CHAIN_ID || chain_id.is_empty() || chain_id.len() > 64 {
        die("--chain-id must be a test chain name (not mainnet's)");
    }
    if n == 0 || n > 100 || slot_secs == 0 {
        usage();
    }
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(e));
    if dir.join("genesis.json").exists() {
        die("genesis.json already exists; refusing to overwrite");
    }
    let validators = (0..n)
        .map(|i| {
            let sk = new_validator_file(&dir.join(format!("validator-{i}.key")));
            let reward = new_wallet_file(&dir.join(format!("validator-{i}.wallet")));
            ValidatorEntry { public_key: hex::encode(sk.verifying_key().as_bytes()), reward_address: reward.to_hex() }
        })
        .collect();
    let treasury = new_wallet_file(&dir.join("treasury.wallet"));
    let founder = new_wallet_file(&dir.join("founder.wallet"));
    let alice = new_wallet_file(&dir.join("alice.wallet"));
    let bob = new_wallet_file(&dir.join("bob.wallet"));
    let voucher = new_validator_file(&dir.join("voucher.key"));
    let g = GenesisFile {
        chain_id: chain_id.clone(),
        genesis_time: net::now_secs(),
        slot_secs,
        validators,
        treasury_address: treasury.to_hex(),
        founder_address: founder.to_hex(),
        voucher_public_key: hex::encode(voucher.verifying_key().as_bytes()),
        allocations: vec![
            AllocationEntry { address: treasury.to_hex(), amount_ltns: "940000".into() },
            AllocationEntry { address: alice.to_hex(), amount_ltns: "6000".into() },
            AllocationEntry { address: bob.to_hex(), amount_ltns: "4000".into() },
        ],
    };
    g.save(&dir.join("genesis.json")).unwrap_or_else(|e| die(e));
    let ps = proof_system();
    println!("[dev-init] Halo2 circuit fingerprint {} (publish it with genesis.json)", hex::encode(ps.fingerprint()));
    g.to_spec().and_then(|s| {
        Blockchain::new(ps.clone(), s)
            .map(|_| ())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e:?}")))
    })
    .unwrap_or_else(|e| die(e));
    println!("[dev-init] wrote {} (genesis.json, *.key, *.wallet; voucher.key is the claim issuer key)", dir.display());
}

// ------------------------------------------------------------
// Node
// ------------------------------------------------------------
fn run_node(args: &[String]) {
    let ps = proof_system();
    let mut chain = load_chain(Path::new(&need(args, "--genesis")), &ps);
    apply_checkpoints(args, &mut chain);
    // Persistence (v0.9.7): --data-dir DIR keeps the chain in DIR/blocks.log, an append-only
    // log (see blocklog.rs). It is never trusted: every block is fully re-validated on load.
    // A v0.9.6 DIR/chain.bin is migrated on first start and then left alone (rollback copy).
    let persist: Option<(blocklog::BlockLog, Vec<Hash>)> = flag(args, "--data-dir").map(|d| {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| die(e));
        let dir = PathBuf::from(d);
        let log_path = dir.join("blocks.log");
        let (mut log, records) = blocklog::BlockLog::open(&log_path)
            .unwrap_or_else(|e| die(format!("can't open {}: {e}", log_path.display())));
        let (saved, from): (Vec<Block>, String) = if records.is_empty() {
            let old = dir.join("chain.bin");
            (read_bincode(&old).unwrap_or_default(), old.display().to_string())
        } else {
            let mut v = Vec::with_capacity(records.len());
            for r in &records {
                match decode_block(r) {
                    Some(b) => v.push(b),
                    None => break,
                }
            }
            (v, log_path.display().to_string())
        };
        let migrating = records.is_empty() && !saved.is_empty();
        let mut hashes: Vec<Hash> = Vec::with_capacity(saved.len());
        // These blocks were fully checked when they were first accepted. Replay them without the
        // "not too far in the future" rule, so a clock that is behind after a restart can't make
        // the node delete valid blocks from its own log (every other check still runs).
        for b in &saved {
            if chain.apply_block(b, u64::MAX).is_err() {
                eprintln!("[node] saved chain diverged at height {}; ignoring the rest", b.header.block_number);
                break;
            }
            hashes.push(b.header.block_hash());
        }
        println!("[node] restored {} block(s) from {from}", hashes.len());
        if migrating {
            let enc: Vec<Vec<u8>> = saved[..hashes.len()].iter().map(encode_block).collect();
            log.append_batch(&enc).unwrap_or_else(|e| die(format!("can't write {}: {e}", log_path.display())));
            println!("[node] moved {} block(s) into {} (chain.bin kept as a v0.9.6 rollback copy)", hashes.len(), log_path.display());
        } else if log.len() > hashes.len() {
            // drop records that no longer validate, so the log matches the chain we hold
            log.truncate(hashes.len()).unwrap_or_else(|e| die(format!("can't write {}: {e}", log_path.display())));
        }
        (log, hashes)
    });
    let signer = flag(args, "--validator-key").map(|p| genesis::load_validator_key(Path::new(&p)).unwrap_or_else(|e| die(e)));
    if let Some(s) = &signer {
        if !chain.spec().validators.iter().any(|v| v.key == s.verifying_key()) {
            die("--validator-key is not in the genesis validator set");
        }
    }
    let clearnet_cfg = clearnet_args(args, true);
    if signer.is_some() && clearnet_cfg.as_ref().is_some_and(|c| c.listen.is_some()) {
        die("--listen-clearnet is refused on a validator: it would publish the validator's IP next to \
             the blocks it produces. Run a separate non-validator node as the public sync server.");
    }
    if signer.is_some() && clearnet_cfg.is_some() {
        eprintln!("warning: hybrid mode on a validator: outbound clearnet sync shows clearnet peers this IP runs Latens");
    }
    let cfg = net::NodeConfig {
        updates_dir: flag(args, "--data-dir").map(|d| update::dir_in(Path::new(&d))),
        transport: transport_args(args),
        listen: flag(args, "--listen")
            .unwrap_or_else(|| "127.0.0.1:9735".into())
            .parse()
            .unwrap_or_else(|_| usage()),
        listen_yggdrasil: flag(args, "--listen-yggdrasil").map(|s| s.parse().unwrap_or_else(|_| usage())),
        bootstrap: flags(args, "--bootstrap"),
        max_inbound: 256,
        offline_after: flag(args, "--offline-after")
            .and_then(|s| s.parse().ok())
            .unwrap_or(relay::DEFAULT_OFFLINE_AFTER_SECS),
        ble_fallback: ble_fallback_arg(args),
        lan_relay: lan_relay_arg(args),
        clearnet: clearnet_cfg,
        signed_slot_file: flag(args, "--data-dir").map(|d| PathBuf::from(d).join("signed_slot")),
    };
    if signer.is_some() && cfg.signed_slot_file.is_none() {
        eprintln!("warning: validator without --data-dir: slashing protection is in memory only; a restart \
                   inside the same slot could double-sign and get this validator jailed");
    }
    println!(
        "[node] chain {} | genesis {}… | {} validators | slot {}s | bluetooth fallback {}",
        chain.spec().chain_id,
        short(&chain.spec().id()),
        chain.spec().validators.len(),
        chain.spec().slot_secs,
        if cfg.ble_fallback && cfg!(feature = "bluetooth") { "on" } else { "off" }
    );
    if chain.spec().slot_secs < net::MIN_ONION_SLOT_SECS && chain.spec().validators.len() > 1 {
        eprintln!(
            "[node] warning: slot time {}s is shorter than typical onion block propagation (10-20 s over Tor). \
             Validators will often build on stale tips and fork; the tie-break merges them, but use \
             --slot-secs {} or more for Tor/I2P networks.",
            chain.spec().slot_secs,
            net::MIN_ONION_SLOT_SECS
        );
    }
    if !chain.checkpoints().is_empty() {
        println!("[node] {} checkpoint(s) pinned; highest at height {}", chain.checkpoints().len(), chain.checkpoints().keys().last().unwrap());
    }
    let node = net::Node::new(cfg, chain, signer);
    let rt = runtime();
    if let Some((log, hashes)) = persist {
        rt.spawn(node.clone().persist_loop(log, hashes));
    }
    if let Err(e) = rt.block_on(node.run()) {
        die(format!("node stopped: {e}"));
    }
}

// ------------------------------------------------------------
/// What became of a payment in the outbox, as far as our copy of the chain shows.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SentTx {
    Waiting,
    /// Mined, or can never be mined: nothing left to do.
    Finished,
    /// Made in the old memo format but not mined before the quantum-safe switch, so it never can be. Its
    /// coins are spendable again (they were never spent on the chain).
    CancelledAtSwitch,
}

pub(crate) fn sent_tx_fate(state: &chain::ChainState, tx: &ZKTransaction, online: bool) -> SentTx {
    // First of all: is it mined? The outbox keeps a payment after it arrived, and after the switch every older
    // payment has the wrong memo length too. Calling one of those "cancelled" would make people pay twice.
    if tx.nullifiers.iter().any(|n| state.is_spent(n)) {
        return SentTx::Finished;
    }
    match state.validate_tx_cheap(tx) {
        Ok(()) => SentTx::Waiting,
        Err(TxError::UnknownAnchor) if !online => SentTx::Waiting, // the anchor is expired only once we're synced
        Err(TxError::BadMemoLength) => SentTx::CancelledAtSwitch,
        Err(_) => SentTx::Finished,
    }
}

// Light wallet over the multi-transport, with a verified local chain cache and an outbox
// ------------------------------------------------------------
/// One block as stored in blocks.log (same bincode options as chain.bin).
pub(crate) fn encode_block(b: &Block) -> Vec<u8> {
    use bincode::Options;
    bincode::DefaultOptions::new().serialize(b).expect("a block always encodes")
}

fn decode_block(bytes: &[u8]) -> Option<Block> {
    use bincode::Options;
    bincode::DefaultOptions::new().with_limit(blocklog::MAX_RECORD as u64).deserialize(bytes).ok()
}

/// v0.9.9: loads the local chain cache into `chain`, re-validating every block. A wallet with no cache yet
/// starts from the snapshot shipped with the release (network/chain-snapshot.bin next to genesis.json), so
/// it only downloads the blocks made after the release. The snapshot is checked exactly like the cache:
/// a wrong or damaged file only costs time, never safety. Prints how long the check took.
fn restore_cached_chain(chain: &mut Blockchain, cache: &Path, genesis: &Path, label: &str) -> usize {
    let mut blocks: Vec<Block> = read_bincode(cache).unwrap_or_default();
    let mut from = "cache";
    if blocks.is_empty() {
        let snap = genesis.with_file_name("chain-snapshot.bin");
        if let Some(b) = read_bincode::<Vec<Block>>(&snap).filter(|b| !b.is_empty()) {
            println!("[{label}] first start: checking the {} blocks shipped with this release, then downloading only newer ones", b.len());
            blocks = b;
            from = "release snapshot";
        }
    }
    let t0 = std::time::Instant::now();
    let mut n = 0usize;
    for b in &blocks {
        if chain.apply_block(b, net::now_secs()).is_err() {
            eprintln!("[{label}] {from} diverged at height {}; ignoring the rest", b.header.block_number);
            break;
        }
        n += 1;
    }
    if n > 0 {
        eprintln!("[{label}] checked {n} block(s) from the {from} in {:.1} s", t0.elapsed().as_secs_f64());
    }
    n
}

/// `latens export-snapshot --genesis G --cache FILE --out FILE`: writes a release snapshot from a synced
/// wallet cache: every block re-validated, and only FINAL blocks (no reorg can change them).
fn export_snapshot(args: &[String]) {
    let genesis = PathBuf::from(need(args, "--genesis"));
    let out = PathBuf::from(need(args, "--out"));
    let ps = proof_system();
    let mut chain = load_chain(&genesis, &ps);
    let n = restore_cached_chain(&mut chain, Path::new(&need(args, "--cache")), &genesis, "snapshot");
    if n == 0 {
        die("the cache holds no valid blocks");
    }
    let fin = chain.finalized_height() as usize;
    let blocks = chain.blocks[1..=fin].to_vec();
    write_bincode(&out, &blocks);
    let back: Vec<Block> = read_bincode(&out).unwrap_or_default();
    if back.len() != blocks.len() {
        die("could not write the snapshot");
    }
    println!("wrote {} final block(s) (height 1 to {fin}, tip hash {}) to {}", blocks.len(), hex::encode(chain.hash_at(fin as u64).unwrap_or_default()), out.display());
}

fn read_bincode<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    use bincode::Options;
    let bytes = std::fs::read(path).ok()?;
    bincode::DefaultOptions::new().with_limit(1 << 34).deserialize(&bytes).ok()
}

fn write_bincode<T: serde::Serialize>(path: &Path, v: &T) {
    use bincode::Options;
    if let Ok(b) = bincode::DefaultOptions::new().serialize(v) {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(tmp, path);
        }
    }
}

/// `latens update check|download --dir D --genesis G <transport flags> --peer ...`: used by the
/// wallet app (see update.rs). Has no access to the wallet key.
fn run_update(args: &[String]) {
    let genesis_file = PathBuf::from(need(args, "--genesis"));
    let dir = PathBuf::from(need(args, "--dir"));
    let id = GenesisFile::load(&genesis_file).and_then(|g| g.to_spec()).map(|s| hex::encode(s.id())).unwrap_or_else(|e| die(e));
    let (keys, own) = (update::release_keys(), env!("CARGO_PKG_VERSION"));
    let transport = net::Transport::new(wallet_transport_args(args));
    let peers = accepted_peers(&transport, flags(args, "--peer"));
    let rt = runtime();
    match args.first().map(String::as_str) {
        Some("check") => match rt.block_on(update::check(&transport, &peers, &dir, &id, own, &keys)) {
            Ok(Some(m)) => println!("[update] offered {}", m.version),
            Ok(None) => println!("[update] none"),
            Err(e) => die(e),
        },
        Some("download") => {
            let m = update::saved_offer(&dir, &id, own, &keys).unwrap_or_else(|| die("there is no update to download"));
            rt.block_on(update::download(&transport, &peers, &dir, &managed_tor::exe_dir(), &m, &genesis_file)).unwrap_or_else(|e| die(e));
            println!("[update] ready {}", m.version);
        }
        _ => usage(),
    }
}

/// The actions of `latens wallet`, and its options that take no value.
const WALLET_ACTIONS: [&str; 7] = ["balance", "send", "claim", "received", "receipt", "verify-receipt", "move-all"];
const WALLET_SWITCHES: [&str; 4] = ["--clearnet-allow-private", "--json", "--last", "--passphrase-stdin"];

/// What `latens wallet` was asked to do: the one word that is not an option or an option's value.
/// The value after an option is never read as an action, whatever it says. Err = nothing may be done.
fn wallet_action(args: &[String]) -> Result<&str, String> {
    let mut found = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.starts_with("--") {
            if !WALLET_SWITCHES.contains(&a.as_str()) && it.next().is_none() {
                return Err(format!("{a} needs a value"));
            }
        } else if !WALLET_ACTIONS.contains(&a.as_str()) {
            return Err(format!("unexpected word {a:?}"));
        } else if found.replace(a.as_str()).is_some() {
            return Err("more than one action given".into());
        }
    }
    found.ok_or_else(|| "no action given".into())
}

fn run_wallet(args: &[String]) {
    let action = wallet_action(args).unwrap_or_else(|e| die(format!("{e}; nothing was done (run `latens help`)")));
    invoice_flag(args); // a bad payment ID stops here, before anything else happens
    let key_path = PathBuf::from(need(args, "--key"));
    let keys = genesis::load_wallet_keys(&key_path).unwrap_or_else(|e| die(e));
    let ps = proof_system();
    let mut chain = load_chain(Path::new(&need(args, "--genesis")), &ps);
    apply_checkpoints(args, &mut chain);
    let clearnet_sync = clearnet_args(args, false).map(|c| clearnet::ClearnetSync::new(c.peers));
    let cache = flag(args, "--cache").map(PathBuf::from).unwrap_or_else(|| key_path.with_extension("chain"));
    let outbox_path = key_path.with_extension("outbox");
    let transport = net::Transport::new(wallet_transport_args(args));
    let peers = accepted_peers(&transport, flags(args, "--peer"));
    let ble = ble_fallback_arg(args);
    let lan = lan_relay_arg(args);

    // 1. Re-verify the cached chain (never trust the cache file blindly).
    restore_cached_chain(&mut chain, &cache, Path::new(&need(args, "--genesis")), "wallet");
    let rt = runtime();

    // 2. Catch up (I2P -> Yggdrasil -> Tor); every block is fully validated.
    let mut online = if peers.is_empty() {
        false
    } else {
        match rt.block_on(net::sync_chain_hybrid(&transport, &peers, clearnet_sync.as_ref(), &mut chain)) {
            Ok(n) => {
                let via = clearnet_sync.as_ref().map_or(0, |c| c.total_blocks());
                if via > 0 {
                    println!("[wallet] synced {n} new block(s), {via} of them over clearnet (overlay-vouched) ({})", tier_summary(&transport));
                } else {
                    println!("[wallet] synced {n} new block(s) ({})", tier_summary(&transport));
                }
                true
            }
            Err(e) => {
                eprintln!("[wallet] network unreachable ({e})");
                false
            }
        }
    };
    write_bincode(&cache, &chain.blocks[1..].to_vec());

    // 3. Outbox: txs we sent that aren't mined yet.
    let mut outbox: Vec<ZKTransaction> = read_bincode(&outbox_path).unwrap_or_default();
    let mut cancelled_at_switch = 0usize;
    outbox.retain(|tx| {
        let fate = sent_tx_fate(&chain.state, tx, online);
        cancelled_at_switch += (fate == SentTx::CancelledAtSwitch) as usize;
        fate == SentTx::Waiting
    });
    if cancelled_at_switch > 0 {
        eprintln!(
            "[wallet] {cancelled_at_switch} {}. \
             The coins are back in your balance. Please send again.",
            wallet::CANCELLED_AT_SWITCH
        );
    }
    if online {
        for tx in &outbox {
            let _ = rt.block_on(net::submit_tx(&transport, &peers, tx));
        }
    }

    let my_owner = zk::fr_to_bytes(&keys.address().owner);
    let (my_view, my_nk) = (keys.view_key(), keys.nk);
    let mut w = Wallet::new(keys);
    w.sync(&chain);
    let pending: HashSet<Hash> = outbox.iter().flat_map(|t| t.nullifiers).collect();
    w.set_pending(pending);
    let mode = if online { "online" } else { "OFFLINE (cached chain)" };
    println!(
        "[wallet] {mode} | height {} | balance {} LTNS | pending sends {}",
        chain.tip().header.block_number,
        fmt_ltns(w.balance() as u64),
        outbox.len()
    );
    // v0.10: say when quantum-safe (hybrid) payments start, once a height is scheduled.
    let hybrid_from = chain.hybrid_memo_height();
    if hybrid_from != u64::MAX {
        let next = chain.tip().header.block_number + 1;
        if next >= hybrid_from {
            println!("[wallet] quantum-safe payments: on (since block {hybrid_from})");
        } else {
            println!("[wallet] quantum-safe payments: start at block {hybrid_from} ({} blocks from now)", hybrid_from - next);
        }
    }

    if matches!(action, "received" | "receipt" | "verify-receipt") {
        match action {
            "received" => {
                let list = payments_for(&chain, &my_view, Some(my_nk), invoice_flag(args));
                show_received(&chain, &list, args.iter().any(|a| a == "--json"));
            }
            "receipt" => {
                let list = payments_for(&chain, &my_view, Some(my_nk), None);
                let sent = receipt::read_sent(&key_path.with_extension("sent"), &receipt::sent_key(&my_nk));
                make_receipts(&chain, &list, &sent, args);
            }
            _ => check_receipt(&chain, args),
        }
        return;
    }

    if action == "claim" {
        let code = need(args, "--voucher");
        let (id_hex, sig_hex) = code.split_once(':').unwrap_or_else(|| die("bad --voucher (expected ID:SIGNATURE)"));
        let voucher_id: Hash = hex::decode(id_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| die("bad voucher id"));
        let signature = hex::decode(sig_hex).unwrap_or_else(|_| die("bad voucher signature"));
        let claim = Claim { owner: my_owner, voucher_id, signature };
        if let Err(e) = chain.verify_claim(&claim) {
            die(format!("this voucher cannot be redeemed by this wallet: {e:?}"));
        }
        if !online {
            die("no reachable peer: connect to a node to submit the claim");
        }
        match rt.block_on(net::submit_claim(&transport, &peers, &claim)) {
            Ok(()) => println!(
                "[wallet] claim submitted: {} LTNS unlock over {} days once it is in a block (run `balance` later)",
                fmt_ltns(CLAIM_GRAINS),
                CLAIM_DAYS
            ),
            Err(e) => die(format!("could not submit the claim: {e}")),
        }
        return;
    }

    if action == "send" {
        let (to, amount, payment_id) = send_target(args);
        if to.kem_pk.is_none() {
            // Short addresses have no checksum (a one-character typo is usually another valid
            // address, and those coins are lost) and get no quantum-safe protection.
            eprintln!(
                "[wallet] WARNING: paying a SHORT address. It has no typo check: make sure every character is right \
                 (better: ask for their long (ltnsq...) address and compare its fingerprint). Payments to it are not quantum-safe."
            );
        }
        let fee = parse_ltns(&need(args, "--fee")).unwrap_or_else(|| die("bad --fee"));
        if fee < net::MIN_RELAY_FEE {
            die(format!("fee below relay minimum {}", fmt_ltns(net::MIN_RELAY_FEE)));
        }
        let (tx, out_notes) = w
            .send_with_id(&ps, &chain.state.tree, &to, amount, fee, &payment_id, &mut net::os_rng())
            .unwrap_or_else(|e| die(format!("{e:?}")));
        // Keep what is needed to prove this payment later (the amount and the blind we chose).
        let rec = receipt::SentRecord { tx_id: tx.id(), value: amount, owner: to.owner, blind: out_notes[0].blind, payment_id };
        if let Err(e) = receipt::append_sent(&key_path.with_extension("sent"), &rec, &receipt::sent_key(&my_nk)) {
            eprintln!("[wallet] warning: could not save the receipt record ({e}); you can still send, but not prove this payment later");
        }
        outbox.push(tx.clone());
        write_bincode(&outbox_path, &outbox);
        if online && rt.block_on(net::submit_tx(&transport, &peers, &tx)).is_ok() {
            println!(
                "[wallet] submitted into the Dandelion stem ({}); pending until mined",
                tier_summary(&transport)
            );
            return;
        }
        online = false; // every tier failed for this submit: treat as offline
        println!("[wallet] offline: tx saved to the outbox and will be submitted next time you're online");
    }

    if action == "move-all" {
        // v0.9.8: move every coin to another wallet (e.g. a new recovery-phrase wallet), one tx per 2 notes.
        let to = to_address(&need(args, "--to"));
        if to.same_wallet(&w.address()) {
            die("--to is this same wallet; nothing was sent");
        }
        let fee = flag(args, "--fee").map_or(net::MIN_RELAY_FEE, |f| parse_ltns(&f).unwrap_or_else(|| die("bad --fee")));
        if fee < net::MIN_RELAY_FEE {
            die(format!("fee below relay minimum {}", fmt_ltns(net::MIN_RELAY_FEE)));
        }
        if !online {
            die("move-all needs the network (it sends several transactions at once); nothing was sent");
        }
        if !outbox.is_empty() {
            die("this wallet still has unconfirmed sends; wait until they are mined (balance shows pending sends 0), then run move-all again");
        }
        let txs = w.move_all(&ps, &chain.state.tree, &to, fee, &mut net::os_rng()).unwrap_or_else(|e| die(format!("nothing to move ({e:?})")));
        let moved: u64 = txs.iter().map(|t| t.1).sum();
        println!("[wallet] moving {} LTNS in {} transaction(s), fee {} each", fmt_ltns(moved), txs.len(), fmt_ltns(fee));
        for (tx, amount, note) in &txs {
            let rec = receipt::SentRecord { tx_id: tx.id(), value: *amount, owner: to.owner, blind: note.blind, payment_id: wallet::NO_PAYMENT_ID };
            let _ = receipt::append_sent(&key_path.with_extension("sent"), &rec, &receipt::sent_key(&my_nk));
            outbox.push(tx.clone());
        }
        write_bincode(&outbox_path, &outbox);
        let sent = txs.iter().filter(|(tx, _, _)| rt.block_on(net::submit_tx(&transport, &peers, tx)).is_ok()).count();
        println!(
            "[wallet] submitted {sent} of {} ({}); pending until mined. Any not submitted are in the outbox and are resent next time you run this wallet.",
            txs.len(),
            tier_summary(&transport)
        );
        println!("[wallet] keep this old wallet file until the new wallet shows the coins. Free-claim tranches that unlock later still arrive here: run move-all again after they do.");
        return;
    }

    // Tier 4/5: while offline, queue every unmined outbox tx into a RelayStore and push it
    // to nearby devices (Bluetooth, and the LAN if --lan-relay on). Runs on every offline
    // wallet invocation, so pending sends keep being re-offered until one gets through.
    if !online && !outbox.is_empty() && ((ble && cfg!(feature = "bluetooth")) || lan) {
        let mut store = relay::RelayStore::new();
        for tx in &outbox {
            let _ = store.insert(tx.clone(), 0, net::now_secs());
        }
        // for_broadcast() bumps hops by one; the wallet is the origin, so send hop 0.
        let items: Vec<(ZKTransaction, u8)> = store.for_broadcast().into_iter().map(|(t, _)| (t, 0)).collect();
        if ble && cfg!(feature = "bluetooth") {
            relay_offline(&rt, &items);
        }
        if lan {
            match rt.block_on(lan::push_txs(&items)) {
                Ok(n) => println!("[wallet] OFFLINE: multicast {n} pending tx(s) on the local network (NOT confirmed)"),
                Err(e) => println!("[wallet] OFFLINE: LAN relay failed ({e}); tx(s) kept in the outbox"),
            }
        }
    }
}

// ------------------------------------------------------------
// Invoices, viewing keys and receipts (see receipt.rs)
// ------------------------------------------------------------

/// `--invoice ID` (a payment ID: 1-16 letters, digits, `.` `_` `-`, or 32 hex characters).
fn invoice_flag(args: &[String]) -> Option<wallet::PaymentId> {
    flag(args, "--invoice").map(|s| {
        wallet::parse_payment_id(&s).unwrap_or_else(|| die("bad --invoice (use 1-16 letters, digits . _ - or 32 hex characters)"))
    })
}

/// A `--to` address, in either form.
fn to_address(s: &str) -> Address {
    Address::parse(s).unwrap_or_else(|e| die(format!("bad --to address: {e}"))).0
}

/// Who to pay, how much, and the payment ID: `--pay latens:ADDRESS?amount=..&id=..`, or
/// `--to ADDRESS --amount X`, plus an optional `--invoice ID`.
fn send_target(args: &[String]) -> (Address, u64, wallet::PaymentId) {
    let req = flag(args, "--pay")
        .map(|p| receipt::parse_request(&p).unwrap_or_else(|| die("bad --pay (expected latens:ADDRESS?amount=5&id=trade-5)")));
    let to = match &req {
        Some(r) => {
            if flag(args, "--to").is_some() {
                die("use either --pay or --to, not both");
            }
            r.to
        }
        None => to_address(&need(args, "--to")),
    };
    let amount = match (req.as_ref().and_then(|r| r.amount), flag(args, "--amount")) {
        (Some(a), None) => a,
        (Some(_), Some(_)) => die("the payment request already has an amount: remove --amount"),
        (None, Some(s)) => parse_ltns(&s).unwrap_or_else(|| die("bad --amount")),
        (None, None) => die("missing --amount"),
    };
    let id = match (req.as_ref().and_then(|r| r.id), invoice_flag(args)) {
        (Some(a), Some(b)) if a != b => die("--invoice differs from the id in the payment request"),
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => wallet::NO_PAYMENT_ID,
    };
    (to, amount, id)
}

/// `address` and `invoice` need no chain, but a long address belongs to one network: the one of --genesis, else of
/// the network file next to this program (network/genesis.json, or genesis.json as the testnet bots keep it), else
/// mainnet.
fn network_for_addresses(args: &[String]) {
    let beside = || {
        let exe = std::env::current_exe().ok()?;
        [exe.with_file_name("network").join("genesis.json"), exe.with_file_name("genesis.json")].into_iter().find(|p| p.is_file())
    };
    if let Some(g) = flag(args, "--genesis").map(PathBuf::from).or_else(beside) {
        wallet::set_network(&GenesisFile::load(&g).unwrap_or_else(|e| die(e)).chain_id);
    }
}

fn invoice_cli(args: &[String]) {
    network_for_addresses(args);
    let to = match flag(args, "--to") {
        Some(a) => to_address(&a),
        None => genesis::load_wallet_keys(Path::new(&need(args, "--key"))).unwrap_or_else(|e| die(e)).address(),
    };
    let amount = flag(args, "--amount").map(|a| parse_ltns(&a).filter(|g| *g > 0).unwrap_or_else(|| die("bad --amount")));
    let id = flag(args, "--id").map(|s| {
        if s == "auto" {
            use rand::RngCore;
            let mut b = [0u8; 4];
            net::os_rng().fill_bytes(&mut b);
            wallet::parse_payment_id(&format!("inv-{}", hex::encode(b))).expect("valid generated id")
        } else {
            wallet::parse_payment_id(&s).unwrap_or_else(|| die("bad --id (use 1-16 letters, digits . _ - or 32 hex characters, or auto)"))
        }
    });
    println!("{}", receipt::format_request(&to, amount, id.as_ref()));
}

/// Loads the cached chain (re-verified), then catches up over the overlay. For the read-only
/// commands (`watch`): like the first steps of `latens wallet`.
fn load_synced_chain(args: &[String], cache: &Path) -> Blockchain {
    let ps = proof_system();
    let mut chain = load_chain(Path::new(&need(args, "--genesis")), &ps);
    apply_checkpoints(args, &mut chain);
    let clearnet_sync = clearnet_args(args, false).map(|c| clearnet::ClearnetSync::new(c.peers));
    let transport = net::Transport::new(wallet_transport_args(args));
    let peers = accepted_peers(&transport, flags(args, "--peer"));
    restore_cached_chain(&mut chain, cache, Path::new(&need(args, "--genesis")), "watch");
    if peers.is_empty() {
        eprintln!("[watch] no --peer given: using the cached chain only");
    } else {
        let rt = runtime();
        match rt.block_on(net::sync_chain_hybrid(&transport, &peers, clearnet_sync.as_ref(), &mut chain)) {
            Ok(n) => eprintln!("[watch] synced {n} new block(s) ({})", tier_summary(&transport)),
            Err(e) => eprintln!("[watch] network unreachable ({e}); using the cached chain"),
        }
    }
    write_bincode(cache, &chain.blocks[1..].to_vec());
    chain
}

/// Watch-only: `latens watch --view-key KEY_OR_FILE --genesis G ... received|receipt|verify-receipt`.
fn run_watch(args: &[String]) {
    let action = wallet_action(args).unwrap_or_else(|e| die(e));
    if !matches!(action, "received" | "receipt" | "verify-receipt") {
        die(format!("a viewing key can't {action}"));
    }
    let cache = flag(args, "--cache").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("watch.chain"));
    if action == "verify-receipt" {
        let chain = load_synced_chain(args, &cache);
        check_receipt(&chain, args);
        return;
    }
    let raw = need(args, "--view-key");
    let text = if Path::new(&raw).is_file() { std::fs::read_to_string(&raw).unwrap_or_else(|e| die(e)) } else { raw };
    let vk = wallet::ViewKey::from_text(&text).unwrap_or_else(|| die("that is not a Latens viewing key (it starts with latens-view2: or latens-view1:)"));
    if !vk.sees_long_address_payments() {
        eprintln!(
            "[watch] WARNING: this is an old viewing key (latens-view1:). It can't show payments to the wallet's long address, \
             so the list below can be incomplete. Ask the owner for a new one: latens view-key --key WALLET_FILE"
        );
    }
    let chain = load_synced_chain(args, &cache);
    if action == "received" {
        let list = payments_for(&chain, &vk, None, invoice_flag(args));
        show_received(&chain, &list, args.iter().any(|a| a == "--json"));
    } else {
        make_receipts(&chain, &payments_for(&chain, &vk, None, None), &[], args);
    }
}

/// Payments to `vk`. With the spending key (`nk`) the change outputs of our own sends are
/// left out (a viewing key alone cannot tell them apart). Optionally only one payment ID.
fn payments_for(chain: &Blockchain, vk: &wallet::ViewKey, nk: Option<zk::Fr>, want: Option<wallet::PaymentId>) -> Vec<wallet::Received> {
    let mut list = vk.received(&chain.blocks[1..]);
    if let Some(nk) = nk {
        let ours: HashSet<Hash> = vk.scan_chain(chain).iter().map(|n| zk::fr_to_bytes(&n.note.nullifier(nk))).collect();
        list.retain(|r| !r.tx_nullifiers.iter().any(|n| ours.contains(n)));
    }
    if let Some(w) = want {
        list.retain(|r| r.payment_id == w);
    }
    list
}

fn show_received(chain: &Blockchain, list: &[wallet::Received], json: bool) {
    let fin = chain.finalized_height();
    if json {
        let rows: Vec<String> = list
            .iter()
            .map(|r| {
                format!(
                    "{{\"block\":{},\"amount\":\"{}\",\"grains\":{},\"invoice\":\"{}\",\"tx\":\"{}\",\"final\":{}}}",
                    r.block_number,
                    fmt_ltns(r.note.value),
                    r.note.value,
                    wallet::format_payment_id(&r.payment_id),
                    hex::encode(r.tx_id),
                    r.block_number <= fin
                )
            })
            .collect();
        println!("[{}]", rows.join(","));
        return;
    }
    let mut total: u128 = 0;
    for r in list {
        total += r.note.value as u128;
        let id = wallet::format_payment_id(&r.payment_id);
        println!(
            "[received] block {} | {} LTNS | invoice {} | tx {} | {}",
            r.block_number,
            fmt_ltns(r.note.value),
            if id.is_empty() { "-".to_string() } else { id },
            hex::encode(&r.tx_id[..6]),
            if r.block_number <= fin { "final" } else { "not final yet" }
        );
    }
    println!("[received] {} payment(s), {} LTNS in total", list.len(), fmt_ltns(u64::try_from(total).unwrap_or(u64::MAX)));
}

/// Prints a payment proof for the chosen payment: `--invoice ID`, `--tx HEX` (8+ characters),
/// or the latest one (default / `--last`). Looks at payments we sent (saved record) and
/// payments we received.
fn make_receipts(chain: &Blockchain, list: &[wallet::Received], sent: &[receipt::SentRecord], args: &[String]) {
    let mut c: Vec<(receipt::PaymentProof, Hash, wallet::PaymentId)> = Vec::new();
    for r in list {
        if let Some(p) = receipt::PaymentProof::from_received(chain, r) {
            c.push((p, r.tx_id, r.payment_id));
        }
    }
    for s in sent {
        if let Some(p) = receipt::PaymentProof::from_sent(chain, s) {
            c.push((p, s.tx_id, s.payment_id));
        }
    }
    c.sort_by_key(|x| (x.0.block_number, x.0.tx_index, x.0.output));
    c.dedup_by(|a, b| a.0 == b.0);
    let want_id = invoice_flag(args);
    let want_tx = flag(args, "--tx").map(|t| t.trim().to_ascii_lowercase());
    if let Some(t) = &want_tx {
        if t.len() < 8 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            die("bad --tx (give at least the first 8 hex characters of the transaction id)");
        }
    }
    c.retain(|x| want_id.map_or(true, |w| x.2 == w) && want_tx.as_ref().map_or(true, |t| hex::encode(x.1).starts_with(t.as_str())));
    if (want_id.is_none() && want_tx.is_none()) || args.iter().any(|a| a == "--last") {
        if let Some(last) = c.pop() {
            c = vec![last];
        }
    }
    if c.is_empty() {
        die("no matching payment found in a block yet. A payment you just sent shows up after it is mined (about a minute); then try again");
    }
    for (p, tx, id) in &c {
        let id = wallet::format_payment_id(id);
        println!(
            "[receipt] {} LTNS | block {} | invoice {} | tx {}",
            fmt_ltns(p.value),
            p.block_number,
            if id.is_empty() { "-".to_string() } else { id },
            hex::encode(&tx[..6])
        );
        println!("{}", p.to_text());
    }
}

/// `--proof TEXT_OR_FILE` against the synced chain; optionally `--to ADDRESS` and `--amount X`.
fn check_receipt(chain: &Blockchain, args: &[String]) {
    let raw = need(args, "--proof");
    let text = if Path::new(&raw).is_file() { std::fs::read_to_string(&raw).unwrap_or_else(|e| die(e)) } else { raw };
    let proof = receipt::PaymentProof::from_text(&text).unwrap_or_else(|| die("that is not a Latens payment proof (it starts with latens-proof1:)"));
    let v = proof.verify(chain).unwrap_or_else(|e| die(e));
    if let Some(a) = flag(args, "--to") {
        let to = to_address(&a);
        if zk::fr_to_bytes(&to.owner) != v.owner {
            die("NOT VALID FOR YOU: this receipt is for a payment to a different wallet, not to --to (this wallet)");
        }
    }
    if let Some(a) = flag(args, "--amount") {
        if parse_ltns(&a) != Some(v.value) {
            die(format!("this proof is for {} LTNS, not {a}", fmt_ltns(v.value)));
        }
    }
    println!(
        "[verified] {} LTNS to recipient tag {}... in block {} ({}). This proves the payment, not who paid.",
        fmt_ltns(v.value),
        hex::encode(&v.owner[..6]),
        v.block_number,
        if v.is_final { "final" } else { "not final yet" }
    );
}

/// Filter `--peer` values to valid addresses on enabled tiers (warn about the rest).
fn accepted_peers(t: &net::Transport, raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for p in raw {
        match t.accept_peer(&p) {
            Some(c) if !out.contains(&c) => out.push(c),
            Some(_) => {}
            None => eprintln!("warning: ignoring peer {p} (not .b32.i2p / [200::/7] / .onion, or its transport is disabled)"),
        }
    }
    out
}

/// e.g. "i2p ok, yggdrasil 2 failed, tor unused".
fn tier_summary(t: &net::Transport) -> String {
    transport::Tier::ALL
        .iter()
        .filter(|tier| t.config().enabled(**tier))
        .map(|tier| {
            let h = t.health(*tier);
            match (h.successes, h.failures) {
                (0, 0) => format!("tier {} {} unused", tier.number(), tier.name()),
                (s, 0) => format!("tier {} {} ok x{s}", tier.number(), tier.name()),
                (0, f) => format!("tier {} {} {f} failed", tier.number(), tier.name()),
                (s, f) => format!("tier {} {} ok x{s}/{f} failed", tier.number(), tier.name()),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(feature = "bluetooth")]
fn relay_offline(rt: &tokio::runtime::Runtime, items: &[(ZKTransaction, u8)]) {
    match rt.block_on(ble::push_txs(items, Duration::from_secs(8))) {
        Ok(n) if n > 0 => println!(
            "[wallet] OFFLINE: handed {} pending tx(s) to {n} nearby device(s) over Bluetooth.\n\
             They are NOT confirmed: they only count once some device reaches the network and\n\
             they are mined. The recipient must not treat them as final before that. They also\n\
             stay in your outbox and will be resubmitted when you're online.",
            items.len()
        ),
        Ok(_) => println!("[wallet] OFFLINE: no nearby Bluetooth relay found; tx(s) kept in the outbox"),
        Err(e) => println!("[wallet] OFFLINE: Bluetooth unavailable ({e}); tx(s) kept in the outbox"),
    }
}

#[cfg(not(feature = "bluetooth"))]
fn relay_offline(_rt: &tokio::runtime::Runtime, _items: &[(ZKTransaction, u8)]) {}

fn run_supply(args: &[String]) {
    let ps = proof_system();
    let mut chain = load_chain(Path::new(&need(args, "--genesis")), &ps);
    apply_checkpoints(args, &mut chain);
    let transport = net::Transport::new(wallet_transport_args(args));
    let peers = accepted_peers(&transport, flags(args, "--peer"));
    let cn = clearnet_args(args, false).map(|c| clearnet::ClearnetSync::new(c.peers));
    if let Err(e) = runtime().block_on(net::sync_chain_hybrid(&transport, &peers, cn.as_ref(), &mut chain)) {
        die(e);
    }
    print_supply(&chain);
}

fn print_supply(chain: &Blockchain) {
    let s = chain.supply();
    println!(
        "  supply @ height {}: circulating {} | vault locked {} | released {} | burned {} | cap {} | invariant ok: {}",
        chain.tip().header.block_number,
        fmt_ltns(s.circulating),
        fmt_ltns(s.vault_locked),
        fmt_ltns(s.total_released),
        fmt_ltns(s.total_burned),
        fmt_ltns(s.max_supply),
        s.is_consistent()
    );
    println!(
        "  tip {}:{}  (finalized up to height {})",
        chain.tip_height(),
        hex::encode(chain.tip_hash()),
        chain.finalized_height()
    );
}

// ------------------------------------------------------------
// In-process demo (no network). Uses fresh OS-random keys; nothing is hardcoded.
// The clock is simulated so the demo can show a quarterly vault release.
// ------------------------------------------------------------
fn demo() {
    let ltns = |n: u64| n * GRAINS_PER_LTNS;
    println!("=== LATENS CORE ENGINE v{} (Mainnet Beta, unaudited) ===", env!("CARGO_PKG_VERSION"));
    println!(
        "max supply {} LTNS | genesis {} | vault {} | release {} per quarter ({} days) | burn {}% of fees",
        fmt_ltns(MAX_SUPPLY_GRAINS),
        fmt_ltns(GENESIS_CIRCULATING_GRAINS),
        fmt_ltns(VAULT_GRAINS),
        fmt_ltns(QUARTERLY_RELEASE_GRAINS),
        QUARTER_SECS as f64 / 86400.0,
        BURN_BPS / 100
    );
    println!("tree depth {} | every tx is {}-in/{}-out", zk::TREE_DEPTH, zk::N_IN, zk::N_OUT);

    let mut rng = net::os_rng();
    let ps = proof_system();

    let signers: Vec<SigningKey> = (0..3).map(|_| { let mut s = [0u8; 32]; getrandom::getrandom(&mut s).expect("os randomness"); SigningKey::from_bytes(&s) }).collect();
    let reward_keys: Vec<Keys> = (0..3).map(|_| Keys::generate(&mut rng)).collect();
    let treasury_k = Keys::generate(&mut rng);
    let founder_k = Keys::generate(&mut rng);
    let (alice_k, bob_k, carol_k) = (Keys::generate(&mut rng), Keys::generate(&mut rng), Keys::generate(&mut rng));
    let genesis_time = net::now_secs() - 100;
    let voucher_sk = {
        let mut s = [0u8; 32];
        getrandom::getrandom(&mut s).expect("os randomness");
        SigningKey::from_bytes(&s)
    };
    let spec = GenesisSpec {
        chain_id: "latens-demo".into(),
        genesis_time,
        slot_secs: 10,
        validators: signers
            .iter()
            .zip(&reward_keys)
            .map(|(s, r)| Validator { key: s.verifying_key(), reward_owner: r.address().owner })
            .collect(),
        treasury_owner: treasury_k.address().owner,
        founder_owner: founder_k.address().owner,
        voucher_key: voucher_sk.verifying_key(),
        allocations: vec![
            (treasury_k.address().owner, ltns(949_860)),
            (alice_k.address().owner, ltns(100)),
            (bob_k.address().owner, ltns(40)),
        ],
    };
    let mut chain = Blockchain::new(ps.clone(), spec.clone()).expect("genesis");
    let mut alice = Wallet::new(alice_k);
    let mut bob = Wallet::new(bob_k);
    let mut carol = Wallet::new(carol_k);
    let mut treasury = Wallet::new(treasury_k);
    for w in [&mut alice, &mut bob, &mut carol, &mut treasury] {
        w.sync(&chain);
    }
    println!("[chain] genesis {}… state root {}…", short(&spec.id()), short(&chain.state.state_root()));
    print_supply(&chain);

    // Proposer for a timestamp, from the slot schedule.
    let signer_for = |c: &Blockchain, ts: u64| signers[c.proposer_index_at(ts)].clone();

    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).expect("os randomness");
    let mut bouncer = NetworkBouncer::new(5, Duration::from_secs(300), salt);
    let mut mempool = Mempool::new(5000);
    let friendly: IpAddr = "64.233.160.1".parse().unwrap();
    let bot: IpAddr = "185.220.101.5".parse().unwrap();

    let fee1 = ltns(20);
    let tx1 = alice.send(&ps, &chain.state.tree, &bob.address(), ltns(60), fee1, &mut rng).expect("alice has funds");
    // Tamper attempts BEFORE inclusion, so the proof check is what rejects them.
    let mut swapped = tx1.clone();
    swapped.memos.swap(0, 1);
    println!("\n[attack] relayer swaps encrypted memos: {:?}", chain.state.validate_tx(&swapped).err());
    let mut bumped = tx1.clone();
    bumped.priority_fee += 1;
    println!("[attack] relayer bumps fee: {:?}", chain.state.validate_tx(&bumped).err());
    if bouncer.check_request(friendly) {
        println!("[mempool] tx accepted: {:?}", mempool.submit(tx1.clone()).is_ok());
        println!("[mempool] same nullifiers again: {:?}", mempool.submit(tx1.clone()).err());
    }
    for i in 1..=8 {
        if !bouncer.check_request(bot) {
            println!("[firewall] flood request {} dropped", i);
            break;
        }
    }
    bouncer.prune();

    println!("\n[observer view] everything the network can see of that tx:");
    println!("  anchor {}…", short(&tx1.anchor));
    println!("  nullifiers {}… {}…", short(&tx1.nullifiers[0]), short(&tx1.nullifiers[1]));
    println!("  outputs    {}… {}…", short(&tx1.output_commitments[0]), short(&tx1.output_commitments[1]));
    println!("  memos      {} bytes each (opaque ciphertext)", tx1.memos[0].len());
    println!("  proof {} bytes | fee {} LTNS", tx1.serialized_proof.len(), fmt_ltns(tx1.priority_fee));

    let t1 = net::now_secs();
    let s1 = signer_for(&chain, t1);
    let block1 = chain.build_block(&s1, mempool.pull_highest_fee(MAX_TXS_PER_BLOCK), t1).expect("scheduled proposer");
    chain.apply_block(&block1, t1).expect("block 1 valid");
    let idx1 = chain.proposer_index_at(t1);
    println!(
        "\n[chain] block #1 {}… ({} tx) | fees {} | burned {} (43%) | proposer #{idx1} reward note {}",
        short(&block1.header.block_hash()),
        block1.transactions.len(),
        fmt_ltns(block1.header.fees),
        fmt_ltns(block1.header.burned),
        fmt_ltns(block1.mints.iter().map(|m| m.value).sum())
    );
    print_supply(&chain);
    let mut validator_wallet = Wallet::new(reward_keys[idx1].clone());
    validator_wallet.sync(&chain);
    println!("[wallet] proposer #{idx1}'s reward wallet balance: {} LTNS", fmt_ltns(validator_wallet.balance() as u64));

    for w in [&mut alice, &mut bob, &mut carol] {
        w.sync(&chain);
    }
    println!("\n[wallets] after block 1 (scanned locally)");
    println!(
        "  alice {} | bob {} | carol {}",
        fmt_ltns(alice.balance() as u64),
        fmt_ltns(bob.balance() as u64),
        fmt_ltns(carol.balance() as u64)
    );
    let incoming: Vec<String> =
        bob.view_key().scan_chain(&chain).iter().map(|n| fmt_ltns(n.note.value)).collect();
    println!("[audit] bob's viewing key sees incoming amounts {:?} (read-only)", incoming);

    let tx2 = bob.send(&ps, &chain.state.tree, &carol.address(), ltns(90), ltns(5), &mut rng).expect("bob has funds");
    // Skip a slot on purpose: the next validator takes over, the chain doesn't halt.
    let t2 = t1 + 2 * spec.slot_secs;
    let block2 = chain.build_block(&signer_for(&chain, t2), vec![tx2], t2).unwrap();
    chain.apply_block(&block2, t2).expect("block 2 valid");
    for w in [&mut alice, &mut bob, &mut carol] {
        w.sync(&chain);
    }
    println!(
        "[wallets] after block 2 (one slot skipped, chain kept going): alice {} | bob {} | carol {}",
        fmt_ltns(alice.balance() as u64),
        fmt_ltns(bob.balance() as u64),
        fmt_ltns(carol.balance() as u64)
    );

    // Simulated clock: jump past the first quarter boundary.
    let t3 = genesis_time + QUARTER_SECS + 1;
    let wrong = signers.iter().find(|s| s.verifying_key() != chain.scheduled_proposer_at(t3)).unwrap();
    println!("\n[attack] wrong validator proposes: {:?}", chain.build_block(wrong, vec![], t3).err());
    let mut forged = chain.build_block(&signer_for(&chain, t3), vec![], t3).unwrap();
    forged.mints[0].value += ltns(1_000_000);
    println!("[attack] proposer mints 1M extra from the vault: {:?}", chain.apply_block(&forged, t3).err());
    let block3 = chain.build_block(&signer_for(&chain, t3), vec![], t3).unwrap();
    chain.apply_block(&block3, t3).expect("block 3 valid");
    println!(
        "[chain] block #3 at quarter 1 (simulated time): vault released {} LTNS to the treasury",
        fmt_ltns(block3.header.vault_released)
    );
    print_supply(&chain);
    treasury.sync(&chain);
    println!("[wallet] treasury balance {} LTNS", fmt_ltns(treasury.balance() as u64));

    let b4 = chain.build_block(&signer_for(&chain, t3 + 10), vec![tx1.clone()], t3 + 10).unwrap();
    println!("\n[attack] replay of tx1 included by honest producer: {}", !b4.transactions.is_empty());
    println!("[attack] re-apply block 1: {:?}", chain.apply_block(&block1, t3 + 10).err());
    chain.apply_block(&b4, t3 + 10).expect("empty block 4 valid");
    println!("[chain] final height {}", chain.tip().header.block_number);

    println!("\nTo run a local devnet: `latens dev-init --dir devnet`, then `latens node` / `latens wallet` (needs I2P, Yggdrasil or Tor).");
}

#[cfg(test)]
mod action_tests {
    use super::*;

    #[test]
    fn a_value_is_never_read_as_the_wallet_action() {
        let go = |s: &str| wallet_action(&s.split(' ').map(String::from).collect::<Vec<_>>()).map(str::to_string);
        for id in WALLET_ACTIONS {
            assert_eq!(go(&format!("--key k --genesis g --peer p send --to a --amount 1 --fee 0.1 --invoice {id}")).unwrap(), "send");
            assert_eq!(go(&format!("--key {id} --cache {id} balance")).unwrap(), "balance");
            assert!(go(&format!("--key k send --to a {id}")).is_err(), "two actions");
            assert_eq!(go(&format!("--key k send --to a --fee 1 --amount {id}")).unwrap(), "send");
            assert_eq!(go(&format!("--key k verify-receipt --to a --proof {id}")).unwrap(), "verify-receipt");
        }
        assert_eq!(go("--key k received --json --invoice x").unwrap(), "received");
        assert_eq!(go("--clearnet-allow-private receipt --last --to a").unwrap(), "receipt");
        assert_eq!(go("--key k move-all --to a --fee 0.1").unwrap(), "move-all");
        for line in ["--passphrase-stdin balance", "--key k balance --passphrase-stdin", "--key k send --passphrase-stdin --to a --amount 1"] {
            assert!(go(line).is_ok(), "{line}"); // takes no value: scripts unlock protected wallets with it
        }
        for bad in ["--key k", "--key k send --invoice", "--key k sned --to a", "-x send", "--key k send --to a extra"] {
            assert!(go(bad).is_err(), "{bad}");
        }
    }
}
