//! `latens quickstart` (v0.9.4, all networks since v0.9.5): a double-click experience for
//! people who know nothing about Tor, I2P or Yggdrasil.
//!
//! Portable folder layout (everything relative to the `latens` binary):
//!   network/genesis.json   the network to join (public)
//!   network/peers.txt      onion address(es) of the host node(s), one per line (public)
//!   host-secrets/          ONLY on the host's machine: validator key, treasury wallet,
//!                          onion service keys. Never give this folder away.
//!   latens-data/          created on first run: your wallet key, chain cache, tor state
//!                          (the public testnet uses latens-testnet-data/ instead)
//!   tor/ or tor-<arch>/    the official Tor Expert Bundle (started automatically)
//!   i2p/                   i2pd, the I2P router (started automatically, v0.9.5)
//!   yggdrasil/             yggstack, userspace Yggdrasil (started automatically, v0.9.5)
//!
//!   latens quickstart            join: opens the wallet app in your browser (ui.rs: balance,
//!                                 send, receive, live network status). `--text` = old text menu,
//!                                 `--no-browser` = print the link instead of opening it
//!   latens quickstart host       run the network's validator, reachable over Tor (onion
//!                                 service), I2P (server tunnel) and Yggdrasil
//!   latens quickstart new-network   create a fresh network (genesis + host-secrets)
//!
//! Each wallet action runs `latens wallet ...` as a child process over the overlay tiers
//! that have reached a host node (I2P, Tor; the wallet never starts Yggdrasil, which is
//! encrypted but not anonymous). Never over clearnet.

use crate::managed_net::{self as mn, I2pOptions, YggOptions};
use crate::managed_tor::{self, strip_verbatim, Bridges, Options};
use crate::transport::{PeerAddr, Tier};
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn base_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .map(strip_verbatim)
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn me() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("latens"))
}

/// Asks one question. If the keyboard is gone (input closed or at its end), there will never be an
/// answer: stop, instead of asking forever or taking silence for a yes.
pub fn ask(q: &str) -> String {
    prompt(q)
}

fn prompt(q: &str) -> String {
    print!("{q}");
    let _ = io::stdout().flush();
    match crate::keystore::read_answer(&mut io::stdin().lock()) {
        Some(s) => s,
        None => {
            eprintln!("\n{}", crate::keystore::INPUT_ENDED);
            mn::kill_all();
            std::process::exit(1)
        }
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("\n{msg}");
    mn::kill_all();
    print!("\nPress Enter to close.");
    let _ = io::stdout().flush();
    let _ = io::stdin().lock().read_line(&mut String::new());
    std::process::exit(1)
}

/// Runs a short child process and returns its output. A passphrase (if any) goes in through the child's
/// standard input, never on the command line or in an environment variable.
fn output_with_pass(mut c: Command, pass: Option<&str>) -> Option<std::process::Output> {
    match pass {
        Some(p) => {
            c.env("LATENS_PASSPHRASE_STDIN", "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = c.spawn().ok()?;
            if let Some(mut si) = child.stdin.take() {
                let _ = writeln!(si, "{p}");
            }
            child.wait_with_output().ok()
        }
        None => c.output().ok(),
    }
}

/// Asks for the passphrase when the wallet file is protected, and offers to delete an unprotected copy that an
/// older version left. A plain wallet file in the user's own data folder is offered protection (the host's
/// treasury wallet is left alone: other host tools read it), but not twice (`just_made`: it was a minute ago).
fn unlock_or_protect(key: &Path, host_machine: bool, just_made: bool) -> Option<String> {
    let text = std::fs::read_to_string(key).unwrap_or_default();
    if crate::keystore::is_encrypted(&text) {
        if just_made {
            println!("\nTo make sure you have it right, type your new passphrase once more. Latens asks for it at every start.");
        }
        return match crate::keystore::prompt_existing(&text, &key.display().to_string()) {
            Ok(p) => {
                crate::keystore::offer_leftover_removal(key, &p, prompt);
                Some(p)
            }
            Err(e) => fail(&e),
        };
    }
    if host_machine || just_made {
        return None;
    }
    println!("\nYour wallet key file is NOT protected: anyone who copies it can spend your coins.\nOnly you hold your key and any passphrase. Nobody, including the Latens team, can recover them. If you lose them, the coins are gone.");
    if prompt("Add a passphrase now? (recommended) [Y/n] ").to_lowercase().starts_with('n') {
        return None;
    }
    match crate::keystore::prompt_new_passphrase() {
        Ok(p) => match crate::keystore::protect_file(key, &p) {
            Ok(()) => {
                println!(
                    "\nDone. Your wallet file now needs your passphrase, and no unprotected copy was kept.\n{}\nWrite your passphrase down offline. Older backups of this wallet file have no passphrase: keep them safe too.\n",
                    crate::keystore::ERASE_NOTE
                );
                crate::keystore::offer_leftover_removal(key, &p, prompt);
                Some(p)
            }
            Err(e) => {
                println!("Could not protect the wallet ({e}). Nothing was changed.");
                None
            }
        },
        Err(e) if e == crate::keystore::INPUT_ENDED => fail(&e),
        Err(e) => {
            println!("{e} Continuing without a passphrase.");
            None
        }
    }
}

fn read_peers(p: &Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

fn bridges_arg(args: &[String]) -> Bridges {
    match args.iter().position(|a| a == "--tor-bridges").and_then(|i| args.get(i + 1)).map(String::as_str) {
        Some("snowflake") => Bridges::Snowflake,
        _ => Bridges::None,
    }
}

/// Custom bridges: latens-data/bridges.txt or network/bridges.txt (one `Bridge` line each,
/// as given by https://bridges.torproject.org).
fn bridge_lines() -> Vec<String> {
    let base = base_dir();
    for p in [base.join("latens-data").join("bridges.txt"), base.join("latens-testnet-data").join("bridges.txt"), base.join("network").join("bridges.txt")] {
        let l = read_peers(&p);
        if !l.is_empty() {
            println!("[tor] using {} bridge line(s) from {}", l.len(), p.display());
            return l;
        }
    }
    Vec::new()
}

/// Testing: always start our own i2pd / yggstack (LATENS_BUNDLED_TOR does the same for Tor).
fn forced_bundled() -> bool {
    std::env::var_os("LATENS_BUNDLED_NETS").is_some()
}

/// Uses the system's Tor or Tor Browser's if one runs, else starts our own. Another Latens's Tor is only used when
/// ours does not start (the same folder opened twice: its files are in use).
fn tor_for(data: &Path, role: &str, onion: Option<(SocketAddr, PathBuf)>, bridges: Bridges) -> Result<(SocketAddr, Option<String>), String> {
    if onion.is_none() && std::env::var_os("LATENS_BUNDLED_TOR").is_none() {
        if let Some(a) = managed_tor::running_tor() {
            println!("[tor] using the Tor already running at {a}");
            return Ok((a, None));
        }
    }
    let Some(bin) = managed_tor::bundled_tor() else {
        return Err("Tor was not found (this package should contain a `tor` folder next to the program)".into());
    };
    println!("[tor] starting the bundled Tor (first start can take a minute)...");
    let o = Options {
        data_dir: data.join(format!("tor-{role}")),
        onion_target: onion.as_ref().map(|o| o.0),
        onion_dir: onion.map(|o| o.1),
        bridges,
        bridge_lines: bridge_lines(),
        timeout: Duration::from_secs(300),
    };
    let shared = if o.onion_target.is_none() { mn::running(managed_tor::MANAGED_SOCKS_PORT) } else { None };
    match managed_tor::start_with_fallback(&bin, o) {
        Ok(t) => Ok(t.detach()),
        Err(e) => match shared {
            Some(a) => {
                println!("[tor] using the Tor of the other Latens running at {a}");
                Ok((a, None))
            }
            None => Err(format!("could not connect to Tor: {e}")),
        },
    }
}

/// For networks whose firewall blocks the I2P reseed servers: a reseed bundle
/// (i2pseeds.su3 from any reseed server) at latens-data/i2p-reseed.su3 or network/.
fn reseed_file() -> Option<PathBuf> {
    let base = base_dir();
    [base.join("latens-data").join("i2p-reseed.su3"), base.join("network").join("i2p-reseed.su3")].into_iter().find(|p| p.is_file())
}

/// I2P: our own router, so it lives as long as we do. Another Latens's router stops when that one quits (Dec 31,
/// 2026: a wallet that had borrowed one stopped syncing and still said "connected"), so it is only used when ours
/// does not start (the same folder opened twice).
fn i2p_for(data: &Path, role: &str, server: Option<(SocketAddr, PathBuf)>) -> Result<mn::Started, String> {
    let shared = if server.is_none() { mn::running_here(&data.join(format!("i2p-{role}"))) } else { None };
    let bin = mn::bundled_i2pd().ok_or("not included in this package")?;
    let o = I2pOptions {
        data_dir: data.join(format!("i2p-{role}")),
        server_target: server.as_ref().map(|s| s.0),
        keys_file: server.map(|s| s.1),
        reseed_file: reseed_file(),
    };
    match (mn::start_i2p(&bin, &o), shared) {
        (Ok(s), _) => Ok(s),
        (Err(_), Some(a)) => {
            println!("[i2p] using the I2P router of the other Latens running at {a}");
            Ok(mn::Started { socks: a, address: None })
        }
        (Err(e), None) => Err(e.to_string()),
    }
}

fn ygg_for(data: &Path, role: &str, netdir: &Path, server: Option<(SocketAddr, PathBuf)>) -> Result<mn::Started, String> {
    if server.is_none() && !forced_bundled() {
        if let Some(a) = mn::running(mn::MANAGED_YGG_PORT) {
            println!("[yggdrasil] using the Yggdrasil node already running at {a}");
            return Ok(mn::Started { socks: a, address: None });
        }
    }
    let bin = mn::bundled_yggstack().ok_or("not included in this package")?;
    let o = YggOptions {
        data_dir: data.join(format!("ygg-{role}")),
        config: server.as_ref().map(|s| s.1.clone()).unwrap_or_else(|| data.join("yggdrasil.json")),
        peers: mn::ygg_peers(netdir),
        server_target: server.map(|s| s.0),
    };
    mn::start_ygg(&bin, &o).map_err(|e| e.to_string())
}

/// One overlay network as quickstart sees it.
#[derive(Clone)]
struct Net {
    tier: Tier,
    socks: Option<SocketAddr>,
    /// Why it isn't available (when `socks` is None).
    why: String,
    /// 0 = still connecting, 1 = reached a host node, 2 = gave up / not used, STOPPED = its program is gone.
    state: Arc<AtomicU8>,
}

impl Net {
    fn new(tier: Tier, r: Result<SocketAddr, String>) -> Net {
        match r {
            Ok(a) => Net { tier, socks: Some(a), why: String::new(), state: Arc::new(AtomicU8::new(0)) },
            Err(e) => {
                println!("[{}] not available: {e}", tier.name());
                Net { tier, socks: None, why: e, state: Arc::new(AtomicU8::new(2)) }
            }
        }
    }
}

/// Net state: the Tor or I2P program behind it has stopped.
const STOPPED: u8 = 3;

/// Every `every`: is the network's program still there? If not (three times in a row), the network counts as
/// stopped instead of "connected" for ever. If it comes back (Tor Browser opened again), it is tried again.
fn watch(net: &Net, peers: Vec<String>, every: Duration) {
    let Some(socks) = net.socks else { return };
    let net = net.clone();
    std::thread::spawn(move || {
        let mut missed = 0;
        loop {
            std::thread::sleep(every);
            if managed_tor::socks_listening(socks) {
                missed = 0;
                if net.state.load(Ordering::SeqCst) == STOPPED {
                    net.state.store(0, Ordering::SeqCst);
                    probe_in_background(&net, peers.clone());
                }
            } else {
                missed += 1;
                if missed >= 3 {
                    net.state.store(STOPPED, Ordering::SeqCst);
                }
            }
        }
    });
}

fn label(t: Tier) -> &'static str {
    match t {
        Tier::I2p => "I2P",
        Tier::Yggdrasil => "Yggdrasil",
        Tier::Tor => "Tor",
    }
}

/// `--transports ... --i2p-socks ... --yggdrasil-socks ... --tor-socks ...` for the nets in `use_`.
pub fn transport_args(use_: &[(Tier, SocketAddr)]) -> Vec<String> {
    let mut a = vec!["--transports".to_string(), use_.iter().map(|(t, _)| t.name()).collect::<Vec<_>>().join(",")];
    for (t, s) in use_ {
        let f = match t {
            Tier::I2p => "--i2p-socks",
            Tier::Yggdrasil => "--yggdrasil-socks",
            Tier::Tor => "--tor-socks",
        };
        a.push(f.into());
        a.push(s.to_string());
    }
    a
}

/// Our addresses first, then the other host nodes already listed (no duplicates).
pub fn merge_peers(ours: &[String], existing: &[String]) -> Vec<String> {
    let mut v: Vec<String> = ours.to_vec();
    for p in existing {
        if !v.contains(p) {
            v.push(p.clone());
        }
    }
    v
}

fn peers_of(peers: &[String], t: Tier) -> Vec<String> {
    peers.iter().filter(|p| PeerAddr::parse(p).map(|a| a.tier()) == Some(t)).cloned().collect()
}

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("host") => host(args),
        Some("new-network") => {
            new_network(&base_dir());
        }
        _ => join(args),
    }
}

fn new_network(base: &Path) -> bool {
    let secrets = base.join("host-secrets");
    if secrets.join("validator-0.key").exists() {
        println!("A network already exists here (host-secrets/). Delete host-secrets/ and network/ to start over.");
        return false;
    }
    let st = Command::new(me())
        .args(["dev-init", "--dir"])
        .arg(&secrets)
        .args(["--validators", "1", "--slot-secs", "30"])
        .status();
    if !matches!(st, Ok(s) if s.success()) {
        fail("Creating the network failed.");
    }
    std::fs::create_dir_all(base.join("network")).ok();
    std::fs::copy(secrets.join("genesis.json"), base.join("network").join("genesis.json")).expect("copy genesis");
    let _ = std::fs::write(base.join("network").join("peers.txt"), "# host onion address is added on first `quickstart host`\n");
    for f in ["alice.wallet", "bob.wallet"] {
        let _ = std::fs::remove_file(secrets.join(f));
    }
    println!("New network created. network/ is public (give it to friends); host-secrets/ is yours only.");
    true
}

fn host(args: &[String]) {
    let base = base_dir();
    let secrets = base.join("host-secrets");
    let netdir = base.join("network");
    let data = base.join("latens-data");
    std::fs::create_dir_all(&data).ok();
    if let Ok(exe) = std::env::current_exe() {
        let exe = exe.canonicalize().map(strip_verbatim).unwrap_or(exe);
        crate::update::finish_interrupted(&exe, &crate::update::dir_in(&data));
    }
    if !secrets.join("validator-0.key").exists() {
        println!("This folder has no network to host yet.");
        if prompt("Create a new network now? [y/N] ").to_lowercase().starts_with('y') {
            new_network(&base);
        } else {
            fail("Nothing to host.");
        }
    }
    mn::install_exit_handler();
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(19735);
    let listen: SocketAddr = ([127, 0, 0, 1], port).into();
    // I2P and Yggdrasil first (they start in a second and connect in the background), then
    // Tor (waits until bootstrapped).
    println!("[i2p] starting the bundled I2P router...");
    let i2p = i2p_for(&data, "host", Some((listen, secrets.join("i2p-host.dat"))));
    println!("[yggdrasil] starting the bundled Yggdrasil node...");
    let ygg = ygg_for(&data, "host", &netdir, Some((listen, secrets.join("yggdrasil.json"))));
    let tor = tor_for(&data, "host", Some((listen, secrets.join("onion"))), bridges_arg(args));
    let mut ours = Vec::new();
    let mut use_ = Vec::new();
    let mut lines = Vec::new();
    for (tier, r) in [(Tier::I2p, i2p), (Tier::Yggdrasil, ygg), (Tier::Tor, tor.map(|(s, o)| mn::Started { socks: s, address: o }))] {
        match r {
            Ok(st) => {
                use_.push((tier, st.socks));
                match st.address {
                    Some(a) => {
                        lines.push(format!("  {:<10} {a}", label(tier)));
                        ours.push(a);
                    }
                    None => lines.push(format!("  {:<10} (no address created)", label(tier))),
                }
            }
            Err(e) => lines.push(format!("  {:<10} not available: {e}", label(tier))),
        }
    }
    if ours.is_empty() {
        fail("None of Tor, I2P or Yggdrasil could be started, so friends could not reach this node.");
    }
    let peers_path = netdir.join("peers.txt");
    let old = read_peers(&peers_path);
    let peers = merge_peers(&ours, &old);
    if peers != old {
        let body = format!("# Latens host node(s): Tor (.onion), I2P (.b32.i2p) and Yggdrasil ([200::/7]) addresses\n{}\n", peers.join("\n"));
        let _ = std::fs::write(&peers_path, body);
    }
    println!(
        "\n=== Hosting the Latens network ===\n\
         Network addresses:\n{}\n\
         Friends need the `network` folder from this package (genesis.json + peers.txt).\n\
         If an address above is new, send friends the updated network/peers.txt.\n\
         The I2P address can take a few minutes to become reachable after a start.\n\
         Keep this window open: the network runs only while this node runs.\n\
         Your coins are in host-secrets/treasury.wallet; run Start Latens to send some.\n",
        lines.join("\n")
    );
    let mut cmd = Command::new(me());
    cmd.arg("node")
        .arg("--genesis")
        .arg(netdir.join("genesis.json"))
        .arg("--validator-key")
        .arg(secrets.join("validator-0.key"))
        .args(transport_args(&use_))
        .args(["--listen", &listen.to_string()])
        .arg("--data-dir")
        .arg(data.join("node"));
    for p in peers.iter().filter(|p| !ours.contains(p)) {
        cmd.args(["--bootstrap", p]);
    }
    let st = mn::run_tied(&mut cmd);
    fail(&format!("The node stopped ({st:?})."));
}

/// Keeps trying the host nodes of one network until one answers (or time runs out).
fn probe_in_background(net: &Net, peers: Vec<String>) {
    let Some(socks) = net.socks else { return };
    let state = net.state.clone();
    if peers.is_empty() {
        state.store(2, Ordering::SeqCst);
        return;
    }
    let (per_try, total) = match net.tier {
        Tier::I2p => (Duration::from_secs(60), Duration::from_secs(15 * 60)),
        Tier::Yggdrasil => (Duration::from_secs(20), Duration::from_secs(5 * 60)),
        Tier::Tor => (Duration::from_secs(90), Duration::from_secs(8 * 60)),
    };
    std::thread::spawn(move || {
        let t = Instant::now();
        while t.elapsed() < total {
            for p in &peers {
                if let Some((h, port)) = p.rsplit_once(':') {
                    if managed_tor::socks5_probe(socks, h, port.parse().unwrap_or(9735), per_try) {
                        state.store(1, Ordering::SeqCst);
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        state.store(2, Ordering::SeqCst);
    });
}

fn status_text(n: &Net, has_peers: bool) -> String {
    match (n.socks, n.state.load(Ordering::SeqCst)) {
        (None, _) => format!("not available ({})", n.why),
        (Some(_), 1) => "connected".into(),
        (Some(_), 0) => "still connecting...".into(),
        (Some(_), STOPPED) => "stopped. Quit Latens and start it again; your coins are safe".into(),
        (Some(_), _) if !has_peers => "running (the host has no address on this network)".into(),
        (Some(_), _) => "running, but no host node answered".into(),
    }
}

fn status_line(n: &Net, has_peers: bool) -> String {
    format!("  {:<10} {}", label(n.tier), status_text(n, has_peers))
}

/// `latens wallet --key K --genesis G --cache C <transport flags> --peer ... <extra>`:
/// uses the networks that reached a host node; if none has yet, all that are running.
fn wallet_command(nets: &[Net], key: &Path, genesis: &Path, data: &Path, peers: &[String], extra: &[String]) -> Command {
    let mut c = Command::new(me());
    c.args(["wallet", "--key"]).arg(key).arg("--genesis").arg(genesis).arg("--cache").arg(data.join("wallet.chain"));
    net_args(&mut c, nets, peers);
    c.args(extra);
    c
}

fn net_args(c: &mut Command, nets: &[Net], peers: &[String]) {
    let mut use_: Vec<(Tier, SocketAddr)> =
        nets.iter().filter(|n| n.state.load(Ordering::SeqCst) == 1).filter_map(|n| n.socks.map(|s| (n.tier, s))).collect();
    if use_.is_empty() {
        use_ = nets.iter().filter_map(|n| n.socks.map(|s| (n.tier, s))).collect();
    }
    c.args(transport_args(&use_));
    // Only the host addresses on the networks in use (no "ignoring peer" noise).
    for p in peers.iter().filter(|p| PeerAddr::parse(p).is_some_and(|a| use_.iter().any(|(t, _)| *t == a.tier()))) {
        c.args(["--peer", p]);
    }
}

/// `latens update check|download ...` with the networks that work right now.
fn update_command(what: &str, nets: &[Net], genesis: &Path, data: &Path, peers: &[String]) -> Result<String, String> {
    let mut c = Command::new(me());
    c.args(["update", what, "--dir"]).arg(crate::update::dir_in(data)).arg("--genesis").arg(genesis);
    net_args(&mut c, nets, peers);
    let o = mn::run_tied_output_stdin(&mut c, None).map_err(|e| e.to_string())?;
    let err = String::from_utf8_lossy(&o.stderr);
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        Err(err.lines().rev().find_map(|l| l.trim().strip_prefix("error: ")).unwrap_or("the updater stopped").to_string())
    }
}

/// Starts `exe` with the arguments this program got, in its place (same window).
fn start_instead(exe: &Path) -> ! {
    let mut c = Command::new(exe);
    c.args(std::env::args_os().skip(1));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = c.exec();
        fail(&format!("Could not start Latens again ({e}). Close this window and start Latens as usual."));
    }
    #[cfg(not(unix))]
    match c.status() {
        Ok(s) => std::process::exit(s.code().unwrap_or(0)),
        Err(e) => fail(&format!("Could not start Latens again ({e}). Close this window and start Latens as usual.")),
    }
}

fn updates_for(nets: &[Net], genesis: &Path, data: &Path, peers: &[String]) -> Option<crate::ui::Updates> {
    use crate::update as up;
    let id = crate::genesis::GenesisFile::load(genesis).and_then(|g| g.to_spec()).map(|s| hex::encode(s.id())).ok()?;
    let dir = up::dir_in(data);
    let (nets, genesis, data, peers) = (nets.to_vec(), genesis.to_path_buf(), data.to_path_buf(), peers.to_vec());
    let auto = !data.join("no-update-check").exists();
    let (n2, g2, d2, p2) = (nets.clone(), genesis.clone(), data.clone(), peers.clone());
    Some(crate::ui::Updates {
        check: Box::new(move || {
            let out = update_command("check", &nets, &genesis, &data, &peers)?;
            if !out.contains("[update] offered ") {
                return Ok(None);
            }
            let m = up::saved_offer(&up::dir_in(&data), &id, env!("CARGO_PKG_VERSION"), &up::release_keys());
            Ok(m.map(|m| crate::ui::Offer {
                size: m.download_size(up::platform(), &base_dir()),
                full: m.needs_full(up::platform()),
                version: m.version,
                notes: m.notes,
                min_height: m.min_height,
            }))
        }),
        download: Box::new(move || update_command("download", &n2, &g2, &d2, &p2).map(|_| ())),
        have: Box::new(move || up::have_bytes(&dir)),
        restart: Box::new(|| {
            println!("\nRestarting Latens to finish the update...\n");
            mn::kill_all();
            managed_tor::stop_ours(); // the update may replace it, and the new Latens must not reuse the old one
            start_instead(&me())
        }),
        auto,
    })
}

/// The release keys for the app's About text.
fn release_key_lines(data: &Path, genesis: &Path) -> Vec<String> {
    use crate::update as up;
    let keys = up::release_keys();
    let id = crate::genesis::GenesisFile::load(genesis).and_then(|g| g.to_spec()).map(|s| hex::encode(s.id())).unwrap_or_default();
    let revoked = keys.trust(&up::dir_in(data), &id).main_revoked;
    let mut v = vec![format!("{}{}", up::fingerprint(&keys.main), if revoked { " (REVOKED: no longer trusted)" } else { "" })];
    v.extend(keys.backup.map(|b| format!("{} (backup)", up::fingerprint(&b))));
    v
}

/// Tor's SOCKS port, or why there is none.
fn tor_socks(nets: &[Net]) -> Result<SocketAddr, String> {
    match nets.iter().find(|n| n.tier == Tier::Tor) {
        Some(n) => n.socks.ok_or_else(|| n.why.clone()),
        None => Err("this package has no Tor".into()),
    }
}

/// The wallet app (ui.rs): opens in the browser, runs until the user quits.
/// This wallet's addresses, as `latens address --all` prints them.
struct Addresses {
    short: String,
    long: String,
    fingerprint: String,
}

fn app(nets: &[Net], key: &Path, genesis: &Path, data: &Path, peers: &[String], addr: Addresses, host_machine: bool, args: &[String], pass: &Option<String>) {
    let mut tb = [0u8; 16];
    getrandom::getrandom(&mut tb).expect("os randomness");
    let (nets_w, key_w, genesis_w, data_w, peers_w) =
        (nets.to_vec(), key.to_path_buf(), genesis.to_path_buf(), data.to_path_buf(), peers.to_vec());
    let updates = if host_machine { None } else { updates_for(nets, genesis, data, peers) };
    let (nets_s, peers_s) = (nets.to_vec(), peers.to_vec());
    let mut vk_cmd = Command::new(me());
    vk_cmd.args(["view-key", "--key"]).arg(key);
    let view_key = output_with_pass(vk_cmd, pass.as_deref())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let pass_w = pass.clone();
    let tor = tor_socks(nets);
    let cfg = crate::ui::Config {
        token: hex::encode(tb),
        address: addr.short,
        long_address: addr.long,
        fingerprint: addr.fingerprint,
        view_key,
        host_machine,
        wallet: Box::new(move |extra: &[String]| {
            let mut c = wallet_command(&nets_w, &key_w, &genesis_w, &data_w, &peers_w, extra);
            match mn::run_tied_output_stdin(&mut c, pass_w.as_deref()) {
                Ok(o) => (
                    o.status.success(),
                    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
                ),
                Err(e) => (false, format!("error: could not start the wallet: {e}")),
            }
        }),
        claim_code: Box::new(move |address: &str| {
            use crate::claim;
            claim::get_code(tor.clone(), &claim::claim_url(), address, &claim::public_roots())
        }),
        plain_backup: crate::keystore::plain_leftover(key).filter(|_| pass.is_some()).map(|p| p.display().to_string()),
        networks: Box::new(move || {
            nets_s
                .iter()
                .map(|n| crate::ui::NetStatus {
                    name: label(n.tier).to_string(),
                    text: status_text(n, !peers_of(&peers_s, n.tier).is_empty()),
                    state: if n.socks.is_none() { 2 } else { n.state.load(Ordering::SeqCst).min(2) },
                })
                .collect()
        }),
        on_quit: Box::new(|| {
            mn::kill_all();
            std::process::exit(0)
        }),
        open_browser: !args.iter().any(|a| a == "--no-browser") && std::env::var_os("LATENS_NO_BROWSER").is_none(),
        chain_id: chain_id_of(genesis),
        updates,
        release_keys: release_key_lines(data, genesis),
    };
    if let Err(e) = crate::ui::run(cfg) {
        eprintln!("could not start the wallet app ({e}); use `latens quickstart --text` for the text menu");
    }
}

/// The wallet's data folder next to the program. The public testnet keeps its own folder so a
/// testnet wallet never reuses a mainnet wallet key, chain cache or Tor state, even if someone
/// copies the testnet program into a mainnet Latens folder.
fn data_folder_name(chain_id: &str) -> &'static str {
    if chain_id == crate::chain::TESTNET_CHAIN_ID {
        "latens-testnet-data"
    } else {
        "latens-data"
    }
}

fn join_header(chain_id: &str) -> &'static str {
    if chain_id == crate::chain::MAINNET_CHAIN_ID {
        "=== Latens Mainnet Beta (unaudited; payments are final) ===\n"
    } else {
        "=== Latens TESTNET (test coins have no value; unaudited test software) ===\n"
    }
}

fn chain_id_of(genesis: &Path) -> String {
    crate::genesis::GenesisFile::load(genesis).map(|g| g.chain_id).unwrap_or_default()
}

fn join(args: &[String]) {
    let base = base_dir();
    let netdir = base.join("network");
    let genesis = netdir.join("genesis.json");
    let chain_id = chain_id_of(&genesis);
    let data = base.join(data_folder_name(&chain_id));
    std::fs::create_dir_all(&data).ok();
    println!("{}", join_header(&chain_id));
    if !genesis.exists() {
        fail("network/genesis.json is missing. Ask whoever invited you for their `network` folder and put it next to this program.");
    }
    let peers = read_peers(&netdir.join("peers.txt"));
    if peers.is_empty() {
        fail("network/peers.txt has no node addresses yet. The host must run \"Host Network\" once, then share the `network` folder.");
    }
    // An update the user asked for last time: put it in place before anything starts.
    if let (Ok(exe), Ok(spec)) = (std::env::current_exe(), crate::genesis::GenesisFile::load(&genesis).and_then(|g| g.to_spec())) {
        let id = hex::encode(spec.id());
        let dir = crate::update::dir_in(&data);
        // the real file, not a link to it: its folder is where the bundled Tor is
        let exe = exe.canonicalize().map(strip_verbatim).unwrap_or(exe);
        let tor_works = || managed_tor::bundled_tor().is_some_and(|t| managed_tor::starts(&t));
        if let Some(new) = crate::update::apply_staged(&exe, &dir, &id, env!("CARGO_PKG_VERSION"), &crate::update::release_keys(), &tor_works) {
            start_instead(&new);
        }
    }
    // Wallet key: the host's treasury on the host machine, otherwise our own.
    let host_key = base.join("host-secrets").join("treasury.wallet");
    let host_key_exists = host_key.exists();
    let mut just_made = false;
    let key = if host_key_exists {
        println!("(host machine: using the network treasury wallet)");
        host_key
    } else {
        let k = data.join("my.wallet");
        if !k.exists() {
            println!(
                "\nNo wallet on this computer yet.\n  1) Create a new wallet (you get a 24-word recovery phrase to write down)\n  2) Restore a wallet from its 24-word recovery phrase"
            );
            let sub = loop {
                match prompt("Type 1 or 2, then press Enter: ").trim() {
                    "1" => break "wallet-new",
                    "2" => break "wallet-restore",
                    _ => {}
                }
            };
            let ok = Command::new(me()).args([sub, "--out"]).arg(&k).status();
            if !matches!(ok, Ok(s) if s.success()) || !k.exists() {
                fail("No wallet was created. Start Latens again to try once more.");
            }
            just_made = true;
        }
        k
    };
    let pass = unlock_or_protect(&key, host_key_exists, just_made);
    let mut addr_cmd = Command::new(me());
    addr_cmd.args(["address", "--all", "--key"]).arg(&key).arg("--genesis").arg(&genesis);
    let addr_out = output_with_pass(addr_cmd, pass.as_deref())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let field = |name: &str| {
        addr_out
            .lines()
            .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    };
    // Short (128 hex, claims and older wallets) and long (v0.10, quantum-safe) forms.
    let addr = Addresses { short: field("short"), long: field("long"), fingerprint: field("fingerprint") };
    mn::install_exit_handler();
    println!("[i2p] starting the bundled I2P router...");
    let i2p = Net::new(Tier::I2p, i2p_for(&data, "wallet", None).map(|s| s.socks));
    // The wallet never starts Yggdrasil: it is encrypted but not anonymous (hosts would see a
    // stable address tied to this wallet, and direct Yggdrasil peers its real IP). Hosts and
    // validators still use it node-to-node.
    let tor = Net::new(Tier::Tor, tor_for(&data, "wallet", None, bridges_arg(args)).map(|t| t.0));
    let nets = [i2p, tor];
    if nets.iter().all(|n| n.socks.is_none()) {
        fail("Neither Tor nor I2P could be started.");
    }
    for n in &nets {
        probe_in_background(n, peers_of(&peers, n.tier));
        watch(n, peers_of(&peers, n.tier), Duration::from_secs(30));
    }
    // Default: the wallet app in the browser (it shows the connection live, so there is no
    // need to wait here). `--text` keeps the old text menu below.
    if !args.iter().any(|a| a == "--text") {
        app(&nets, &key, &genesis, &data, &peers, addr, host_key_exists, args, &pass);
        mn::kill_all();
        return;
    }
    // Wait until one network reaches a host node (a freshly started host can take a minute
    // or two on Tor, a few minutes on I2P).
    print!("Reaching the network over I2P and Tor");
    let _ = io::stdout().flush();
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(6 * 60) {
        let st: Vec<u8> = nets.iter().map(|n| n.state.load(Ordering::SeqCst)).collect();
        if st.contains(&1) || st.iter().all(|s| *s >= 2) {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
        print!(".");
        let _ = io::stdout().flush();
    }
    let any = nets.iter().any(|n| n.state.load(Ordering::SeqCst) == 1);
    println!(
        "{}",
        if any { " connected." } else { " no host node answered yet (is the host's \"Host Network\" window open?). You can still try." }
    );
    let show_status = || {
        println!("Networks:");
        for n in &nets {
            println!("{}", status_line(n, !peers_of(&peers, n.tier).is_empty()));
        }
    };
    show_status();
    let wallet = |extra: &[&str]| {
        let extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
        let mut c = wallet_command(&nets, &key, &genesis, &data, &peers, &extra);
        if let Some(p) = pass.as_deref() {
            match mn::run_tied_output_stdin(&mut c, Some(p)) {
                Ok(o) => {
                    print!("{}", String::from_utf8_lossy(&o.stdout));
                    eprint!("{}", String::from_utf8_lossy(&o.stderr));
                }
                Err(e) => println!("error: could not start the wallet: {e}"),
            }
        } else {
            let _ = mn::run_tied(&mut c);
        }
    };
    let shown = if addr.long.is_empty() { addr.short.clone() } else { addr.long.clone() };
    println!("\nYour address (give this to people who send you coins):\n{shown}\n");
    if !addr.fingerprint.is_empty() {
        println!("Fingerprint (read it to a payer to check the address): {}", addr.fingerprint);
        println!("For wallets older than v0.10, give the short address instead:\n{}\n", addr.short);
    }
    loop {
        println!("\n[1] Check balance   [2] Send coins   [3] Show my address   [4] Network status   [q] Quit");
        match prompt("> ").as_str() {
            "1" => {
                println!("Syncing (the first time takes a minute)...");
                wallet(&["balance"]);
            }
            "2" => {
                let to = prompt("Recipient address: ");
                let amount = prompt("Amount (LTNS): ");
                let mut fee = prompt("Fee (LTNS) [0.001]: ");
                if fee.is_empty() {
                    fee = "0.001".into();
                }
                if to.is_empty() || amount.is_empty() {
                    continue;
                }
                let short = if to.len() > 20 { format!("{}...{}", &to[..8], &to[to.len() - 8..]) } else { to.clone() };
                if !prompt(&format!("Send {amount} LTNS to {short} (fee {fee})? This cannot be undone. [y/N] ")).to_lowercase().starts_with('y') {
                    println!("Cancelled.");
                    continue;
                }
                wallet(&["send", "--to", &to, "--amount", &amount, "--fee", &fee]);
            }
            "3" => println!("{shown}\nfingerprint {}\nshort (older wallets): {}", addr.fingerprint, addr.short),
            "4" => show_status(),
            "q" | "Q" | "quit" | "exit" => break,
            _ => {}
        }
    }
    mn::kill_all();
}

#[cfg(test)]
mod claim_tests {
    use super::*;

    /// A network whose program is gone must not stay "connected" (the wallet would silently stop syncing).
    #[test]
    fn a_stopped_router_is_noticed() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let net = Net::new(Tier::I2p, Ok(at));
        net.state.store(1, Ordering::SeqCst);
        watch(&net, vec!["x:1".into()], Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(net.state.load(Ordering::SeqCst), 1, "still there");
        drop(l);
        let t = Instant::now();
        while net.state.load(Ordering::SeqCst) != STOPPED && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(status_text(&net, true).starts_with("stopped"));
        // back again: no longer "stopped"
        let _l = std::net::TcpListener::bind(at).unwrap();
        let t = Instant::now();
        while net.state.load(Ordering::SeqCst) == STOPPED && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(net.state.load(Ordering::SeqCst), STOPPED);
    }

    #[test]
    fn the_claim_only_ever_gets_tors_port() {
        let at = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
        let i2p = Net::new(Tier::I2p, Ok(at(4447)));
        assert_eq!(tor_socks(&[i2p.clone(), Net::new(Tier::Tor, Ok(at(9055)))]), Ok(at(9055)));
        assert!(tor_socks(&[i2p.clone(), Net::new(Tier::Tor, Err("blocked".into()))]).unwrap_err().contains("blocked"));
        assert!(tor_socks(&[i2p]).is_err(), "never another network's port");
    }

    #[test]
    fn testnet_wallet_keeps_its_own_data_folder() {
        assert_eq!(data_folder_name(crate::chain::MAINNET_CHAIN_ID), "latens-data");
        assert_eq!(data_folder_name(crate::chain::TESTNET_CHAIN_ID), "latens-testnet-data");
        assert_eq!(data_folder_name("latens-devnet"), "latens-data");
        assert!(join_header(crate::chain::MAINNET_CHAIN_ID).contains("Mainnet Beta"));
        assert!(join_header(crate::chain::TESTNET_CHAIN_ID).contains("TESTNET"));
        assert!(!join_header(crate::chain::MAINNET_CHAIN_ID).contains("TESTNET"));
    }
}
