//! The Latens wallet app (v0.9.6): `latens quickstart` opens this in your browser.
//!
//! A tiny web server that lives inside the program and talks ONLY to this computer
//! (127.0.0.1). The page it serves shows your balance, lets you send and receive, and shows
//! whether the program has reached the network. The page never talks to a website (its security
//! policy forbids it): it has no external scripts, fonts or images, and nothing about your wallet
//! leaves this machine except when you press the free-claim button (the program then asks the claim
//! website for a code, through Tor only: claim.rs) and through the normal Latens overlay (the same `latens wallet ...` child process the text
//! menu uses).
//!
//! Safety rules, all enforced here (std only, no new dependencies):
//!   * listens on 127.0.0.1 only, never on a LAN or public address;
//!   * every request must carry a random per-run token (in the URL you are given, then in a
//!     header), so another web page or program on this computer cannot drive your wallet;
//!   * the `Host` header must be this loopback address (blocks DNS-rebinding attacks);
//!   * only one wallet action runs at a time, so a double click cannot send twice;
//!   * `send` is validated again here (address with its typo check, amounts are plain decimals)
//!     before it reaches the wallet, and arguments are passed as separate argv entries
//!     (never through a shell);
//!   * the page is served with a strict Content-Security-Policy and `no-store`.

use crate::ai;
use crate::wallet::Address;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PAGE: &str = include_str!("ui.html");
const NETWORK_BANNER_MARK: &str = "<!--NETWORK-BANNER-->";
const NETWORK_NOTE_MARK: &str = "<!--NETWORK-NOTE-->";
const MAINNET_NOTE: &str = "Mainnet Beta (unaudited). Payments are final. Only use what you can afford to lose.";
const TESTNET_NOTE: &str = "This is a test network. These coins have no value.";
const GET_HEADING_MARK: &str = "<!--GET-HEADING-->";
const GET_NOTE_MARK: &str = "<!--GET-NOTE-->";
const CLAIM_HIDDEN_MARK: &str = "<!--CLAIM-HIDDEN-->";
const MAINNET_GET_HEADING: &str = "Buy or receive LTNS";
const MAINNET_GET_NOTE: &str = "Buy LTNS with SOL at https://buy.latensnetwork.com/ (use your short address from the Receive tab; that website opens in your normal browser, so it sees your internet connection together with the address you give it), or ask someone who has LTNS to send you some. Send them this request:";
const TESTNET_GET_HEADING: &str = "Get free test coins";
const TESTNET_GET_NOTE: &str = "Free test coins come from the Latens faucet bot on Telegram: <b>@LatensFaucetBot</b>. Copy your address from the Receive tab, then send the bot <code>/faucet</code> followed by a space and your address. You get 50 test LTNS, once a day. Test coins have no value. You can also ask someone who has test coins to send you some with this request:";
const DEVNET_GET_HEADING: &str = "Get test coins";
const DEVNET_GET_NOTE: &str = "This is a practice network, so there is nothing to buy. The person running the network can send you coins. Send them this request:";
const TESTNET_BANNER: &str =
    "<p class=\"testnet-banner\" role=\"alert\"><b>TESTNET</b> &ndash; test coins have no value. Unaudited test software.</p>";

/// The wallet page for this network. Mainnet gets the Mainnet Beta note; every other chain
/// (the public testnet, practice networks) gets the TESTNET banner and "TESTNET" in the title.
fn page_for(chain_id: &str) -> String {
    if chain_id == crate::chain::MAINNET_CHAIN_ID {
        PAGE.replace(NETWORK_BANNER_MARK, "")
            .replace(NETWORK_NOTE_MARK, MAINNET_NOTE)
            .replace(CLAIM_HIDDEN_MARK, "")
            .replace(GET_HEADING_MARK, MAINNET_GET_HEADING)
            .replace(GET_NOTE_MARK, MAINNET_GET_NOTE)
    } else {
        // Free claims exist only on mainnet (the claim website issues mainnet vouchers).
        let (heading, note) = if chain_id == crate::chain::TESTNET_CHAIN_ID {
            (TESTNET_GET_HEADING, TESTNET_GET_NOTE)
        } else {
            (DEVNET_GET_HEADING, DEVNET_GET_NOTE)
        };
        PAGE.replace(NETWORK_BANNER_MARK, TESTNET_BANNER)
            .replace(NETWORK_NOTE_MARK, TESTNET_NOTE)
            .replace(CLAIM_HIDDEN_MARK, " hidden")
            .replace(GET_HEADING_MARK, heading)
            .replace(GET_NOTE_MARK, note)
            .replace("<title>Latens</title>", "<title>Latens TESTNET</title>")
    }
}
const PREFERRED_PORT: u16 = 9780;
const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 4 * 1024;
/// Re-check the balance this often while connected.
const AUTO_REFRESH: Duration = Duration::from_secs(120);
/// The same while a payment is on its way (each check also sends it again if it is in no block yet).
const PENDING_REFRESH: Duration = Duration::from_secs(45);

/// One overlay network as the page shows it.
pub struct NetStatus {
    pub name: String,
    pub text: String,
    /// 0 = connecting, 1 = reached a host node, 2 = not available / gave up.
    pub state: u8,
}

pub struct Config {
    /// Random per-run secret; part of the URL we open.
    pub token: String,
    /// This wallet's short receiving address (128 hex chars): free claims and wallets older
    /// than v0.10 use it.
    pub address: String,
    /// The v0.10 long (quantum-safe) address, `ltnsqr...` (testnet `ltnsq...`); empty if unknown.
    pub long_address: String,
    /// 16-character fingerprint of the long address, e.g. "abcd-efgh-ijkl-mnop".
    pub fingerprint: String,
    /// The wallet's viewing key (`latens-view2:...`): shown only when the user asks for it.
    pub view_key: String,
    /// True when this computer holds the network treasury wallet.
    pub host_machine: bool,
    /// Runs `latens wallet ... <extra args>` and returns (exit ok, stdout+stderr).
    pub wallet: Box<dyn Fn(&[String]) -> (bool, String) + Send + Sync>,
    /// Gets a free-claim code made for this address (claim.rs: through Tor, or an error for the page).
    pub claim_code: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,
    /// An unprotected copy of the wallet key left next to the protected file by an older Latens.
    pub plain_backup: Option<String>,
    pub networks: Box<dyn Fn() -> Vec<NetStatus> + Send + Sync>,
    /// Called when the user presses Quit (should stop the routers and exit).
    pub on_quit: Box<dyn Fn() + Send + Sync>,
    pub open_browser: bool,
    /// The network's chain id (from genesis.json). Anything other than mainnet shows a red
    /// TESTNET banner and "TESTNET" in the tab title.
    pub chain_id: String,
    /// Wallet updates; None on the host's own machine.
    pub updates: Option<Updates>,
    /// Fingerprints of the release keys built into this program (About text).
    pub release_keys: Vec<String>,
}

/// See update.rs. `check` and `download` take a while; the app calls them on their own threads.
pub struct Updates {
    /// Asks the nodes. Ok(None) = this is the newest version.
    pub check: Box<dyn Fn() -> Result<Option<Offer>, String> + Send + Sync>,
    pub download: Box<dyn Fn() -> Result<(), String> + Send + Sync>,
    /// Bytes downloaded so far.
    pub have: Box<dyn Fn() -> u64 + Send + Sync>,
    /// Stops everything and starts Latens again (which puts the new program in place).
    pub restart: Box<dyn Fn() + Send + Sync>,
    /// Check by itself? (Off when latens-data/no-update-check exists.)
    pub auto: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Offer {
    pub version: String,
    pub notes: String,
    pub min_height: u64,
    pub size: u64,
    /// The one-click update can't do this one: the full download is needed.
    pub full: bool,
}

#[derive(Default)]
struct UpdState {
    offer: Option<Offer>,
    /// "" | "checking" | "downloading" | "ready"
    step: &'static str,
    message: String,
    failed: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Balance {
    pub mode: String,
    pub height: u64,
    /// Decimal LTNS exactly as the wallet prints it, e.g. "2990000" or "12.5".
    pub amount: String,
    pub pending: u64,
}

#[derive(Default)]
struct Job {
    kind: &'static str, // "", "refresh", "send", "tool"
    running: bool,
    ok: bool,
    message: String,
}

#[derive(Default)]
struct AiJob {
    running: bool,
    ok: bool,
    text: String,
}

#[derive(Default)]
struct State {
    ai: AiJob,
    balance: Option<Balance>,
    balance_at: Option<Instant>,
    balance_unix: u64,
    job: Job,
    /// Something about the coins the user must see (a payment cancelled at the quantum-safe switch).
    notice: String,
    log: String,
    upd: UpdState,
    /// Set after a send so the next auto-refresh happens right away.
    stale: bool,
}

struct Shared {
    cfg: Config,
    st: Mutex<State>,
    busy: AtomicBool,
    ai_busy: AtomicBool,
    claim_busy: AtomicBool,
    port: u16,
}

// ---------------------------------------------------------------------------------------
// parsing / validation (pure, unit-tested)
// ---------------------------------------------------------------------------------------

/// The wallet's line about payments cancelled at the quantum-safe switch, if it printed one.
pub fn switch_notice(out: &str) -> String {
    out.lines().filter_map(|l| l.trim().strip_prefix("[wallet] ")).find(|l| l.contains(crate::wallet::CANCELLED_AT_SWITCH)).unwrap_or_default().to_string()
}

/// Reads the wallet's status line:
/// `[wallet] online | height 12 | balance 2990000 LTNS | pending sends 0`
pub fn parse_wallet_line(out: &str) -> Option<Balance> {
    for line in out.lines().rev() {
        let Some(rest) = line.trim().strip_prefix("[wallet] ") else { continue };
        let parts: Vec<&str> = rest.split(" | ").collect();
        if parts.len() != 4 {
            continue;
        }
        let height = parts[1].strip_prefix("height ").and_then(|h| h.trim().parse::<u64>().ok());
        let amount = parts[2].strip_prefix("balance ").and_then(|b| b.strip_suffix(" LTNS"));
        let pending = parts[3].strip_prefix("pending sends ").and_then(|p| p.trim().parse::<u64>().ok());
        if let (Some(height), Some(amount), Some(pending)) = (height, amount, pending) {
            if is_decimal(amount) {
                return Some(Balance { mode: parts[0].to_string(), height, amount: amount.to_string(), pending });
            }
        }
    }
    None
}

/// "12", "12.5", "0.000000001": digits with at most 9 decimals (same rule as the wallet).
pub fn is_decimal(s: &str) -> bool {
    let (w, f) = s.split_once('.').unwrap_or((s, ""));
    !(w.is_empty() && f.is_empty())
        && w.len() <= 20
        && f.len() <= 9
        && w.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit())
}

fn is_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0' || b == b'.')
}

/// Why an address was refused, for the page.
fn address_problem(e: &str) -> String {
    format!("Nothing was sent: {e}.")
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `a=1&b=two` -> value of `key`.
pub fn form_value(body: &str, key: &str) -> Option<String> {
    body.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (pct_decode(k) == key).then(|| pct_decode(v).trim().to_string())
    })
}

/// What happened on a send, in words for the page: (ok, message).
pub fn summarize_send(ok: bool, out: &str) -> (bool, String) {
    let find = |needle: &str| out.lines().find(|l| l.contains(needle)).map(|l| l.trim().to_string());
    if find("submitted into the Dandelion stem").is_some() {
        return (true, "Sent. It is on its way into a block (about a minute). Keep Latens open until it no longer says \"pending\".".into());
    }
    if find("tx saved to the outbox").is_some() {
        return (
            true,
            "Saved, but not confirmed yet: the network did not answer. Latens keeps trying while it is open, so leave it open. Don't send it again.".into(),
        );
    }
    if let Some(l) = out.lines().rev().find_map(|l| l.trim().strip_prefix("error: ").map(str::to_string)) {
        let msg = match l.as_str() {
            m if m.contains("InsufficientFunds") => "Not enough coins. Remember the fee is added to the amount.".to_string(),
            m if m.contains("bad --to") => "That address is not valid.".to_string(),
            m if m.contains("fee below relay minimum") => "The fee is too low. Use at least 0.001.".to_string(),
            m => format!("The wallet refused: {m}"),
        };
        return (false, msg);
    }
    if ok {
        (true, "Done.".into())
    } else {
        (false, "The wallet stopped before finishing. Open technical details to see why.".into())
    }
}

/// What a received / receipt / verify action printed, in words for the page: (ok, text).
pub fn summarize_tool(ok: bool, out: &str) -> (bool, String) {
    if let Some(l) = out.lines().rev().find_map(|l| l.trim().strip_prefix("error: ").map(str::to_string)) {
        return (false, l);
    }
    let keep: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter_map(|l| {
            if l.starts_with("latens-proof1:") {
                return Some(l.to_string());
            }
            ["[received] ", "[receipt] ", "[verified] "].iter().find_map(|tag| l.strip_prefix(tag).map(str::to_string))
        })
        .collect();
    if !keep.is_empty() {
        (ok, keep.join("\n"))
    } else if ok {
        (true, "Done. Nothing to show.".into())
    } else {
        (false, "The wallet stopped before finishing. Open technical details to see why.".into())
    }
}

/// What a claim printed, in words for the page: (ok, text).
pub fn summarize_claim(ok: bool, out: &str) -> (bool, String) {
    if out.contains("claim submitted") {
        return (
            true,
            "Claim sent! Once it is in a block, your 5 free LTNS unlock over 4 weeks: 1.25 LTNS each week, \
             starting one week from now. Nothing else to do; just open Latens now and then."
                .into(),
        );
    }
    if let Some(l) = out.lines().rev().find_map(|l| l.trim().strip_prefix("error: ").map(str::to_string)) {
        let msg = match l.as_str() {
            m if m.contains("VoucherUsed") => "This code was already used. Each code works once.",
            m if m.contains("OwnerAlreadyClaimed") => "This wallet already claimed its free LTNS. Each wallet can claim once.",
            m if m.contains("PoolExhausted") => "All 10,000 free claims have been given out. Sorry!",
            m if m.contains("BadSignature") => {
                "This code doesn't match this wallet. Codes are made for one exact address: \
                 check you sent the address shown on your Receive tab, and that you pasted the whole code."
            }
            m if m.contains("NonCanonicalOwner") => "This wallet's address can't claim. Make a new wallet and ask for a new code.",
            m if m.contains("no reachable peer") => "You are offline. Wait until Latens reaches the network, then try again.",
            m if m.contains("bad --voucher") || m.contains("bad voucher") => "That code is not complete. Paste the whole code, with the : in the middle.",
            m if m.contains("could not submit") => "The network did not take the claim. Try again in a few minutes.",
            _ => return (false, format!("The wallet refused: {l}")),
        };
        return (false, msg.to_string());
    }
    if ok {
        (true, "Done.".into())
    } else {
        (false, "The wallet stopped before finishing. Open technical details to see why.".into())
    }
}

/// A free-claim code: 64 hex (voucher id) ':' 128 hex (signature).
pub fn is_voucher(s: &str) -> bool {
    match s.split_once(':') {
        Some((id, sig)) => {
            id.len() == 64 && sig.len() == 128 && id.bytes().chain(sig.bytes()).all(|b| b.is_ascii_hexdigit())
        }
        None => false,
    }
}

/// A payment reference as the wallet accepts it (see `wallet::parse_payment_id`).
pub fn is_reference(s: &str) -> bool {
    crate::wallet::parse_payment_id(s).is_some()
}

/// A payment proof as the wallet prints it: `latens-proof1:` + 234 hex characters.
pub fn is_proof(s: &str) -> bool {
    s.strip_prefix("latens-proof1:").is_some_and(|h| h.len() == 234 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

// ---------------------------------------------------------------------------------------
// JSON (hand written: the output is small and fixed)
// ---------------------------------------------------------------------------------------

fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '<' | '>' | '&' | '\'' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn tail_lines(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.lines().collect();
    v[v.len().saturating_sub(n)..].join("\n")
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn upd_json(sh: &Shared, u: &UpdState) -> String {
    let Some(up) = &sh.cfg.updates else { return "null".into() };
    let offer = match &u.offer {
        Some(o) => format!(
            "{{\"version\":{},\"notes\":{},\"min_height\":{},\"size\":{},\"full\":{}}}",
            jstr(&o.version), jstr(&o.notes), o.min_height, o.size, o.full
        ),
        None => "null".into(),
    };
    format!(
        "{{\"offer\":{offer},\"step\":{},\"have\":{},\"message\":{},\"failed\":{}}}",
        jstr(u.step),
        if u.step == "downloading" { (up.have)() } else { 0 },
        jstr(&u.message),
        u.failed
    )
}

fn state_json(sh: &Shared) -> String {
    let nets = (sh.cfg.networks)();
    let st = sh.st.lock().unwrap();
    let nets_json = nets
        .iter()
        .map(|n| format!("{{\"name\":{},\"text\":{},\"state\":{}}}", jstr(&n.name), jstr(&n.text), n.state))
        .collect::<Vec<_>>()
        .join(",");
    let bal = match &st.balance {
        Some(b) => format!(
            "{{\"amount\":{},\"height\":{},\"pending\":{},\"mode\":{},\"age\":{}}}",
            jstr(&b.amount),
            b.height,
            b.pending,
            jstr(&b.mode),
            now_unix().saturating_sub(st.balance_unix)
        ),
        None => "null".into(),
    };
    format!(
        "{{\"address\":{},\"address_checked\":{},\"long_address\":{},\"fingerprint\":{},\"plain_backup\":{},\"notice\":{},\"host\":{},\"networks\":[{}],\"balance\":{},\"job\":{{\"kind\":{},\"running\":{},\"ok\":{},\"message\":{}}},\"version\":\"{}\",\"release_keys\":[{}],\"update\":{},\"ai\":{{\"running\":{},\"ok\":{},\"text\":{}}},\"log\":{}}}",
        jstr(&sh.cfg.address),
        jstr(&Address::from_hex(&sh.cfg.address).map(|a| a.to_checked()).unwrap_or_default()),
        jstr(&sh.cfg.long_address),
        jstr(&sh.cfg.fingerprint),
        jstr(sh.cfg.plain_backup.as_deref().unwrap_or_default()),
        jstr(&st.notice),
        sh.cfg.host_machine,
        nets_json,
        bal,
        jstr(st.job.kind),
        st.job.running,
        st.job.ok,
        jstr(&st.job.message),
        env!("CARGO_PKG_VERSION"),
        sh.cfg.release_keys.iter().map(|k| jstr(k)).collect::<Vec<_>>().join(","),
        upd_json(sh, &st.upd),
        st.ai.running,
        st.ai.ok,
        jstr(&st.ai.text),
        jstr(&tail_lines(&st.log, 40)),
    )
}

// ---------------------------------------------------------------------------------------
// wallet jobs
// ---------------------------------------------------------------------------------------

/// Starts a wallet action on its own thread. Returns false if one is already running.
fn start_job(sh: &Arc<Shared>, kind: &'static str, args: Vec<String>) -> bool {
    if sh.busy.swap(true, Ordering::SeqCst) {
        return false;
    }
    {
        let mut st = sh.st.lock().unwrap();
        st.job = Job { kind, running: true, ok: false, message: String::new() };
    }
    let sh = sh.clone();
    std::thread::spawn(move || {
        let (ok, out) = (sh.cfg.wallet)(&args);
        let mut st = sh.st.lock().unwrap();
        if let Some(b) = parse_wallet_line(&out) {
            st.balance = Some(b);
            st.balance_at = Some(Instant::now());
            st.balance_unix = now_unix();
            st.notice = switch_notice(&out);
        }
        st.log = out.clone();
        st.job = match kind {
            "send" => {
                let (ok, message) = summarize_send(ok, &out);
                // This payment was saved after the balance line was printed, so count it in: the page must say
                // "pending" (and warn before stopping) from now on, not only after the next check.
                if let Some(b) = st.balance.as_mut().filter(|_| ok) {
                    b.pending += 1;
                }
                st.stale = true;
                Job { kind, running: false, ok, message }
            }
            "tool" => {
                let (ok, message) = summarize_tool(ok, &out);
                Job { kind, running: false, ok, message }
            }
            "claim" => {
                let (ok, message) = summarize_claim(ok, &out);
                Job { kind, running: false, ok, message }
            }
            _ => {
                let got = parse_wallet_line(&out).is_some();
                Job {
                    kind,
                    running: false,
                    ok: got,
                    message: if got { String::new() } else { "Could not read your balance. Open technical details to see why.".into() },
                }
            }
        };
        drop(st);
        sh.busy.store(false, Ordering::SeqCst);
    });
    true
}

/// Checks for an update, or downloads the one on offer, on its own thread. False = already at it
/// (or nothing to do).
fn start_update(sh: &Arc<Shared>, download: bool) -> bool {
    if sh.cfg.updates.is_none() {
        return false;
    }
    {
        let mut st = sh.st.lock().unwrap();
        let can = st.upd.step.is_empty() && (!download || st.upd.offer.as_ref().is_some_and(|o| !o.full));
        if !can {
            return false;
        }
        st.upd = UpdState { offer: st.upd.offer.take(), step: if download { "downloading" } else { "checking" }, ..Default::default() };
    }
    let sh = sh.clone();
    std::thread::spawn(move || {
        let up = sh.cfg.updates.as_ref().expect("checked above");
        if download {
            let r = (up.download)();
            let u = &mut sh.st.lock().unwrap().upd;
            match r {
                Ok(()) => u.step = "ready",
                Err(e) => {
                    u.step = "";
                    u.failed = true;
                    u.message = format!("The update did not work: {e}. Your wallet is unchanged.");
                }
            }
        } else {
            let r = (up.check)();
            let u = &mut sh.st.lock().unwrap().upd;
            u.step = "";
            match r {
                Ok(Some(o)) => u.offer = Some(o),
                Ok(None) => {
                    u.offer = None;
                    u.message = "You have the newest version.".into();
                }
                Err(e) if e.starts_with(crate::update::NO_NEWS) => {
                    u.offer = None;
                    u.message = e;
                }
                Err(_) => {
                    u.failed = true;
                    u.message = "Could not check for updates right now.".into();
                }
            }
        }
    });
    true
}

/// First check once the wallet has synced, then every 6 hours.
fn update_loop(sh: Arc<Shared>) {
    while sh.st.lock().unwrap().balance.is_none() {
        std::thread::sleep(Duration::from_secs(5));
    }
    loop {
        start_update(&sh, false);
        std::thread::sleep(Duration::from_secs(6 * 3600));
    }
}

fn auto_refresh_loop(sh: Arc<Shared>) {
    loop {
        std::thread::sleep(Duration::from_secs(2));
        if sh.busy.load(Ordering::SeqCst) {
            continue;
        }
        let connected = (sh.cfg.networks)().iter().any(|n| n.state == 1);
        let due = {
            let st = sh.st.lock().unwrap();
            let every = if st.balance.as_ref().is_some_and(|b| b.pending > 0) { PENDING_REFRESH } else { AUTO_REFRESH };
            st.stale || st.balance_at.map_or(true, |t| t.elapsed() >= every)
        };
        if connected && due {
            sh.st.lock().unwrap().stale = false;
            start_job(&sh, "refresh", vec!["balance".into()]);
        }
    }
}

// ---------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------

struct Req {
    method: String,
    path: String,
    query: String,
    host: String,
    token: String,
    body: String,
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn read_req(s: &mut TcpStream) -> Option<Req> {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEADER {
            return None;
        }
        let n = s.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let (path, query) = target.split_once('?').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((target, String::new()));
    let (mut host, mut token, mut len) = (String::new(), String::new(), 0usize);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "host" => host = v.trim().to_string(),
                "x-latens-token" => token = v.trim().to_string(),
                "content-length" => len = v.trim().parse().unwrap_or(usize::MAX),
                _ => {}
            }
        }
    }
    if len > MAX_BODY {
        return None;
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(len);
    Some(Req { method, path, query, host, token, body: String::from_utf8_lossy(&body).into_owned() })
}

fn respond(s: &mut TcpStream, code: u16, ctype: &str, body: &str) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body.as_bytes());
}

fn json(s: &mut TcpStream, code: u16, body: &str) {
    respond(s, code, "application/json; charset=utf-8", body);
}

fn handle(sh: Arc<Shared>, mut s: TcpStream) {
    let Some(r) = read_req(&mut s) else { return };
    let host_ok = r.host == format!("127.0.0.1:{}", sh.port) || r.host == format!("localhost:{}", sh.port);
    if !host_ok {
        return respond(&mut s, 403, "text/plain", "forbidden");
    }
    if r.method == "GET" && r.path == "/" {
        let t = r.query.split('&').find_map(|kv| kv.strip_prefix("t=")).unwrap_or("");
        if !ct_eq(t, &sh.cfg.token) {
            return respond(
                &mut s,
                403,
                "text/plain; charset=utf-8",
                "This link is missing its key. Open the address shown in the Latens window.",
            );
        }
        return respond(&mut s, 200, "text/html; charset=utf-8", &page_for(&sh.cfg.chain_id));
    }
    if !r.path.starts_with("/api/") {
        return respond(&mut s, 404, "text/plain", "not found");
    }
    if !ct_eq(&r.token, &sh.cfg.token) {
        return json(&mut s, 403, "{\"error\":\"bad token\"}");
    }
    match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/api/state") => json(&mut s, 200, &state_json(&sh)),
        ("POST", "/api/refresh") => {
            if start_job(&sh, "refresh", vec!["balance".into()]) {
                json(&mut s, 200, "{\"started\":true}")
            } else {
                json(&mut s, 409, "{\"error\":\"busy\"}")
            }
        }
        ("POST", "/api/send") => {
            let to = form_value(&r.body, "to").unwrap_or_default();
            let amount = form_value(&r.body, "amount").unwrap_or_default();
            let fee = form_value(&r.body, "fee").unwrap_or_default();
            let reference = form_value(&r.body, "ref").unwrap_or_default();
            let to = match Address::parse(&to) {
                Ok((a, _)) => a.to_text(), // one clean form: the long one as it is, else the plain 128 hex
                Err(e) => return json(&mut s, 400, &format!("{{\"error\":{}}}", jstr(&address_problem(e)))),
            };
            let problem = if !is_decimal(&amount) || is_zero(&amount) {
                Some("Enter an amount greater than zero, like 5 or 0.25.")
            } else if !is_decimal(&fee) {
                Some("Enter a fee like 0.1.")
            } else if !reference.is_empty() && !is_reference(&reference) {
                Some("The reference can have 1 to 16 letters, numbers, dots, dashes or underscores (for example trade-5).")
            } else {
                None
            };
            if let Some(p) = problem {
                return json(&mut s, 400, &format!("{{\"error\":{}}}", jstr(p)));
            }
            let mut args: Vec<String> =
                vec!["send".into(), "--to".into(), to, "--amount".into(), amount, "--fee".into(), fee];
            if !reference.is_empty() {
                args.push("--invoice".into());
                args.push(reference);
            }
            if start_job(&sh, "send", args) {
                json(&mut s, 200, "{\"started\":true}")
            } else {
                json(&mut s, 409, "{\"error\":\"Another action is still running. Wait for it to finish.\"}")
            }
        }
        ("POST", "/api/address") => match Address::parse(&form_value(&r.body, "to").unwrap_or_default()) {
            // for the page's Review step: is it a whole address, could a typo have been caught, and its
            // fingerprint to compare with the receiver
            Ok((a, checked)) => json(
                &mut s,
                200,
                &format!("{{\"checked\":{checked},\"long\":{},\"fingerprint\":{}}}", a.kem_pk.is_some(), jstr(&a.fingerprint())),
            ),
            Err(e) => json(&mut s, 400, &format!("{{\"error\":{}}}", jstr(&address_problem(e)))),
        },
        ("POST", "/api/claim") => {
            let code: String = form_value(&r.body, "voucher").unwrap_or_default().split_whitespace().collect();
            if !is_voucher(&code) {
                return json(
                    &mut s,
                    400,
                    "{\"error\":\"That is not a claim code. A code is two long parts made of 0-9 and a-f, with a : in the middle. Paste the whole thing.\"}",
                );
            }
            if start_job(&sh, "claim", vec!["claim".into(), "--voucher".into(), code.to_ascii_lowercase()]) {
                json(&mut s, 200, "{\"started\":true}")
            } else {
                json(&mut s, 409, "{\"error\":\"Another action is still running. Wait for it to finish.\"}")
            }
        }
        ("POST", "/api/claim/code") => {
            // Asks the claim website for a code, through Tor only (claim.rs). Takes about a minute.
            if sh.claim_busy.swap(true, Ordering::SeqCst) {
                return json(&mut s, 409, "{\"error\":\"Already asking for a claim code. Wait a moment.\"}");
            }
            let r = (sh.cfg.claim_code)(&sh.cfg.address);
            sh.claim_busy.store(false, Ordering::SeqCst);
            match r {
                Ok(code) => json(&mut s, 200, &format!("{{\"voucher\":{}}}", jstr(&code))),
                Err(e) => json(&mut s, 400, &format!("{{\"error\":{}}}", jstr(&e))),
            }
        }
        ("GET", "/api/viewkey") => json(&mut s, 200, &format!("{{\"viewkey\":{}}}", jstr(&sh.cfg.view_key))),
        ("POST", "/api/received") | ("POST", "/api/receipt") | ("POST", "/api/verify") => {
            let id = form_value(&r.body, "id").unwrap_or_default();
            let proof = form_value(&r.body, "proof").unwrap_or_default();
            let mut args: Vec<String> = Vec::new();
            match r.path.as_str() {
                "/api/verify" => {
                    if !is_proof(&proof) {
                        return json(&mut s, 400, "{\"error\":\"That does not look like a Latens receipt. It starts with latens-proof1: and has no spaces.\"}");
                    }
                    // Check the receipt is for a payment to THIS wallet: without --to, a customer
                    // could show a receipt for a payment they made to themselves.
                    args.extend([
                        "verify-receipt".to_string(),
                        "--proof".to_string(),
                        proof,
                        "--to".to_string(),
                        sh.cfg.address.clone(),
                    ]);
                }
                path => {
                    if !id.is_empty() && !is_reference(&id) {
                        return json(&mut s, 400, "{\"error\":\"The reference can have 1 to 16 letters, numbers, dots, dashes or underscores.\"}");
                    }
                    args.push(if path == "/api/received" { "received" } else { "receipt" }.to_string());
                    if !id.is_empty() {
                        args.extend(["--invoice".to_string(), id]);
                    }
                }
            }
            if start_job(&sh, "tool", args) {
                json(&mut s, 200, "{\"started\":true}")
            } else {
                json(&mut s, 409, "{\"error\":\"Another action is still running. Wait for it to finish.\"}")
            }
        }
        ("POST", "/api/ask") => {
            let q = form_value(&r.body, "q").unwrap_or_default();
            if let Err(why) = ai::guard(&q) {
                return json(&mut s, 400, &format!("{{\"error\":{}}}", jstr(&why)));
            }
            if sh.ai_busy.swap(true, Ordering::SeqCst) {
                return json(&mut s, 409, "{\"error\":\"The helper is still answering. Wait a moment.\"}");
            }
            {
                let mut st = sh.st.lock().unwrap();
                st.ai = AiJob { running: true, ok: false, text: String::new() };
            }
            let sh2 = sh.clone();
            std::thread::spawn(move || {
                let res = ai::Ai::from_env().ask(&q);
                let mut st = sh2.st.lock().unwrap();
                st.ai = match res {
                    Ok(t) => AiJob { running: false, ok: true, text: t },
                    Err(e) => AiJob { running: false, ok: false, text: e },
                };
                drop(st);
                sh2.ai_busy.store(false, Ordering::SeqCst);
            });
            json(&mut s, 200, "{\"started\":true}")
        }
        ("POST", "/api/update/check") | ("POST", "/api/update/get") => {
            if start_update(&sh, r.path.ends_with("get")) {
                json(&mut s, 200, "{\"started\":true}")
            } else {
                json(&mut s, 409, "{\"error\":\"busy\"}")
            }
        }
        ("POST", "/api/update/restart") => {
            // never in the middle of a payment
            if sh.st.lock().unwrap().upd.step != "ready" {
                return json(&mut s, 409, "{\"error\":\"The update is not ready.\"}");
            }
            if sh.busy.swap(true, Ordering::SeqCst) {
                return json(&mut s, 409, "{\"error\":\"The wallet is busy. Try again in a moment.\"}");
            }
            json(&mut s, 200, "{\"bye\":true}");
            let _ = s.flush();
            drop(s);
            if let Some(u) = &sh.cfg.updates {
                (u.restart)();
            }
        }
        ("POST", "/api/quit") => {
            json(&mut s, 200, "{\"bye\":true}");
            let _ = s.flush();
            (sh.cfg.on_quit)();
        }
        _ => respond(&mut s, 405, "text/plain", "method not allowed"),
    }
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let c = Command::new("open").arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    #[cfg(windows)]
    let c = {
        use std::os::windows::process::CommandExt;
        Command::new("cmd").args(["/C", "start", ""]).arg(url).creation_flags(0x0800_0000).spawn()
    };
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    let c = Command::new("xdg-open").arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    let _ = c;
}

/// Starts the app and serves it until the user quits. Call from the main thread.
pub fn run(cfg: Config) -> io::Result<()> {
    crate::wallet::set_network(&cfg.chain_id);
    let listener = TcpListener::bind(("127.0.0.1", PREFERRED_PORT)).or_else(|_| TcpListener::bind(("127.0.0.1", 0)))?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}/?t={}", cfg.token);
    let open = cfg.open_browser;
    let sh = Arc::new(Shared { cfg, st: Mutex::new(State::default()), busy: AtomicBool::new(false), ai_busy: AtomicBool::new(false), claim_busy: AtomicBool::new(false), port });
    println!("\nLatens is open in your browser. If it did not open, copy this address into your browser:\n  {url}\n");
    println!("Keep this window open while you use Latens. Press Ctrl-C here (or Quit in the app) to stop.");
    if open {
        open_in_browser(&url);
    }
    let bg = sh.clone();
    std::thread::spawn(move || auto_refresh_loop(bg));
    if sh.cfg.updates.as_ref().is_some_and(|u| u.auto) {
        let bg = sh.clone();
        std::thread::spawn(move || update_loop(bg));
    }
    for conn in listener.incoming() {
        if let Ok(s) = conn {
            let sh = sh.clone();
            std::thread::spawn(move || handle(sh, s));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testnet_banner_only_off_mainnet() {
        let main = page_for(crate::chain::MAINNET_CHAIN_ID);
        assert!(main.contains(MAINNET_NOTE));
        assert!(!main.contains("TESTNET") && !main.contains(TESTNET_NOTE) && !main.contains("<!--NETWORK-"));
        assert!(main.contains("<title>Latens</title>"));
        assert!(main.contains(MAINNET_GET_NOTE) && main.contains("<div id=\"claim-block\">") && !main.contains("<!--"));
        let tn = page_for(crate::chain::TESTNET_CHAIN_ID);
        assert!(tn.contains(TESTNET_GET_NOTE) && tn.contains("@LatensFaucetBot") && !tn.contains("buy.latensnetwork"));
        assert!(tn.contains("<div id=\"claim-block\" hidden>"));
        let dev = page_for("latens-devnet");
        assert!(dev.contains(DEVNET_GET_NOTE) && !dev.contains("LatensFaucetBot") && dev.contains("<div id=\"claim-block\" hidden>"));
        for id in [crate::chain::TESTNET_CHAIN_ID, "latens-devnet", ""] {
            let p = page_for(id);
            assert!(p.contains(TESTNET_BANNER) && p.contains(TESTNET_NOTE), "{id}");
            assert!(p.contains("<title>Latens TESTNET</title>"), "{id}");
            assert!(!p.contains(MAINNET_NOTE) && !p.contains("<!--"), "{id}");
            assert!(p.contains("MINFEE = 1000000n") && p.contains("value=\"0.001\""), "{id}: page fee default must match MIN_RELAY_FEE");
        }
    }

    #[test]
    fn a_payment_cancelled_at_the_switch_is_shown() {
        let out = format!("[wallet] 1 {}. The coins are back.\n[wallet] online | height 9 | balance 1 LTNS | pending sends 0", crate::wallet::CANCELLED_AT_SWITCH);
        assert!(switch_notice(&out).starts_with("1 payment(s)"));
        assert_eq!(switch_notice("[wallet] online | height 9 | balance 1 LTNS | pending sends 0"), "");
    }

    #[test]
    fn claim_codes_and_messages() {
        let good = format!("{}:{}", "a".repeat(64), "B".repeat(128));
        assert!(is_voucher(&good));
        assert!(!is_voucher(&"a".repeat(64)));
        assert!(!is_voucher(&format!("{}:{}", "a".repeat(63), "b".repeat(128))));
        assert!(!is_voucher(&format!("{}:{}x", "a".repeat(64), "b".repeat(127))));
        let (ok, m) = summarize_claim(true, "[wallet] claim submitted: 5 LTNS unlock over 28 days once it is in a block");
        assert!(ok && m.contains("1.25 LTNS each week"));
        for (err, want) in [
            ("VoucherUsed", "already used"),
            ("OwnerAlreadyClaimed", "already claimed"),
            ("PoolExhausted", "10,000"),
            ("BadSignature", "doesn't match this wallet"),
        ] {
            let out = format!("error: this voucher cannot be redeemed by this wallet: {err}\n");
            let (ok, m) = summarize_claim(false, &out);
            assert!(!ok && m.contains(want), "{err}: {m}");
        }
        let (ok, m) = summarize_claim(false, "error: no reachable peer: connect to a node to submit the claim\n");
        assert!(!ok && m.contains("offline"));
    }

    #[test]
    fn reads_the_wallet_status_line() {
        let out = "[zk] deriving...\n[wallet] synced 3 new block(s) (tier 3 tor ok x2)\n[wallet] online | height 12 | balance 2990000 LTNS | pending sends 0\n";
        let b = parse_wallet_line(out).unwrap();
        assert_eq!((b.mode.as_str(), b.height, b.amount.as_str(), b.pending), ("online", 12, "2990000", 0));
        let off = "[wallet] OFFLINE (cached chain) | height 7 | balance 0.000001 LTNS | pending sends 2";
        let b = parse_wallet_line(off).unwrap();
        assert_eq!((b.mode.as_str(), b.amount.as_str(), b.pending), ("OFFLINE (cached chain)", "0.000001", 2));
        assert!(parse_wallet_line("[wallet] online | height x | balance 1 LTNS | pending sends 0").is_none());
        assert!(parse_wallet_line("[wallet] online | height 1 | balance <b>1</b> LTNS | pending sends 0").is_none());
        assert!(parse_wallet_line("nothing here").is_none());
    }

    #[test]
    fn decimals() {
        for ok in ["1", "12.5", "0.000000001", ".5", "5."] {
            assert!(is_decimal(ok), "{ok}");
        }
        for bad in ["", ".", "-1", "1e5", "1.0000000001", "1,5", " 1", "0x10"] {
            assert!(!is_decimal(bad), "{bad}");
        }
        assert!(is_zero("0") && is_zero("0.000") && !is_zero("0.001"));
    }

    #[test]
    fn form_decoding() {
        assert_eq!(form_value("to=ab%20cd&amount=1.5&fee=0.1", "to").as_deref(), Some("ab cd"));
        assert_eq!(form_value("to=x&amount=1%2E5", "amount").as_deref(), Some("1.5"));
        assert_eq!(form_value("a=1", "b"), None);
        assert_eq!(form_value("a=100%", "a").as_deref(), Some("100%"));
        assert_eq!(form_value("a=%zz", "a").as_deref(), Some("%zz"));
    }

    #[test]
    fn send_messages() {
        let (ok, m) = summarize_send(true, "[wallet] submitted into the Dandelion stem (tier 3 tor ok x1); pending until mined");
        assert!(ok && m.starts_with("Sent."));
        let (ok, m) = summarize_send(true, "[wallet] offline: tx saved to the outbox and will be submitted next time you're online");
        assert!(ok && m.starts_with("Saved, but not confirmed") && m.contains("Don't send it again"));
        let (ok, m) = summarize_send(false, "error: InsufficientFunds");
        assert!(!ok && m.contains("Not enough"));
        let (ok, _) = summarize_send(false, "");
        assert!(!ok);
    }

    #[test]
    fn json_escaping_blocks_markup() {
        assert_eq!(jstr("a\"b\n<script>"), "\"a\\\"b\\n\\u003cscript\\u003e\"");
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq("abc", "abc") && !ct_eq("abc", "abd") && !ct_eq("abc", "ab"));
    }

    #[test]
    fn tool_output_is_summarised_in_words() {
        let proof = format!("latens-proof1:{}", "ab".repeat(117));
        assert!(is_proof(&proof));
        assert!(!is_proof("latens-proof1:abcd") && !is_proof(&format!("{proof}0")) && !is_proof(&"ab".repeat(117)));
        assert!(!is_proof(&format!("latens-proof1:{}", "zz".repeat(117))));
        let out = format!("[zk] deriving...\n[wallet] online | height 9 | balance 1 LTNS | pending sends 0\n[receipt] 100 LTNS | block 1 | invoice trade-5 | tx abcdef012345\n{proof}\n");
        let (ok, text) = summarize_tool(true, &out);
        assert!(ok);
        assert_eq!(text, format!("100 LTNS | block 1 | invoice trade-5 | tx abcdef012345\n{proof}"));
        let (ok, text) = summarize_tool(false, "[wallet] x\nerror: no matching payment found in a block yet\n");
        assert!(!ok && text == "no matching payment found in a block yet");
        let (ok, text) = summarize_tool(true, "[received] 0 payment(s), 0 LTNS in total\n");
        assert!(ok && text == "0 payment(s), 0 LTNS in total");
        assert_eq!(summarize_tool(true, "").1, "Done. Nothing to show.");
    }

    #[test]
    fn references_follow_the_wallet_rule() {
        assert!(is_reference("trade-5") && is_reference("00112233445566778899aabbccddeeff"));
        assert!(!is_reference("") && !is_reference("two words") && !is_reference("send") && !is_reference("a-very-long-reference-x"));
    }
}

// ---------------------------------------------------------------------------------------
// Security review (Dec 2026) regression tests: drive the real request handler over a loopback socket with a fake
// wallet child that only records the argv it would have been given.
// ---------------------------------------------------------------------------------------
#[cfg(test)]
mod rt1_poc {
    use super::*;
    use std::net::TcpListener;

    const TOKEN: &str = "00112233445566778899aabbccddeeff";

    fn shared(calls: Arc<Mutex<Vec<Vec<String>>>>, port: u16) -> Arc<Shared> {
        let cfg = Config {
            token: TOKEN.into(),
            address: "ab".repeat(64),
            long_address: String::new(),
            fingerprint: String::new(),
            view_key: "latens-view2:dummy".into(),
            host_machine: false,
            wallet: Box::new(move |a: &[String]| {
                calls.lock().unwrap().push(a.to_vec());
                (true, "[verified] 1000 LTNS to recipient tag 0a0b0c0d0e0f... in block 5 (final). This proves the payment, not who paid.\n".into())
            }),
            claim_code: Box::new(|a: &str| Err(format!("no Tor for {}", &a[..4]))),
            plain_backup: Some("/x/my.wallet.plain-backup".into()),
            networks: Box::new(Vec::new),
            on_quit: Box::new(|| {}),
            updates: None,
            release_keys: vec!["SHA256:test".into()],
            open_browser: false,
            chain_id: "latens-devnet".into(),
        };
        Arc::new(Shared { cfg, st: Mutex::new(State::default()), busy: AtomicBool::new(false), ai_busy: AtomicBool::new(false), claim_busy: AtomicBool::new(false), port })
    }

    /// Sends one raw HTTP request to `handle` and returns the response text.
    fn req(sh: &Arc<Shared>, l: &TcpListener, raw: String) -> String {
        let port = l.local_addr().unwrap().port();
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (s, _) = l.accept().unwrap();
        c.write_all(raw.as_bytes()).unwrap();
        handle(sh.clone(), s);
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    fn post(path: &str, body: &str, port: u16) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Latens-Token: {TOKEN}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn wait_idle(sh: &Arc<Shared>) {
        for _ in 0..200 {
            if !sh.busy.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// From the moment a payment is sent the page counts it as pending (it warns before stopping then).
    #[test]
    fn a_sent_payment_is_pending_at_once() {
        for (end, want) in [
            ("[wallet] submitted into the Dandelion stem (tier 3 tor ok x1); pending until mined\n", 1),
            ("[wallet] offline: tx saved to the outbox and will be submitted next time you're online\n", 1),
            ("error: InsufficientFunds\n", 0),
        ] {
            let mut sh = shared(Arc::default(), 1);
            Arc::get_mut(&mut sh).unwrap().cfg.wallet =
                Box::new(move |_: &[String]| (want == 1, format!("[wallet] online | height 9 | balance 3 LTNS | pending sends 0\n{end}")));
            assert!(start_job(&sh, "send", vec!["send".into()]));
            wait_idle(&sh);
            assert_eq!(sh.st.lock().unwrap().balance.as_ref().unwrap().pending, want);
        }
    }

    /// RT1-01: "Check receipt" in the app never tells the wallet who the receipt must be for.
    /// The child gets only `verify-receipt --proof P` (no --to of this wallet), so a receipt for a
    /// payment to ANYONE (e.g. the "customer" paying themselves) is shown as a green "verified".
    #[test]
    fn rt1_app_receipt_check_binds_to_this_wallet() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sh = shared(calls.clone(), port);
        let proof = format!("latens-proof1:{}", "ab".repeat(117));
        let r = req(&sh, &l, post("/api/verify", &format!("proof={proof}"), port));
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        wait_idle(&sh);
        let argv = calls.lock().unwrap()[0].clone();
        // Regression for RT1-01: the check must ask "was THIS wallet paid?".
        assert_eq!(argv, vec!["verify-receipt".to_string(), "--proof".into(), proof, "--to".into(), sh.cfg.address.clone()]);
    }


    /// RT1-SOUND: wrong Host (DNS rebinding), missing/bad token, oversize body are refused.
    #[test]
    fn rt1_ui_gatekeeping_sound() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sh = shared(calls.clone(), port);
        let rebind = format!("GET /api/viewkey HTTP/1.1\r\nHost: evil.example:{port}\r\nX-Latens-Token: {TOKEN}\r\n\r\n");
        assert!(req(&sh, &l, rebind).starts_with("HTTP/1.1 403"));
        let notoken = format!("GET /api/viewkey HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert!(req(&sh, &l, notoken).starts_with("HTTP/1.1 403"));
        let badtok = format!("GET /api/viewkey HTTP/1.1\r\nHost: localhost:{port}\r\nX-Latens-Token: {}\r\n\r\n", "0".repeat(32));
        assert!(req(&sh, &l, badtok).starts_with("HTTP/1.1 403"));
        let preflight = format!("OPTIONS /api/send HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\n\r\n");
        let p = req(&sh, &l, preflight);
        assert!(!p.contains("Access-Control-Allow"), "{p}");
        let page = req(&sh, &l, format!("GET /?t=wrong HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
        assert!(page.starts_with("HTTP/1.1 403") && !page.contains(TOKEN));
        // About text: the keys come from the program, the warning is part of the page
        let st = req(&sh, &l, format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Latens-Token: {TOKEN}\r\n\r\n"));
        let v: serde_json::Value = serde_json::from_str(st.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!((v["release_keys"][0].as_str(), v["version"].as_str()), (Some("SHA256:test"), Some(env!("CARGO_PKG_VERSION"))));
        for text in ["A fake copy can show this too. Check your download before the first start: latensnetwork.com", "Developed by Ghost 👻", "https://github.com/latensnetwork/latens"] {
            assert!(PAGE.contains(text), "{text}");
        }
        let big = format!("POST /api/send HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Latens-Token: {TOKEN}\r\nContent-Length: 999999\r\n\r\n");
        assert_eq!(req(&sh, &l, big), "", "oversize body: connection dropped");
        // a reference that is also a wallet command never gets past the app
        for r in ["move-all", "send", "claim", "balance", "--to", "-x"] {
            let to = "faa12d6ec721bea2ac519475bb312941e59c68c5ec6e367ff1ccf39046447a18ed225e095a3bca7534cfd5aece657d9d2c8493eeea8491657fe0b060729eaf14";
            let body = format!("to={to}&amount=1&fee=0.1&ref={r}");
            let post = format!("POST /api/send HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Latens-Token: {TOKEN}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let a = req(&sh, &l, post);
            assert!(a.starts_with("HTTP/1.1 400") && a.contains("The reference can have"), "{r}: {a}");
        }
        let ok = req(&sh, &l, format!("GET /?t={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
        assert!(ok.contains("Referrer-Policy: no-referrer") && ok.contains("frame-ancestors 'none'"));
        assert!(calls.lock().unwrap().is_empty());
    }
    /// Runs one request and gives back (status line, JSON).
    fn call(sh: &Arc<Shared>, l: &TcpListener, raw: String) -> (String, serde_json::Value) {
        let r = req(sh, l, raw);
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        (head.lines().next().unwrap().to_string(), serde_json::from_str(body).unwrap())
    }

    #[test]
    fn send_takes_every_address_form_and_refuses_typos() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sh = shared(calls.clone(), port);
        let a = crate::wallet::Keys::from_seed("ui send test").address();
        let (hex, checked, long) = (a.to_hex(), a.to_checked(), a.to_text());
        // (what is pasted, could a typo be noticed, what the wallet command gets: a long address stays long,
        // or the payment would silently lose its quantum-safe part)
        for (form, is_checked, given) in [(hex.clone(), false, &hex), (checked.clone(), true, &hex), (checked.to_uppercase(), true, &hex), (long.clone(), true, &long)] {
            let (st, v) = call(&sh, &l, post("/api/address", &format!("to={form}"), port));
            assert!(st.contains("200") && v["checked"] == is_checked && v["long"] == (given == &long), "{st} {v}");
            let same = if given == &long { a } else { a.short() };
            assert_eq!(v["fingerprint"], same.fingerprint());
            assert!(call(&sh, &l, post("/api/send", &format!("to={form}&amount=1&fee=0.001"), port)).0.contains("200"));
            wait_idle(&sh);
            let argv = calls.lock().unwrap().pop().unwrap();
            assert_eq!(argv[..3], ["send".to_string(), "--to".into(), given.clone()], "the wallet gets one clean form");
        }
        let typo = format!("{}{}", &checked[..140], if checked.ends_with('0') { '1' } else { '0' });
        for (bad, why) in [(typo, "typo"), (checked.replace("ltnsm", "ltnsq"), "not a complete"), (long[..900].into(), "not complete"), (format!("{}{}", &long[..long.len() - 1], if long.ends_with('2') { '3' } else { '2' }), "typo"), (hex[1..].into(), "not a complete"), (String::new(), "not a complete")] {
            for path in ["/api/address", "/api/send"] {
                let (st, v) = call(&sh, &l, post(path, &format!("to={bad}&amount=1&fee=0.001"), port));
                assert!(st.contains("400") && v["error"].as_str().unwrap().contains(why), "{path} {why}: {v}");
            }
        }
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn the_page_can_only_talk_to_this_program() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let sh = shared(Arc::new(Mutex::new(Vec::new())), port);
        let page = req(&sh, &l, format!("GET /?t={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
        assert!(page.contains("connect-src 'self'; img-src"), "no website in the page's policy");
        assert_eq!(PAGE.matches("fetch(").count(), 1, "only api()");
        // the claim button: the program's own answer, here "no Tor", and nothing else is tried
        let (st, v) = call(&sh, &l, post("/api/claim/code", "", port));
        assert!(st.contains("400") && v["error"] == "no Tor for abab", "{st} {v}");
        assert!(!sh.claim_busy.load(Ordering::SeqCst));
        assert!(PAGE.contains("through Tor") && !PAGE.contains("over the normal internet"));
        // an unprotected copy of the key is shown
        let (_, v) = call(&sh, &l, format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Latens-Token: {TOKEN}\r\n\r\n"));
        assert_eq!(v["plain_backup"], "/x/my.wallet.plain-backup");
    }
}
