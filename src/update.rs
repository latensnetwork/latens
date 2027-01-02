//! Wallet updates (v0.9.11): "New version ready", one click, never silent.
//!
//! * The offer (`Manifest`) and the program files come from the same nodes the wallet already
//!   syncs with, over I2P / Tor (`net::Msg::GetUpdate`). No website is contacted.
//! * Nodes are not trusted: the offer must carry a valid signature by a Latens release key
//!   (built into this program, `docs/release-signing/`), made for the `latens-update` namespace,
//!   for this exact network (genesis id), and for a NEWER version than this one (no downgrades).
//!   The downloaded files must match the size and SHA-256 in the signed offer.
//! * Nothing is downloaded until the user presses Update, and nothing is swapped until the
//!   program restarts. Only the `latens` program file and (since v0.9.12) the bundled Tor files
//!   change, together or not at all (swap.rs); `latens-data/` (keys, chain) is not touched. The old
//!   program stays next to it as `latens.old`.
//! * Two release keys (v0.9.12): the main key signs releases; the backup key is kept offline. An offer
//!   signed by either one counts. If the main key is ever stolen, a manifest signed by the BACKUP key
//!   with the line `revoke ssh-ed25519-blob-of-the-main-key` makes every wallet that sees it stop
//!   trusting the main key for good (kept in `updates/revocation`, checked from scratch every time).
//!   The main key can't revoke anything.
//!
//! What a node (or whoever runs it) can do: hide an update or a revocation from you. Nothing more.
//! So that this can't go on unnoticed, offers carry the day they were signed, and the wallet says so
//! when it has seen nothing newly signed for QUIET_DAYS (`quiet_days`). That is a message, no more: an old
//! offer is still used if it is newer than this program, a revocation never runs out, and no date (or
//! wrong clock) ever stops a payment or an update.
//!
//! Lines added in v0.9.12 (v0.9.11 skips lines it does not know):
//!   revoke <base64 of the ssh public key>
//!   aux <platform> <size> <sha256> <path>     a bundled Tor file (swap.rs says which are allowed)
//!   date <YYYY-MM-DD>                         the day (UTC) it was signed
//!
//! Node side: put `manifest` and the program files (each named by its SHA-256) into
//! `<data-dir>/updates/` (see packaging/make_update.sh). No restart needed.

use crate::net::{self, Msg, Transport};
use crate::swap::{self, Aux};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Bytes of a file per reply: small enough for a slow I2P tunnel to finish well inside IO_TIMEOUT.
pub const CHUNK: usize = 128 * 1024;
pub const MAX_MANIFEST: usize = 16 * 1024;
const MAX_PROGRAM: u64 = 100 * 1024 * 1024;
/// All bundled Tor files of one platform together (today: 70 MB on Linux, 130 MB on macOS).
const MAX_AUX_TOTAL: u64 = 256 * 1024 * 1024;
const MAX_AUX_FILES: usize = 64;
/// Days without a newly signed offer (for any version, this one too) before the wallet mentions it.
const QUIET_DAYS: u64 = 60;
/// How that message starts (the app shows it as it is).
pub const NO_NEWS: &str = "No update news for";
const DAY: u64 = 86_400;
/// 2026-12-29. A clock that shows an earlier time is wrong.
const CLOCK_FLOOR: u64 = 1_798_502_400;
/// `GetUpdate.item` for the manifest itself.
pub const MANIFEST_ITEM: [u8; 32] = [0u8; 32];

const NAMESPACE: &str = "latens-update";
const SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SIG_END: &str = "-----END SSH SIGNATURE-----";
/// The public release key. (Rehearsals build with a throw-away key instead; this is decided when
/// the program is compiled, never while it runs.)
const RELEASE_KEY: &str = match option_env!("LATENS_REHEARSAL_UPDATE_KEY") {
    Some(k) => k,
    None => include_str!("../docs/release-signing/latens-release-signing.pub"),
};
/// The backup release key; empty = this program has none (build.rs). Rehearsals can replace it too
/// (an empty value = none).
const BACKUP_KEY: &str = match option_env!("LATENS_REHEARSAL_BACKUP_KEY") {
    Some(k) => k,
    None => env!("LATENS_BUILTIN_BACKUP_KEY"),
};

/// The name of this computer's download, as in the release zips.
pub fn platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(all(windows, target_arch = "x86_64")) {
        "windows-x64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x64"
    } else {
        "other"
    }
}

// ---------------------------------------------------------------------------------------
// signature: the format `ssh-keygen -Y sign` makes (PROTOCOL.sshsig), ed25519 only
// ---------------------------------------------------------------------------------------

fn b64(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits, mut pad) = (Vec::new(), 0u32, 0, false);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad = true;
                continue;
            }
            _ => return None,
        };
        if pad {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn b64_enc(d: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    d.chunks(3)
        .map(|c| {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            (0..4).map(|i| if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' }).collect::<String>()
        })
        .collect()
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn take_str<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let s = b.get(4..4usize.checked_add(n)?)?;
    *b = &b[4 + n..];
    Some(s)
}

/// `ssh-ed25519 AAAA... comment` -> the key.
fn parse_key(line: &str) -> Option<VerifyingKey> {
    let mut w = line.split_whitespace();
    if w.next()? != "ssh-ed25519" {
        return None;
    }
    parse_key_blob(w.next()?)
}

fn parse_key_blob(text: &str) -> Option<VerifyingKey> {
    let blob = b64(text)?;
    let mut b = blob.as_slice();
    if take_str(&mut b)? != b"ssh-ed25519" {
        return None;
    }
    let k = VerifyingKey::from_bytes(take_str(&mut b)?.try_into().ok()?).ok()?;
    (b.is_empty() && !k.is_weak()).then_some(k)
}

/// As `ssh-keygen -lf` prints it.
pub fn fingerprint(k: &VerifyingKey) -> String {
    let mut blob = Vec::new();
    put_str(&mut blob, b"ssh-ed25519");
    put_str(&mut blob, k.as_bytes());
    format!("SHA256:{}", b64_enc(&Sha256::digest(blob)).trim_end_matches('='))
}

/// True only for a signature by `key`, for our namespace, over exactly `msg`.
fn signature_ok(msg: &[u8], armored: &str, key: &VerifyingKey) -> bool {
    fn inner(msg: &[u8], armored: &str, key: &VerifyingKey) -> Option<bool> {
        let body = armored.trim().strip_prefix(SIG_BEGIN)?.strip_suffix(SIG_END)?;
        let blob = b64(body)?;
        let mut b = blob.strip_prefix(b"SSHSIG")?.strip_prefix(&1u32.to_be_bytes())?;
        let mut pk = take_str(&mut b)?;
        let (ns, reserved, alg, mut sig) = (take_str(&mut b)?, take_str(&mut b)?, take_str(&mut b)?, take_str(&mut b)?);
        if !b.is_empty() || ns != NAMESPACE.as_bytes() || take_str(&mut pk)? != b"ssh-ed25519" || take_str(&mut pk)? != key.as_bytes() {
            return None;
        }
        let digest = match alg {
            b"sha512" => Sha512::digest(msg).to_vec(),
            b"sha256" => Sha256::digest(msg).to_vec(),
            _ => return None,
        };
        if take_str(&mut sig)? != b"ssh-ed25519" {
            return None;
        }
        let s = Signature::from_bytes(take_str(&mut sig)?.try_into().ok()?);
        let mut signed = b"SSHSIG".to_vec();
        for part in [ns, reserved, alg, &digest] {
            put_str(&mut signed, part);
        }
        Some(key.verify_strict(&signed, &s).is_ok())
    }
    inner(msg, armored, key).unwrap_or(false)
}

// ---------------------------------------------------------------------------------------
// which keys count
// ---------------------------------------------------------------------------------------

/// The keys built into this program.
#[derive(Clone)]
pub struct ReleaseKeys {
    pub main: VerifyingKey,
    pub backup: Option<VerifyingKey>,
}

/// The keys that may sign an offer right now.
pub struct Trust {
    keys: Vec<VerifyingKey>,
    pub main_revoked: bool,
}

pub fn release_keys() -> ReleaseKeys {
    ReleaseKeys::new(parse_key(RELEASE_KEY).expect("built-in release key"), (!BACKUP_KEY.trim().is_empty()).then(|| parse_key(BACKUP_KEY).expect("built-in backup key")))
}

/// For `latens version`: which keys this program was built with.
pub fn describe_keys() -> String {
    let k = release_keys();
    let mut s = format!("main release key    {}\n", fingerprint(&k.main));
    s += &match &k.backup {
        Some(b) => format!("backup release key  {}", fingerprint(b)),
        None => "backup release key  none built in".to_string(),
    };
    if option_env!("LATENS_REHEARSAL_UPDATE_KEY").is_some() || option_env!("LATENS_REHEARSAL_BACKUP_KEY").is_some() {
        s += "\nREHEARSAL BUILD: these are NOT the real release keys. Never publish this program.";
    }
    s
}

impl ReleaseKeys {
    /// (The same key twice would be no backup at all.)
    pub fn new(main: VerifyingKey, backup: Option<VerifyingKey>) -> Self {
        ReleaseKeys { main, backup: backup.filter(|b| *b != main) }
    }

    /// Does this signed manifest take the main key out of use? Only the backup key can say so, for this
    /// network, and it must name the main key. Its version does not matter.
    fn revokes_main(&self, raw: &[u8], genesis: &str) -> bool {
        let Some(backup) = self.backup else { return false };
        Manifest::open(raw, &Trust { keys: vec![backup], main_revoked: false }).is_ok_and(|m| m.genesis == genesis && m.revoke.contains(self.main.as_bytes()))
    }

    /// Reads the saved revocation (and the saved offer, in case that is one) and checks it from scratch.
    /// Anything in there that does not check out changes nothing.
    pub fn trust(&self, dir: &Path, genesis: &str) -> Trust {
        let revoked = [revocation_path(dir), manifest_path(dir)].iter().any(|p| read_small(p).is_some_and(|raw| self.revokes_main(&raw, genesis)));
        self.trust_if(revoked)
    }

    fn trust_if(&self, main_revoked: bool) -> Trust {
        let main = (!main_revoked).then_some(self.main);
        Trust { keys: main.into_iter().chain(self.backup).collect(), main_revoked }
    }
}

/// A saved manifest; never reads more than a manifest can be long.
fn read_small(p: &Path) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    std::fs::File::open(p).ok()?.take(MAX_MANIFEST as u64 + 1).read_to_end(&mut v).ok()?;
    Some(v)
}

// ---------------------------------------------------------------------------------------
// the signed offer
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    pub genesis: String,
    pub version: String,
    /// Older versions stop working from this block (0 = they keep working).
    pub min_height: u64,
    /// The bundled programs changed too, so the program file alone is not enough. v0.9.11 then asks for
    /// the whole download; see `needs_full` for newer versions.
    pub full: bool,
    pub notes: String,
    /// (platform, size, sha256)
    pub files: Vec<(String, u64, [u8; 32])>,
    /// Bundled Tor files: (platform, file). None = a line for that platform we can't accept.
    aux: Vec<(String, Option<Aux>)>,
    /// Keys named in `revoke` lines. Only looked at in `ReleaseKeys::revokes_main`.
    revoke: Vec<[u8; 32]>,
    /// When it was signed (Unix seconds, start of the day). Only looked at in `quiet_days`.
    date: Option<u64>,
}

/// "2026-12-29" -> Unix seconds at 00:00 UTC
fn parse_date(v: &str) -> Option<u64> {
    let w: Vec<&str> = v.trim().split('-').collect();
    let [y, m, d] = w[..] else { return None };
    if (y.len(), m.len(), d.len()) != (4, 2, 2) || !w.concat().bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, m, d): (u64, u64, u64) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // (days since 1970, with the year starting in March)
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1;
    Some(days.checked_sub(719_468)? * DAY)
}

/// "0.9.11" / "0.10.0-dev" -> (0, 9, 11)
fn version_key(v: &str) -> Option<(u32, u32, u32)> {
    let mut p = v.split('-').next()?.split('.');
    let k = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?);
    p.next().is_none().then_some(k)
}

pub fn is_newer(offered: &str, own: &str) -> bool {
    matches!((version_key(offered), version_key(own)), (Some(a), Some(b)) if a > b)
}

impl Manifest {
    /// Checks the signature first, then reads the text. `raw` is the text followed by the signature.
    pub fn open(raw: &[u8], trust: &Trust) -> Result<Manifest, String> {
        if raw.len() > MAX_MANIFEST {
            return Err("the update offer is too long".into());
        }
        let text = std::str::from_utf8(raw).map_err(|_| "the update offer is damaged")?;
        let at = text.find(SIG_BEGIN).ok_or("the update offer is not signed")?;
        let (body, sig) = text.split_at(at);
        if !trust.keys.iter().any(|k| signature_ok(body.as_bytes(), sig, k)) {
            return Err("the update offer is not signed by a Latens release key this wallet trusts".into());
        }
        Self::parse(body).ok_or_else(|| "this version cannot read the update offer".to_string())
    }

    fn parse(body: &str) -> Option<Manifest> {
        let mut lines = body.lines();
        if lines.next()? != "latens-update-v1" {
            return None;
        }
        let mut m = Manifest {
            genesis: String::new(),
            version: String::new(),
            min_height: 0,
            full: false,
            notes: String::new(),
            files: Vec::new(),
            aux: Vec::new(),
            revoke: Vec::new(),
            date: None,
        };
        for l in lines.filter(|l| !l.trim().is_empty()) {
            let (k, v) = match l.split_once(' ') {
                None if matches!(l, "revoke" | "aux" | "date") => (l, ""),
                kv => kv?,
            };
            match k {
                "genesis" => m.genesis = v.trim().to_string(),
                "version" => {
                    version_key(v)?;
                    m.version = v.to_string();
                }
                "min_height" => m.min_height = v.parse().ok()?,
                "full" => m.full = v == "yes",
                "notes" => m.notes = v.chars().filter(|c| !c.is_control()).take(300).collect(),
                "file" => {
                    let mut w = v.split(' ');
                    let (p, n, h) = (w.next()?, w.next()?.parse().ok()?, hex::decode(w.next()?).ok()?);
                    if n == 0 || n > MAX_PROGRAM {
                        return None;
                    }
                    m.files.push((p.to_string(), n, h.try_into().ok()?));
                }
                // a broken line is skipped: it must not take the rest of the offer with it
                "revoke" => m.revoke.extend(parse_key_blob(v).map(|k| k.to_bytes())),
                "date" => m.date = parse_date(v),
                "aux" => {
                    let (p, rest) = v.split_once(' ').unwrap_or((v, ""));
                    m.aux.push((p.to_string(), parse_aux(p, rest)));
                }
                _ => {} // later versions may add lines
            }
        }
        (!m.genesis.is_empty() && !m.version.is_empty()).then_some(m)
    }

    pub fn file_for(&self, platform: &str) -> Option<(u64, [u8; 32])> {
        self.files.iter().find(|f| f.0 == platform).map(|f| (f.1, f.2))
    }

    /// The bundled Tor files for `platform`; None = there is something wrong with that list.
    pub fn aux_for(&self, platform: &str) -> Option<Vec<Aux>> {
        let v: Vec<Aux> = self.aux.iter().filter(|a| a.0 == platform || a.0.is_empty()).map(|a| a.1.clone()).collect::<Option<_>>()?;
        // (Windows and macOS: names that differ only in capital letters are the same file)
        let mut names: Vec<String> = v.iter().map(|a| a.path.to_ascii_lowercase()).collect();
        names.sort_unstable();
        names.dedup();
        let ok = names.len() == v.len() && v.len() <= MAX_AUX_FILES && v.iter().map(|a| a.size).sum::<u64>() <= MAX_AUX_TOTAL;
        ok.then_some(v)
    }

    /// The one-click update can't do this one here: the whole download is needed.
    pub fn needs_full(&self, platform: &str) -> bool {
        self.file_for(platform).is_none() || self.aux_for(platform).map_or(true, |v| self.full && v.is_empty())
    }

    /// Bytes to download for the copy of Latens in `base`.
    pub fn download_size(&self, platform: &str, base: &Path) -> u64 {
        let aux = self.aux_for(platform).and_then(|v| swap::needed(base, &v).ok()).unwrap_or_default();
        self.file_for(platform).map_or(0, |f| f.0) + aux.iter().map(|a| a.size).sum::<u64>()
    }

    /// Is this an update for this program, on this network?
    pub fn applies(&self, genesis: &str, own: &str) -> bool {
        self.genesis == genesis && is_newer(&self.version, own)
    }
}

/// `<size> <sha256> <path>`
fn parse_aux(platform: &str, v: &str) -> Option<Aux> {
    let w: Vec<&str> = v.split(' ').collect();
    let [n, h, path] = w[..] else { return None };
    let (size, sha) = (n.parse().ok()?, hex::decode(h).ok()?.try_into().ok()?);
    (size > 0 && size <= MAX_PROGRAM && swap::allowed(platform, path)).then(|| Aux { size, sha, path: path.to_string() })
}

// ---------------------------------------------------------------------------------------
// node side
// ---------------------------------------------------------------------------------------

/// Part of the manifest or of a program file in `dir`. (0, empty) = we have no such thing.
pub fn serve(dir: &Path, item: &[u8; 32], offset: u64) -> (u64, Vec<u8>) {
    let name = if *item == MANIFEST_ITEM { "manifest".to_string() } else { hex::encode(item) };
    let read = || -> io::Result<(u64, Vec<u8>)> {
        let mut f = std::fs::File::open(dir.join(name))?;
        let total = f.metadata()?.len();
        f.seek(SeekFrom::Start(offset))?;
        let mut data = Vec::new();
        f.take(CHUNK as u64).read_to_end(&mut data)?;
        Ok((total, data))
    };
    read().unwrap_or((0, Vec::new()))
}

// ---------------------------------------------------------------------------------------
// wallet side (these run in a child process, like every other wallet action)
// ---------------------------------------------------------------------------------------

pub fn dir_in(data: &Path) -> PathBuf {
    data.join("updates")
}
pub fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("manifest")
}
/// The backup key's word that the main key is no longer trusted (the whole signed manifest).
pub fn revocation_path(dir: &Path) -> PathBuf {
    dir.join("revocation")
}
/// The most recently signed offer seen so far, for any version (the whole signed manifest).
fn news_path(dir: &Path) -> PathBuf {
    dir.join("news")
}
/// Made at the first check; its time is where counting starts if no dated offer was ever seen.
fn first_check_path(dir: &Path) -> PathBuf {
    dir.join("first-check")
}
fn part_path(dir: &Path) -> PathBuf {
    dir.join("latens.part")
}
use swap::staged_program as staged_path;

/// Bytes of the current download so far.
pub fn have_bytes(dir: &Path) -> u64 {
    let len = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
    len(&part_path(dir)) + len(&staged_path(dir)) + swap::aux_files(dir).iter().map(|p| len(p)).sum::<u64>()
}

async fn fetch(s: &mut net::Session, item: [u8; 32], offset: u64) -> io::Result<(u64, Vec<u8>)> {
    match s.request_once(&Msg::GetUpdate { item, offset }).await? {
        Msg::UpdateData { total, data } if data.len() <= CHUNK => Ok((total, data)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected reply to GetUpdate")),
    }
}

/// The day a manifest was signed, if a key we trust signed it for this network. Days that have not come
/// yet don't count (a slip of the signer must not silence the message for years).
fn signed_day(raw: &[u8], trust: &Trust, genesis: &str, now: u64) -> Option<u64> {
    Manifest::open(raw, trust).ok().filter(|m| m.genesis == genesis)?.date.filter(|d| *d <= now.saturating_add(2 * DAY))
}

/// Remembers the most recently signed offer in `raws`, also when it is for the version we have. Problems
/// are ignored: all that hangs on this is a message.
fn note_news(raws: &[Vec<u8>], dir: &Path, genesis: &str, keys: &ReleaseKeys, now: u64) {
    if now < CLOCK_FLOOR || std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let _ = std::fs::OpenOptions::new().write(true).create_new(true).open(first_check_path(dir));
    let trust = keys.trust(dir, genesis);
    let day = |raw: &[u8]| signed_day(raw, &trust, genesis, now);
    let known = read_small(&news_path(dir)).and_then(|r| day(&r));
    if let Some((d, raw)) = raws.iter().filter_map(|r| Some((day(r)?, r))).max_by_key(|x| x.0) {
        if known.map_or(true, |k| d > k) {
            let _ = swap::write_atomic(&news_path(dir), raw);
        }
    }
}

/// Days since the newest signed offer we have seen (or since the first check). None = can't say.
fn quiet_days(dir: &Path, genesis: &str, keys: &ReleaseKeys, now: u64) -> Option<u64> {
    let since = read_small(&news_path(dir)).and_then(|r| signed_day(&r, &keys.trust(dir, genesis), genesis, now)).or_else(|| {
        let t = std::fs::metadata(first_check_path(dir)).ok()?.modified().ok()?;
        t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()).filter(|t| *t >= CLOCK_FLOOR)
    })?;
    Some(now.saturating_sub(since) / DAY)
}

fn no_news(dir: &Path, genesis: &str, keys: &ReleaseKeys, now: u64) -> Option<String> {
    let days = quiet_days(dir, genesis, keys, now).filter(|d| *d >= QUIET_DAYS)?;
    Some(format!("{NO_NEWS} {days} days. That can be normal, but check latensnetwork.com for a newer version. Your wallet works as usual."))
}

/// Asks the nodes for an update offer; keeps the newest valid one that applies to us in `dir`.
/// Err when no node could be asked at all, or (NO_NEWS) when nothing newly signed was seen for long.
pub async fn check(t: &Transport, peers: &[String], dir: &Path, genesis: &str, own: &str, keys: &ReleaseKeys) -> Result<Option<Manifest>, String> {
    let mut raws = Vec::new();
    let mut answered = false;
    for p in peers {
        let Ok(mut s) = t.session(p).await else { continue };
        let Ok((_, raw)) = fetch(&mut s, MANIFEST_ITEM, 0).await else { continue }; // an older node hangs up
        answered = true;
        if !raw.is_empty() {
            raws.push(raw);
        }
    }
    let best = best_offer(&raws, dir, genesis, own, keys);
    let now = net::now_secs();
    note_news(&raws, dir, genesis, keys, now);
    if let Some((m, raw)) = best {
        std::fs::create_dir_all(dir).and_then(|_| std::fs::write(manifest_path(dir), raw)).map_err(|e| format!("could not save the update offer: {e}"))?;
        return Ok(Some(m));
    }
    if let Some(msg) = no_news(dir, genesis, keys, now) {
        Err(msg)
    } else if answered {
        Ok(None)
    } else {
        Err("no node answered the update check".into())
    }
}

/// The newest valid offer in `raws`. A revocation in there is saved and obeyed first, whichever node
/// it came from.
fn best_offer<'a>(raws: &'a [Vec<u8>], dir: &Path, genesis: &str, own: &str, keys: &ReleaseKeys) -> Option<(Manifest, &'a [u8])> {
    let mut trust = keys.trust(dir, genesis);
    if let Some(raw) = raws.iter().find(|r| keys.revokes_main(r, genesis)) {
        trust = keys.trust_if(true);
        // (only the revocation file counts here: the saved offer goes away again)
        if !read_small(&revocation_path(dir)).is_some_and(|r| keys.revokes_main(&r, genesis)) {
            eprintln!("[update] the main release key has been revoked by the backup key: it is no longer trusted");
            if let Err(e) = std::fs::create_dir_all(dir).and_then(|_| swap::write_atomic(&revocation_path(dir), raw)) {
                eprintln!("[update] could not save the revocation ({e})");
            }
        }
    }
    let mut best: Option<(Manifest, &[u8])> = None;
    for raw in raws {
        match Manifest::open(raw, &trust) {
            Ok(m) if m.applies(genesis, own) && best.as_ref().map_or(true, |b| is_newer(&m.version, &b.0.version)) => best = Some((m, raw)),
            Ok(_) => {}
            Err(e) => eprintln!("[update] ignoring an offer: {e}"),
        }
    }
    best
}

/// The saved offer, checked again from scratch.
pub fn saved_offer(dir: &Path, genesis: &str, own: &str, keys: &ReleaseKeys) -> Option<Manifest> {
    let raw = read_small(&manifest_path(dir))?;
    Manifest::open(&raw, &keys.trust(dir, genesis)).ok().filter(|m| m.applies(genesis, own))
}

/// A regular file (no link) with exactly this content?
pub fn file_matches(p: &Path, size: u64, sha: &[u8; 32]) -> bool {
    let run = || -> io::Result<bool> {
        let m = std::fs::symlink_metadata(p)?;
        if !m.is_file() || m.len() != size {
            return Ok(false);
        }
        let mut h = Sha256::new();
        io::copy(&mut std::fs::File::open(p)?.take(size + 1), &mut h)?;
        Ok(h.finalize().as_slice() == sha)
    };
    run().unwrap_or(false)
}

/// One node's try at the rest of the file (it picks up where the last one stopped).
async fn download_from(t: &Transport, peer: &str, part: &Path, size: u64, sha: [u8; 32]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(part)?;
    let mut have = f.metadata()?.len();
    let mut s = t.session(peer).await?;
    let (mut trouble, start) = (0, have);
    while have < size {
        match fetch(&mut s, sha, have).await {
            Ok((total, data)) if total == size && !data.is_empty() && have + data.len() as u64 <= size => {
                f.write_all(&data)?;
                have += data.len() as u64;
                trouble = 0;
            }
            Ok(_) => return Err(io::Error::new(io::ErrorKind::NotFound, "this node does not have the file")),
            Err(e) => {
                // busy (it hangs up) or a broken tunnel: wait, reconnect, go on from here
                trouble += 1;
                // (a node that never gave us anything is probably an older one: don't wait for it)
                if trouble > if have == start { 1 } else { 4 } {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_secs(3 * trouble)).await;
            }
        }
    }
    f.sync_all()
}

/// Gets one file of the offer from the nodes into `dest`. `part` holds what we have so far.
async fn fetch_file(t: &Transport, peers: &[String], part: &Path, dest: &Path, size: u64, sha: [u8; 32]) -> Result<(), String> {
    if std::fs::metadata(part).map_or(false, |x| x.len() > size) {
        let _ = std::fs::remove_file(part);
    }
    let mut why = "no node could be reached".to_string();
    // twice around: a busy node may be free again by then
    for p in peers.iter().chain(peers) {
        if let Err(e) = download_from(t, p, part, size, sha).await {
            why = e.to_string();
            continue;
        }
        if file_matches(part, size, &sha) {
            return std::fs::rename(part, dest).map_err(|e| format!("could not save the update: {e}"));
        }
        // wrong bytes (a bad node, or a leftover of an older offer): start over with the next one
        let _ = std::fs::remove_file(part);
        why = "the downloaded file did not match the signed list".into();
    }
    Err(format!("the update could not be downloaded: {why}"))
}

/// Downloads what this copy of Latens (in `base`) needs from the saved offer and stages it for the next
/// start: first the bundled Tor files that changed, last the program (its presence means "all here").
pub async fn download(t: &Transport, peers: &[String], dir: &Path, base: &Path, m: &Manifest, genesis_file: &Path) -> Result<(), String> {
    let _lock = swap::lock(dir).ok_or("another Latens window is updating right now")?;
    let (size, sha) = m.file_for(platform()).ok_or("this update has no file for this kind of computer")?;
    if m.needs_full(platform()) {
        return Err("this update needs the full download from latensnetwork.com".into());
    }
    let aux = m.aux_for(platform()).and_then(|v| swap::needed(base, &v).ok()).ok_or("the bundled Tor of this Latens folder can't be updated")?;
    let staged = staged_path(dir);
    let _ = std::fs::remove_file(&staged);
    // leftovers of another offer
    let wanted: Vec<PathBuf> = aux.iter().map(|a| swap::staged_aux(dir, a)).collect();
    for f in swap::aux_files(dir) {
        if !wanted.iter().any(|w| f == *w || f == w.with_extension("part")) {
            let _ = std::fs::remove_file(f);
        }
    }
    for (i, a) in aux.iter().enumerate() {
        if file_matches(&wanted[i], a.size, &a.sha) {
            continue;
        }
        // the same file in another place (macOS has two Tor folders): no need to download it twice
        match aux[..i].iter().position(|b| b.sha == a.sha && b.size == a.size) {
            Some(b) => {
                std::fs::copy(&wanted[b], &wanted[i]).and_then(|_| std::fs::File::open(&wanted[i])?.sync_all()).map_err(|e| format!("could not save the update: {e}"))?;
            }
            None => fetch_file(t, peers, &wanted[i].with_extension("part"), &wanted[i], a.size, a.sha).await?,
        }
    }
    fetch_file(t, peers, &part_path(dir), &staged, size, sha).await?;
    stage(&staged, genesis_file)
}

/// Last test before it is offered for the restart: the new program must run here and read our network file.
fn stage(staged: &Path, genesis_file: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    let ok = std::process::Command::new(staged).arg("genesis-check").arg("--genesis").arg(genesis_file).output();
    if matches!(&ok, Ok(o) if o.status.success()) {
        return Ok(());
    }
    let _ = std::fs::remove_file(staged);
    Err("the new program does not run on this computer. Nothing was changed; download the full wallet from latensnetwork.com instead".into())
}

/// Called when the wallet starts, before Tor is: finishes or undoes an update that was cut off, then, if an
/// update was downloaded, checks it once more and swaps it in. Returns the program to start instead of
/// this one. `tor_works` test-starts the bundled Tor.
pub fn apply_staged(exe: &Path, dir: &Path, genesis: &str, own: &str, keys: &ReleaseKeys, tor_works: &dyn Fn() -> bool) -> Option<PathBuf> {
    apply_steps(exe, dir, genesis, own, keys, tor_works, &|| Ok(()))
}

/// For starts that never put an update in place (hosting a node): only repairs one that was cut off.
pub fn finish_interrupted(exe: &Path, dir: &Path) {
    if dir.is_dir() {
        if let Some(_lock) = swap::lock(dir) {
            if let Err(e) = swap::recover(exe, dir, &|| Ok(())) {
                println!("An update was cut off and could not be undone yet ({e}).");
            }
        }
    }
}

fn apply_steps(exe: &Path, dir: &Path, genesis: &str, own: &str, keys: &ReleaseKeys, tor_works: &dyn Fn() -> bool, step: swap::Step) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let _lock = swap::lock(dir)?; // another Latens is at it: leave everything alone
    match swap::recover(exe, dir, step) {
        Ok(swap::Recovered::Nothing) => {}
        Ok(swap::Recovered::Finished) => println!("(The last update is complete.)"),
        Ok(swap::Recovered::Undone) => println!("(The last update was cut off. The old version was put back.)"),
        Err(e) => {
            println!("The last update was cut off and could not be undone yet ({e}).\nClose every Latens window, then start it again.\n");
            return None;
        }
    }
    let staged = staged_path(dir);
    if !staged.is_file() {
        return None;
    }
    // Checked from scratch: the saved offer must still be signed by a key that is trusted NOW.
    let base = exe.parent().unwrap_or(Path::new("."));
    let good = saved_offer(dir, genesis, own, keys).filter(|m| !m.needs_full(platform())).and_then(|m| {
        let program = m.file_for(platform())?;
        let aux = swap::needed(base, &m.aux_for(platform())?).ok()?;
        let all_here = file_matches(&staged, program.0, &program.1) && aux.iter().all(|a| file_matches(&swap::staged_aux(dir, a), a.size, &a.sha));
        (all_here && !file_matches(exe, program.0, &program.1)).then_some((m.version, program, aux))
    });
    let Some((version, program, aux)) = good else {
        swap::drop_staged(dir);
        println!("(A downloaded update was thrown away: it does not match an offer this wallet trusts.)");
        return None;
    };
    match swap::swap(exe, dir, program, &aux, tor_works, step) {
        Ok(()) => {
            let _ = std::fs::remove_file(manifest_path(dir));
            println!("Updated Latens to v{version}. (The old program is kept as {}.)\n", swap::old_program(exe).display());
            Some(exe.to_path_buf())
        }
        Err(e) => {
            println!("The update to v{version} could not be put in place ({e}). Going on with v{own}.\n");
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Same format as `ssh-keygen -Y sign -n <ns>`.
    pub(crate) fn sign(body: &str, k: &SigningKey, ns: &str) -> Vec<u8> {
        let mut pk = Vec::new();
        put_str(&mut pk, b"ssh-ed25519");
        put_str(&mut pk, k.verifying_key().as_bytes());
        let mut signed = b"SSHSIG".to_vec();
        for p in [ns.as_bytes(), b"", b"sha512", &Sha512::digest(body.as_bytes())] {
            put_str(&mut signed, p);
        }
        let mut sig = Vec::new();
        put_str(&mut sig, b"ssh-ed25519");
        put_str(&mut sig, &k.sign(&signed).to_bytes());
        let mut blob = b"SSHSIG\0\0\0\x01".to_vec();
        for p in [&pk[..], ns.as_bytes(), b"", b"sha512", &sig] {
            put_str(&mut blob, p);
        }
        format!("{body}{SIG_BEGIN}\n{}\n{SIG_END}\n", b64_enc(&blob)).into_bytes()
    }

    pub(crate) fn offer(version: &str, file: &[u8]) -> String {
        format!(
            "latens-update-v1\ngenesis aa11\nversion {version}\nmin_height 500\nfuture line\nnotes Faster.\nfile {} {} {}\n",
            platform(),
            file.len(),
            hex::encode(Sha256::digest(file))
        )
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("latens-upd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn only(k: VerifyingKey) -> Trust {
        ReleaseKeys::new(k, None).trust_if(false)
    }

    #[test]
    fn built_in_key_is_the_published_one() {
        // fingerprint of the ssh key blob, as printed by `ssh-keygen -lf` and in docs/VERIFY.md
        let keys = release_keys();
        assert_eq!(keys.backup.is_some(), !BACKUP_KEY.is_empty());
        let blob = b64(include_str!("../docs/release-signing/latens-release-signing.pub").split_whitespace().nth(1).unwrap()).unwrap();
        assert_eq!(b64_enc(&Sha256::digest(blob)).trim_end_matches('='), "odpX/09PI/LUq/C+YlkYf/4xa+zhIIDeNYEC6Pu4zJg");
    }

    #[test]
    fn only_offers_signed_by_the_release_key_are_read() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let vk = k.verifying_key();
        let body = offer("0.9.12", b"new");
        let good = sign(&body, &k, NAMESPACE);
        let m = Manifest::open(&good, &only(vk)).unwrap();
        assert_eq!((m.version.as_str(), m.min_height, m.full, m.notes.as_str()), ("0.9.12", 500, false, "Faster."));
        assert_eq!(m.file_for(platform()).unwrap().0, 3);
        // other key, other namespace (a signed SHA256SUMS list), changed text, no signature
        assert!(Manifest::open(&good, &only(SigningKey::from_bytes(&[8; 32]).verifying_key())).is_err());
        assert!(Manifest::open(&sign(&body, &k, "latens-release"), &only(vk)).is_err());
        let changed = String::from_utf8(good.clone()).unwrap().replace("0.9.12", "0.9.13");
        assert!(Manifest::open(changed.as_bytes(), &only(vk)).is_err());
        assert!(Manifest::open(body.as_bytes(), &only(vk)).is_err());
        for cut in 0..good.len() - 1 {
            assert!(Manifest::open(&good[..cut], &only(vk)).is_err(), "{cut}");
        }
    }

    #[test]
    fn dates() {
        for (s, t) in [("1970-01-01", 0), ("2000-02-29", 951_782_400), ("2000-03-01", 951_868_800), ("2026-12-29", CLOCK_FLOOR), ("2100-03-01", 4_107_542_400)] {
            assert_eq!(parse_date(s), Some(t), "{s}");
        }
        for s in ["", "2026", "2026-13-01", "2026-00-10", "2026-01-32", "2026-1-1", "+026-01-01", "1969-12-31", "2026-01-01-01", "x"] {
            assert_eq!(parse_date(s), None, "{s}");
        }
    }

    #[test]
    fn long_silence_is_mentioned_and_stops_nothing() {
        let d = tmp("quiet");
        let (main, backup) = (SigningKey::from_bytes(&[7; 32]), SigningKey::from_bytes(&[8; 32]));
        let keys = ReleaseKeys::new(main.verifying_key(), Some(backup.verifying_key()));
        let dated = |version: &str, date: &str, k: &SigningKey| sign(&offer(version, b"new").replace("min_height", &format!("date {date}\nmin_height")), k, NAMESPACE);
        let day = |s: &str| parse_date(s).unwrap();
        let quiet = |now: u64| quiet_days(&d, "aa11", &keys, now);
        let note = |raw: Vec<u8>, now: u64| note_news(&[raw], &d, "aa11", &keys, now);

        // a clock that is years behind starts nothing
        note_news(&[], &d, "aa11", &keys, 1_000);
        assert_eq!(quiet(day("2030-01-01")), None);
        // nodes that only ever say "none": counted from the first check
        note_news(&[], &d, "aa11", &keys, day("2027-01-01"));
        let first = std::fs::metadata(first_check_path(&d)).unwrap().modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!((quiet(first), quiet(first + 61 * DAY)), (Some(0), Some(61)));
        assert!(no_news(&d, "aa11", &keys, first + 59 * DAY).is_none());
        assert!(no_news(&d, "aa11", &keys, first + 60 * DAY).unwrap().starts_with("No update news for 60 days"));
        std::fs::remove_file(first_check_path(&d)).unwrap();

        // the version we already have counts as news; an older copy of it, another network, another signer,
        // an undated or broken line and a day far ahead do not
        let now = day("2027-06-01");
        note(dated("0.9.12", "2027-05-01", &main), now);
        assert_eq!(quiet(now), Some(31));
        note(dated("0.9.12", "2027-04-01", &main), now);
        note(dated("0.9.12", "2027-05-20", &SigningKey::from_bytes(&[9; 32])), now);
        note(dated("0.9.12", "2099-01-01", &main), now);
        note(dated("0.9.12", "soon", &main), now);
        note(sign(&offer("0.9.12", b"new"), &main, NAMESPACE), now);
        note(sign(&String::from_utf8(dated("0.9.12", "2027-05-20", &main)).unwrap().split(SIG_BEGIN).next().unwrap().replace("aa11", "bb22"), &main, NAMESPACE), now);
        assert_eq!(quiet(now), Some(31));
        // a clock that is behind says nothing; one that is ahead only gets the message
        assert_eq!(quiet(day("2027-04-30")), Some(0));
        assert!(no_news(&d, "aa11", &keys, day("2040-01-01")).is_some());

        // an old offer is still an offer, and an old revocation still counts
        let old = [dated("0.9.13", "2020-01-01", &main)];
        assert_eq!(best_offer(&old, &d, "aa11", "0.9.12", &keys).unwrap().0.version, "0.9.13");
        let line = format!("date 2020-01-01\nrevoke {}\nmin_height", {
            let mut b = Vec::new();
            put_str(&mut b, b"ssh-ed25519");
            put_str(&mut b, main.verifying_key().as_bytes());
            b64_enc(&b)
        });
        let revoked = [sign(&offer("0.9.1", b"new").replace("min_height", &line), &backup, NAMESPACE)];
        assert!(best_offer(&revoked, &d, "aa11", "0.9.12", &keys).is_none());
        assert!(keys.trust(&d, "aa11").main_revoked);
        // from then on only the backup key brings news
        note(dated("0.9.13", "2027-05-31", &main), now);
        assert_eq!(read_small(&news_path(&d)).and_then(|r| signed_day(&r, &keys.trust(&d, "aa11"), "aa11", now)), None);
        note(dated("0.9.13", "2027-05-31", &backup), now);
        assert_eq!(quiet(now), Some(1));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn never_older_never_another_network() {
        assert!(is_newer("0.9.12", "0.9.11") && is_newer("0.10.0", "0.9.99") && is_newer("1.0.0", "0.10.0-dev"));
        for (a, b) in [("0.9.11", "0.9.11"), ("0.9.10", "0.9.11"), ("0.10.0", "0.10.0-dev"), ("x", "0.9.11"), ("0.9", "0.8.0"), ("0.9.12.1", "0.9.11")] {
            assert!(!is_newer(a, b), "{a} {b}");
        }
        let k = SigningKey::from_bytes(&[7; 32]);
        let m = Manifest::open(&sign(&offer("0.9.12", b"new"), &k, NAMESPACE), &only(k.verifying_key())).unwrap();
        assert!(m.applies("aa11", "0.9.11") && !m.applies("bb22", "0.9.11") && !m.applies("aa11", "0.9.12"));
    }

    #[test]
    fn swaps_only_a_file_that_matches_and_keeps_the_old_one() {
        let d = tmp("swap");
        let (exe, up) = (d.join("latens"), d.join("latens-data").join("updates"));
        std::fs::create_dir_all(&up).unwrap();
        let k = SigningKey::from_bytes(&[7; 32]);
        let vk = k.verifying_key();
        let put = |offered: &[u8], staged: &[u8], own_key: &SigningKey| {
            std::fs::write(&exe, b"old").unwrap();
            std::fs::write(manifest_path(&up), sign(&offer("0.9.12", offered), own_key, NAMESPACE)).unwrap();
            std::fs::write(staged_path(&up), staged).unwrap();
        };
        let go = || apply_staged(&exe, &up, "aa11", "0.9.11", &ReleaseKeys::new(vk, None), &|| true).is_some();
        // tampered file / offer signed by someone else / no offer: nothing changes, the file is thrown away
        put(b"new", b"nEw", &k);
        assert!(!go() && !staged_path(&up).exists() && std::fs::read(&exe).unwrap() == b"old");
        put(b"new", b"new", &SigningKey::from_bytes(&[9; 32]));
        assert!(!go() && std::fs::read(&exe).unwrap() == b"old");
        put(b"new", b"new", &k);
        std::fs::remove_file(manifest_path(&up)).unwrap();
        assert!(!go() && std::fs::read(&exe).unwrap() == b"old");
        // good
        put(b"new", b"new", &k);
        assert!(go());
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert_eq!(std::fs::read(d.join("latens.old")).unwrap(), b"old");
        assert!(!staged_path(&up).exists() && !manifest_path(&up).exists());
        assert!(!go(), "nothing left to do on the next start");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nodes_serve_only_their_update_folder_in_pieces() {
        let d = tmp("serve");
        let big: Vec<u8> = (0..CHUNK + 10).map(|i| i as u8).collect();
        let id: [u8; 32] = Sha256::digest(&big).into();
        std::fs::write(d.join(hex::encode(id)), &big).unwrap();
        assert_eq!(serve(&d, &id, 0), (big.len() as u64, big[..CHUNK].to_vec()));
        assert_eq!(serve(&d, &id, CHUNK as u64).1, big[CHUNK..]);
        assert_eq!(serve(&d, &id, u64::MAX), (0, vec![]));
        assert_eq!(serve(&d, &id, 1 << 40).1, Vec::<u8>::new());
        assert_eq!(serve(&d, &MANIFEST_ITEM, 0), (0, vec![]));
        assert_eq!(serve(&d.join("none"), &id, 0), (0, vec![]));
        std::fs::remove_dir_all(&d).unwrap();
    }

    // ---- v0.9.12 ----

    fn main_key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }
    fn backup_key() -> SigningKey {
        SigningKey::from_bytes(&[8; 32])
    }
    fn both() -> ReleaseKeys {
        ReleaseKeys::new(main_key().verifying_key(), Some(backup_key().verifying_key()))
    }
    fn pub_blob(k: &SigningKey) -> String {
        let mut b = Vec::new();
        put_str(&mut b, b"ssh-ed25519");
        put_str(&mut b, k.verifying_key().as_bytes());
        b64_enc(&b)
    }
    fn revocation(version: &str, genesis: &str, names: &SigningKey) -> String {
        format!("latens-update-v1\ngenesis {genesis}\nversion {version}\nrevoke {}\n", pub_blob(names))
    }
    fn signed(body: &str, k: &SigningKey) -> Vec<u8> {
        sign(body, k, NAMESPACE)
    }

    #[test]
    fn either_key_signs_offers_and_a_key_is_never_its_own_backup() {
        let d = tmp("either");
        let body = offer("0.9.13", b"new");
        for (k, ok) in [(main_key(), true), (backup_key(), true), (SigningKey::from_bytes(&[9; 32]), false)] {
            assert_eq!(best_offer(&[signed(&body, &k)], &d, "aa11", "0.9.12", &both()).is_some(), ok);
        }
        // without a backup key in the program, nothing signed by one counts
        let main_only = ReleaseKeys::new(main_key().verifying_key(), None);
        assert!(best_offer(&[signed(&body, &backup_key())], &d, "aa11", "0.9.12", &main_only).is_none());
        assert!(!main_only.revokes_main(&signed(&revocation("9.9.9", "aa11", &main_key()), &main_key()), "aa11"));
        assert!(ReleaseKeys::new(main_key().verifying_key(), Some(main_key().verifying_key())).backup.is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn revocation_by_the_backup_key_is_obeyed_saved_and_final() {
        let d = tmp("revoke");
        let evil = signed(&offer("0.9.99", b"evil"), &main_key());
        assert!(best_offer(std::slice::from_ref(&evil), &d, "aa11", "0.9.12", &both()).is_some());
        // an OLD version number on the revocation doesn't matter, nor does the order of the answers
        let rev = signed(&revocation("0.0.1", "aa11", &main_key()), &backup_key());
        assert!(best_offer(&[evil.clone(), rev.clone()], &d, "aa11", "0.9.12", &both()).is_none());
        assert_eq!(std::fs::read(revocation_path(&d)).unwrap(), rev);
        assert!(both().trust(&d, "aa11").main_revoked);
        // from now on, also when every node hides it
        assert!(best_offer(std::slice::from_ref(&evil), &d, "aa11", "0.9.12", &both()).is_none());
        std::fs::write(manifest_path(&d), &evil).unwrap();
        assert!(saved_offer(&d, "aa11", "0.9.12", &both()).is_none());
        // the backup key still works, and an offer can carry the revocation itself
        let body = offer("0.9.13", b"new") + &format!("revoke {}\n", pub_blob(&main_key()));
        let good = signed(&body, &backup_key());
        assert_eq!(best_offer(&[evil, good.clone()], &d, "aa11", "0.9.12", &both()).unwrap().0.version, "0.9.13");
        // the saved offer counts as a revocation too, if the revocation file could not be written
        std::fs::remove_file(revocation_path(&d)).unwrap();
        std::fs::write(manifest_path(&d), &good).unwrap();
        assert!(both().trust(&d, "aa11").main_revoked);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn revocations_that_do_not_count() {
        let d = tmp("norevoke");
        let evil_offer = |k: &SigningKey, line: &str| signed(&(offer("0.9.13", b"new") + line), k);
        // the main key can't revoke anyone, not even itself; the backup key can't be revoked
        for names in [main_key(), backup_key()] {
            let raw = evil_offer(&main_key(), &format!("revoke {}\n", pub_blob(&names)));
            assert!(!both().revokes_main(&raw, "aa11"));
            assert!(best_offer(std::slice::from_ref(&raw), &d, "aa11", "0.9.12", &both()).is_some(), "the rest of the offer still counts");
            std::fs::write(revocation_path(&d), &raw).unwrap();
            let t = both().trust(&d, "aa11");
            assert!(!t.main_revoked && t.keys.len() == 2);
            std::fs::remove_file(revocation_path(&d)).unwrap();
        }
        // another network; another key named
        assert!(!both().revokes_main(&signed(&revocation("1.0.0", "bb22", &main_key()), &backup_key()), "aa11"));
        assert!(!both().revokes_main(&signed(&revocation("1.0.0", "aa11", &backup_key()), &backup_key()), "aa11"));
        assert!(!both().revokes_main(&sign(&revocation("1.0.0", "aa11", &main_key()), &backup_key(), "latens-release"), "aa11"));
        // broken lines, signed by the backup: no revocation, and the offer itself still works
        let b = pub_blob(&main_key());
        for line in ["revoke\n".to_string(), "revoke \n".into(), "revoke x\n".into(), format!("revoke {}\n", &b[..60]), format!("revoke {b}AAAA\n"), format!("revoke ssh-ed25519 {b}\n"), format!("Revoke {b}\n")] {
            let raw = evil_offer(&backup_key(), &line);
            assert!(!both().revokes_main(&raw, "aa11"), "{line}");
            assert!(best_offer(std::slice::from_ref(&raw), &d, "aa11", "0.9.12", &both()).is_some(), "{line}");
        }
        assert!(!revocation_path(&d).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_tampered_revocation_file_changes_nothing_and_is_repaired() {
        let d = tmp("tamper");
        let rev = signed(&revocation("1.0.0", "aa11", &main_key()), &backup_key());
        for i in (0..rev.len() - 1).step_by(7) {
            let mut bad = rev.clone();
            bad[i] ^= 1;
            std::fs::write(revocation_path(&d), &bad).unwrap();
            let t = both().trust(&d, "aa11");
            // (a changed line break inside the signature text can still be the same signature)
            assert!(t.main_revoked || t.keys == both().trust_if(false).keys);
            assert!(!t.main_revoked || both().revokes_main(&bad, "aa11"));
        }
        for junk in [Vec::new(), rev[..rev.len() / 2].to_vec(), vec![b'x'; 40 * 1024], [rev.clone(), vec![b' '; MAX_MANIFEST]].concat()] {
            std::fs::write(revocation_path(&d), &junk).unwrap();
            assert!(!both().trust(&d, "aa11").main_revoked);
        }
        // the next node that has it repairs the file
        best_offer(std::slice::from_ref(&rev), &d, "aa11", "0.9.12", &both());
        assert_eq!(std::fs::read(revocation_path(&d)).unwrap(), rev);
        // and a later bad manifest never replaces the good file
        best_offer(&[signed(&offer("0.9.13", b"new"), &main_key())], &d, "aa11", "0.9.12", &both());
        assert_eq!(std::fs::read(revocation_path(&d)).unwrap(), rev);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_program_staged_by_a_revoked_key_is_not_swapped_in() {
        let d = tmp("staged-revoked");
        let (exe, up) = (d.join("latens"), d.join("up"));
        std::fs::create_dir_all(&up).unwrap();
        let put = |k: &SigningKey| {
            std::fs::write(&exe, b"old").unwrap();
            std::fs::write(manifest_path(&up), signed(&offer("0.9.13", b"evil"), k)).unwrap();
            std::fs::write(staged_path(&up), b"evil").unwrap();
        };
        let go = || apply_staged(&exe, &up, "aa11", "0.9.12", &both(), &|| true).is_some();
        put(&main_key());
        std::fs::write(revocation_path(&up), signed(&revocation("0.0.1", "aa11", &main_key()), &backup_key())).unwrap();
        assert!(!go() && std::fs::read(&exe).unwrap() == b"old" && !staged_path(&up).exists());
        put(&backup_key());
        assert!(go(), "the same offer signed by the backup key is fine");
        std::fs::remove_file(revocation_path(&up)).unwrap();
        put(&main_key());
        assert!(go(), "and so is one by the main key as long as it is trusted");
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn aux_line(platform: &str, path: &str, data: &[u8]) -> String {
        format!("aux {platform} {} {} {path}\n", data.len(), hex::encode(Sha256::digest(data)))
    }

    #[test]
    fn aux_lines_decide_whether_the_button_is_enough() {
        let open = |more: &str| Manifest::open(&signed(&(offer("0.9.13", b"new") + more), &main_key()), &only(main_key().verifying_key())).unwrap();
        let (tor, geo) = (if cfg!(windows) { "tor/tor.exe" } else { "tor/tor" }, "data/geoip");
        let l = |path: &str| aux_line("linux-x64", path, b"x");
        assert!(!open("").needs_full(platform()));
        if platform() == "linux-x64" {
            assert!(open("full yes\n").needs_full("linux-x64"));
            assert!(!open(&format!("full yes\n{}", l(tor))).needs_full("linux-x64"));
            assert!(open(&format!("full yes\n{}", aux_line("macos", "tor-aarch64/tor/tor", b"x"))).needs_full("linux-x64"), "lines for others don't count");
            // one bad line: never a partial update, `full` or not
            for bad in ["aux\n".to_string(), "aux linux-x64\n".into(), l("../latens"), l("network/peers.txt"), l(tor).replace("aux linux-x64 1", "aux linux-x64 0"), l(tor).replace("aux linux-x64 1", "aux linux-x64 104857601"), l(geo) + &l(geo), l(tor).trim_end().to_string() + " \n", l(tor).replace(" tor/tor", " ab tor/tor")] {
                for full in ["", "full yes\n"] {
                    let m = open(&format!("{full}{}{bad}", l(tor)));
                    assert!(m.needs_full("linux-x64"), "{bad}");
                }
            }
            // too much in total
            let big = |n: u32| format!("aux linux-x64 104857600 {} tor/lib{n}.so\n", "ab".repeat(32));
            assert!(!open(&(big(1) + &big(2))).needs_full("linux-x64"));
            assert!(open(&(big(1) + &big(2) + &big(3))).needs_full("linux-x64"));
            let many: String = (0..65).map(|n| l(&format!("tor/lib{n}.so"))).collect();
            assert!(open(&many).needs_full("linux-x64"));
        }
        // a whole real-size list fits the 16 KiB every version accepts
        let all: String = ["macos", "windows-x64", "linux-x64"].iter().flat_map(|p| (0..15).map(move |i| aux_line(p, &format!("tor-aarch64/tor/pluggable_transports/conjure-client{i}"), &[0; 9]))).collect();
        assert!(offer("0.9.13", b"new").len() + all.len() + 400 < MAX_MANIFEST);
    }

    /// The parser of v0.9.11, copied unchanged: wallets out there read our new offers with this.
    mod v0911 {
        use super::super::{signature_ok, MAX_MANIFEST, MAX_PROGRAM, SIG_BEGIN};
        use ed25519_dalek::VerifyingKey;

        #[derive(Clone, Debug, PartialEq)]
        pub struct Manifest {
            pub genesis: String,
            pub version: String,
            /// Older versions stop working from this block (0 = they keep working).
            pub min_height: u64,
            /// The bundled Tor / I2P programs changed too: the whole download is needed, not just this file.
            pub full: bool,
            pub notes: String,
            /// (platform, size, sha256)
            pub files: Vec<(String, u64, [u8; 32])>,
        }

        /// "0.9.11" / "0.10.0-dev" -> (0, 9, 11)
        fn version_key(v: &str) -> Option<(u32, u32, u32)> {
            let mut p = v.split('-').next()?.split('.');
            let k = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?);
            p.next().is_none().then_some(k)
        }

        pub fn is_newer(offered: &str, own: &str) -> bool {
            matches!((version_key(offered), version_key(own)), (Some(a), Some(b)) if a > b)
        }

        impl Manifest {
            /// Checks the signature first, then reads the text. `raw` is the text followed by the signature.
            pub fn open(raw: &[u8], key: &VerifyingKey) -> Result<Manifest, String> {
                if raw.len() > MAX_MANIFEST {
                    return Err("the update offer is too long".into());
                }
                let text = std::str::from_utf8(raw).map_err(|_| "the update offer is damaged")?;
                let at = text.find(SIG_BEGIN).ok_or("the update offer is not signed")?;
                let (body, sig) = text.split_at(at);
                if !signature_ok(body.as_bytes(), sig, key) {
                    return Err("the update offer is not signed by the Latens release key".into());
                }
                Self::parse(body).ok_or_else(|| "this version cannot read the update offer".to_string())
            }

            fn parse(body: &str) -> Option<Manifest> {
                let mut lines = body.lines();
                if lines.next()? != "latens-update-v1" {
                    return None;
                }
                let mut m =
                    Manifest { genesis: String::new(), version: String::new(), min_height: 0, full: false, notes: String::new(), files: Vec::new() };
                for l in lines.filter(|l| !l.trim().is_empty()) {
                    let (k, v) = l.split_once(' ')?;
                    match k {
                        "genesis" => m.genesis = v.trim().to_string(),
                        "version" => {
                            version_key(v)?;
                            m.version = v.to_string();
                        }
                        "min_height" => m.min_height = v.parse().ok()?,
                        "full" => m.full = v == "yes",
                        "notes" => m.notes = v.chars().filter(|c| !c.is_control()).take(300).collect(),
                        "file" => {
                            let mut w = v.split(' ');
                            let (p, n, h) = (w.next()?, w.next()?.parse().ok()?, hex::decode(w.next()?).ok()?);
                            if n == 0 || n > MAX_PROGRAM {
                                return None;
                            }
                            m.files.push((p.to_string(), n, h.try_into().ok()?));
                        }
                        _ => {} // later versions may add lines
                    }
                }
                (!m.genesis.is_empty() && !m.version.is_empty()).then_some(m)
            }

            pub fn file_for(&self, platform: &str) -> Option<(u64, [u8; 32])> {
                self.files.iter().find(|f| f.0 == platform).map(|f| (f.1, f.2))
            }

            /// Is this an update for this program, on this network?
            pub fn applies(&self, genesis: &str, own: &str) -> bool {
                self.genesis == genesis && is_newer(&self.version, own)
            }
        }
    }

    #[test]
    fn v0911_wallets_still_read_new_offers() {
        let vk = main_key().verifying_key();
        let more = format!("full yes\ndate 2026-12-29\nrevoke {}\n{}{}", pub_blob(&main_key()), aux_line("linux-x64", "tor/tor", b"t"), aux_line("macos", "tor-aarch64/tor/tor", b"t"));
        let raw = signed(&(offer("0.9.13", b"new") + &more), &main_key());
        let m = v0911::Manifest::open(&raw, &vk).unwrap();
        assert!(m.full && m.applies("aa11", "0.9.11"), "told to get the whole download");
        assert_eq!(m.file_for(platform()), Manifest::open(&raw, &only(vk)).unwrap().file_for(platform()));
        // and we read theirs
        let old = signed(&offer("0.9.13", b"new"), &main_key());
        assert!(!v0911::Manifest::open(&old, &vk).unwrap().full && !Manifest::open(&old, &only(vk)).unwrap().needs_full(platform()));
        // they don't know the backup key
        assert!(v0911::Manifest::open(&signed(&offer("0.9.13", b"new"), &backup_key()), &vk).is_err());
    }

    // ---- program + bundled Tor, together or not at all ----

    #[cfg(target_os = "linux")]
    mod together {
        use super::*;
        use std::cell::Cell;
        use std::os::unix::fs::PermissionsExt;

        const FILES: [(&str, Option<&[u8]>, &[u8]); 5] = [
            ("tor/tor", Some(b"tor-old"), b"tor-new"),
            ("tor/libssl.so.3", Some(b"ssl-old"), b"ssl-new!"),
            ("tor/libnew.so.1", None, b"same bytes"),
            ("tor/libnew.so.2", None, b"same bytes"),
            ("data/geoip", Some(b"geo"), b"geo"), // unchanged
        ];

        struct Folder {
            d: PathBuf,
            exe: PathBuf,
            up: PathBuf,
        }

        /// A Latens folder with everything downloaded.
        fn folder(name: &str) -> Folder {
            let d = tmp(name);
            let f = Folder { exe: d.join("latens"), up: d.join("latens-data/updates"), d };
            fill(&f);
            f
        }

        fn fill(f: &Folder) {
            let _ = std::fs::remove_dir_all(&f.d);
            std::fs::create_dir_all(&f.up).unwrap();
            std::fs::create_dir_all(f.d.join("tor")).unwrap();
            std::fs::create_dir_all(f.d.join("data")).unwrap();
            std::fs::write(f.d.join("latens-data/my.wallet"), b"coins").unwrap();
            std::fs::write(&f.exe, b"old").unwrap();
            let mut body = offer("0.9.13", b"new") + "full yes\n";
            for (p, old, new) in FILES {
                if let Some(o) = old {
                    std::fs::write(f.d.join(p), o).unwrap();
                }
                body += &aux_line("linux-x64", p, new);
            }
            let raw = signed(&body, &main_key());
            let m = Manifest::open(&raw, &both().trust_if(false)).unwrap();
            let need = swap::needed(&f.d, &m.aux_for("linux-x64").unwrap()).unwrap();
            assert_eq!(need.len(), 4, "the unchanged file is not needed");
            assert_eq!(m.download_size("linux-x64", &f.d), 3 + 7 + 8 + 10 + 10);
            for a in &need {
                std::fs::write(swap::staged_aux(&f.up, a), FILES.iter().find(|x| x.0 == a.path).unwrap().2).unwrap();
            }
            std::fs::write(staged_path(&f.up), b"new").unwrap();
            std::fs::write(manifest_path(&f.up), raw).unwrap();
        }

        fn is(f: &Folder, new: bool) -> bool {
            std::fs::read(f.d.join("latens-data/my.wallet")).unwrap() == b"coins"
                && std::fs::read(&f.exe).unwrap() == if new { b"new" } else { b"old" }
                && FILES.iter().all(|(p, o, n)| std::fs::read(f.d.join(p)).ok().as_deref() == if new { Some(*n) } else { *o })
        }

        fn run(f: &Folder, health: &dyn Fn() -> bool, step: swap::Step) -> bool {
            apply_steps(&f.exe, &f.up, "aa11", "0.9.12", &both(), health, step).is_some()
        }
        const FINE: swap::Step = &|| Ok(());

        #[test]
        fn all_files_change_together() {
            let f = folder("together");
            assert!(run(&f, &|| true, FINE) && is(&f, true));
            assert_eq!(std::fs::read(f.d.join("latens.old")).unwrap(), b"old");
            let mode = |p: &str| std::fs::metadata(f.d.join(p)).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode("tor/tor"), mode("tor/libssl.so.3")), (0o755, 0o644));
            // nothing left behind
            let left: Vec<_> = std::fs::read_dir(&f.up).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(left, ["lock"]);
            assert!(!run(&f, &|| true, FINE));
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        /// Runs `go` with a step that trips at the n-th change, for every n, until it no longer trips.
        fn at_every_step(trip: &dyn Fn() -> io::Result<()>, go: &mut dyn FnMut(swap::Step) -> (), after: &mut dyn FnMut(usize)) -> usize {
            for n in 0..100usize {
                let (left, tripped) = (Cell::new(n as usize), Cell::new(false));
                let step = || {
                    if left.get() == 0 && !tripped.get() {
                        tripped.set(true);
                        return trip();
                    }
                    left.set(left.get().saturating_sub(1));
                    Ok(())
                };
                go(&step);
                if !tripped.get() {
                    return n;
                }
                after(n);
            }
            panic!("never finished");
        }

        #[test]
        fn a_failure_at_any_step_puts_everything_back() {
            let f = folder("rollback");
            let n = at_every_step(
                &|| Err(io::Error::other("disk trouble")),
                &mut |step| {
                    fill(&f);
                    run(&f, &|| true, step);
                },
                &mut |n| {
                    let new = is(&f, true);
                    assert!(new || is(&f, false), "mixed files after a failure at step {n}");
                    if !new {
                        assert!(!f.up.join("swap-journal").exists());
                        // nothing was lost: the next start simply does it
                        assert!(run(&f, &|| true, FINE) && is(&f, true), "retry after step {n}");
                    }
                },
            );
            assert!(n >= 9, "{n}");
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        fn crash() -> io::Result<()> {
            std::panic::panic_any("crash");
        }
        fn crashing(go: impl FnOnce()) {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(go));
        }

        #[test]
        fn a_crash_at_any_step_is_repaired_at_the_next_start() {
            std::panic::set_hook(Box::new(|i| if i.payload().downcast_ref::<&str>() != Some(&"crash") { eprintln!("{i}") }));
            let f = folder("crash");
            let n = at_every_step(
                &crash,
                &mut |step| {
                    fill(&f);
                    crashing(|| {
                        run(&f, &|| true, step);
                    });
                },
                &mut |n| {
                    assert!([b"old", b"new"].contains(&&std::fs::read(&f.exe).unwrap()[..].try_into().unwrap()), "the program itself is always there");
                    // the repair itself also crashes, at every one of ITS steps, and is started again
                    let snapshot = copy_of(&f);
                    at_every_step(
                        &crash,
                        &mut |step2| {
                            restore(&snapshot, &f);
                            crashing(|| {
                                let _ = swap::recover(&f.exe, &f.up, step2);
                            });
                        },
                        &mut |k| {
                            swap::recover(&f.exe, &f.up, FINE).unwrap();
                            assert!(is(&f, false) || is(&f, true), "mixed files: crash at {n}, then {k}");
                        },
                    );
                    restore(&snapshot, &f);
                    let r = swap::recover(&f.exe, &f.up, FINE).unwrap();
                    assert!(is(&f, r == swap::Recovered::Finished), "step {n}: {r:?}");
                    // then the update goes through, unless it already had
                    run(&f, &|| true, FINE);
                    assert!(is(&f, true), "step {n}");
                    std::fs::remove_dir_all(&snapshot).unwrap();
                },
            );
            assert!(n >= 9, "{n}");
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        fn copy_of(f: &Folder) -> PathBuf {
            let to = f.d.with_extension("snap");
            let _ = std::fs::remove_dir_all(&to);
            assert!(std::process::Command::new("cp").arg("-a").arg(&f.d).arg(&to).status().unwrap().success());
            to
        }
        fn restore(from: &Path, f: &Folder) {
            std::fs::remove_dir_all(&f.d).unwrap();
            assert!(std::process::Command::new("cp").arg("-a").arg(from).arg(&f.d).status().unwrap().success());
        }

        #[test]
        fn a_failure_then_a_failed_rollback_is_repaired_later() {
            let f = folder("double");
            // everything from step 3 on fails, also putting things back
            let c = Cell::new(0);
            let step = || {
                c.set(c.get() + 1);
                if c.get() > 3 { Err(io::Error::other("locked")) } else { Ok(()) }
            };
            assert!(!run(&f, &|| true, &step));
            assert!(f.up.join("swap-journal").exists());
            assert!(!run(&f, &|| true, &|| Err(io::Error::other("still locked"))), "and no new swap before that");
            swap::recover(&f.exe, &f.up, FINE).unwrap();
            assert!(is(&f, false));
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        #[test]
        fn a_tor_that_does_not_start_is_taken_back() {
            let f = folder("health");
            let tor_ok = || std::fs::read(f.d.join("tor/tor")).unwrap() == b"tor-old";
            assert!(!run(&f, &tor_ok, FINE) && is(&f, false));
            assert!(!staged_path(&f.up).exists(), "not tried again at every start");
            // a bundled Tor that never worked here (another one is used) doesn't block updates
            fill(&f);
            assert!(run(&f, &|| false, FINE) && is(&f, true));
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        #[test]
        fn a_tampered_or_missing_or_linked_file_stops_everything() {
            let f = folder("tampered");
            let one = || swap::aux_files(&f.up).pop().unwrap();
            for how in 0..5 {
                fill(&f);
                match how {
                    0 => std::fs::write(one(), b"x").unwrap(),
                    1 => std::fs::remove_file(one()).unwrap(),
                    2 => {
                        let p = one();
                        std::fs::rename(&p, f.d.join("elsewhere")).unwrap();
                        std::os::unix::fs::symlink(f.d.join("elsewhere"), &p).unwrap();
                    }
                    3 => {
                        std::fs::rename(f.d.join("tor/libssl.so.3"), f.d.join("outside")).unwrap();
                        std::os::unix::fs::symlink(f.d.join("outside"), f.d.join("tor/libssl.so.3")).unwrap();
                    }
                    _ => {
                        std::fs::rename(f.d.join("data"), f.d.join("outside")).unwrap();
                        std::os::unix::fs::symlink(f.d.join("outside"), f.d.join("data")).unwrap();
                    }
                }
                assert!(!run(&f, &|| true, FINE), "{how}");
                assert!(is(&f, false) && !staged_path(&f.up).exists(), "{how}");
            }
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        #[test]
        fn a_folder_without_bundled_tor_gets_only_the_program() {
            let f = folder("no-tor");
            std::fs::remove_dir_all(f.d.join("tor")).unwrap();
            assert!(run(&f, &|| panic!("no Tor to test"), FINE));
            assert!(std::fs::read(&f.exe).unwrap() == b"new" && !f.d.join("tor").exists());
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        #[test]
        fn a_damaged_or_hostile_journal_touches_nothing() {
            let f = folder("journal");
            let h = "ab".repeat(32);
            for j in [
                "junk".to_string(),
                format!("latens-swap-v1\nid 0011223344556677\nprogram 3 {h}\naux had 1 {h} tor/tor\n"), // cut off
                format!("latens-swap-v1\nid 0011223344556677\nprogram 3 {h}\naux had 1 {h} ../../x\nend\n"),
                format!("latens-swap-v1\nid 0011223344556677\nprogram 3 {h}\naux had 1 {h} latens-data/my.wallet\nend\n"),
                format!("latens-swap-v1\nid ../../../../etc/x\nprogram 3 {h}\nend\n"),
            ] {
                fill(&f);
                std::fs::write(f.up.join("swap-journal"), &j).unwrap();
                assert_eq!(swap::recover(&f.exe, &f.up, FINE).unwrap(), swap::Recovered::Nothing, "{j}");
                assert!(is(&f, false) && !f.up.join("swap-journal").exists());
            }
            std::fs::remove_dir_all(&f.d).unwrap();
        }

        #[test]
        fn two_windows_do_not_swap_at_once() {
            let f = folder("lock");
            let held = swap::lock(&f.up).unwrap();
            assert!(!run(&f, &|| true, FINE) && is(&f, false) && staged_path(&f.up).exists());
            drop(held);
            assert!(run(&f, &|| true, FINE));
            std::fs::remove_dir_all(&f.d).unwrap();
        }
    }
}
