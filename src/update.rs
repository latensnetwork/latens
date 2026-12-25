//! Wallet updates (v0.9.11): "New version ready", one click, never silent.
//!
//! * The offer (`Manifest`) and the program files come from the same nodes the wallet already
//!   syncs with, over I2P / Tor (`net::Msg::GetUpdate`). No website is contacted.
//! * Nodes are not trusted: the offer must carry a valid signature by the Latens release key
//!   (built into this program, `docs/release-signing/`), made for the `latens-update` namespace,
//!   for this exact network (genesis id), and for a NEWER version than this one (no downgrades).
//!   The downloaded file must match the size and SHA-256 in the signed offer.
//! * Nothing is downloaded until the user presses Update, and nothing is swapped until the
//!   program restarts. Only the `latens` program file changes; `latens-data/` (keys, chain) is
//!   not touched. The old program stays next to it as `latens.old`.
//!
//! What a node (or whoever runs it) can do: hide an update from you. Nothing more.
//!
//! Node side: put `manifest` and the program files (each named by its SHA-256) into
//! `<data-dir>/updates/` (see packaging/make_update.sh). No restart needed.

use crate::net::{self, Msg, Transport};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Bytes of a file per reply: small enough for a slow I2P tunnel to finish well inside IO_TIMEOUT.
pub const CHUNK: usize = 128 * 1024;
pub const MAX_MANIFEST: usize = 16 * 1024;
const MAX_PROGRAM: u64 = 100 * 1024 * 1024;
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
    let blob = b64(w.next()?)?;
    let mut b = blob.as_slice();
    if take_str(&mut b)? != b"ssh-ed25519" {
        return None;
    }
    VerifyingKey::from_bytes(take_str(&mut b)?.try_into().ok()?).ok()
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
// the signed offer
// ---------------------------------------------------------------------------------------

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

pub fn release_key() -> VerifyingKey {
    parse_key(RELEASE_KEY).expect("built-in release key")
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
pub fn part_path(dir: &Path) -> PathBuf {
    dir.join("latens.part")
}
fn staged_path(dir: &Path) -> PathBuf {
    dir.join(if cfg!(windows) { "latens-new.exe" } else { "latens-new" })
}

async fn fetch(s: &mut net::Session, item: [u8; 32], offset: u64) -> io::Result<(u64, Vec<u8>)> {
    match s.request_once(&Msg::GetUpdate { item, offset }).await? {
        Msg::UpdateData { total, data } if data.len() <= CHUNK => Ok((total, data)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected reply to GetUpdate")),
    }
}

/// Asks the nodes for an update offer; keeps the newest valid one that applies to us in `dir`.
/// Err only when no node could be asked at all.
pub async fn check(t: &Transport, peers: &[String], dir: &Path, genesis: &str, own: &str, key: &VerifyingKey) -> Result<Option<Manifest>, String> {
    let mut best: Option<(Manifest, Vec<u8>)> = None;
    let mut answered = false;
    for p in peers {
        let Ok(mut s) = t.session(p).await else { continue };
        let Ok((_, raw)) = fetch(&mut s, MANIFEST_ITEM, 0).await else { continue }; // an older node hangs up
        answered = true;
        if raw.is_empty() {
            continue;
        }
        match Manifest::open(&raw, key) {
            Ok(m) if m.applies(genesis, own) && best.as_ref().map_or(true, |b| is_newer(&m.version, &b.0.version)) => best = Some((m, raw)),
            Ok(_) => {}
            Err(e) => eprintln!("[update] ignoring an offer: {e}"),
        }
    }
    if let Some((m, raw)) = best {
        std::fs::create_dir_all(dir).and_then(|_| std::fs::write(manifest_path(dir), raw)).map_err(|e| format!("could not save the update offer: {e}"))?;
        return Ok(Some(m));
    }
    if answered {
        Ok(None)
    } else {
        Err("no node answered the update check".into())
    }
}

/// The saved offer, checked again from scratch.
pub fn saved_offer(dir: &Path, genesis: &str, own: &str, key: &VerifyingKey) -> Option<Manifest> {
    let raw = std::fs::read(manifest_path(dir)).ok()?;
    Manifest::open(&raw, key).ok().filter(|m| m.applies(genesis, own))
}

fn file_matches(p: &Path, size: u64, sha: &[u8; 32]) -> bool {
    let run = || -> io::Result<bool> {
        let mut f = std::fs::File::open(p)?;
        if f.metadata()?.len() != size {
            return Ok(false);
        }
        let mut h = Sha256::new();
        io::copy(&mut f, &mut h)?;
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

/// Downloads this computer's program from the saved offer and stages it for the next start.
pub async fn download(t: &Transport, peers: &[String], dir: &Path, m: &Manifest, genesis_file: &Path) -> Result<(), String> {
    let (size, sha) = m.file_for(platform()).ok_or("this update has no file for this kind of computer")?;
    let part = part_path(dir);
    let staged = staged_path(dir);
    let _ = std::fs::remove_file(&staged);
    if std::fs::metadata(&part).map_or(false, |x| x.len() > size) {
        let _ = std::fs::remove_file(&part);
    }
    let mut why = "no node could be reached".to_string();
    // twice around: a busy node may be free again by then
    for p in peers.iter().chain(peers) {
        if let Err(e) = download_from(t, p, &part, size, sha).await {
            why = e.to_string();
            continue;
        }
        if file_matches(&part, size, &sha) {
            return stage(&part, &staged, genesis_file);
        }
        // wrong bytes (a bad node, or a leftover of an older offer): start over with the next one
        let _ = std::fs::remove_file(&part);
        why = "the downloaded file did not match the signed list".into();
    }
    Err(format!("the update could not be downloaded: {why}"))
}

/// Last test before it is offered for the restart: the new program must run here and read our network file.
fn stage(part: &Path, staged: &Path, genesis_file: &Path) -> Result<(), String> {
    std::fs::rename(part, staged).map_err(|e| format!("could not save the new program: {e}"))?;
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

/// Called when the wallet starts: if an update was downloaded, checks it once more and swaps it in.
/// Returns the program to start instead of this one.
pub fn apply_staged(exe: &Path, dir: &Path, genesis: &str, own: &str, key: &VerifyingKey) -> Option<PathBuf> {
    let staged = staged_path(dir);
    if !staged.is_file() {
        return None;
    }
    let good = saved_offer(dir, genesis, own, key)
        .and_then(|m| m.file_for(platform()).filter(|_| !m.full).map(|(size, sha)| (m.version, file_matches(&staged, size, &sha))));
    let Some((version, true)) = good else {
        let _ = std::fs::remove_file(&staged);
        return None;
    };
    let mut old = exe.as_os_str().to_owned();
    old.push(".old");
    let old = PathBuf::from(old);
    let _ = std::fs::remove_file(&old);
    let swap = || -> io::Result<()> {
        std::fs::rename(exe, &old)?;
        std::fs::rename(&staged, exe).inspect_err(|_| {
            let _ = std::fs::rename(&old, exe);
        })
    };
    match swap() {
        Ok(()) => {
            let _ = std::fs::remove_file(manifest_path(dir));
            println!("Updated Latens to v{version}. (The old program is kept as {}.)\n", old.display());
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

    fn b64_enc(d: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        d.chunks(3)
            .map(|c| {
                let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
                (0..4).map(|i| if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' }).collect::<String>()
            })
            .collect()
    }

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

    #[test]
    fn built_in_key_is_the_published_one() {
        // fingerprint of the ssh key blob, as printed by `ssh-keygen -lf` and in docs/VERIFY.md
        release_key();
        let blob = b64(include_str!("../docs/release-signing/latens-release-signing.pub").split_whitespace().nth(1).unwrap()).unwrap();
        assert_eq!(b64_enc(&Sha256::digest(blob)).trim_end_matches('='), "odpX/09PI/LUq/C+YlkYf/4xa+zhIIDeNYEC6Pu4zJg");
    }

    #[test]
    fn only_offers_signed_by_the_release_key_are_read() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let vk = k.verifying_key();
        let body = offer("0.9.12", b"new");
        let good = sign(&body, &k, NAMESPACE);
        let m = Manifest::open(&good, &vk).unwrap();
        assert_eq!((m.version.as_str(), m.min_height, m.full, m.notes.as_str()), ("0.9.12", 500, false, "Faster."));
        assert_eq!(m.file_for(platform()).unwrap().0, 3);
        // other key, other namespace (a signed SHA256SUMS list), changed text, no signature
        assert!(Manifest::open(&good, &SigningKey::from_bytes(&[8; 32]).verifying_key()).is_err());
        assert!(Manifest::open(&sign(&body, &k, "latens-release"), &vk).is_err());
        let changed = String::from_utf8(good.clone()).unwrap().replace("0.9.12", "0.9.13");
        assert!(Manifest::open(changed.as_bytes(), &vk).is_err());
        assert!(Manifest::open(body.as_bytes(), &vk).is_err());
        for cut in 0..good.len() - 1 {
            assert!(Manifest::open(&good[..cut], &vk).is_err(), "{cut}");
        }
    }

    #[test]
    fn never_older_never_another_network() {
        assert!(is_newer("0.9.12", "0.9.11") && is_newer("0.10.0", "0.9.99") && is_newer("1.0.0", "0.10.0-dev"));
        for (a, b) in [("0.9.11", "0.9.11"), ("0.9.10", "0.9.11"), ("0.10.0", "0.10.0-dev"), ("x", "0.9.11"), ("0.9", "0.8.0"), ("0.9.12.1", "0.9.11")] {
            assert!(!is_newer(a, b), "{a} {b}");
        }
        let k = SigningKey::from_bytes(&[7; 32]);
        let m = Manifest::open(&sign(&offer("0.9.12", b"new"), &k, NAMESPACE), &k.verifying_key()).unwrap();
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
        let go = || apply_staged(&exe, &up, "aa11", "0.9.11", &vk).is_some();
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
}
