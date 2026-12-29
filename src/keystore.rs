//! Passphrase protection for wallet key files (v0.9.6+).
//!
//! A protected key file is ONE line of text:
//!
//!   `latens-wallet-enc1:` + hex( version(1) | argon2 m_kib(4) | t(4) | p(4) | salt(16) | nonce(12) | ciphertext+tag )
//!
//! * The passphrase becomes a 32-byte key with Argon2id (memory-hard, so guessing is slow and costs
//!   RAM). The three Argon2 settings are stored in the file, so they can be raised later.
//! * The key bytes are sealed with ChaCha20-Poly1305. The header (version, settings, salt) is
//!   authenticated too, so changing any byte of the file makes opening it fail.
//! * A wrong passphrase and a damaged file look the same on purpose: no partial key is ever shown.
//! * Old plain files (hex only) still open. `latens wallet-encrypt` (or the quickstart prompt) turns one
//!   into a protected file: the new file is written, read back and opened, and only then takes the plain
//!   one's place. No plain copy is kept. (Up to v0.9.11 one was, as `<name>.plain-backup`. If it is still
//!   there, the app says so and offers to delete it, after proving that the protected file holds the same key.)
//!
//! This protects a copied file, a stolen disk and a cloud backup. It does NOT protect against malware
//! running while the wallet is unlocked, a keylogger, or a weak passphrase. There is no recovery for a
//! lost passphrase.
//!
//! How child processes get the passphrase: the wallet app asks once, then writes it to the child's
//! standard input (never to the command line or an environment variable) and sets
//! `LATENS_PASSPHRASE_STDIN=1` (a flag, not a secret) so the child knows to read one line.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::io::{self, BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const PREFIX: &str = "latens-wallet-enc1:";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
/// Default Argon2id cost: 64 MiB of memory, 3 passes, 1 lane (a second or less on a laptop).
const M_KIB: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 1;
/// Upper limits when OPENING a file, so a hostile file cannot make us allocate gigabytes.
const MAX_M_KIB: u32 = 512 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 4;
pub const MIN_PASSPHRASE_CHARS: usize = 10;

const DAMAGED: &str = "wrong passphrase, or the wallet file is damaged";

/// The passphrase this process already knows (typed once, or read from standard input).
static PASS: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

pub fn is_encrypted(text: &str) -> bool {
    text.trim_start().starts_with(PREFIX)
}

fn derive(pass: &str, salt: &[u8], m_kib: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m_kib, t, p, Some(32)).map_err(|e| format!("bad passphrase settings: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(pass.as_bytes(), salt, &mut key[..]).map_err(|e| format!("could not derive the key: {e}"))?;
    Ok(key)
}

/// Seals `secret` under `pass` with the default Argon2id cost. Returns the one-line file text.
#[cfg(test)]
fn encrypt(secret: &[u8], pass: &str) -> Result<String, String> {
    encrypt_with(secret, pass, M_KIB, T_COST, P_COST)
}

fn encrypt_with(secret: &[u8], pass: &str, m_kib: u32, t: u32, p: u32) -> Result<String, String> {
    if pass.is_empty() {
        return Err("the passphrase cannot be empty".into());
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| format!("no randomness: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| format!("no randomness: {e}"))?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(VERSION);
    header.extend_from_slice(&m_kib.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.extend_from_slice(&p.to_le_bytes());
    header.extend_from_slice(&salt);
    let key = derive(pass, &salt, m_kib, t, p)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: &header })
        .map_err(|_| "encryption failed".to_string())?;
    let mut blob = header;
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&sealed);
    Ok(format!("{PREFIX}{}", hex::encode(blob)))
}

/// Opens a protected file's text. Any failure says the same thing: wrong passphrase or damaged file.
pub fn decrypt(text: &str, pass: &str) -> Result<Vec<u8>, String> {
    let body = text.trim().strip_prefix(PREFIX).ok_or_else(|| "this is not a protected Latens wallet file".to_string())?;
    let blob = hex::decode(body).map_err(|_| DAMAGED.to_string())?;
    if blob.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(DAMAGED.into());
    }
    if blob[0] != VERSION {
        return Err("this wallet file was made by a newer Latens: update the program".into());
    }
    let word = |i: usize| u32::from_le_bytes([blob[i], blob[i + 1], blob[i + 2], blob[i + 3]]);
    let (m_kib, t, p) = (word(1), word(5), word(9));
    if m_kib > MAX_M_KIB || t == 0 || t > MAX_T_COST || p == 0 || p > MAX_P_COST {
        return Err("this wallet file has passphrase settings this program does not accept".into());
    }
    let salt = &blob[13..13 + SALT_LEN];
    let nonce = &blob[HEADER_LEN..HEADER_LEN + NONCE_LEN];
    let sealed = &blob[HEADER_LEN + NONCE_LEN..];
    let key = derive(pass, salt, m_kib, t, p)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: &blob[..HEADER_LEN] })
        .map_err(|_| DAMAGED.to_string())
}

// ---------------------------------------------------------------------------------------
// passphrase handling
// ---------------------------------------------------------------------------------------

pub fn set_passphrase(p: &str) {
    if let Ok(mut g) = PASS.lock() {
        *g = Some(Zeroizing::new(p.to_string()));
    }
}

fn known_passphrase() -> Option<String> {
    PASS.lock().ok().and_then(|g| g.as_ref().map(|z| z.as_str().to_owned()))
}

/// Call once at program start. If the parent process asked for it (LATENS_PASSPHRASE_STDIN=1, or the
/// `--passphrase-stdin` flag), reads ONE line from standard input and remembers it.
pub fn init_from_stdin_if_requested(args: &[String]) {
    let asked = std::env::var_os("LATENS_PASSPHRASE_STDIN").is_some() || args.iter().any(|a| a == "--passphrase-stdin");
    if !asked {
        return;
    }
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_ok() {
        let p = line.trim_end_matches(|c: char| c == '\r' || c == '\n');
        if !p.is_empty() {
            set_passphrase(p);
        }
    }
}

/// What to say when a question can't be answered because the input is closed.
pub const INPUT_ENDED: &str = "The input ended before this was answered, so it was cancelled. Nothing more was done.";

/// One typed line without the spaces around it; None = the input has ended (or can't be read).
pub fn read_answer(input: &mut impl BufRead) -> Option<String> {
    let mut s = String::new();
    match input.read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_string()),
    }
}

/// Hidden typing. Err(INPUT_ENDED) when the input is closed.
pub fn ask_hidden(q: &str, what: &str) -> Result<String, String> {
    rpassword::prompt_password(q).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => INPUT_ENDED.to_string(),
        _ => format!("could not read the {what}: {e}"),
    })
}

/// The passphrase for a protected file: already known, else asked for on the terminal.
pub fn passphrase_for(path: &Path, text: &str) -> io::Result<String> {
    if let Some(p) = known_passphrase() {
        return Ok(p);
    }
    if !io::stdin().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "this wallet file is protected by a passphrase: run the command in a terminal, or send the passphrase on standard input with --passphrase-stdin",
        ));
    }
    let p = prompt_existing(text, &path.display().to_string()).map_err(io::Error::other)?;
    set_passphrase(&p);
    Ok(p)
}

/// Asks (hidden typing, up to 3 tries) until the passphrase opens the file text.
pub fn prompt_existing(text: &str, label: &str) -> Result<String, String> {
    for attempt in 1..=3 {
        let p = ask_hidden(&format!("Passphrase for {label}: "), "passphrase")?;
        match decrypt(text, &p) {
            Ok(_) => return Ok(p),
            Err(e) => {
                eprintln!("{e}");
                if attempt == 3 {
                    return Err("too many wrong passphrases".into());
                }
            }
        }
    }
    Err("no passphrase".into())
}

pub fn check_new_passphrase(p: &str) -> Result<(), String> {
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        Err(format!("Use at least {MIN_PASSPHRASE_CHARS} characters. Five random words works well."))
    } else {
        Ok(())
    }
}

/// Asks for a new passphrase twice (hidden typing).
pub fn prompt_new_passphrase() -> Result<String, String> {
    println!(
        "\nChoose a passphrase for this wallet file (at least {MIN_PASSPHRASE_CHARS} characters; five random words is good).\n\
         There is NO way to recover it. If you lose it, the coins are gone. Write it down and keep it offline."
    );
    for _ in 0..3 {
        let a = ask_hidden("New passphrase: ", "passphrase")?;
        if let Err(e) = check_new_passphrase(&a) {
            eprintln!("{e}");
            continue;
        }
        let b = ask_hidden("Type it again: ", "passphrase")?;
        if a == b {
            return Ok(a);
        }
        eprintln!("The two did not match. Try again.");
    }
    Err("no passphrase was set".into())
}

// ---------------------------------------------------------------------------------------
// turning a plain key file into a protected one
// ---------------------------------------------------------------------------------------

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut o = p.as_os_str().to_owned();
    o.push(suffix);
    PathBuf::from(o)
}

fn write_new_private(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(text.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

/// Said wherever a plain key file goes away: we can't promise that its bytes are gone.
pub const ERASE_NOTE: &str = "Deleting or overwriting a file does not guarantee that it is gone: SSDs, backups (Time Machine, OneDrive,\n\
    iCloud) and other copies of the folder can still hold the unprotected key. If someone else could have got\n\
    one, make a new wallet and send your coins to it.";

/// Seals `secret` into a new file next to `path`, forces it to disk, reads it back and opens it. Returns the new
/// file; `path` itself is not touched. On an error nothing is left behind.
fn sealed_beside(path: &Path, secret: &[u8], pass: &str, cost: (u32, u32, u32)) -> Result<PathBuf, String> {
    let sealed = encrypt_with(secret, pass, cost.0, cost.1, cost.2)?;
    let mut r = [0u8; 4];
    getrandom::getrandom(&mut r).map_err(|e| format!("no randomness: {e}"))?;
    // a new name each time, so a file left by a power cut is never in the way (it is protected too)
    let tmp = with_suffix(path, &format!(".enc-tmp-{}", hex::encode(r)));
    let check = || -> Result<(), String> {
        write_new_private(&tmp, &sealed).map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        let back = std::fs::read_to_string(&tmp).map_err(|e| format!("could not read {} back: {e}", tmp.display()))?;
        if *Zeroizing::new(decrypt(&back, pass)?) != *secret {
            return Err("the self-check failed".into());
        }
        Ok(())
    };
    check().inspect_err(|_| drop(std::fs::remove_file(&tmp)))?;
    Ok(tmp)
}

/// Makes a finished rename survive a power cut (the folder's own record; Windows does this by itself).
fn sync_folder_of(path: &Path) {
    #[cfg(unix)]
    if let Some(d) = path.parent() {
        let d = if d.as_os_str().is_empty() { Path::new(".") } else { d };
        let _ = std::fs::File::open(d).and_then(|f| f.sync_all());
    }
    let _ = path;
}

/// Writes a NEW wallet file that is protected from the start: the plain key never reaches the disk.
pub fn write_protected(path: &Path, secret: &[u8], pass: &str) -> Result<(), String> {
    write_protected_with(path, secret, pass, (M_KIB, T_COST, P_COST))
}

fn write_protected_with(path: &Path, secret: &[u8], pass: &str, cost: (u32, u32, u32)) -> Result<(), String> {
    let tmp = sealed_beside(path, secret, pass, cost)?;
    let r = if path.exists() {
        Err(format!("{} already exists; nothing was changed", path.display()))
    } else {
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    };
    r.inspect_err(|_| drop(std::fs::remove_file(&tmp)))?;
    sync_folder_of(path);
    Ok(())
}

/// Protects a plain key file with `pass`, so that a failure at any point leaves a file that opens:
/// 1. read the plain file; 2. write the sealed key to a new file, force it to disk, read it back, open it and
/// compare; 3. put it in the plain file's place in one step (rename). No plain copy is kept.
pub fn protect_file(path: &Path, pass: &str) -> Result<(), String> {
    protect_file_with(path, pass, (M_KIB, T_COST, P_COST))
}

fn protect_file_with(path: &Path, pass: &str, cost: (u32, u32, u32)) -> Result<(), String> {
    // a link: replace the real file, not the link (which would leave the plain key behind it)
    let path = &std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?);
    if is_encrypted(&text) {
        return Err("this wallet file already has a passphrase".into());
    }
    let secret = plain_key(&text)?;
    let tmp = sealed_beside(path, &secret, pass, cost)?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not put the protected file in place (the wallet file is unchanged): {e}")
    })?;
    sync_folder_of(path);
    Ok(())
}

/// The key bytes in a plain wallet file's text.
fn plain_key(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    match hex::decode(text.trim()) {
        Ok(k) if !k.is_empty() => Ok(Zeroizing::new(k)),
        _ => Err("this does not look like a Latens key file".into()),
    }
}

// ---------------------------------------------------------------------------------------
// the unprotected copy that versions up to v0.9.11 left behind
// ---------------------------------------------------------------------------------------

pub fn plain_backup_path(key: &Path) -> PathBuf {
    with_suffix(key, ".plain-backup")
}

/// The unprotected copy next to a wallet file, if there is one (also a broken link of that name).
pub fn plain_leftover(key: &Path) -> Option<PathBuf> {
    let p = plain_backup_path(key);
    std::fs::symlink_metadata(&p).is_ok().then_some(p)
}

/// Ok = the unprotected copy can go: the protected file, read from disk now, opens with `pass` to the same key.
pub fn leftover_is_spare(key: &Path, pass: &str) -> Result<(), String> {
    let left = plain_backup_path(key);
    let meta = std::fs::symlink_metadata(&left).map_err(|e| format!("{}: {e}", left.display()))?;
    if !meta.is_file() {
        return Err("it is not a normal file".into());
    }
    let text = std::fs::read_to_string(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let sealed = Zeroizing::new(decrypt(&text, pass)?);
    let plain = Zeroizing::new(std::fs::read_to_string(&left).map_err(|e| format!("it can't be read ({e})"))?);
    if *plain_key(&plain).map_err(|_| "it does not hold a Latens key".to_string())? != *sealed {
        return Err("it holds a DIFFERENT key than your wallet file, maybe the only copy of another wallet".into());
    }
    Ok(())
}

/// Warns about an unprotected copy and deletes it only if it is proven to be spare AND the user types DELETE.
/// `ask` puts a question and returns the answer. True = there is no unprotected copy (any more).
pub fn offer_leftover_removal(key: &Path, pass: &str, mut ask: impl FnMut(&str) -> String) -> bool {
    let Some(left) = plain_leftover(key) else { return true };
    println!(
        "\nWARNING: an UNPROTECTED copy of your wallet key, left by an older version of Latens, is still here:\n  {}\nAnyone who copies that file, or this folder, can spend your coins without your passphrase.",
        left.display()
    );
    if let Err(why) = leftover_is_spare(key, pass) {
        println!("Latens will not delete it for you: {why}.\nLook at it yourself before you decide what to do with it.\n");
        return false;
    }
    println!(
        "Checked just now: your passphrase opens your protected wallet file, and it holds the same key.\nWithout this copy, you need your passphrase (or your 24 words, if this wallet has them) to get to your coins."
    );
    if ask("Type DELETE to delete the unprotected copy, or press Enter to keep it: ") != "DELETE" {
        println!("Kept. Latens will ask again next time.\n");
        return false;
    }
    // look again: the question may have been open for a long time
    if let Err(e) = leftover_is_spare(key, pass).and_then(|_| std::fs::remove_file(&left).map_err(|e| e.to_string())) {
        println!("It was not deleted: {e}.\n");
        return false;
    }
    println!("Deleted. {ERASE_NOTE}\n");
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cheap settings so the tests run fast; the default cost is exercised once in `default_cost_round_trip`.
    const FAST: (u32, u32, u32) = (256, 1, 1);

    fn seal(secret: &[u8], pass: &str) -> String {
        encrypt_with(secret, pass, FAST.0, FAST.1, FAST.2).unwrap()
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("latens-keystore-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn closed_input_is_not_an_answer() {
        let mut i = &b" y \n\nlast"[..];
        assert_eq!([read_answer(&mut i), read_answer(&mut i), read_answer(&mut i), read_answer(&mut i)], [Some("y".into()), Some("".into()), Some("last".into()), None]);
    }

    #[test]
    fn round_trip_and_format() {
        let secret = vec![7u8; 64];
        let s = seal(&secret, "correct horse battery");
        assert!(s.starts_with(PREFIX) && is_encrypted(&s) && !s.contains(' ') && !s.contains('\n'));
        assert_eq!(decrypt(&s, "correct horse battery").unwrap(), secret);
        assert_eq!(decrypt(&format!("  {s}\n"), "correct horse battery").unwrap(), secret, "whitespace around the line is fine");
        assert!(!s.contains(&hex::encode(&secret)), "the plain key must not appear in the file");
    }

    #[test]
    fn two_seals_of_the_same_key_differ() {
        assert_ne!(seal(&[1u8; 64], "same passphrase!"), seal(&[1u8; 64], "same passphrase!"));
    }

    #[test]
    fn wrong_passphrase_is_refused_with_the_same_message_as_damage() {
        let s = seal(&[9u8; 64], "right passphrase");
        assert_eq!(decrypt(&s, "wrong passphrase").unwrap_err(), DAMAGED);
        assert_eq!(decrypt(&s, "").unwrap_err(), DAMAGED);
    }

    #[test]
    fn every_kind_of_tampering_is_caught() {
        let s = seal(&[3u8; 64], "tamper test pass");
        let body = &s[PREFIX.len()..];
        // flip one hex digit at several places: version, settings, salt, nonce, ciphertext, tag
        for pos in [0usize, 2, 10, 20, 30, 50, 70, body.len() / 2, body.len() - 1] {
            let mut b: Vec<u8> = body.as_bytes().to_vec();
            b[pos] = if b[pos] == b'0' { b'1' } else { b'0' };
            let bad = format!("{PREFIX}{}", String::from_utf8(b).unwrap());
            assert!(decrypt(&bad, "tamper test pass").is_err(), "flip at {pos} was not caught");
        }
        assert!(decrypt(&s[..s.len() - 2], "tamper test pass").is_err(), "truncated");
        assert!(decrypt(&format!("{s}00"), "tamper test pass").is_err(), "extended");
        assert!(decrypt(&format!("{PREFIX}zz"), "x").is_err(), "not hex");
        assert!(decrypt(&format!("{PREFIX}"), "x").is_err(), "empty body");
        assert!(decrypt("00ff", "x").is_err(), "no prefix");
    }

    #[test]
    fn hostile_settings_are_refused_before_any_work() {
        let s = seal(&[5u8; 64], "settings test pass");
        let mut blob = hex::decode(&s[PREFIX.len()..]).unwrap();
        blob[1..5].copy_from_slice(&(MAX_M_KIB + 1).to_le_bytes()); // too much memory
        let huge = format!("{PREFIX}{}", hex::encode(&blob));
        assert!(decrypt(&huge, "settings test pass").unwrap_err().contains("settings"));
        let mut blob = hex::decode(&s[PREFIX.len()..]).unwrap();
        blob[5..9].copy_from_slice(&0u32.to_le_bytes()); // zero passes
        assert!(decrypt(&format!("{PREFIX}{}", hex::encode(&blob)), "settings test pass").unwrap_err().contains("settings"));
        let mut blob = hex::decode(&s[PREFIX.len()..]).unwrap();
        blob[0] = 2; // a newer file format
        assert!(decrypt(&format!("{PREFIX}{}", hex::encode(&blob)), "settings test pass").unwrap_err().contains("newer"));
    }

    #[test]
    fn empty_passphrase_is_refused_when_sealing() {
        assert!(encrypt_with(&[1u8; 64], "", FAST.0, FAST.1, FAST.2).is_err());
        assert!(check_new_passphrase("short").is_err());
        assert!(check_new_passphrase("five random words here").is_ok());
    }

    #[test]
    fn default_cost_round_trip() {
        let s = encrypt(&[4u8; 64], "default cost passphrase").unwrap();
        let blob = hex::decode(&s[PREFIX.len()..]).unwrap();
        assert_eq!(u32::from_le_bytes(blob[1..5].try_into().unwrap()), M_KIB);
        assert_eq!(decrypt(&s, "default cost passphrase").unwrap(), vec![4u8; 64]);
    }

    const GOOD: &str = "a good long passphrase";

    fn names(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        v.sort();
        v
    }

    /// No file in the folder holds the plain key.
    fn no_plain_key_in(d: &Path, secret: &[u8]) -> bool {
        names(d).iter().all(|n| !std::fs::read_to_string(d.join(n)).unwrap().contains(&hex::encode(secret)))
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn protecting_a_file_leaves_only_the_protected_one() {
        let d = tmpdir("protect");
        let p = d.join("my.wallet");
        let secret = vec![0xabu8; 64];
        std::fs::write(&p, format!("{}\n", hex::encode(&secret))).unwrap();
        protect_file_with(&p, GOOD, FAST).unwrap();
        assert_eq!(names(&d), ["my.wallet"], "no plain copy, no temporary file");
        assert!(no_plain_key_in(&d, &secret));
        let now = std::fs::read_to_string(&p).unwrap();
        assert_eq!(decrypt(&now, GOOD).unwrap(), secret);
        #[cfg(unix)]
        assert_eq!(mode(&p), 0o600);
        // a second run must refuse and change nothing
        assert!(protect_file_with(&p, GOOD, FAST).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), now);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_protect_leaves_the_wallet_as_it_was() {
        let d = tmpdir("junk");
        let p = d.join("x.wallet");
        for junk in ["not hex at all\n", "", "\n"] {
            std::fs::write(&p, junk).unwrap();
            assert!(protect_file_with(&p, GOOD, FAST).is_err());
            assert_eq!(std::fs::read_to_string(&p).unwrap(), junk, "unchanged");
        }
        let plain = format!("{}\n", hex::encode([1u8; 64]));
        std::fs::write(&p, &plain).unwrap();
        assert!(protect_file_with(&p, "", FAST).is_err(), "empty passphrase");
        assert_eq!((std::fs::read_to_string(&p).unwrap(), names(&d)), (plain, vec!["x.wallet".to_string()]));
        assert!(protect_file_with(&d.join("missing"), GOOD, FAST).is_err());
        // someone else's plain-backup is not touched, and is not in the way
        std::fs::write(plain_backup_path(&p), "precious").unwrap();
        std::fs::write(d.join("x.wallet.enc-tmp"), "left by an older version").unwrap();
        protect_file_with(&p, GOOD, FAST).unwrap();
        assert_eq!(std::fs::read_to_string(plain_backup_path(&p)).unwrap(), "precious");
        assert_eq!(decrypt(&std::fs::read_to_string(&p).unwrap(), GOOD).unwrap(), [1u8; 64]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn protecting_through_a_link_replaces_the_real_file() {
        let d = tmpdir("link");
        std::fs::write(d.join("real"), hex::encode([2u8; 64])).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("my.wallet")).unwrap();
        protect_file_with(&d.join("my.wallet"), GOOD, FAST).unwrap();
        assert!(is_encrypted(&std::fs::read_to_string(d.join("real")).unwrap()) && no_plain_key_in(&d, &[2u8; 64]));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_new_wallet_is_protected_from_the_start_and_never_overwrites() {
        let d = tmpdir("new");
        let p = d.join("my.wallet");
        write_protected_with(&p, &[5u8; 64], GOOD, FAST).unwrap();
        assert_eq!(names(&d), ["my.wallet"]);
        assert!(no_plain_key_in(&d, &[5u8; 64]));
        assert_eq!(decrypt(&std::fs::read_to_string(&p).unwrap(), GOOD).unwrap(), [5u8; 64]);
        #[cfg(unix)]
        assert_eq!(mode(&p), 0o600);
        assert!(write_protected_with(&p, &[6u8; 64], GOOD, FAST).unwrap_err().contains("already exists"));
        assert_eq!(decrypt(&std::fs::read_to_string(&p).unwrap(), GOOD).unwrap(), [5u8; 64]);
        assert_eq!(names(&d), ["my.wallet"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_leftover_plain_copy_goes_only_when_proven_spare_and_confirmed() {
        let d = tmpdir("leftover");
        let p = d.join("my.wallet");
        let left = plain_backup_path(&p);
        std::fs::write(&p, seal(&[7u8; 64], GOOD)).unwrap();
        let never = |_: &str| -> String { panic!("must not ask") };
        assert!(offer_leftover_removal(&p, GOOD, never), "nothing there: nothing to do");
        // same key, but the user doesn't type exactly DELETE
        std::fs::write(&left, format!("{}\n", hex::encode([7u8; 64]))).unwrap();
        for no in ["", "y", "yes", "delete"] {
            assert!(!offer_leftover_removal(&p, GOOD, |_| no.into()));
            assert!(left.exists());
        }
        // the wrong passphrase, another wallet's key, or junk: kept, without even asking
        assert!(!offer_leftover_removal(&p, "wrong passphrase", never));
        for other in [hex::encode([8u8; 64]), "junk".into(), String::new()] {
            std::fs::write(&left, &other).unwrap();
            assert!(!offer_leftover_removal(&p, GOOD, never));
            assert_eq!(std::fs::read_to_string(&left).unwrap(), other);
        }
        // the wallet file breaks while the question is open: kept
        std::fs::write(&left, hex::encode([7u8; 64])).unwrap();
        let whole = std::fs::read_to_string(&p).unwrap();
        assert!(!offer_leftover_removal(&p, GOOD, |_| {
            std::fs::write(&p, &whole[..whole.len() - 2]).unwrap();
            "DELETE".into()
        }));
        assert!(left.exists());
        // a wallet file without a passphrase: its copy is not spare
        std::fs::write(&p, hex::encode([7u8; 64])).unwrap();
        assert!(!offer_leftover_removal(&p, GOOD, never) && left.exists());
        // proven and confirmed
        std::fs::write(&p, &whole).unwrap();
        assert!(offer_leftover_removal(&p, GOOD, |_| "DELETE".into()));
        assert_eq!(names(&d), ["my.wallet"]);
        assert_eq!(decrypt(&std::fs::read_to_string(&p).unwrap(), GOOD).unwrap(), [7u8; 64]);
        assert!(ERASE_NOTE.contains("does not guarantee"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
