//! Putting a downloaded update in place (v0.9.12): the `latens` program and, if they changed too,
//! the bundled Tor files, as ONE step that either happens completely or not at all.
//!
//! * Which files: only the exact files of the bundled Tor (`allowed`). Never `latens-data/`,
//!   `network/`, i2pd, or anything outside the program's own folder. Nothing is added when the
//!   folder has no bundled Tor (a Tor from elsewhere is left alone).
//! * How: a journal is written first, then the Tor files are swapped (old ones are kept in
//!   `latens-data/updates/`), then the new Tor is test-started, then the program itself is swapped.
//!   That last rename decides: before it, everything is put back; after it, the update is done.
//! * If the computer stops halfway, the next start reads the journal and finishes or undoes it
//!   (`recover`), before Tor is started.

use crate::update::file_matches;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const JOURNAL: &str = "swap-journal";
const JOURNAL_V: &str = "latens-swap-v1";

/// One bundled Tor file in a signed offer. `path` is relative to the program's folder, with `/`,
/// and has passed `allowed`.
#[derive(Clone, Debug, PartialEq)]
pub struct Aux {
    pub size: u64,
    pub sha: [u8; 32],
    pub path: String,
}

/// Is `path` one of the bundled Tor files of `platform`'s package? (Layouts: packaging/assemble.sh
/// and the Tor Expert Bundle.) Everything not listed here is refused.
pub fn allowed(platform: &str, path: &str) -> bool {
    let plain = path.len() <= 100
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        && path.split('/').all(|c| !c.is_empty() && !c.starts_with('.') && !c.ends_with('.'));
    if !plain {
        return false;
    }
    let win = platform == "windows-x64";
    let inner = match platform {
        "linux-x64" | "windows-x64" => path,
        "macos" => match path.strip_prefix("tor-aarch64/").or_else(|| path.strip_prefix("tor-x86_64/")) {
            Some(p) => p,
            None => return false,
        },
        _ => return false,
    };
    match inner {
        "data/geoip" | "data/geoip6" | "tor/pluggable_transports/pt_config.json" => return true,
        "tor/tor" | "tor/pluggable_transports/lyrebird" | "tor/pluggable_transports/conjure-client" => return !win,
        "tor/tor.exe" | "tor/tor-gencert.exe" | "tor/pluggable_transports/lyrebird.exe" | "tor/pluggable_transports/conjure-client.exe" => {
            return win
        }
        _ => {}
    }
    // Tor's own libraries, next to the program
    let Some(name) = inner.strip_prefix("tor/").filter(|n| !n.contains('/')) else { return false };
    match platform {
        "linux-x64" => {
            name.starts_with("lib")
                && name.split_once(".so").is_some_and(|(_, v)| v.is_empty() || (v.starts_with('.') && v.bytes().all(|b| b == b'.' || b.is_ascii_digit())))
        }
        "macos" => name.starts_with("lib") && name.ends_with(".dylib"),
        _ => {
            // (Windows treats names like nul.dll as devices)
            let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
            let device = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
                || (stem.len() == 4 && (stem.starts_with("com") || stem.starts_with("lpt")) && stem.as_bytes()[3].is_ascii_digit());
            name.ends_with(".dll") && !device
        }
    }
}

/// Needs the executable bit on macOS / Linux.
#[cfg_attr(not(unix), allow(dead_code))]
fn is_program(path: &str) -> bool {
    path.ends_with("tor/tor") || path.ends_with("/lyrebird") || path.ends_with("/conjure-client")
}

/// The bundled tor program that `path` belongs to.
fn tor_program_of(base: &Path, path: &str) -> PathBuf {
    let base = match path.split('/').next() {
        Some(d) if d.starts_with("tor-") => base.join(d),
        _ => base.to_path_buf(),
    };
    base.join("tor").join(if cfg!(windows) { "tor.exe" } else { "tor" })
}

/// `base`/`path`, refusing links on the way (a link could lead out of our folder).
fn target(base: &Path, path: &str) -> io::Result<PathBuf> {
    let mut p = base.to_path_buf();
    for c in path.split('/') {
        p.push(c);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => return Err(io::Error::other(format!("{} is a link", p.display()))),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(p)
}

/// The files of `list` that this copy of Latens really has to replace: its folder has that bundled Tor,
/// and the file is not already the wanted one.
pub fn needed(base: &Path, list: &[Aux]) -> io::Result<Vec<Aux>> {
    let mut v = Vec::new();
    for a in list {
        let dest = target(base, &a.path)?;
        if tor_program_of(base, &a.path).is_file() && !file_matches(&dest, a.size, &a.sha) {
            v.push(a.clone());
        }
    }
    Ok(v)
}

// ---------------------------------------------------------------------------------------
// files in latens-data/updates/
// ---------------------------------------------------------------------------------------

pub fn staged_program(dir: &Path) -> PathBuf {
    dir.join(if cfg!(windows) { "latens-new.exe" } else { "latens-new" })
}

/// Named after content and place: the same file can belong in two places (macOS has two Tor folders).
pub fn staged_aux(dir: &Path, a: &Aux) -> PathBuf {
    let place = blake3::hash(a.path.as_bytes()).to_hex();
    dir.join(format!("aux-{}-{}", hex::encode(a.sha), &place[..8]))
}

fn files_starting(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(prefix)).map(|e| e.path()).collect()
}

/// Everything downloaded or half downloaded for the bundled Tor.
pub fn aux_files(dir: &Path) -> Vec<PathBuf> {
    files_starting(dir, "aux-")
}

pub fn drop_staged(dir: &Path) {
    let _ = std::fs::remove_file(staged_program(dir));
    for f in aux_files(dir) {
        let _ = std::fs::remove_file(f);
    }
}

/// One Latens at a time may download or swap. The system lets go of the lock when the program ends.
/// None = another one is at it.
pub fn lock(dir: &Path) -> Option<std::fs::File> {
    let f = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(dir.join("lock")).ok()?;
    // A program being started holds a copy of our open files for a moment, so ask a few times.
    for _ in 0..20 {
        match f.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
            _ => return Some(f), // (a disk that can't lock files must not stop updates)
        }
    }
    None
}

fn sync_dir(d: &Path) {
    #[cfg(unix)]
    if let Ok(f) = std::fs::File::open(d) {
        let _ = f.sync_all();
    }
    let _ = d;
}

/// Durable, all or nothing: write next to it, flush, rename.
pub fn write_atomic(p: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, p)?;
    if let Some(d) = p.parent() {
        sync_dir(d);
    }
    Ok(())
}

/// Rename; on Windows a virus scanner can hold a new file for a moment, so try a few times.
fn ren(from: &Path, to: &Path) -> io::Result<()> {
    let mut left = if cfg!(windows) { 10 } else { 0 };
    loop {
        match std::fs::rename(from, to) {
            Err(e) if left > 0 && e.kind() == io::ErrorKind::PermissionDenied => {
                left -= 1;
                std::thread::sleep(Duration::from_millis(200));
            }
            r => return r.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", to.display()))),
        }
    }
}

// ---------------------------------------------------------------------------------------
// the journal
// ---------------------------------------------------------------------------------------

struct Journal {
    /// Makes the names of the kept old files unique to this swap.
    id: String,
    program: (u64, [u8; 32]),
    /// (was there an old file?, the new file)
    aux: Vec<(bool, Aux)>,
}

impl Journal {
    fn text(&self) -> String {
        let mut s = format!("{JOURNAL_V}\nid {}\nprogram {} {}\n", self.id, self.program.0, hex::encode(self.program.1));
        for (had, a) in &self.aux {
            s += &format!("aux {} {} {} {}\n", if *had { "had" } else { "new" }, a.size, hex::encode(a.sha), a.path);
        }
        s + "end\n"
    }

    fn parse(text: &str, platform: &str) -> Option<Journal> {
        let mut l = text.strip_suffix("\nend\n")?.lines();
        if l.next()? != JOURNAL_V {
            return None;
        }
        let id = l.next()?.strip_prefix("id ")?.to_string();
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let sha = |h: &str| -> Option<[u8; 32]> { hex::decode(h).ok()?.try_into().ok() };
        let (size, h) = l.next()?.strip_prefix("program ")?.split_once(' ')?;
        let program = (size.parse().ok()?, sha(h)?);
        let mut aux = Vec::new();
        for x in l {
            let w: Vec<&str> = x.split(' ').collect();
            let ["aux", had, size, h, path] = w[..] else { return None };
            if !matches!(had, "had" | "new") || !allowed(platform, path) {
                return None;
            }
            aux.push((had == "had", Aux { size: size.parse().ok()?, sha: sha(h)?, path: path.to_string() }));
        }
        Some(Journal { id, program, aux })
    }

    fn kept(&self, dir: &Path, i: usize) -> PathBuf {
        dir.join(format!("old-{}-{i}", self.id))
    }
}

/// Called before every single change to the disk. Does nothing in the real program; the tests use it
/// to fail or "crash" at each point.
pub type Step<'a> = &'a dyn Fn() -> io::Result<()>;

/// Puts the old Tor files back. Can be repeated, also after stopping halfway.
fn undo(base: &Path, dir: &Path, j: &Journal, step: Step) -> io::Result<()> {
    for (i, (had, a)) in j.aux.iter().enumerate().rev() {
        let (dest, kept, staged) = (target(base, &a.path)?, j.kept(dir, i), staged_aux(dir, a));
        // (no kept file = this one was never moved, or is back already)
        if *had && !kept.is_file() {
            continue;
        }
        if dest.is_file() && !staged.exists() {
            step()?;
            ren(&dest, &staged)?; // the new file: keep it for another try
        }
        if *had {
            step()?;
            ren(&kept, &dest)?;
        }
        if let Some(d) = dest.parent() {
            sync_dir(d);
        }
    }
    sync_dir(dir);
    Ok(())
}

#[derive(Debug, PartialEq)]
pub enum Recovered {
    Nothing,
    /// The new version was already in place; only the tidying up was missing.
    Finished,
    /// The old version is complete again.
    Undone,
}

/// Finishes or undoes a swap that was cut off. Err = it could not be undone yet (try again next start).
pub fn recover(exe: &Path, dir: &Path, step: Step) -> io::Result<Recovered> {
    let jp = dir.join(JOURNAL);
    let text = match std::fs::read(&jp) {
        Ok(t) => String::from_utf8_lossy(&t).into_owned(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            for f in files_starting(dir, "old-") {
                let _ = std::fs::remove_file(f);
            }
            return Ok(Recovered::Nothing);
        }
        Err(e) => return Err(e),
    };
    let base = exe.parent().unwrap_or(Path::new("."));
    let Some(j) = Journal::parse(&text, crate::update::platform()) else {
        // not written by us (ours is written all or nothing): touch nothing, keep it for a look
        println!("(ignoring a damaged update journal; if Tor does not start, download the full wallet again)");
        std::fs::rename(&jp, dir.join("swap-journal.bad"))?;
        return Ok(Recovered::Nothing);
    };
    let done = file_matches(exe, j.program.0, &j.program.1);
    if !done {
        undo(base, dir, &j, step)?;
    }
    step()?;
    std::fs::remove_file(&jp)?;
    sync_dir(dir);
    if done {
        for i in 0..j.aux.len() {
            let _ = std::fs::remove_file(j.kept(dir, i));
        }
        drop_staged(dir);
    }
    Ok(if done { Recovered::Finished } else { Recovered::Undone })
}

pub fn old_program(exe: &Path) -> PathBuf {
    let mut old = exe.as_os_str().to_owned();
    old.push(".old");
    PathBuf::from(old)
}

/// The deciding move. On macOS / Linux the program's name never stops existing.
fn swap_program(exe: &Path, staged: &Path, step: Step) -> io::Result<()> {
    let old = old_program(exe);
    #[cfg(unix)]
    {
        let mut tmp = old.as_os_str().to_owned();
        tmp.push(".tmp");
        step()?;
        std::fs::copy(exe, &tmp).and_then(|_| std::fs::File::open(&tmp)?.sync_all()).and_then(|_| ren(Path::new(&tmp), &old)).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })?;
        step()?;
        ren(staged, exe)?;
    }
    #[cfg(not(unix))]
    {
        // a running program can be renamed on Windows, but not replaced
        step()?;
        let _ = std::fs::remove_file(&old);
        ren(exe, &old)?;
        if let Err(e) = step().and_then(|_| ren(staged, exe)) {
            let _ = ren(&old, exe);
            return Err(e);
        }
    }
    if let Some(d) = exe.parent() {
        sync_dir(d);
    }
    Ok(())
}

/// Swaps the staged program and the staged Tor files in. Every file is checked against the signed offer
/// right here. `tor_works` test-starts the bundled Tor. On Err the old version is complete again (or, if
/// even that failed, `recover` does it at the next start).
pub fn swap(exe: &Path, dir: &Path, program: (u64, [u8; 32]), aux: &[Aux], tor_works: &dyn Fn() -> bool, step: Step) -> io::Result<()> {
    let base = exe.parent().unwrap_or(Path::new("."));
    let staged = staged_program(dir);
    let bad = |p: &Path| io::Error::new(io::ErrorKind::InvalidData, format!("{} does not match the signed list", p.display()));
    if !file_matches(&staged, program.0, &program.1) {
        return Err(bad(&staged));
    }
    let mut id = [0u8; 8];
    getrandom::getrandom(&mut id).map_err(io::Error::other)?;
    let mut j = Journal { id: hex::encode(id), program, aux: Vec::new() };
    for a in aux {
        let s = staged_aux(dir, a);
        if !file_matches(&s, a.size, &a.sha) {
            return Err(bad(&s));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&s, std::fs::Permissions::from_mode(if is_program(&a.path) { 0o755 } else { 0o644 }))?;
        }
        j.aux.push((target(base, &a.path)?.exists(), a.clone()));
    }
    // (a Tor that never ran on this computer is no reason to refuse the update)
    let tor_worked = !aux.is_empty() && tor_works();
    step()?;
    write_atomic(&dir.join(JOURNAL), j.text().as_bytes())?;
    let go = || -> io::Result<()> {
        for (i, (had, a)) in j.aux.iter().enumerate() {
            let dest = target(base, &a.path)?;
            if *had {
                step()?;
                ren(&dest, &j.kept(dir, i))?;
            } else if let Some(d) = dest.parent() {
                std::fs::create_dir_all(d)?;
            }
            step()?;
            ren(&staged_aux(dir, a), &dest)?;
            adhoc_sign(&dest, &a.path);
            if let Some(d) = dest.parent() {
                sync_dir(d);
            }
        }
        sync_dir(dir);
        if tor_worked && !tor_works() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "the new Tor does not start on this computer"));
        }
        swap_program(exe, &staged, step)
    };
    if let Err(e) = go() {
        undo(base, dir, &j, step).map_err(|u| io::Error::other(format!("{e}; putting the old Tor files back also failed: {u}. Close every Latens window and start it again")))?;
        std::fs::remove_file(dir.join(JOURNAL))?;
        if e.kind() == io::ErrorKind::Unsupported {
            drop_staged(dir); // trying the same files again would not help
        }
        return Err(e);
    }
    // From here on the update is done. What is left is tidying up; `recover` repeats it if needed.
    if step().is_ok() && std::fs::remove_file(dir.join(JOURNAL)).is_ok() {
        sync_dir(dir);
        for i in 0..j.aux.len() {
            let _ = std::fs::remove_file(j.kept(dir, i));
        }
        drop_staged(dir);
    }
    Ok(())
}

/// macOS stops a program whose code signature does not check out; the launcher repairs that for the
/// files it finds at the start, so do the same for a file that just arrived (its hash was checked).
fn adhoc_sign(file: &Path, path: &str) {
    #[cfg(target_os = "macos")]
    if is_program(path) || path.ends_with(".dylib") {
        use std::process::{Command, Stdio};
        let run = |args: &[&str]| {
            let st = Command::new("/usr/bin/codesign").args(args).arg(file).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
            matches!(st, Ok(s) if s.success())
        };
        if !run(&["--verify"]) {
            run(&["--force", "--sign", "-"]);
        }
    }
    let _ = (file, path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_bundled_tor_files_are_allowed() {
        for (p, ok) in [
            // every file the update may touch in the real packages of v0.9.11
            ("linux-x64", "tor/tor data/geoip data/geoip6 tor/libevent-2.1.so.7 tor/libssl.so.3 tor/libcrypto.so.3 tor/pluggable_transports/lyrebird tor/pluggable_transports/conjure-client tor/pluggable_transports/pt_config.json"),
            ("windows-x64", "tor/tor.exe tor/tor-gencert.exe tor/libssl-3-x64.dll data/geoip data/geoip6 tor/pluggable_transports/lyrebird.exe tor/pluggable_transports/conjure-client.exe tor/pluggable_transports/pt_config.json"),
            ("macos", "tor-aarch64/tor/tor tor-x86_64/tor/tor tor-aarch64/tor/libevent-2.1.7.dylib tor-x86_64/data/geoip6 tor-aarch64/tor/pluggable_transports/lyrebird tor-x86_64/tor/pluggable_transports/pt_config.json"),
        ] {
            for f in ok.split(' ') {
                assert!(allowed(p, f), "{p} {f}");
                assert!(!allowed("other", f));
                for bad in [format!("/{f}"), format!("../{f}"), format!("./{f}"), format!("{f}/"), format!("{f}."), format!("{f} "), format!("{f}:x"), format!("{f}::$DATA"), format!("C:{f}"), format!("C:/{f}"), f.replace('/', "\\"), f.replace('/', "//"), f.replace('/', "/../"), f.replace('/', "/./"), format!("{f}\0"), format!("x/{f}"), f.to_uppercase()] {
                    assert!(!allowed(p, &bad), "{p} {bad:?}");
                }
            }
            for bad in "latens latens.exe latens-data/my.wallet latens-data/tor-wallet/torrc network/genesis.json network/peers.txt host-secrets/onion/hostname i2p/i2pd yggdrasil/yggstack data/torrc-defaults data/x tor tor/ tor/x tor/lib tor/tor.old tor/sub/liba.so tor/sub/a.dll tor/pluggable_transports/evil tor/pluggable_transports/liba.so tor/nul.dll tor/NUL.dll tor/com1.x.dll tor/lib.so.x tor/libssl.so.3.sh tor/.dll start-latens.sh tor-riscv/tor/tor".split(' ').chain([""]) {
                assert!(!allowed(p, bad), "{p} {bad:?}");
            }
        }
        // each system only has its own names
        assert!(!allowed("linux-x64", "tor/tor.exe") && !allowed("windows-x64", "tor/tor") && !allowed("macos", "tor/tor") && !allowed("linux-x64", "tor-aarch64/tor/tor"));
        assert!(!allowed("linux-x64", "tor/a.dll") && !allowed("macos", "tor-aarch64/tor/liba.so") && !allowed("windows-x64", "tor/liba.so"));
        assert!(!allowed("linux-x64", &format!("tor/lib{}.so", "a".repeat(100))));
    }

    #[test]
    fn journal_round_trip() {
        let a = |p: &str| Aux { size: 5, sha: [3; 32], path: p.into() };
        let j = Journal { id: "0123456789abcdef".into(), program: (9, [1; 32]), aux: vec![(true, a("tor/tor")), (false, a("tor/libx.so.1"))] };
        let t = j.text();
        let k = Journal::parse(&t, "linux-x64").unwrap();
        assert_eq!((k.text(), k.program, k.aux.len()), (t.clone(), j.program, 2));
        assert!(Journal::parse(&t, "macos").is_none(), "paths are checked again");
        for cut in 0..t.len() {
            assert!(Journal::parse(&t[..cut], "linux-x64").is_none(), "{cut}");
        }
    }
}
