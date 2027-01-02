//! Builds the BACKUP release key into the program, if there is one (see src/update.rs).
//!
//! No `docs/release-signing/latens-release-backup.pub` = no backup key: only the main release key is
//! trusted. There is deliberately no placeholder. A file that is there but is not a real ssh-ed25519
//! public key stops the build, so a broken key can't be shipped by accident.
//! `latens update-keys` prints which keys a finished program has.

const DIR: &str = "docs/release-signing";

/// The base64 part of the one `ssh-ed25519 <base64> [comment]` line in `text`.
fn key_blob(text: &str) -> Result<&str, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let line = lines.next().ok_or("it is empty")?;
    if lines.next().is_some() {
        return Err("it must hold exactly one line".into());
    }
    let mut w = line.split_whitespace();
    if w.next() != Some("ssh-ed25519") {
        return Err("it is not an ssh-ed25519 PUBLIC key".into());
    }
    let blob = w.next().ok_or("the key itself is missing")?;
    // 4 + 11 + 4 + 32 = 51 bytes = 68 base64 characters without padding; the first 19 bytes never change
    if blob.len() != 68 || !blob.starts_with("AAAAC3NzaC1lZDI1NTE5AAAAI") || !blob.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
        return Err("the key is damaged".into());
    }
    Ok(blob)
}

fn main() {
    // the folder: also notices when the backup file is added later
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={DIR}");
    let path = format!("{DIR}/latens-release-backup.pub");
    let line = match std::fs::read_to_string(&path) {
        Ok(text) => {
            let blob = key_blob(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
            let main = std::fs::read_to_string(format!("{DIR}/latens-release-signing.pub")).expect("the main release key");
            assert_ne!(key_blob(&main).expect("the main release key"), blob, "{path} is the MAIN key: the backup must be a different key");
            format!("ssh-ed25519 {blob}")
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("{path}: {e}"),
    };
    println!("cargo:rustc-env=LATENS_BUILTIN_BACKUP_KEY={line}");
}
