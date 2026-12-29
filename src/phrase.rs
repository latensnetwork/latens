//! 24-word recovery phrase (v0.9.8).
//!
//! A phrase wallet starts from 32 random bytes ("entropy"). The 24 words are the standard BIP-39 English
//! encoding of those bytes (with BIP-39's built-in checksum, so a mistyped word is caught). The wallet's
//! keys are derived from the entropy by `Keys::from_phrase_entropy` (Latens-specific; not BIP-32), and the
//! key file holds those derived keys exactly like any other wallet, so everything else works unchanged
//! (passphrase protection, viewing keys, the app). The words themselves are NOT stored anywhere: they are
//! shown once, the user types three of them back, and only then is the wallet file written.
//!
//! Old wallets (one random key, no phrase) keep working as before.

use crate::{genesis, keystore};
use crate::wallet::Keys;
use bip39::{Language, Mnemonic};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const WORDS: usize = 24;

/// 32 fresh random bytes from the operating system.
pub fn new_entropy() -> Zeroizing<[u8; 32]> {
    let mut e = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut e[..]).expect("os randomness");
    e
}

/// The 24 words for `entropy`, in order.
pub fn words(entropy: &[u8; 32]) -> Zeroizing<Vec<String>> {
    let m = Mnemonic::from_entropy(entropy).expect("32 bytes is a valid BIP-39 length");
    Zeroizing::new(m.to_string().split(' ').map(str::to_string).collect())
}

/// Reads a typed phrase back into its 32 bytes. Extra spaces, line breaks and capital letters are fine.
pub fn parse(text: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let norm = Zeroizing::new(text.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "));
    let n = norm.split(' ').filter(|w| !w.is_empty()).count();
    if n != WORDS {
        return Err(format!("A recovery phrase has {WORDS} words; that was {n}."));
    }
    let m = Mnemonic::parse_in_normalized(Language::English, &norm)
        .map_err(|e| format!("That phrase is not valid ({e}). Check each word's spelling and the order."))?;
    let v = Zeroizing::new(m.to_entropy());
    let mut out = Zeroizing::new([0u8; 32]);
    if v.len() != 32 {
        return Err("That phrase is not a 24-word Latens recovery phrase.".into());
    }
    out.copy_from_slice(&v);
    Ok(out)
}

/// Keys of the wallet that a phrase restores (address number 0).
pub fn keys_from_entropy(entropy: &[u8; 32]) -> Keys {
    Keys::from_phrase_entropy(entropy, 0)
}

fn out_path(args: &[String]) -> Result<PathBuf, String> {
    let i = args.iter().position(|a| a == "--out").ok_or("missing --out FILE")?;
    let p = PathBuf::from(args.get(i + 1).ok_or("missing --out FILE")?);
    if p.exists() {
        return Err(format!("{} already exists; nothing was changed", p.display()));
    }
    Ok(p)
}

/// One typed answer. If the input has ended there will never be one: stop, no wallet is made.
fn line(q: &str) -> Result<String, String> {
    print!("{q}");
    let _ = io::stdout().flush();
    answer(&mut io::stdin().lock())
}

/// (A last line that was cut off before Enter doesn't count as an answer either.)
fn answer(input: &mut impl BufRead) -> Result<String, String> {
    let mut s = Zeroizing::new(String::new());
    match input.read_line(&mut s) {
        Ok(_) if s.ends_with('\n') => Ok(s.trim().to_string()),
        _ => Err(ended()),
    }
}

fn ended() -> String {
    format!("{} No wallet was created.", keystore::INPUT_ENDED)
}

/// Collects 24 hidden words, however many are typed per line. Several empty lines in a row = the input
/// is gone (a closed window reads as empty lines, forever).
fn collect_words(mut ask: impl FnMut(&str) -> Result<String, String>) -> Result<Zeroizing<String>, String> {
    let mut all = Zeroizing::new(String::new());
    let (mut count, mut empty) = (0usize, 0);
    while count < WORDS {
        let label = if count == 0 { format!("Words 1-{WORDS}: ") } else { format!("Words {}-{WORDS}: ", count + 1) };
        let t = Zeroizing::new(ask(&label)?);
        let n = t.split_whitespace().count();
        if n == 0 {
            empty += 1;
            if empty == 5 {
                return Err(ended());
            }
            continue;
        }
        empty = 0;
        all.push(' ');
        all.push_str(&t);
        count += n;
        if count < WORDS {
            println!("  got {count} of {WORDS} words");
        }
    }
    Ok(all)
}

fn clear_screen() {
    // Clear the visible screen AND the scrollback, so the words don't stay in the window.
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd").args(["/c", "cls"]).status();
    }
    #[cfg(not(windows))]
    {
        print!("\x1b[3J\x1b[2J\x1b[H");
        let _ = io::stdout().flush();
    }
}

fn show(words: &[String]) {
    println!("\nYOUR RECOVERY PHRASE (24 words)\n");
    for row in 0..6 {
        let mut l = String::new();
        for col in 0..4 {
            let i = row + col * 6;
            l.push_str(&format!("{:>3}. {:<12}", i + 1, words[i]));
        }
        println!("  {l}");
    }
    println!(
        "\nWrite these 24 words on paper, in this order, and keep the paper somewhere safe and offline.\n\
         - Anyone with these words can take your coins. Never type them into a website, chat or email.\n\
         - Nobody, including the Latens team, can recover them for you.\n\
         - Don't take a photo or a screenshot."
    );
}

/// With a passphrase, only the protected file is ever written.
fn write_wallet(out: &Path, keys: &Keys, pass: Option<&str>) -> Result<(), String> {
    match pass {
        Some(p) => keystore::write_protected(out, &keys.to_bytes(), p),
        None => genesis::write_secret_file(out, &keys.to_bytes()).map_err(|e| format!("{}: {e}", out.display())),
    }
}

/// Asked BEFORE the wallet file is written, so that an unprotected key never reaches the disk.
fn choose_passphrase() -> Result<Option<Zeroizing<String>>, String> {
    println!("\nYour wallet file can be locked with a passphrase. Without one, anyone who copies the file can spend your coins.");
    loop {
        if line("Add a passphrase now? (recommended) [Y/n] ")?.to_lowercase().starts_with('n') {
            println!("No passphrase: the wallet file will not be protected. Latens offers it again at the next start.");
            return Ok(None);
        }
        match keystore::prompt_new_passphrase() {
            Ok(p) => return Ok(Some(Zeroizing::new(p))),
            Err(e) if e == keystore::INPUT_ENDED => return Err(ended()),
            Err(e) => println!("{e}."),
        }
    }
}

/// `latens wallet-new --out FILE`: makes a phrase wallet. Shows the words, checks three of them,
/// and writes FILE only after the check passes.
pub fn cli_new(args: &[String]) -> Result<(), String> {
    let out = out_path(args)?;
    if !io::stdin().is_terminal() {
        return Err("wallet-new needs a terminal window (it shows your recovery phrase and asks you to type part of it back)".into());
    }
    let entropy = new_entropy();
    let w = words(&entropy);
    loop {
        clear_screen();
        show(&w);
        line("\nPress Enter once you have written all 24 words down... ").inspect_err(|_| clear_screen())?;
        clear_screen();
        println!("\nCheck: type the words you wrote down at these positions (the phrase is hidden now).\n");
        let mut picks: Vec<usize> = Vec::new();
        while picks.len() < 3 {
            let mut b = [0u8; 1];
            getrandom::getrandom(&mut b).expect("os randomness");
            let i = b[0] as usize % WORDS;
            if !picks.contains(&i) {
                picks.push(i);
            }
        }
        picks.sort_unstable();
        let mut ok = true;
        for &i in &picks {
            let a = Zeroizing::new(line(&format!("  Word number {}: ", i + 1))?.to_lowercase());
            if a.as_str() != w[i] {
                ok = false;
            }
        }
        if ok {
            break;
        }
        println!("\nThat didn't match what you were shown.");
        let again = line("Show the 24 words again? [Y/n] (n = stop, no wallet is created) ")?;
        if again.to_lowercase().starts_with('n') {
            clear_screen();
            return Err("stopped: no wallet was created".into());
        }
    }
    clear_screen();
    let keys = keys_from_entropy(&entropy);
    println!("Check passed.");
    let pass = choose_passphrase()?;
    write_wallet(&out, &keys, pass.as_ref().map(|p| p.as_str()))?;
    println!(
        "\nYour wallet is ready: {}\nAddress: {}\nYour 24 words can restore this wallet on any computer (Start Latens > restore).",
        out.display(),
        keys.address().to_hex()
    );
    Ok(())
}

/// `latens wallet-restore --out FILE [--phrase-stdin]`: rebuilds a phrase wallet's key file from its 24 words.
/// Typing is hidden. --phrase-stdin reads one line from standard input instead (for scripts and tests).
pub fn cli_restore(args: &[String]) -> Result<(), String> {
    let out = out_path(args)?;
    let text = Zeroizing::new(if args.iter().any(|a| a == "--phrase-stdin") {
        let mut s = String::new();
        match io::stdin().lock().read_line(&mut s) {
            Ok(0) => return Err(ended()),
            Ok(_) => s,
            Err(e) => return Err(format!("could not read the phrase: {e}")),
        }
    } else {
        if !io::stdin().is_terminal() {
            return Err("wallet-restore needs a terminal window (or --phrase-stdin)".into());
        }
        println!(
            "\nRestore a wallet from its 24-word recovery phrase.\n\
             Type the words in order, separated by spaces. You can press Enter after every few words:\n\
             it keeps asking until it has all 24. What you type is hidden.\n"
        );
        let mut tries = 0;
        loop {
            let all = collect_words(|q| keystore::ask_hidden(q, "phrase"))?;
            match parse(&all) {
                Ok(_) => break all.to_string(),
                Err(e) => {
                    tries += 1;
                    eprintln!("{e}");
                    if tries == 3 {
                        return Err("no wallet was created".into());
                    }
                    eprintln!("Let's start again from word 1.");
                }
            }
        }
    });
    let entropy = parse(&text)?;
    let keys = keys_from_entropy(&entropy);
    // --phrase-stdin is for scripts, which can't answer: they run wallet-encrypt afterwards
    let pass = if args.iter().any(|a| a == "--phrase-stdin") { None } else { choose_passphrase()? };
    write_wallet(&out, &keys, pass.as_ref().map(|p| p.as_str()))?;
    println!(
        "Wallet restored: {}\nAddress: {}\nIf this is the address you expected, you're done. Your coins and history appear once the wallet has synced.",
        out.display(),
        keys.address().to_hex()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_bip39_vectors() {
        let z = words(&[0u8; 32]);
        assert_eq!(z.len(), 24);
        assert!(z[..23].iter().all(|w| w == "abandon"));
        assert_eq!(z[23], "art");
        let f = words(&[0xffu8; 32]);
        assert!(f[..23].iter().all(|w| w == "zoo"));
        assert_eq!(f[23], "vote");
    }

    #[test]
    fn round_trip_and_forgiving_input() {
        let e = new_entropy();
        let w = words(&e);
        let messy = format!("  {}\n", w.iter().map(|s| s.to_uppercase()).collect::<Vec<_>>().join("   "));
        assert_eq!(*parse(&messy).unwrap(), *e);
        assert_eq!(keys_from_entropy(&e).to_bytes(), keys_from_entropy(&parse(&w.join(" ")).unwrap()).to_bytes());
    }

    #[test]
    fn a_wallet_made_with_a_passphrase_is_never_plain_on_disk() {
        let d = std::env::temp_dir().join(format!("latens-phrase-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let k = keys_from_entropy(&[9u8; 32]);
        let (a, b) = (d.join("a.wallet"), d.join("b.wallet"));
        write_wallet(&a, &k, Some("five random words here")).unwrap();
        let t = std::fs::read_to_string(&a).unwrap();
        assert_eq!(keystore::decrypt(&t, "five random words here").unwrap(), k.to_bytes());
        assert!(!t.contains(&hex::encode(k.to_bytes())));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        write_wallet(&b, &k, None).unwrap();
        assert_eq!(std::fs::read_to_string(&b).unwrap().trim(), hex::encode(k.to_bytes()));
        assert!(write_wallet(&a, &k, None).is_err() && write_wallet(&b, &k, Some("five random words here")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_phrases_are_refused() {
        let mut w: Vec<String> = words(&[0u8; 32]).to_vec();
        assert!(parse(&w[..23].join(" ")).unwrap_err().contains("24 words"));
        w[23] = "abandon".into(); // breaks the checksum
        assert!(parse(&w.join(" ")).is_err());
        w[23] = "notaword".into();
        assert!(parse(&w.join(" ")).is_err());
    }

    #[test]
    fn derivation_is_stable_and_separated() {
        let a = Keys::from_phrase_entropy(&[7u8; 32], 0);
        assert_eq!(a.to_bytes(), Keys::from_phrase_entropy(&[7u8; 32], 0).to_bytes());
        assert_ne!(a.to_bytes(), Keys::from_phrase_entropy(&[7u8; 32], 1).to_bytes());
        assert_ne!(a.to_bytes(), Keys::from_phrase_entropy(&[8u8; 32], 0).to_bytes());
        // the key file round-trips like any other wallet
        assert_eq!(Keys::from_bytes(&a.to_bytes()).unwrap().address().to_hex(), a.address().to_hex());
    }

    /// Pins the derivation: if this ever changes, every phrase wallet would restore to a different
    /// address. PIN = address of the all-zero phrase ("abandon" x23 + "art"), first build Dec 11 2026.
    #[test]
    fn derivation_is_pinned() {
        let got = keys_from_entropy(&[0u8; 32]).address().to_hex();
        eprintln!("PHRASE_PIN all-zero entropy address = {got}");
        const PIN: &str = "4e820ddd8ae11dccb8424ff62646f8d417bd3b21921e76e97f9f7aa4b5672623e8073033481f998a4fc31ed6e522e5ee28f6239c4336eb09944edd746f54ac4b";
        if !PIN.is_empty() {
            assert_eq!(got, PIN, "phrase key derivation changed: every phrase wallet would restore wrong");
        }
    }

    #[test]
    fn the_end_of_the_input_is_never_an_answer() {
        assert_eq!(answer(&mut &b" word \n"[..]).unwrap(), "word");
        assert_eq!(answer(&mut &b"\n"[..]).unwrap(), "");
        for cut in [&b""[..], &b"word"[..]] {
            assert!(answer(&mut &*cut).unwrap_err().contains("No wallet was created"));
        }
        // a closed window: an error, or empty lines forever
        assert!(collect_words(|_| Err(keystore::INPUT_ENDED.into())).is_err());
        let mut asked = 0;
        assert!(collect_words(|_| { asked += 1; Ok(String::new()) }).is_err());
        assert_eq!(asked, 5);
        let mut lines = vec!["a b c", "", "d"].into_iter();
        assert!(collect_words(|_| lines.next().map(String::from).ok_or_else(ended)).is_err(), "never goes on with part of a phrase");
        let w = words(&[7; 32]);
        let mut lines = vec![String::new(), w[..10].join(" "), String::new(), w[10..].join(" ")].into_iter();
        assert_eq!(*parse(&collect_words(|_| Ok(lines.next().unwrap())).unwrap()).unwrap(), [7; 32]);
    }
}
