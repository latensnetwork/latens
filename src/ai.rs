//! Optional local help assistant (v0.9.6). NOT part of consensus: nothing in `chain.rs`,
//! `net.rs` or block validation calls this module, and it can never move coins.
//!
//! It talks to an Ollama server running on THIS computer (http://127.0.0.1:11434) and nowhere
//! else: the address must be a loopback IP literal (no DNS, no hostnames), so a question can
//! never leave the machine. Std only: plain HTTP over loopback, no TLS stack, no new crates.
//!
//! What it sends: a fixed system prompt (general helper + public facts about Latens) plus the one question the
//! user typed. It does NOT send wallet files, keys, balances, addresses or chain data. As a
//! second line of defence `guard()` refuses any question containing a long run of hex digits
//! (wallet secrets and addresses are 128 hex characters), a seed-like word list, or more than
//! 2,000 characters.
//!
//! Model: `qwen3.5:4b` by default (about 3.4 GB, runs on 6 GB RAM). Change it with
//! LATENS_AI_MODEL (for example `qwen3.5:2b` for small machines, `qwen3.5:9b` for 8 GB+).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

pub const DEFAULT_ADDR: &str = "127.0.0.1:11434";
pub const DEFAULT_MODEL: &str = "qwen3.5:4b";
pub const MAX_QUESTION: usize = 2000;
const MAX_REPLY: usize = 256 * 1024;

const SYSTEM: &str = "You are a friendly, knowledgeable assistant built into the Latens wallet. You can help with ANY \
topic the user asks about: general questions, writing, learning, coding, ideas. Be clear and plain, and keep \
answers short unless the user asks for more. If you do not know something, say so instead of guessing.\n\
When the user asks about Latens, rely on these facts. Latens (LTNS) is an experimental, UNAUDITED \
shielded-payment blockchain (Halo2 proofs). 1 LTNS = 1,000,000,000 grains. Balances are computed on the \
user's own computer; no server ever learns them. A send takes about a minute to appear because it must be \
mined into a block (slots are 30 seconds). The minimum fee is 0.001 LTNS and the app starts every send at that minimum; a higher fee only makes it faster. 43% of \
every fee is burned and 57% goes to the validator who made the block. A payment can use at most two of \
your coins (notes), so a send can fail with 'not enough coins' even when the total looks big enough; send \
a smaller amount or wait for change to be mined. Networks: I2P and Tor (the wallet never uses Yggdrasil because it is not anonymous); the first connection \
can take a few minutes. A wallet file holds your secret keys: never share it, never paste it anywhere.\n\
Safety rules that always apply: you cannot send coins, read the wallet, or see the screen. Never ask for \
keys, wallet files, seed words or addresses, and tell people never to share them. You are not a lawyer or \
a financial advisor: you can explain general ideas, but do not tell anyone what to buy, sell or hold, and \
do not predict prices. Do not claim Latens is audited or safe for real value.";

/// Loopback-only address parsing (no hostnames, so no DNS lookups).
pub fn parse_loopback(s: &str) -> Option<SocketAddr> {
    let sa: SocketAddr = s.trim().parse().ok()?;
    (sa.port() != 0 && sa.ip().is_loopback()).then_some(sa)
}

fn model_ok(m: &str) -> bool {
    !m.is_empty() && m.len() <= 64 && m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_' | b'/'))
}

#[derive(Clone, Debug)]
pub struct Ai {
    pub addr: SocketAddr,
    pub model: String,
}

impl Ai {
    /// LATENS_AI_ADDR (must be loopback, else ignored) and LATENS_AI_MODEL.
    pub fn from_env() -> Ai {
        let addr = std::env::var("LATENS_AI_ADDR")
            .ok()
            .and_then(|s| parse_loopback(&s))
            .unwrap_or_else(|| DEFAULT_ADDR.parse().expect("const"));
        let model = std::env::var("LATENS_AI_MODEL").ok().filter(|m| model_ok(m)).unwrap_or_else(|| DEFAULT_MODEL.into());
        Ai { addr, model }
    }

    pub fn ask(&self, question: &str) -> Result<String, String> {
        guard(question)?;
        if !self.addr.ip().is_loopback() {
            return Err("The AI helper only talks to this computer.".into());
        }
        let body = request_body(&self.model, question);
        let req = format!(
            "POST /api/chat HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.addr,
            body.len(),
            body
        );
        let mut s = TcpStream::connect_timeout(&self.addr, Duration::from_secs(3)).map_err(|_| not_running(&self.model))?;
        s.set_read_timeout(Some(Duration::from_secs(180))).ok();
        s.set_write_timeout(Some(Duration::from_secs(10))).ok();
        s.write_all(req.as_bytes()).map_err(|e| format!("Could not talk to the AI helper: {e}"))?;
        let mut raw = Vec::new();
        let mut limited = (&mut s).take(MAX_REPLY as u64);
        limited.read_to_end(&mut raw).map_err(|_| "The AI helper took too long to answer. Try again, or use a smaller model.".to_string())?;
        parse_response(&raw, &self.model)
    }
}

fn not_running(model: &str) -> String {
    format!("The AI helper is not running. Install Ollama from ollama.com, then run:  ollama pull {model}")
}

/// Refuses questions that could carry secrets.
pub fn guard(q: &str) -> Result<(), String> {
    let t = q.trim();
    if t.is_empty() {
        return Err("Type a question first.".into());
    }
    if t.chars().count() > MAX_QUESTION {
        return Err("That is too long. Ask in a few sentences.".into());
    }
    let mut run = 0usize;
    for c in t.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 40 {
                return Err("Your question has a very long string of letters and numbers. It might be a key or an address, so it was not sent. Remove it and ask again.".into());
            }
        } else {
            run = 0;
        }
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("seed phrase") || lower.contains("secret key") || lower.contains("private key") || lower.contains("recovery phrase") {
        // Asking ABOUT keys is fine, but pasting one is not; only block if a long token is also present.
        if t.split_whitespace().any(|w| w.len() >= 24 && w.chars().all(|c| c.is_ascii_alphanumeric())) {
            return Err("It looks like you pasted a key. It was not sent. Never share your wallet keys with anyone or anything.".into());
        }
    }
    Ok(())
}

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
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn request_body(model: &str, question: &str) -> String {
    format!(
        "{{\"model\":{},\"stream\":false,\"think\":false,\"options\":{{\"temperature\":0.4,\"num_predict\":900}},\"messages\":[{{\"role\":\"system\",\"content\":{}}},{{\"role\":\"user\",\"content\":{}}}]}}",
        jstr(model),
        jstr(SYSTEM),
        jstr(question.trim())
    )
}

/// HTTP/1.1 response -> assistant text (or a plain-words error).
pub fn parse_response(raw: &[u8], model: &str) -> Result<String, String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("The AI helper sent an unreadable answer.")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut body = raw[split + 4..].to_vec();
    let status: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        body = dechunk(&body).ok_or("The AI helper sent an unreadable answer.")?;
    }
    let text = String::from_utf8_lossy(&body).to_string();
    if status == 404 {
        return Err(format!("That AI model is not installed. Run:  ollama pull {model}"));
    }
    if status != 200 {
        let why = json_string(&text, "error").unwrap_or_default();
        return Err(format!("The AI helper returned an error ({status}). {why}").trim().to_string());
    }
    let content = json_string(&text, "content").ok_or("The AI helper gave an empty answer.")?;
    let clean = strip_think(&content).trim().to_string();
    if clean.is_empty() {
        return Err("The AI helper gave an empty answer. Try asking again.".into());
    }
    Ok(clean)
}

fn dechunk(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let eol = b[i..].windows(2).position(|w| w == b"\r\n")? + i;
        let size = usize::from_str_radix(std::str::from_utf8(&b[i..eol]).ok()?.split(';').next()?.trim(), 16).ok()?;
        i = eol + 2;
        if size == 0 {
            return Some(out);
        }
        if i + size > b.len() {
            return None;
        }
        out.extend_from_slice(&b[i..i + size]);
        i += size + 2;
    }
}

/// Removes `<think>...</think>` blocks that some models print before the answer.
pub fn strip_think(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find("<think>") {
        out.push_str(&rest[..a]);
        match rest[a..].find("</think>") {
            Some(b) => rest = &rest[a + b + "</think>".len()..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Value of the first `"key": "..."` string in a JSON document, unescaped. Whitespace around
/// the colon is allowed. The literal `"key"` cannot be fooled by the same text inside another
/// string, because quotes inside strings are always escaped (`\"`), so `\"key\"` never
/// contains the sequence quote-key-quote.
pub fn json_string(doc: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let mut from = 0;
    while let Some(rel) = doc[from..].find(&pat) {
        let after = from + rel + pat.len();
        if let Some(val) = doc[after..].trim_start().strip_prefix(':').map(str::trim_start).and_then(|r| r.strip_prefix('"')) {
            return decode_json_string(val);
        }
        from = after;
    }
    None
}

/// Decodes a JSON string body (everything after the opening quote) up to the closing quote.
fn decode_json_string(s: &str) -> Option<String> {
    let b: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '"' => return Some(out),
            '\\' => {
                i += 1;
                match *b.get(i)? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    '/' => out.push('/'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'u' => {
                        let hex4 = |at: usize| -> Option<u32> {
                            let s: String = b.get(at..at + 4)?.iter().collect();
                            u32::from_str_radix(&s, 16).ok()
                        };
                        let hi = hex4(i + 1)?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&hi) && b.get(i + 1) == Some(&'\\') && b.get(i + 2) == Some(&'u') {
                            let lo = hex4(i + 3)?;
                            if (0xDC00..0xE000).contains(&lo) {
                                i += 6;
                                out.push(char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))?);
                            } else {
                                out.push('\u{fffd}');
                            }
                        } else {
                            out.push(char::from_u32(hi).unwrap_or('\u{fffd}'));
                        }
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    None
}

/// Anything that is not a loopback IP is refused before any socket is opened.
#[allow(dead_code)]
pub fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_addresses_are_accepted() {
        assert!(parse_loopback("127.0.0.1:11434").is_some());
        assert!(parse_loopback("[::1]:11434").is_some());
        for bad in ["8.8.8.8:11434", "192.168.1.5:11434", "0.0.0.0:11434", "localhost:11434", "example.com:80", "127.0.0.1:0", "127.0.0.1"] {
            assert!(parse_loopback(bad).is_none(), "accepted {bad}");
        }
    }

    #[test]
    fn guard_blocks_keys_and_addresses_but_not_normal_questions() {
        assert!(guard("Why did my send say not enough coins?").is_ok());
        assert!(guard("What is a seed phrase?").is_ok());
        assert!(guard(&format!("is this my key {}", "ab12".repeat(32))).is_err());
        assert!(guard(&"ab".repeat(64)).is_err());
        assert!(guard("").is_err() && guard("   ").is_err());
        assert!(guard(&"x ".repeat(1500)).is_err());
        assert!(guard("my private key is Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4").is_err());
    }

    #[test]
    fn request_json_is_escaped() {
        let b = request_body("qwen3.5:4b", "say \"hi\"\nplease <b>");
        assert!(b.contains("say \\\"hi\\\"\\nplease <b>"));
        assert!(b.contains("\"stream\":false") && b.contains("\"think\":false"));
    }

    #[test]
    fn parses_plain_and_chunked_responses_and_strips_thinking() {
        let json = "{\"model\":\"m\",\"message\":{\"role\":\"assistant\",\"content\":\"<think>hmm</think>Hello \\\"you\\\"\\nline2 \\u00e9 \\ud83d\\ude00\"},\"done\":true}";
        let plain = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", json.len(), json);
        assert_eq!(parse_response(plain.as_bytes(), "m").unwrap(), "Hello \"you\"\nline2 \u{e9} \u{1F600}");
        let (a, b) = json.split_at(40);
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n", a.len(), a, b.len(), b);
        assert_eq!(parse_response(chunked.as_bytes(), "m").unwrap(), "Hello \"you\"\nline2 \u{e9} \u{1F600}");
    }

    #[test]
    fn errors_are_in_plain_words() {
        let nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}";
        assert!(parse_response(nf.as_bytes(), "qwen3.5:4b").unwrap_err().contains("ollama pull qwen3.5:4b"));
        let e = "HTTP/1.1 500 x\r\nContent-Length: 27\r\n\r\n{\"error\":\"model crashed\"}";
        assert!(parse_response(e.as_bytes(), "m").unwrap_err().contains("model crashed"));
        assert!(parse_response(b"garbage", "m").is_err());
    }

    #[test]
    fn think_blocks_only_removed_when_closed_or_trailing() {
        assert_eq!(strip_think("a<think>x</think>b"), "ab");
        assert_eq!(strip_think("a<think>never closed"), "a");
        assert_eq!(strip_think("plain"), "plain");
    }

    #[test]
    fn json_reader_accepts_spaces_and_ignores_look_alikes_inside_strings() {
        let spaced = "{\"message\": {\"role\": \"assistant\", \"content\": \"ok \\u00fc\"}}";
        assert_eq!(json_string(spaced, "content").as_deref(), Some("ok \u{fc}"));
        // "content" appearing inside the thinking text (escaped) must not be picked up
        let tricky = "{\"message\":{\"thinking\":\"the \\\"content\\\": \\\"fake\\\" key\",\"content\":\"real\"}}";
        assert_eq!(json_string(tricky, "content").as_deref(), Some("real"));
        assert_eq!(json_string("{\"content\":5}", "content"), None);
    }

    #[test]
    fn model_names_are_validated() {
        assert!(model_ok("qwen3.5:4b") && model_ok("library/qwen3.5:9b"));
        assert!(!model_ok("") && !model_ok("a b") && !model_ok("x\";rm"));
    }
}
