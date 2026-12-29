//! Getting a free-claim code from the Latens website, over Tor only.
//!
//! The website has to be told this wallet's address (a code is made for one exact address). Up to v0.9.11 the
//! wallet page asked for the code itself, over the normal internet, so the website saw the address AND the
//! internet connection it belongs to. Now the program asks, and only through Tor:
//!   * the request goes to Tor's local SOCKS port with a user name and password made for this one claim, so Tor
//!     gives it a route that nothing else in the wallet shares;
//!   * the website's name goes to Tor as a name. This computer never looks it up;
//!   * inside that connection is normal HTTPS: the website's certificate is checked against Mozilla's root list,
//!     so the Tor exit can't read or change anything;
//!   * no Tor, or any other problem: the claim stops with a message. There is no other way out.
//!
//! What the website still learns: the wallet's address, the time, and that the request came through Tor. (The
//! claim itself is public on the chain anyway: it names the address it paid.)

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The website that hands out free-claim codes; the LATENS_CLAIM_URL environment variable overrides it.
/// Empty = the button says claims aren't open.
pub const DEFAULT_CLAIM_URL: &str = "https://buy.latensnetwork.com/";

/// Longest answer we read (the real ones are a few hundred bytes).
const MAX_ANSWER: usize = 64 * 1024;
const CONNECT_LIMIT: Duration = Duration::from_secs(60);
const ANSWER_LIMIT: Duration = Duration::from_secs(60);

/// The claim website, ending in '/', or "" when it is not set (or not a plain https address).
pub fn claim_url() -> String {
    let u = std::env::var("LATENS_CLAIM_URL").unwrap_or_else(|_| DEFAULT_CLAIM_URL.to_string());
    let u = u.trim();
    if !is_claim_url(u) {
        return String::new();
    }
    if u.ends_with('/') {
        u.to_string()
    } else {
        format!("{u}/")
    }
}

/// https:// plus only plain characters (it is written into a request).
pub fn is_claim_url(u: &str) -> bool {
    u.strip_prefix("https://").is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() < 200
            && !rest.starts_with('/')
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:/_".contains(&b))
    })
}

/// (host, port, path ending in '/')
fn split_url(u: &str) -> Option<(String, u16, String)> {
    if !is_claim_url(u) {
        return None;
    }
    let rest = u.strip_prefix("https://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p != 0)?),
        None => (authority, 443),
    };
    if host.is_empty() {
        return None;
    }
    let slash = if path.is_empty() || path.ends_with('/') { "" } else { "/" };
    Some((host.to_string(), port, format!("/{path}{slash}")))
}

/// Number of zero bits at the start of a hash.
pub fn leading_zero_bits(d: &[u8]) -> u32 {
    let mut z = 0;
    for &b in d {
        if b == 0 {
            z += 8;
        } else {
            z += b.leading_zeros();
            break;
        }
    }
    z
}

/// The claim website's anti-bot puzzle: the smallest nonce such that
/// sha256("challenge:address:nonce") starts with `bits` zero bits. Tied to this wallet's address,
/// so a solved puzzle can't be reused for another address.
pub fn solve_pow(challenge: &str, address: &str, bits: u32) -> u64 {
    use sha2::{Digest, Sha256};
    let base = Sha256::new_with_prefix(format!("{challenge}:{address}:").as_bytes());
    let mut n: u64 = 0;
    loop {
        let mut h = base.clone();
        h.update(n.to_string().as_bytes());
        if leading_zero_bits(&h.finalize()) >= bits {
            return n;
        }
        n += 1;
    }
}

/// Mozilla's root certificates (built into the program).
pub fn public_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// One claim's own route through Tor: Tor never shares a route between different SOCKS user names/passwords.
/// Both requests of ONE claim use the same one, because the website may tie its puzzle to where it was asked from.
struct Route {
    socks: SocketAddr,
    user: String,
    pass: String,
}

impl Route {
    fn new(socks: SocketAddr) -> Route {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("os randomness");
        Route { socks, user: format!("claim-{}", hex::encode(&b[..16])), pass: hex::encode(&b[16..]) }
    }

    /// SOCKS5 CONNECT. Only offers user name/password: a proxy that wants none would not keep routes apart.
    fn connect(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let gone = |_: io::Error| "Tor is not answering. Restart Latens and try again. Nothing was sent.".to_string();
        let mut s = TcpStream::connect_timeout(&self.socks, Duration::from_secs(5)).map_err(gone)?;
        s.set_read_timeout(Some(CONNECT_LIMIT)).map_err(gone)?;
        s.set_write_timeout(Some(CONNECT_LIMIT)).map_err(gone)?;
        let mut two = [0u8; 2];
        s.write_all(&[5, 1, 2]).map_err(gone)?;
        s.read_exact(&mut two).map_err(gone)?;
        if two != [5, 2] {
            return Err("The Tor on this computer does not accept a separate route for the claim, so nothing was sent.".into());
        }
        let mut m = vec![1, self.user.len() as u8];
        m.extend_from_slice(self.user.as_bytes());
        m.push(self.pass.len() as u8);
        m.extend_from_slice(self.pass.as_bytes());
        s.write_all(&m).map_err(gone)?;
        s.read_exact(&mut two).map_err(gone)?;
        if two[1] != 0 {
            return Err("The Tor on this computer refused the claim's route, so nothing was sent.".into());
        }
        // Address type 3 = a name: Tor's exit looks it up, never this computer.
        let mut m = vec![5, 1, 0, 3, u8::try_from(host.len()).map_err(|_| "The claim website's name is too long.")?];
        m.extend_from_slice(host.as_bytes());
        m.extend_from_slice(&port.to_be_bytes());
        s.write_all(&m).map_err(gone)?;
        let no_route = |_: io::Error| "Tor could not reach the claim website. Try again in a few minutes.".to_string();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).map_err(no_route)?;
        if head[1] != 0 {
            return Err("Tor could not reach the claim website. Try again in a few minutes.".into());
        }
        let rest = match head[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).map_err(no_route)?;
                l[0] as usize + 2
            }
            _ => return Err("Tor gave an answer this app does not understand.".into()),
        };
        s.read_exact(&mut vec![0u8; rest]).map_err(no_route)?;
        Ok(s)
    }
}

/// One HTTPS request through `route`; `body` = a form to POST. Redirects are not followed.
fn https(route: &Route, roots: &RootCertStore, url: &str, path: &str, body: Option<&str>) -> Result<(u16, serde_json::Value), String> {
    let (host, port, base) = split_url(url).ok_or("The claim website's address is not valid.")?;
    let name = ServerName::try_from(host.clone()).map_err(|_| "The claim website's address is not valid.".to_string())?;
    // "Deprecated" only because it has no post-quantum key exchange. The other choice (aws-lc) needs more build
    // tools on every system, and all this protects is a public address and a code only that address can use.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled(); // nothing that ties one request to the next
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let tcp = route.connect(&host, port)?;
    let mut s = StreamOwned::new(conn, tcp);
    let at = if port == 443 { host } else { format!("{host}:{port}") };
    let mut req = format!("{} {base}{path} HTTP/1.1\r\nHost: {at}\r\nAccept: application/json\r\nConnection: close\r\n", if body.is_some() { "POST" } else { "GET" });
    if let Some(b) = body {
        req += &format!("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", b.len());
    }
    req += "\r\n";
    req += body.unwrap_or("");
    s.write_all(req.as_bytes()).and_then(|_| s.flush()).map_err(explain)?;
    let started = Instant::now();
    let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
    loop {
        let n = match s.read(&mut tmp) {
            Ok(n) => n,
            // closed without TLS's goodbye: `answer` decides if what we have is whole
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(explain(e)),
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some((status, body)) = answer(&buf)? {
            return Ok((status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null)));
        }
        if n == 0 || buf.len() > MAX_ANSWER || started.elapsed() > ANSWER_LIMIT {
            return Err("The claim website's answer was cut off. Try again later.".into());
        }
    }
}

fn explain(e: io::Error) -> String {
    match e.get_ref().and_then(|r| r.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(why)) => format!(
            "The claim website could not prove who it is ({why:?}), so nothing was sent to it. Check that this computer's date and time are right, then try again."
        ),
        Some(t) => format!("The secure connection to the claim website failed ({t}). Try again later."),
        None => "The claim website is not answering. Try again later.".into(),
    }
}

/// A whole HTTP answer as (status, body); None = more to come. The length must be stated, so that a cut-off
/// answer can't pass for a whole one.
fn answer(buf: &[u8]) -> Result<Option<(u16, Vec<u8>)>, String> {
    const ODD: &str = "The claim website gave an answer this app does not understand.";
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(None) };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| ODD)?;
    let mut rest = &buf[end + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1."))
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or(ODD)?;
    let field = |name: &str| {
        head.split("\r\n").skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_ascii_lowercase())
        })
    };
    if field("transfer-encoding").is_some_and(|v| v == "chunked") {
        let mut body = Vec::new();
        loop {
            let Some(e) = rest.windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
            let size = std::str::from_utf8(&rest[..e]).ok().and_then(|l| usize::from_str_radix(l.split(';').next()?.trim(), 16).ok()).ok_or(ODD)?;
            if size > MAX_ANSWER {
                return Err(ODD.into());
            }
            rest = &rest[e + 2..];
            if size == 0 {
                return Ok(Some((status, body)));
            }
            if rest.len() < size + 2 {
                return Ok(None);
            }
            body.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    }
    let len: usize = field("content-length").and_then(|v| v.parse().ok()).filter(|n| *n <= MAX_ANSWER).ok_or(ODD)?;
    Ok((rest.len() >= len).then(|| (status, rest[..len].to_vec())))
}

/// The website's own words when it says no, shortened, plus what Tor has to do with it.
fn refusal(status: u16, v: &serde_json::Value, otherwise: &str) -> String {
    let said: String = v["error"].as_str().unwrap_or(otherwise).chars().filter(|c| !c.is_control()).take(300).collect();
    match status {
        403 | 429 => format!("{said} (Through Tor you share an internet address with other people, so a limit per connection can hit you because of someone else. Try again later.)"),
        _ => said,
    }
}

/// The whole claim: ask for a puzzle, solve it, trade it for a code made for `address`. `tor` is Tor's SOCKS
/// port, or why there is none; without it nothing is sent at all.
pub fn get_code(tor: Result<SocketAddr, String>, url: &str, address: &str, roots: &RootCertStore) -> Result<String, String> {
    if url.is_empty() {
        return Err("Automatic claims are not open yet.".into());
    }
    let socks = tor.map_err(|why| {
        format!("The free claim only works through Tor, and Tor is not running ({why}). Nothing was sent. Restart Latens and try again.")
    })?;
    if address.len() != 128 || !address.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Your address has not loaded. Restart Latens and try again.".into());
    }
    let address = address.to_ascii_lowercase();
    let route = Route::new(socks);
    let (status, v) = https(&route, roots, url, "api/claim/challenge", None)?;
    let (challenge, bits) = match (status, v["challenge"].as_str()) {
        (200, Some(c)) => (c, v["bits"].as_u64().or_else(|| v["bits"].as_str()?.parse().ok()).unwrap_or(0)),
        _ => return Err(refusal(status, &v, "The claim website is not answering. Try again later.")),
    };
    let shape_ok = !challenge.is_empty()
        && challenge.len() <= 200
        && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b));
    if !shape_ok || !(8..=30).contains(&bits) {
        return Err("The claim website sent a puzzle this app does not understand.".into());
    }
    let nonce = solve_pow(challenge, &address, bits as u32);
    let form = format!("address={address}&challenge={challenge}&nonce={nonce}");
    let (status, v) = https(&route, roots, url, "api/claim/voucher", Some(&form))?;
    match (status, v["voucher"].as_str()) {
        (200, Some(c)) if crate::ui::is_voucher(c) => Ok(c.to_ascii_lowercase()),
        (200, Some(_)) => Err("The claim website sent a code this app does not understand.".into()),
        _ => Err(refusal(status, &v, "No claim code this time. Try again later.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    // A throwaway certificate and key for the name "claim.invalid", made only for these tests. Nothing real
    // trusts it, and ".invalid" never exists on the internet, so a local lookup of it would always fail.
    const TEST_CERT: &str = "308201a63082014ca00302010202146e61c59313c9e33a3d58a11aa9c99dcf610fc42a300a06082a8648ce3d040302301c311a30180603\
        5504030c116c6174656e7320636c61696d20746573743020170d3236313232393034333030305a180f3231323631323035303433303030\
        5a301c311a301806035504030c116c6174656e7320636c61696d20746573743059301306072a8648ce3d020106082a8648ce3d03010703\
        420004cb2c8ed31f99fe04102bbe557eab8f9a43af2e449e944d4e13f008919096d82716d2501f4839fdd81543ebfb41c99acdbde5c6c1\
        8d247ed43076f47d85022a6da36a3068301d0603551d0e0416041403039dc050da7170def7182918aa8accee3d43c3301f0603551d2304\
        183016801403039dc050da7170def7182918aa8accee3d43c330180603551d110411300f820d636c61696d2e696e76616c6964300c0603\
        551d130101ff04023000300a06082a8648ce3d0403020348003045022045ce541280035e602e936126932dba7d933c0f60d35131540ac5\
        980194d7e5b5022100daec79686e59a2dfd4b597f2af81464804c105e664428e38f8fef97c01125a4a";
    const TEST_KEY: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104202278fadff0458ed4531587c731c84ad22511fc\
        53749b35aec41eba534c3d565da14403420004cb2c8ed31f99fe04102bbe557eab8f9a43af2e449e944d4e13f008919096d82716d2501f\
        4839fdd81543ebfb41c99acdbde5c6c18d247ed43076f47d85022a6d";
    const URL: &str = "https://claim.invalid/";

    fn test_roots() -> RootCertStore {
        let mut r = RootCertStore::empty();
        r.add(hex::decode(TEST_CERT).unwrap().into()).unwrap();
        r
    }

    fn address() -> String {
        crate::wallet::Keys::from_seed("claim test").address().to_hex()
    }

    #[derive(Default, Clone, Debug)]
    struct Seen {
        /// (user, password, address type, host, port) of every SOCKS request
        socks: Vec<(String, String, u8, String, u16)>,
        /// every HTTP request that got through TLS
        http: Vec<String>,
    }

    /// Stands in for Tor and for the website behind it. `auth` = the SOCKS method it picks.
    fn fake_tor(auth: u8, answers: Vec<String>) -> (SocketAddr, Arc<Mutex<Seen>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let out = seen.clone();
        std::thread::spawn(move || {
            let mut answers = answers.into_iter();
            for c in l.incoming() {
                let _ = serve(c.unwrap(), auth, &mut answers, &out);
            }
        });
        (at, seen)
    }

    #[allow(deprecated)]
    fn serve(mut c: TcpStream, auth: u8, answers: &mut impl Iterator<Item = String>, seen: &Mutex<Seen>) -> io::Result<()> {
        let mut b = [0u8; 3];
        c.read_exact(&mut b)?;
        assert_eq!(b, [5, 1, 2], "only user name/password is offered");
        c.write_all(&[5, auth])?;
        let text = |c: &mut TcpStream| -> io::Result<String> {
            let mut n = [0u8; 1];
            c.read_exact(&mut n)?;
            let mut v = vec![0u8; n[0] as usize];
            c.read_exact(&mut v)?;
            Ok(String::from_utf8(v).unwrap())
        };
        c.read_exact(&mut b[..1])?;
        let (user, pass) = (text(&mut c)?, text(&mut c)?);
        c.write_all(&[1, 0])?;
        let mut h = [0u8; 4];
        c.read_exact(&mut h)?;
        let host = text(&mut c)?;
        let mut p = [0u8; 2];
        c.read_exact(&mut p)?;
        seen.lock().unwrap().socks.push((user, pass, h[3], host, u16::from_be_bytes(p)));
        c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![hex::decode(TEST_CERT).unwrap().into()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(hex::decode(TEST_KEY).unwrap()).into(),
            )
            .unwrap();
        let mut s = StreamOwned::new(rustls::ServerConnection::new(Arc::new(cfg)).unwrap(), c);
        let mut req = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = s.read(&mut tmp)?;
            req.extend_from_slice(&tmp[..n]);
            let t = String::from_utf8_lossy(&req).into_owned();
            let Some((head, body)) = t.split_once("\r\n\r\n") else { continue };
            let want = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |v| v.parse().unwrap());
            if body.len() >= want {
                seen.lock().unwrap().http.push(t);
                break;
            }
        }
        s.write_all(answers.next().unwrap().as_bytes())?;
        s.flush()
    }

    fn ok(json: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}", json.len())
    }

    fn good_answers() -> (String, Vec<String>) {
        let code = format!("{}:{}", "a1".repeat(32), "b2".repeat(64));
        (code.clone(), vec![ok("{\"challenge\":\"1700000000.abcd.ef01\",\"bits\":10}"), ok(&format!("{{\"voucher\":\"{code}\"}}"))])
    }

    #[test]
    fn a_claim_goes_through_tor_by_name_on_its_own_route() {
        let (code, one) = good_answers();
        let answers = [one.clone(), one].concat();
        let (tor, seen) = fake_tor(2, answers);
        for _ in 0..2 {
            assert_eq!(get_code(Ok(tor), URL, &address().to_uppercase(), &test_roots()).unwrap(), code);
        }
        let s = seen.lock().unwrap().clone();
        assert_eq!((s.socks.len(), s.http.len()), (4, 4));
        for c in &s.socks {
            assert_eq!((c.2, c.3.as_str(), c.4), (3, "claim.invalid", 443), "the name itself goes to Tor");
            assert!(c.0.len() > 30 && c.1.len() == 32);
        }
        let who = |i: usize| (s.socks[i].0.clone(), s.socks[i].1.clone());
        assert_eq!(who(0), who(1), "both steps of one claim share a route");
        assert_eq!(who(2), who(3));
        assert!(who(0).0 != who(2).0 && who(0).1 != who(2).1, "another claim gets another route");
        assert!(s.http[0].starts_with("GET /api/claim/challenge HTTP/1.1\r\nHost: claim.invalid\r\n"));
        assert!(!s.http[0].contains(&address()) && !s.http[0].to_lowercase().contains("user-agent"));
        assert!(s.http[1].starts_with("POST /api/claim/voucher HTTP/1.1\r\n"));
        assert!(s.http[1].contains(&format!("\r\n\r\naddress={}&challenge=1700000000.abcd.ef01&nonce=", address())));
        assert!(!s.socks.iter().any(|c| c.0.contains(&address()[..16])));
    }

    #[test]
    fn without_tor_nothing_is_sent() {
        let e = get_code(Err("not included".into()), URL, &address(), &test_roots()).unwrap_err();
        assert!(e.contains("only works through Tor") && e.contains("not included") && e.contains("Nothing was sent"), "{e}");
        // a Tor that has stopped: refused, with no second try some other way
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let e = get_code(Ok(gone), URL, &address(), &test_roots()).unwrap_err();
        assert!(e.contains("Tor is not answering") && e.contains("Nothing was sent"), "{e}");
        // a proxy that would mix the claim with other traffic
        let (tor, seen) = fake_tor(0, vec![]);
        let e = get_code(Ok(tor), URL, &address(), &test_roots()).unwrap_err();
        assert!(e.contains("separate route"), "{e}");
        assert!(seen.lock().unwrap().socks.is_empty());
    }

    #[test]
    fn a_wrong_certificate_stops_the_claim_before_anything_is_sent() {
        // signed by nobody the program knows (what a bad Tor exit could offer)
        let (tor, seen) = fake_tor(2, good_answers().1);
        let e = get_code(Ok(tor), URL, &address(), &public_roots()).unwrap_err();
        assert!(e.contains("could not prove who it is"), "{e}");
        // a certificate for another name
        let e = get_code(Ok(tor), "https://other.invalid/", &address(), &test_roots()).unwrap_err();
        assert!(e.contains("could not prove who it is"), "{e}");
        let s = seen.lock().unwrap();
        assert!(s.http.is_empty() && !s.socks.is_empty());
        assert!(public_roots().len() > 50);
    }

    #[test]
    fn what_the_website_says_is_checked() {
        let no = |code: &str, json: &str| format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\n\r\n{json}", json.len());
        for (answers, want) in [
            (vec![no("429 Too Many Requests", "{\"error\":\"One claim per day.\"}")], "One claim per day. (Through Tor you share"),
            (vec![no("503 Down", "<html>")], "not answering"),
            (vec![no("302 Found", "")], "not answering"),
            (vec![ok("{\"challenge\":\"a b\",\"bits\":10}")], "puzzle this app does not understand"),
            (vec![ok("{\"challenge\":\"ab\",\"bits\":60}")], "puzzle this app does not understand"),
            (vec![good_answers().1[0].clone(), ok("{\"voucher\":\"nope\"}")], "code this app does not understand"),
            (vec![good_answers().1[0].clone(), ok("{\"error\":\"Pool is empty\"}")], "Pool is empty"),
            (vec!["HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"chal".into()], "cut off"),
            (vec!["HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n".into()], "does not understand"),
        ] {
            let (tor, _) = fake_tor(2, answers);
            let e = get_code(Ok(tor), URL, &address(), &test_roots()).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    #[test]
    fn http_answers() {
        assert_eq!(answer(b"HTTP/1.1 200 OK\r\nContent-").unwrap(), None);
        assert_eq!(answer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{").unwrap(), None);
        assert_eq!(answer(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").unwrap(), Some((200, b"{}".to_vec())));
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1;x=y\r\n}\r\n0\r\n\r\n";
        assert_eq!(answer(c).unwrap(), Some((200, b"{}".to_vec())));
        assert_eq!(answer(&c[..c.len() - 7]).unwrap(), None, "a chunked answer without its end is not whole");
        for bad in [&b"HTTP/1.1 200 OK\r\n\r\n{}"[..], b"SSH-2.0\r\n\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"] {
            assert!(answer(bad).is_err());
        }
    }

    #[test]
    fn claim_website_address_and_puzzle() {
        assert!(is_claim_url("https://latens.example/"));
        assert!(is_claim_url("https://swap.latens.example:8443/claims/"));
        for bad in ["http://latens.example/", "https://", "https:///x", "https://a b", "https://x;script-src *", "javascript:x"] {
            assert!(!is_claim_url(bad), "{bad}");
        }
        assert_eq!(split_url("https://a.b"), Some(("a.b".into(), 443, "/".into())));
        assert_eq!(split_url("https://a.b:8443/claims"), Some(("a.b".into(), 8443, "/claims/".into())));
        assert!(split_url("https://a.b:0/").is_none() && split_url("https://a.b:x/").is_none() && split_url("https://:1/").is_none());
        assert_eq!(leading_zero_bits(&[0, 0, 0x1f, 0xff]), 19);
        assert_eq!(leading_zero_bits(&[0x80]), 0);
        use sha2::{Digest, Sha256};
        let n = solve_pow("1700000000.abcd.ef01", &"ab".repeat(64), 12);
        let h = Sha256::digest(format!("1700000000.abcd.ef01:{}:{n}", "ab".repeat(64)).as_bytes());
        assert!(leading_zero_bits(&h) >= 12);
    }
}
