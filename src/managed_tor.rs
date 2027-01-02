//! Managed Tor (v0.9.4): lets someone who knows nothing about Tor run Latens.
//!
//! The release packages ship the official Tor Expert Bundle next to the `latens` binary
//! (`tor/` or `tor-<arch>/`). `quickstart` uses an already-running Tor if there is one
//! (9050 = system tor, 9150 = Tor Browser), otherwise it starts
//! the bundled one with a generated torrc:
//!   * SocksPort on loopback only, its own DataDirectory,
//!   * `__OwningControllerProcess <our pid>`: tor exits by itself when Latens exits
//!     (also on Windows, and also on a crash),
//!   * optionally a v3 onion service for a node (HiddenServiceDir / HiddenServicePort),
//!   * optionally Snowflake bridges (via the bundled lyrebird) for networks that block Tor.
//!     If a direct bootstrap stalls, quickstart retries with Snowflake automatically.
//! Nothing here touches the clearnet lane or changes what goes over Tor.

use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Latens's own SOCKS port for a bundled tor, so a second Latens process can reuse it.
pub const MANAGED_SOCKS_PORT: u16 = 9055;
/// A Tor that is not ours: the system's, or Tor Browser's.
pub const KNOWN_SOCKS_PORTS: [u16; 2] = [9050, 9150];

/// Snowflake bridge lines (from the Tor Expert Bundle 16.0.1 pt_config.json). Used only if
/// the bundle's own pt_config.json can't be read.
const SNOWFLAKE_FALLBACK: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bridges {
    None,
    Snowflake,
}

pub struct ManagedTor {
    pub socks: SocketAddr,
    /// `xxxx.onion:9735` when an onion service was requested.
    pub onion: Option<String>,
    child: Option<Child>,
}

impl ManagedTor {
    /// Keep tor running for the rest of the process (it still exits with us, see
    /// `__OwningControllerProcess`). `stop_ours` can end it earlier.
    pub fn detach(mut self) -> (SocketAddr, Option<String>) {
        if let Some(c) = self.child.take() {
            if let Ok(mut g) = OURS.lock() {
                *g = Some(c);
            }
        }
        (self.socks, self.onion.clone())
    }
}

/// The bundled tor this process started, if any.
static OURS: std::sync::Mutex<Option<Child>> = std::sync::Mutex::new(None);

/// Stops the bundled tor we started and waits until it is gone. Used when an update restarts Latens in
/// the same process (tor would not notice) and may replace tor itself. A Tor from elsewhere is not touched.
pub fn stop_ours() {
    let Some(mut c) = OURS.lock().ok().and_then(|mut g| g.take()) else { return };
    #[cfg(unix)]
    {
        unsafe { libc::kill(c.id() as libc::pid_t, libc::SIGTERM) }; // lets it save its state
        for _ in 0..50 {
            if !matches!(c.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let _ = c.kill();
    let _ = c.wait();
}

/// Does this tor program start here at all? (`tor --version`, at most 30 seconds.)
pub fn starts(tor_bin: &Path) -> bool {
    let dir = tor_bin.parent().unwrap_or(Path::new("."));
    let mut cmd = Command::new(tor_bin);
    cmd.arg("--version").current_dir(dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    own_libraries(&mut cmd, dir);
    let Ok(mut c) = cmd.spawn() else { return false };
    for _ in 0..300 {
        match c.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    let _ = c.kill();
    let _ = c.wait();
    false
}

/// Linux: the Expert Bundle ships its own libssl/libevent next to the binary. Windows: no console window.
fn own_libraries(cmd: &mut Command, tor_dir: &Path) {
    if cfg!(target_os = "linux") {
        let mut lp = tor_dir.as_os_str().to_owned();
        if let Some(old) = std::env::var_os("LD_LIBRARY_PATH") {
            lp.push(":");
            lp.push(old);
        }
        cmd.env("LD_LIBRARY_PATH", lp);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
}

impl Drop for ManagedTor {
    fn drop(&mut self) {
        if let Some(c) = &mut self.child {
            let _ = c.kill();
        }
    }
}

/// Windows `canonicalize` returns `\\?\C:\...`; tor and humans prefer `C:\...`.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p,
    }
}

pub fn socks_listening(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

/// A Tor SOCKS port that's already up (system tor or Tor Browser). Not another Latens's: that one stops
/// when its owner quits, and the borrower would be left without a connection.
pub fn running_tor() -> Option<SocketAddr> {
    KNOWN_SOCKS_PORTS
        .iter()
        .map(|p| SocketAddr::from(([127, 0, 0, 1], *p)))
        .find(|a| socks_listening(*a))
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .map(strip_verbatim)
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The bundled tor binary: `<exe dir>/tor-<arch>/tor/tor[.exe]` or `<exe dir>/tor/tor[.exe]`
/// (the Expert Bundle layout).
pub fn bundled_tor() -> Option<PathBuf> {
    let name = if cfg!(windows) { "tor.exe" } else { "tor" };
    let base = exe_dir();
    let arch = std::env::consts::ARCH;
    [
        base.join(format!("tor-{arch}")).join("tor").join(name),
        base.join("tor").join("tor").join(name),
        base.join("tor").join(name),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// `preferred` if it is free, else (or for 0) any free port.
pub fn free_port(preferred: u16) -> u16 {
    if preferred != 0 && TcpListener::bind(("127.0.0.1", preferred)).is_ok() {
        return preferred;
    }
    TcpListener::bind(("127.0.0.1", 0)).and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(preferred)
}

/// torrc string quoting: forward slashes (fine on Windows too), escape quotes.
fn q(p: &Path) -> String {
    format!("\"{}\"", p.to_string_lossy().replace('\\', "/").replace('"', "\\\""))
}

fn snowflake_lines(tor_bin: &Path) -> Vec<String> {
    let cfg = tor_bin.parent().map(|d| d.join("pluggable_transports").join("pt_config.json"));
    let from_bundle: Option<Vec<String>> = cfg
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("bridges")?.get("snowflake")?.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        });
    match from_bundle {
        Some(v) if !v.is_empty() => v,
        _ => SNOWFLAKE_FALLBACK.iter().map(|s| s.to_string()).collect(),
    }
}

pub struct Options {
    pub data_dir: PathBuf,
    /// Publish a v3 onion service: virtual port 9735 -> this loopback address.
    pub onion_target: Option<SocketAddr>,
    /// Use this directory for the onion service keys (so the address stays the same).
    pub onion_dir: Option<PathBuf>,
    pub bridges: Bridges,
    /// Explicit bridge lines (e.g. from bridges.torproject.org); override `bridges`.
    pub bridge_lines: Vec<String>,
    pub timeout: Duration,
}

pub fn torrc(tor_bin: &Path, socks_port: u16, o: &Options) -> String {
    let mut s = String::new();
    s += &format!("SocksPort 127.0.0.1:{socks_port}\n");
    s += &format!("DataDirectory {}\n", q(&o.data_dir.join("data")));
    s += &format!("__OwningControllerProcess {}\n", std::process::id());
    s += "Log notice stdout\nAvoidDiskWrites 1\nClientOnly 1\n";
    if let Some(geo) = tor_bin.parent().and_then(|d| d.parent()).map(|d| d.join("data")) {
        if geo.join("geoip").is_file() {
            s += &format!("GeoIPFile {}\nGeoIPv6File {}\n", q(&geo.join("geoip")), q(&geo.join("geoip6")));
        }
    }
    let lines: Vec<String> = if !o.bridge_lines.is_empty() {
        o.bridge_lines.clone()
    } else if o.bridges == Bridges::Snowflake {
        snowflake_lines(tor_bin)
    } else {
        Vec::new()
    };
    if !lines.is_empty() {
        // Relative exec path: tor runs with the pluggable_transports dir as its cwd, which
        // avoids quoting problems with spaces in the install path.
        let pt = if cfg!(windows) { "lyrebird.exe" } else { "./lyrebird" };
        s += &format!("UseBridges 1\nClientTransportPlugin meek_lite,obfs4,snowflake,webtunnel exec {pt}\n");
        for l in lines {
            s += &format!("Bridge {}\n", l.trim().trim_start_matches("Bridge ").trim());
        }
    }
    if let Some(t) = o.onion_target {
        let dir = o.onion_dir.clone().unwrap_or_else(|| o.data_dir.join("onion"));
        s += &format!("HiddenServiceDir {}\nHiddenServicePort 9735 {t}\n", q(&dir));
    }
    s
}

/// Starts the bundled tor and waits until it has bootstrapped (printing progress).
pub fn start(tor_bin: &Path, o: &Options) -> io::Result<ManagedTor> {
    std::fs::create_dir_all(o.data_dir.join("data"))?;
    if let Some(t) = o.onion_target {
        let _ = t;
        let dir = o.onion_dir.clone().unwrap_or_else(|| o.data_dir.join("onion"));
        std::fs::create_dir_all(&dir)?;
        restrict_dir(&dir)?;
    }
    restrict_dir(&o.data_dir.join("data"))?;
    let port = free_port(MANAGED_SOCKS_PORT);
    let rc = o.data_dir.join("torrc");
    std::fs::write(&rc, torrc(tor_bin, port, o))?;
    let tor_dir = tor_bin.parent().unwrap_or(Path::new("."));
    let pt_dir = tor_dir.join("pluggable_transports");
    let mut cmd = Command::new(tor_bin);
    cmd.arg("-f").arg(&rc).arg("--ignore-missing-torrc");
    cmd.current_dir(if pt_dir.is_dir() { &pt_dir } else { tor_dir });
    cmd.stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null());
    own_libraries(&mut cmd, tor_dir);
    let mut child = cmd.spawn().map_err(|e| io::Error::new(e.kind(), format!("starting {}: {e}", tor_bin.display())))?;
    let out = child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                // Nobody listening any more: keep draining so tor never blocks on stdout.
                continue;
            }
        }
    });
    let started = Instant::now();
    let mut last = -1i32;
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            return Err(io::Error::new(io::ErrorKind::Other, format!("tor exited early ({st}); see {}", rc.display())));
        }
        if started.elapsed() > o.timeout {
            let _ = child.kill();
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("tor did not finish connecting within {}s", o.timeout.as_secs())));
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if let Some(pct) = bootstrap_pct(&line) {
                    if pct != last && (pct == 100 || pct >= last + 10 || last < 0) {
                        println!("[tor] connecting to the Tor network: {pct}%");
                        last = pct;
                    }
                    if pct == 100 {
                        break;
                    }
                } else if line.contains("[err]") || line.contains("[warn] Could not bind") {
                    eprintln!("[tor] {line}");
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
        }
    }
    let mut onion = None;
    if o.onion_target.is_some() {
        let host = o.onion_dir.clone().unwrap_or_else(|| o.data_dir.join("onion")).join("hostname");
        for _ in 0..60 {
            if let Ok(h) = std::fs::read_to_string(&host) {
                onion = Some(format!("{}:9735", h.trim()));
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    // Keep draining tor's stdout for the rest of the run.
    std::thread::spawn(move || while rx.recv().is_ok() {});
    Ok(ManagedTor { socks: SocketAddr::from(([127, 0, 0, 1], port)), onion, child: Some(child) })
}

pub fn bootstrap_pct(line: &str) -> Option<i32> {
    let i = line.find("Bootstrapped ")? + "Bootstrapped ".len();
    let rest = &line[i..];
    let end = rest.find('%')?;
    rest[..end].trim().parse().ok()
}

fn restrict_dir(d: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = d;
    Ok(())
}

/// Direct connection first; if that doesn't finish in time (Tor blocked or very slow),
/// retry through Snowflake.
pub fn start_with_fallback(tor_bin: &Path, mut o: Options) -> io::Result<ManagedTor> {
    if o.bridges == Bridges::Snowflake || !o.bridge_lines.is_empty() {
        return start(tor_bin, &o);
    }
    let full = o.timeout;
    o.timeout = Duration::from_secs(120).min(full);
    match start(tor_bin, &o) {
        Ok(t) => Ok(t),
        Err(e) => {
            eprintln!("[tor] direct connection failed ({e}); retrying through Snowflake bridges...");
            o.bridges = Bridges::Snowflake;
            o.timeout = full.max(Duration::from_secs(300));
            start(tor_bin, &o)
        }
    }
}

/// Minimal blocking SOCKS5 CONNECT (no auth) to check that `host:port` is reachable
/// through Tor. Used by quickstart to warm up circuits before the first wallet sync.
pub fn socks5_probe(socks: SocketAddr, host: &str, port: u16, limit: Duration) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = TcpStream::connect_timeout(&socks, Duration::from_secs(5)) else { return false };
    let _ = s.set_read_timeout(Some(limit));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = [0u8; 10];
    if s.write_all(&[5, 1, 0]).is_err() || s.read_exact(&mut buf[..2]).is_err() || buf[..2] != [5, 0] {
        return false;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.len() > 255 {
        return false;
    }
    // IPv6 literals (Yggdrasil 200::/7) go as ATYP 4; names (.onion / .b32.i2p) as ATYP 3.
    let mut req = match host.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => {
            let mut r = vec![5, 1, 0, 4];
            r.extend_from_slice(&ip.octets());
            r
        }
        Err(_) => {
            let mut r = vec![5, 1, 0, 3, host.len() as u8];
            r.extend_from_slice(host.as_bytes());
            r
        }
    };
    req.extend_from_slice(&port.to_be_bytes());
    // Reply: VER REP RSV ATYP + bound address (4, 16 or 1+n bytes) + port.
    if s.write_all(&req).is_err() || s.read_exact(&mut buf[..4]).is_err() || buf[1] != 0 {
        return false;
    }
    let rest = match buf[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut l = [0u8; 1];
            if s.read_exact(&mut l).is_err() {
                return false;
            }
            l[0] as usize + 2
        }
        _ => return false,
    };
    let mut tail = vec![0u8; rest];
    s.read_exact(&mut tail).is_ok()
}
