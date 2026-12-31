//! Managed I2P and Yggdrasil (v0.9.5): the release packages also ship
//!   * i2pd 3.0.0 (`i2p/i2pd[.exe]` + `i2p/certificates/`), the C++ I2P router, and
//!   * yggstack 1.0.6 (`yggdrasil/yggstack[-<arch>][.exe]`), userspace Yggdrasil: no TUN
//!     device, no admin rights, it only opens a local SOCKS5 port (and, on a host, forwards
//!     the node port into the Yggdrasil mesh with `-remote-tcp`).
//!
//! `quickstart` starts both next to Tor and stops them when it exits:
//!   * Windows: every child goes into a Job object with KILL_ON_JOB_CLOSE, so closing the
//!     window (or a crash) kills them,
//!   * Linux: PR_SET_PDEATHSIG(SIGKILL) on each child,
//!   * macOS and Linux: a Ctrl-C / SIGTERM / SIGHUP handler, and normal exit, kill them.
//!
//! Nothing here changes what goes over which tier; it only provides the SOCKS ports that
//! `--i2p-socks` / `--yggdrasil-socks` already accept.

use crate::managed_tor::{exe_dir, free_port, socks_listening};
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Latens's own SOCKS ports for the bundled routers, so a second Latens process (e.g. the
/// wallet on the host's computer) reuses them instead of starting a second router.
pub const MANAGED_I2P_PORT: u16 = 4457;
pub const MANAGED_YGG_PORT: u16 = 9056;
/// Name of the host's I2P server-tunnel key file (in the i2pd data dir and host-secrets/).
pub const I2P_HOST_KEYS: &str = "latens-node.dat";

/// Public Yggdrasil peers (from github.com/yggdrasil-network/public-peers), several regions.
/// `network/yggdrasil-peers.txt` (one URI per line) overrides this list.
pub const YGG_PUBLIC_PEERS: &[&str] = &[
    "tls://ygg-kcmo.incognet.io:8884",
    "quic://ygg-kcmo.incognet.io:8885",
    "tls://mn.us.ygg.triplebit.org:993",
    "quic://mo.us.ygg.triplebit.org:443",
    "tls://ygg.mkg20001.io:443",
    "tls://ygg1.mk16.de:1338?key=0000000087ee9949eeab56bd430ee8f324cad55abf3993ed9b9be63ce693e18a",
    "tls://yggdrasil.neilalexander.dev:64648?key=ecbbcb3298e7d3b4196103333c3e839cfe47a6ca47602b94a6d596683f6bb358",
    "tls://n.ygg.yt:443",
];

// ---------------------------------------------------------------------------------------
// child process lifetime
// ---------------------------------------------------------------------------------------

static KIDS: Mutex<Vec<Child>> = Mutex::new(Vec::new());

/// Kills every router we started. Safe to call more than once.
pub fn kill_all() {
    if let Ok(mut v) = KIDS.lock() {
        for c in v.iter_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        v.clear();
    }
}

/// Ctrl-C, closing the terminal (SIGHUP) and SIGTERM stop the routers too (Unix: self-pipe;
/// the signal handler only writes one byte, a thread does the rest). On Windows the Job
/// object already kills them however Latens ends.
pub fn install_exit_handler() {
    #[cfg(unix)]
    {
        use std::sync::atomic::{AtomicI32, Ordering};
        static WFD: AtomicI32 = AtomicI32::new(-1);
        extern "C" fn on_signal(_: libc::c_int) {
            let fd = WFD.load(Ordering::Relaxed);
            if fd >= 0 {
                let b = 1u8;
                unsafe {
                    libc::write(fd, &b as *const u8 as *const libc::c_void, 1);
                }
            }
        }
        if WFD.load(Ordering::SeqCst) >= 0 {
            return;
        }
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return;
        }
        WFD.store(fds[1], Ordering::SeqCst);
        let rfd = fds[0];
        std::thread::spawn(move || {
            let mut b = 0u8;
            let n = unsafe { libc::read(rfd, &mut b as *mut u8 as *mut libc::c_void, 1) };
            if n == 1 {
                kill_all();
                std::process::exit(130);
            }
        });
        let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        unsafe {
            libc::signal(libc::SIGINT, h);
            libc::signal(libc::SIGTERM, h);
            libc::signal(libc::SIGHUP, h);
        }
    }
}

/// Child processes: no console window, own process group (so a terminal Ctrl-C reaches us
/// first and we stop them cleanly), and die with us.
fn prepare(cmd: &mut Command) {
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        unsafe {
            // Runs in the child between fork and exec; prctl is async-signal-safe.
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
}

#[cfg(windows)]
fn job_assign(c: &Child) {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;
    use windows_sys::Win32::System::JobObjects::*;
    static JOB: OnceLock<usize> = OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if h.is_null() {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        h as usize
    });
    if job != 0 {
        unsafe {
            AssignProcessToJobObject(job as _, c.as_raw_handle() as _);
        }
    }
}

/// Runs an Latens child (the node or a wallet action) to completion; it dies with us too
/// (Linux PDEATHSIG, Windows Job object). It stays in our process group, so Ctrl-C reaches it.
pub fn run_tied(cmd: &mut Command) -> io::Result<std::process::ExitStatus> {
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let mut c = cmd.spawn()?;
    #[cfg(windows)]
    job_assign(&c);
    c.wait()
}

/// Like `run_tied`, but captures stdout and stderr instead of printing them (the wallet app
/// in `ui.rs` reads them). Call it from a thread that stays alive until the child ends.
pub fn run_tied_output(cmd: &mut Command) -> io::Result<std::process::Output> {
    run_tied_output_stdin(cmd, None)
}

/// Same, and optionally writes one line (the wallet passphrase) to the child's standard input.
/// The passphrase never goes on the command line or into an environment variable; the child is only
/// told to expect it with the flag `LATENS_PASSPHRASE_STDIN=1`.
pub fn run_tied_output_stdin(cmd: &mut Command, stdin_line: Option<&str>) -> io::Result<std::process::Output> {
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_line.is_some() {
        cmd.env("LATENS_PASSPHRASE_STDIN", "1").stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut c = cmd.spawn()?;
    #[cfg(windows)]
    job_assign(&c);
    if let Some(line) = stdin_line {
        if let Some(mut si) = c.stdin.take() {
            use std::io::Write;
            let _ = si.write_all(line.as_bytes());
            let _ = si.write_all(b"\n");
        }
    }
    c.wait_with_output()
}

/// Spawns on the calling thread (keep it the main thread: Linux PDEATHSIG fires when the
/// spawning *thread* exits) and remembers the child so `kill_all` can stop it.
fn spawn(cmd: &mut Command, what: &str) -> io::Result<u32> {
    prepare(cmd);
    let c = cmd.spawn().map_err(|e| io::Error::new(e.kind(), format!("starting {what}: {e}")))?;
    #[cfg(windows)]
    job_assign(&c);
    let id = c.id();
    KIDS.lock().map_err(|_| io::Error::other("lock"))?.push(c);
    Ok(id)
}

fn child_alive(id: u32) -> bool {
    let Ok(mut v) = KIDS.lock() else { return true };
    v.iter_mut().find(|c| c.id() == id).map(|c| matches!(c.try_wait(), Ok(None))).unwrap_or(false)
}

fn wait_listening(addr: SocketAddr, id: u32, limit: Duration, what: &str) -> io::Result<()> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if socks_listening(addr) {
            return Ok(());
        }
        if !child_alive(id) {
            return Err(io::Error::other(format!("{what} exited right after starting")));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, format!("{what} did not open its SOCKS port")))
}

fn arch_names() -> Vec<String> {
    let a = std::env::consts::ARCH;
    vec![format!("-{a}"), String::new()]
}

/// `<exe dir>/i2p/i2pd[.exe]`.
pub fn bundled_i2pd() -> Option<PathBuf> {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let d = exe_dir().join("i2p");
    arch_names().into_iter().map(|a| d.join(format!("i2pd{a}{ext}"))).find(|p| p.is_file())
}

/// `<exe dir>/yggdrasil/yggstack-<arch>` (macOS ships both CPU types) or `yggstack[.exe]`.
pub fn bundled_yggstack() -> Option<PathBuf> {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let d = exe_dir().join("yggdrasil");
    arch_names().into_iter().map(|a| d.join(format!("yggstack{a}{ext}"))).find(|p| p.is_file())
}

/// In a router's data dir: the SOCKS port it was last started with.
const PORT_FILE: &str = "socks-port";

/// The router of this same data dir, if it is running (the same Latens folder opened twice).
pub fn running_here(data_dir: &Path) -> Option<SocketAddr> {
    running(std::fs::read_to_string(data_dir.join(PORT_FILE)).ok()?.trim().parse().ok()?)
}

/// An already-running Latens-managed router (e.g. the host's, on the host's computer).
pub fn running(port: u16) -> Option<SocketAddr> {
    let a = SocketAddr::from(([127, 0, 0, 1], port));
    socks_listening(a).then_some(a)
}

// ---------------------------------------------------------------------------------------
// I2P (i2pd)
// ---------------------------------------------------------------------------------------

/// i2pd command line: SOCKS on loopback only; web console, HTTP proxy, SAM, BOB, I2CP,
/// I2PControl, UPnP and the address book (hosts.txt subscriptions) are all off. `.b32.i2p`
/// addresses still resolve without the address book. Transit tunnels are off (--notransit),
/// so the router only carries Latens traffic, never other I2P users' traffic.
pub fn i2pd_args(data: &Path, socks_port: u16, certs: Option<&Path>, reseed_file: Option<&Path>) -> Vec<String> {
    let p = |x: &Path| x.to_string_lossy().into_owned();
    let mut a = vec![
        format!("--datadir={}", p(data)),
        format!("--conf={}", p(&data.join("i2pd.conf"))),
        format!("--tunconf={}", p(&data.join("tunnels.conf"))),
        format!("--tunnelsdir={}", p(&data.join("tunnels.d"))),
        "--log=file".into(),
        format!("--logfile={}", p(&data.join("i2pd.log"))),
        "--loglevel=warn".into(),
        "--ipv6".into(),
        "--bandwidth=L".into(),
        "--notransit".into(),
        "--http.enabled=false".into(),
        "--httpproxy.enabled=false".into(),
        "--socksproxy.enabled=true".into(),
        "--socksproxy.address=127.0.0.1".into(),
        format!("--socksproxy.port={socks_port}"),
        "--sam.enabled=false".into(),
        "--bob.enabled=false".into(),
        "--i2cp.enabled=false".into(),
        "--i2pcontrol.enabled=false".into(),
        "--upnp.enabled=false".into(),
        "--addressbook.enabled=false".into(),
        "--reseed.verify=true".into(),
    ];
    if let Some(c) = certs {
        a.push(format!("--certsdir={}", p(c)));
    }
    if let Some(f) = reseed_file {
        a.push(format!("--reseed.file={}", p(f)));
    }
    a
}

/// tunnels.conf: for a host, one server tunnel from its I2P destination to the node port.
pub fn i2p_tunnels_conf(server_target: Option<SocketAddr>) -> String {
    let mut s = String::from("# written by latens quickstart; regenerated on every start\n");
    if let Some(t) = server_target {
        s += &format!(
            "[latens-node]\ntype = server\nhost = {}\nport = {}\nkeys = {I2P_HOST_KEYS}\ninbound.length = 3\noutbound.length = 3\n",
            t.ip(),
            t.port()
        );
    }
    s
}

/// RFC 4648 base32, lowercase, no padding (the I2P b32 alphabet).
pub fn base32_lower(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// `<52 chars>.b32.i2p` of an i2pd private-key file: base32(sha256(destination)), where the
/// destination is 256 B encryption key + 128 B signing key + certificate (type, u16 length,
/// payload). The private keys after it are never read out.
pub fn b32_from_keys(keys: &[u8]) -> Option<String> {
    use sha2::{Digest, Sha256};
    let cl = u16::from_be_bytes([*keys.get(385)?, *keys.get(386)?]) as usize;
    let n = 387 + cl;
    if keys.len() < n {
        return None;
    }
    Some(format!("{}.b32.i2p", base32_lower(&Sha256::digest(&keys[..n]))))
}

pub struct I2pOptions {
    pub data_dir: PathBuf,
    /// Host: forward the node's I2P destination to this loopback address.
    pub server_target: Option<SocketAddr>,
    /// Host: keep the destination keys here (so the .b32.i2p address never changes).
    pub keys_file: Option<PathBuf>,
    pub reseed_file: Option<PathBuf>,
}

pub struct Started {
    pub socks: SocketAddr,
    /// Host only: `<addr>:9735` on this network.
    pub address: Option<String>,
}

/// Starts the bundled i2pd. Returns once the SOCKS port is open; tunnels to other I2P
/// destinations are built in the background (a first start can take a few minutes).
pub fn start_i2p(bin: &Path, o: &I2pOptions) -> io::Result<Started> {
    std::fs::create_dir_all(o.data_dir.join("tunnels.d"))?;
    // A wallet takes any free port: with a fixed one, two wallets started at the same moment both saw it free and
    // the second one ended up on the first one's router. The number is kept for a second start of the same folder.
    let port = if o.server_target.is_some() { free_port(MANAGED_I2P_PORT) } else { free_port(0) };
    let conf = o.data_dir.join("i2pd.conf");
    if !conf.exists() {
        std::fs::write(&conf, "# options are passed on the command line by latens quickstart\n")?;
    }
    std::fs::write(o.data_dir.join("tunnels.conf"), i2p_tunnels_conf(o.server_target))?;
    let local_keys = o.data_dir.join(I2P_HOST_KEYS);
    if let Some(k) = &o.keys_file {
        if k.is_file() {
            std::fs::copy(k, &local_keys)?;
        }
    }
    let certs = bin.parent().map(|d| d.join("certificates")).filter(|c| c.is_dir());
    let mut cmd = Command::new(bin);
    cmd.args(i2pd_args(&o.data_dir, port, certs.as_deref(), o.reseed_file.as_deref()));
    cmd.current_dir(&o.data_dir);
    let id = spawn(&mut cmd, "i2pd")?;
    let socks = SocketAddr::from(([127, 0, 0, 1], port));
    wait_listening(socks, id, Duration::from_secs(30), "i2pd")?;
    let _ = std::fs::write(o.data_dir.join(PORT_FILE), port.to_string());
    let mut address = None;
    if o.server_target.is_some() {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(30) {
            if let Ok(b) = std::fs::read(&local_keys) {
                if let Some(a) = b32_from_keys(&b) {
                    if let Some(k) = &o.keys_file {
                        if !k.is_file() {
                            std::fs::write(k, &b)?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let _ = std::fs::set_permissions(k, std::fs::Permissions::from_mode(0o600));
                            }
                        }
                    }
                    address = Some(format!("{a}:9735"));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        if address.is_none() {
            return Err(io::Error::other("i2pd did not create the node's I2P address"));
        }
    }
    Ok(Started { socks, address })
}

// ---------------------------------------------------------------------------------------
// Yggdrasil (yggstack)
// ---------------------------------------------------------------------------------------

/// Makes a generated yggstack config safe for us: outbound-only to public peers, no admin
/// socket, no multicast (LAN discovery), no listener, private node info.
pub fn ygg_patch(conf: &mut serde_json::Value, peers: &[String]) {
    use serde_json::json;
    if let Some(m) = conf.as_object_mut() {
        m.insert("Peers".into(), json!(peers));
        m.insert("Listen".into(), json!([]));
        m.insert("AdminListen".into(), json!("none"));
        m.insert("MulticastInterfaces".into(), json!([]));
        m.insert("NodeInfoPrivacy".into(), json!(true));
        m.insert("NodeInfo".into(), json!({}));
        m.insert("IfName".into(), json!("none"));
    }
}

fn ygg_cmd(bin: &Path) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut c = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c
}

/// Creates `path` (a new Yggdrasil identity) if it doesn't exist; always re-applies the
/// peers and safety settings.
pub fn ygg_config(bin: &Path, path: &Path, peers: &[String]) -> io::Result<()> {
    let mut v: serde_json::Value = match std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()) {
        Some(v) => v,
        None => {
            let out = ygg_cmd(bin).args(["-genconf", "-json"]).stderr(Stdio::null()).output()?;
            serde_json::from_slice(&out.stdout).map_err(|e| io::Error::other(format!("yggstack -genconf: {e}")))?
        }
    };
    ygg_patch(&mut v, peers);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(&v).map_err(io::Error::other)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn ygg_address(bin: &Path, conf: &Path) -> io::Result<Ipv6Addr> {
    let out = ygg_cmd(bin).arg("-useconffile").arg(conf).arg("-address").stderr(Stdio::null()).output()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().map_err(|_| io::Error::other("yggstack -address failed"))
}

pub struct YggOptions {
    pub data_dir: PathBuf,
    /// The identity (private key); a host keeps it in host-secrets/ for a stable address.
    pub config: PathBuf,
    pub peers: Vec<String>,
    /// Host: expose this loopback address as port 9735 on our Yggdrasil address.
    pub server_target: Option<SocketAddr>,
}

pub fn start_ygg(bin: &Path, o: &YggOptions) -> io::Result<Started> {
    std::fs::create_dir_all(&o.data_dir)?;
    ygg_config(bin, &o.config, &o.peers)?;
    let addr = ygg_address(bin, &o.config)?;
    let port = free_port(MANAGED_YGG_PORT);
    let socks = SocketAddr::from(([127, 0, 0, 1], port));
    let mut cmd = Command::new(bin);
    cmd.arg("-useconffile").arg(&o.config).args(["-socks", &socks.to_string()]);
    if let Some(t) = o.server_target {
        cmd.args(["-remote-tcp", &format!("9735:{t}")]);
    }
    cmd.arg("-logto").arg(o.data_dir.join("yggstack.log"));
    cmd.current_dir(&o.data_dir);
    let id = spawn(&mut cmd, "yggstack")?;
    wait_listening(socks, id, Duration::from_secs(20), "yggstack")?;
    Ok(Started { socks, address: o.server_target.map(|_| format!("[{addr}]:9735")) })
}

/// One peer URI per line; `#` comments and blank lines ignored.
pub fn read_lines(p: &Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

pub fn ygg_peers(network_dir: &Path) -> Vec<String> {
    let custom = read_lines(&network_dir.join("yggdrasil-peers.txt"));
    if custom.is_empty() {
        YGG_PUBLIC_PEERS.iter().map(|s| s.to_string()).collect()
    } else {
        custom
    }
}
