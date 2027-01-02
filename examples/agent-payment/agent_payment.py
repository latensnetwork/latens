#!/usr/bin/env python3
"""
agent_payment.py - lets an AI agent (or you) pay with Latens by wrapping the real `latens` CLI.

It uses the real flags of the Latens program (the wallet file is passed with --key):
    latens wallet --key FILE --genesis FILE --transports tor --tor-socks ADDR --peer P ... --to ADDR --amount X --fee F --invoice ID send
The action word is always last, and a payment ID is always passed in its hexadecimal form (the same ID to the wallet).
Sending needs Latens v0.9.12 or newer.

Commands
    address                          print this wallet's address (no network needed)
    balance                          sync and print the balance (the first run downloads the chain: ~5 min over Tor)
    send --to ADDR --amount X --ref ID [--wait-mined SECS]
                                     pay. --ref is required and is the idempotency key: a ref is never paid twice
    send --pay INVOICE               pay an invoice from another agent (address, amount and ref come from it)
    invoice --amount X [--label L]   make an invoice for THIS wallet (fresh random id, recorded in <wallet>.invoices)
    received [--invoice ID]          payments this wallet received. With --invoice (an id this wallet issued):
                                     "paid" = the invoiced amount arrived, "paid_final" = it is final (64+ blocks).
                                     Deliver only when paid_final is true.
    clear-ref ID                    HUMAN ONLY (needs a terminal): allow a ref to be used again after you checked
                                     that its payment did not go through (it still counts toward the daily limit)
    check                            show the limits, the payee list and what is missing before payments can work (no network)

Safety
  * Limits and approved payees come from agent_payment.conf (JSON, next to this script), which the agent must not be
    able to edit:
        {"max_amount": "1", "daily_limit": "50", "payees": ["<128 hex address>", ...]}
    Defaults: 1 LTNS per payment, 50 LTNS (amount + fee) per rolling 24 hours, and NO payees: nothing can be paid until
    the owner lists payees or writes "allow_any_payee": true.
    --max-amount / --daily-limit / --config on the command line can only make the rules stricter, never looser.
  * Every send is written to the ledger (agent_payments.jsonl, next to the wallet) as "started" BEFORE the CLI runs,
    so a crash, kill or timeout can never let the same ref pay twice or slip past the daily limit.
  * Every attempt that may have spent coins counts at its own time. Nothing removes it from the daily total except 24 h
    passing. A ledger line that cannot be read, or a clock that was set back, stops payments until a person looks.
  * If the CLI wrote a payment record, the send is treated as possibly sent even when its output looks like a failure.
  * No private key, passphrase or payment secret is ever logged. The CLI's `.sent` file holds a secret per payment;
    only its first field (the public tx id) is ever read. The passphrase is removed from the environment before the
    CLI runs and given to it on standard input only.
  * One run at a time per wallet, and one ledger check at a time for all wallets in a folder (file locks).

This script limits mistakes; it is NOT a sandbox. An agent that can run shell commands or read files can read the
wallet key and spend without it. Give the agent only this script, a small wallet, and a short list of payees.

Exit codes: 0 submitted/ok | 2 queued offline (NOT sent yet) | 3 outcome unknown (do NOT pay again) | 1 failed | 4 refused
"""
import argparse, contextlib, fcntl, getpass, hashlib, json, logging, math, os, re, signal, socket, subprocess, sys, time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
# All of these are used with fullmatch only ("$" would also accept a trailing newline).
ADDR_RE = re.compile(r"[0-9a-fA-F]{128}|ltnsq[1-9A-HJ-NP-Za-km-z]{1600,1800}")   # short, or v0.10 long (quantum-safe)
LONG_ADDR_RE = re.compile(r"ltnsq[1-9A-HJ-NP-Za-km-z]{100,}")
AMOUNT_RE = re.compile(r"[0-9]{1,12}(\.[0-9]{1,9})?")
REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,15}")
SOCKS_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9a-fA-F:]{2,39}\]):[0-9]{1,5}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
LONG_HEX_RE = re.compile(r"[0-9a-fA-F]{64,}")
PEER_RES = (re.compile(r"[a-z2-7]{56}\.onion(:[0-9]{1,5})?"),
            re.compile(r"[a-z2-7]{52,60}\.b32\.i2p(:[0-9]{1,5})?"),
            re.compile(r"\[[0-9a-fA-F:]{2,39}\](:[0-9]{1,5})?"))
ENC_PREFIX = "latens-wallet-enc1:"
CHECKED_PREFIX = "ltnsm"                # address with typo protection (src/wallet.rs, Address::to_checked)
REQUEST_PREFIX = "latens:"              # payment request / invoice format of the CLI (receipt.rs)
TOR_PORTS = (9055, 9050, 9150)          # Latens' own bundled Tor, system Tor, Tor Browser
# Every word the Latens program gives a meaning to. None of them is accepted as a payment ID, in any spelling.
RESERVED_WORDS = frozenset("""
    balance send claim received receipt verify-receipt move-all
    demo dev-init keygen wallet-encrypt export-snapshot wallet-new wallet-restore voucher address node wallet update
    check download version update-keys supply invoice view-key watch quickstart genesis-check ask validator help swap
""".split())
MIN_SEND_VERSION = (0, 9, 12)           # older programs lack the stricter checks on payment IDs
DEFAULT_LIMITS = {"max_amount": Decimal("1"), "daily_limit": Decimal("50")}
MAX_FEE = Decimal("0.1")                # per payment; the default is 0.01 and the network minimum 0.001
DAY = 86400
CLOCK_SLACK = 300                       # seconds the clock may be behind the newest ledger record
# Ledger statuses that say for certain that nothing was spent. Any other status counts as spent.
NOT_SPENT = ("failed",)


log = logging.getLogger("agent_payment")


class CliTimeout(Exception):
    def __init__(self, out: str, err: str):
        self.out, self.err = out, err


class LedgerError(Exception):
    """The payment records cannot be trusted as they are: no payment until a person has looked."""


@dataclass
class Result:
    status: str          # ok | submitted | queued_offline | timeout_unknown | sent_unconfirmed | failed | bad_input
    detail: str = ""
    tx_id: Optional[str] = None      # public transaction id (safe to log)
    balance: Optional[str] = None
    pending_sends: Optional[int] = None
    online: Optional[bool] = None    # False = balance came from the cached chain (may be stale)
    left_outbox: Optional[bool] = None   # with --wait-mined: True once no send is pending (mined, or dropped as invalid)
    notes: List[str] = field(default_factory=list)
    invoice: Optional[str] = None    # `invoice`: the payment request to give the payer (latens:ADDRESS?amount=..&id=..)
    payments: Optional[list] = None  # `received`: payments this wallet received (optionally for one invoice id)
    total: Optional[str] = None      # `received`: sum of those payments, LTNS
    paid: Optional[bool] = None      # `received --invoice ID --amount X`: True once at least X arrived for that id
    final: Optional[bool] = None     # `received --invoice`: same as paid_final when paid, else None
    paid_final: Optional[bool] = None  # `received --invoice`: at least the invoiced amount is in FINAL payments
    invoice_id: Optional[str] = None # `invoice`: the fresh random id of the new invoice
    limits: Optional[dict] = None    # `check`: the limits and the number of approved payees in force


@dataclass
class Cfg:
    bin: Path
    key: Path
    genesis: Path
    peers_file: Path
    transports: str
    tor_socks: Optional[str]
    passphrase: Optional[str]
    fee: str
    lock_fds: tuple = ()             # the wallet lock; the CLI holds it too, so it stays locked while the CLI runs


@dataclass
class Rules:
    """What the owner allows. Built from agent_payment.conf next to this script."""
    max_amount: Decimal
    daily_limit: Decimal
    payees: frozenset
    allow_any_payee: bool = False
    allow_old_wallet_program: bool = False


@dataclass
class Attempt:
    """One try at a payment, as read from the ledger."""
    ref: str
    to: str
    amount: Decimal
    fee: Decimal
    ts: float
    status: str
    id: Optional[str] = None
    tx_id: Optional[str] = None
    cleared: bool = False

    @property
    def may_have_spent(self) -> bool:
        return self.status not in NOT_SPENT

    @property
    def blocks_ref(self) -> bool:
        return self.may_have_spent and not self.cleared


def redact(text: str) -> str:
    """Hide anything shaped like a key, address or proof (64+ hex characters, or a long address)."""
    return LONG_HEX_RE.sub("<hex-redacted>", LONG_ADDR_RE.sub("<address-redacted>", text or ""))


def norm_addr(a: str) -> str:
    """Hex addresses compare in lowercase; long addresses are case-sensitive and stay as they are."""
    return a if a.startswith("ltnsq") else a.lower()


def clean_lines(text: str, limit: int = 12) -> List[str]:
    return [redact(l.strip()) for l in (text or "").splitlines() if l.strip()][-limit:]


def private_file(path: Path) -> None:
    """Create the file with owner-only permissions if it does not exist yet (no window with default permissions)."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    os.chmod(path, 0o600)


def finite_decimal(s: str) -> Optional[Decimal]:
    try:
        d = Decimal(str(s))
    except (InvalidOperation, ValueError):
        return None
    return d if d.is_finite() else None


def valid_ref(s: Optional[str]) -> bool:
    """A payment ID / ref / invoice id this script accepts. The one check used at every entry point."""
    return bool(isinstance(s, str) and REF_RE.fullmatch(s) and re.sub(r"[._]", "-", s.lower()) not in RESERVED_WORDS)


def id_arg(ref: str) -> str:
    """The payment ID as the wallet stores it (16 bytes), in hexadecimal: the same ID, but never readable as a word."""
    if not valid_ref(ref):
        raise ValueError("bad payment ID")
    return ref.encode("ascii").ljust(16, b"\0").hex()


# ----------------------------------------------------------------------------- limits
def load_rules(conf: Path) -> Rules:
    """Reads the owner's file. A missing file or key means the default; a wrong value is an error, never a guess."""
    data = json.loads(conf.read_text(encoding="utf-8")) if conf.exists() else {}
    if not isinstance(data, dict):
        raise ValueError(f"{conf.name} must be a JSON object")
    vals = {}
    for k, default in DEFAULT_LIMITS.items():
        v = finite_decimal(data[k]) if k in data else default
        if v is None or v < 0:
            raise ValueError(f"bad {k} in {conf.name}")
        vals[k] = v
    payees = data.get("payees", [])
    if not isinstance(payees, list) or not all(isinstance(p, str) and plain_address(p) for p in payees):
        raise ValueError(f"payees in {conf.name} must be a list of Latens mainnet addresses")
    for k in ("allow_any_payee", "allow_old_wallet_program"):
        if not isinstance(data.get(k, False), bool):
            raise ValueError(f"{k} in {conf.name} must be true or false (without quotes)")
        vals[k] = data.get(k, False)
    return Rules(payees=frozenset(plain_address(p) for p in payees), **vals)


def stricter(owner: Rules, extra: Rules) -> Rules:
    """Both sets of rules at once: a file named on the command line can only take permissions away."""
    any_payee = owner.allow_any_payee and extra.allow_any_payee
    payees = (extra.payees if owner.allow_any_payee else owner.payees if extra.allow_any_payee
              else owner.payees & extra.payees)
    return Rules(min(owner.max_amount, extra.max_amount), min(owner.daily_limit, extra.daily_limit),
                 frozenset() if any_payee else payees, any_payee,
                 owner.allow_old_wallet_program and extra.allow_old_wallet_program)


NO_PAYEES = ("no approved payees yet: the owner must list them in agent_payment.conf, for example "
             '"payees": ["<128 hex address>"] (or write "allow_any_payee": true to allow every address)')


# ----------------------------------------------------------------------------- running the CLI
def find_tor_socks() -> Optional[str]:
    for port in TOR_PORTS:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return f"127.0.0.1:{port}"
        except OSError:
            continue
    return None


def read_peers(path: Path) -> List[str]:
    """Only well-formed .onion / .b32.i2p / [yggdrasil] addresses; anything else (e.g. a line starting with '-')
    is ignored so peers.txt can never inject a CLI flag."""
    if not path.exists():
        return []
    out = []
    for l in path.read_text().splitlines():
        l = l.strip()
        if l and not l.startswith("#") and any(r.fullmatch(l) for r in PEER_RES):
            out.append(l)
    return out


def child_env(cfg: Cfg) -> Dict[str, str]:
    env = os.environ.copy()
    for k in ("LATENS_AGENT_PASSPHRASE", "LATENS_API_TOKEN", "LATENS_PASSPHRASE_STDIN"):
        env.pop(k, None)                               # never inherited by the CLI
    if cfg.passphrase is not None:
        env["LATENS_PASSPHRASE_STDIN"] = "1"           # a flag, not a secret: the CLI reads ONE line from stdin
    return env


def program_version(cfg: Cfg) -> tuple:
    """(is it new enough to send, what it said). A program that does not answer `version` is treated as too old."""
    env = child_env(cfg)
    env.pop("LATENS_PASSPHRASE_STDIN", None)
    try:
        cp = subprocess.run([str(cfg.bin), "version"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            errors="replace", timeout=30, env=env, cwd=str(cfg.bin.parent))
    except (subprocess.TimeoutExpired, OSError):
        return False, "unknown"
    first = (cp.stdout.splitlines() or [""])[0].strip()
    m = re.fullmatch(r"latens ([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(\S{0,20})", first)
    if cp.returncode != 0 or not m:
        return False, "older than 0.9.12, or unknown"
    v = tuple(int(x) for x in m.groups()[:3])
    return v > MIN_SEND_VERSION or (v == MIN_SEND_VERSION and not m.group(4)), first[len("latens "):]


OLD_PROGRAM = ("sending needs the Latens program v0.9.12 or newer, which has stricter checks on payment IDs (this one: {}). "
               "Get the new wallet from the official Latens release page and replace the `latens` file. The owner can "
               'allow an older one with "allow_old_wallet_program": true in agent_payment.conf (not recommended)')


def run_latens(cfg: Cfg, action: str, options: List[str], timeout: int) -> subprocess.CompletedProcess:
    """Runs `latens wallet ... ACTION` with a hard timeout. On timeout the whole process group is killed.
    `action` is a fixed word from this file and always the last argument; options that carry a value from outside must
    already be checked (address, amount, fee) or encoded (id_arg)."""
    if action not in ("balance", "send", "received"):
        raise ValueError("unknown action")
    cmd = [str(cfg.bin), "wallet"] + [o for o in options if o == "--json"]
    cmd += ["--key", str(cfg.key), "--genesis", str(cfg.genesis), "--transports", cfg.transports]
    if cfg.tor_socks and "tor" in cfg.transports:
        cmd += ["--tor-socks", cfg.tor_socks]
    tor_only = cfg.transports.strip() == "tor"
    for p in read_peers(cfg.peers_file):
        if not tor_only or ".onion" in p:          # a Tor-only wallet cannot reach I2P addresses
            cmd += ["--peer", p]
    cmd += [o for o in options if o != "--json"] + [action]
    stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
    log.info("running: latens wallet %s", action)          # no address/amount in the log (privacy)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin_data else subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=child_env(cfg), cwd=str(cfg.bin.parent),
                            start_new_session=True, pass_fds=cfg.lock_fds)
    try:
        out, err = proc.communicate(input=stdin_data, timeout=timeout)
    except subprocess.TimeoutExpired:
        out, err = "", ""
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                break
            try:
                out, err = proc.communicate(timeout=5)
                break
            except subprocess.TimeoutExpired:
                continue
        raise CliTimeout(out or "", err or "")
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


# ----------------------------------------------------------------------------- reading results
def parse_status(stdout: str) -> dict:
    d = {}
    m = re.search(r"\[wallet\] (online|OFFLINE)[^|]*\|\s*height\s+\d+\s*\|\s*balance\s+([0-9][0-9.,]*)\s+LTNS", stdout)
    if m:
        d["online"] = m.group(1) == "online"
        d["balance"] = m.group(2)
    m = re.search(r"pending sends\s+(\d+)", stdout)
    if m:
        d["pending_sends"] = int(m.group(1))
    return d


def sent_lines(cfg: Cfg) -> int:
    p = cfg.key.with_suffix(".sent")
    return len([l for l in p.read_text().splitlines() if l.strip()]) if p.exists() else 0


def last_sent_tx_id(cfg: Cfg, since: int) -> Optional[str]:
    """Reads ONLY the first field (public tx id) of the newest record. The rest of the line is secret."""
    p = cfg.key.with_suffix(".sent")
    if not p.exists():
        return None
    lines = [l for l in p.read_text().splitlines() if l.strip()]
    if len(lines) <= since:
        return None
    tx = lines[-1].split()[0].lower()
    return tx if HEX64_RE.fullmatch(tx) else None


# ----------------------------------------------------------------------------- ledger (idempotency + daily limit)
def ledger_path(cfg: Cfg) -> Path:
    return cfg.key.with_name("agent_payments.jsonl")


@contextlib.contextmanager
def ledger_lock(cfg: Cfg):
    """Held while the ledger is read or written. All wallets in a folder share one ledger, so they share this lock."""
    p = ledger_path(cfg).with_name(ledger_path(cfg).name + ".lock")
    private_file(p)
    with open(p, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def record_epoch(rec: dict) -> Optional[float]:
    ts = rec.get("ts")
    if ts is not None:
        return float(ts) if type(ts) in (int, float) and math.isfinite(ts) and ts >= 0 else None
    try:                                                   # records written before "ts" existed
        return datetime.strptime(rec.get("time", ""), "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (ValueError, OverflowError, TypeError):
        return None


def parse_record(line: bytes) -> Optional[dict]:
    """One ledger line, or None if anything in it that the limits depend on is missing or odd."""
    try:
        rec = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(rec, dict) or not all(isinstance(rec.get(k), str) and rec[k] for k in ("ref", "status")):
        return None
    amount, fee = str(rec.get("amount")), str(rec.get("fee", "0.01"))
    t = record_epoch(rec)
    if t is None or not AMOUNT_RE.fullmatch(amount) or not AMOUNT_RE.fullmatch(fee):
        return None
    return {**rec, "amount": Decimal(amount), "fee": Decimal(fee), "ts": t}


class Ledger:
    """Every attempt ever recorded. The file is only ever added to. Raises LedgerError rather than skip a line."""

    def __init__(self, cfg: Cfg):
        self.attempts: List[Attempt] = []
        self.newest = 0.0                                  # newest time in the file
        p = ledger_path(cfg)
        try:
            data = p.read_bytes() if p.exists() else b""
        except OSError as e:
            raise LedgerError(f"cannot read {p.name}: {e.strerror}")
        for n, line in enumerate(data.split(b"\n"), 1):
            if not line.strip():
                continue
            rec = parse_record(line)
            if rec is None:
                raise LedgerError(f"line {n} of {p.name} is damaged, so the amount already spent is not known. No payment "
                                  "is made until a person has checked that file (see the README)")
            self.newest = max(self.newest, rec["ts"])
            self._add(rec)

    def _add(self, rec: dict) -> None:
        ref, status, aid = rec["ref"], rec["status"], rec.get("attempt")
        if status == "cleared":                            # a person unblocked the ref; what was spent stays counted
            for a in self.attempts:
                if a.ref == ref:
                    a.cleared = True
            return
        if status != "started":                            # an outcome belongs to its own attempt
            for a in reversed(self.attempts):
                if a.ref == ref and a.id == aid and (aid is not None or a.status == "started"):
                    if a.status == "started" or status not in NOT_SPENT:
                        a.status = status
                        a.tx_id = rec.get("tx_id") or a.tx_id
                    return
        self.attempts.append(Attempt(ref, str(rec.get("to") or ""), rec["amount"], rec["fee"], rec["ts"], status, aid,
                                     rec.get("tx_id")))

    def blocking(self, ref: str) -> Optional[Attempt]:
        """The newest attempt that stops this ref from being used again, if any."""
        return next((a for a in reversed(self.attempts) if a.ref == ref and a.blocks_ref), None)

    def now(self) -> float:
        """The time to use for the ledger: never earlier than its newest record."""
        return max(time.time(), self.newest)

    def check_clock(self) -> None:
        if time.time() < self.newest - CLOCK_SLACK:
            raise LedgerError("this computer's clock is earlier than the newest payment record, so the last 24 hours cannot "
                              "be worked out. Set the clock right and try again (see the README)")

    def spent_last_24h(self) -> Decimal:
        """Amount + fee of every attempt that may have spent coins, each counted at its own time."""
        since = self.now() - DAY
        return sum((a.amount + a.fee for a in self.attempts if a.may_have_spent and a.ts > since), Decimal("0"))


def write_record(cfg: Cfg, ref: str, to: str, amount: str, status: str, tx_id: Optional[str] = None,
                 attempt: Optional[str] = None, ts: Optional[float] = None) -> None:
    """Adds one line. Call it with the ledger lock held."""
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ts": round(time.time() if ts is None else ts, 3), "ref": ref,
           "to": (to[:8] + "..." + to[-6:]) if to else "", "amount": amount, "fee": cfg.fee, "status": status,
           "tx_id": tx_id}
    if attempt:
        rec["attempt"] = attempt
    p = ledger_path(cfg)
    private_file(p)
    with p.open("ab+") as f:
        size = f.seek(0, os.SEEK_END)
        if size:
            f.seek(size - 1)
        gap = b"\n" if size and f.read(1) != b"\n" else b""  # never glue a record to a half-written line
        f.write(gap + json.dumps(rec).encode() + b"\n")
        f.flush()
        os.fsync(f.fileno())                          # on disk before the CLI runs / before we report


def reserve(cfg: Cfg, to: str, amount: str, ref: str, daily_limit: Decimal) -> tuple:
    """Checks the ref and the daily limit and records the attempt as "started", all under one lock, so that two payments
    can never both use the same room. Returns (attempt id, None) or (None, why not)."""
    try:
        with ledger_lock(cfg):
            led = Ledger(cfg)
            led.check_clock()
            prev = led.blocking(ref)
            if prev:
                return None, Result("bad_input", f"--ref {ref} was already used ({prev.status}, tx {prev.tx_id}). It is never "
                                    "paid twice. If you are SURE it did not go through, a person can run "
                                    f"`clear-ref {ref}` in a terminal.", tx_id=prev.tx_id)
            spent = led.spent_last_24h()
            if spent + Decimal(amount) + Decimal(cfg.fee) > daily_limit:
                return None, Result("bad_input", f"daily limit: {spent} LTNS already spent in the last 24 h; this payment "
                                    f"({amount} + fee {cfg.fee}) would go over {daily_limit}")
            attempt = os.urandom(8).hex()
            write_record(cfg, ref, to, amount, "started", attempt=attempt, ts=led.now())   # BEFORE anything can be signed
            return attempt, None
    except (LedgerError, OSError) as e:
        return None, Result("bad_input", f"payments are stopped: {e}")


def needs_passphrase(key: Path) -> bool:
    try:
        return key.read_text(errors="ignore").lstrip().startswith(ENC_PREFIX)   # same test as the CLI
    except OSError:
        return False


# ----------------------------------------------------------------------------- actions
def do_balance(cfg: Cfg, timeout: int) -> Result:
    try:
        cp = run_latens(cfg, "balance", [], timeout)
    except CliTimeout:
        return Result("timeout_unknown", f"no answer within {timeout}s (first run? the chain download is slow over Tor; "
                      "run again with --timeout 900)")
    if cp.returncode != 0:
        return Result("failed", " | ".join(clean_lines(cp.stderr or cp.stdout)))
    st = parse_status(cp.stdout)
    res = Result("ok", " | ".join(clean_lines(cp.stdout, 3)), balance=st.get("balance"),
                 pending_sends=st.get("pending_sends"), online=st.get("online"))
    if res.online is False:
        res.notes.append("offline: balance is from the cached chain and may be out of date")
    return res


def do_send(cfg: Cfg, to: str, amount: str, ref: str, timeout: int) -> Result:
    before = sent_lines(cfg)
    args = ["--to", norm_addr(to), "--amount", amount, "--fee", cfg.fee, "--invoice", id_arg(ref)]
    try:
        cp = run_latens(cfg, "send", args, timeout)
    except CliTimeout:
        tx = last_sent_tx_id(cfg, before)
        note = ("A payment record was written before the timeout, so the transaction was created and will be "
                "submitted from the outbox. " if tx else
                "No payment record was written, so it most likely did not get as far as signing. ")
        return Result("timeout_unknown", f"timed out after {timeout}s. {note}Do NOT pay again: run `balance` later "
                      "and check pending sends.", tx_id=tx)
    tx = last_sent_tx_id(cfg, before)
    text = cp.stdout
    if cp.returncode == 0 and "submitted into the Dandelion stem" in text:
        return Result("submitted", "accepted by the network, pending until it is in a block", tx_id=tx)
    if cp.returncode == 0 and "offline: tx saved to the outbox" in text:
        return Result("queued_offline", "saved to the outbox only; it is sent automatically the next time the wallet "
                      "is online (NOT sent yet). Do NOT pay again.", tx_id=tx)
    # The CLI refuses with exit code 1 or 2 and no payment record. Anything else may have created the payment.
    if sent_lines(cfg) > before or cp.returncode not in (1, 2) or "receipt record" in cp.stderr:
        return Result("sent_unconfirmed", "the CLI may have created the payment, but its answer was unexpected ("
                      + " | ".join(clean_lines(cp.stderr or cp.stdout, 3)) + "). If it did, it is submitted from the outbox. "
                      "Do NOT pay again: run `balance` later.", tx_id=tx)
    return Result("failed", " | ".join(clean_lines(cp.stderr or cp.stdout)) or f"CLI exit code {cp.returncode}")


def plain_address(s: Optional[str]) -> Optional[str]:
    """One clean form of a Latens address, or None. Long addresses ("ltnsqr...", on the testnet "ltnsq...", v0.10) stay as they are (the CLI checks
    their check characters); the short 128-character form (no typo protection) and the checked short form ("ltnsm" + the
    128 characters + 8 check characters, which must match) become the 128 characters. The same wallet's long and short
    address are two different payees here: list the one that is really used."""
    s = (s or "").strip()
    if s.startswith("ltnsq"):
        return s if ADDR_RE.fullmatch(s) else None
    s = s.lower()
    if not s.startswith(CHECKED_PREFIX):
        return s if ADDR_RE.fullmatch(s) else None
    addr, check = s[len(CHECKED_PREFIX):][:128], s[len(CHECKED_PREFIX):][128:]
    if len(addr) != 128 or not ADDR_RE.fullmatch(addr):
        return None
    return addr if check == hashlib.sha256(b"latens mainnet address v1:" + addr.encode()).hexdigest()[:8] else None


def parse_invoice(s: str) -> Optional[dict]:
    """latens:ADDRESS[?amount=X][&id=REF] -> {"to", "amount" or None, "id" or None}. Strict: anything odd -> None."""
    s = (s or "").strip()
    if not s.startswith(REQUEST_PREFIX) or not s.isascii():
        return None
    addr, _, query = s[len(REQUEST_PREFIX):].partition("?")
    addr = plain_address(addr)
    if addr is None:
        return None
    out = {"to": addr, "amount": None, "id": None}
    for kv in filter(None, query.split("&")):
        k, sep, v = kv.partition("=")
        if not sep or k not in ("amount", "id") or out[k] is not None:
            return None                               # unknown, empty or repeated field: refuse rather than guess
        if k == "amount" and v.startswith("."):
            v = "0" + v                               # some wallets write ".3" for 0.3
        if k == "amount" and not (AMOUNT_RE.fullmatch(v) and Decimal(v) > 0):
            return None
        if k == "id" and not valid_ref(v):
            return None
        out[k] = v
    return out


def invoices_path(cfg: Cfg) -> Path:
    return cfg.key.with_suffix(".invoices")


def issued_invoices(cfg: Cfg) -> Dict[str, dict]:
    """Invoices THIS wallet issued (payee side), by id. Only these can be checked with `received --invoice`."""
    p = invoices_path(cfg)
    out: Dict[str, dict] = {}
    if p.exists():
        for line in p.read_text().splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("id"):
                out.setdefault(rec["id"], rec)
    return out


def own_address(cfg: Cfg) -> Optional[str]:
    stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
    try:
        # v0.10: the long (quantum-safe, typo-checked) address, the same one `latens invoice` writes.
        cp = subprocess.run([str(cfg.bin), "address", "--key", str(cfg.key), "--long",
                             "--genesis", str(cfg.genesis)], input=stdin_data,
                            capture_output=True, text=True, timeout=30, env=child_env(cfg), cwd=str(cfg.bin.parent))
    except subprocess.TimeoutExpired:
        return None
    addr = norm_addr(cp.stdout.strip())
    return addr if cp.returncode == 0 and ADDR_RE.fullmatch(addr) else None


def do_invoice(cfg: Cfg, amount: str, label: Optional[str]) -> Result:
    """A payment request for THIS wallet (no network). The id is always fresh and random (never chosen by the payer),
    and is recorded in <wallet>.invoices so a payment can only ever count for the invoice it was made for."""
    issued = issued_invoices(cfg)
    inv_id = "inv-" + os.urandom(6).hex()              # 48 random bits; 16 characters, the CLI's maximum
    while inv_id in issued:
        inv_id = "inv-" + os.urandom(6).hex()
    stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
    try:
        cp = subprocess.run([str(cfg.bin), "invoice", "--key", str(cfg.key), "--genesis", str(cfg.genesis), "--amount", amount, "--id", inv_id],
                            input=stdin_data, capture_output=True, text=True, timeout=30, env=child_env(cfg),
                            cwd=str(cfg.bin.parent))
    except subprocess.TimeoutExpired:
        return Result("failed", "invoice timed out")
    req = cp.stdout.strip().splitlines()[-1] if cp.stdout.strip() else ""
    parsed = parse_invoice(req)
    me = own_address(cfg)
    if (cp.returncode != 0 or not parsed or parsed["id"] != inv_id or not me or parsed["to"] != me
            or parsed["amount"] is None or Decimal(parsed["amount"]) != Decimal(amount)):
        return Result("failed", " | ".join(clean_lines(cp.stderr or cp.stdout)) or "the CLI did not return a matching invoice")
    p = invoices_path(cfg)
    private_file(p)
    with p.open("a") as f:
        f.write(json.dumps({"id": inv_id, "amount": amount, "label": label, "ts": round(time.time(), 3),
                            "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return Result("ok", f"give `invoice` to the payer; then check it with: received --invoice {inv_id}",
                  invoice=req, invoice_id=inv_id)


def do_received(cfg: Cfg, inv_id: Optional[str], expect: Optional[Decimal], timeout: int) -> Result:
    """Payments received. With an invoice id (one this wallet issued): `paid` = at least the invoiced amount arrived,
    `paid_final` = at least that much is in payments that are final (64+ blocks deep). Deliver on `paid_final`."""
    inv = None
    if inv_id is not None:
        inv = issued_invoices(cfg).get(inv_id)
        if not inv:
            return Result("bad_input", f"{inv_id} is not an invoice this wallet issued (make one with `invoice`)")
        if not AMOUNT_RE.fullmatch(str(inv.get("amount"))):
            return Result("failed", f"the record of invoice {inv_id} is damaged")
        if expect is not None and expect != Decimal(inv["amount"]):
            return Result("bad_input", f"invoice {inv_id} is for {inv['amount']} LTNS, not {expect}")
        expect = Decimal(inv["amount"])
    args = ["--json"] + (["--invoice", id_arg(inv_id)] if inv_id else [])
    try:
        cp = run_latens(cfg, "received", args, timeout)
    except CliTimeout:
        return Result("timeout_unknown", f"no answer within {timeout}s; try again")
    if cp.returncode != 0:
        return Result("failed", " | ".join(clean_lines(cp.stderr or cp.stdout)))
    rows = None
    for line in reversed(cp.stdout.splitlines()):
        line = line.strip()
        if line.startswith("[") and not line.startswith("[wallet]"):
            try:
                rows = json.loads(line)
                break
            except ValueError:
                continue
    if not isinstance(rows, list):
        return Result("failed", "unrecognised CLI output for `received`")
    payments, total, final_total = [], Decimal("0"), Decimal("0")
    for r in rows:
        if not isinstance(r, dict) or (inv_id and r.get("invoice") != inv_id):   # never trust the filter blindly
            continue
        amt = finite_decimal(r.get("amount", "0")) or Decimal("0")
        fin = r.get("final") is True
        total += amt
        final_total += amt if fin else Decimal("0")
        payments.append({"block": r.get("block"), "amount": str(amt), "invoice": r.get("invoice") or None,
                         "tx_id": r.get("tx"), "final": fin})
    st = parse_status(cp.stdout)
    res = Result("ok", f"{len(payments)} payment(s) received" + (f" for invoice {inv_id}" if inv_id else ""),
                 payments=payments, total=str(total), online=st.get("online"), invoice_id=inv_id)
    if expect is not None:
        res.paid = total >= expect
        res.paid_final = final_total >= expect
        res.final = res.paid_final if res.paid else None
        if res.paid and not res.paid_final:
            res.notes.append("paid, but not final yet (64 blocks, about 32 minutes). Deliver only when paid_final "
                             "is true. Finality here means 64 blocks deep, not an absolute guarantee (beta).")
    if res.online is False:
        res.notes.append("offline: this is from the cached chain and may be out of date")
    return res


def wait_until_left_outbox(cfg: Cfg, wait: int) -> bool:
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(35)
        r = do_balance(cfg, timeout=120)
        if r.status == "ok" and r.online and r.pending_sends == 0:
            return True
    return False


def clear_ref(cfg: Cfg, ref: str) -> Result:
    """Human-only: lets a ref be paid again. Needs a terminal so an agent cannot do it."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return Result("bad_input", "clear-ref must be run by a person in a terminal")
    try:
        with ledger_lock(cfg):
            prev = Ledger(cfg).blocking(ref)
    except (LedgerError, OSError) as e:
        return Result("bad_input", str(e))
    if not prev:
        return Result("bad_input", f"ref {ref} is not blocked")
    if prev.status == "queued_offline":
        return Result("bad_input", f"ref {ref} is still queued in the outbox and WILL be sent the next time the wallet is "
                      "online; clearing it would pay twice")
    print(f"ref {ref}: last status {prev.status}, tx {prev.tx_id}, amount {prev.amount}.", file=sys.stderr)
    print("Only clear it if `balance` shows 0 pending sends and the payment is NOT in the recipient's wallet.",
          file=sys.stderr)
    if input(f"Type the ref ({ref}) to clear it: ").strip() != ref:
        return Result("bad_input", "not cleared")
    with ledger_lock(cfg):
        write_record(cfg, ref, "", str(prev.amount), "cleared", prev.tx_id)
    return Result("ok", f"ref {ref} can be used again; the earlier attempt still counts toward the daily limit for 24 h")


def do_check(cfg: Cfg, rules: Rules) -> Result:
    """What is set, and what still stops payments. Reads only; no network."""
    problems, notes = [], []
    ok, version = program_version(cfg)
    if not ok and rules.allow_old_wallet_program:
        notes.append(f"an old Latens program is allowed by the owner's file (this one: {version})")
    elif not ok:
        problems.append(OLD_PROGRAM.format(version))
    if rules.allow_any_payee:
        notes.append("every address may be paid (allow_any_payee is true)")
    elif not rules.payees:
        problems.append(NO_PAYEES)
    for k, default in DEFAULT_LIMITS.items():
        if getattr(rules, k) > default:
            notes.append(f"{k} is {getattr(rules, k)}, set in agent_payment.conf; the default is now {default}. It was not "
                         "changed for you: lower it there if you did not choose it")
    limits = {"max_amount": str(rules.max_amount), "daily_limit": str(rules.daily_limit), "payees": len(rules.payees),
              "allow_any_payee": rules.allow_any_payee}
    try:
        with ledger_lock(cfg):
            led = Ledger(cfg)
            led.check_clock()
            limits["spent_last_24h"] = str(led.spent_last_24h())
    except (LedgerError, OSError) as e:
        problems.append(str(e))
    return Result("bad_input" if problems else "ok", "; ".join(problems) or "payments can be made", limits=limits, notes=notes)


# ----------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    ap.add_argument("command", choices=["address", "balance", "send", "invoice", "received", "clear-ref", "check"])
    ap.add_argument("ref_to_clear", nargs="?", help=argparse.SUPPRESS)
    ap.add_argument("--bin", default=str(HERE / "latens"))
    ap.add_argument("--wallet", default=str(HERE / "agent-wallet.dat"), help="wallet key file (passed to the CLI as --key)")
    ap.add_argument("--genesis", default=str(HERE / "network" / "genesis.json"))
    ap.add_argument("--peers", default=str(HERE / "network" / "peers.txt"))
    ap.add_argument("--config", default=None, help="a second limits file; it can only make agent_payment.conf stricter")
    ap.add_argument("--transports", default="tor", choices=["tor", "i2p", "i2p,tor", "tor,i2p"])
    ap.add_argument("--tor-socks", default=None, help="host:port; auto-detected (9055, 9050, 9150) if omitted")
    ap.add_argument("--timeout", type=int, default=None, help="seconds. Default 120 for send, 300 for balance")
    ap.add_argument("--to"); ap.add_argument("--amount")
    ap.add_argument("--ref", help="1-16 chars [A-Za-z0-9._-], starting with a letter or digit; the idempotency key")
    ap.add_argument("--fee", default="0.01", help="LTNS, 0.001 to 0.1")
    ap.add_argument("--max-amount", default=None, help="lower the per-payment limit for this run (cannot raise it)")
    ap.add_argument("--daily-limit", default=None, help="lower the 24-hour limit for this run (cannot raise it)")
    ap.add_argument("--wait-mined", type=int, default=0, metavar="SECS", help="after sending, poll until it leaves the outbox")
    ap.add_argument("--pay", help="send: pay this invoice (latens:ADDRESS?amount=X&id=REF) instead of --to/--amount/--ref")
    ap.add_argument("--label", help="invoice: your own note for this invoice (kept locally, never sent on-chain)")
    ap.add_argument("--invoice", help="received: only payments for this invoice id")
    def arg_error(message: str) -> None:            # agents always get JSON, even for a bad command line
        print(json.dumps(asdict(Result("bad_input", f"bad arguments: {message}"))))
        sys.exit(4)
    ap.error = arg_error                             # type: ignore[assignment]
    a = ap.parse_args()

    cfg = Cfg(Path(a.bin).expanduser().resolve(), Path(a.wallet).expanduser().resolve(),
              Path(a.genesis).expanduser().resolve(), Path(a.peers).expanduser().resolve(),
              a.transports, a.tor_socks, None, a.fee)

    log_file = cfg.key.with_name("agent_payment.log")
    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    try:
        private_file(log_file)
        handlers.append(logging.FileHandler(log_file))
    except OSError:
        pass
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=handlers)

    def read_rules() -> Rules:
        rules = load_rules(HERE / "agent_payment.conf")
        extra = Path(a.config).expanduser().resolve() if a.config is not None else None
        if extra is not None and not extra.is_file():
            raise ValueError("the --config file does not exist")
        return stricter(rules, load_rules(extra)) if extra is not None else rules

    def finish(res: Result, code: int) -> int:
        print(json.dumps(asdict(res)))
        log.info("result: %s tx_id=%s %s", res.status, res.tx_id, redact(res.detail))
        return code

    # The passphrase leaves the environment at once, so the CLI (and anything it starts) never inherits it.
    env_pass = os.environ.pop("LATENS_AGENT_PASSPHRASE", None)

    if not (cfg.bin.is_file() and os.access(cfg.bin, os.X_OK)):
        return finish(Result("bad_input", f"latens program not found or not executable: {cfg.bin}"), 4)
    for what, p in (("wallet file", cfg.key), ("genesis.json", cfg.genesis)):
        if not p.is_file():
            hint = " (create one with: ./latens keygen wallet --out agent-wallet.dat)" if what == "wallet file" else ""
            return finish(Result("bad_input", f"{what} not found: {p}{hint}"), 4)
    if cfg.tor_socks is not None and not SOCKS_RE.fullmatch(cfg.tor_socks):
        return finish(Result("bad_input", "--tor-socks must look like 127.0.0.1:9050"), 4)

    # ---- check (no network, no passphrase)
    if a.command == "check":
        try:
            res = do_check(cfg, read_rules())
        except (ValueError, OSError) as e:
            res = Result("bad_input", f"cannot read the limits file: {e}")
        return finish(res, 0 if res.status == "ok" else 4)

    # ---- payment IDs: checked before the wallet, the passphrase or the network is touched
    if a.command == "clear-ref" and not valid_ref(a.ref_to_clear):
        return finish(Result("bad_input", "usage: clear-ref REF"), 4)
    if a.command == "received" and a.invoice is not None and not valid_ref(a.invoice):
        return finish(Result("bad_input", "--invoice: an invoice id made by `invoice`"), 4)

    if needs_passphrase(cfg.key):
        cfg.passphrase = env_pass or getpass.getpass("Wallet passphrase: ")

    # ---- address (no network, no Tor needed)
    if a.command == "address":
        stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
        try:
            cp = subprocess.run([str(cfg.bin), "address", "--key", str(cfg.key), "--long",
                             "--genesis", str(cfg.genesis)], input=stdin_data,
                                capture_output=True, text=True, timeout=30, env=child_env(cfg), cwd=str(cfg.bin.parent))
        except subprocess.TimeoutExpired:
            return finish(Result("timeout_unknown", "address lookup timed out"), 3)
        addr = cp.stdout.strip()
        if cp.returncode != 0 or not ADDR_RE.fullmatch(addr):
            return finish(Result("failed", " | ".join(clean_lines(cp.stderr))), 1)
        print(addr)                      # the address is public; it is meant to be shared
        return 0

    # ---- invoice (no network): a payment request for this wallet, with a fresh random id
    if a.command == "invoice":
        if not (a.amount and AMOUNT_RE.fullmatch(a.amount) and Decimal(a.amount) > 0):
            return finish(Result("bad_input", "invoice needs --amount, a positive number like 0.5"), 4)
        if a.label is not None and (len(a.label) > 64 or not a.label.isprintable()):
            return finish(Result("bad_input", "--label: up to 64 printable characters"), 4)
        res = do_invoice(cfg, a.amount, a.label)
        return finish(res, 0 if res.status == "ok" else 1)

    lock_path = cfg.key.with_suffix(".lock")
    private_file(lock_path)
    lock = open(lock_path, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return finish(Result("failed", "another agent_payment.py run is using this wallet; wait for it to finish"), 1)
    cfg.lock_fds = (lock.fileno(),)

    if a.command == "clear-ref":
        res = clear_ref(cfg, a.ref_to_clear)
        return finish(res, 0 if res.status == "ok" else 4)

    if "tor" in cfg.transports and not cfg.tor_socks:
        cfg.tor_socks = find_tor_socks()
        if not cfg.tor_socks:
            return finish(Result("failed", "Tor is not running. Open 'Start Latens.command' (or Tor Browser) and leave it "
                                 "running, then retry."), 1)
        log.info("using Tor SOCKS at %s", cfg.tor_socks)

    if a.command == "balance":
        res = do_balance(cfg, a.timeout or 300)
        return finish(res, 0 if res.status == "ok" else (3 if res.status == "timeout_unknown" else 1))

    if a.command == "received":
        expect = None
        if a.amount is not None:
            if not (AMOUNT_RE.fullmatch(a.amount) and Decimal(a.amount) > 0) or not a.invoice:
                return finish(Result("bad_input", "--amount with received needs --invoice and a positive number"), 4)
            expect = Decimal(a.amount)
        res = do_received(cfg, a.invoice, expect, a.timeout or 300)
        code = {"ok": 0, "timeout_unknown": 3, "bad_input": 4}.get(res.status, 1)
        return finish(res, code)

    if a.to is not None and plain_address(a.to):
        a.to = plain_address(a.to)
    # ---- send --pay INVOICE: take address, amount and ref from the invoice (they must agree with any flags given)
    if a.pay is not None:
        inv = parse_invoice(a.pay)
        if not inv:
            return finish(Result("bad_input", "--pay must be a Latens invoice: latens:ADDRESS?amount=X&id=REF"), 4)
        clash = [n for n, mine, theirs in (("--to", a.to, inv["to"]), ("--amount", a.amount, inv["amount"]),
                                            ("--ref", a.ref, inv["id"]))
                 if mine is not None and theirs is not None and
                 (norm_addr(mine) != theirs if n == "--to" else
                  (finite_decimal(mine) != finite_decimal(theirs) if n == "--amount" else mine != theirs))]
        if clash:
            return finish(Result("bad_input", f"{', '.join(clash)} disagree(s) with the invoice"), 4)
        a.to = inv["to"]
        a.amount = inv["amount"] or a.amount
        a.ref = inv["id"] or a.ref
        if not inv["amount"] and not a.amount:
            return finish(Result("bad_input", "this invoice has no amount: add --amount"), 4)

    # ---- send: validate everything before touching the CLI
    try:
        rules = read_rules()
    except (ValueError, OSError) as e:
        return finish(Result("bad_input", f"cannot read the limits file: {e}"), 4)
    limits = {"max_amount": rules.max_amount, "daily_limit": rules.daily_limit}
    problems = []
    for name, flag in (("max_amount", a.max_amount), ("daily_limit", a.daily_limit)):
        if flag is not None:
            v = finite_decimal(flag)
            if v is None or v < 0:
                problems.append(f"--{name.replace('_', '-')} must be a plain number")
            else:
                limits[name] = min(limits[name], v)          # can only lower the configured limit
    amount = finite_decimal(a.amount) if a.amount and AMOUNT_RE.fullmatch(a.amount) else None
    fee = finite_decimal(a.fee) if AMOUNT_RE.fullmatch(a.fee or "") else None
    if not a.to or not ADDR_RE.fullmatch(a.to):
        problems.append("--to must be a Latens address: a long one (ltnsqr...), 128 hex characters, or the ltnsm... form without a typo")
    elif not rules.allow_any_payee and not rules.payees:
        problems.append(NO_PAYEES)
    elif not rules.allow_any_payee and norm_addr(a.to) not in rules.payees:
        problems.append("--to is not one of the approved payees in agent_payment.conf (only the owner can add one)")
    if amount is None or amount <= 0:
        problems.append("--amount must be a positive number like 0.25")
    elif amount > limits["max_amount"]:
        problems.append(f"--amount {a.amount} is above the per-payment limit {limits['max_amount']}")
    if not valid_ref(a.ref):
        problems.append("--ref is required: 1-16 letters, digits, . _ - (starting with a letter or digit), and not a word "
                        "the Latens program uses itself")
    if fee is None or not Decimal("0.001") <= fee <= MAX_FEE:
        problems.append(f"--fee must be from 0.001 to {MAX_FEE}")
    if problems:
        return finish(Result("bad_input", "; ".join(problems)), 4)

    if not rules.allow_old_wallet_program:
        ok, version = program_version(cfg)
        if not ok:
            return finish(Result("bad_input", OLD_PROGRAM.format(version)), 4)

    attempt, refusal = reserve(cfg, a.to, a.amount, a.ref, limits["daily_limit"])
    if refusal:
        return finish(refusal, 4)
    res = do_send(cfg, a.to, a.amount, a.ref, a.timeout or 120)
    with ledger_lock(cfg):
        write_record(cfg, a.ref, a.to, a.amount, res.status, res.tx_id, attempt)
    if res.status == "submitted" and a.wait_mined:
        res.left_outbox = wait_until_left_outbox(cfg, a.wait_mined)
        res.notes.append("left the outbox: it is in a block (or was dropped as invalid; check `balance`)" if res.left_outbox
                         else f"still pending after {a.wait_mined}s (blocks take about 30 s)")
    code = {"submitted": 0, "queued_offline": 2, "timeout_unknown": 3, "sent_unconfirmed": 3}.get(res.status, 1)
    return finish(res, code)


if __name__ == "__main__":
    sys.exit(main())
