#!/usr/bin/env python3
"""
agent_payment.py - lets an AI agent (or you) pay with Latens by wrapping the real `latens` CLI.

Checked against the Latens v0.9.6 source (src/main.rs, receipt.rs, keystore.rs, wallet.rs), so it uses the REAL flags:
    latens wallet --key FILE --genesis FILE --transports tor --tor-socks ADDR --peer P ... send --to ADDR --amount X --fee F --invoice ID
(The CLI has no --wallet flag; the wallet file is passed with --key.)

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
                                     that its payment did not go through

Safety
  * Limits come from agent_payment.conf (JSON, next to this script), which the agent must not be able to edit:
        {"max_amount": "1", "daily_limit": "3000"}
    Defaults without the file: 1 LTNS per payment, 3000 LTNS (amount + fee) per rolling 24 hours.
    --max-amount / --daily-limit on the command line can only LOWER them, never raise them.
  * Every send is written to the ledger (agent_payments.jsonl, next to the wallet) as "started" BEFORE the CLI runs,
    so a crash, kill or timeout can never let the same ref pay twice or slip past the daily limit.
  * If the CLI wrote a payment record, the send is treated as possibly sent even when its output looks like a failure.
  * No private key, passphrase or payment secret is ever logged. The CLI's `.sent` file holds a secret per payment;
    only its first field (the public tx id) is ever read. The passphrase is removed from the environment before the
    CLI runs and given to it on standard input only.
  * One run at a time per wallet (file lock).

This script limits mistakes; it is NOT a sandbox. An agent that can run shell commands or read files can read the
wallet key and spend without it. Give the agent only this script, a small wallet, and an allowlist of payees.

Exit codes: 0 submitted/ok | 2 queued offline (NOT sent yet) | 3 outcome unknown (do NOT pay again) | 1 failed | 4 refused
"""
import argparse, fcntl, getpass, hashlib, json, logging, os, re, signal, socket, subprocess, sys, time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
ADDR_RE = re.compile(r"^[0-9a-fA-F]{128}$")
AMOUNT_RE = re.compile(r"^\d{1,12}(\.\d{1,9})?$")
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$")     # no leading '-' so it can never look like a flag
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LONG_HEX_RE = re.compile(r"[0-9a-fA-F]{64,}")
PEER_RES = (re.compile(r"^[a-z2-7]{56}\.onion(:\d{1,5})?$"),
            re.compile(r"^[a-z2-7]{52,60}\.b32\.i2p(:\d{1,5})?$"),
            re.compile(r"^\[[0-9a-fA-F:]{2,39}\](:\d{1,5})?$"))
ENC_PREFIX = "latens-wallet-enc1:"
CHECKED_PREFIX = "ltnsm"                # address with typo protection (src/wallet.rs, Address::to_checked)
REQUEST_PREFIX = "latens:"              # payment request / invoice format of the CLI (receipt.rs)
TOR_PORTS = (9055, 9050, 9150)          # Latens' own bundled Tor, system Tor, Tor Browser
ACTIONS = {"balance", "send", "claim", "received", "receipt", "verify-receipt"}
DEFAULT_LIMITS = {"max_amount": Decimal("1"), "daily_limit": Decimal("3000")}
# Ledger statuses that mean "coins may have left the wallet": they block reuse of the ref and count toward the limit.
SPENDING_STATUSES = ("started", "submitted", "queued_offline", "timeout_unknown", "sent_unconfirmed")

log = logging.getLogger("agent_payment")


class CliTimeout(Exception):
    def __init__(self, out: str, err: str):
        self.out, self.err = out, err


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


def redact(text: str) -> str:
    """Hide anything shaped like a key, address or proof (64+ hex characters)."""
    return LONG_HEX_RE.sub("<hex-redacted>", text or "")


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


# ----------------------------------------------------------------------------- limits
def load_limits(conf: Path) -> Dict[str, Decimal]:
    limits = dict(DEFAULT_LIMITS)
    if conf.exists():
        data = json.loads(conf.read_text())
        for k in limits:
            if k in data:
                v = finite_decimal(data[k])
                if v is None or v < 0:
                    raise ValueError(f"bad {k} in {conf.name}")
                limits[k] = v
    return limits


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
        if l and not l.startswith("#") and any(r.match(l) for r in PEER_RES):
            out.append(l)
    return out


def child_env(cfg: Cfg) -> Dict[str, str]:
    env = os.environ.copy()
    env.pop("LATENS_AGENT_PASSPHRASE", None)          # never inherited by the CLI
    if cfg.passphrase is not None:
        env["LATENS_PASSPHRASE_STDIN"] = "1"           # a flag, not a secret: the CLI reads ONE line from stdin
    return env


def run_latens(cfg: Cfg, wallet_args: List[str], timeout: int) -> subprocess.CompletedProcess:
    """Runs `latens wallet ...` with a hard timeout. On timeout the whole process group is killed."""
    cmd = [str(cfg.bin), "wallet", "--key", str(cfg.key), "--genesis", str(cfg.genesis), "--transports", cfg.transports]
    if cfg.tor_socks and "tor" in cfg.transports:
        cmd += ["--tor-socks", cfg.tor_socks]
    tor_only = cfg.transports.strip() == "tor"
    for p in read_peers(cfg.peers_file):
        if not tor_only or ".onion" in p:          # a Tor-only wallet cannot reach I2P addresses
            cmd += ["--peer", p]
    cmd += wallet_args
    stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
    log.info("running: latens wallet %s", wallet_args[0])          # no address/amount in the log (privacy)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin_data else subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=child_env(cfg), cwd=str(cfg.bin.parent),
                            start_new_session=True)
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
    return tx if HEX64_RE.match(tx) else None


# ----------------------------------------------------------------------------- ledger (idempotency + daily limit)
def ledger_path(cfg: Cfg) -> Path:
    return cfg.key.with_name("agent_payments.jsonl")


def ledger(cfg: Cfg) -> List[dict]:
    p = ledger_path(cfg)
    if not p.exists():
        return []
    recs = []
    for line in p.read_text().splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("ref"):
            recs.append(rec)
    return recs


def latest_by_ref(cfg: Cfg) -> Dict[str, dict]:
    """The newest record per ref ("started" is replaced by the final status once the CLI has answered)."""
    latest: Dict[str, dict] = {}
    for rec in ledger(cfg):
        latest[rec["ref"]] = rec
    return latest


def record_epoch(rec: dict) -> Optional[float]:
    if isinstance(rec.get("ts"), (int, float)):
        return float(rec["ts"])
    try:                                                   # records written before "ts" existed
        return datetime.strptime(rec.get("time", ""), "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (ValueError, OverflowError, TypeError):
        return None


def spent_last_24h(cfg: Cfg, now: Optional[float] = None) -> Decimal:
    """Amount + fee of every ref whose latest status means the coins may have left, started in the last 24 h.
    The time of the FIRST record for the ref counts. A record whose time cannot be read counts as recent."""
    now = time.time() if now is None else now
    first_ts: Dict[str, Optional[float]] = {}
    for rec in ledger(cfg):
        first_ts.setdefault(rec["ref"], record_epoch(rec))
    total = Decimal("0")
    for ref, rec in latest_by_ref(cfg).items():
        if rec.get("status") not in SPENDING_STATUSES:
            continue
        t = first_ts.get(ref)
        if t is not None and now - t >= 86400:
            continue
        amt, fee = finite_decimal(rec.get("amount", "0")), finite_decimal(rec.get("fee", "0"))
        total += (amt or Decimal("0")) + (fee or Decimal("0"))
    return total


def write_record(cfg: Cfg, ref: str, to: str, amount: str, status: str, tx_id: Optional[str] = None) -> None:
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ts": round(time.time(), 3), "ref": ref,
           "to": (to[:8] + "..." + to[-6:]) if to else "", "amount": amount, "fee": cfg.fee, "status": status,
           "tx_id": tx_id}
    p = ledger_path(cfg)
    private_file(p)
    with p.open("a") as f:
        f.write(json.dumps(rec) + "\n")
        f.flush()
        os.fsync(f.fileno())                          # on disk before the CLI runs / before we report


def needs_passphrase(key: Path) -> bool:
    try:
        return key.read_text(errors="ignore").lstrip().startswith(ENC_PREFIX)   # same test as the CLI
    except OSError:
        return False


# ----------------------------------------------------------------------------- actions
def do_balance(cfg: Cfg, timeout: int) -> Result:
    try:
        cp = run_latens(cfg, ["balance"], timeout)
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
    args = ["send", "--to", to.lower(), "--amount", amount, "--fee", cfg.fee, "--invoice", ref]
    try:
        cp = run_latens(cfg, args, timeout)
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
    if sent_lines(cfg) > before:
        # The CLI signed the payment and put it in the outbox, even though its answer was unexpected.
        return Result("sent_unconfirmed", "the CLI created the payment but its answer was unexpected ("
                      + " | ".join(clean_lines(cp.stderr or cp.stdout, 3)) + "). It will be submitted from the outbox. "
                      "Do NOT pay again: run `balance` later.", tx_id=tx)
    return Result("failed", " | ".join(clean_lines(cp.stderr or cp.stdout)) or f"CLI exit code {cp.returncode}")


def plain_address(s: Optional[str]) -> Optional[str]:
    """The 128-character form of a mainnet address, or None. Takes that form (no typo protection) or the checked one:
    "ltnsm" + the 128 characters + 8 check characters, which must match. The CLI is always given the plain form."""
    s = (s or "").strip().lower()
    if not s.startswith(CHECKED_PREFIX):
        return s if ADDR_RE.match(s) else None
    addr, check = s[len(CHECKED_PREFIX):][:128], s[len(CHECKED_PREFIX):][128:]
    if not ADDR_RE.match(addr):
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
        if k == "amount" and not (AMOUNT_RE.match(v) and Decimal(v) > 0):
            return None
        if k == "id" and not (REF_RE.match(v) and v not in ACTIONS):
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
        cp = subprocess.run([str(cfg.bin), "address", "--key", str(cfg.key)], input=stdin_data, capture_output=True,
                            text=True, timeout=30, env=child_env(cfg), cwd=str(cfg.bin.parent))
    except subprocess.TimeoutExpired:
        return None
    addr = cp.stdout.strip().lower()
    return addr if cp.returncode == 0 and ADDR_RE.match(addr) else None


def do_invoice(cfg: Cfg, amount: str, label: Optional[str]) -> Result:
    """A payment request for THIS wallet (no network). The id is always fresh and random (never chosen by the payer),
    and is recorded in <wallet>.invoices so a payment can only ever count for the invoice it was made for."""
    issued = issued_invoices(cfg)
    inv_id = "inv-" + os.urandom(6).hex()              # 48 random bits; 16 characters, the CLI's maximum
    while inv_id in issued:
        inv_id = "inv-" + os.urandom(6).hex()
    stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
    try:
        cp = subprocess.run([str(cfg.bin), "invoice", "--key", str(cfg.key), "--amount", amount, "--id", inv_id],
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
        if expect is not None and expect != Decimal(inv["amount"]):
            return Result("bad_input", f"invoice {inv_id} is for {inv['amount']} LTNS, not {expect}")
        expect = Decimal(inv["amount"])
    args = ["received", "--json"] + (["--invoice", inv_id] if inv_id else [])
    try:
        cp = run_latens(cfg, args, timeout)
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
    prev = latest_by_ref(cfg).get(ref)
    if not prev or prev.get("status") not in SPENDING_STATUSES:
        return Result("bad_input", f"ref {ref} is not blocked")
    if prev.get("status") == "queued_offline":
        return Result("bad_input", f"ref {ref} is still queued in the outbox and WILL be sent the next time the wallet is "
                      "online; clearing it would pay twice")
    print(f"ref {ref}: last status {prev['status']}, tx {prev.get('tx_id')}, amount {prev.get('amount')}.", file=sys.stderr)
    print("Only clear it if `balance` shows 0 pending sends and the payment is NOT in the recipient's wallet.",
          file=sys.stderr)
    if input(f"Type the ref ({ref}) to clear it: ").strip() != ref:
        return Result("bad_input", "not cleared")
    write_record(cfg, ref, "", str(prev.get("amount", "0")), "cleared", prev.get("tx_id"))
    return Result("ok", f"ref {ref} cleared; it no longer counts toward the daily limit")


# ----------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["address", "balance", "send", "invoice", "received", "clear-ref"])
    ap.add_argument("ref_to_clear", nargs="?", help=argparse.SUPPRESS)
    ap.add_argument("--bin", default=str(HERE / "latens"))
    ap.add_argument("--wallet", default=str(HERE / "agent-wallet.dat"), help="wallet key file (passed to the CLI as --key)")
    ap.add_argument("--genesis", default=str(HERE / "network" / "genesis.json"))
    ap.add_argument("--peers", default=str(HERE / "network" / "peers.txt"))
    ap.add_argument("--config", default=str(HERE / "agent_payment.conf"), help="limits file (JSON); keep it agent-read-only")
    ap.add_argument("--transports", default="tor", choices=["tor", "i2p", "i2p,tor", "tor,i2p"])
    ap.add_argument("--tor-socks", default=None, help="host:port; auto-detected (9055, 9050, 9150) if omitted")
    ap.add_argument("--timeout", type=int, default=None, help="seconds. Default 120 for send, 300 for balance")
    ap.add_argument("--to"); ap.add_argument("--amount")
    ap.add_argument("--ref", help="1-16 chars [A-Za-z0-9._-], starting with a letter or digit; the idempotency key")
    ap.add_argument("--fee", default="0.01", help="LTNS; the network minimum is 0.001")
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
    if needs_passphrase(cfg.key):
        cfg.passphrase = env_pass or getpass.getpass("Wallet passphrase: ")

    # ---- address (no network, no Tor needed)
    if a.command == "address":
        stdin_data = cfg.passphrase + "\n" if cfg.passphrase is not None else None
        try:
            cp = subprocess.run([str(cfg.bin), "address", "--key", str(cfg.key)], input=stdin_data, capture_output=True,
                                text=True, timeout=30, env=child_env(cfg), cwd=str(cfg.bin.parent))
        except subprocess.TimeoutExpired:
            return finish(Result("timeout_unknown", "address lookup timed out"), 3)
        addr = cp.stdout.strip()
        if cp.returncode != 0 or not ADDR_RE.match(addr):
            return finish(Result("failed", " | ".join(clean_lines(cp.stderr))), 1)
        print(addr)                      # the address is public; it is meant to be shared
        return 0

    # ---- invoice (no network): a payment request for this wallet, with a fresh random id
    if a.command == "invoice":
        if not (a.amount and a.amount.isascii() and AMOUNT_RE.match(a.amount) and Decimal(a.amount) > 0):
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

    if a.command == "clear-ref":
        if not a.ref_to_clear or not REF_RE.match(a.ref_to_clear):
            return finish(Result("bad_input", "usage: clear-ref REF"), 4)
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
        if a.invoice is not None and (not REF_RE.match(a.invoice) or a.invoice in ACTIONS):
            return finish(Result("bad_input", "--invoice: an invoice id made by `invoice`"), 4)
        expect = None
        if a.amount is not None:
            if not (a.amount.isascii() and AMOUNT_RE.match(a.amount) and Decimal(a.amount) > 0) or not a.invoice:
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
                 (mine.lower() != theirs if n == "--to" else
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
        limits = load_limits(Path(a.config).expanduser().resolve())
    except (ValueError, OSError) as e:
        return finish(Result("bad_input", f"cannot read the limits file: {e}"), 4)
    problems = []
    for name, flag in (("max_amount", a.max_amount), ("daily_limit", a.daily_limit)):
        if flag is not None:
            v = finite_decimal(flag)
            if v is None or v < 0:
                problems.append(f"--{name.replace('_', '-')} must be a plain number")
            else:
                limits[name] = min(limits[name], v)          # can only lower the configured limit
    amount = finite_decimal(a.amount) if a.amount and a.amount.isascii() and AMOUNT_RE.match(a.amount) else None
    fee = finite_decimal(a.fee) if re.match(r"^\d{1,6}(\.\d{1,9})?$", a.fee or "") else None
    if not a.to or not ADDR_RE.match(a.to):
        problems.append("--to must be a Latens mainnet address: 128 hex characters, or the ltnsm... form without a typo")
    if amount is None or amount <= 0:
        problems.append("--amount must be a positive number like 0.25")
    elif amount > limits["max_amount"]:
        problems.append(f"--amount {a.amount} is above the per-payment limit {limits['max_amount']}")
    if not a.ref or not REF_RE.match(a.ref) or a.ref in ACTIONS:
        problems.append("--ref is required: 1-16 letters, digits, . _ - (starting with a letter or digit)")
    if fee is None or fee < Decimal("0.001"):
        problems.append("--fee must be at least 0.001")
    if problems:
        return finish(Result("bad_input", "; ".join(problems)), 4)

    prev = latest_by_ref(cfg).get(a.ref)
    if prev and prev.get("status") in SPENDING_STATUSES:
        return finish(Result("bad_input", f"--ref {a.ref} was already used ({prev['status']}, tx {prev.get('tx_id')}). "
                             "It is never paid twice. If you are SURE it did not go through, a person can run "
                             f"`clear-ref {a.ref}` in a terminal.", tx_id=prev.get("tx_id")), 4)

    spent = spent_last_24h(cfg)
    if spent + amount + fee > limits["daily_limit"]:
        return finish(Result("bad_input", f"daily limit: {spent} LTNS already spent in the last 24 h; this payment "
                             f"({a.amount} + fee {a.fee}) would go over {limits['daily_limit']}"), 4)

    write_record(cfg, a.ref, a.to, a.amount, "started")          # on disk BEFORE anything can be signed
    res = do_send(cfg, a.to, a.amount, a.ref, a.timeout or 120)
    write_record(cfg, a.ref, a.to, a.amount, res.status, res.tx_id)
    if res.status == "submitted" and a.wait_mined:
        res.left_outbox = wait_until_left_outbox(cfg, a.wait_mined)
        res.notes.append("left the outbox: it is in a block (or was dropped as invalid; check `balance`)" if res.left_outbox
                         else f"still pending after {a.wait_mined}s (blocks take about 30 s)")
    code = {"submitted": 0, "queued_offline": 2, "timeout_unknown": 3, "sent_unconfirmed": 3}.get(res.status, 1)
    return finish(res, code)


if __name__ == "__main__":
    sys.exit(main())
