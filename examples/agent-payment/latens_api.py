#!/usr/bin/env python3
"""
latens_api.py - a local REST API so AI agents can pay with Latens over HTTP.

It does NOT call `latens` directly. It calls agent_payment.py (same folder), which already handles the real CLI
flags (the wallet is `--key`, not `--wallet`), Tor, the passphrase, the limits, the approved payees, the
never-pay-twice ledger and the secret-safe logging. This file adds HTTP and a bearer token. It has no limits of its
own: agent_payment.conf decides, and nothing sent over HTTP can change it.

Endpoints (all need the header  Authorization: Bearer <token>):
    GET  /balance                 -> {"ok": true, "balance": "1.77", "pending_sends": 0, "online": true, ...}
    POST /send   {"to_address": "<128 hex>", "amount": 0.1, "ref": "order-17"}   or   {"invoice": "latens:..."}
                                  -> {"ok": true, "status": "submitted", "tx_hash": "6c2b...", ...}
    POST /invoice {"amount": 0.5, "label": "job 42"}   (label optional, kept locally)
                                  -> {"ok": true, "invoice": "latens:<this wallet>?amount=0.5&id=inv-3f9a...",
                                      "invoice_id": "inv-3f9a...", ...}
    GET  /received?invoice=inv-3f9a...
                                  -> {"ok": true, "paid": true, "paid_final": false, "total": "0.5", ...}

Agent-to-agent: the payee agent makes an invoice (always a fresh random id; never let the payer choose it) and hands
it over; the payer agent POSTs it to its own /send; the payee polls /received and delivers only when paid_final is
true. No server holds anyone's coins.

`ref` is required: it is the idempotency key. If the agent's HTTP call times out, it retries with the SAME ref,
address and amount and can never pay twice. A new ref means a new payment. Reusing a ref for a different address
or amount is refused (409).

HTTP status: 200 sent/ok | 202 not confirmed (queued offline, timed out, unknown): do NOT pay again |
             400 bad request, payee not approved, wallet program too old | 401 no/wrong token | 403 not a local program |
             409 ref reused differently | 413 request too large | 429 daily limit | 503 busy/unavailable/records need a look

Run (from the folder that holds latens and agent_payment.py), ONE worker only:
    python3 -m uvicorn latens_api:app --host 127.0.0.1 --port 8000
The token is read from LATENS_API_TOKEN, or created once in api_token.txt (owner-only) next to this file.
"""
import asyncio, json, os, secrets, signal, stat, sys, time
from decimal import Decimal
from pathlib import Path
from typing import Optional, Union

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, StrictFloat, StrictInt, StrictStr

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "agent_payment.py"
WALLET = Path(os.environ.get("LATENS_AGENT_WALLET", HERE / "agent-wallet.dat")).resolve()
LOWER_LIMIT = os.environ.get("LATENS_API_DAILY_LIMIT")   # optional: can only LOWER daily_limit of agent_payment.conf
MAX_BODY = 8192             # bytes; the largest real request (an invoice) is under 1 KB
BODY_TIMEOUT = 15           # seconds to receive a request body
FEE = Decimal("0.01")                                                     # agent_payment.py's default fee
SEND_TIMEOUT = 200          # agent_payment.py gives the CLI 120 s; this outer limit only catches a hang
BALANCE_TIMEOUT = 330       # first sync over Tor can take ~5 min
HANG_PAUSE = 600            # after an outer timeout, refuse new sends for 10 min (a stuck CLI may still be running)
ALLOWED_HOSTS = {"127.0.0.1:8000", "localhost:8000", "127.0.0.1", "localhost"}
BUSY_TEXT = "another agent_payment.py run is using this wallet"

sys.path.insert(0, str(HERE))
import agent_payment as ap   # noqa: E402  (reuses its validation, its rules and its ledger)

if LOWER_LIMIT is not None and (ap.finite_decimal(LOWER_LIMIT) is None or ap.finite_decimal(LOWER_LIMIT) < 0):
    raise SystemExit("LATENS_API_DAILY_LIMIT must be a plain number")


def load_token() -> str:
    tok = os.environ.get("LATENS_API_TOKEN")
    if tok is None:
        f = HERE / "api_token.txt"
        if not f.exists():
            tmp = HERE / f".api_token.{os.getpid()}.tmp"
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_urlsafe(32) + "\n")
            os.replace(tmp, f)                      # appears complete or not at all
        if stat.S_IMODE(f.stat().st_mode) & 0o077:
            raise SystemExit("api_token.txt must be readable by you only: run  chmod 600 api_token.txt")
        tok = f.read_text().strip()
    if len(tok) < 32:
        raise SystemExit("the API token is missing or too short (need 32+ characters); delete api_token.txt to make a new one")
    return tok


TOKEN = load_token()
AUTH_OK = f"Bearer {TOKEN}".encode()
app = FastAPI(title="Latens local payment API (unaudited beta)", docs_url=None, redoc_url=None, openapi_url=None)
wallet_lock = asyncio.Lock()        # one wallet operation at a time (balance and send share agent_payment's file lock)
hang_until = 0.0


class SendRequest(BaseModel):
    # Either an invoice from the payee agent, or to_address + amount + ref.
    invoice: Optional[StrictStr] = None
    to_address: Optional[StrictStr] = None
    amount: Optional[Union[StrictStr, StrictInt, StrictFloat]] = None   # true/false refused; plain ASCII digits only
    ref: Optional[StrictStr] = None


class InvoiceRequest(BaseModel):
    amount: Union[StrictStr, StrictInt, StrictFloat]
    label: Optional[StrictStr] = None    # your own note, kept locally; the invoice id itself is always fresh and random


def amount_text(v) -> Optional[str]:
    """Exact text of an amount, or None if it is not a plain positive ASCII decimal."""
    if v is None or isinstance(v, bool):
        return None
    txt = repr(v) if isinstance(v, float) else str(v).strip()   # repr keeps 0.1 as "0.1"
    if not ap.AMOUNT_RE.fullmatch(txt) or Decimal(txt) <= 0:
        return None
    return txt


class Guard:
    """Runs before anything else. 1) The Host list blocks DNS rebinding. 2) Browsers add Origin to requests made by web
    pages; programs do not: refused. 3) The token is checked before any of the body is read. 4) The body is small."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return await send({"type": "websocket.close", "code": 1008})
        got = {name: [v for k, v in scope["headers"] if k == name] for name in (b"host", b"authorization", b"content-length")}
        if len(got[b"host"]) != 1 or got[b"host"][0].decode("latin-1") not in ALLOWED_HOSTS:
            return await deny(403, "forbidden host")(scope, receive, send)
        if any(k == b"origin" for k, _ in scope["headers"]):
            return await deny(403, "web pages cannot use this API")(scope, receive, send)
        if len(got[b"authorization"]) != 1 or not secrets.compare_digest(got[b"authorization"][0], AUTH_OK):
            return await deny(401, "missing or wrong token")(scope, receive, send)
        for v in got[b"content-length"]:
            if not v.isdigit():
                return await deny(400, "bad Content-Length")(scope, receive, send)
            if len(v) > 9 or int(v) > MAX_BODY:
                return await deny(413, "request too large")(scope, receive, send)

        body, more, deadline = b"", True, time.monotonic() + BODY_TIMEOUT
        while more:
            try:
                m = await asyncio.wait_for(receive(), max(0.01, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                return await deny(408, "the request took too long to arrive")(scope, receive, send)
            if m["type"] != "http.request":
                return                                           # the caller went away before sending everything
            body += m.get("body", b"")
            more = m.get("more_body", False)
            if len(body) > MAX_BODY:
                return await deny(413, "request too large")(scope, receive, send)
        pending = [{"type": "http.request", "body": body, "more_body": False}]

        async def replay():
            return pending.pop() if pending else await receive()
        await self.app(scope, replay, send)


def deny(code: int, msg: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": msg}, status_code=code)


app.add_middleware(Guard)


def bad(msg: str, code: int = 400) -> JSONResponse:
    return JSONResponse({"ok": False, "status": "bad_input", "error": msg}, status_code=code)


async def run_script(args, timeout: int, is_send: bool = False) -> tuple:
    """Runs agent_payment.py and returns (exit_code or None, parsed JSON or None). Never raises for a timeout."""
    global hang_until
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(SCRIPT), *args, "--wallet", str(WALLET),
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        cwd=str(HERE), start_new_session=True,
        env={k: v for k, v in os.environ.items() if k != "LATENS_API_TOKEN"})
    try:
        out, _err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        if is_send:
            hang_until = time.time() + HANG_PAUSE
        for sig, grace in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                break
            try:
                await asyncio.wait_for(proc.wait(), timeout=grace)
                break
            except asyncio.TimeoutError:
                continue
        return None, {"status": "timeout_unknown",
                      "detail": f"no answer within {timeout}s. Do NOT pay again: check /balance later. Retrying the "
                                "same ref is always safe" + ("; new sends are paused for 10 minutes." if is_send else ".")}
    lines = [l for l in out.decode(errors="replace").splitlines() if l.strip().startswith("{")]
    try:
        return proc.returncode, json.loads(lines[-1])
    except (IndexError, ValueError):
        return proc.returncode, None


def ledger_cfg() -> "ap.Cfg":
    return ap.Cfg(Path(), WALLET, Path(), Path(), "tor", None, None, str(FEE))


def read_ledger(cfg) -> "ap.Ledger":
    with ap.ledger_lock(cfg):
        return ap.Ledger(cfg)


@app.get("/balance")
async def balance():
    async with wallet_lock:
        code, res = await run_script(["balance"], BALANCE_TIMEOUT)
    if code == 0 and res:
        return JSONResponse({"ok": True, **res})
    res = res or {"status": "failed", "detail": "agent_payment.py gave no answer"}
    return JSONResponse({"ok": False, **res}, status_code=503, headers={"Retry-After": "60"})


@app.post("/invoice")
async def invoice(req: InvoiceRequest):
    """A payment request for THIS agent's wallet, with a fresh random id. No network needed."""
    amount_txt = amount_text(req.amount)
    if amount_txt is None:
        return bad("amount must be a plain positive number like 0.5")
    args = ["invoice", f"--amount={amount_txt}"]
    if req.label is not None:
        if len(req.label) > 64 or not req.label.isprintable():
            return bad("label: up to 64 printable characters")
        args.append(f"--label={req.label}")               # one argument: a label can never be an option
    code, res = await run_script(args, 60)               # no wallet lock: invoices do not touch the chain or ledger
    if code == 0 and res and res.get("invoice"):
        return JSONResponse({"ok": True, "invoice": res["invoice"], "invoice_id": res.get("invoice_id"),
                             "amount": amount_txt, "label": req.label,
                             "detail": "give `invoice` to the payer; then GET /received?invoice=<invoice_id> and "
                                       "deliver only when paid_final is true"})
    res = res or {"status": "failed", "detail": "no answer"}
    return JSONResponse({"ok": False, **res}, status_code=400 if code == 4 else 502)


@app.get("/received")
async def received(invoice: Optional[str] = None):
    """Was this invoice (one this wallet issued) paid? `paid_final` true = deliver. Only one invoice per call."""
    if not ap.valid_ref(invoice):
        return bad("invoice: the invoice_id returned by POST /invoice")
    async with wallet_lock:
        code, res = await run_script(["received", f"--invoice={invoice}"], BALANCE_TIMEOUT)
    if code == 0 and res:
        for p in res.get("payments") or []:
            if p.get("tx_id"):
                p["tx_id"] = p["tx_id"][:16]            # enough to recognise it; full ids stay in the wallet
        return JSONResponse({"ok": True, **res})
    res = res or {"status": "failed", "detail": "no answer"}
    return JSONResponse({"ok": False, **res}, status_code=400 if code == 4 else 503, headers={"Retry-After": "60"})


@app.post("/send")
async def send(req: SendRequest):
    # ---- either an invoice from the payee, or to_address + amount + ref (they must agree if both are given)
    if req.invoice is not None:
        inv = ap.parse_invoice(req.invoice)
        if not inv:
            return bad("invoice must be a Latens invoice: latens:ADDRESS?amount=X&id=REF")
        given_amt = amount_text(req.amount) if req.amount is not None else None
        if ((req.to_address and req.to_address.lower() != inv["to"]) or
                (req.amount is not None and (given_amt is None or (inv["amount"] and Decimal(given_amt) != Decimal(inv["amount"])))) or
                (req.ref and inv["id"] and req.ref != inv["id"])):
            return bad("to_address / amount / ref disagree with the invoice")
        to_address, amount_txt, ref = inv["to"], inv["amount"] or given_amt, inv["id"] or req.ref
        if amount_txt is None:
            return bad("this invoice has no amount: add amount")
        if ref is None:
            return bad("this invoice has no id: add ref")
    else:
        to_address, amount_txt, ref = req.to_address, amount_text(req.amount), req.ref
        if to_address is None or ref is None or req.amount is None:
            return bad("give either invoice, or to_address + amount + ref")
        if amount_txt is None:
            return bad("amount must be a plain positive number like 0.25 (digits and one dot, no exponent)")
    amount = Decimal(amount_txt)
    to_address = ap.plain_address(to_address)
    if to_address is None:
        return bad("to_address must be a Latens mainnet address: 128 hex characters, or the ltnsm... form without a typo")
    if not ap.valid_ref(ref):
        return bad("ref: 1-16 letters, digits, . _ - (starting with a letter or digit), and not a word the Latens program "
                   "uses itself")
    to = to_address.lower()
    req_ref = ref

    async with wallet_lock:
        cfg = ledger_cfg()
        try:
            limit = ap.load_rules(HERE / "agent_payment.conf").daily_limit
            led = read_ledger(cfg)
            led.check_clock()
        except (ap.LedgerError, ValueError, OSError) as e:
            return JSONResponse({"ok": False, "status": "stopped", "error": f"payments are stopped: {e}"}, status_code=503)
        if LOWER_LIMIT is not None:
            limit = min(limit, Decimal(LOWER_LIMIT))
        prev = led.blocking(req_ref)
        if prev:
            same_to = prev.to == to[:8] + "..." + to[-6:]
            if not (same_to and prev.amount == amount):
                return JSONResponse({"ok": False, "status": "ref_conflict",
                                     "error": f"ref {req_ref} was already used for a different payment "
                                              f"({prev.amount} to {prev.to}); use a new ref"},
                                    status_code=409)
            if prev.status == "submitted" and prev.tx_id:
                return JSONResponse({"ok": True, "status": "already_sent", "tx_hash": prev.tx_id,
                                     "detail": f"ref {req_ref} was already paid; nothing new was sent"})
            return JSONResponse({"ok": False, "status": prev.status, "tx_hash": prev.tx_id,
                                 "detail": f"ref {req_ref} was already started and its outcome is not confirmed "
                                           f"({prev.status}). Do NOT pay again; check /balance later."},
                                status_code=202)

        if time.time() < hang_until:
            return JSONResponse({"ok": False, "status": "paused",
                                 "error": "an earlier payment did not answer in time; new sends are paused for a few "
                                          "minutes so it cannot overlap"},
                                status_code=503, headers={"Retry-After": str(int(hang_until - time.time()) + 1)})

        # A quick answer with its own HTTP status. agent_payment.py makes the binding check, under the ledger lock.
        spent = led.spent_last_24h()
        if spent + amount + FEE > limit:
            return JSONResponse({"ok": False, "status": "daily_limit",
                                 "error": f"daily limit {limit} LTNS: {spent} already spent in the last 24 h; "
                                          f"this payment ({amount} + fee {FEE}) would go over"},
                                status_code=429)

        code, res = await run_script(["send", f"--to={to}", f"--amount={amount_txt}", f"--ref={req_ref}",
                                      f"--daily-limit={limit}"], SEND_TIMEOUT, is_send=True)
        try:
            after = read_ledger(cfg).blocking(req_ref)
            started, after_tx = after is not None, after.tx_id if after else None
        except (ap.LedgerError, OSError):
            started, after_tx = True, None                       # cannot tell: say "unknown", never "safe to try again"

    if res is not None and code in (0, 2, 3, 4):
        status_code = {0: 200, 2: 202, 3: 202, 4: 400}[code]
        return JSONResponse({"ok": code == 0, "tx_hash": res.get("tx_id"), **res}, status_code=status_code)
    if started:
        # The payment script crashed or answered oddly AFTER it started: money may have moved.
        return JSONResponse({"ok": False, "status": "unknown", "tx_hash": after_tx,
                             "detail": "the payment was started but its result is unknown. Do NOT pay again; check "
                                       "/balance later. Retrying the same ref is safe."}, status_code=202)
    if res and BUSY_TEXT in str(res.get("detail", "")):
        return JSONResponse({"ok": False, "status": "busy", "error": "the wallet is busy; try again shortly"},
                            status_code=503, headers={"Retry-After": "30"})
    res = res or {"status": "failed", "detail": "agent_payment.py gave no answer"}
    return JSONResponse({"ok": False, "tx_hash": res.get("tx_id"), **res,
                         "note": "nothing was started for this ref; it is safe to try again"}, status_code=502)
