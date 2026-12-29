#!/usr/bin/env python3
"""
latens_api.py - a local REST API so AI agents can pay with Latens over HTTP.

It does NOT call `latens` directly. It calls agent_payment.py (same folder), which already handles the real CLI
flags (the wallet is `--key`, not `--wallet`), Tor, the passphrase, the per-payment limit, the never-pay-twice
ledger and the secret-safe logging, and was tested on mainnet. This file adds HTTP, a bearer token and the
global daily limit.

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
             400 bad request | 401 no/wrong token | 409 ref reused differently | 429 daily limit | 503 busy/unavailable

Run (from the folder that holds latens and agent_payment.py), ONE worker only:
    python3 -m uvicorn latens_api:app --host 127.0.0.1 --port 8000
The token is read from LATENS_API_TOKEN, or created once in api_token.txt (owner-only) next to this file.
"""
import asyncio, json, os, secrets, signal, stat, sys, time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional, Union

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, StrictFloat, StrictInt, StrictStr

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "agent_payment.py"
WALLET = Path(os.environ.get("LATENS_AGENT_WALLET", HERE / "agent-wallet.dat")).resolve()
DAILY_LIMIT = Decimal(os.environ.get("LATENS_API_DAILY_LIMIT", "5000"))   # global: every caller, every agent
FEE = Decimal("0.01")                                                     # agent_payment.py's default fee
SEND_TIMEOUT = 200          # agent_payment.py gives the CLI 120 s; this outer limit only catches a hang
BALANCE_TIMEOUT = 330       # first sync over Tor can take ~5 min
HANG_PAUSE = 600            # after an outer timeout, refuse new sends for 10 min (a stuck CLI may still be running)
ALLOWED_HOSTS = {"127.0.0.1:8000", "localhost:8000", "127.0.0.1", "localhost"}
BUSY_TEXT = "another agent_payment.py run is using this wallet"

sys.path.insert(0, str(HERE))
import agent_payment as ap   # noqa: E402  (reuses its validation and its ledger for the daily total)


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
    if not txt.isascii() or not ap.AMOUNT_RE.match(txt) or Decimal(txt) <= 0:
        return None
    return txt


@app.middleware("http")
async def guard(request: Request, call_next):
    # 1) Host allowlist blocks DNS rebinding. 2) The token is checked before the body is even read.
    if request.headers.get("host", "") not in ALLOWED_HOSTS:
        return JSONResponse({"ok": False, "error": "forbidden host"}, status_code=403)
    auth = request.headers.get("authorization", "").encode("utf-8", "replace")
    if not secrets.compare_digest(auth, AUTH_OK):
        return JSONResponse({"ok": False, "error": "missing or wrong token"}, status_code=401)
    return await call_next(request)


def bad(msg: str, code: int = 400) -> JSONResponse:
    return JSONResponse({"ok": False, "status": "bad_input", "error": msg}, status_code=code)


async def run_script(args, timeout: int, is_send: bool = False) -> tuple:
    """Runs agent_payment.py and returns (exit_code or None, parsed JSON or None). Never raises for a timeout."""
    global hang_until
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(SCRIPT), *args, "--wallet", str(WALLET),
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        cwd=str(HERE), start_new_session=True)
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
    args = ["invoice", "--amount", amount_txt]
    if req.label is not None:
        if len(req.label) > 64 or not req.label.isprintable():
            return bad("label: up to 64 printable characters")
        args += ["--label", req.label]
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
    if invoice is None or not ap.REF_RE.match(invoice) or invoice in ap.ACTIONS:
        return bad("invoice: the invoice_id returned by POST /invoice")
    async with wallet_lock:
        code, res = await run_script(["received", "--invoice", invoice], BALANCE_TIMEOUT)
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
    if not ap.REF_RE.match(ref) or ref in ap.ACTIONS:
        return bad("ref: 1-16 letters, digits, . _ - (starting with a letter or digit)")
    to = to_address.lower()
    req_ref = ref

    async with wallet_lock:
        cfg = ledger_cfg()
        prev = ap.latest_by_ref(cfg).get(req_ref)
        if prev and prev.get("status") in ap.SPENDING_STATUSES:
            same_to = prev.get("to", "") == to[:8] + "..." + to[-6:]
            try:
                same_amount = Decimal(str(prev.get("amount"))) == amount
            except InvalidOperation:
                same_amount = False
            if not (same_to and same_amount):
                return JSONResponse({"ok": False, "status": "ref_conflict",
                                     "error": f"ref {req_ref} was already used for a different payment "
                                              f"({prev.get('amount')} to {prev.get('to')}); use a new ref"},
                                    status_code=409)
            if prev.get("status") == "submitted" and prev.get("tx_id"):
                return JSONResponse({"ok": True, "status": "already_sent", "tx_hash": prev["tx_id"],
                                     "detail": f"ref {req_ref} was already paid; nothing new was sent"})
            return JSONResponse({"ok": False, "status": prev.get("status"), "tx_hash": prev.get("tx_id"),
                                 "detail": f"ref {req_ref} was already started and its outcome is not confirmed "
                                           f"({prev.get('status')}). Do NOT pay again; check /balance later."},
                                status_code=202)

        if time.time() < hang_until:
            return JSONResponse({"ok": False, "status": "paused",
                                 "error": "an earlier payment did not answer in time; new sends are paused for a few "
                                          "minutes so it cannot overlap"},
                                status_code=503, headers={"Retry-After": str(int(hang_until - time.time()) + 1)})

        spent = ap.spent_last_24h(cfg)
        if spent + amount + FEE > DAILY_LIMIT:
            return JSONResponse({"ok": False, "status": "daily_limit",
                                 "error": f"daily limit {DAILY_LIMIT} LTNS: {spent} already spent in the last 24 h; "
                                          f"this payment ({amount} + fee {FEE}) would go over"},
                                status_code=429)

        code, res = await run_script(["send", "--to", to, "--amount", amount_txt, "--ref", req_ref], SEND_TIMEOUT, is_send=True)
        after = ap.latest_by_ref(ledger_cfg()).get(req_ref)

    if res is not None and code in (0, 2, 3, 4):
        status_code = {0: 200, 2: 202, 3: 202, 4: 400}[code]
        return JSONResponse({"ok": code == 0, "tx_hash": res.get("tx_id"), **res}, status_code=status_code)
    if after and after.get("status") in ap.SPENDING_STATUSES:
        # The payment script crashed or answered oddly AFTER it started: money may have moved.
        return JSONResponse({"ok": False, "status": "unknown", "tx_hash": after.get("tx_id"),
                             "detail": "the payment was started but its result is unknown. Do NOT pay again; check "
                                       "/balance later. Retrying the same ref is safe."}, status_code=202)
    if res and BUSY_TEXT in str(res.get("detail", "")):
        return JSONResponse({"ok": False, "status": "busy", "error": "the wallet is busy; try again shortly"},
                            status_code=503, headers={"Retry-After": "30"})
    res = res or {"status": "failed", "detail": "agent_payment.py gave no answer"}
    return JSONResponse({"ok": False, "tx_hash": res.get("tx_id"), **res,
                         "note": "nothing was started for this ref; it is safe to try again"}, status_code=502)
