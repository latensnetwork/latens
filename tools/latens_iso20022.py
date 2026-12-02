#!/usr/bin/env python3
"""Turn your Latens received-payments list into an ISO 20022-style statement file (camt.054 layout).

This is an OFF-CHAIN export tool. It does not touch the wallet, the chain or any key. You run the
wallet command yourself, it prints your payments, and this script reshapes that text into XML that an
accountant or a bank-side tool can read:

    latens wallet --key me.wallet --genesis G ... received --json > received.json
    python3 latens_iso20022.py received.json > latens-statement.xml

Privacy: the file holds only what you already know about your own incoming payments: the amount, the
payment reference you chose (the invoice id), the public transaction id, the block number and whether
the block is final. It holds NO addresses, NO names and NO keys. You choose a free-text account label.
Whoever you give the file to learns exactly those payments and nothing else about your wallet.

Honest limits: the layout follows camt.054 (Bank To Customer Debit Credit Notification). It has NOT been
validated against a bank's schema, and ISO 20022 has no currency code for LTNS, so amounts use the
ISO 4217 code XXX ("no currency") and the asset name is written in the entry text. This is "ISO 20022-style",
not "ISO 20022 certified". Do not describe it as certified.
"""
import argparse, json, re, sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

NS = "urn:iso:std:iso:20022:tech:xsd:camt.054.001.08"
REF_RE = re.compile(r"^[A-Za-z0-9._-]{1,16}$")
TX_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")


def clean_label(s: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", " ", s).strip()
    return s[:70] or "latens-wallet"  # camt Max70Text


def read_rows(text: str):
    """Accepts the JSON that `received --json` prints (a list); skips lines that are not JSON."""
    for line in text.splitlines()[::-1]:
        line = line.strip()
        if line.startswith("["):
            rows = json.loads(line)
            break
    else:
        raise ValueError("no JSON list found. Run the wallet's `received --json` command and save its output.")
    out = []
    for r in rows:
        amount = Decimal(str(r["amount"]))
        if amount <= 0 or not amount.is_finite():
            raise ValueError(f"bad amount {r['amount']!r}")
        inv = str(r.get("invoice", "") or "")
        if inv and not REF_RE.match(inv):
            raise ValueError(f"bad invoice reference {inv!r}")
        tx = str(r["tx"])
        if not TX_RE.match(tx):
            raise ValueError("bad transaction id")
        out.append({"block": int(r["block"]), "amount": amount, "invoice": inv, "tx": tx.lower(), "final": bool(r.get("final"))})
    return out


def build_xml(rows, label="latens-wallet", now=None, only_final=False):
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = [r for r in rows if r["final"] or not only_final]
    parts = ['<?xml version="1.0" encoding="UTF-8"?>', f'<Document xmlns="{NS}">', "  <BkToCstmrDbtCdtNtfctn>",
             f"    <GrpHdr><MsgId>LTNS-{now.strftime('%Y%m%d%H%M%S')}</MsgId><CreDtTm>{stamp}</CreDtTm></GrpHdr>",
             f"    <Ntfctn><Id>LTNS-NTFCTN-{now.strftime('%Y%m%d%H%M%S')}</Id><CreDtTm>{stamp}</CreDtTm>",
             f"      <Acct><Id><Othr><Id>{escape(clean_label(label))}</Id></Othr></Id></Acct>"]
    for i, r in enumerate(rows, 1):
        amt = format(r["amount"].normalize(), "f")
        status = "final" if r["final"] else "not final yet"
        e2e = escape(r["invoice"]) if r["invoice"] else "NOTPROVIDED"
        parts += [
            "      <Ntry>",
            f"        <NtryRef>{i}</NtryRef>",
            f'        <Amt Ccy="XXX">{amt}</Amt>',
            "        <CdtDbtInd>CRDT</CdtDbtInd>",
            f"        <Sts><Cd>{'BOOK' if r['final'] else 'PDNG'}</Cd></Sts>",
            f"        <AcctSvcrRef>{r['tx']}</AcctSvcrRef>",
            f"        <NtryDtls><TxDtls><Refs><EndToEndId>{e2e}</EndToEndId><TxId>{r['tx']}</TxId></Refs></TxDtls></NtryDtls>",
            f"        <AddtlNtryInf>Asset LTNS (Latens), amount {amt}, block {r['block']}, {status}</AddtlNtryInf>",
            "      </Ntry>",
        ]
    parts += ["    </Ntfctn>", "  </BkToCstmrDbtCdtNtfctn>", "</Document>", ""]
    return "\n".join(parts)


def selftest():
    sample = ('noise line\n[{"block":12,"amount":"12.5","grains":12500000000,"invoice":"trade-5","tx":"ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12","final":true},'
              '{"block":15,"amount":"0.000000001","grains":1,"invoice":"","tx":"00112233445566778899aabbccddeeff","final":false}]')
    rows = read_rows(sample); assert len(rows) == 2
    xml = build_xml(rows, "Shop <&> \x07till", now=datetime(2026, 11, 22, 12, 0, 0, tzinfo=timezone.utc))
    root = ET.fromstring(xml)  # well-formed, even with hostile label text
    ns = {"d": NS}
    ents = root.findall(".//d:Ntry", ns); assert len(ents) == 2
    assert ents[0].find("d:Amt", ns).text == "12.5" and ents[0].find("d:Amt", ns).get("Ccy") == "XXX"
    assert ents[1].find("d:Amt", ns).text == "0.000000001"
    assert ents[0].find(".//d:EndToEndId", ns).text == "trade-5" and ents[1].find(".//d:EndToEndId", ns).text == "NOTPROVIDED"
    assert ents[0].find("d:Sts/d:Cd", ns).text == "BOOK" and ents[1].find("d:Sts/d:Cd", ns).text == "PDNG"
    assert "<&>" not in xml and "\x07" not in xml
    only = ET.fromstring(build_xml(rows, only_final=True)).findall(".//d:Ntry", ns); assert len(only) == 1
    # privacy: nothing that looks like an address (128 hex) or a key can appear
    assert not re.search(r"[0-9a-f]{100,}", xml) and "latens-proof1" not in xml and "view" not in xml.lower()
    for bad in ('[{"block":1,"amount":"-5","invoice":"","tx":"ab12cd34ef56ab12","final":true}]',
                '[{"block":1,"amount":"5","invoice":"<x>","tx":"ab12cd34ef56ab12","final":true}]',
                '[{"block":1,"amount":"5","invoice":"","tx":"zz","final":true}]', "no json here"):
        try: read_rows(bad); raise SystemExit("should have refused: " + bad)
        except (ValueError, KeyError, InvalidOperation, json.JSONDecodeError): pass
    assert build_xml([], now=datetime(2026, 1, 1, tzinfo=timezone.utc)).count("<Ntry>") == 0
    print("selftest ok")


def main():
    ap = argparse.ArgumentParser(description="Latens received payments -> ISO 20022-style (camt.054) XML")
    ap.add_argument("input", nargs="?", help="file with the output of `received --json` (default: standard input)")
    ap.add_argument("--label", default="latens-wallet", help="free-text account label (no address is ever written)")
    ap.add_argument("--only-final", action="store_true", help="leave out payments whose block is not final yet")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    text = open(a.input).read() if a.input else sys.stdin.read()
    try:
        sys.stdout.write(build_xml(read_rows(text), a.label, only_final=a.only_final))
    except (ValueError, KeyError, InvalidOperation, json.JSONDecodeError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
