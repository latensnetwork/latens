#!/usr/bin/env python3
"""Split an Latens wallet file into pieces; any K of N pieces rebuild it, fewer than K reveal NOTHING.

RUN THIS ONLY ON AN OFFLINE COMPUTER (your Mac with Wi-Fi off is fine). Standard library only.

  python3 split_key.py split   --wallet TREASURY-COLD.wallet --threshold 3 --shares 5 --out-dir shares/
  python3 split_key.py combine --out rebuilt.wallet  share-1.txt share-3.txt share-5.txt
  python3 split_key.py check   share-1.txt share-3.txt share-5.txt     (rebuilds in memory, writes nothing)

Method: Shamir secret sharing, byte by byte, over GF(256). Each share is one line of text.
Each share carries a short checksum (catches typos) and a short fingerprint of the wallet
(confirms a rebuild is correct). Neither lets anyone guess the key.
"""
import argparse, hashlib, os, secrets, stat, sys

PREFIX = "LTNSS1"


# ---- GF(256), AES polynomial 0x11b ----
def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def ginv(a):
    if a == 0:
        raise ZeroDivisionError
    r, base, e = 1, a, 254  # a^254 = a^-1 in GF(256)
    while e:
        if e & 1:
            r = gmul(r, base)
        base = gmul(base, base)
        e >>= 1
    return r


def eval_poly(coefs, x):
    y = 0
    for c in reversed(coefs):  # Horner
        y = gmul(y, x) ^ c
    return y


def fp(secret: bytes) -> str:
    return hashlib.sha256(b"latens-split-fp" + secret).hexdigest()[:8]


def chk(body: str) -> str:
    return hashlib.sha256(body.encode()).hexdigest()[:6]


def split(secret: bytes, k: int, n: int):
    if not (2 <= k <= n <= 255):
        raise ValueError("need 2 <= threshold <= shares <= 255")
    polys = [[b] + [secrets.randbelow(256) for _ in range(k - 1)] for b in secret]
    out = []
    for x in range(1, n + 1):
        payload = bytes(eval_poly(p, x) for p in polys).hex()
        body = f"{PREFIX}-{k}of{n}-{x}-{payload}-{fp(secret)}"
        out.append(f"{body}-{chk(body)}")
    return out


def parse(line: str):
    line = line.strip()
    parts = line.split("-")
    if len(parts) != 6 or parts[0] != PREFIX:
        raise ValueError("this does not look like a share")
    body = "-".join(parts[:5])
    if chk(body) != parts[5]:
        raise ValueError(f"share {parts[2]} has a typo or damage (checksum does not match)")
    k, n = parts[1].split("of")
    return int(k), int(n), int(parts[2]), bytes.fromhex(parts[3]), parts[4]


def combine(lines):
    shares = [parse(l) for l in lines]
    k, n = shares[0][0], shares[0][1]
    if any((s[0], s[1], s[4]) != (k, n, shares[0][4]) for s in shares):
        raise ValueError("these shares belong to different wallets or splits")
    idx = [s[2] for s in shares]
    if len(set(idx)) != len(idx):
        raise ValueError("the same share was given twice")
    if len(shares) < k:
        raise ValueError(f"need {k} shares, got {len(shares)}")
    shares = shares[:k]
    length = len(shares[0][3])
    secret = bytearray()
    for pos in range(length):
        total = 0
        for i, (_, _, xi, yi, _) in enumerate(shares):
            num, den = 1, 1
            for j, (_, _, xj, _, _) in enumerate(shares):
                if i != j:
                    num = gmul(num, xj)
                    den = gmul(den, xi ^ xj)
            total ^= gmul(yi[pos], gmul(num, ginv(den)))
        secret.append(total)
    secret = bytes(secret)
    if fp(secret) != shares[0][4]:
        raise ValueError("the rebuilt wallet does not match its fingerprint: a share is wrong")
    return secret


def read_shares(paths):
    out = []
    for p in paths:
        with open(p) as f:
            for line in f:
                if line.strip().startswith(PREFIX):
                    out.append(line.strip())
                    break
            else:
                sys.exit(f"{p}: no share found in this file")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("split")
    s.add_argument("--wallet", required=True)
    s.add_argument("--threshold", type=int, default=3)
    s.add_argument("--shares", type=int, default=5)
    s.add_argument("--out-dir", default="shares")
    c = sub.add_parser("combine")
    c.add_argument("--out", required=True)
    c.add_argument("files", nargs="+")
    k = sub.add_parser("check")
    k.add_argument("files", nargs="+")
    a = ap.parse_args()
    try:
        if a.cmd == "split":
            secret = open(a.wallet, "rb").read()
            if not secret:
                sys.exit("the wallet file is empty")
            lines = split(secret, a.threshold, a.shares)
            # prove it works before handing anything out
            for pick in (lines[: a.threshold], lines[-a.threshold :]):
                assert combine(pick) == secret
            os.makedirs(a.out_dir, mode=0o700, exist_ok=True)
            for i, line in enumerate(lines, 1):
                path = os.path.join(a.out_dir, f"treasury-share-{i}-of-{a.shares}.txt")
                if os.path.exists(path):
                    sys.exit(f"{path} already exists; refusing to overwrite")
                with open(path, "x") as f:
                    f.write(
                        f"LATENS TREASURY KEY: PIECE {i} OF {a.shares} (any {a.threshold} rebuild it)\n"
                        "Keep this private. Do NOT photograph, email, or store it online. Never give it to anyone but its holder.\n\n"
                        f"{line}\n"
                    )
                os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            print(f"Made {a.shares} pieces in {a.out_dir}/ ; any {a.threshold} rebuild the wallet, fewer reveal nothing.")
            print("Tested: two different groups of pieces both rebuilt the wallet exactly.")
            print("NEXT: give each piece to a DIFFERENT person, then delete the originals you do not need.")
        elif a.cmd == "combine":
            secret = combine(read_shares(a.files))
            if os.path.exists(a.out):
                sys.exit(f"{a.out} already exists; refusing to overwrite")
            with open(a.out, "xb") as f:
                f.write(secret)
            os.chmod(a.out, stat.S_IRUSR | stat.S_IWUSR)
            print(f"Rebuilt wallet written to {a.out}. Fingerprint matched. Delete it when you are done.")
        else:
            combine(read_shares(a.files))
            print("OK: these pieces rebuild the wallet correctly (nothing was written).")
    except (ValueError, AssertionError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
