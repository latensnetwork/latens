#!/usr/bin/env python3
"""Builds the immutable Day-1 genesis.json for Latens Mainnet Beta (v0.9.6).  RUN THIS ON YOUR MAC.

  python3 make_genesis.py --latens ./latens --out-dir ./genesis-out

Wallets and keys it makes (secret files stay in --out-dir, mode 0600):
  FOUNDER-COLD.wallet     Wallet #1 (stays on your Mac). Receives the 500,000 LTNS founder allocation,
                          released BY THE CHAIN: nothing for 12 months, then 8 quarterly tranches of
                          62,500 LTNS. Holds NOTHING else and is not used to pay validators.
  VALIDATOR-REWARDS-COLD.wallet
                          Its own wallet, separate from founder and treasury. By default it is the reward
                          wallet for every validator (the 57% of fees each block proposer earns). Only its
                          public address is in genesis.json; the key never goes on a validator server.
                          Give each validator its own --validator-reward-address to override.
  TREASURY-COLD.wallet    Cold. Holds the 750,000 LTNS liquid treasury AND is the treasury_address that
                          receives the 500,000 LTNS quarterly vault release. Split its key with
                          split_key.py (3-of-5 board) right after launch; see TREASURY-SPLIT-GUIDE.md.
  SWAP-HOT.wallet         Wallet #2. The ONLY wallet that goes on the sync server `s`. Gets 200,000 LTNS.
  VOUCHER-ISSUER.key      Signs one-time early-claim vouchers (5 LTNS each, first 10,000 claims). Its
                          public half goes in genesis.json (voucher_public_key). UNLIKE the other secret
                          files above, a COPY of this one must go on the swap server too (set
                          CLAIM_VOUCHER_KEY in swap.env), so the "Get my free LTNS" button can mint codes
                          on demand; keep the original offline as well. This is a smaller risk than the
                          other keys: the chain itself caps what this key can ever mint at the 50,000 LTNS
                          claim pool (10,000 claims x 5 LTNS), so a stolen copy can cost at most that.

Numbers (the chain refuses any other total): genesis notes 950,000 LTNS = treasury 750,000 + swap 200,000.
The chain itself holds the other 50,000 (early-claim pool), the 500,000 founder vesting and the
73,500,000 vault. 950,000 + 50,000 + 500,000 + 73,500,000 = 75,000,000.
It then runs `latens genesis-check` (prints genesis id, circuit fingerprint and claim settings).
It refuses to overwrite an existing genesis.json. Standard library only.
"""
import argparse, hashlib, json, os, re, stat, subprocess, sys, time
from decimal import Decimal, getcontext

getcontext().prec = 40
GRAINS = 10**9
HEX128 = re.compile(r"^[0-9a-fA-F]{128}$")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def ltns_str(grains: int) -> str:
    """Exact decimal LTNS string the genesis file wants: '90000' or '0.5' (no exponent)."""
    whole, frac = divmod(grains, GRAINS)
    return str(whole) if frac == 0 else f"{whole}.{frac:09d}".rstrip("0")


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd[:3])} ...\n{r.stdout}{r.stderr}")
    return r.stdout + r.stderr


def keygen(binary, kind, out, label):
    if os.path.exists(out):
        sys.exit(f"{out} already exists; refusing to overwrite a key file")
    text = run([binary, "keygen", kind, "--out", out])
    want = {"wallet": "address", "validator": "public_key", "voucher": "voucher_public_key"}[kind]
    m = re.search(rf"^{want}\s+([0-9a-fA-F]+)\s*$", text, re.M)
    if not m:
        sys.exit(f"could not read the {label} {want} from: {text!r}")
    os.chmod(out, stat.S_IRUSR | stat.S_IWUSR)
    return m.group(1).lower()


GENESIS_SUPPLY = 950_000  # must equal GENESIS_CIRCULATING_GRAINS in chain.rs (treasury + swap notes)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--latens", required=True, help="path to the latens program")
    ap.add_argument("--out-dir", default="genesis-out")
    ap.add_argument("--hot-ltns", default="200000", help="LTNS the hot swap wallet gets at genesis (default 200000)")
    ap.add_argument("--chain-id", default="latens-mainnet-beta-1")
    ap.add_argument("--slot-secs", type=int, default=30)
    ap.add_argument("--genesis-time", type=int, help="unix seconds (default: one hour from now)")
    ap.add_argument("--validator-pubkey", action="append", default=[], help="64 hex chars; give it 3 times")
    ap.add_argument("--validators", type=int, default=3)
    ap.add_argument("--validator-reward-address", action="append", default=[],
                    help="128 hex; reward wallet for validator 1, 2, 3 in order (give it once per validator). Default: the VALIDATOR-REWARDS-COLD wallet for all")
    ap.add_argument("--validator-rewards-address", help="use an existing wallet address as the shared validator rewards wallet instead of making one")
    ap.add_argument("--founder-address", help="use an existing wallet address instead of making one")
    ap.add_argument("--treasury-address", help="use an existing wallet address instead of making one")
    ap.add_argument("--hot-address", help="use an existing wallet address instead of making one")
    ap.add_argument("--voucher-pubkey", help="64 hex: use an existing claim-issuer public key instead of making one")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    a = ap.parse_args()

    if not os.access(a.latens, os.X_OK):
        sys.exit(f"{a.latens} is not an executable program")
    try:
        hot = Decimal(a.hot_ltns) * GRAINS
        if hot != hot.to_integral_value() or hot <= 0:
            raise ValueError("--hot-ltns must be a positive whole number of grains")
        hot_g = int(hot)
    except (ValueError, ArithmeticError) as e:
        sys.exit(f"error: {e}")
    total_g = GENESIS_SUPPLY * GRAINS
    if hot_g >= total_g:
        sys.exit("error: hot wallet amount must be smaller than the genesis supply")
    cold_g = total_g - hot_g
    if len(a.validator_pubkey) not in (0, a.validators):
        sys.exit(f"give exactly {a.validators} --validator-pubkey values, or none to generate them here")

    out = os.path.abspath(a.out_dir)
    os.makedirs(out, mode=0o700, exist_ok=True)
    os.chmod(out, 0o700)
    gpath = os.path.join(out, "genesis.json")
    if os.path.exists(gpath):
        sys.exit(f"{gpath} already exists. A genesis can never be changed once nodes use it; start a new --out-dir for a new network.")

    print(f"Founder (cold, vesting by the chain):  500,000 LTNS over 36 months (12-month cliff, then 8 x 62,500)")
    print(f"Treasury (cold):   {ltns_str(cold_g)} LTNS at genesis + 500,000 LTNS every quarter from the vault")
    print("Validator rewards: own wallet (VALIDATOR-REWARDS-COLD), separate from founder and treasury; gets the 57% fee share, no LTNS at genesis")
    print("Early claims:      50,000 LTNS pool (10,000 x 5 LTNS), held by the chain; needs signed vouchers")
    print(f"Swap wallet (hot): {ltns_str(hot_g)} LTNS at genesis")
    print(f"Genesis total:     {ltns_str(total_g)} LTNS     Validators: {a.validators}   slot {a.slot_secs}s   chain_id {a.chain_id}")
    if not a.yes and input("Create the wallets and genesis.json with these numbers? [y/N] ").strip().lower() != "y":
        sys.exit("Cancelled. Nothing was created.")

    def wallet(given, fname, label):
        return (given or "").lower() or keygen(a.latens, "wallet", os.path.join(out, fname), label)

    founder = wallet(a.founder_address, "FOUNDER-COLD.wallet", "founder")
    treasury = wallet(a.treasury_address, "TREASURY-COLD.wallet", "treasury")
    hotw = wallet(a.hot_address, "SWAP-HOT.wallet", "swap")
    valrewards = None
    if not a.validator_reward_address:
        valrewards = wallet(a.validator_rewards_address, "VALIDATOR-REWARDS-COLD.wallet", "validator rewards")
    for name, v in (("founder", founder), ("treasury", treasury), ("swap", hotw)):
        if not HEX128.match(v):
            sys.exit(f"{name} address must be 128 hex characters")
    if len({founder, treasury, hotw}) != 3:
        sys.exit("founder, treasury and swap must be three different wallets")
    if valrewards is not None:
        if not HEX128.match(valrewards):
            sys.exit("validator rewards address must be 128 hex characters")
        if valrewards in (founder, treasury, hotw):
            sys.exit("the validator rewards wallet must be different from founder, treasury and swap")

    rewards = [r.lower() for r in a.validator_reward_address]
    if rewards and len(rewards) != a.validators:
        sys.exit(f"give --validator-reward-address exactly {a.validators} times, or not at all")
    for r in rewards:
        if not HEX128.match(r):
            sys.exit("every --validator-reward-address must be 128 hex characters")
    if not rewards:
        rewards = [valrewards] * a.validators
    voucher_pk = (a.voucher_pubkey or "").lower()
    if not voucher_pk:
        voucher_pk = keygen(a.latens, "voucher", os.path.join(out, "VOUCHER-ISSUER.key"), "voucher issuer")
    if not HEX64.match(voucher_pk):
        sys.exit("voucher public key must be 64 hex characters")

    pubs = [p.lower() for p in a.validator_pubkey]
    generated = []
    if not pubs:
        vdir = os.path.join(out, "validator-keys")
        os.makedirs(vdir, mode=0o700, exist_ok=True)
        for i in range(a.validators):
            kp = os.path.join(vdir, f"validator-{i}.key")
            pubs.append(keygen(a.latens, "validator", kp, f"validator {i}"))
            generated.append(kp)
    for p in pubs:
        if not HEX64.match(p):
            sys.exit(f"validator public key must be 64 hex characters: {p}")
    if len(set(pubs)) != len(pubs):
        sys.exit("validator public keys must all be different")

    genesis = {
        "chain_id": a.chain_id,
        "genesis_time": a.genesis_time if a.genesis_time else int(time.time()) + 3600,
        "slot_secs": a.slot_secs,
        "validators": [{"public_key": p, "reward_address": r} for p, r in zip(pubs, rewards)],
        "treasury_address": treasury,
        "founder_address": founder,
        "voucher_public_key": voucher_pk,
        "allocations": [
            {"address": treasury, "amount_ltns": ltns_str(cold_g)},
            {"address": hotw, "amount_ltns": ltns_str(hot_g)},
        ],
    }
    total = sum(int(Decimal(x["amount_ltns"]) * GRAINS) for x in genesis["allocations"])
    if total != total_g:
        sys.exit("allocations do not total the genesis supply; nothing written")
    with open(gpath, "x") as f:
        f.write(json.dumps(genesis, indent=2) + "\n")

    print("\nChecking the file with the program itself (this also prints the circuit fingerprint)...")
    check = run([a.latens, "genesis-check", "--genesis", gpath])
    print(check.strip())
    digest = hashlib.sha256(open(gpath, "rb").read()).hexdigest()
    summary = (
        f"Latens genesis\n  file: genesis.json\n  sha256: {digest}\n  chain_id: {a.chain_id}\n"
        f"  founder (cold, 500,000 LTNS vested by the chain): {founder[:16]}...\n"
        f"  claim issuer public key: {voucher_pk[:16]}... (early claims: 10,000 x 5 LTNS)\n"
        f"  validator reward wallets: {len(set(rewards))} distinct ({'shared VALIDATOR-REWARDS-COLD' if valrewards else 'per-validator addresses given'}): {rewards[0][:16]}...\n"
        f"  treasury (cold): {ltns_str(cold_g)} LTNS + quarterly vault -> {treasury[:16]}...\n"
        f"  swap wallet (hot): {ltns_str(hot_g)} LTNS -> {hotw[:16]}...\n\n{check.strip()}\n"
    )
    open(os.path.join(out, "GENESIS-SUMMARY.txt"), "w").write(summary)
    print(f"\nWrote {gpath}\nsha256 {digest}")
    print("\nNEXT STEPS")
    print(" 1. Back up FOUNDER-COLD.wallet, TREASURY-COLD.wallet, VALIDATOR-REWARDS-COLD.wallet (if made) and VOUCHER-ISSUER.key to offline storage NOW. There is no seed phrase; lose the file, lose the coins.")
    print(" 2. FOUNDER-COLD.wallet, TREASURY-COLD.wallet and VALIDATOR-REWARDS-COLD.wallet must NEVER go on a server. SWAP-HOT.wallet goes on sync server s ONLY. genesis.json (public) goes everywhere. VOUCHER-ISSUER.key is the one exception: put a COPY on the swap server (CLAIM_VOUCHER_KEY in swap.env) so automatic claims work, and also keep the original offline; it can mint at most the 50,000 LTNS claim pool.")
    print("    Then split TREASURY-COLD.wallet with split_key.py (see TREASURY-SPLIT-GUIDE.md).")
    if generated:
        print(" 3. Copy validator-keys/validator-0.key to server v0 ONLY, -1 to v1 ONLY, -2 to v2 ONLY, then delete them from this Mac (or keep one offline backup).")
    else:
        print(" 3. Each validator key stays on the server that made it.")
    print(" 4. Publish GENESIS-SUMMARY.txt (genesis id, sha256 and fingerprint) with the release.")


if __name__ == "__main__":
    main()
