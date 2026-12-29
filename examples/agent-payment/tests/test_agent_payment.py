#!/usr/bin/env python3
"""
Tests for agent_payment.py, latens_api.py and the two setup scripts, with a FAKE `latens` program.
No network, no Tor, no real wallet. The fake records every command line it is given.

    python3 tests/test_agent_payment.py            (from examples/agent-payment)

The HTTP API tests need  fastapi uvicorn httpx  and are skipped when those are missing.
"""
import fcntl, importlib.util, json, os, pty, shutil, signal, socket, subprocess, sys, tempfile, time, unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
ME, PAYEE, OTHER = "ab" * 64, "cd" * 64, "ef" * 64
WORDS = ("balance send claim received receipt verify-receipt move-all wallet update node keygen invoice address "
         "view-key watch supply quickstart version").split()

FAKE = r'''#!%s
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__)); a = sys.argv[1:]
def read(name, default):
    try: return open(os.path.join(here, name)).read().strip()
    except OSError: return default
def val(f): return a[a.index(f) + 1] if f in a else None
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"argv": a, "env": sorted(k for k in os.environ if k.startswith("LATENS"))}) + "\n")
mode, version = read("mode", "ok"), read("version", "0.9.12")
if a[0] == "version":
    if version == "none": sys.stderr.write("latens 0.9.11  (help text)\n"); sys.exit(2)
    print("latens " + version + "\nmain release key x"); sys.exit(0)
if a[0] == "address": print("%s"); sys.exit(0)
if a[0] == "invoice": print("latens:%s?amount=" + val("--amount") + "&id=" + val("--id")); sys.exit(0)
print("[wallet] online | height 9 | balance 1000 LTNS | pending sends 0")
if "--amount" not in a:
    if "--json" in a: print(read("rows", "[]"))
    sys.exit(0)
if mode == "fail": sys.stderr.write("error: InsufficientFunds\n"); sys.exit(1)
if mode == "killed": os.kill(os.getpid(), 9)
if mode == "odd": print("something new"); sys.exit(0)
if mode == "slow": time.sleep(4)
with open(os.path.splitext(val("--key"))[0] + ".sent", "a") as f: f.write("12" * 32 + " secret\n")
print("[wallet] submitted into the Dandelion stem (tor); pending until mined")
''' % (sys.executable, ME, ME)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="latens-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.d, True)
        for f in ("agent_payment.py", "latens_api.py"):
            shutil.copy(SRC / f, self.d / f)
        (self.d / "latens").write_text(FAKE)
        (self.d / "latens").chmod(0o755)
        (self.d / "network").mkdir()
        (self.d / "network" / "genesis.json").write_text("{}")
        (self.d / "network" / "peers.txt").write_text("a" * 56 + ".onion:9735\n--to\n")
        (self.d / "agent-wallet.dat").write_text("test")
        self.conf(max_amount="10", daily_limit="50", payees=[PAYEE])

    def conf(self, name="agent_payment.conf", **kw):
        (self.d / name).write_text(json.dumps(kw))

    def put(self, name, text):
        (self.d / name).write_text(text)

    def cli(self, *args, env=None):
        cp = subprocess.run([sys.executable, str(self.d / "agent_payment.py"), *args, "--tor-socks", "127.0.0.1:9050"],
                            capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})})
        lines = [l for l in cp.stdout.splitlines() if l.startswith("{")]
        return cp.returncode, (json.loads(lines[-1]) if lines else {"detail": cp.stdout + cp.stderr, "status": None})

    def pay(self, ref, amount="10", to=PAYEE, *more):
        return self.cli("send", f"--to={to}", f"--amount={amount}", f"--ref={ref}", *more)

    def argvs(self):
        p = self.d / "calls.jsonl"
        return [json.loads(l)["argv"] for l in p.read_text().splitlines()] if p.exists() else []

    def sends(self):
        return [a for a in self.argvs() if a[0] == "wallet" and "--amount" in a]

    def seed(self, *recs, raw=None):
        with (self.d / "agent_payments.jsonl").open("ab") as f:
            for r in recs:
                f.write(json.dumps(r).encode() + b"\n")
            if raw is not None:
                f.write(raw)

    def rec(self, ref, status, age=0.0, amount="10", **kw):
        return {"time": "2026-01-01T00:00:00+0000", "ts": time.time() - age, "ref": ref, "to": "cdcdcdcd...cdcdcd",
                "amount": amount, "fee": "0.01", "status": status, "tx_id": None, **kw}

    def refused(self, r, text=None):
        self.assertEqual(r[0], 4, r)
        self.assertEqual(r[1]["status"], "bad_input", r)
        if text:
            self.assertIn(text, r[1]["detail"])


class PaymentIds(Base):
    def test_program_words_are_never_a_payment_id(self):
        for w in WORDS:
            for v in (w, w.upper(), w.title(), w.replace("-", "_"), w.replace("-", ".")):
                if len(v) > 16:
                    continue
                with self.subTest(v):
                    self.refused(self.pay(v, "1"))
                    self.refused(self.cli("send", "--pay", f"latens:{PAYEE}?amount=1&id={v}"))
                    self.refused(self.cli("received", f"--invoice={v}"))
                    self.refused(self.cli("clear-ref", v), "usage")
        self.assertEqual(self.argvs(), [])

    def test_option_like_or_odd_ids_are_refused(self):
        for v in ("-x", "--to", "--json", "a b", "a=b", "a\n", "send\n", "", "a" * 17, "\u0661", ".x", "_x"):
            with self.subTest(repr(v)):
                self.refused(self.pay(v, "1"))
                self.refused(self.cli("send", "--pay", f"latens:{PAYEE}?amount=1", f"--ref={v}"))
                self.refused(self.cli("received", f"--invoice={v}"))
        self.assertEqual(self.argvs(), [])

    def check_shape(self, argv, action, ref):
        self.assertEqual(argv[-1], action)                                     # our own word is always last
        self.assertEqual([x for x in argv[1:] if x.lower() in WORDS], [action])
        self.assertNotIn(ref, argv)                                            # only its hex form is passed
        self.assertEqual(argv[argv.index("--invoice") + 1], ref.encode().hex().ljust(32, "0"))
        self.assertEqual(len([x for x in argv if x == "--to"]), 1 if action == "send" else 0)

    def test_command_line_shape(self):
        self.assertEqual(self.pay("order-17", "1")[0], 0)
        self.check_shape(self.sends()[0], "send", "order-17")
        code, inv = self.cli("invoice", "--amount", "0.5", "--label=--wallet")
        self.assertEqual(code, 0, inv)
        rows = [{"block": 1, "amount": "0.5", "invoice": inv["invoice_id"], "tx": "12" * 32, "final": True}]
        self.put("rows", json.dumps(rows))
        code, res = self.cli("received", "--invoice", inv["invoice_id"])
        self.assertTrue(code == 0 and res["paid_final"], res)
        self.check_shape(self.argvs()[-1], "received", inv["invoice_id"])

    def test_tor_address_cannot_be_an_option(self):
        for v in ("--to", "send", "-x:1", "a b:1"):
            cp = subprocess.run([sys.executable, str(self.d / "agent_payment.py"), "balance", f"--tor-socks={v}"],
                                capture_output=True, text=True, stdin=subprocess.DEVNULL)
            self.assertEqual(cp.returncode, 4, cp.stdout)
        self.assertEqual(self.argvs(), [])


class WalletVersion(Base):
    def test_old_or_unknown_program_cannot_send(self):
        for v in ("0.9.11", "0.9.8", "none", "0.9.12-rc1", "junk"):
            self.put("version", v)
            self.refused(self.pay("r1", "1"), "0.9.12")
        self.assertEqual(self.sends(), [])
        self.assertEqual(self.cli("balance")[0], 0)                            # looking is still allowed

    def test_newer_programs_can_send(self):
        for i, v in enumerate(("0.9.12", "0.9.13", "0.10.0", "1.0.0")):
            self.put("version", v)
            self.assertEqual(self.pay(f"r{i}", "1")[0], 0, v)

    def test_only_the_owners_file_can_allow_an_old_program(self):
        self.put("version", "0.9.11")
        self.assertEqual(self.pay("r1", "1", PAYEE, "--allow-old-wallet-program")[0], 4)
        self.conf("mine.json", allow_old_wallet_program=True, payees=[PAYEE])
        self.refused(self.pay("r1", "1", PAYEE, "--config", str(self.d / "mine.json")), "0.9.12")
        self.conf(payees=[PAYEE], allow_old_wallet_program="true")
        self.refused(self.pay("r1", "1"))
        self.conf(payees=[PAYEE], allow_old_wallet_program=True)
        self.assertEqual(self.pay("r1", "1")[0], 0)
        self.check_last_word()

    def check_last_word(self):
        self.assertEqual(self.sends()[-1][-1], "send")


class DailyLimit(Base):
    def test_reusing_an_old_id_counts_at_its_own_time(self):
        self.seed(*[self.rec(f"r{i}", s, 2 * 86400) for i in range(8) for s in ("started", "failed")])
        codes = [self.pay(f"r{i}")[0] for i in range(8)]
        self.assertEqual(codes, [0] * 4 + [4] * 4)                             # 4 x 10.01; a fifth would pass 50
        self.assertEqual(len(self.sends()), 4)

    def test_cleared_payments_still_count(self):
        self.seed(*[self.rec(f"r{i}", s, 60) for i in range(4) for s in ("started", "submitted", "cleared")])
        self.refused(self.pay("r0"), "daily limit")
        self.assertEqual(self.pay("r0", "1")[0], 0)                            # the ref itself is free again

    def test_clear_ref_in_a_terminal_frees_the_id_not_the_budget(self):
        for i in range(4):
            self.assertEqual(self.pay(f"r{i}")[0], 0)
        self.refused(self.cli("clear-ref", "r0"), "terminal")
        pid, fd = pty.fork()
        if pid == 0:
            os.execv(sys.executable, [sys.executable, str(self.d / "agent_payment.py"), "clear-ref", "r0"])
        os.write(fd, b"r0\n")
        out = b""
        try:
            while True:
                b = os.read(fd, 4096)
                if not b:
                    break
                out += b
        except OSError:
            pass
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0, out)
        self.refused(self.pay("r0"), "daily limit")
        self.assertEqual(self.pay("r0", "1")[0], 0)

    def test_older_than_a_day_no_longer_counts(self):
        self.seed(*[self.rec(f"r{i}", s, 86400 + 60) for i in range(4) for s in ("started", "submitted")])
        self.assertEqual(self.pay("new")[0], 0)
        self.refused(self.pay("r0", "1"), "already used")                      # never paid twice, however old

    def test_damaged_records_stop_payments(self):
        good = self.rec("ok", "submitted")
        bad = [b"{broken\n", b"\xff\xfe\n", b"[]\n", b'{"ref": "x"', json.dumps({**good, "amount": "-100"}).encode() + b"\n",
               json.dumps({**good, "amount": "NaN"}).encode() + b"\n", json.dumps({**good, "fee": "-9"}).encode() + b"\n",
               json.dumps({**good, "ts": float("nan")}).encode() + b"\n", json.dumps({**good, "ts": True}).encode() + b"\n",
               json.dumps({**good, "ref": ""}).encode() + b"\n", json.dumps({**good, "ts": None, "time": "x"}).encode() + b"\n",
               json.dumps({**good, "status": None}).encode() + b"\n"]
        for raw in bad:
            with self.subTest(raw):
                (self.d / "agent_payments.jsonl").unlink(missing_ok=True)
                self.seed(good, raw=raw)
                self.refused(self.pay("new", "1"), "agent_payments.jsonl")
        self.assertEqual(self.sends(), [])

    def test_unknown_status_counts_as_spent(self):
        self.seed(*[self.rec(f"r{i}", "strange") for i in range(4)])
        self.refused(self.pay("new"), "daily limit")
        self.refused(self.pay("r0", "1"), "already used")

    def test_records_from_before_timestamps(self):
        now = time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime())
        for i in range(4):
            r = self.rec(f"r{i}", "submitted", time=now)
            del r["ts"]
            self.seed(r)
        self.refused(self.pay("new"), "daily limit")

    def test_clock_set_back(self):
        self.seed(*[self.rec(f"r{i}", "submitted", -120) for i in range(3)])   # small correction: still counted
        self.assertEqual(self.pay("a")[0], 0)
        last = [json.loads(l) for l in (self.d / "agent_payments.jsonl").read_text().splitlines()]
        self.assertEqual(last[-2]["status"], "started")
        self.assertGreaterEqual(last[-2]["ts"], last[0]["ts"] - 0.01)          # never recorded as older
        self.refused(self.pay("b"), "daily limit")
        self.seed(self.rec("future", "failed", -7200))                         # clock is hours behind: stop
        self.refused(self.pay("c", "1"), "clock")

    def test_wallets_in_one_folder_cannot_race_past_the_limit(self):
        self.put("mode", "slow")
        for i in range(10):
            self.put(f"w{i}.dat", "test")
        with ThreadPoolExecutor(10) as ex, open(self.d / "agent_payments.jsonl.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            jobs = [ex.submit(self.pay, f"r{i}", "10", PAYEE, "--wallet", str(self.d / f"w{i}.dat")) for i in range(10)]
            time.sleep(6)
            waiting = len(self.sends())
            fcntl.flock(lock, fcntl.LOCK_UN)                                   # all ten go at the same moment
            res = [j.result() for j in jobs]
        self.assertEqual(waiting, 0)                                           # nobody pays without the lock
        self.assertEqual(sorted(r[0] for r in res), [0] * 4 + [4] * 6, res)
        self.assertEqual(len(self.sends()), 4)

    def test_one_wallet_many_at_once(self):
        self.put("mode", "slow")
        with ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda i: self.pay("same"), range(8)))
        self.assertEqual([r[0] for r in res].count(0), 1, res)
        self.assertEqual(len(self.sends()), 1)

    def test_killed_script_keeps_the_wallet_locked_and_the_attempt_counted(self):
        self.put("mode", "slow")
        p = subprocess.Popen([sys.executable, str(self.d / "agent_payment.py"), "send", "--to", PAYEE, "--amount", "10", "--ref",
                              "r1", "--tor-socks", "127.0.0.1:9050"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not self.sends():
            time.sleep(0.02)
        p.kill(), p.wait()
        code, res = self.pay("r2")
        self.assertEqual((code, "using this wallet" in res["detail"]), (1, True), res)
        time.sleep(5)
        self.refused(self.pay("r1"), "already used")
        self.assertEqual([self.pay(f"n{i}")[0] for i in range(4)], [0, 0, 0, 4])

    def test_unclear_outcomes_count_and_clean_failures_do_not(self):
        self.put("mode", "fail")
        for _ in range(6):
            self.assertEqual(self.pay("again")[0], 1)
        for i, m in enumerate(("killed", "odd", "killed", "odd")):
            self.put("mode", m)
            self.assertEqual(self.pay(f"r{i}")[0], 3, m)
            self.refused(self.pay(f"r{i}"), "already used")
        self.put("mode", "ok")
        self.refused(self.pay("new"), "daily limit")


class LimitsAndPayees(Base):
    def test_no_payees_means_no_payments(self):
        for c in ({}, {"payees": []}, {"allow_any_payee": "true"}, {"allow_any_payee": 1}, {"payees": ["nope"]},
                  {"payees": PAYEE}, {"payees": [PAYEE], "daily_limit": "NaN"}, {"max_amount": "10", "daily_limit": "5000"}):
            with self.subTest(c):
                self.conf(**c)
                self.refused(self.pay("r1", "1"))
        (self.d / "agent_payment.conf").unlink()
        self.refused(self.pay("r1", "1"), "payees")
        self.assertEqual(self.sends(), [])

    def test_only_listed_payees(self):
        self.refused(self.pay("r1", "1", OTHER), "payees")
        self.refused(self.cli("send", "--pay", f"latens:{OTHER}?amount=1&id=r1"), "payees")
        self.conf(payees=[PAYEE.upper()])
        self.assertEqual(self.pay("r1", "1")[0], 0)
        self.conf(allow_any_payee=True)
        self.assertEqual(self.pay("r2", "1", OTHER)[0], 0)

    def test_defaults(self):
        self.conf(payees=[PAYEE])
        self.refused(self.pay("r", "1.1"), "per-payment limit 1")
        self.seed(*[self.rec(f"r{i}", "submitted", 9, "9.8") for i in range(5)])
        self.refused(self.pay("r", "1"), "50")

    def test_the_limits_in_an_old_file_are_kept(self):
        self.conf(max_amount="100", daily_limit="5000", payees=[PAYEE])
        self.assertEqual(self.pay("r", "100")[0], 0)
        self.refused(self.pay("r2", "100.1"), "per-payment limit 100")

    def test_command_line_can_only_lower(self):
        self.conf("loose.json", max_amount="999", daily_limit="9999", allow_any_payee=True)
        loose = str(self.d / "loose.json")
        self.refused(self.pay("r1", "11", PAYEE, "--config", loose), "per-payment limit 10")
        self.refused(self.pay("r1", "1", OTHER, "--config", loose), "payees")
        self.refused(self.pay("r1", "11", PAYEE, "--max-amount", "999", "--daily-limit", "9999"), "per-payment limit 10")
        self.refused(self.pay("r1", "2", PAYEE, "--max-amount", "1"), "per-payment limit 1")
        self.refused(self.pay("r1", "1", PAYEE, "--fee", "30"), "--fee")
        self.assertEqual(self.sends(), [])

    def test_check_command(self):
        code, res = self.cli("check")
        self.assertEqual(code, 0, res)
        self.put("version", "0.9.11")
        self.conf(daily_limit="5000")
        code, res = self.cli("check")
        self.assertEqual(code, 4)
        for t in ("0.9.12", "payees", "5000"):
            self.assertIn(t, json.dumps(res))


try:
    import fastapi, httpx                                                      # noqa: F401
    from starlette.testclient import TestClient
except ImportError:
    TestClient = None


@unittest.skipIf(TestClient is None, "fastapi / httpx not installed")
class Api(Base):
    TOKEN = "t" * 40

    def setUp(self):
        super().setUp()
        self.tor = socket.socket()                                             # looks like a running Tor
        self.tor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tor.bind(("127.0.0.1", 9055))
        self.tor.listen(50)
        self.addCleanup(self.tor.close)

    def client(self, **env):
        keep = dict(os.environ)
        os.environ.pop("LATENS_API_DAILY_LIMIT", None)
        os.environ.update({"LATENS_API_TOKEN": self.TOKEN, **env})
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(keep)))
        sys.modules.pop("agent_payment", None)
        sys.path.insert(0, str(self.d))
        self.addCleanup(lambda: sys.path.remove(str(self.d)) if str(self.d) in sys.path else None)
        spec = importlib.util.spec_from_file_location("latens_api_under_test", self.d / "latens_api.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        c = TestClient(self.mod.app, base_url="http://127.0.0.1:8000", headers={"Authorization": f"Bearer {self.TOKEN}"})
        c.__enter__()
        self.addCleanup(c.__exit__, None, None, None)
        return c

    def body(self, ref="r1", amount="1", to=PAYEE):
        return {"to_address": to, "amount": amount, "ref": ref}

    def test_pay_retry_conflict(self):
        c = self.client()
        r = c.post("/send", json=self.body())
        self.assertEqual((r.status_code, r.json()["status"]), (200, "submitted"), r.text)
        self.assertEqual(c.post("/send", json=self.body()).json()["status"], "already_sent")
        self.assertEqual(c.post("/send", json=self.body(amount="2")).status_code, 409)
        self.assertEqual(len(self.sends()), 1)
        self.assertEqual(c.get("/balance").json()["balance"], "1000")
        calls = (self.d / "calls.jsonl").read_text()
        self.assertNotIn("LATENS_API_TOKEN", calls)

    def test_who_may_call(self):
        c = self.client()
        for h, want in (({"Authorization": ""}, 401), ({"Authorization": "Bearer x"}, 401), ({"Host": "evil.example"}, 403),
                        ({"Origin": "http://127.0.0.1:8000"}, 403), ({"Origin": "null"}, 403)):
            for path in ("/send", "/invoice"):
                self.assertEqual(c.post(path, json=self.body(), headers=h).status_code, want, h)
            self.assertEqual(c.get("/balance", headers=h).status_code, want, h)
        two = [("Authorization", f"Bearer {self.TOKEN}"), ("Host", "127.0.0.1:8000"), ("Host", "evil.example")]
        self.assertIn(c.get("/balance", headers=two).status_code, (400, 403))
        self.assertEqual(self.argvs(), [])

    def test_large_bodies(self):
        c = self.client()
        big = json.dumps({**self.body(), "pad": "x" * 100000})
        self.assertEqual(c.post("/send", content=big).status_code, 413)
        self.assertEqual(c.post("/send", content=(big[i:i + 1000].encode() for i in range(0, len(big), 1000))).status_code, 413)
        self.assertEqual(c.post("/send", content=b"x", headers={"Content-Length": "-5"}).status_code, 400)
        self.assertEqual(self.argvs(), [])

    def test_payment_ids(self):
        c = self.client()
        for w in WORDS + [x.upper() for x in WORDS] + ["--to", "-x", "send\n", "a b"]:
            self.assertEqual(c.post("/send", json=self.body(ref=w)).status_code, 400, w)
            self.assertEqual(c.post("/send", json={"invoice": f"latens:{PAYEE}?amount=1&id={w}"}).status_code, 400, w)
            self.assertEqual(c.get("/received", params={"invoice": w}).status_code, 400, w)
        self.assertEqual(self.argvs(), [])

    def test_limits_apply(self):
        c = self.client(LATENS_API_DAILY_LIMIT="99999")
        self.assertEqual(c.post("/send", json=self.body(amount="11")).status_code, 400)
        self.assertEqual(c.post("/send", json=self.body(to=OTHER)).status_code, 400)
        self.seed(*[self.rec(f"r{i}", s, 2 * 86400) for i in range(6) for s in ("started", "failed")])
        self.assertEqual([c.post("/send", json=self.body(f"r{i}", "10")).status_code for i in range(6)], [200] * 4 + [429] * 2)
        self.assertEqual(len(self.sends()), 4)

    def test_environment_can_lower_the_limit(self):
        c = self.client(LATENS_API_DAILY_LIMIT="5")
        self.assertEqual(c.post("/send", json=self.body(amount="5")).status_code, 429)

    def test_damaged_records_and_old_program(self):
        c = self.client()
        self.put("version", "0.9.11")
        r = c.post("/send", json=self.body())
        self.assertEqual(r.status_code, 400)
        self.assertIn("0.9.12", r.text)
        self.put("version", "0.9.12")
        self.seed(raw=b"{broken\n")
        self.assertEqual(c.post("/send", json=self.body()).status_code, 503)
        self.assertEqual(self.sends(), [])

    def test_labels_are_only_labels(self):
        c = self.client()
        for label in ("--wallet", "--config=/x", "-h", "job 42"):
            r = c.post("/invoice", json={"amount": "0.5", "label": label})
            self.assertEqual((r.status_code, r.json().get("label")), (200, label), r.text)


class SetupScripts(Base):
    """The two macOS scripts, run with stand-ins for launchctl and curl and a temporary home folder."""
    def setUp(self):
        super().setUp()
        self.home, b = self.d / "home", self.d / "stub"
        self.home.mkdir(), b.mkdir()
        (b / "launchctl").write_text('#!/bin/bash\necho "$@" >> "$HOME/launchctl.log"\n')
        (b / "sleep").write_text("#!/bin/bash\n")
        (b / "curl").write_text('#!/bin/bash\n[ -s "$HOME/launchctl.log" ] || exit 7\nprintf 401\n')
        (b / "python3").write_text(f'#!/bin/bash\n[ "$1" = "-c" ] && [[ "$2" == "import fastapi"* ]] && exit 0\nexec {sys.executable} "$@"\n')
        for f in b.iterdir():
            f.chmod(0o755)
        self.env = {**os.environ, "HOME": str(self.home), "PATH": f"{b}:{os.environ['PATH']}"}
        self.dest = self.home / "LatensAgent"
        for f in ("install-agent-api.command", "update-agent-api.command", "agent-to-agent-test.command"):
            shutil.copy(SRC / f, self.d / f)

    def sh(self, name):
        cp = subprocess.run(["bash", str(self.d / name)], capture_output=True, text=True, env=self.env)
        return cp.returncode, cp.stdout + cp.stderr

    def test_syntax(self):
        for f in SRC.glob("*.command"):
            self.assertEqual(subprocess.run(["bash", "-n", str(f)]).returncode, 0, f)

    def test_install(self):
        (self.d / "agent_payment.conf").unlink()
        self.seed(self.rec("r1", "submitted"))
        code, out = self.sh("install-agent-api.command")
        self.assertEqual(code, 0, out)
        self.assertIn("DONE", out)
        self.assertIn("payees", out)
        conf = json.loads((self.dest / "agent_payment.conf").read_text())
        self.assertEqual(conf, {"max_amount": "1", "daily_limit": "50", "payees": []})
        self.assertTrue((self.dest / "agent_payments.jsonl").exists() and not (self.d / "agent_payments.jsonl").exists())
        self.put("agent-wallet.dat", "a second wallet")                        # never replace an installed wallet
        before = (self.dest / "agent-wallet.dat").read_text()
        code, out = self.sh("install-agent-api.command")
        self.assertNotEqual(code, 0, out)
        self.assertEqual((self.dest / "agent-wallet.dat").read_text(), before)
        self.assertEqual((self.d / "agent-wallet.dat").read_text(), "a second wallet")

    def test_update(self):
        (self.dest / "network").mkdir(parents=True)
        shutil.copy(self.d / "network" / "genesis.json", self.dest / "network")
        (self.dest / "agent-wallet.dat").write_text("test")
        old_conf = '{"max_amount": "1", "daily_limit": "5000"}\n'
        (self.dest / "agent_payment.conf").write_text(old_conf)
        (self.dest / "agent_payment.py").write_text("old")
        (self.dest / "latens").write_text(FAKE.replace('"0.9.12"', '"0.9.11"'))
        (self.dest / "latens").chmod(0o755)
        code, out = self.sh("update-agent-api.command")
        self.assertEqual(code, 0, out)
        for t in ("DONE", "payees", "5000", "updated latens\n"):
            self.assertIn(t, out)
        self.assertEqual((self.dest / "agent_payment.conf").read_text(), old_conf)     # never edited for you
        self.assertEqual((self.dest / "agent_payment.py").read_text(), (SRC / "agent_payment.py").read_text())
        self.put("version", "0.9.11")                                          # an old program here is not copied
        code, out = self.sh("update-agent-api.command")
        self.assertEqual(code, 0, out)
        self.assertNotIn("updated latens\n", out)


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    unittest.main(verbosity=1)
