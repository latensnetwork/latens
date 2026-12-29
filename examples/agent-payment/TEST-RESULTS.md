# agent_payment.py: test results

## Current version (2026-12-29): stricter checks and safer limits

**Not yet tested on mainnet, on macOS or over Tor.** What was done, on Linux with Python 3.13:

| Test | Result |
|---|---|
| `tests/test_agent_payment.py`: a stand-in for the Latens program that records every command line; no network, no real wallet | 36 of 36 pass (without FastAPI installed: 28 pass, 8 skipped) |
| The same tests written first and run against the previous version | Most failed, as expected. With a daily limit of 50 LTNS it accepted 8 payments of 10 LTNS; the current version accepts 4 and refuses the rest |
| The lock test, run on a copy of the script with the lock taken out | Fails, as it should |
| The real Latens program (v0.9.11, and a development build of v0.9.12) with throwaway wallets on an offline practice network | `send`, `invoice`, `received`, `balance` and `check` work. The payment was created and stayed in the outbox, because there was no network |
| `latens_api.py` under a real uvicorn server | Wrong token 401, wrong `Host` 403, `Origin` header 403, oversized request 413 (with and without a stated length), bad address 400, invoice 200 |
| `install-agent-api.command` and `update-agent-api.command` with stand-ins for `launchctl` and `curl` and a temporary home folder | Both finish; an installed wallet is never replaced; the limits file is not changed by an update |
| `agent-to-agent-test.command` | Syntax check only; not run with the current version |

What changed after an outside review:

| Finding | Now |
|---|---|
| Payment IDs were not checked strictly enough | Stricter checks on payment IDs everywhere, and sending needs Latens v0.9.12 or newer |
| The daily limit could be passed | Every attempt that may have spent coins counts at its own time. Damaged records or a clock that was set back stop payments. Payments started at the same moment cannot share the same room |
| Loose defaults (3000 to 5000 LTNS a day, any payee) | 1 LTNS per payment, 50 LTNS a day, and only payees the owner approved |
| `--config` could replace the owner's limits (found while fixing the above) | It can only make them stricter. The fee is capped at 0.1 LTNS |
| The API had no limit on request size and did not look at `Origin` (found while fixing the above) | 8 KB limit; requests from web pages are refused |

The earlier reviews below did not find the first two. Where they say that the limits could not be passed, that turned out to be wrong.

## Earlier version: live mainnet tests

Tested 2026-12-08 on Latens Mainnet Beta (unaudited), macOS, latens v0.9.6, over Tor. Everything in this table can be checked: the transaction IDs are public.

| Test | Result |
|---|---|
| New agent wallet, first sync over Tor | 16,720 blocks downloaded and verified in about 4 min 53 s; later syncs take seconds |
| Fund the agent: 2 LTNS from the company swap wallet | Mined. Tx `914b25681dfa563edc19f0e3e9661935ee2aef4036a4e2af3126f604d5bbbc2a` |
| Agent pays 0.1 LTNS (v1 script) | Mined. Tx `d1bc4964043b1958f721d9fde96c5b6d79b96605ebb2645478bc02be851c4bc4`. Agent balance 2 → 1.89 (0.1 + 0.01 fee); swap wallet balance matched to the last digit |
| Agent pays 0.05 LTNS (v2 script, after the security fixes) | Ledger shows `started` before signing, then `submitted`. Mined. Tx `6c2bfc5945308583d14b206da0110595562d2717665f4f1da0ccb8ed4d0ca463`. Balance 1.89 → 1.83 |
| Same payment sent again with the same `--ref` | Refused (`bad_input`, "already used"); nothing sent |
| `address` with no network | Works |
| HTTP API `GET /balance` | 200, balance 1.83, online |
| HTTP API `POST /send` 0.05 LTNS, ref `api-test-1` | Submitted and mined. Tx `f6b9d439ee66395232d777759a6914d268b9ae9a453b297c72fe8814c8a97549`. Balance 1.83 → 1.77 |
| Same API request again | `already_sent` with the same tx hash; nothing sent |
| API running in the background (macOS login item) | `GET /balance` answered with no Terminal window open |
| **Agent to agent, round 1:** agent B invoices agent A 0.3 LTNS; A pays the invoice through its API; B checks `received` | `paid: true`. Tx `cedb28dce4092d848101d6c55b3cc959a20bf4fd9cae454070ea9892311f375a` |
| **Agent to agent, round 2:** A invoices B 0.1 LTNS through its API; B pays with `send --pay`; A checks `/received` | `paid: true`. Tx `a0639ac77eca88bac32e936424e843e761b5e8be8487e33dce099dde905422f8` |
| Balances after both rounds | A 1.56 → 1.35, B 0.19 → 0.38: exact (an earlier run of the same test before the review fixes also matched: txs `90a2c02d29436fb818a066d586cb41f8f199c015f74dc6c5b4038480de1d437a`, `fef96ace40c8c286fcb420357e23cd380778fe61773100e361b8d044a42ab468`) |

## Earlier version: independent security review

Before publishing, a separate reviewer (who had not written the script) tried to break v1. Findings and what was done:

| Severity | Finding | Fixed in v2 |
|---|---|---|
| Critical | Killing the script while it waited for a block left no record, so the same `--ref` could pay twice | A `started` record is written and flushed to disk before anything is signed |
| Critical | The agent could raise its own limits (`--max-amount Infinity`) or use `--force` | Limits come from `agent_payment.conf`; command-line limits can only lower them; NaN/Infinity rejected; `--force` removed; un-blocking a ref is human-only (needs a terminal) |
| High | The wallet passphrase was inherited by the CLI process's environment | Removed from the environment; passed on standard input only |
| High | A payment the CLI created but answered oddly was marked `failed` and could be paid again | Counted as sent (`sent_unconfirmed`) |
| Medium | Relative paths could point the script and the CLI at different wallets | All paths resolved |
| Medium | A crafted `peers.txt` line could inject a CLI flag | Only well-formed .onion / .b32.i2p / Yggdrasil addresses are used |
| Medium | Full recipient address in the log | Log no longer contains address or amount |
| Low | Several small issues (address needed Tor, refs could start with `-`, files briefly world-readable, stale offline balance not flagged, non-JSON errors) | All fixed |

Every reviewer attack was re-run against v2 with a test double of the CLI; each is now refused or handled. The live tests above were run with v2 where marked.

## Earlier version: independent security review of the HTTP API

A second review, by a reviewer who had not written `latens_api.py`, found nothing critical: no way to send without the token, get past the daily limit, or pay the same ref twice. Findings and fixes:

| Severity | Finding | Fixed |
|---|---|---|
| High | A ref reused for a different address or amount was answered `already_sent` (the new payee was never paid, but the agent was told it succeeded) | Refused with 409 `ref_conflict` |
| High | If the payment script crashed after starting, the API answered `failed`, inviting a second payment | Answers 202 `unknown` ("do not pay again") whenever the ledger shows the ref started |
| High | `true`, non-ASCII digits and `1_0` were accepted as amounts | Strict types; plain ASCII decimals only |
| Medium | Empty or short token possible after an interrupted first start | Token must be 32+ characters, created atomically, owner-only, or the API refuses to start |
| Medium | A slow `/balance` made a concurrent `/send` fail with 502 | One lock for both; busy answers 503 with `Retry-After` |
| Medium | After the outer timeout, a stuck CLI could keep running while new sends started | New sends pause for 10 minutes after an outer timeout |
| Low | Non-ASCII `Authorization` header caused a 500; the body was validated before the token | 401; token checked first, in middleware |

Every attack from the review was re-run against the fixed API with a test double of the CLI; each is now refused or handled.

## Earlier version: independent security review of the agent-to-agent code

A third review looked at invoices from the point of view of a dishonest other agent. It found **no way to make a payer overpay or pay twice** (limits, ref checks and the started-record-first rule all apply to invoices). Findings and fixes:

| Severity | Finding | Fixed |
|---|---|---|
| High | Invoice ids could be reused or chosen by the payer, so one earlier payment could count as paying a new invoice ("pay once, get two deliveries") | Ids are always fresh and random (`inv-` + 48 random bits) and recorded in `<wallet>.invoices`; `received` only accepts ids that wallet issued and checks each payment's id itself |
| Medium | `received --amount 0` answered `paid: true` with nothing received | Amount must be above 0 and match the recorded invoice |
| Medium | `paid` and `final` were separate; a payer could keep `final` false by sending dust after paying | New `paid_final` (final payments cover the invoiced amount); dust after full payment no longer matters |
| Low | Payer refs and payee invoice ids share the payer's ledger namespace | Documented. A payee that picks colliding ids can only make a payment be refused, never paid twice; random ids make this irrelevant between honest agents |
| Low | `GET /received` without an invoice listed every payment; failures used 502/503 for bad input; a slow `/received` paused sends | `/received` needs one invoice id and shortens tx ids; 400 for bad input; only a stuck send pauses sends |

Every earlier API attack was re-run against this version and still fails.

## Known limits (not fixed, by design or not fixable here)

- Not a sandbox: an agent with general shell or file access can read the wallet key and spend without this script.
- Recipient address, amount and ref are briefly visible to other programs on the same computer (command-line arguments of `latens`).
- If the wallet app and the script use the same wallet file at the same time, the reported tx ID can belong to the other program's payment.
- `left_outbox: true` means the payment is no longer pending (normally mined; the CLI also drops payments that became invalid).
- The API trusts any program that has the token; it cannot tell which local agent is calling.
- `paid_final` means 64 blocks deep. The beta has no finality gadget, so it is very unlikely, not impossible, to be undone.
- The script, the API and Latens itself have had no outside audit.
