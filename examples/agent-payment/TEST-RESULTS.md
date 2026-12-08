# agent_payment.py: test results

Tested 2026-12-08 on Latens Mainnet Beta (unaudited), macOS, latens v0.9.6, over Tor. Everything below can be checked: the transaction IDs are public.

## Live mainnet tests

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

## Independent security review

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

## Independent security review of the HTTP API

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

## Known limits (not fixed, by design or not fixable here)

- Not a sandbox: an agent with general shell or file access can read the wallet key and spend without this script.
- Recipient address, amount and ref are briefly visible to other programs on the same computer (command-line arguments of `latens`).
- If the wallet app and the script use the same wallet file at the same time, the reported tx ID can belong to the other program's payment.
- `left_outbox: true` means the payment is no longer pending (normally mined; the CLI also drops payments that became invalid).
- The API trusts any program that has the token; it cannot tell which local agent is calling.
- The script, the API and Latens itself have had no outside audit.
