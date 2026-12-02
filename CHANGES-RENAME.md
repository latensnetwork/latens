# Rename: Obscura -> Latens (ticker OBS -> LTNS)

Done on 2026-11-16, before any real genesis exists.
- Package/binary: `obscura` -> `latens`; env vars `OBSCURA_*` -> `LATENS_*`; data dir `latens-data`.
- Internal domain tags (`obscura/block/v1`, `obscura/genesis/v1`, ...) -> `latens/...`. This changes
  genesis ids and block hashes. It is only safe BEFORE launch. Never rename these after launch.
- Ticker: whole-word OBS -> LTNS in the app, CLI output, tests, genesis tool and docs.
- Chain id in docs/tools: `latens-mainnet-beta-1`. Key-split share prefix: `LTNSS1`.
- Left as history on purpose: CHANGES.md, CHANGES-0.9.6.md, docs/*_REPORT*.md, docs/ORIGINAL_RUN.md.
- Expected circuit fingerprint is unaffected by naming (still ffbeabd2...2f3c); verify after the test run.

# Burn decision (2026-11-17)
- Tried BURN_BPS = 0 (100% of fees to the proposer), then reverted: the founder wants a burn for scarcity.
- Kept: BURN_BPS = 4_300 (43% of every fee burned, 57% to the block proposer). Vault release stays a steady 500,000 per quarter.
