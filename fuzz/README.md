# Fuzzing Latens

Two targets:

* `decode_frame`: random bytes as if a peer sent them. Must never crash.
* `apply_block`: damaged copies of a real block. Must never crash, never accept a changed
  block, and never leave the chain half-updated.

They need the Rust **nightly** toolchain and `cargo-fuzz`. Run them from the `latens` folder
(the one with Cargo.toml), not from inside `fuzz/`:

    rustup toolchain install nightly
    cargo install cargo-fuzz
    cargo +nightly fuzz run decode_frame -- -max_total_time=600
    cargo +nightly fuzz run apply_block -- -max_total_time=600

`-max_total_time=600` stops after 10 minutes. Leave it off to run until you press Ctrl+C.

If a target finds a problem it stops and saves the input under `fuzz/artifacts/<target>/`.
Re-run just that input with:

    cargo +nightly fuzz run apply_block fuzz/artifacts/apply_block/<file name>

No nightly? The same checks (lighter) run with every `cargo test`, and can be turned up:

    LATENS_FUZZ_ITERS=200000 cargo test --release fuzz_ -- --nocapture
