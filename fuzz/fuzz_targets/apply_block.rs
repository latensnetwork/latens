#![no_main]
// Damaged blocks off the wire: never crash, never accept a changed block, never leave the
// chain half-updated. See src/fuzz_support.rs for the exact rules.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    latens::fuzz_support::apply_block_input(data);
});
