#![no_main]
// Random bytes as if a peer sent them: the frame parser must never crash.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    latens::fuzz_support::decode_frame_input(data);
});
