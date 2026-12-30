#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use ms_pqv_core::{LocalPolicy, StreamKey, streaming};

fuzz_target!(|data: &[u8]| {
    let policy = LocalPolicy::standard();
    let sym_key = [0x44u8; 32];
    let mut out = Vec::new();
    let res = streaming::open_stream_two_pass(
        &StreamKey::Sym(&sym_key),
        &mut Cursor::new(data),
        &mut out,
        None,
        b"fuzz-stream",
        &policy,
    );
    // Invariant: on any error, Two-Pass MUST have emitted zero bytes!
    if res.is_err() {
        assert!(out.is_empty());
    }
});
