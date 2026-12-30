#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use ms_pqv_core::{HybridKem, KemFamily, LocalPolicy, envelope, kem};

fn xwing_key() -> &'static HybridKem {
    static KEY: OnceLock<HybridKem> = OnceLock::new();
    KEY.get_or_init(|| HybridKem::from_raw_secret(KemFamily::XWing, &[0x42u8; 32]).unwrap())
}

fuzz_target!(|data: &[u8]| {
    let policy = LocalPolicy::standard();
    let sym_key = [0x11u8; 32];
    let _ = envelope::inspect_envelope(data);
    let _ = envelope::open_sym(&sym_key, data, None, b"fuzz-aad", &policy);
    let _ = envelope::open_kem(xwing_key(), data, b"fuzz-aad", &policy);
    let _ = kem::parse_public_blob(data);
    let _ = kem::parse_secret_blob(data);
});
