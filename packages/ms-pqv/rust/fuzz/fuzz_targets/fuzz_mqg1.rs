#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use ms_pqv_core::{HybridSigner, LocalPolicy, VerifyContext, signing, suites};

fn verifier_blob() -> &'static Vec<u8> {
    static VK: OnceLock<Vec<u8>> = OnceLock::new();
    VK.get_or_init(|| {
        HybridSigner::from_seeds(suites::SUITE_MQG1_ED25519_MLDSA65, [0x21u8; 32], [0x22u8; 32])
            .unwrap()
            .verification_blob()
            .to_vec()
    })
}

fuzz_target!(|data: &[u8]| {
    let policy = LocalPolicy::standard();
    let _ = signing::parse_verification_blob(data);
    let _ = signing::parse_signing_blob(data);
    let ctx = VerifyContext {
        expected_domain: "fuzz.domain",
        now_unix: Some(1_798_000_000),
        max_clock_skew_secs: 60,
        require_time_bounds: false,
        allow_unchecked_time_bounds: false,
        expected_nonce: None,
        min_counter: None,
    };
    let _ = signing::verify(verifier_blob(), data, b"fuzz-payload", &ctx, &policy);
});
