#![no_main]

use libfuzzer_sys::fuzz_target;
use ms_pqv_core::{LocalPolicy, VaultRootBundle, password};

fuzz_target!(|data: &[u8]| {
    // Cap Argon2id memory tightly inside fuzzing to verify pre-allocation DoS bounds!
    let mut policy = LocalPolicy::standard();
    policy.max_argon2_memory_kib = 32_768;

    let key = [0x33u8; 32];
    let _ = password::open_portable(b"fuzz-pw", data, Some(&key), b"fuzz", &policy);
    let _ = password::open_device_local(&key, data, None, None, b"fuzz", &policy);
    let _ = password::open_recovery(&key, data, None, b"fuzz", &policy);
    let _ = VaultRootBundle::decode(data);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = password::decode_account_secret_key(s);
        let _ = password::decode_recovery_secret(s);
    }
});
