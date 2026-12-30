#![no_main]

use libfuzzer_sys::fuzz_target;
use ms_pqv_core::{Error, padding};

fuzz_target!(|data: &[u8]| {
    match padding::bucket_unpad(data) {
        Ok(pt) => {
            // Round-trip canonicality invariant!
            let repadded = padding::bucket_pad(&pt).expect("valid unpadded plaintext must re-pad");
            assert_eq!(repadded.as_slice(), data);
        }
        Err(err) => {
            // Padding oracle invariant: EVERY failure MUST be uniform Error::DecryptionFailed!
            assert!(matches!(err, Error::DecryptionFailed));
        }
    }
});
