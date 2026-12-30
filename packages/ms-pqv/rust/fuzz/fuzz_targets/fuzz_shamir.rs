#![no_main]

use libfuzzer_sys::fuzz_target;
use ms_pqv_core::shamir::{self, ShamirShare};

fuzz_target!(|data: &[u8]| {
    let _ = ShamirShare::decode(data);
    let _ = shamir::share_commitment(data);
    let mid = data.len() / 2;
    let _ = shamir::combine_shares(&[&data[..mid], &data[mid..]]);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = shamir::decode_share_code(s);
    }
});
