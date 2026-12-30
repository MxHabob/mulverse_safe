#![forbid(unsafe_code)]

//! Canonical Bucket Padding for `MS-PQV v1` (Section 5.4).
//!
//! Fixed power-of-two bucket table `256 B ..= 65,536 B (64 KiB)`, max padded
//! plaintext `65,532 B`. Unpadding runs strictly AFTER Key Commitment and AEAD
//! authentication, performs a constant-time scan over all padding bytes, wipes
//! intermediate buffers on error, and always returns uniform [`Error::DecryptionFailed`].

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const BUCKETS: [usize; 9] = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
pub const LENGTH_PREFIX_LEN: usize = 4;
pub const MAX_BUCKET_FRAME: usize = 65536;
pub const MAX_BUCKET_PLAINTEXT: usize = MAX_BUCKET_FRAME - LENGTH_PREFIX_LEN; // 65,532 B

/// Return the smallest canonical bucket size `>= frame_min_len`.
pub fn minimal_bucket_for(frame_min_len: usize) -> Result<usize> {
    for &b in &BUCKETS {
        if b >= frame_min_len {
            return Ok(b);
        }
    }
    Err(Error::InvalidInput(
        "payload exceeds MAX_BUCKET_PLAINTEXT (65,532 B); route to MQC1",
    ))
}

/// Frame `plaintext` into its minimal canonical power-of-two bucket.
pub fn bucket_pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if plaintext.len() > MAX_BUCKET_PLAINTEXT {
        return Err(Error::InvalidInput(
            "plaintext exceeds MAX_BUCKET_PLAINTEXT (65,532 B); route to MQC1",
        ));
    }
    let bucket_size = minimal_bucket_for(LENGTH_PREFIX_LEN + plaintext.len())?;
    let mut out = Zeroizing::new(vec![0u8; bucket_size]);
    let len_u32 = u32::try_from(plaintext.len()).expect("checked <= 65532");
    out[..4].copy_from_slice(&len_u32.to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Verify and strip Canonical Bucket Padding strictly AFTER AEAD authentication.
///
/// Any violation returns uniform [`Error::DecryptionFailed`].
pub fn bucket_unpad(padded_frame: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let frame_len = padded_frame.len();
    if !BUCKETS.contains(&frame_len) {
        return Err(Error::DecryptionFailed);
    }
    let plain_len = u32::from_be_bytes(
        padded_frame[..4]
            .try_into()
            .map_err(|_| Error::DecryptionFailed)?,
    ) as usize;
    if plain_len > MAX_BUCKET_PLAINTEXT {
        return Err(Error::DecryptionFailed);
    }
    let required = LENGTH_PREFIX_LEN
        .checked_add(plain_len)
        .ok_or(Error::DecryptionFailed)?;
    if required > frame_len {
        return Err(Error::DecryptionFailed);
    }
    let expected_bucket = minimal_bucket_for(required).map_err(|_| Error::DecryptionFailed)?;
    if expected_bucket != frame_len {
        return Err(Error::DecryptionFailed);
    }

    // Constant-time OR-accumulation across every padding byte without early exit.
    let mut acc = 0u8;
    for &b in &padded_frame[required..] {
        acc |= b;
    }
    if !bool::from(acc.ct_eq(&0u8)) {
        return Err(Error::DecryptionFailed);
    }

    Ok(Zeroizing::new(
        padded_frame[LENGTH_PREFIX_LEN..required].to_vec(),
    ))
}
