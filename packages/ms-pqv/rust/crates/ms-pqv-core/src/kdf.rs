#![forbid(unsafe_code)]

//! Unified HKDF-SHA-512, HMAC-SHA-256, SHA-256/512, constant-time compare, and OS CSPRNG.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

/// Fill `dest` directly from the OS CSPRNG (`getrandom`).
#[inline]
pub fn fill_os_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| Error::RngFailed)
}

/// Constant-time byte-slice equality.
#[inline]
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// SHA-256 digest of a single slice.
#[inline]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 digest over multiple slices without intermediate allocation.
#[inline]
#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p);
    }
    hasher.finalize().into()
}

/// SHA-512 digest of a single slice.
#[inline]
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// HMAC-SHA-256 over multiple slices without intermediate allocation.
#[inline]
#[must_use]
pub fn hmac_sha256_parts(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key)
        .expect("32-byte key is always valid for HMAC-SHA-256");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// RFC 5869 HKDF-SHA-512 with multi-part `info` (zero temporary `Vec` allocation).
pub fn hkdf_sha512_multi(
    ikm: &[u8],
    salt: &[u8],
    info_parts: &[&[u8]],
    okm: &mut [u8],
) -> Result<()> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    hk.expand_multi_info(info_parts, okm)
        .map_err(|_| Error::InvalidInput("HKDF-SHA-512 output length exceeded"))
}

/// MS-PQV v1 header + AAD-bound HKDF-SHA-512 (Section 4).
pub fn derive_header_bound_okm(
    ikm: &[u8],
    header_bytes: &[u8],
    aad_hash: &[u8; 32],
    label: &[u8],
    okm: &mut [u8],
) -> Result<()> {
    let salt = sha256(header_bytes);
    hkdf_sha512_multi(ikm, &salt, &[label, header_bytes, aad_hash], okm)
}
