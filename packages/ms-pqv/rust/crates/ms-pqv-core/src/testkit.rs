#![forbid(unsafe_code)]

//! NON-PRODUCTION deterministic testkit for `MS-PQV v1` conformance vector testing.
//!
//! Compile-blocked in production release builds (`not(debug_assertions)` and `not(test)`).
//! Production code MUST NEVER use caller-supplied randomness.

#[cfg(all(not(debug_assertions), not(test), not(ms_pqv_allow_release_testkit)))]
compile_error!("ms-pqv-core feature `testkit` MUST NEVER be enabled in production release builds");

use std::io::{Read, Write};

use zeroize::Zeroizing;

use crate::{
    envelope,
    error::Result,
    kem::{self, XWING_CT_LEN, XWING_PK_LEN},
    password::{self, Argon2Profile, SALT_LEN},
    shamir::{self, SHARE_ID_LEN},
    streaming,
};

/// Deterministic raw X-Wing encapsulation for official CFRG draft-11 Appendix C KATs.
pub fn xwing_encapsulate_raw_deterministic(
    pk: &[u8; XWING_PK_LEN],
    eseed: &[u8; 64],
) -> Result<([u8; XWING_CT_LEN], Zeroizing<[u8; 32]>)> {
    kem::xwing_encapsulate_raw_deterministic(pk, eseed)
}

/// Deterministic `MQN1-Sym` seal with explicit salt (conformance tests only).
pub fn deterministic_seal_sym(
    sym_key: &[u8; 32],
    key_id: &[u8; 8],
    plaintext: &[u8],
    salt: [u8; 32],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    envelope::seal_sym_with_salt(
        sym_key,
        key_id,
        plaintext,
        aad,
        suite_id,
        bucket_padding,
        salt,
    )
}

/// Deterministic `MQP1-Portable` seal with explicit salt (conformance tests only).
#[allow(clippy::too_many_arguments)]
pub fn deterministic_seal_portable(
    password: &[u8],
    plaintext: &[u8],
    salt: [u8; SALT_LEN],
    account_secret_key: Option<&[u8; 32]>,
    aad: &[u8],
    suite_id: u16,
    profile: Argon2Profile,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    password::seal_portable_with_salt(
        password,
        plaintext,
        account_secret_key,
        aad,
        suite_id,
        profile,
        bucket_padding,
        salt,
    )
}

/// Deterministic `MQP1-DeviceLocal` seal with explicit salt (conformance tests only).
#[allow(clippy::too_many_arguments)]
pub fn deterministic_seal_device_local(
    device_pepper: &[u8; 32],
    device_id: &[u8; 16],
    plaintext: &[u8],
    salt: [u8; SALT_LEN],
    unlock_secret: Option<&[u8; 32]>,
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    password::seal_device_local_with_salt(
        device_pepper,
        device_id,
        plaintext,
        unlock_secret,
        aad,
        suite_id,
        bucket_padding,
        salt,
    )
}

/// Deterministic `MQP1-Recovery` seal with explicit salt (conformance tests only).
pub fn deterministic_seal_recovery(
    recovery_secret: &[u8; 32],
    recovery_id: &[u8; 8],
    plaintext: &[u8],
    salt: [u8; SALT_LEN],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    password::seal_recovery_with_salt(
        recovery_secret,
        recovery_id,
        plaintext,
        aad,
        suite_id,
        bucket_padding,
        salt,
    )
}

/// Deterministic `MQC1-Sym` streaming seal with explicit `stream_id` and `salt`.
#[allow(clippy::too_many_arguments)]
pub fn deterministic_seal_stream_sym<R: Read, W: Write>(
    sym_key: &[u8; 32],
    key_id: &[u8; 8],
    src: &mut R,
    dst: &mut W,
    stream_id: [u8; 16],
    salt: [u8; 32],
    aad: &[u8],
    suite_id: u16,
    chunk_size: u32,
) -> Result<u64> {
    streaming::seal_stream_sym_with_ids(
        sym_key, key_id, src, dst, aad, suite_id, chunk_size, stream_id, salt,
    )
}

/// Deterministic `MQH1` Shamir split with explicit `share_id` and polynomial coefficients.
pub fn deterministic_split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    share_id: [u8; SHARE_ID_LEN],
    coeffs: &[u8],
) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    shamir::split_secret_with_entropy(secret, threshold, total_shares, share_id, coeffs)
}
