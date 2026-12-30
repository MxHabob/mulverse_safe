#![forbid(unsafe_code)]

//! **MS-PQV v1** (*Mulverse Safe Post-Quantum Vault Protocol*) — High-Level Rust Facade (`ms-pqv`).
//!
//! Re-exports the complete standalone `MS-PQV v1` protocol API with safe defaults,
//! ergonomic wrappers, and transactional constant-memory file streaming.
//!
//! Completely independent of any Mulverse Safe application crates so it can be embedded
//! in any Rust, WASM, desktop, server, or mobile project.

pub use ms_pqv_core as core;
pub use ms_pqv_core::{
    Argon2Profile, DerivedVaultKeys, Error, HybridKem, HybridSigner, KemFamily, LocalPolicy,
    PROFILE_DESKTOP_STANDARD, PROFILE_MOBILE_HIGH, PROFILE_MOBILE_STANDARD, PROTOCOL_VERSION,
    Result, ShamirShare, SignOptions, VaultRootBundle, VerifiedMetadata, VerifyContext,
    envelope::{
        self, DEFAULT_KEM_SUITE, DEFAULT_SYM_SUITE, EnvelopeInfo, EnvelopeMode,
        FLAG_BUCKET_PADDED, envelope_overhead, inspect_envelope, open_kem, open_sym, seal_kem,
        seal_sym,
    },
    kdf,
    kem::{
        FAMILY_COMPOSITE_MAX, FAMILY_XWING, parse_public_blob, parse_secret_blob,
        recipient_id_from_public_blob,
    },
    padding::{BUCKETS, MAX_BUCKET_FRAME, MAX_BUCKET_PLAINTEXT, bucket_pad, bucket_unpad},
    password::{
        self, DEFAULT_LOCAL_SUITE, DEFAULT_PORTABLE_SUITE, DEFAULT_RECOVERY_SUITE,
        decode_account_secret_key, decode_recovery_secret, derive_vault_keys,
        encode_account_secret_key, encode_recovery_secret, open_device_local, open_portable,
        open_recovery, seal_device_local, seal_portable, seal_recovery, validate_argon2_params,
    },
    shamir::{
        self, combine_shares, decode_share_code, encode_share_code, gf_inv, gf_mul,
        share_commitment, split_secret,
    },
    signing::{
        self, ParsedSigningSeeds, key_id_from_verification_blob, parse_signing_blob,
        parse_verification_blob, verify,
    },
    suites,
};

#[cfg(feature = "std")]
pub use ms_pqv_core::streaming::{
    self, DEFAULT_CHUNK_SIZE, DEFAULT_STREAM_KEM_SUITE, DEFAULT_STREAM_SYM_SUITE, MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE, StreamKey, open_stream_two_pass, open_vault_payload, seal_stream_kem,
    seal_stream_sym, seal_vault_payload, seal_vault_payload_default,
};

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
pub use ms_pqv_core::streaming::open_stream_transactional;

/// Generate a fresh 32-byte cryptographically random secret from the OS CSPRNG
/// (e.g., `vault_root_key`, `Account Secret Key`, `Recovery Secret`, or `device_pepper`).
pub fn generate_random_secret_32() -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    ms_pqv_core::kdf::fill_os_random(&mut *out)?;
    Ok(out)
}

/// Generate a fresh 16-byte random identifier (`vault_id`, `device_id`, or `MQG1` nonce).
pub fn generate_random_id_16() -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    ms_pqv_core::kdf::fill_os_random(&mut out)?;
    Ok(out)
}

/// Generate a fresh 8-byte random identifier (`recovery_id`).
pub fn generate_random_id_8() -> Result<[u8; 8]> {
    let mut out = [0u8; 8];
    ms_pqv_core::kdf::fill_os_random(&mut out)?;
    Ok(out)
}
