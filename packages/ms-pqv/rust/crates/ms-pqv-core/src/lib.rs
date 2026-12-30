#![forbid(unsafe_code)]

//! **MS-PQV v1** (*Mulverse Safe Post-Quantum Vault Protocol*) — Pure-Rust Core (`ms-pqv-core`).
//!
//! Standalone, portable, zero-unsafe cryptographic protocol suite built exclusively
//! from audited standard primitives:
//! - **`MQN1`**: Authenticated Envelopes (`MQN1-KEM` X-Wing / Composite-Max & `MQN1-Sym`) +
//!   Canonical Bucket Padding + `HMAC-SHA-256` Key Commitment.
//! - **`MQG1`**: Mandatory Hybrid Signatures (`Ed25519` strict + `ML-DSA-65/87` FIPS 204).
//! - **`MQP1`**: Password & Vault Key Hierarchy (`Argon2id` OWASP floors + optional/mandatory
//!   256-bit `Account Secret Key` + OS-backed `DeviceLocal` Pepper + independent `Recovery Kit`).
//! - **`MQC1`**: True `O(1)` (`~64 KiB`) Constant-Memory Streaming Files (Two-Pass + Transactional).
//! - **`MQH1`**: Constant-Time Branchless Lookup-Table-Free Shamir `GF(256)` Secret Sharing.
//! - **`MQR1`**: Reserved Capability (`0xFF01`) — unconditionally rejected in `v1.0`.

#[cfg(all(
    feature = "testkit",
    not(debug_assertions),
    not(test),
    not(ms_pqv_allow_release_testkit)
))]
compile_error!(
    "ms-pqv-core feature `testkit` MUST NEVER be enabled in production release builds"
);

pub mod aead;
pub mod envelope;
pub mod error;
pub mod kdf;
pub mod kem;
pub mod padding;
pub mod password;
pub mod shamir;
pub mod signing;
#[cfg(feature = "std")]
pub mod streaming;
pub mod suites;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use error::{Error, Result};
pub use kem::{HybridKem, KemFamily};
pub use secrecy::{ExposeSecret, SecretBox, SecretSlice};
pub use password::{
    Argon2Profile, DerivedVaultKeys, PROFILE_DESKTOP_STANDARD, PROFILE_MOBILE_HIGH,
    PROFILE_MOBILE_STANDARD, VaultRootBundle,
};
pub use shamir::ShamirShare;
pub use signing::{HybridSigner, SignOptions, VerifiedMetadata, VerifyContext};
#[cfg(feature = "std")]
pub use streaming::StreamKey;
pub use suites::{LocalPolicy, PROTOCOL_VERSION};
