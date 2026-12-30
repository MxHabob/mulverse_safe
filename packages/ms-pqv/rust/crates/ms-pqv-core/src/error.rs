#![forbid(unsafe_code)]

//! Error types for MS-PQV v1.
//!
//! All decryption, authentication, key-commitment, and post-AEAD padding
//! failures collapse into the single detail-free [`Error::DecryptionFailed`]
//! variant to eliminate decryption and padding oracles.

use thiserror::Error;

/// Unified error type for `ms-pqv-core`.
#[derive(Debug, Error)]
pub enum Error {
    /// Detail-free uniform decryption / authentication / padding error.
    #[error("decryption failed")]
    DecryptionFailed,

    /// Mandatory hybrid signature verification failed.
    #[error("signature verification failed")]
    InvalidSignature,

    /// Serialized wire object or key blob violates the canonical binary format.
    #[error("invalid format: {0}")]
    InvalidFormat(&'static str),

    /// Valid wire object violates the caller's [`crate::suites::LocalPolicy`].
    #[error("policy violation: {0}")]
    PolicyViolation(&'static str),

    /// Reserved or unsupported capability (e.g. `MQR1` / `0xFF01`).
    #[error("unsupported capability: MQR1 is reserved in MS-PQV v1.0")]
    UnsupportedCapability,

    /// Caller supplied invalid API parameters (bad length, out-of-range profile, etc.).
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),

    /// Operating system CSPRNG failed.
    #[error("system randomness unavailable")]
    RngFailed,

    /// I/O error during streaming operations.
    #[cfg(feature = "std")]
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias.
pub type Result<T> = core::result::Result<T, Error>;
