#![forbid(unsafe_code)]

//! Thin AEAD wrappers supporting zero-copy in-place streaming (`AeadInPlace`)
//! for `AES-256-GCM` (SP 800-38D) and `XChaCha20-Poly1305`.

use aes_gcm::{
    Aes256Gcm, KeyInit as AesKeyInit,
    aead::{AeadInOut, Payload, inout::InOutBuf},
};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const TAG_LEN: usize = 16;

/// Supported AEAD algorithms in `MS-PQV v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlg {
    Aes256Gcm,
    XChaCha20Poly1305,
}

impl AeadAlg {
    #[inline]
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }
}

/// Encrypt `buf` in-place (zero extra allocation) and return the 16-byte detached tag.
pub fn encrypt_in_place_detached(
    alg: AeadAlg,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    if nonce.len() != alg.nonce_len() {
        return Err(Error::InvalidInput("invalid AEAD nonce length"));
    }
    match alg {
        AeadAlg::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let nonce_arr: &[u8; 12] = nonce.try_into().expect("checked len 12");
            let tag = cipher
                .encrypt_inout_detached(nonce_arr.into(), aad, InOutBuf::from(buf))
                .map_err(|_| Error::DecryptionFailed)?;
            Ok(tag.into())
        }
        AeadAlg::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce_arr: &[u8; 24] = nonce.try_into().expect("checked len 24");
            let tag = cipher
                .encrypt_inout_detached(nonce_arr.into(), aad, InOutBuf::from(buf))
                .map_err(|_| Error::DecryptionFailed)?;
            Ok(tag.into())
        }
    }
}

/// Decrypt `buf` in-place and authenticate against `tag` (zero extra allocation).
pub fn decrypt_in_place_detached(
    alg: AeadAlg,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    if nonce.len() != alg.nonce_len() {
        return Err(Error::DecryptionFailed);
    }
    match alg {
        AeadAlg::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let nonce_arr: &[u8; 12] = nonce.try_into().expect("checked len 12");
            cipher
                .decrypt_inout_detached(nonce_arr.into(), aad, InOutBuf::from(buf), tag.into())
                .map_err(|_| Error::DecryptionFailed)
        }
        AeadAlg::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce_arr: &[u8; 24] = nonce.try_into().expect("checked len 24");
            cipher
                .decrypt_inout_detached(nonce_arr.into(), aad, InOutBuf::from(buf), tag.into())
                .map_err(|_| Error::DecryptionFailed)
        }
    }
}

/// Encrypt `plaintext` into a fresh `Vec<u8>` (`ciphertext || tag[16]`).
pub fn encrypt_vec(
    alg: AeadAlg,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let tag = encrypt_in_place_detached(alg, key, nonce, aad, &mut out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypt `ct_and_tag` into a zeroizing plaintext `Vec<u8>`.
pub fn decrypt_vec(
    alg: AeadAlg,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ct_and_tag.len() < TAG_LEN {
        return Err(Error::DecryptionFailed);
    }
    let split = ct_and_tag.len() - TAG_LEN;
    let tag: &[u8; TAG_LEN] = ct_and_tag[split..]
        .try_into()
        .map_err(|_| Error::DecryptionFailed)?;
    let mut buf = Zeroizing::new(ct_and_tag[..split].to_vec());
    if decrypt_in_place_detached(alg, key, nonce, aad, &mut buf, tag).is_err() {
        // Zeroizing drops and wipes buf automatically on error.
        let _ = Payload { msg: b"", aad: b"" };
        return Err(Error::DecryptionFailed);
    }
    Ok(buf)
}
