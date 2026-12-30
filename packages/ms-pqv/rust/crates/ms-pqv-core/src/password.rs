#![forbid(unsafe_code)]

//! Password & Vault Key Hierarchy: `MQP1` (Section 8).
//!
//! Implements all three wrapping modes:
//! - `MQP1-Portable` (`0x0401`, `0x0402`): `Argon2id` (OWASP floors) `[+ 256-bit ASK]`
//! - `MQP1-DeviceLocal` (`0x0403`, `0x0404`): OS-backed non-exportable Pepper `[+ unlock_secret]`
//! - `MQP1-Recovery` (`0x0405`, `0x0406`): independent 256-bit Recovery Kit wrap
//!
//! Plus checksummed printable codes (`MSPQV-AK1`, `MSPQV-RK1`) and deterministic
//! [`VaultRootBundle`] subkey derivation.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    aead::{self, AeadAlg, TAG_LEN},
    error::{Error, Result},
    kdf::{
        ct_eq, derive_header_bound_okm, fill_os_random, hkdf_sha512_multi, hmac_sha256_parts,
        sha256, sha256_parts,
    },
    kem::{HybridKem, KemFamily},
    padding::{MAX_BUCKET_PLAINTEXT, bucket_pad, bucket_unpad},
    signing::HybridSigner,
    suites::{
        DOM_ASK_CHECKSUM, DOM_MQP1_COMMIT, DOM_MQP1_LOCAL_KDF, DOM_MQP1_PORTABLE_KDF,
        DOM_MQP1_RECOVERY_KDF, DOM_RECOVERY_CHECKSUM, DOM_SYM_KID, DOM_VAULT_IDENTITY_SIG,
        DOM_VAULT_ITEM_KEY, DOM_VAULT_STREAM_KEY, DOM_VAULT_USER_KEM, LocalPolicy, MAGIC_MQP1,
        OWASP_MIN_ARGON2_MEMORY_KIB, PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB, PROTOCOL_VERSION,
        SUITE_MQP1_LOCAL_AES256GCM, SUITE_MQP1_LOCAL_XCHACHA20, SUITE_MQP1_PORTABLE_AES256GCM,
        SUITE_MQP1_PORTABLE_XCHACHA20, SUITE_MQP1_RECOVERY_AES256GCM,
        SUITE_MQP1_RECOVERY_XCHACHA20, reject_if_reserved,
    },
};

pub const FLAG_BUCKET_PADDED: u16 = 0x0001;
pub const FLAG_HAS_SECRET_KEY: u16 = 0x0002;
pub const FLAG_HAS_UNLOCK_SECRET: u16 = 0x0004;

pub const MAX_PASSWORD_LEN: usize = 1024;
pub const SALT_LEN: usize = 32;
pub const MAX_TIME_COST: u32 = 16;
pub const MAX_PARALLELISM: u32 = 8;

pub const DEFAULT_PORTABLE_SUITE: u16 = SUITE_MQP1_PORTABLE_AES256GCM;
pub const DEFAULT_LOCAL_SUITE: u16 = SUITE_MQP1_LOCAL_AES256GCM;
pub const DEFAULT_RECOVERY_SUITE: u16 = SUITE_MQP1_RECOVERY_AES256GCM;

const PORTABLE_HEADER_LEN: usize = 53; // magic(4)+ver(1)+suite(2)+flags(2)+m(4)+t(4)+p(4)+salt(32)
const LOCAL_HEADER_LEN: usize = 57; // magic(4)+ver(1)+suite(2)+flags(2)+device_id(16)+salt(32)
const RECOVERY_HEADER_LEN: usize = 49; // magic(4)+ver(1)+suite(2)+flags(2)+recovery_id(8)+salt(32)

/// Calibrated OWASP Argon2id work profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Profile {
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

pub const PROFILE_MOBILE_STANDARD: Argon2Profile = Argon2Profile {
    memory_kib: 19_456,
    time_cost: 2,
    parallelism: 1,
};
pub const PROFILE_MOBILE_HIGH: Argon2Profile = Argon2Profile {
    memory_kib: 32_768,
    time_cost: 3,
    parallelism: 1,
};
pub const PROFILE_DESKTOP_STANDARD: Argon2Profile = Argon2Profile {
    memory_kib: 65_536,
    time_cost: 3,
    parallelism: 1,
};

fn portable_aead(suite_id: u16) -> Option<AeadAlg> {
    match suite_id {
        SUITE_MQP1_PORTABLE_AES256GCM => Some(AeadAlg::Aes256Gcm),
        SUITE_MQP1_PORTABLE_XCHACHA20 => Some(AeadAlg::XChaCha20Poly1305),
        _ => None,
    }
}

fn local_aead(suite_id: u16) -> Option<AeadAlg> {
    match suite_id {
        SUITE_MQP1_LOCAL_AES256GCM => Some(AeadAlg::Aes256Gcm),
        SUITE_MQP1_LOCAL_XCHACHA20 => Some(AeadAlg::XChaCha20Poly1305),
        _ => None,
    }
}

fn recovery_aead(suite_id: u16) -> Option<AeadAlg> {
    match suite_id {
        SUITE_MQP1_RECOVERY_AES256GCM => Some(AeadAlg::Aes256Gcm),
        SUITE_MQP1_RECOVERY_XCHACHA20 => Some(AeadAlg::XChaCha20Poly1305),
        _ => None,
    }
}

fn validate_password_len(password: &[u8]) -> Result<()> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(Error::InvalidInput(
            "password length must be in 1..=1024 bytes",
        ));
    }
    Ok(())
}

#[inline]
const fn meets_owasp_floor(memory_kib: u32, time_cost: u32, parallelism: u32) -> bool {
    if memory_kib < OWASP_MIN_ARGON2_MEMORY_KIB || parallelism < 1 {
        return false;
    }
    (memory_kib >= 19_456 && time_cost >= 2) || (memory_kib >= 47_104 && time_cost >= 1)
}

/// Validate Argon2id parameters strictly BEFORE any memory allocation.
pub fn validate_argon2_params(
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    min_memory_kib: u32,
    max_memory_kib: u32,
) -> Result<()> {
    if !meets_owasp_floor(memory_kib, time_cost, parallelism) {
        return Err(Error::PolicyViolation(
            "Argon2id parameters violate OWASP minimum work floor",
        ));
    }
    if memory_kib < min_memory_kib || memory_kib > max_memory_kib {
        return Err(Error::PolicyViolation(
            "MQP1 Argon2id memory_kib outside LocalPolicy bounds",
        ));
    }
    if memory_kib > PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB {
        return Err(Error::PolicyViolation(
            "MQP1 Argon2id memory_kib exceeds protocol 1 GiB cap",
        ));
    }
    if !(1..=MAX_TIME_COST).contains(&time_cost) {
        return Err(Error::PolicyViolation(
            "MQP1 Argon2id time_cost outside 1..=16",
        ));
    }
    if !(1..=MAX_PARALLELISM).contains(&parallelism) || parallelism > memory_kib / 8 {
        return Err(Error::PolicyViolation(
            "MQP1 Argon2id parallelism outside allowed bounds",
        ));
    }
    Ok(())
}

fn argon2id_derive(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(memory_kib, time_cost, parallelism, Some(32))
        .map_err(|_| Error::InvalidInput("invalid Argon2id parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, &mut *out)
        .map_err(|_| Error::DecryptionFailed)?;
    Ok(out)
}

fn mqp1_commit(
    commit_key: &[u8; 32],
    header_bytes: &[u8],
    aad_hash: &[u8; 32],
    ct_and_tag: &[u8],
) -> [u8; 32] {
    let ct_len_be = u32::try_from(ct_and_tag.len())
        .expect("MQP1 ct fits u32")
        .to_be_bytes();
    hmac_sha256_parts(
        commit_key,
        &[
            DOM_MQP1_COMMIT,
            header_bytes,
            aad_hash,
            &ct_len_be,
            ct_and_tag,
        ],
    )
}

fn prepare_body(plaintext: &[u8], bucket_padding: bool) -> Result<Zeroizing<Vec<u8>>> {
    if bucket_padding {
        if plaintext.len() > MAX_BUCKET_PLAINTEXT {
            return Err(Error::InvalidInput(
                "MQP1 padded payload exceeds MAX_BUCKET_PLAINTEXT (65,532 B)",
            ));
        }
        bucket_pad(plaintext)
    } else {
        Ok(Zeroizing::new(plaintext.to_vec()))
    }
}

fn concat_aad(header: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(header.len() + aad.len());
    full.extend_from_slice(header);
    full.extend_from_slice(aad);
    full
}

// ---------------------------------------------------------------------------
// MQP1-Portable (0x0401, 0x0402)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_portable_with_salt(
    password: &[u8],
    plaintext: &[u8],
    account_secret_key: Option<&[u8; 32]>,
    aad: &[u8],
    suite_id: u16,
    profile: Argon2Profile,
    bucket_padding: bool,
    salt: [u8; SALT_LEN],
) -> Result<Vec<u8>> {
    let aead_alg =
        portable_aead(suite_id).ok_or(Error::InvalidInput("unknown MQP1-Portable suite_id"))?;
    validate_password_len(password)?;
    validate_argon2_params(
        profile.memory_kib,
        profile.time_cost,
        profile.parallelism,
        OWASP_MIN_ARGON2_MEMORY_KIB,
        PROTOCOL_ABS_MAX_ARGON2_MEMORY_KIB,
    )?;

    let mut flags = if bucket_padding {
        FLAG_BUCKET_PADDED
    } else {
        0
    };
    if account_secret_key.is_some() {
        flags |= FLAG_HAS_SECRET_KEY;
    }

    let mut header = [0u8; PORTABLE_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_MQP1);
    header[4] = PROTOCOL_VERSION;
    header[5..7].copy_from_slice(&suite_id.to_be_bytes());
    header[7..9].copy_from_slice(&flags.to_be_bytes());
    header[9..13].copy_from_slice(&profile.memory_kib.to_be_bytes());
    header[13..17].copy_from_slice(&profile.time_cost.to_be_bytes());
    header[17..21].copy_from_slice(&profile.parallelism.to_be_bytes());
    header[21..53].copy_from_slice(&salt);

    let argon_out = argon2id_derive(
        password,
        &salt,
        profile.memory_kib,
        profile.time_cost,
        profile.parallelism,
    )?;

    let mut ikm_buf = Zeroizing::new([0u8; 64]);
    let ikm: &[u8] = if let Some(ask) = account_secret_key {
        ikm_buf[0..32].copy_from_slice(&*argon_out);
        ikm_buf[32..64].copy_from_slice(ask);
        &ikm_buf[..]
    } else {
        &argon_out[..]
    };

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(ikm, &header, &aad_hash, DOM_MQP1_PORTABLE_KDF, okm_slice)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let body = prepare_body(plaintext, bucket_padding)?;
    let full_aad = concat_aad(&header, aad);
    let ct_and_tag = aead::encrypt_vec(aead_alg, &enc_key, nonce, &full_aad, &body)?;
    let commitment = mqp1_commit(&commit_key, &header, &aad_hash, &ct_and_tag);

    let ct_len_u32 = u32::try_from(ct_and_tag.len()).expect("ct fits u32");
    let mut out = Vec::with_capacity(PORTABLE_HEADER_LEN + 4 + ct_and_tag.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&ct_and_tag);
    out.extend_from_slice(&commitment);
    Ok(out)
}

/// Wrap `plaintext` with `Argon2id` (OWASP floors) + optional 256-bit `Account Secret Key`.
pub fn seal_portable(
    password: &[u8],
    plaintext: &[u8],
    account_secret_key: Option<&[u8; 32]>,
    aad: &[u8],
    suite_id: u16,
    profile: Argon2Profile,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    fill_os_random(&mut salt)?;
    seal_portable_with_salt(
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

/// Verify and unwrap an `MQP1-Portable` blob under `policy`.
///
/// Validates `LocalPolicy` and `Argon2id` memory/CPU bounds strictly BEFORE allocating.
pub fn open_portable(
    password: &[u8],
    blob: &[u8],
    account_secret_key: Option<&[u8; 32]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    reject_if_reserved(blob, None)?;
    if validate_password_len(password).is_err() {
        return Err(Error::DecryptionFailed);
    }
    if blob.len() < PORTABLE_HEADER_LEN + 4 + TAG_LEN + 32 || blob[..4] != MAGIC_MQP1 {
        return Err(Error::DecryptionFailed);
    }

    let version = blob[4];
    let suite_id = u16::from_be_bytes([blob[5], blob[6]]);
    let flags = u16::from_be_bytes([blob[7], blob[8]]);
    reject_if_reserved(blob, Some(suite_id))?;

    let aead_alg = match portable_aead(suite_id) {
        Some(a) if version == PROTOCOL_VERSION => a,
        _ => return Err(Error::DecryptionFailed),
    };
    if (flags & !(FLAG_BUCKET_PADDED | FLAG_HAS_SECRET_KEY)) != 0 {
        return Err(Error::DecryptionFailed);
    }

    let m_kib = u32::from_be_bytes(blob[9..13].try_into().expect("4"));
    let t_cost = u32::from_be_bytes(blob[13..17].try_into().expect("4"));
    let p_lanes = u32::from_be_bytes(blob[17..21].try_into().expect("4"));
    let salt: [u8; SALT_LEN] = blob[21..53].try_into().expect("32");

    let ct_len = u32::from_be_bytes(blob[53..57].try_into().expect("4")) as usize;
    let expected_total = (PORTABLE_HEADER_LEN + 4)
        .checked_add(ct_len)
        .and_then(|v| v.checked_add(32))
        .ok_or(Error::DecryptionFailed)?;
    if ct_len < TAG_LEN || blob.len() != expected_total {
        return Err(Error::DecryptionFailed);
    }

    // LocalPolicy & DoS bounds checks strictly BEFORE Argon2id allocation!
    policy.check_mqp1_suite(suite_id)?;
    let is_padded = (flags & FLAG_BUCKET_PADDED) != 0;
    let has_ask = (flags & FLAG_HAS_SECRET_KEY) != 0;
    if policy.require_bucket_padding && !is_padded {
        return Err(Error::PolicyViolation(
            "LocalPolicy requires Bucket Padding on MQP1",
        ));
    }
    if policy.require_account_secret_key && !has_ask {
        return Err(Error::PolicyViolation(
            "LocalPolicy requires Account Secret Key on MQP1-Portable",
        ));
    }
    validate_argon2_params(
        m_kib,
        t_cost,
        p_lanes,
        policy.min_argon2_memory_kib,
        policy.max_argon2_memory_kib,
    )?;

    if has_ask != account_secret_key.is_some() {
        return Err(Error::DecryptionFailed);
    }

    let header = &blob[..PORTABLE_HEADER_LEN];
    let ct_start = PORTABLE_HEADER_LEN + 4;
    let ct_and_tag = &blob[ct_start..ct_start + ct_len];
    let commitment: [u8; 32] = blob[ct_start + ct_len..ct_start + ct_len + 32]
        .try_into()
        .expect("32");

    let argon_out = argon2id_derive(password, &salt, m_kib, t_cost, p_lanes)?;
    let mut ikm_buf = Zeroizing::new([0u8; 64]);
    let ikm: &[u8] = if let Some(ask) = account_secret_key {
        ikm_buf[0..32].copy_from_slice(&*argon_out);
        ikm_buf[32..64].copy_from_slice(ask);
        &ikm_buf[..]
    } else {
        &argon_out[..]
    };

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(ikm, header, &aad_hash, DOM_MQP1_PORTABLE_KDF, okm_slice)
        .map_err(|_| Error::DecryptionFailed)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let expected_commit = mqp1_commit(&commit_key, header, &aad_hash, ct_and_tag);
    if !ct_eq(&expected_commit, &commitment) {
        return Err(Error::DecryptionFailed);
    }

    let full_aad = concat_aad(header, aad);
    let body = aead::decrypt_vec(aead_alg, &enc_key, nonce, &full_aad, ct_and_tag)?;
    if is_padded {
        bucket_unpad(&body)
    } else {
        Ok(body)
    }
}

// ---------------------------------------------------------------------------
// MQP1-DeviceLocal (0x0403, 0x0404)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_device_local_with_salt(
    device_pepper: &[u8; 32],
    device_id: &[u8; 16],
    plaintext: &[u8],
    unlock_secret: Option<&[u8; 32]>,
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
    salt: [u8; SALT_LEN],
) -> Result<Vec<u8>> {
    let aead_alg =
        local_aead(suite_id).ok_or(Error::InvalidInput("unknown MQP1-DeviceLocal suite_id"))?;

    let mut flags = if bucket_padding {
        FLAG_BUCKET_PADDED
    } else {
        0
    };
    let mut ikm_buf = Zeroizing::new([0u8; 64]);
    let ikm: &[u8] = if let Some(us) = unlock_secret {
        flags |= FLAG_HAS_UNLOCK_SECRET;
        ikm_buf[0..32].copy_from_slice(device_pepper);
        ikm_buf[32..64].copy_from_slice(us);
        &ikm_buf[..]
    } else {
        device_pepper
    };

    let mut header = [0u8; LOCAL_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_MQP1);
    header[4] = PROTOCOL_VERSION;
    header[5..7].copy_from_slice(&suite_id.to_be_bytes());
    header[7..9].copy_from_slice(&flags.to_be_bytes());
    header[9..25].copy_from_slice(device_id);
    header[25..57].copy_from_slice(&salt);

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(ikm, &header, &aad_hash, DOM_MQP1_LOCAL_KDF, okm_slice)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let body = prepare_body(plaintext, bucket_padding)?;
    let full_aad = concat_aad(&header, aad);
    let ct_and_tag = aead::encrypt_vec(aead_alg, &enc_key, nonce, &full_aad, &body)?;
    let commitment = mqp1_commit(&commit_key, &header, &aad_hash, &ct_and_tag);

    let ct_len_u32 = u32::try_from(ct_and_tag.len()).expect("ct fits u32");
    let mut out = Vec::with_capacity(LOCAL_HEADER_LEN + 4 + ct_and_tag.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&ct_and_tag);
    out.extend_from_slice(&commitment);
    Ok(out)
}

/// Wrap local vault root material under an OS-backed non-exportable Pepper.
pub fn seal_device_local(
    device_pepper: &[u8; 32],
    device_id: &[u8; 16],
    plaintext: &[u8],
    unlock_secret: Option<&[u8; 32]>,
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    fill_os_random(&mut salt)?;
    seal_device_local_with_salt(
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

/// Verify and unwrap an `MQP1-DeviceLocal` blob under `policy`.
pub fn open_device_local(
    device_pepper: &[u8; 32],
    blob: &[u8],
    expected_device_id: Option<&[u8; 16]>,
    unlock_secret: Option<&[u8; 32]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    reject_if_reserved(blob, None)?;
    if blob.len() < LOCAL_HEADER_LEN + 4 + TAG_LEN + 32 || blob[..4] != MAGIC_MQP1 {
        return Err(Error::DecryptionFailed);
    }

    let version = blob[4];
    let suite_id = u16::from_be_bytes([blob[5], blob[6]]);
    let flags = u16::from_be_bytes([blob[7], blob[8]]);
    reject_if_reserved(blob, Some(suite_id))?;

    let aead_alg = match local_aead(suite_id) {
        Some(a) if version == PROTOCOL_VERSION => a,
        _ => return Err(Error::DecryptionFailed),
    };
    if (flags & !(FLAG_BUCKET_PADDED | FLAG_HAS_UNLOCK_SECRET)) != 0 {
        return Err(Error::DecryptionFailed);
    }

    let ct_len = u32::from_be_bytes(
        blob[LOCAL_HEADER_LEN..LOCAL_HEADER_LEN + 4]
            .try_into()
            .expect("4"),
    ) as usize;
    let expected_total = (LOCAL_HEADER_LEN + 4)
        .checked_add(ct_len)
        .and_then(|v| v.checked_add(32))
        .ok_or(Error::DecryptionFailed)?;
    if ct_len < TAG_LEN || blob.len() != expected_total {
        return Err(Error::DecryptionFailed);
    }

    policy.check_mqp1_suite(suite_id)?;
    let is_padded = (flags & FLAG_BUCKET_PADDED) != 0;
    if policy.require_bucket_padding && !is_padded {
        return Err(Error::PolicyViolation(
            "LocalPolicy requires Bucket Padding on MQP1-DeviceLocal",
        ));
    }

    let device_id = &blob[9..25];
    if let Some(exp_id) = expected_device_id
        && !ct_eq(device_id, exp_id)
    {
        return Err(Error::DecryptionFailed);
    }

    let has_unlock = (flags & FLAG_HAS_UNLOCK_SECRET) != 0;
    if has_unlock != unlock_secret.is_some() {
        return Err(Error::DecryptionFailed);
    }

    let mut ikm_buf = Zeroizing::new([0u8; 64]);
    let ikm: &[u8] = if let Some(us) = unlock_secret {
        ikm_buf[0..32].copy_from_slice(device_pepper);
        ikm_buf[32..64].copy_from_slice(us);
        &ikm_buf[..]
    } else {
        device_pepper
    };

    let header = &blob[..LOCAL_HEADER_LEN];
    let ct_start = LOCAL_HEADER_LEN + 4;
    let ct_and_tag = &blob[ct_start..ct_start + ct_len];
    let commitment: [u8; 32] = blob[ct_start + ct_len..ct_start + ct_len + 32]
        .try_into()
        .expect("32");

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(ikm, header, &aad_hash, DOM_MQP1_LOCAL_KDF, okm_slice)
        .map_err(|_| Error::DecryptionFailed)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let expected_commit = mqp1_commit(&commit_key, header, &aad_hash, ct_and_tag);
    if !ct_eq(&expected_commit, &commitment) {
        return Err(Error::DecryptionFailed);
    }

    let full_aad = concat_aad(header, aad);
    let body = aead::decrypt_vec(aead_alg, &enc_key, nonce, &full_aad, ct_and_tag)?;
    if is_padded {
        bucket_unpad(&body)
    } else {
        Ok(body)
    }
}

// ---------------------------------------------------------------------------
// MQP1-Recovery (0x0405, 0x0406)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_recovery_with_salt(
    recovery_secret: &[u8; 32],
    recovery_id: &[u8; 8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
    salt: [u8; SALT_LEN],
) -> Result<Vec<u8>> {
    let aead_alg =
        recovery_aead(suite_id).ok_or(Error::InvalidInput("unknown MQP1-Recovery suite_id"))?;
    let flags = if bucket_padding {
        FLAG_BUCKET_PADDED
    } else {
        0
    };

    let mut header = [0u8; RECOVERY_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_MQP1);
    header[4] = PROTOCOL_VERSION;
    header[5..7].copy_from_slice(&suite_id.to_be_bytes());
    header[7..9].copy_from_slice(&flags.to_be_bytes());
    header[9..17].copy_from_slice(recovery_id);
    header[17..49].copy_from_slice(&salt);

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(
        recovery_secret,
        &header,
        &aad_hash,
        DOM_MQP1_RECOVERY_KDF,
        okm_slice,
    )?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let body = prepare_body(plaintext, bucket_padding)?;
    let full_aad = concat_aad(&header, aad);
    let ct_and_tag = aead::encrypt_vec(aead_alg, &enc_key, nonce, &full_aad, &body)?;
    let commitment = mqp1_commit(&commit_key, &header, &aad_hash, &ct_and_tag);

    let ct_len_u32 = u32::try_from(ct_and_tag.len()).expect("ct fits u32");
    let mut out = Vec::with_capacity(RECOVERY_HEADER_LEN + 4 + ct_and_tag.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&ct_and_tag);
    out.extend_from_slice(&commitment);
    Ok(out)
}

/// Wrap `plaintext` for an offline Recovery Kit (independent of password & OS Pepper).
pub fn seal_recovery(
    recovery_secret: &[u8; 32],
    recovery_id: &[u8; 8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    fill_os_random(&mut salt)?;
    seal_recovery_with_salt(
        recovery_secret,
        recovery_id,
        plaintext,
        aad,
        suite_id,
        bucket_padding,
        salt,
    )
}

/// Verify and unwrap an `MQP1-Recovery` blob under `policy`.
pub fn open_recovery(
    recovery_secret: &[u8; 32],
    blob: &[u8],
    expected_recovery_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    reject_if_reserved(blob, None)?;
    if blob.len() < RECOVERY_HEADER_LEN + 4 + TAG_LEN + 32 || blob[..4] != MAGIC_MQP1 {
        return Err(Error::DecryptionFailed);
    }

    let version = blob[4];
    let suite_id = u16::from_be_bytes([blob[5], blob[6]]);
    let flags = u16::from_be_bytes([blob[7], blob[8]]);
    reject_if_reserved(blob, Some(suite_id))?;

    let aead_alg = match recovery_aead(suite_id) {
        Some(a) if version == PROTOCOL_VERSION => a,
        _ => return Err(Error::DecryptionFailed),
    };
    if (flags & !FLAG_BUCKET_PADDED) != 0 {
        return Err(Error::DecryptionFailed);
    }

    let ct_len = u32::from_be_bytes(
        blob[RECOVERY_HEADER_LEN..RECOVERY_HEADER_LEN + 4]
            .try_into()
            .expect("4"),
    ) as usize;
    let expected_total = (RECOVERY_HEADER_LEN + 4)
        .checked_add(ct_len)
        .and_then(|v| v.checked_add(32))
        .ok_or(Error::DecryptionFailed)?;
    if ct_len < TAG_LEN || blob.len() != expected_total {
        return Err(Error::DecryptionFailed);
    }

    policy.check_mqp1_suite(suite_id)?;
    let is_padded = (flags & FLAG_BUCKET_PADDED) != 0;
    if policy.require_bucket_padding && !is_padded {
        return Err(Error::PolicyViolation(
            "LocalPolicy requires Bucket Padding on MQP1-Recovery",
        ));
    }

    let recovery_id = &blob[9..17];
    if let Some(exp_id) = expected_recovery_id
        && !ct_eq(recovery_id, exp_id)
    {
        return Err(Error::DecryptionFailed);
    }

    let header = &blob[..RECOVERY_HEADER_LEN];
    let ct_start = RECOVERY_HEADER_LEN + 4;
    let ct_and_tag = &blob[ct_start..ct_start + ct_len];
    let commitment: [u8; 32] = blob[ct_start + ct_len..ct_start + ct_len + 32]
        .try_into()
        .expect("32");

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(
        recovery_secret,
        header,
        &aad_hash,
        DOM_MQP1_RECOVERY_KDF,
        okm_slice,
    )
    .map_err(|_| Error::DecryptionFailed)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let expected_commit = mqp1_commit(&commit_key, header, &aad_hash, ct_and_tag);
    if !ct_eq(&expected_commit, &commitment) {
        return Err(Error::DecryptionFailed);
    }

    let full_aad = concat_aad(header, aad);
    let body = aead::decrypt_vec(aead_alg, &enc_key, nonce, &full_aad, ct_and_tag)?;
    if is_padded {
        bucket_unpad(&body)
    } else {
        Ok(body)
    }
}

// ---------------------------------------------------------------------------
// RFC 4648 Base32 (No-Pad) & Printable Checksummed Codes (Section 8.6)
// ---------------------------------------------------------------------------

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub(crate) fn b32_encode_nopad(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer = 0u32;
    let mut bits_left = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(B32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(B32_ALPHABET[idx] as char);
    }
    out
}

pub(crate) fn b32_decode_nopad(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if matches!(bytes.len() % 8, 1 | 3 | 6) {
        return Err(Error::InvalidFormat("invalid Base32 length"));
    }
    let mut out = Vec::with_capacity((bytes.len() * 5) / 8);
    let mut buffer = 0u32;
    let mut bits_left = 0u32;
    for &ch in bytes {
        let val = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'2'..=b'7' => u32::from((ch - b'2') + 26),
            _ => return Err(Error::InvalidFormat("invalid Base32 character")),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    if bits_left > 0 && (buffer & ((1u32 << bits_left) - 1)) != 0 {
        return Err(Error::InvalidFormat(
            "non-canonical trailing bits in Base32 encoding",
        ));
    }
    Ok(out)
}

pub(crate) fn format_grouped_code(prefix: &str, b32: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1 + b32.len() + b32.len() / 4);
    out.push_str(prefix);
    for chunk in b32.as_bytes().chunks(4) {
        out.push('-');
        out.push_str(core::str::from_utf8(chunk).expect("ASCII Base32"));
    }
    out
}

pub(crate) fn normalize_code_body(
    code: &str,
    expected_prefix_no_hyphen: &'static str,
    err_msg: &'static str,
) -> Result<String> {
    let mut normalized = String::with_capacity(code.len());
    for ch in code.chars() {
        if ch.is_whitespace() || ch == '-' {
            continue;
        }
        normalized.push(ch.to_ascii_uppercase());
    }
    let Some(body) = normalized.strip_prefix(expected_prefix_no_hyphen) else {
        return Err(Error::InvalidFormat(err_msg));
    };
    Ok(body.to_owned())
}

fn encode_checksummed_32(prefix: &str, domain: &[u8], secret: &[u8; 32]) -> Zeroizing<String> {
    let checksum = sha256_parts(&[domain, secret]);
    let mut raw = Zeroizing::new([0u8; 36]);
    raw[..32].copy_from_slice(secret);
    raw[32..36].copy_from_slice(&checksum[..4]);
    let b32 = Zeroizing::new(b32_encode_nopad(&*raw));
    Zeroizing::new(format_grouped_code(prefix, &b32))
}

fn decode_checksummed_32(
    expected_prefix_no_hyphen: &'static str,
    domain: &[u8],
    code: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let body = normalize_code_body(
        code,
        expected_prefix_no_hyphen,
        "invalid secret code prefix",
    )?;
    if body.len() != 58 {
        return Err(Error::InvalidFormat("invalid secret code length"));
    }
    let raw = Zeroizing::new(b32_decode_nopad(&body)?);
    if raw.len() != 36 {
        return Err(Error::InvalidFormat("invalid decoded secret code length"));
    }
    let secret = &raw[..32];
    let checksum = &raw[32..36];
    let expected = sha256_parts(&[domain, secret]);
    if !ct_eq(checksum, &expected[..4]) {
        return Err(Error::InvalidFormat("secret code checksum mismatch"));
    }
    let out = Zeroizing::new(<[u8; 32]>::try_from(secret).expect("32"));
    Ok(out)
}

/// Encode a 32-byte `Account Secret Key` into `MSPQV-AK1-...` with 32-bit checksum.
#[must_use]
pub fn encode_account_secret_key(ask: &[u8; 32]) -> Zeroizing<String> {
    encode_checksummed_32("MSPQV-AK1", DOM_ASK_CHECKSUM, ask)
}

/// Decode and checksum-verify an `MSPQV-AK1-...` printable code.
pub fn decode_account_secret_key(code: &str) -> Result<Zeroizing<[u8; 32]>> {
    decode_checksummed_32("MSPQVAK1", DOM_ASK_CHECKSUM, code)
}

/// Encode a 32-byte `Recovery Secret` into `MSPQV-RK1-...` with 32-bit checksum.
#[must_use]
pub fn encode_recovery_secret(recovery_secret: &[u8; 32]) -> Zeroizing<String> {
    encode_checksummed_32("MSPQV-RK1", DOM_RECOVERY_CHECKSUM, recovery_secret)
}

/// Decode and checksum-verify an `MSPQV-RK1-...` printable code.
pub fn decode_recovery_secret(code: &str) -> Result<Zeroizing<[u8; 32]>> {
    decode_checksummed_32("MSPQVRK1", DOM_RECOVERY_CHECKSUM, code)
}

// ---------------------------------------------------------------------------
// VaultRootBundle & Deterministic Subkey Hierarchy (Section 8.7)
// ---------------------------------------------------------------------------

pub const VAULT_BUNDLE_VERSION: u8 = 0x01;
pub const VAULT_BUNDLE_LEN: usize = 53;

/// Canonical 53-byte vault root bundle encrypted inside `MQP1` wrappers.
#[derive(Clone, ZeroizeOnDrop)]
pub struct VaultRootBundle {
    #[zeroize(skip)]
    pub vault_id: [u8; 16],
    #[zeroize(skip)]
    pub key_version: u32,
    pub vault_root_key: [u8; 32],
}

impl VaultRootBundle {
    /// Encode to canonical 53 bytes (`0x01 || vault_id[16] || key_version[4] || vrk[32]`).
    pub fn encode(&self) -> Result<Zeroizing<[u8; VAULT_BUNDLE_LEN]>> {
        if self.key_version == 0 {
            return Err(Error::InvalidInput("key_version must be >= 1"));
        }
        let mut out = Zeroizing::new([0u8; VAULT_BUNDLE_LEN]);
        out[0] = VAULT_BUNDLE_VERSION;
        out[1..17].copy_from_slice(&self.vault_id);
        out[17..21].copy_from_slice(&self.key_version.to_be_bytes());
        out[21..53].copy_from_slice(&self.vault_root_key);
        Ok(out)
    }

    /// Decode from canonical 53 bytes.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() != VAULT_BUNDLE_LEN || raw[0] != VAULT_BUNDLE_VERSION {
            return Err(Error::InvalidFormat("invalid VaultRootBundle encoding"));
        }
        let vault_id: [u8; 16] = raw[1..17].try_into().expect("16");
        let key_version = u32::from_be_bytes(raw[17..21].try_into().expect("4"));
        if key_version == 0 {
            return Err(Error::InvalidFormat("key_version must be >= 1"));
        }
        let vault_root_key: [u8; 32] = raw[21..53].try_into().expect("32");
        Ok(Self {
            vault_id,
            key_version,
            vault_root_key,
        })
    }
}

/// Complete deterministic operational vault key hierarchy derived from [`VaultRootBundle`].
#[derive(ZeroizeOnDrop)]
pub struct DerivedVaultKeys {
    pub vault_item_key: [u8; 32],
    #[zeroize(skip)]
    pub vault_item_key_id: [u8; 8],
    pub vault_stream_key: [u8; 32],
    #[zeroize(skip)]
    // `HybridSigner` and `HybridKem` implement `ZeroizeOnDrop` themselves.
    pub vault_identity_signer: HybridSigner,
    #[zeroize(skip)]
    pub user_kem: HybridKem,
}

/// Deterministically derive all operational vault subkeys via `HKDF-SHA-512`.
pub fn derive_vault_keys(
    bundle: &VaultRootBundle,
    sig_suite_id: u16,
    kem_family: KemFamily,
) -> Result<DerivedVaultKeys> {
    if bundle.key_version == 0 {
        return Err(Error::InvalidInput("key_version must be >= 1"));
    }
    let kv = bundle.key_version.to_be_bytes();
    let vrk = &bundle.vault_root_key;
    let vid = &bundle.vault_id;

    let mut item_key = [0u8; 32];
    hkdf_sha512_multi(vrk, vid, &[DOM_VAULT_ITEM_KEY, &kv], &mut item_key)?;

    let kid_full = sha256_parts(&[DOM_SYM_KID, vid, &kv]);
    let item_key_id: [u8; 8] = kid_full[..8].try_into().expect("8");

    let mut stream_key = [0u8; 32];
    hkdf_sha512_multi(vrk, vid, &[DOM_VAULT_STREAM_KEY, &kv], &mut stream_key)?;

    let suite_be = sig_suite_id.to_be_bytes();
    let mut id_seeds = Zeroizing::new([0u8; 64]);
    hkdf_sha512_multi(
        vrk,
        vid,
        &[DOM_VAULT_IDENTITY_SIG, &suite_be, &kv],
        &mut *id_seeds,
    )?;
    let ed_seed: [u8; 32] = id_seeds[0..32].try_into().expect("32");
    let ml_seed: [u8; 32] = id_seeds[32..64].try_into().expect("32");
    let vault_identity_signer = HybridSigner::from_seeds(sig_suite_id, ed_seed, ml_seed)?;

    let fam_byte = [kem_family as u8];
    let mut kem_secret = Zeroizing::new(vec![0u8; kem_family.secret_raw_len()]);
    hkdf_sha512_multi(
        vrk,
        vid,
        &[DOM_VAULT_USER_KEM, &fam_byte, &kv],
        &mut kem_secret,
    )?;
    let user_kem = HybridKem::from_raw_secret(kem_family, &kem_secret)?;

    Ok(DerivedVaultKeys {
        vault_item_key: item_key,
        vault_item_key_id: item_key_id,
        vault_stream_key: stream_key,
        vault_identity_signer,
        user_kem,
    })
}
