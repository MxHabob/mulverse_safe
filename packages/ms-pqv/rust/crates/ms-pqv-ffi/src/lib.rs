//! UniFFI bindings for **MS-PQV v1** (`@mulverse/ms-pqv-mobile` — Android Kotlin & iOS Swift).
//!
//! Zero manual `unsafe` code is written in this crate; FFI ABI scaffolding is
//! generated automatically by `uniffi::setup_scaffolding!()`.

use std::io::{Cursor, Write};
use std::path::Path;

use ms_pqv::{
    Argon2Profile, Error, HybridKem, HybridSigner, KemFamily, LocalPolicy, SignOptions, StreamKey,
    VaultRootBundle, VerifyContext, combine_shares, decode_account_secret_key,
    decode_recovery_secret, decode_share_code, derive_vault_keys, encode_account_secret_key,
    encode_recovery_secret, encode_share_code, kdf, open_device_local, open_kem, open_portable,
    open_recovery, open_stream_transactional, open_stream_two_pass, open_sym, open_vault_payload,
    recipient_id_from_public_blob, seal_device_local, seal_kem, seal_portable, seal_recovery,
    seal_stream_kem, seal_stream_sym, seal_sym, seal_vault_payload_default, share_commitment,
    split_secret, verify,
};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Cross-language UniFFI error enum preserving uniform `DecryptionFailed` semantics.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MsPqvError {
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("unsupported capability: MQR1 is reserved in MS-PQV v1.0")]
    UnsupportedCapability,
    #[error("policy violation: {detail}")]
    PolicyViolation { detail: String },
    #[error("invalid format: {detail}")]
    InvalidFormat { detail: String },
    #[error("invalid input: {detail}")]
    InvalidInput { detail: String },
    #[error("system randomness unavailable")]
    RngFailed,
    #[error("i/o error: {detail}")]
    Io { detail: String },
}

impl From<Error> for MsPqvError {
    fn from(err: Error) -> Self {
        match err {
            Error::DecryptionFailed => Self::DecryptionFailed,
            Error::InvalidSignature => Self::InvalidSignature,
            Error::UnsupportedCapability => Self::UnsupportedCapability,
            Error::PolicyViolation(d) => Self::PolicyViolation {
                detail: d.to_owned(),
            },
            Error::InvalidFormat(d) => Self::InvalidFormat {
                detail: d.to_owned(),
            },
            Error::InvalidInput(d) => Self::InvalidInput {
                detail: d.to_owned(),
            },
            Error::RngFailed => Self::RngFailed,
            Error::Io(e) => Self::Io {
                detail: e.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FfiPolicy {
    Standard,
    HighAssurance,
    MulverseVault,
}

impl FfiPolicy {
    const fn to_core(self) -> LocalPolicy {
        match self {
            Self::Standard => LocalPolicy::standard(),
            Self::HighAssurance => LocalPolicy::high_assurance(),
            Self::MulverseVault => LocalPolicy::mulverse_vault(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiKemKeypair {
    pub public_blob: Vec<u8>,
    pub secret_blob: Vec<u8>,
    pub recipient_id: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSigningKeypair {
    pub signing_blob: Vec<u8>,
    pub verification_blob: Vec<u8>,
    pub key_id: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSignOptions {
    pub domain_purpose: String,
    pub not_before: Option<u64>,
    pub expires_at: Option<u64>,
    pub nonce: Option<Vec<u8>>,
    pub counter: Option<u64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVerifyContext {
    pub expected_domain: String,
    pub now_unix: Option<u64>,
    pub max_clock_skew_secs: u64,
    pub require_time_bounds: bool,
    pub allow_unchecked_time_bounds: bool,
    pub expected_nonce: Option<Vec<u8>>,
    pub min_counter: Option<u64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVerifiedMetadata {
    pub suite_id: u16,
    pub key_id: Vec<u8>,
    pub domain_purpose: String,
    pub not_before: Option<u64>,
    pub expires_at: Option<u64>,
    pub nonce: Option<Vec<u8>>,
    pub counter: Option<u64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiArgon2Profile {
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDerivedVaultKeys {
    pub vault_item_key: Vec<u8>,
    pub vault_item_key_id: Vec<u8>,
    pub vault_stream_key: Vec<u8>,
    pub identity_signing_blob: Vec<u8>,
    pub identity_verification_blob: Vec<u8>,
    pub user_kem_secret_blob: Vec<u8>,
    pub user_kem_public_blob: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiShamirShareItem {
    pub index: u8,
    pub mqh1_blob: Vec<u8>,
    pub commitment: Vec<u8>,
    pub printable_code: String,
}

fn to_arr<const N: usize>(slice: &[u8], name: &str) -> Result<[u8; N], MsPqvError> {
    slice.try_into().map_err(|_| MsPqvError::InvalidInput {
        detail: format!("{name} must be {N} bytes"),
    })
}

fn to_opt_arr<const N: usize>(
    opt: Option<Vec<u8>>,
    name: &str,
) -> Result<Option<[u8; N]>, MsPqvError> {
    match opt {
        None => Ok(None),
        Some(v) => Ok(Some(to_arr::<N>(&v, name)?)),
    }
}

#[uniffi::export]
pub fn ffi_random_bytes(len: u32) -> Result<Vec<u8>, MsPqvError> {
    if len > 1_048_576 {
        return Err(MsPqvError::InvalidInput {
            detail: "len exceeds 1 MiB".to_owned(),
        });
    }
    let mut out = vec![0u8; len as usize];
    kdf::fill_os_random(&mut out)?;
    Ok(out)
}

#[uniffi::export]
pub fn ffi_kem_generate(family: u8) -> Result<FfiKemKeypair, MsPqvError> {
    let fam = KemFamily::from_byte(family)?;
    let kp = HybridKem::generate(fam)?;
    Ok(FfiKemKeypair {
        public_blob: kp.public_blob().to_vec(),
        secret_blob: kp.secret_blob().to_vec(),
        recipient_id: kp.recipient_id().to_vec(),
    })
}

#[uniffi::export]
pub fn ffi_kem_recipient_id(mqk1_blob: Vec<u8>) -> Result<Vec<u8>, MsPqvError> {
    Ok(recipient_id_from_public_blob(&mqk1_blob)?.to_vec())
}

#[uniffi::export]
pub fn ffi_seal_kem(
    recipient_mqk1: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, MsPqvError> {
    Ok(seal_kem(
        &recipient_mqk1,
        &plaintext,
        &aad,
        suite_id,
        bucket_padding,
    )?)
}

#[uniffi::export]
pub fn ffi_open_kem(
    secret_mqd1: Vec<u8>,
    envelope: Vec<u8>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let kp = HybridKem::from_secret_blob(&secret_mqd1)?;
    Ok(open_kem(&kp, &envelope, &aad, &policy.to_core())?.to_vec())
}

#[uniffi::export]
pub fn ffi_seal_sym(
    sym_key: Vec<u8>,
    key_id: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, MsPqvError> {
    let sk = Zeroizing::new(to_arr::<32>(&sym_key, "sym_key")?);
    let kid = to_arr::<8>(&key_id, "key_id")?;
    Ok(seal_sym(
        &sk,
        &kid,
        &plaintext,
        &aad,
        suite_id,
        bucket_padding,
    )?)
}

#[uniffi::export]
pub fn ffi_open_sym(
    sym_key: Vec<u8>,
    envelope: Vec<u8>,
    expected_key_id: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let sk = Zeroizing::new(to_arr::<32>(&sym_key, "sym_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    Ok(open_sym(&sk, &envelope, exp_kid.as_ref(), &aad, &policy.to_core())?.to_vec())
}

#[uniffi::export]
pub fn ffi_sig_generate(suite_id: u16) -> Result<FfiSigningKeypair, MsPqvError> {
    let signer = HybridSigner::generate(suite_id)?;
    Ok(FfiSigningKeypair {
        signing_blob: signer.signing_blob().to_vec(),
        verification_blob: signer.verification_blob().to_vec(),
        key_id: signer.key_id().to_vec(),
    })
}

#[uniffi::export]
pub fn ffi_sig_sign(
    mqs1_blob: Vec<u8>,
    payload: Vec<u8>,
    options: FfiSignOptions,
) -> Result<Vec<u8>, MsPqvError> {
    let signer = HybridSigner::from_signing_blob(&mqs1_blob)?;
    let nonce = to_opt_arr::<16>(options.nonce, "nonce")?;
    let opts = SignOptions {
        domain_purpose: &options.domain_purpose,
        not_before: options.not_before,
        expires_at: options.expires_at,
        nonce,
        counter: options.counter,
    };
    Ok(signer.sign(&payload, &opts)?)
}

#[uniffi::export]
pub fn ffi_sig_verify(
    mqv1_blob: Vec<u8>,
    signature: Vec<u8>,
    payload: Vec<u8>,
    ctx: FfiVerifyContext,
    policy: FfiPolicy,
) -> Result<FfiVerifiedMetadata, MsPqvError> {
    let exp_nonce = to_opt_arr::<16>(ctx.expected_nonce, "expected_nonce")?;
    let core_ctx = VerifyContext {
        expected_domain: &ctx.expected_domain,
        now_unix: ctx.now_unix,
        max_clock_skew_secs: ctx.max_clock_skew_secs,
        require_time_bounds: ctx.require_time_bounds,
        allow_unchecked_time_bounds: ctx.allow_unchecked_time_bounds,
        expected_nonce: exp_nonce,
        min_counter: ctx.min_counter,
    };
    let meta = verify(
        &mqv1_blob,
        &signature,
        &payload,
        &core_ctx,
        &policy.to_core(),
    )?;
    Ok(FfiVerifiedMetadata {
        suite_id: meta.suite_id,
        key_id: meta.key_id.to_vec(),
        domain_purpose: meta.domain_purpose,
        not_before: meta.not_before,
        expires_at: meta.expires_at,
        nonce: meta.nonce.map(|n| n.to_vec()),
        counter: meta.counter,
    })
}

#[uniffi::export]
pub fn ffi_seal_portable(
    password: Vec<u8>,
    plaintext: Vec<u8>,
    account_secret_key: Option<Vec<u8>>,
    aad: Vec<u8>,
    suite_id: u16,
    profile: FfiArgon2Profile,
    bucket_padding: bool,
) -> Result<Vec<u8>, MsPqvError> {
    let ask = to_opt_arr::<32>(account_secret_key, "account_secret_key")?.map(Zeroizing::new);
    let core_profile = Argon2Profile {
        memory_kib: profile.memory_kib,
        time_cost: profile.time_cost,
        parallelism: profile.parallelism,
    };
    Ok(seal_portable(
        &password,
        &plaintext,
        ask.as_deref(),
        &aad,
        suite_id,
        core_profile,
        bucket_padding,
    )?)
}

#[uniffi::export]
pub fn ffi_open_portable(
    password: Vec<u8>,
    blob: Vec<u8>,
    account_secret_key: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let ask = to_opt_arr::<32>(account_secret_key, "account_secret_key")?.map(Zeroizing::new);
    Ok(open_portable(&password, &blob, ask.as_deref(), &aad, &policy.to_core())?.to_vec())
}

#[uniffi::export]
pub fn ffi_seal_device_local(
    device_pepper: Vec<u8>,
    device_id: Vec<u8>,
    plaintext: Vec<u8>,
    unlock_secret: Option<Vec<u8>>,
    aad: Vec<u8>,
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, MsPqvError> {
    let pep = Zeroizing::new(to_arr::<32>(&device_pepper, "device_pepper")?);
    let did = to_arr::<16>(&device_id, "device_id")?;
    let us = to_opt_arr::<32>(unlock_secret, "unlock_secret")?.map(Zeroizing::new);
    Ok(seal_device_local(
        &pep,
        &did,
        &plaintext,
        us.as_deref(),
        &aad,
        suite_id,
        bucket_padding,
    )?)
}

#[uniffi::export]
pub fn ffi_open_device_local(
    device_pepper: Vec<u8>,
    blob: Vec<u8>,
    expected_device_id: Option<Vec<u8>>,
    unlock_secret: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let pep = Zeroizing::new(to_arr::<32>(&device_pepper, "device_pepper")?);
    let exp_id = to_opt_arr::<16>(expected_device_id, "expected_device_id")?;
    let us = to_opt_arr::<32>(unlock_secret, "unlock_secret")?.map(Zeroizing::new);
    Ok(open_device_local(
        &pep,
        &blob,
        exp_id.as_ref(),
        us.as_deref(),
        &aad,
        &policy.to_core(),
    )?
    .to_vec())
}

#[uniffi::export]
pub fn ffi_seal_recovery(
    recovery_secret: Vec<u8>,
    recovery_id: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, MsPqvError> {
    let rs = Zeroizing::new(to_arr::<32>(&recovery_secret, "recovery_secret")?);
    let rid = to_arr::<8>(&recovery_id, "recovery_id")?;
    Ok(seal_recovery(
        &rs,
        &rid,
        &plaintext,
        &aad,
        suite_id,
        bucket_padding,
    )?)
}

#[uniffi::export]
pub fn ffi_open_recovery(
    recovery_secret: Vec<u8>,
    blob: Vec<u8>,
    expected_recovery_id: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let rs = Zeroizing::new(to_arr::<32>(&recovery_secret, "recovery_secret")?);
    let exp_id = to_opt_arr::<8>(expected_recovery_id, "expected_recovery_id")?;
    Ok(open_recovery(&rs, &blob, exp_id.as_ref(), &aad, &policy.to_core())?.to_vec())
}

#[uniffi::export]
pub fn ffi_encode_account_secret_key(ask: Vec<u8>) -> Result<String, MsPqvError> {
    let arr = Zeroizing::new(to_arr::<32>(&ask, "account_secret_key")?);
    Ok(encode_account_secret_key(&arr).to_string())
}

#[uniffi::export]
pub fn ffi_decode_account_secret_key(code: String) -> Result<Vec<u8>, MsPqvError> {
    Ok(decode_account_secret_key(&code)?.to_vec())
}

#[uniffi::export]
pub fn ffi_encode_recovery_secret(recovery_secret: Vec<u8>) -> Result<String, MsPqvError> {
    let arr = Zeroizing::new(to_arr::<32>(&recovery_secret, "recovery_secret")?);
    Ok(encode_recovery_secret(&arr).to_string())
}

#[uniffi::export]
pub fn ffi_decode_recovery_secret(code: String) -> Result<Vec<u8>, MsPqvError> {
    Ok(decode_recovery_secret(&code)?.to_vec())
}

#[uniffi::export]
pub fn ffi_derive_vault_keys(
    vault_id: Vec<u8>,
    key_version: u32,
    vault_root_key: Vec<u8>,
    sig_suite_id: u16,
    kem_family: u8,
) -> Result<FfiDerivedVaultKeys, MsPqvError> {
    let bundle = VaultRootBundle {
        vault_id: to_arr::<16>(&vault_id, "vault_id")?,
        key_version,
        vault_root_key: to_arr::<32>(&vault_root_key, "vault_root_key")?,
    };
    let fam = KemFamily::from_byte(kem_family)?;
    let derived = derive_vault_keys(&bundle, sig_suite_id, fam)?;
    Ok(FfiDerivedVaultKeys {
        vault_item_key: derived.vault_item_key.to_vec(),
        vault_item_key_id: derived.vault_item_key_id.to_vec(),
        vault_stream_key: derived.vault_stream_key.to_vec(),
        identity_signing_blob: derived.vault_identity_signer.signing_blob().to_vec(),
        identity_verification_blob: derived.vault_identity_signer.verification_blob().to_vec(),
        user_kem_secret_blob: derived.user_kem.secret_blob().to_vec(),
        user_kem_public_blob: derived.user_kem.public_blob().to_vec(),
    })
}

#[uniffi::export]
pub fn ffi_seal_vault_payload(
    item_key: Vec<u8>,
    stream_key: Vec<u8>,
    key_id: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>, MsPqvError> {
    let ik = Zeroizing::new(to_arr::<32>(&item_key, "item_key")?);
    let sk = Zeroizing::new(to_arr::<32>(&stream_key, "stream_key")?);
    let kid = to_arr::<8>(&key_id, "key_id")?;
    Ok(seal_vault_payload_default(
        &ik, &sk, &kid, &plaintext, &aad,
    )?)
}

#[uniffi::export]
pub fn ffi_open_vault_payload(
    item_key: Vec<u8>,
    stream_key: Vec<u8>,
    blob: Vec<u8>,
    expected_key_id: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let ik = Zeroizing::new(to_arr::<32>(&item_key, "item_key")?);
    let sk = Zeroizing::new(to_arr::<32>(&stream_key, "stream_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    Ok(open_vault_payload(&ik, &sk, &blob, exp_kid.as_ref(), &aad, &policy.to_core())?.to_vec())
}

/// True `O(1)` (~64 KiB RAM) file-to-file encryption on mobile without crossing FFI per chunk!
#[uniffi::export]
pub fn ffi_seal_file_sym(
    sym_key: Vec<u8>,
    key_id: Vec<u8>,
    src_path: String,
    dst_path: String,
    aad: Vec<u8>,
    suite_id: u16,
    chunk_size: u32,
) -> Result<u64, MsPqvError> {
    let sk = Zeroizing::new(to_arr::<32>(&sym_key, "sym_key")?);
    let kid = to_arr::<8>(&key_id, "key_id")?;
    let mut src = std::io::BufReader::new(std::fs::File::open(src_path).map_err(Error::Io)?);
    let mut dst = std::io::BufWriter::new(std::fs::File::create(dst_path).map_err(Error::Io)?);
    let written = seal_stream_sym(&sk, &kid, &mut src, &mut dst, &aad, suite_id, chunk_size)?;
    dst.flush().map_err(Error::Io)?;
    dst.into_inner()
        .map_err(|e| Error::Io(e.into_error()))?
        .sync_all()
        .map_err(Error::Io)?;
    Ok(written)
}

/// True `O(1)` (~64 KiB RAM) transactional file decryption (atomic 0600 staging -> rename).
#[uniffi::export]
pub fn ffi_open_file_sym_transactional(
    sym_key: Vec<u8>,
    src_path: String,
    dest_path: String,
    expected_key_id: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<u64, MsPqvError> {
    let sk = Zeroizing::new(to_arr::<32>(&sym_key, "sym_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    let mut src = std::io::BufReader::new(std::fs::File::open(src_path).map_err(Error::Io)?);
    Ok(open_stream_transactional(
        &StreamKey::Sym(&sk),
        &mut src,
        Path::new(&dest_path),
        exp_kid.as_ref(),
        &aad,
        &policy.to_core(),
    )?)
}

#[uniffi::export]
pub fn ffi_seal_file_kem(
    recipient_mqk1: Vec<u8>,
    src_path: String,
    dst_path: String,
    aad: Vec<u8>,
    suite_id: u16,
    chunk_size: u32,
) -> Result<u64, MsPqvError> {
    let mut src = std::io::BufReader::new(std::fs::File::open(src_path).map_err(Error::Io)?);
    let mut dst = std::io::BufWriter::new(std::fs::File::create(dst_path).map_err(Error::Io)?);
    let written = seal_stream_kem(
        &recipient_mqk1,
        &mut src,
        &mut dst,
        &aad,
        suite_id,
        chunk_size,
    )?;
    dst.flush().map_err(Error::Io)?;
    dst.into_inner()
        .map_err(|e| Error::Io(e.into_error()))?
        .sync_all()
        .map_err(Error::Io)?;
    Ok(written)
}

#[uniffi::export]
pub fn ffi_open_file_kem_transactional(
    secret_mqd1: Vec<u8>,
    src_path: String,
    dest_path: String,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<u64, MsPqvError> {
    let kp = HybridKem::from_secret_blob(&secret_mqd1)?;
    let mut src = std::io::BufReader::new(std::fs::File::open(src_path).map_err(Error::Io)?);
    Ok(open_stream_transactional(
        &StreamKey::Kem(&kp),
        &mut src,
        Path::new(&dest_path),
        None,
        &aad,
        &policy.to_core(),
    )?)
}

#[uniffi::export]
pub fn ffi_open_stream_sym_two_pass(
    sym_key: Vec<u8>,
    stream_blob: Vec<u8>,
    expected_key_id: Option<Vec<u8>>,
    aad: Vec<u8>,
    policy: FfiPolicy,
) -> Result<Vec<u8>, MsPqvError> {
    let sk = Zeroizing::new(to_arr::<32>(&sym_key, "sym_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    let mut out = Vec::new();
    open_stream_two_pass(
        &StreamKey::Sym(&sk),
        &mut Cursor::new(&stream_blob),
        &mut out,
        exp_kid.as_ref(),
        &aad,
        &policy.to_core(),
    )?;
    Ok(out)
}

#[uniffi::export]
pub fn ffi_shamir_split(
    secret: Vec<u8>,
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<FfiShamirShareItem>, MsPqvError> {
    let shares = split_secret(&secret, threshold, total_shares)?;
    let mut out = Vec::with_capacity(shares.len());
    for (idx, s) in shares.iter().enumerate() {
        out.push(FfiShamirShareItem {
            index: u8::try_from(idx + 1).expect("1..=255"),
            mqh1_blob: s.to_vec(),
            commitment: share_commitment(s)?.to_vec(),
            printable_code: encode_share_code(s)?.to_string(),
        });
    }
    Ok(out)
}

#[uniffi::export]
pub fn ffi_shamir_combine(share_blobs: Vec<Vec<u8>>) -> Result<Vec<u8>, MsPqvError> {
    Ok(combine_shares(&share_blobs)?.to_vec())
}

#[uniffi::export]
pub fn ffi_shamir_combine_codes(codes: Vec<String>) -> Result<Vec<u8>, MsPqvError> {
    let mut blobs = Vec::with_capacity(codes.len());
    for c in &codes {
        blobs.push(decode_share_code(c)?);
    }
    let refs: Vec<&[u8]> = blobs.iter().map(|b| b.as_slice()).collect();
    Ok(combine_shares(&refs)?.to_vec())
}

#[uniffi::export]
pub fn ffi_shamir_commitment(mqh1_blob: Vec<u8>) -> Result<Vec<u8>, MsPqvError> {
    Ok(share_commitment(&mqh1_blob)?.to_vec())
}

#[uniffi::export]
pub fn ffi_shamir_decode_code(code: String) -> Result<Vec<u8>, MsPqvError> {
    Ok(decode_share_code(&code)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ffi_roundtrip_all_primitives() {
        let kp = ffi_kem_generate(1).unwrap();
        let env = ffi_seal_kem(
            kp.public_blob.clone(),
            b"hello-mobile".to_vec(),
            b"aad".to_vec(),
            0x0101,
            true,
        )
        .unwrap();
        let pt = ffi_open_kem(
            kp.secret_blob,
            env,
            b"aad".to_vec(),
            FfiPolicy::MulverseVault,
        )
        .unwrap();
        assert_eq!(pt, b"hello-mobile");

        let sk = ffi_sig_generate(0x0301).unwrap();
        let sig = ffi_sig_sign(
            sk.signing_blob,
            b"manifest".to_vec(),
            FfiSignOptions {
                domain_purpose: "legacy.policy.manifest".to_owned(),
                not_before: None,
                expires_at: None,
                nonce: None,
                counter: Some(1),
            },
        )
        .unwrap();
        let meta = ffi_sig_verify(
            sk.verification_blob,
            sig,
            b"manifest".to_vec(),
            FfiVerifyContext {
                expected_domain: "legacy.policy.manifest".to_owned(),
                now_unix: None,
                max_clock_skew_secs: 0,
                require_time_bounds: false,
                allow_unchecked_time_bounds: false,
                expected_nonce: None,
                min_counter: Some(1),
            },
            FfiPolicy::Standard,
        )
        .unwrap();
        assert_eq!(meta.counter, Some(1));

        let secret = ffi_random_bytes(32).unwrap();
        let shares = ffi_shamir_split(secret.clone(), 2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        let rec = ffi_shamir_combine_codes(vec![
            shares[0].printable_code.clone(),
            shares[2].printable_code.clone(),
        ])
        .unwrap();
        assert_eq!(rec, secret);
    }
}
