#![forbid(unsafe_code)]

//! Authenticated Envelopes: `MQN1-KEM` (`0x0101..0x0104`) and `MQN1-Sym` (`0x0201..0x0202`).
//!
//! Matches `packages/ms-pqv/spec/MS_PQV_V1_SPEC.md` Section 5:
//! - Full header + `SHA-256(aad)` binding into `HKDF-SHA-512`
//! - `HMAC-SHA-256` Key Commitment verified in constant time BEFORE AEAD decryption
//! - Optional / policy-enforced Canonical Bucket Padding verified strictly AFTER AEAD
//! - Single uniform [`Error::DecryptionFailed`] on all auth/format/padding failures

use zeroize::Zeroizing;

use crate::{
    aead::{self, AeadAlg, TAG_LEN},
    error::{Error, Result},
    kdf::{ct_eq, derive_header_bound_okm, fill_os_random, hmac_sha256_parts, sha256},
    kem::{
        HybridKem, KemFamily, encapsulate_to_wire, parse_public_blob, recipient_id_from_public_blob,
    },
    padding::{MAX_BUCKET_FRAME, MAX_BUCKET_PLAINTEXT, bucket_pad, bucket_unpad},
    suites::{
        DOM_MQN1_COMMIT, DOM_MQN1_KEM_KDF, DOM_MQN1_SYM_KDF, LocalPolicy, MAGIC_MQN1,
        MAX_MQN1_UNPADDED_PLAINTEXT, PROTOCOL_VERSION, SUITE_MQN1_COMPOSITE1024_AES256GCM,
        SUITE_MQN1_COMPOSITE1024_XCHACHA20, SUITE_MQN1_SYM_AES256GCM, SUITE_MQN1_SYM_XCHACHA20,
        SUITE_MQN1_XWING_AES256GCM, SUITE_MQN1_XWING_XCHACHA20, reject_if_reserved,
    },
};

pub const FLAG_NONE: u16 = 0x0000;
pub const FLAG_BUCKET_PADDED: u16 = 0x0001;
const ALLOWED_FLAGS_MASK: u16 = FLAG_BUCKET_PADDED;

pub const DEFAULT_KEM_SUITE: u16 = SUITE_MQN1_XWING_AES256GCM;
pub const DEFAULT_SYM_SUITE: u16 = SUITE_MQN1_SYM_AES256GCM;

// magic(4)+ver(1)+suite(2)+flags(2)+rid(8)+ct_x(32)+ct_m_len(2)+nonce_len(1)+ct_len(4)+tag(16)+commit(32) = 104 B
const KEM_FIXED_OVERHEAD: usize = 104;
// magic(4)+ver(1)+suite(2)+flags(2)+key_id(8)+salt(32) = 49 B
const SYM_HEADER_LEN: usize = 49;
const SYM_FIXED_OVERHEAD: usize = SYM_HEADER_LEN + 4 + TAG_LEN + 32; // 101 B

fn kem_suite_params(suite_id: u16) -> Option<(KemFamily, AeadAlg)> {
    match suite_id {
        SUITE_MQN1_XWING_AES256GCM => Some((KemFamily::XWing, AeadAlg::Aes256Gcm)),
        SUITE_MQN1_XWING_XCHACHA20 => Some((KemFamily::XWing, AeadAlg::XChaCha20Poly1305)),
        SUITE_MQN1_COMPOSITE1024_AES256GCM => Some((KemFamily::CompositeMax, AeadAlg::Aes256Gcm)),
        SUITE_MQN1_COMPOSITE1024_XCHACHA20 => {
            Some((KemFamily::CompositeMax, AeadAlg::XChaCha20Poly1305))
        }
        _ => None,
    }
}

fn sym_suite_aead(suite_id: u16) -> Option<AeadAlg> {
    match suite_id {
        SUITE_MQN1_SYM_AES256GCM => Some(AeadAlg::Aes256Gcm),
        SUITE_MQN1_SYM_XCHACHA20 => Some(AeadAlg::XChaCha20Poly1305),
        _ => None,
    }
}

/// Fixed per-envelope byte overhead excluding optional Canonical Bucket Padding.
pub fn envelope_overhead(suite_id: u16) -> Result<usize> {
    if let Some((family, alg)) = kem_suite_params(suite_id) {
        return Ok(KEM_FIXED_OVERHEAD + family.ct_m_len() + alg.nonce_len());
    }
    if sym_suite_aead(suite_id).is_some() {
        return Ok(SYM_FIXED_OVERHEAD);
    }
    Err(Error::InvalidInput("unknown MQN1 suite_id"))
}

/// Public envelope mode discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeMode {
    Kem,
    Sym,
}

/// Non-secret metadata parsed from an `MQN1` envelope without decrypting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeInfo {
    pub mode: EnvelopeMode,
    pub suite_id: u16,
    pub flags: u16,
    pub bucket_padded: bool,
    pub id: [u8; 8],
    pub header_len: usize,
    pub ciphertext_len: usize,
    pub total_len: usize,
}

enum ParsedMqn1<'a> {
    Kem {
        suite_id: u16,
        flags: u16,
        family: KemFamily,
        aead_alg: AeadAlg,
        rid: [u8; 8],
        ct_x: [u8; 32],
        ct_m: &'a [u8],
        nonce: &'a [u8],
        header: &'a [u8],
        ct_and_tag: &'a [u8],
        commitment: [u8; 32],
    },
    Sym {
        suite_id: u16,
        flags: u16,
        aead_alg: AeadAlg,
        key_id: [u8; 8],
        header: &'a [u8],
        ct_and_tag: &'a [u8],
        commitment: [u8; 32],
    },
}

fn parse_mqn1(data: &[u8]) -> Result<ParsedMqn1<'_>> {
    reject_if_reserved(data, None)?;
    if data.len() < 9 || data[..4] != MAGIC_MQN1 {
        return Err(Error::InvalidFormat("bad MQN1 magic or length"));
    }
    let version = data[4];
    let suite_id = u16::from_be_bytes([data[5], data[6]]);
    let flags = u16::from_be_bytes([data[7], data[8]]);
    reject_if_reserved(data, Some(suite_id))?;
    if version != PROTOCOL_VERSION {
        return Err(Error::InvalidFormat("unsupported MQN1 version"));
    }
    if (flags & !ALLOWED_FLAGS_MASK) != 0 {
        return Err(Error::InvalidFormat("unknown MQN1 flags"));
    }

    if let Some((family, aead_alg)) = kem_suite_params(suite_id) {
        let expected_ct_m_len = family.ct_m_len();
        let expected_nonce_len = aead_alg.nonce_len();
        let min_len = KEM_FIXED_OVERHEAD + expected_ct_m_len + expected_nonce_len;
        if data.len() < min_len {
            return Err(Error::InvalidFormat("truncated MQN1-KEM envelope"));
        }

        let mut pos = 9;
        let rid: [u8; 8] = data[pos..pos + 8].try_into().expect("8");
        pos += 8;
        let ct_x: [u8; 32] = data[pos..pos + 32].try_into().expect("32");
        pos += 32;
        let ct_m_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if ct_m_len != expected_ct_m_len {
            return Err(Error::InvalidFormat("invalid KEM ciphertext length"));
        }
        let ct_m = &data[pos..pos + ct_m_len];
        pos += ct_m_len;
        let nonce_len = data[pos] as usize;
        pos += 1;
        if nonce_len != expected_nonce_len {
            return Err(Error::InvalidFormat("invalid nonce length"));
        }
        let nonce = &data[pos..pos + nonce_len];
        pos += nonce_len;
        let header_end = pos;

        let ct_len = u32::from_be_bytes(data[pos..pos + 4].try_into().expect("4")) as usize;
        pos += 4;
        let expected_total = pos
            .checked_add(ct_len)
            .and_then(|v| v.checked_add(32))
            .ok_or(Error::InvalidFormat("MQN1-KEM length overflow"))?;
        if ct_len < TAG_LEN || data.len() != expected_total {
            return Err(Error::InvalidFormat(
                "MQN1-KEM ciphertext length mismatch or trailing bytes",
            ));
        }

        let ct_and_tag = &data[pos..pos + ct_len];
        let commitment: [u8; 32] = data[pos + ct_len..pos + ct_len + 32]
            .try_into()
            .expect("32");
        return Ok(ParsedMqn1::Kem {
            suite_id,
            flags,
            family,
            aead_alg,
            rid,
            ct_x,
            ct_m,
            nonce,
            header: &data[..header_end],
            ct_and_tag,
            commitment,
        });
    }

    if let Some(aead_alg) = sym_suite_aead(suite_id) {
        if data.len() < SYM_FIXED_OVERHEAD {
            return Err(Error::InvalidFormat("truncated MQN1-Sym envelope"));
        }
        let key_id: [u8; 8] = data[9..17].try_into().expect("8");
        let header_end = SYM_HEADER_LEN;
        let ct_len =
            u32::from_be_bytes(data[header_end..header_end + 4].try_into().expect("4")) as usize;
        let pos = header_end + 4;
        let expected_total = pos
            .checked_add(ct_len)
            .and_then(|v| v.checked_add(32))
            .ok_or(Error::InvalidFormat("MQN1-Sym length overflow"))?;
        if ct_len < TAG_LEN || data.len() != expected_total {
            return Err(Error::InvalidFormat(
                "MQN1-Sym ciphertext length mismatch or trailing bytes",
            ));
        }

        let ct_and_tag = &data[pos..pos + ct_len];
        let commitment: [u8; 32] = data[pos + ct_len..pos + ct_len + 32]
            .try_into()
            .expect("32");
        return Ok(ParsedMqn1::Sym {
            suite_id,
            flags,
            aead_alg,
            key_id,
            header: &data[..header_end],
            ct_and_tag,
            commitment,
        });
    }

    Err(Error::InvalidFormat("unknown MQN1 suite_id"))
}

/// Inspect non-secret header metadata of an `MQN1` envelope without decrypting.
pub fn inspect_envelope(envelope: &[u8]) -> Result<EnvelopeInfo> {
    match parse_mqn1(envelope)? {
        ParsedMqn1::Kem {
            suite_id,
            flags,
            rid,
            header,
            ct_and_tag,
            ..
        } => Ok(EnvelopeInfo {
            mode: EnvelopeMode::Kem,
            suite_id,
            flags,
            bucket_padded: (flags & FLAG_BUCKET_PADDED) != 0,
            id: rid,
            header_len: header.len(),
            ciphertext_len: ct_and_tag.len(),
            total_len: envelope.len(),
        }),
        ParsedMqn1::Sym {
            suite_id,
            flags,
            key_id,
            header,
            ct_and_tag,
            ..
        } => Ok(EnvelopeInfo {
            mode: EnvelopeMode::Sym,
            suite_id,
            flags,
            bucket_padded: (flags & FLAG_BUCKET_PADDED) != 0,
            id: key_id,
            header_len: header.len(),
            ciphertext_len: ct_and_tag.len(),
            total_len: envelope.len(),
        }),
    }
}

fn compute_commitment(
    commit_key: &[u8; 32],
    header_bytes: &[u8],
    aad_hash: &[u8; 32],
    ct_and_tag: &[u8],
) -> [u8; 32] {
    let ct_len_be = u32::try_from(ct_and_tag.len())
        .expect("MQN1 ciphertext length fits u32")
        .to_be_bytes();
    hmac_sha256_parts(
        commit_key,
        &[
            DOM_MQN1_COMMIT,
            header_bytes,
            aad_hash,
            &ct_len_be,
            ct_and_tag,
        ],
    )
}

fn prepare_plaintext(plaintext: &[u8], bucket_padding: bool) -> Result<(Zeroizing<Vec<u8>>, u16)> {
    if bucket_padding {
        if plaintext.len() > MAX_BUCKET_PLAINTEXT {
            return Err(Error::InvalidInput(
                "plaintext exceeds MAX_BUCKET_PLAINTEXT (65,532 B); use MQC1 streaming",
            ));
        }
        Ok((bucket_pad(plaintext)?, FLAG_BUCKET_PADDED))
    } else {
        if plaintext.len() > MAX_MQN1_UNPADDED_PLAINTEXT {
            return Err(Error::InvalidInput(
                "plaintext exceeds MAX_MQN1_UNPADDED_PLAINTEXT (16 MiB); use MQC1 streaming",
            ));
        }
        Ok((Zeroizing::new(plaintext.to_vec()), FLAG_NONE))
    }
}

fn concat_aad(header: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(header.len() + aad.len());
    full.extend_from_slice(header);
    full.extend_from_slice(aad);
    full
}

// ---------------------------------------------------------------------------
// MQN1-KEM Public API
// ---------------------------------------------------------------------------

/// Seal `plaintext` to an `MQK1` public key using `MQN1-KEM` (OS CSPRNG only).
pub fn seal_kem(
    recipient_public: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    let (family, aead_alg) =
        kem_suite_params(suite_id).ok_or(Error::InvalidInput("unknown MQN1-KEM suite_id"))?;
    let (pub_family, _) = parse_public_blob(recipient_public)?;
    if pub_family != family {
        return Err(Error::InvalidInput(
            "recipient MQK1 family does not match suite_id",
        ));
    }

    let (body, flags) = prepare_plaintext(plaintext, bucket_padding)?;
    let rid = recipient_id_from_public_blob(recipient_public)?;
    let encap = encapsulate_to_wire(recipient_public)?;
    let ss = encap.shared_secret;
    let ct_x = encap.ct_x;
    let ct_m = encap.ct_m;

    let nonce_len = aead_alg.nonce_len();
    let mut nonce = [0u8; 24];
    fill_os_random(&mut nonce[..nonce_len])?;
    let nonce_slice = &nonce[..nonce_len];

    let ct_m_len_u16 = u16::try_from(ct_m.len()).expect("ct_m fits u16");
    let mut header = Vec::with_capacity(9 + 8 + 32 + 2 + ct_m.len() + 1 + nonce_len);
    header.extend_from_slice(&MAGIC_MQN1);
    header.push(PROTOCOL_VERSION);
    header.extend_from_slice(&suite_id.to_be_bytes());
    header.extend_from_slice(&flags.to_be_bytes());
    header.extend_from_slice(&rid);
    header.extend_from_slice(&ct_x);
    header.extend_from_slice(&ct_m_len_u16.to_be_bytes());
    header.extend_from_slice(&ct_m);
    header.push(u8::try_from(nonce_len).expect("nonce len <= 24"));
    header.extend_from_slice(nonce_slice);

    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 64]);
    derive_header_bound_okm(&*ss, &header, &aad_hash, DOM_MQN1_KEM_KDF, &mut *okm)?;
    let enc_key: [u8; 32] = okm[0..32].try_into().expect("32");
    let commit_key: [u8; 32] = okm[32..64].try_into().expect("32");
    let enc_key = Zeroizing::new(enc_key);
    let commit_key = Zeroizing::new(commit_key);

    let full_aad = concat_aad(&header, aad);
    let ct_and_tag = aead::encrypt_vec(aead_alg, &enc_key, nonce_slice, &full_aad, &body)?;
    let commitment = compute_commitment(&commit_key, &header, &aad_hash, &ct_and_tag);

    let ct_len_u32 = u32::try_from(ct_and_tag.len()).expect("ct fits u32");
    let mut out = Vec::with_capacity(header.len() + 4 + ct_and_tag.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&ct_and_tag);
    out.extend_from_slice(&commitment);
    Ok(out)
}

/// Authenticate and decrypt an `MQN1-KEM` envelope under `policy`.
pub fn open_kem(
    private_key: &HybridKem,
    envelope: &[u8],
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    let parsed = match parse_mqn1(envelope) {
        Ok(p) => p,
        Err(Error::UnsupportedCapability) => return Err(Error::UnsupportedCapability),
        Err(_) => return Err(Error::DecryptionFailed),
    };
    let ParsedMqn1::Kem {
        suite_id,
        flags,
        family,
        aead_alg,
        rid,
        ct_x,
        ct_m,
        nonce,
        header,
        ct_and_tag,
        commitment,
    } = parsed
    else {
        return Err(Error::DecryptionFailed);
    };

    let is_padded = (flags & FLAG_BUCKET_PADDED) != 0;
    policy.check_mqn1_kem_suite(suite_id)?;
    if policy.require_bucket_padding && !is_padded {
        return Err(Error::PolicyViolation(
            "LocalPolicy requires Canonical Bucket Padding on MQN1",
        ));
    }
    let plain_max = if is_padded {
        MAX_BUCKET_FRAME
    } else {
        policy.max_mqn1_unpadded_len
    };
    if ct_and_tag.len() - TAG_LEN > plain_max {
        return Err(Error::PolicyViolation(
            "MQN1 ciphertext exceeds LocalPolicy plaintext bound",
        ));
    }

    if private_key.family() != family || !ct_eq(&rid, &private_key.recipient_id()) {
        return Err(Error::DecryptionFailed);
    }

    let ss = private_key
        .decapsulate_wire(&ct_x, ct_m)
        .map_err(|_| Error::DecryptionFailed)?;

    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 64]);
    derive_header_bound_okm(&*ss, header, &aad_hash, DOM_MQN1_KEM_KDF, &mut *okm)
        .map_err(|_| Error::DecryptionFailed)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm[32..64]).expect("32"));

    let expected_commit = compute_commitment(&commit_key, header, &aad_hash, ct_and_tag);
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
// MQN1-Sym Public API
// ---------------------------------------------------------------------------

pub(crate) fn seal_sym_with_salt(
    sym_key: &[u8; 32],
    key_id: &[u8; 8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
    envelope_salt: [u8; 32],
) -> Result<Vec<u8>> {
    let aead_alg =
        sym_suite_aead(suite_id).ok_or(Error::InvalidInput("unknown MQN1-Sym suite_id"))?;
    let nonce_len = aead_alg.nonce_len();
    let (body, flags) = prepare_plaintext(plaintext, bucket_padding)?;

    let mut header = [0u8; SYM_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_MQN1);
    header[4] = PROTOCOL_VERSION;
    header[5..7].copy_from_slice(&suite_id.to_be_bytes());
    header[7..9].copy_from_slice(&flags.to_be_bytes());
    header[9..17].copy_from_slice(key_id);
    header[17..49].copy_from_slice(&envelope_salt);

    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]); // max 64 + 24
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(sym_key, &header, &aad_hash, DOM_MQN1_SYM_KDF, okm_slice)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let full_aad = concat_aad(&header, aad);
    let ct_and_tag = aead::encrypt_vec(aead_alg, &enc_key, nonce, &full_aad, &body)?;
    let commitment = compute_commitment(&commit_key, &header, &aad_hash, &ct_and_tag);

    let ct_len_u32 = u32::try_from(ct_and_tag.len()).expect("ct fits u32");
    let mut out = Vec::with_capacity(SYM_HEADER_LEN + 4 + ct_and_tag.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&ct_and_tag);
    out.extend_from_slice(&commitment);
    Ok(out)
}

/// Seal `plaintext` under a 256-bit symmetric key using `MQN1-Sym` (fresh 32 B OS CSPRNG salt).
pub fn seal_sym(
    sym_key: &[u8; 32],
    key_id: &[u8; 8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; 32];
    fill_os_random(&mut salt)?;
    seal_sym_with_salt(
        sym_key,
        key_id,
        plaintext,
        aad,
        suite_id,
        bucket_padding,
        salt,
    )
}

/// Authenticate and decrypt an `MQN1-Sym` envelope under `policy`.
pub fn open_sym(
    sym_key: &[u8; 32],
    envelope: &[u8],
    expected_key_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    let parsed = match parse_mqn1(envelope) {
        Ok(p) => p,
        Err(Error::UnsupportedCapability) => return Err(Error::UnsupportedCapability),
        Err(_) => return Err(Error::DecryptionFailed),
    };
    let ParsedMqn1::Sym {
        suite_id,
        flags,
        aead_alg,
        key_id,
        header,
        ct_and_tag,
        commitment,
    } = parsed
    else {
        return Err(Error::DecryptionFailed);
    };

    let is_padded = (flags & FLAG_BUCKET_PADDED) != 0;
    policy.check_mqn1_sym_suite(suite_id)?;
    if policy.require_bucket_padding && !is_padded {
        return Err(Error::PolicyViolation(
            "LocalPolicy requires Canonical Bucket Padding on MQN1",
        ));
    }
    let plain_max = if is_padded {
        MAX_BUCKET_FRAME
    } else {
        policy.max_mqn1_unpadded_len
    };
    if ct_and_tag.len() - TAG_LEN > plain_max {
        return Err(Error::PolicyViolation(
            "MQN1 ciphertext exceeds LocalPolicy plaintext bound",
        ));
    }

    if let Some(exp_kid) = expected_key_id
        && !ct_eq(&key_id, exp_kid)
    {
        return Err(Error::DecryptionFailed);
    }

    let nonce_len = aead_alg.nonce_len();
    let aad_hash = sha256(aad);
    let mut okm = Zeroizing::new([0u8; 88]);
    let okm_slice = &mut okm[..64 + nonce_len];
    derive_header_bound_okm(sym_key, header, &aad_hash, DOM_MQN1_SYM_KDF, okm_slice)
        .map_err(|_| Error::DecryptionFailed)?;
    let enc_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[0..32]).expect("32"));
    let commit_key = Zeroizing::new(<[u8; 32]>::try_from(&okm_slice[32..64]).expect("32"));
    let nonce = &okm_slice[64..64 + nonce_len];

    let expected_commit = compute_commitment(&commit_key, header, &aad_hash, ct_and_tag);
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
