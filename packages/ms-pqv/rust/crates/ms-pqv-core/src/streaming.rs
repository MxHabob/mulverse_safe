#![forbid(unsafe_code)]

//! True Constant-Memory Streaming Files: `MQC1` (Section 9).
//!
//! - Uses a single reusable `~64 KiB` (`16 KiB..=256 KiB`) heap buffer with
//!   zero-copy in-place AEAD (`encrypt_in_place_detached` / `decrypt_in_place_detached`):
//!   working memory stays `O(1)` regardless of total file size.
//! - Supports `MQC1-KEM` (`0x0501..0x0504`) and `MQC1-Sym` (`0x0505..0x0506`).
//! - Per-chunk `HKDF-SHA-512` key/nonce derivation, `header_commitment[32]`,
//!   per-chunk `HMAC-SHA-256` `chunk_commitment[32]`, running `final_chain_mac[32]`,
//!   and strict EOF enforcement.
//! - Exposes two decryption APIs:
//!   1. [`open_stream_transactional`]: One-Pass to a private `0600` temp file ->
//!      `sync_all()` + atomic rename ONLY after `FINAL`, `final_chain_mac`, and EOF pass.
//!      This is the all-or-nothing API for filesystem destinations.
//!   2. [`open_stream_two_pass`]: Pass 1 full verification with zero output; Pass 2
//!      rewinds, pins the header hash, re-verifies each chunk, and streams authenticated
//!      chunks to the caller's writer before the final chain MAC comparison. On error,
//!      callers MUST discard any bytes already written to `dst` (in-memory sinks such as
//!      `Vec<u8>` drop the buffer naturally).

use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use zeroize::Zeroizing;

use crate::{
    aead::{self, AeadAlg, TAG_LEN},
    envelope::{open_sym, seal_sym},
    error::{Error, Result},
    kdf::{ct_eq, fill_os_random, hkdf_sha512_multi, hmac_sha256_parts, sha256, sha256_parts},
    kem::{
        HybridKem, KemFamily, encapsulate_to_wire, parse_public_blob, recipient_id_from_public_blob,
    },
    padding::MAX_BUCKET_PLAINTEXT,
    suites::{
        DOM_MQC1_AAD, DOM_MQC1_CHAIN_INIT, DOM_MQC1_CHUNK, DOM_MQC1_CHUNK_COMMIT,
        DOM_MQC1_HDR_COMMIT, DOM_MQC1_MASTER, LocalPolicy, MAGIC_MQC1, MAGIC_MQN1,
        PROTOCOL_VERSION, SUITE_MQC1_COMPOSITE1024_AES256GCM, SUITE_MQC1_COMPOSITE1024_XCHACHA20,
        SUITE_MQC1_SYM_AES256GCM, SUITE_MQC1_SYM_XCHACHA20, SUITE_MQC1_XWING_AES256GCM,
        SUITE_MQC1_XWING_XCHACHA20, SUITE_MQN1_SYM_AES256GCM, reject_if_reserved,
    },
};

pub const DEFAULT_CHUNK_SIZE: u32 = 65_536; // 64 KiB
pub const MIN_CHUNK_SIZE: u32 = 16_384; // 16 KiB
pub const MAX_CHUNK_SIZE: u32 = 262_144; // 256 KiB
pub const MAX_CHUNK_INDEX: u64 = 0xFFFF_FFFE; // 2^32 - 1 chunks max

pub const FLAG_INTERMEDIATE: u8 = 0x00;
pub const FLAG_FINAL: u8 = 0x01;

pub const DEFAULT_STREAM_KEM_SUITE: u16 = SUITE_MQC1_XWING_AES256GCM;
pub const DEFAULT_STREAM_SYM_SUITE: u16 = SUITE_MQC1_SYM_AES256GCM;

// magic(4)+ver(1)+suite(2)+flags(2)+stream_id(16)+chunk_size(4)+aad_hash(32) = 61 B
const COMMON_PREFIX_LEN: usize = 61;

/// Key handle passed to `MQC1` decryption routines.
pub enum StreamKey<'a> {
    Kem(&'a HybridKem),
    Sym(&'a [u8; 32]),
}

fn stream_kem_params(suite_id: u16) -> Option<(KemFamily, AeadAlg)> {
    match suite_id {
        SUITE_MQC1_XWING_AES256GCM => Some((KemFamily::XWing, AeadAlg::Aes256Gcm)),
        SUITE_MQC1_XWING_XCHACHA20 => Some((KemFamily::XWing, AeadAlg::XChaCha20Poly1305)),
        SUITE_MQC1_COMPOSITE1024_AES256GCM => Some((KemFamily::CompositeMax, AeadAlg::Aes256Gcm)),
        SUITE_MQC1_COMPOSITE1024_XCHACHA20 => {
            Some((KemFamily::CompositeMax, AeadAlg::XChaCha20Poly1305))
        }
        _ => None,
    }
}

fn stream_sym_aead(suite_id: u16) -> Option<AeadAlg> {
    match suite_id {
        SUITE_MQC1_SYM_AES256GCM => Some(AeadAlg::Aes256Gcm),
        SUITE_MQC1_SYM_XCHACHA20 => Some(AeadAlg::XChaCha20Poly1305),
        _ => None,
    }
}

fn read_up_to<R: Read>(src: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match src.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn read_exact_or_decrypt_err<R: Read>(src: &mut R, buf: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match src.read(&mut buf[filled..]) {
            Ok(0) => return Err(Error::DecryptionFailed),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

struct StreamMasterKeys {
    header_hash: [u8; 32],
    file_key: Zeroizing<[u8; 32]>,
    header_commit_k: Zeroizing<[u8; 32]>,
    chunk_commit_k: Zeroizing<[u8; 32]>,
    chain_commit_k: Zeroizing<[u8; 32]>,
}

fn derive_stream_master(ikm: &[u8], stream_header: &[u8]) -> Result<StreamMasterKeys> {
    let header_hash = sha256(stream_header);
    let mut master = Zeroizing::new([0u8; 128]);
    hkdf_sha512_multi(
        ikm,
        &header_hash,
        &[DOM_MQC1_MASTER, stream_header],
        &mut *master,
    )?;
    Ok(StreamMasterKeys {
        header_hash,
        file_key: Zeroizing::new(<[u8; 32]>::try_from(&master[0..32]).expect("32")),
        header_commit_k: Zeroizing::new(<[u8; 32]>::try_from(&master[32..64]).expect("32")),
        chunk_commit_k: Zeroizing::new(<[u8; 32]>::try_from(&master[64..96]).expect("32")),
        chain_commit_k: Zeroizing::new(<[u8; 32]>::try_from(&master[96..128]).expect("32")),
    })
}

struct ChunkMaterial {
    chunk_key: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
    nonce_len: usize,
    chunk_aad: [u8; 76],
}

fn derive_chunk_material(
    file_key: &[u8; 32],
    header_hash: &[u8; 32],
    stream_id: &[u8; 16],
    index: u64,
    final_flag: u8,
    aead_alg: AeadAlg,
) -> Result<ChunkMaterial> {
    let nonce_len = aead_alg.nonce_len();
    let mut suffix = [0u8; 25]; // stream_id(16) + index(8) + final_flag(1)
    suffix[0..16].copy_from_slice(stream_id);
    suffix[16..24].copy_from_slice(&index.to_be_bytes());
    suffix[24] = final_flag;

    let mut okm = Zeroizing::new([0u8; 56]); // max 32 + 24
    hkdf_sha512_multi(
        file_key,
        header_hash,
        &[DOM_MQC1_CHUNK, &suffix],
        &mut okm[..32 + nonce_len],
    )?;
    let chunk_key = Zeroizing::new(<[u8; 32]>::try_from(&okm[0..32]).expect("32"));
    let mut nonce = [0u8; 24];
    nonce[..nonce_len].copy_from_slice(&okm[32..32 + nonce_len]);

    // DOM_MQC1_AAD ("MS-PQV-v1|mqc1|aad|" = 19 B) + header_hash(32) + suffix(25) = 76 B
    debug_assert_eq!(DOM_MQC1_AAD.len(), 19);
    let mut chunk_aad = [0u8; 76];
    chunk_aad[0..19].copy_from_slice(DOM_MQC1_AAD);
    chunk_aad[19..51].copy_from_slice(header_hash);
    chunk_aad[51..76].copy_from_slice(&suffix);

    Ok(ChunkMaterial {
        chunk_key,
        nonce,
        nonce_len,
        chunk_aad,
    })
}

fn compute_chunk_commit(
    chunk_commit_k: &[u8; 32],
    header_hash: &[u8; 32],
    stream_id: &[u8; 16],
    index: u64,
    final_flag: u8,
    ct_body: &[u8],
    tag: &[u8; TAG_LEN],
) -> [u8; 32] {
    let ct_len = u32::try_from(ct_body.len() + TAG_LEN).expect("chunk ct fits u32");
    let mut meta = [0u8; 13]; // index(8) + final_flag(1) + ct_len(4)
    meta[0..8].copy_from_slice(&index.to_be_bytes());
    meta[8] = final_flag;
    meta[9..13].copy_from_slice(&ct_len.to_be_bytes());
    hmac_sha256_parts(
        chunk_commit_k,
        &[
            DOM_MQC1_CHUNK_COMMIT,
            header_hash,
            stream_id,
            &meta,
            ct_body,
            tag,
        ],
    )
}

fn chain_step(
    chain_commit_k: &[u8; 32],
    chain_state: &[u8; 32],
    index: u64,
    final_flag: u8,
    chunk_commit_tag: &[u8; 32],
) -> [u8; 32] {
    let mut meta = [0u8; 9];
    meta[0..8].copy_from_slice(&index.to_be_bytes());
    meta[8] = final_flag;
    hmac_sha256_parts(chain_commit_k, &[chain_state, &meta, chunk_commit_tag])
}

#[allow(clippy::too_many_arguments)]
fn write_encrypted_chunks<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    aead_alg: AeadAlg,
    chunk_size: usize,
    stream_id: &[u8; 16],
    keys: &StreamMasterKeys,
) -> Result<u64> {
    let mut chain_state = sha256_parts(&[DOM_MQC1_CHAIN_INIT, &keys.header_hash, stream_id]);
    let mut index = 0u64;
    let mut total_written = 0u64;

    // Single reusable O(1) working buffer (~64 KiB) zeroized automatically on drop!
    let mut buf = Zeroizing::new(vec![0u8; chunk_size]);
    let mut cur_len = read_up_to(src, &mut buf)?;
    let mut lookahead = [0u8; 1];

    loop {
        if index > MAX_CHUNK_INDEX {
            return Err(Error::InvalidInput("MQC1 stream exceeded MAX_CHUNK_INDEX"));
        }

        let (is_final, has_lookahead) = if cur_len == chunk_size {
            let la = read_up_to(src, &mut lookahead)?;
            (la == 0, la == 1)
        } else {
            (true, false)
        };

        let final_flag = if is_final {
            FLAG_FINAL
        } else {
            FLAG_INTERMEDIATE
        };

        let mat = derive_chunk_material(
            &keys.file_key,
            &keys.header_hash,
            stream_id,
            index,
            final_flag,
            aead_alg,
        )?;

        let tag = aead::encrypt_in_place_detached(
            aead_alg,
            &mat.chunk_key,
            &mat.nonce[..mat.nonce_len],
            &mat.chunk_aad,
            &mut buf[..cur_len],
        )?;
        let c_commit = compute_chunk_commit(
            &keys.chunk_commit_k,
            &keys.header_hash,
            stream_id,
            index,
            final_flag,
            &buf[..cur_len],
            &tag,
        );
        chain_state = chain_step(
            &keys.chain_commit_k,
            &chain_state,
            index,
            final_flag,
            &c_commit,
        );

        let ct_len = u32::try_from(cur_len + TAG_LEN).expect("chunk fits u32");
        let mut rec_hdr = [0u8; 5];
        rec_hdr[0] = final_flag;
        rec_hdr[1..5].copy_from_slice(&ct_len.to_be_bytes());

        dst.write_all(&rec_hdr)?;
        dst.write_all(&buf[..cur_len])?;
        dst.write_all(&tag)?;
        dst.write_all(&c_commit)?;
        total_written += 5 + u64::from(ct_len) + 32;

        if is_final {
            dst.write_all(&chain_state)?;
            total_written += 32;
            return Ok(total_written);
        }

        index += 1;
        debug_assert!(has_lookahead);
        buf[0] = lookahead[0];
        let rest = read_up_to(src, &mut buf[1..])?;
        cur_len = 1 + rest;
    }
}

// ---------------------------------------------------------------------------
// Seal Streams (KEM & Sym)
// ---------------------------------------------------------------------------

/// Encrypt `src -> dst` in `O(1)` memory (`~64 KiB`) to an `MQK1` public key.
pub fn seal_stream_kem<R: Read, W: Write>(
    recipient_public: &[u8],
    src: &mut R,
    dst: &mut W,
    aad: &[u8],
    suite_id: u16,
    chunk_size: u32,
) -> Result<u64> {
    let (family, aead_alg) =
        stream_kem_params(suite_id).ok_or(Error::InvalidInput("unknown MQC1-KEM suite_id"))?;
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::InvalidInput("chunk_size must be in 16384..=262144"));
    }
    let (pub_family, _) = parse_public_blob(recipient_public)?;
    if pub_family != family {
        return Err(Error::InvalidInput(
            "recipient MQK1 family does not match MQC1 suite_id",
        ));
    }

    let mut stream_id = [0u8; 16];
    fill_os_random(&mut stream_id)?;

    let rid = recipient_id_from_public_blob(recipient_public)?;
    let encap = encapsulate_to_wire(recipient_public)?;
    let ss = encap.shared_secret;
    let ct_x = encap.ct_x;
    let ct_m = encap.ct_m;
    let ct_m_len_u16 = u16::try_from(ct_m.len()).expect("ct_m fits u16");
    let aad_hash = sha256(aad);

    let mut stream_header = Vec::with_capacity(COMMON_PREFIX_LEN + 8 + 32 + 2 + ct_m.len());
    stream_header.extend_from_slice(&MAGIC_MQC1);
    stream_header.push(PROTOCOL_VERSION);
    stream_header.extend_from_slice(&suite_id.to_be_bytes());
    stream_header.extend_from_slice(&0u16.to_be_bytes());
    stream_header.extend_from_slice(&stream_id);
    stream_header.extend_from_slice(&chunk_size.to_be_bytes());
    stream_header.extend_from_slice(&aad_hash);
    stream_header.extend_from_slice(&rid);
    stream_header.extend_from_slice(&ct_x);
    stream_header.extend_from_slice(&ct_m_len_u16.to_be_bytes());
    stream_header.extend_from_slice(&ct_m);

    let keys = derive_stream_master(&*ss, &stream_header)?;
    let hdr_commit = hmac_sha256_parts(
        &keys.header_commit_k,
        &[DOM_MQC1_HDR_COMMIT, &stream_header],
    );

    dst.write_all(&stream_header)?;
    dst.write_all(&hdr_commit)?;
    let body_bytes =
        write_encrypted_chunks(src, dst, aead_alg, chunk_size as usize, &stream_id, &keys)?;
    Ok(stream_header.len() as u64 + 32 + body_bytes)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_stream_sym_with_ids<R: Read, W: Write>(
    sym_key: &[u8; 32],
    key_id: &[u8; 8],
    src: &mut R,
    dst: &mut W,
    aad: &[u8],
    suite_id: u16,
    chunk_size: u32,
    stream_id: [u8; 16],
    stream_salt: [u8; 32],
) -> Result<u64> {
    let aead_alg =
        stream_sym_aead(suite_id).ok_or(Error::InvalidInput("unknown MQC1-Sym suite_id"))?;
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::InvalidInput("chunk_size must be in 16384..=262144"));
    }

    let aad_hash = sha256(aad);
    let mut stream_header = [0u8; COMMON_PREFIX_LEN + 8 + 32]; // 101 B
    stream_header[0..4].copy_from_slice(&MAGIC_MQC1);
    stream_header[4] = PROTOCOL_VERSION;
    stream_header[5..7].copy_from_slice(&suite_id.to_be_bytes());
    stream_header[7..9].copy_from_slice(&0u16.to_be_bytes());
    stream_header[9..25].copy_from_slice(&stream_id);
    stream_header[25..29].copy_from_slice(&chunk_size.to_be_bytes());
    stream_header[29..61].copy_from_slice(&aad_hash);
    stream_header[61..69].copy_from_slice(key_id);
    stream_header[69..101].copy_from_slice(&stream_salt);

    let keys = derive_stream_master(sym_key, &stream_header)?;
    let hdr_commit = hmac_sha256_parts(
        &keys.header_commit_k,
        &[DOM_MQC1_HDR_COMMIT, &stream_header],
    );

    dst.write_all(&stream_header)?;
    dst.write_all(&hdr_commit)?;
    let body_bytes =
        write_encrypted_chunks(src, dst, aead_alg, chunk_size as usize, &stream_id, &keys)?;
    Ok(stream_header.len() as u64 + 32 + body_bytes)
}

/// Encrypt `src -> dst` in `O(1)` memory (`~64 KiB`) under a 256-bit symmetric key.
pub fn seal_stream_sym<R: Read, W: Write>(
    sym_key: &[u8; 32],
    key_id: &[u8; 8],
    src: &mut R,
    dst: &mut W,
    aad: &[u8],
    suite_id: u16,
    chunk_size: u32,
) -> Result<u64> {
    let mut stream_id = [0u8; 16];
    let mut stream_salt = [0u8; 32];
    fill_os_random(&mut stream_id)?;
    fill_os_random(&mut stream_salt)?;
    seal_stream_sym_with_ids(
        sym_key,
        key_id,
        src,
        dst,
        aad,
        suite_id,
        chunk_size,
        stream_id,
        stream_salt,
    )
}

// ---------------------------------------------------------------------------
// Internal Verified O(1)-Memory Stream Reader
// ---------------------------------------------------------------------------

fn parse_and_verify_header<R: Read>(
    src: &mut R,
    key: &StreamKey<'_>,
    expected_key_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<(AeadAlg, usize, [u8; 16], StreamMasterKeys)> {
    let mut prefix = [0u8; COMMON_PREFIX_LEN];

    // Reserved capability `MQR1` / suite `0xFF01` MUST be rejected immediately
    // with `UnsupportedCapability`, even when the blob is shorter than the
    // 61-byte common prefix (e.g. a truncated `MQR1...` header).
    let mut filled = 0usize;
    while filled < COMMON_PREFIX_LEN {
        match src.read(&mut prefix[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    if filled >= 4 {
        reject_if_reserved(&prefix[..4], None)?;
    }
    if filled >= 7 && prefix[..4] == MAGIC_MQC1 {
        let suite_id = u16::from_be_bytes([prefix[5], prefix[6]]);
        reject_if_reserved(&prefix[..4], Some(suite_id))?;
    }
    if filled < COMMON_PREFIX_LEN {
        return Err(Error::DecryptionFailed);
    }
    if prefix[..4] != MAGIC_MQC1 {
        return Err(Error::DecryptionFailed);
    }

    let version = prefix[4];
    let suite_id = u16::from_be_bytes([prefix[5], prefix[6]]);
    let flags = u16::from_be_bytes([prefix[7], prefix[8]]);
    reject_if_reserved(&prefix[..4], Some(suite_id))?;
    if version != PROTOCOL_VERSION || flags != 0 {
        return Err(Error::DecryptionFailed);
    }

    let stream_id: [u8; 16] = prefix[9..25].try_into().expect("16");
    let chunk_size = u32::from_be_bytes(prefix[25..29].try_into().expect("4"));
    let aad_hash_hdr = &prefix[29..61];
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::DecryptionFailed);
    }

    let expected_aad_hash = sha256(aad);

    if let Some((family, aead_alg)) = stream_kem_params(suite_id) {
        policy.check_mqc1_suite(suite_id)?;
        let StreamKey::Kem(priv_kem) = key else {
            return Err(Error::DecryptionFailed);
        };
        let mut key_prefix = [0u8; 42]; // rid(8) + ct_x(32) + ct_m_len(2)
        read_exact_or_decrypt_err(src, &mut key_prefix)?;
        let rid = &key_prefix[0..8];
        let ct_x: [u8; 32] = key_prefix[8..40].try_into().expect("32");
        let ct_m_len = u16::from_be_bytes([key_prefix[40], key_prefix[41]]) as usize;
        if ct_m_len != family.ct_m_len() {
            return Err(Error::DecryptionFailed);
        }
        let mut ct_m = vec![0u8; ct_m_len];
        read_exact_or_decrypt_err(src, &mut ct_m)?;
        let mut hdr_commit = [0u8; 32];
        read_exact_or_decrypt_err(src, &mut hdr_commit)?;

        if priv_kem.family() != family
            || !ct_eq(rid, &priv_kem.recipient_id())
            || !ct_eq(aad_hash_hdr, &expected_aad_hash)
        {
            return Err(Error::DecryptionFailed);
        }

        let mut stream_header = Vec::with_capacity(COMMON_PREFIX_LEN + 42 + ct_m_len);
        stream_header.extend_from_slice(&prefix);
        stream_header.extend_from_slice(&key_prefix);
        stream_header.extend_from_slice(&ct_m);

        let ss = priv_kem
            .decapsulate_wire(&ct_x, &ct_m)
            .map_err(|_| Error::DecryptionFailed)?;
        let keys =
            derive_stream_master(&*ss, &stream_header).map_err(|_| Error::DecryptionFailed)?;
        let expected_hdr_commit = hmac_sha256_parts(
            &keys.header_commit_k,
            &[DOM_MQC1_HDR_COMMIT, &stream_header],
        );
        if !ct_eq(&expected_hdr_commit, &hdr_commit) {
            return Err(Error::DecryptionFailed);
        }
        return Ok((aead_alg, chunk_size as usize, stream_id, keys));
    }

    if let Some(aead_alg) = stream_sym_aead(suite_id) {
        policy.check_mqc1_suite(suite_id)?;
        let StreamKey::Sym(sym_key) = key else {
            return Err(Error::DecryptionFailed);
        };
        let mut sym_part = [0u8; 40]; // key_id(8) + stream_salt(32)
        read_exact_or_decrypt_err(src, &mut sym_part)?;
        let mut hdr_commit = [0u8; 32];
        read_exact_or_decrypt_err(src, &mut hdr_commit)?;

        let key_id = &sym_part[0..8];
        if let Some(exp_kid) = expected_key_id
            && !ct_eq(key_id, exp_kid)
        {
            return Err(Error::DecryptionFailed);
        }
        if !ct_eq(aad_hash_hdr, &expected_aad_hash) {
            return Err(Error::DecryptionFailed);
        }

        let mut stream_header = [0u8; COMMON_PREFIX_LEN + 40];
        stream_header[..COMMON_PREFIX_LEN].copy_from_slice(&prefix);
        stream_header[COMMON_PREFIX_LEN..].copy_from_slice(&sym_part);

        let keys =
            derive_stream_master(*sym_key, &stream_header).map_err(|_| Error::DecryptionFailed)?;
        let expected_hdr_commit = hmac_sha256_parts(
            &keys.header_commit_k,
            &[DOM_MQC1_HDR_COMMIT, &stream_header],
        );
        if !ct_eq(&expected_hdr_commit, &hdr_commit) {
            return Err(Error::DecryptionFailed);
        }
        return Ok((aead_alg, chunk_size as usize, stream_id, keys));
    }

    Err(Error::DecryptionFailed)
}

fn process_stream_pass<R: Read, W: Write>(
    src: &mut R,
    mut dst: Option<&mut W>,
    key: &StreamKey<'_>,
    expected_key_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
    expected_header_hash: Option<&[u8; 32]>,
) -> Result<(u64, [u8; 32], [u8; 32])> {
    let (aead_alg, chunk_size, stream_id, keys) =
        parse_and_verify_header(src, key, expected_key_id, aad, policy)?;

    if let Some(exp_hh) = expected_header_hash
        && !ct_eq(&keys.header_hash, exp_hh)
    {
        return Err(Error::DecryptionFailed);
    }

    let mut chain_state = sha256_parts(&[DOM_MQC1_CHAIN_INIT, &keys.header_hash, &stream_id]);
    let mut index = 0u64;
    let mut total_plaintext = 0u64;

    // Single reusable O(1) working buffer (~64 KiB) zeroized automatically on drop!
    let mut buf = Zeroizing::new(vec![0u8; chunk_size]);

    loop {
        if index > MAX_CHUNK_INDEX {
            return Err(Error::DecryptionFailed);
        }
        let mut rec_hdr = [0u8; 5];
        read_exact_or_decrypt_err(src, &mut rec_hdr)?;
        let final_flag = rec_hdr[0];
        let ct_len = u32::from_be_bytes(rec_hdr[1..5].try_into().expect("4")) as usize;

        match final_flag {
            FLAG_INTERMEDIATE => {
                if ct_len != chunk_size + TAG_LEN {
                    return Err(Error::DecryptionFailed);
                }
            }
            FLAG_FINAL => {
                if ct_len < TAG_LEN || ct_len > chunk_size + TAG_LEN {
                    return Err(Error::DecryptionFailed);
                }
            }
            _ => return Err(Error::DecryptionFailed),
        }

        let pt_len = ct_len - TAG_LEN;
        read_exact_or_decrypt_err(src, &mut buf[..pt_len])?;
        let mut tag = [0u8; TAG_LEN];
        read_exact_or_decrypt_err(src, &mut tag)?;
        let mut c_commit = [0u8; 32];
        read_exact_or_decrypt_err(src, &mut c_commit)?;

        let expected_c_commit = compute_chunk_commit(
            &keys.chunk_commit_k,
            &keys.header_hash,
            &stream_id,
            index,
            final_flag,
            &buf[..pt_len],
            &tag,
        );
        if !ct_eq(&expected_c_commit, &c_commit) {
            return Err(Error::DecryptionFailed);
        }

        let mat = derive_chunk_material(
            &keys.file_key,
            &keys.header_hash,
            &stream_id,
            index,
            final_flag,
            aead_alg,
        )?;
        aead::decrypt_in_place_detached(
            aead_alg,
            &mat.chunk_key,
            &mat.nonce[..mat.nonce_len],
            &mat.chunk_aad,
            &mut buf[..pt_len],
            &tag,
        )?;

        chain_state = chain_step(
            &keys.chain_commit_k,
            &chain_state,
            index,
            final_flag,
            &c_commit,
        );

        if final_flag == FLAG_FINAL {
            let mut final_mac = [0u8; 32];
            read_exact_or_decrypt_err(src, &mut final_mac)?;
            if !ct_eq(&chain_state, &final_mac) {
                return Err(Error::DecryptionFailed);
            }
            // Strict EOF enforcement BEFORE emitting the final chunk!
            let mut trailing = [0u8; 1];
            if read_up_to(src, &mut trailing)? != 0 {
                return Err(Error::DecryptionFailed);
            }
            if let Some(writer) = dst.as_deref_mut() {
                writer.write_all(&buf[..pt_len])?;
            }
            total_plaintext += pt_len as u64;
            return Ok((total_plaintext, keys.header_hash, final_mac));
        }

        if let Some(writer) = dst.as_deref_mut() {
            writer.write_all(&buf[..pt_len])?;
        }
        total_plaintext += pt_len as u64;

        index += 1;
    }
}

// ---------------------------------------------------------------------------
// Public Safe Decryption Modes (Two-Pass + Transactional One-Pass)
// ---------------------------------------------------------------------------

/// Mode 2 (**Two-Pass Verified Streaming**): Pass 1 authenticates the entire stream
/// (header, every chunk, `FINAL`, `final_chain_mac`, EOF) while emitting ZERO output.
/// Pass 2 rewinds, pins `header_hash`, re-verifies every chunk, and streams each
/// authenticated chunk to `dst`; the final chunk is released only after the `FINAL`
/// MAC and EOF checks pass.
///
/// Each emitted chunk is individually AEAD-authenticated under the pinned header, but
/// earlier chunks have already been written to `dst` if a later chunk or the final MAC
/// fails. Callers MUST discard output on `Err`; use [`open_stream_transactional`] for
/// filesystem destinations requiring atomic all-or-nothing release. Works on all
/// targets including `wasm32`.
pub fn open_stream_two_pass<R: Read + Seek, W: Write>(
    key: &StreamKey<'_>,
    seekable_src: &mut R,
    dst: &mut W,
    expected_key_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<u64> {
    let start_pos = seekable_src.stream_position()?;

    // Pass 1: authenticate completely while emitting ZERO output.
    let (expected_len, pass1_hdr_hash, pass1_chain_mac) = process_stream_pass::<R, std::io::Sink>(
        seekable_src,
        None,
        key,
        expected_key_id,
        aad,
        policy,
        None,
    )?;

    // Pass 2: rewind, pin header_hash & chain_mac against TOCTOU, re-verify, and release.
    seekable_src.seek(SeekFrom::Start(start_pos))?;
    let (emitted_len, pass2_hdr_hash, pass2_chain_mac) = process_stream_pass(
        seekable_src,
        Some(dst),
        key,
        expected_key_id,
        aad,
        policy,
        Some(&pass1_hdr_hash),
    )?;

    if emitted_len != expected_len
        || !ct_eq(&pass1_hdr_hash, &pass2_hdr_hash)
        || !ct_eq(&pass1_chain_mac, &pass2_chain_mac)
    {
        return Err(Error::DecryptionFailed);
    }
    Ok(emitted_len)
}

#[cfg(not(target_arch = "wasm32"))]
struct TempFileGuard {
    path: Option<std::path::PathBuf>,
}

#[cfg(not(target_arch = "wasm32"))]
impl TempFileGuard {
    fn disarm(&mut self) {
        self.path = None;
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Mode 1 (**One-Pass with Transactional Sink**): streams in `O(1)` memory to a private
/// `0600` staging file in `dest_path.parent()`, `fsync`s, and atomically renames to
/// `dest_path` ONLY after `FINAL`, `final_chain_mac`, and strict EOF pass.
///
/// On ANY error (or panic), the staging file is unconditionally unlinked so no partial
/// or unverified plaintext ever becomes visible at `dest_path`.
#[cfg(not(target_arch = "wasm32"))]
pub fn open_stream_transactional<R: Read>(
    key: &StreamKey<'_>,
    src: &mut R,
    dest_path: &std::path::Path,
    expected_key_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<u64> {
    use std::fs::OpenOptions;

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = dest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    let mut rnd = [0u8; 12];
    fill_os_random(&mut rnd)?;
    let mut suffix = String::with_capacity(24);
    for b in rnd {
        use core::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".{file_name}.mspqv.tmp.{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut tmp_file = opts.open(&tmp_path)?;
    let mut guard = TempFileGuard {
        path: Some(tmp_path.clone()),
    };

    let (written, _, _) = process_stream_pass(
        src,
        Some(&mut tmp_file),
        key,
        expected_key_id,
        aad,
        policy,
        None,
    )?;
    tmp_file.flush()?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    std::fs::rename(&tmp_path, dest_path)?;
    guard.disarm();
    Ok(written)
}

// ---------------------------------------------------------------------------
// Automatic Vault Payload Handoff (<= 65,532 B -> MQN1-Sym, > 65,532 B -> MQC1-Sym)
// ---------------------------------------------------------------------------

/// Seal small vault payloads (`<= 65,532 B`) via Bucket-Padded `MQN1-Sym`, and
/// automatically hand off larger payloads (`> 65,532 B`) to `MQC1-Sym`.
#[allow(clippy::too_many_arguments)]
pub fn seal_vault_payload(
    item_key: &[u8; 32],
    stream_key: &[u8; 32],
    key_id: &[u8; 8],
    plaintext: &[u8],
    aad: &[u8],
    sym_suite_id: u16,
    stream_suite_id: u16,
    chunk_size: u32,
) -> Result<Vec<u8>> {
    if plaintext.len() <= MAX_BUCKET_PLAINTEXT {
        return seal_sym(item_key, key_id, plaintext, aad, sym_suite_id, true);
    }
    let mut out = Vec::new();
    let mut cursor = Cursor::new(plaintext);
    seal_stream_sym(
        stream_key,
        key_id,
        &mut cursor,
        &mut out,
        aad,
        stream_suite_id,
        chunk_size,
    )?;
    Ok(out)
}

/// Convenience wrapper using default AES-256-GCM suites and `64 KiB` chunk size.
pub fn seal_vault_payload_default(
    item_key: &[u8; 32],
    stream_key: &[u8; 32],
    key_id: &[u8; 8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    seal_vault_payload(
        item_key,
        stream_key,
        key_id,
        plaintext,
        aad,
        SUITE_MQN1_SYM_AES256GCM,
        DEFAULT_STREAM_SYM_SUITE,
        DEFAULT_CHUNK_SIZE,
    )
}

/// Open a vault payload automatically routed between `MQN1-Sym` and `MQC1-Sym`.
pub fn open_vault_payload(
    item_key: &[u8; 32],
    stream_key: &[u8; 32],
    blob: &[u8],
    expected_key_id: Option<&[u8; 8]>,
    aad: &[u8],
    policy: &LocalPolicy,
) -> Result<Zeroizing<Vec<u8>>> {
    reject_if_reserved(blob, None)?;
    if blob.len() < 4 {
        return Err(Error::DecryptionFailed);
    }
    if blob[..4] == MAGIC_MQN1 {
        return open_sym(item_key, blob, expected_key_id, aad, policy);
    }
    if blob[..4] == MAGIC_MQC1 {
        let mut cursor = Cursor::new(blob);
        let mut out = Zeroizing::new(Vec::new());
        open_stream_two_pass(
            &StreamKey::Sym(stream_key),
            &mut cursor,
            &mut *out,
            expected_key_id,
            aad,
            policy,
        )?;
        return Ok(out);
    }
    Err(Error::DecryptionFailed)
}
