#![forbid(unsafe_code)]

//! Constant-Time Shamir Secret Sharing over `GF(256)`: `MQH1` (Section 10).
//!
//! - Branchless, lookup-table-free `GF(2^8)` multiplication and multiplicative
//!   inversion ($a^{254}$) modulo $x^8 + x^4 + x^3 + x + 1$ (`0x11b`) using
//!   `subtle::ConditionallySelectable` optimization barriers.
//! - Canonical `MQH1` share encoding, per-share SHA-256 commitments (for
//!   `MQG1`-signed `LegacyPolicyManifest`), and checksummed printable codes
//!   (`MSPQV-SH1-...`).

use subtle::{Choice, ConditionallySelectable};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    error::{Error, Result},
    kdf::{ct_eq, fill_os_random, sha256_parts},
    password::{b32_decode_nopad, b32_encode_nopad, format_grouped_code, normalize_code_body},
    suites::{
        DOM_SHAMIR_COMMIT, DOM_SHARE_CHECKSUM, MAGIC_MQH1, PROTOCOL_VERSION, reject_if_reserved,
    },
};

pub const MIN_SECRET_LEN: usize = 16;
pub const MAX_SECRET_LEN: usize = 1024;
pub const SHARE_ID_LEN: usize = 16;
const SHARE_HEADER_LEN: usize = 26; // magic(4)+ver(1)+k(1)+n(1)+idx(1)+len(2)+share_id(16)

/// Branchless, lookup-table-free `GF(256)` multiplication modulo `0x11b`.
#[inline]
#[must_use]
pub fn gf_mul(mut a: u8, b: u8) -> u8 {
    let mut acc = 0u8;
    for i in 0..8u32 {
        let bit = Choice::from((b >> i) & 1);
        acc ^= u8::conditional_select(&0u8, &a, bit);
        let hi = Choice::from(a >> 7);
        let red = u8::conditional_select(&0u8, &0x1Bu8, hi);
        a = (a << 1) ^ red;
    }
    acc
}

/// Branchless, lookup-table-free `GF(256)` multiplicative inverse $a^{254}$.
/// Returns `0` for `a == 0`.
#[inline]
#[must_use]
pub fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a3 = gf_mul(a2, a);
    let a6 = gf_mul(a3, a3);
    let a12 = gf_mul(a6, a6);
    let a15 = gf_mul(a12, a3);
    let a30 = gf_mul(a15, a15);
    let a60 = gf_mul(a30, a30);
    let a120 = gf_mul(a60, a60);
    let a240 = gf_mul(a120, a120);
    let a252 = gf_mul(a240, a12);
    gf_mul(a252, a2)
}

#[inline]
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

/// Canonical `MQH1` Shamir share (secret bytes zeroized on drop).
#[derive(Clone, ZeroizeOnDrop)]
pub struct ShamirShare {
    #[zeroize(skip)]
    pub threshold: u8,
    #[zeroize(skip)]
    pub total_shares: u8,
    #[zeroize(skip)]
    pub share_index: u8,
    #[zeroize(skip)]
    pub share_id: [u8; SHARE_ID_LEN],
    pub share_bytes: Vec<u8>,
}

impl ShamirShare {
    /// Encode this share into its canonical `MQH1` binary blob (zeroized on drop).
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !(2 <= self.threshold && self.threshold <= self.total_shares) {
            return Err(Error::InvalidInput("invalid Shamir threshold/total_shares"));
        }
        if !(1 <= self.share_index && self.share_index <= self.total_shares) {
            return Err(Error::InvalidInput(
                "share_index must be in 1..=total_shares",
            ));
        }
        let slen = self.share_bytes.len();
        if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&slen) {
            return Err(Error::InvalidInput("secret_len outside 16..=1024 bytes"));
        }
        let len_u16 = u16::try_from(slen).expect("checked <= 1024");
        let mut out = Zeroizing::new(Vec::with_capacity(SHARE_HEADER_LEN + slen));
        out.extend_from_slice(&MAGIC_MQH1);
        out.push(PROTOCOL_VERSION);
        out.push(self.threshold);
        out.push(self.total_shares);
        out.push(self.share_index);
        out.extend_from_slice(&len_u16.to_be_bytes());
        out.extend_from_slice(&self.share_id);
        out.extend_from_slice(&self.share_bytes);
        Ok(out)
    }

    /// Strictly parse a canonical `MQH1` share blob.
    pub fn decode(blob: &[u8]) -> Result<Self> {
        reject_if_reserved(blob, None)?;
        if blob.len() < SHARE_HEADER_LEN || blob[..4] != MAGIC_MQH1 {
            return Err(Error::InvalidFormat("invalid MQH1 magic or length"));
        }
        let version = blob[4];
        let threshold = blob[5];
        let total_shares = blob[6];
        let share_index = blob[7];
        let secret_len = u16::from_be_bytes([blob[8], blob[9]]) as usize;
        if version != PROTOCOL_VERSION {
            return Err(Error::InvalidFormat("unsupported MQH1 version"));
        }
        if !(2 <= threshold && threshold <= total_shares) {
            return Err(Error::InvalidFormat(
                "invalid MQH1 threshold or total_shares",
            ));
        }
        if !(1 <= share_index && share_index <= total_shares) {
            return Err(Error::InvalidFormat("invalid MQH1 share_index"));
        }
        if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&secret_len) {
            return Err(Error::InvalidFormat("invalid MQH1 secret_len"));
        }
        if blob.len() != SHARE_HEADER_LEN + secret_len {
            return Err(Error::InvalidFormat(
                "MQH1 length mismatch or trailing bytes",
            ));
        }
        let share_id: [u8; SHARE_ID_LEN] = blob[10..26].try_into().expect("16");
        Ok(Self {
            threshold,
            total_shares,
            share_index,
            share_id,
            share_bytes: blob[26..].to_vec(),
        })
    }

    /// Compute the canonical 32-byte domain-separated commitment for this share.
    pub fn commitment(&self) -> Result<[u8; 32]> {
        let encoded = self.encode()?;
        share_commitment(&encoded)
    }
}

/// Domain-separated 32-byte commitment bound into an `MQG1`-signed `LegacyPolicyManifest`.
pub fn share_commitment(mqh1_blob: &[u8]) -> Result<[u8; 32]> {
    ShamirShare::decode(mqh1_blob)?;
    Ok(sha256_parts(&[DOM_SHAMIR_COMMIT, mqh1_blob]))
}

pub(crate) fn split_secret_with_entropy(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    share_id: [u8; SHARE_ID_LEN],
    rand_coeffs: &[u8],
) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&secret.len()) {
        return Err(Error::InvalidInput(
            "secret length must be in 16..=1024 bytes",
        ));
    }
    if !(2 <= threshold && threshold <= total_shares) {
        return Err(Error::InvalidInput(
            "require 2 <= threshold <= total_shares <= 255",
        ));
    }
    let degree_minus_zero = (threshold as usize) - 1;
    let expected_rand = secret.len() * degree_minus_zero;
    if rand_coeffs.len() != expected_rand {
        return Err(Error::InvalidInput(
            "invalid Shamir coefficient buffer length",
        ));
    }

    let n = total_shares as usize;
    let mut outputs: Vec<Zeroizing<Vec<u8>>> = (0..n)
        .map(|_| Zeroizing::new(vec![0u8; secret.len()]))
        .collect();
    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);

    let mut r_pos = 0usize;
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        coeffs[0] = secret_byte;
        coeffs[1..].copy_from_slice(&rand_coeffs[r_pos..r_pos + degree_minus_zero]);
        r_pos += degree_minus_zero;
        for (s_idx, out_share) in outputs.iter_mut().enumerate() {
            let x = u8::try_from(s_idx + 1).expect("1..=255");
            out_share[byte_idx] = eval_poly(&coeffs, x);
        }
    }

    let mut blobs = Vec::with_capacity(n);
    for (s_idx, out_bytes) in outputs.into_iter().enumerate() {
        let share = ShamirShare {
            threshold,
            total_shares,
            share_index: u8::try_from(s_idx + 1).expect("1..=255"),
            share_id,
            share_bytes: out_bytes.to_vec(),
        };
        blobs.push(share.encode()?);
    }
    Ok(blobs)
}

/// Split `secret` (`16..=1024 B`) into `total_shares` canonical `MQH1` blobs using OS CSPRNG.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&secret.len()) {
        return Err(Error::InvalidInput(
            "secret length must be in 16..=1024 bytes",
        ));
    }
    if !(2 <= threshold && threshold <= total_shares) {
        return Err(Error::InvalidInput(
            "require 2 <= threshold <= total_shares <= 255",
        ));
    }
    let mut share_id = [0u8; SHARE_ID_LEN];
    fill_os_random(&mut share_id)?;
    let mut rand_coeffs = Zeroizing::new(vec![0u8; secret.len() * ((threshold as usize) - 1)]);
    fill_os_random(&mut rand_coeffs)?;
    split_secret_with_entropy(secret, threshold, total_shares, share_id, &rand_coeffs)
}

/// Reconstruct the secret from `>= threshold` canonical `MQH1` share blobs via `GF(256)` Lagrange.
pub fn combine_shares<S: AsRef<[u8]>>(share_blobs: &[S]) -> Result<Zeroizing<Vec<u8>>> {
    if share_blobs.is_empty() {
        return Err(Error::InvalidFormat("no shares provided"));
    }
    let mut parsed = Vec::with_capacity(share_blobs.len());
    for blob in share_blobs {
        parsed.push(ShamirShare::decode(blob.as_ref())?);
    }
    let first = &parsed[0];
    if parsed.len() < first.threshold as usize {
        return Err(Error::InvalidFormat("insufficient Shamir shares"));
    }

    let mut seen = [false; 256];
    for s in &parsed {
        if s.threshold != first.threshold
            || s.total_shares != first.total_shares
            || s.share_bytes.len() != first.share_bytes.len()
            || !ct_eq(&s.share_id, &first.share_id)
        {
            return Err(Error::InvalidFormat(
                "mismatched Shamir share metadata or share_id",
            ));
        }
        if seen[s.share_index as usize] {
            return Err(Error::InvalidFormat("duplicate share_index"));
        }
        seen[s.share_index as usize] = true;
    }

    let mut lagrange = Vec::with_capacity(parsed.len());
    for (i, si) in parsed.iter().enumerate() {
        let xi = si.share_index;
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in parsed.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = sj.share_index;
            num = gf_mul(num, xj);
            den = gf_mul(den, xi ^ xj);
        }
        lagrange.push(gf_mul(num, gf_inv(den)));
    }

    let secret_len = first.share_bytes.len();
    let mut out = Zeroizing::new(vec![0u8; secret_len]);
    for byte_idx in 0..secret_len {
        let mut val = 0u8;
        for (s, &li) in parsed.iter().zip(lagrange.iter()) {
            val ^= gf_mul(s.share_bytes[byte_idx], li);
        }
        out[byte_idx] = val;
    }
    Ok(out)
}

/// Encode an `MQH1` share blob into a checksummed printable offline code (`MSPQV-SH1-...`).
pub fn encode_share_code(mqh1_blob: &[u8]) -> Result<Zeroizing<String>> {
    ShamirShare::decode(mqh1_blob)?;
    let checksum = sha256_parts(&[DOM_SHARE_CHECKSUM, mqh1_blob]);
    let mut payload = Zeroizing::new(Vec::with_capacity(mqh1_blob.len() + 4));
    payload.extend_from_slice(mqh1_blob);
    payload.extend_from_slice(&checksum[..4]);
    let b32 = Zeroizing::new(b32_encode_nopad(&payload));
    Ok(Zeroizing::new(format_grouped_code("MSPQV-SH1", &b32)))
}

/// Decode and checksum-verify a printable `MSPQV-SH1-...` code back into an `MQH1` blob.
pub fn decode_share_code(code: &str) -> Result<Zeroizing<Vec<u8>>> {
    let body = normalize_code_body(code, "MSPQVSH1", "invalid MSPQV-SH1 prefix")?;
    if body.is_empty() {
        return Err(Error::InvalidFormat("empty MSPQV-SH1 payload"));
    }
    let raw = Zeroizing::new(b32_decode_nopad(&body)?);
    if raw.len() < SHARE_HEADER_LEN + MIN_SECRET_LEN + 4 {
        return Err(Error::InvalidFormat("MSPQV-SH1 payload too short"));
    }
    let split = raw.len() - 4;
    let mqh1_blob = &raw[..split];
    let checksum = &raw[split..];
    let expected = sha256_parts(&[DOM_SHARE_CHECKSUM, mqh1_blob]);
    if !ct_eq(checksum, &expected[..4]) {
        return Err(Error::InvalidFormat("MSPQV-SH1 checksum mismatch"));
    }
    ShamirShare::decode(mqh1_blob)?;
    Ok(Zeroizing::new(mqh1_blob.to_vec()))
}
