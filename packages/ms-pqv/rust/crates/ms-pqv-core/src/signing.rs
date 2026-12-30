#![forbid(unsafe_code)]

//! Mandatory Hybrid Signatures: `MQG1` (`Ed25519 + ML-DSA-65` / `ML-DSA-87`), `MQV1`, `MQS1`.
//!
//! Matches `packages/ms-pqv/spec/MS_PQV_V1_SPEC.md` Section 6:
//! - Both `Ed25519` (strict RFC 8032 / weak-point rejection) AND `ML-DSA` (FIPS 204
//!   hedged randomized signing with explicit context `b"MS-PQV-v1|mqg1"`) are mandatory.
//! - Both components are verified unconditionally without short-circuiting.
//! - Deterministic [`VerifyContext`]: never reads system wall-clock time internally.

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, MlDsa87, Seed as MlDsaSeed,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    error::{Error, Result},
    kdf::{ct_eq, fill_os_random, sha256_parts, sha512},
    suites::{
        DOM_KID, DOM_MQG1_MLDSA_CONTEXT, DOM_MQG1_SIG, LocalPolicy, MAGIC_MQG1, MAGIC_MQS1,
        MAGIC_MQV1, PROTOCOL_VERSION, SUITE_MQG1_ED25519_MLDSA65, SUITE_MQG1_ED25519_MLDSA87,
        reject_if_reserved,
    },
};

pub const FLAG_HAS_TIME_BOUNDS: u16 = 0x0001;
pub const FLAG_HAS_NONCE: u16 = 0x0002;
pub const FLAG_HAS_COUNTER: u16 = 0x0004;
const ALLOWED_SIG_FLAGS: u16 = FLAG_HAS_TIME_BOUNDS | FLAG_HAS_NONCE | FLAG_HAS_COUNTER;

pub const ED25519_KEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA_SEED_LEN: usize = 32;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const MLDSA87_PK_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;
pub const KEY_ID_LEN: usize = 16;
pub const NONCE_LEN: usize = 16;
pub const SIGNING_BLOB_LEN: usize = 71; // magic(4)+ver(1)+suite(2)+ed_seed(32)+ml_seed(32)

const ZERO_16: [u8; 16] = [0u8; 16];

// Ed25519 prime p = 2^255 - 19 in little-endian bytes for strict y < p check.
const ED25519_P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

fn ml_dsa_sizes(suite_id: u16) -> Option<(usize, usize)> {
    match suite_id {
        SUITE_MQG1_ED25519_MLDSA65 => Some((MLDSA65_PK_LEN, MLDSA65_SIG_LEN)),
        SUITE_MQG1_ED25519_MLDSA87 => Some((MLDSA87_PK_LEN, MLDSA87_SIG_LEN)),
        _ => None,
    }
}

/// Return `true` if `y` (little-endian with sign bit cleared) is strictly `< 2^255 - 19`.
fn is_canonical_ed25519_y(point_bytes: &[u8; 32]) -> bool {
    let mut y = *point_bytes;
    y[31] &= 0x7F;
    for i in (0..32).rev() {
        if y[i] < ED25519_P_LE[i] {
            return true;
        }
        if y[i] > ED25519_P_LE[i] {
            return false;
        }
    }
    false // y == p is non-canonical
}

fn validate_ed25519_pk(pk_bytes: &[u8; 32]) -> Result<Ed25519VerifyingKey> {
    if !is_canonical_ed25519_y(pk_bytes) {
        return Err(Error::InvalidFormat(
            "non-canonical Ed25519 public key rejected",
        ));
    }
    let vk = Ed25519VerifyingKey::from_bytes(pk_bytes)
        .map_err(|_| Error::InvalidFormat("invalid Ed25519 public key"))?;
    if vk.is_weak() {
        return Err(Error::InvalidFormat("weak Ed25519 public key rejected"));
    }
    Ok(vk)
}

fn validate_domain_bytes(domain: &[u8]) -> Result<()> {
    if domain.is_empty() || domain.len() > 64 {
        return Err(Error::InvalidInput(
            "domain_purpose length must be in 1..=64 ASCII bytes",
        ));
    }
    for &b in domain {
        let valid = b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-');
        if !valid {
            return Err(Error::InvalidInput(
                "domain_purpose must match ^[a-z0-9._-]{1,64}$",
            ));
        }
    }
    Ok(())
}

/// Strictly parse and validate an `MQV1` verification-key blob.
/// Returns `(suite_id, ed25519_pk[32], mldsa_pk_slice)`.
pub fn parse_verification_blob(blob: &[u8]) -> Result<(u16, [u8; 32], &[u8])> {
    reject_if_reserved(blob, None)?;
    if blob.len() < 7 || blob[..4] != MAGIC_MQV1 {
        return Err(Error::InvalidFormat("invalid MQV1 magic or length"));
    }
    let version = blob[4];
    let suite_id = u16::from_be_bytes([blob[5], blob[6]]);
    reject_if_reserved(blob, Some(suite_id))?;
    if version != PROTOCOL_VERSION {
        return Err(Error::InvalidFormat("unsupported MQV1 version"));
    }
    let (ml_pub_len, _) =
        ml_dsa_sizes(suite_id).ok_or(Error::InvalidFormat("unknown MQV1 suite_id"))?;
    if blob.len() != 7 + ED25519_KEY_LEN + ml_pub_len {
        return Err(Error::InvalidFormat("invalid MQV1 length"));
    }
    let ed_pub: [u8; 32] = blob[7..39].try_into().expect("32");
    validate_ed25519_pk(&ed_pub)?;
    Ok((suite_id, ed_pub, &blob[39..]))
}

/// Parsed `MQS1` signing-key seeds (zeroized on drop).
#[derive(ZeroizeOnDrop)]
pub struct ParsedSigningSeeds {
    #[zeroize(skip)]
    pub suite_id: u16,
    pub ed_seed: [u8; 32],
    pub ml_seed: [u8; 32],
}

/// Strictly parse and validate an `MQS1` signing-key blob.
pub fn parse_signing_blob(blob: &[u8]) -> Result<ParsedSigningSeeds> {
    reject_if_reserved(blob, None)?;
    if blob.len() != SIGNING_BLOB_LEN || blob[..4] != MAGIC_MQS1 {
        return Err(Error::InvalidFormat("invalid MQS1 magic or length"));
    }
    let version = blob[4];
    let suite_id = u16::from_be_bytes([blob[5], blob[6]]);
    reject_if_reserved(blob, Some(suite_id))?;
    if version != PROTOCOL_VERSION || ml_dsa_sizes(suite_id).is_none() {
        return Err(Error::InvalidFormat("unsupported MQS1 version or suite_id"));
    }
    let ed_seed: [u8; 32] = blob[7..39].try_into().expect("32");
    let ml_seed: [u8; 32] = blob[39..71].try_into().expect("32");
    Ok(ParsedSigningSeeds {
        suite_id,
        ed_seed,
        ml_seed,
    })
}

/// Canonical 16-byte domain-separated `key_id` for an `MQV1` verification-key blob.
pub fn key_id_from_verification_blob(mqv1_blob: &[u8]) -> Result<[u8; KEY_ID_LEN]> {
    parse_verification_blob(mqv1_blob)?;
    let h = sha256_parts(&[DOM_KID, mqv1_blob]);
    Ok(h[..KEY_ID_LEN].try_into().expect("16"))
}

/// Signing options for `MQG1`.
#[derive(Debug, Clone)]
pub struct SignOptions<'a> {
    pub domain_purpose: &'a str,
    pub not_before: Option<u64>,
    pub expires_at: Option<u64>,
    pub nonce: Option<[u8; NONCE_LEN]>,
    pub counter: Option<u64>,
}

impl<'a> SignOptions<'a> {
    #[must_use]
    pub const fn new(domain_purpose: &'a str) -> Self {
        Self {
            domain_purpose,
            not_before: None,
            expires_at: None,
            nonce: None,
            counter: None,
        }
    }
}

/// Deterministic verification context (never reads system wall-clock time internally).
#[derive(Debug, Clone)]
pub struct VerifyContext<'a> {
    pub expected_domain: &'a str,
    pub now_unix: Option<u64>,
    pub max_clock_skew_secs: u64,
    pub require_time_bounds: bool,
    pub allow_unchecked_time_bounds: bool,
    pub expected_nonce: Option<[u8; NONCE_LEN]>,
    pub min_counter: Option<u64>,
}

impl<'a> VerifyContext<'a> {
    #[must_use]
    pub const fn new(expected_domain: &'a str) -> Self {
        Self {
            expected_domain,
            now_unix: None,
            max_clock_skew_secs: 0,
            require_time_bounds: false,
            allow_unchecked_time_bounds: false,
            expected_nonce: None,
            min_counter: None,
        }
    }
}

/// Authenticated metadata returned upon successful `MQG1` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMetadata {
    pub suite_id: u16,
    pub key_id: [u8; KEY_ID_LEN],
    pub domain_purpose: String,
    pub not_before: Option<u64>,
    pub expires_at: Option<u64>,
    pub nonce: Option<[u8; NONCE_LEN]>,
    pub counter: Option<u64>,
}

fn encode_sig_header(
    suite_id: u16,
    key_id: &[u8; KEY_ID_LEN],
    opts: &SignOptions<'_>,
) -> Result<Vec<u8>> {
    let domain_bytes = opts.domain_purpose.as_bytes();
    validate_domain_bytes(domain_bytes)?;

    let mut flags = 0u16;
    let mut opt = Vec::with_capacity(40);
    if opts.not_before.is_some() || opts.expires_at.is_some() {
        let (Some(nb), Some(exp)) = (opts.not_before, opts.expires_at) else {
            return Err(Error::InvalidInput(
                "not_before and expires_at must both be set",
            ));
        };
        if exp == 0 || nb > exp {
            return Err(Error::InvalidInput(
                "invalid time bounds (require not_before <= expires_at and expires_at > 0)",
            ));
        }
        flags |= FLAG_HAS_TIME_BOUNDS;
        opt.extend_from_slice(&nb.to_be_bytes());
        opt.extend_from_slice(&exp.to_be_bytes());
    }
    if let Some(nonce) = opts.nonce {
        if ct_eq(&nonce, &ZERO_16) {
            return Err(Error::InvalidInput("nonce must be 16 non-zero bytes"));
        }
        flags |= FLAG_HAS_NONCE;
        opt.extend_from_slice(&nonce);
    }
    if let Some(counter) = opts.counter {
        flags |= FLAG_HAS_COUNTER;
        opt.extend_from_slice(&counter.to_be_bytes());
    }

    let mut hdr = Vec::with_capacity(9 + KEY_ID_LEN + 1 + domain_bytes.len() + opt.len());
    hdr.extend_from_slice(&MAGIC_MQG1);
    hdr.push(PROTOCOL_VERSION);
    hdr.extend_from_slice(&suite_id.to_be_bytes());
    hdr.extend_from_slice(&flags.to_be_bytes());
    hdr.extend_from_slice(key_id);
    hdr.push(u8::try_from(domain_bytes.len()).expect("1..=64"));
    hdr.extend_from_slice(domain_bytes);
    hdr.extend_from_slice(&opt);
    Ok(hdr)
}

fn signing_input(sig_header: &[u8], payload: &[u8]) -> Vec<u8> {
    let payload_digest = sha512(payload);
    let hdr_len = u32::try_from(sig_header.len()).expect("sig header fits u32");
    let mut out = Vec::with_capacity(DOM_MQG1_SIG.len() + 4 + sig_header.len() + 64);
    out.extend_from_slice(DOM_MQG1_SIG);
    out.extend_from_slice(&hdr_len.to_be_bytes());
    out.extend_from_slice(sig_header);
    out.extend_from_slice(&payload_digest);
    out
}

struct ParsedMqg1<'a> {
    suite_id: u16,
    flags: u16,
    key_id: [u8; KEY_ID_LEN],
    domain_bytes: &'a [u8],
    not_before: Option<u64>,
    expires_at: Option<u64>,
    nonce: Option<[u8; NONCE_LEN]>,
    counter: Option<u64>,
    header_bytes: &'a [u8],
    ed_sig: [u8; ED25519_SIG_LEN],
    ml_sig: &'a [u8],
}

fn parse_mqg1(signature: &[u8]) -> Result<ParsedMqg1<'_>> {
    reject_if_reserved(signature, None)?;
    if signature.len() < 26 || signature[..4] != MAGIC_MQG1 {
        return Err(Error::InvalidFormat("invalid MQG1 magic or length"));
    }
    let version = signature[4];
    let suite_id = u16::from_be_bytes([signature[5], signature[6]]);
    let flags = u16::from_be_bytes([signature[7], signature[8]]);
    reject_if_reserved(signature, Some(suite_id))?;
    if version != PROTOCOL_VERSION {
        return Err(Error::InvalidFormat("unsupported MQG1 version"));
    }
    let (_, ml_sig_len) =
        ml_dsa_sizes(suite_id).ok_or(Error::InvalidFormat("unknown MQG1 suite_id"))?;
    if (flags & !ALLOWED_SIG_FLAGS) != 0 {
        return Err(Error::InvalidFormat("unknown MQG1 flags"));
    }

    let mut pos = 9;
    let key_id: [u8; KEY_ID_LEN] = signature[pos..pos + KEY_ID_LEN].try_into().expect("16");
    pos += KEY_ID_LEN;

    let domain_len = signature[pos] as usize;
    pos += 1;
    if !(1..=64).contains(&domain_len) || signature.len() < pos + domain_len {
        return Err(Error::InvalidFormat("invalid MQG1 domain_len"));
    }
    let domain_bytes = &signature[pos..pos + domain_len];
    validate_domain_bytes(domain_bytes)
        .map_err(|_| Error::InvalidFormat("invalid MQG1 domain_purpose characters"))?;
    pos += domain_len;

    let (not_before, expires_at) = if (flags & FLAG_HAS_TIME_BOUNDS) != 0 {
        if signature.len() < pos + 16 {
            return Err(Error::InvalidFormat("truncated MQG1 time bounds"));
        }
        let nb = u64::from_be_bytes(signature[pos..pos + 8].try_into().expect("8"));
        let exp = u64::from_be_bytes(signature[pos + 8..pos + 16].try_into().expect("8"));
        if exp == 0 || nb > exp {
            return Err(Error::InvalidFormat("invalid MQG1 time bounds"));
        }
        pos += 16;
        (Some(nb), Some(exp))
    } else {
        (None, None)
    };

    let nonce = if (flags & FLAG_HAS_NONCE) != 0 {
        if signature.len() < pos + NONCE_LEN {
            return Err(Error::InvalidFormat("truncated MQG1 nonce"));
        }
        let n: [u8; NONCE_LEN] = signature[pos..pos + NONCE_LEN].try_into().expect("16");
        if ct_eq(&n, &ZERO_16) {
            return Err(Error::InvalidFormat("all-zero MQG1 nonce rejected"));
        }
        pos += NONCE_LEN;
        Some(n)
    } else {
        None
    };

    let counter = if (flags & FLAG_HAS_COUNTER) != 0 {
        if signature.len() < pos + 8 {
            return Err(Error::InvalidFormat("truncated MQG1 counter"));
        }
        let c = u64::from_be_bytes(signature[pos..pos + 8].try_into().expect("8"));
        pos += 8;
        Some(c)
    } else {
        None
    };

    let header_end = pos;
    if signature.len() != header_end + ED25519_SIG_LEN + ml_sig_len {
        return Err(Error::InvalidFormat(
            "MQG1 length mismatch or trailing bytes",
        ));
    }

    let ed_sig: [u8; ED25519_SIG_LEN] = signature[header_end..header_end + ED25519_SIG_LEN]
        .try_into()
        .expect("64");
    let ml_sig = &signature[header_end + ED25519_SIG_LEN..];

    Ok(ParsedMqg1 {
        suite_id,
        flags,
        key_id,
        domain_bytes,
        not_before,
        expires_at,
        nonce,
        counter,
        header_bytes: &signature[..header_end],
        ed_sig,
        ml_sig,
    })
}

enum MlDsaKeyHolder {
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
    MlDsa87(Box<MlDsaSigningKey<MlDsa87>>),
}

/// Mandatory hybrid `Ed25519 + ML-DSA-65/87` signing key pair (`MQS1` / `MQV1`).
///
/// Seeds and expanded secret keys are zeroized automatically on drop.
#[derive(ZeroizeOnDrop)]
pub struct HybridSigner {
    #[zeroize(skip)]
    suite_id: u16,
    ed_seed: [u8; 32],
    ml_seed: [u8; 32],
    #[zeroize(skip)]
    // `ml_dsa::SigningKey` implements `ZeroizeOnDrop` internally via feature `zeroize`.
    ml_key: MlDsaKeyHolder,
    #[zeroize(skip)]
    vk_blob: Vec<u8>,
    #[zeroize(skip)]
    key_id: [u8; KEY_ID_LEN],
}

impl HybridSigner {
    /// Generate a fresh hybrid signing key pair from the OS CSPRNG.
    pub fn generate(suite_id: u16) -> Result<Self> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *ed_seed)?;
        fill_os_random(&mut *ml_seed)?;
        Self::from_seeds(suite_id, *ed_seed, *ml_seed)
    }

    /// Deterministically derive a hybrid signing key pair from two 32-byte seeds.
    pub fn from_seeds(suite_id: u16, ed_seed: [u8; 32], ml_seed: [u8; 32]) -> Result<Self> {
        let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes();

        let (ml_key, ml_pk_vec) = match suite_id {
            SUITE_MQG1_ED25519_MLDSA65 => {
                let sk = Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(
                    ml_seed,
                )));
                let pk = sk.expanded_key().verifying_key().encode().to_vec();
                (MlDsaKeyHolder::MlDsa65(sk), pk)
            }
            SUITE_MQG1_ED25519_MLDSA87 => {
                let sk = Box::new(MlDsaSigningKey::<MlDsa87>::from_seed(&MlDsaSeed::from(
                    ml_seed,
                )));
                let pk = sk.expanded_key().verifying_key().encode().to_vec();
                (MlDsaKeyHolder::MlDsa87(sk), pk)
            }
            _ => return Err(Error::InvalidInput("unknown MQG1 suite_id")),
        };

        let mut vk_blob = Vec::with_capacity(7 + ED25519_KEY_LEN + ml_pk_vec.len());
        vk_blob.extend_from_slice(&MAGIC_MQV1);
        vk_blob.push(PROTOCOL_VERSION);
        vk_blob.extend_from_slice(&suite_id.to_be_bytes());
        vk_blob.extend_from_slice(&ed_pk);
        vk_blob.extend_from_slice(&ml_pk_vec);

        let key_id_full = sha256_parts(&[DOM_KID, &vk_blob]);
        let key_id: [u8; KEY_ID_LEN] = key_id_full[..KEY_ID_LEN].try_into().expect("16");

        Ok(Self {
            suite_id,
            ed_seed,
            ml_seed,
            ml_key,
            vk_blob,
            key_id,
        })
    }

    /// Reconstruct from a canonical `MQS1` signing-key blob.
    pub fn from_signing_blob(mqs1_blob: &[u8]) -> Result<Self> {
        let parsed = parse_signing_blob(mqs1_blob)?;
        Self::from_seeds(parsed.suite_id, parsed.ed_seed, parsed.ml_seed)
    }

    #[must_use]
    pub const fn suite_id(&self) -> u16 {
        self.suite_id
    }

    /// Canonical 71-byte `MQS1` signing-key blob (zeroized on drop).
    #[must_use]
    pub fn signing_blob(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SIGNING_BLOB_LEN));
        out.extend_from_slice(&MAGIC_MQS1);
        out.push(PROTOCOL_VERSION);
        out.extend_from_slice(&self.suite_id.to_be_bytes());
        out.extend_from_slice(&self.ed_seed);
        out.extend_from_slice(&self.ml_seed);
        out
    }

    /// Canonical `MQV1` verification-key blob.
    #[must_use]
    pub fn verification_blob(&self) -> &[u8] {
        &self.vk_blob
    }

    /// Canonical 16-byte domain-separated `key_id`.
    #[must_use]
    pub const fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.key_id
    }

    /// Produce a mandatory hybrid `MQG1` signature over `payload` and `opts`.
    pub fn sign(&self, payload: &[u8], opts: &SignOptions<'_>) -> Result<Vec<u8>> {
        let sig_header = encode_sig_header(self.suite_id, &self.key_id, opts)?;
        let msg = signing_input(&sig_header, payload);

        let ed_sk = Ed25519SigningKey::from_bytes(&self.ed_seed);
        let ed_sig = ed_sk.sign(&msg).to_bytes();

        let ml_sig_bytes: Vec<u8> = match &self.ml_key {
            MlDsaKeyHolder::MlDsa65(sk) => sk
                .expanded_key()
                .sign_randomized(&msg, DOM_MQG1_MLDSA_CONTEXT, &mut getrandom::SysRng)
                .map_err(|_| Error::RngFailed)?
                .encode()
                .to_vec(),
            MlDsaKeyHolder::MlDsa87(sk) => sk
                .expanded_key()
                .sign_randomized(&msg, DOM_MQG1_MLDSA_CONTEXT, &mut getrandom::SysRng)
                .map_err(|_| Error::RngFailed)?
                .encode()
                .to_vec(),
        };

        let mut out = Vec::with_capacity(sig_header.len() + ED25519_SIG_LEN + ml_sig_bytes.len());
        out.extend_from_slice(&sig_header);
        out.extend_from_slice(&ed_sig);
        out.extend_from_slice(&ml_sig_bytes);
        Ok(out)
    }
}

/// Verify a mandatory hybrid `MQG1` signature under `ctx` and `policy`.
///
/// Executes BOTH strict `Ed25519` AND `ML-DSA` verification unconditionally
/// without short-circuit leakage; fails unless BOTH succeed.
pub fn verify(
    verification_blob: &[u8],
    signature: &[u8],
    payload: &[u8],
    ctx: &VerifyContext<'_>,
    policy: &LocalPolicy,
) -> Result<VerifiedMetadata> {
    let (vk_suite, ed_pub, ml_pub) = match parse_verification_blob(verification_blob) {
        Ok(v) => v,
        Err(Error::UnsupportedCapability) => return Err(Error::UnsupportedCapability),
        Err(_) => return Err(Error::InvalidSignature),
    };
    let parsed = match parse_mqg1(signature) {
        Ok(p) => p,
        Err(Error::UnsupportedCapability) => return Err(Error::UnsupportedCapability),
        Err(_) => return Err(Error::InvalidSignature),
    };

    policy.check_mqg1_suite(parsed.suite_id)?;

    if parsed.suite_id != vk_suite {
        return Err(Error::InvalidSignature);
    }

    let canonical_kid = sha256_parts(&[DOM_KID, verification_blob]);
    if !ct_eq(&parsed.key_id, &canonical_kid[..KEY_ID_LEN]) {
        return Err(Error::InvalidSignature);
    }

    let expected_domain = ctx.expected_domain.as_bytes();
    validate_domain_bytes(expected_domain)?;
    if !ct_eq(parsed.domain_bytes, expected_domain) {
        return Err(Error::InvalidSignature);
    }

    // Deterministic time-bound validation
    let has_time = (parsed.flags & FLAG_HAS_TIME_BOUNDS) != 0;
    if ctx.require_time_bounds && !has_time {
        return Err(Error::InvalidSignature);
    }
    if has_time {
        match ctx.now_unix {
            None => {
                if !ctx.allow_unchecked_time_bounds {
                    return Err(Error::InvalidSignature);
                }
            }
            Some(now) => {
                let nb = parsed.not_before.expect("checked FLAG_HAS_TIME_BOUNDS");
                let exp = parsed.expires_at.expect("checked FLAG_HAS_TIME_BOUNDS");
                let skew = ctx.max_clock_skew_secs;
                if now.saturating_add(skew) < nb || now > exp.saturating_add(skew) {
                    return Err(Error::InvalidSignature);
                }
            }
        }
    }

    // Nonce & monotonic counter claims
    if let Some(exp_nonce) = ctx.expected_nonce {
        match parsed.nonce {
            Some(n) if ct_eq(&n, &exp_nonce) => {}
            _ => return Err(Error::InvalidSignature),
        }
    }
    if let Some(min_c) = ctx.min_counter {
        match parsed.counter {
            Some(c) if c >= min_c => {}
            _ => return Err(Error::InvalidSignature),
        }
    }

    let msg = signing_input(parsed.header_bytes, payload);

    // Unconditional dual verification — NEVER short-circuit before running both!
    let ed_vk = validate_ed25519_pk(&ed_pub).map_err(|_| Error::InvalidSignature)?;
    let ed_sig = Ed25519Signature::from_bytes(&parsed.ed_sig);
    let ed_ok = ed_vk.verify_strict(&msg, &ed_sig).is_ok();

    let ml_ok = match parsed.suite_id {
        SUITE_MQG1_ED25519_MLDSA65 => {
            let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(ml_pub).ok();
            let sig_enc = EncodedSignature::<MlDsa65>::try_from(parsed.ml_sig).ok();
            match (vk_enc, sig_enc) {
                (Some(ve), Some(se)) => {
                    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&ve);
                    MlDsaSignature::<MlDsa65>::decode(&se).is_some_and(|sig| {
                        vk.verify_with_context(&msg, DOM_MQG1_MLDSA_CONTEXT, &sig)
                    })
                }
                _ => false,
            }
        }
        SUITE_MQG1_ED25519_MLDSA87 => {
            let vk_enc = EncodedVerifyingKey::<MlDsa87>::try_from(ml_pub).ok();
            let sig_enc = EncodedSignature::<MlDsa87>::try_from(parsed.ml_sig).ok();
            match (vk_enc, sig_enc) {
                (Some(ve), Some(se)) => {
                    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&ve);
                    MlDsaSignature::<MlDsa87>::decode(&se).is_some_and(|sig| {
                        vk.verify_with_context(&msg, DOM_MQG1_MLDSA_CONTEXT, &sig)
                    })
                }
                _ => false,
            }
        }
        _ => false,
    };

    // Bitwise `&` guarantees both halves ran before branching.
    if !(ed_ok & ml_ok) {
        return Err(Error::InvalidSignature);
    }

    let domain_purpose = core::str::from_utf8(parsed.domain_bytes)
        .map_err(|_| Error::InvalidSignature)?
        .to_owned();

    Ok(VerifiedMetadata {
        suite_id: parsed.suite_id,
        key_id: parsed.key_id,
        domain_purpose,
        not_before: parsed.not_before,
        expires_at: parsed.expires_at,
        nonce: parsed.nonce,
        counter: parsed.counter,
    })
}
