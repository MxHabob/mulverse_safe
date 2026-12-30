#![forbid(unsafe_code)]

//! Hybrid KEM implementations (`MQK1` / `MQD1`, Section 3):
//! - Family `0x01`: **X-Wing** (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem-11`)
//! - Family `0x02`: **Composite-Max** (`ML-KEM-1024 + X25519`, protocol composition using
//!   the IND-CCA-preserving combiner from NIST SP 800-227 §4.6.2 — NOT a standalone standard)

use ml_kem::{
    B32, DecapsulationKey768, DecapsulationKey1024, EncapsulationKey768, EncapsulationKey1024,
    KeyExport, MlKem768, MlKem1024, Seed as MlKemSeed,
    array::Array,
    kem::{Ciphertext, Decapsulate},
};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    error::{Error, Result},
    kdf::{fill_os_random, sha256_parts},
    suites::{
        DOM_COMPOSITE_KEM, DOM_RID, MAGIC_MQD1, MAGIC_MQK1, PROTOCOL_VERSION, XWING_LABEL,
        reject_if_reserved,
    },
};

pub const FAMILY_XWING: u8 = 0x01;
pub const FAMILY_COMPOSITE_MAX: u8 = 0x02;

pub const X25519_LEN: usize = 32;
pub const MLKEM768_PK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLKEM1024_PK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;

pub const XWING_SEED_LEN: usize = 32;
pub const XWING_PK_LEN: usize = MLKEM768_PK_LEN + X25519_LEN; // 1216
pub const XWING_CT_LEN: usize = MLKEM768_CT_LEN + X25519_LEN; // 1120

pub const COMPOSITE_SECRET_LEN: usize = X25519_LEN + 64; // 96 (sk_X || d || z)
pub const COMPOSITE_PK_LEN: usize = X25519_LEN + MLKEM1024_PK_LEN; // 1600
pub const COMPOSITE_CT_LEN: usize = X25519_LEN + MLKEM1024_CT_LEN; // 1600

/// Hybrid KEM family selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KemFamily {
    /// `X-Wing` (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem-11`).
    XWing = FAMILY_XWING,
    /// `Composite-Max` (`ML-KEM-1024 + X25519`, NIST SP 800-227 §4.6.2 protocol composition).
    CompositeMax = FAMILY_COMPOSITE_MAX,
}

impl KemFamily {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            FAMILY_XWING => Ok(Self::XWing),
            FAMILY_COMPOSITE_MAX => Ok(Self::CompositeMax),
            _ => Err(Error::InvalidFormat("unknown KEM family")),
        }
    }

    #[must_use]
    pub const fn pk_raw_len(self) -> usize {
        match self {
            Self::XWing => XWING_PK_LEN,
            Self::CompositeMax => COMPOSITE_PK_LEN,
        }
    }

    #[must_use]
    pub const fn secret_raw_len(self) -> usize {
        match self {
            Self::XWing => XWING_SEED_LEN,
            Self::CompositeMax => COMPOSITE_SECRET_LEN,
        }
    }

    #[must_use]
    pub const fn ct_m_len(self) -> usize {
        match self {
            Self::XWing => MLKEM768_CT_LEN,
            Self::CompositeMax => MLKEM1024_CT_LEN,
        }
    }

    #[must_use]
    pub const fn ct_raw_len(self) -> usize {
        match self {
            Self::XWing => XWING_CT_LEN,
            Self::CompositeMax => COMPOSITE_CT_LEN,
        }
    }
}

// ---------------------------------------------------------------------------
// Low-level X-Wing helpers (draft-connolly-cfrg-xwing-kem-11)
// ---------------------------------------------------------------------------

fn xwing_expand_seed(seed: &[u8; 32]) -> (DecapsulationKey768, X25519StaticSecret) {
    let mut expanded = Zeroizing::new([0u8; 96]);
    let mut shake = Shake256::default();
    shake.update(seed);
    shake.finalize_xof_into(&mut *expanded);

    let ml_seed_bytes: [u8; 64] = expanded[0..64].try_into().expect("64 bytes");
    let x_bytes: [u8; 32] = expanded[64..96].try_into().expect("32 bytes");
    let dk_m = DecapsulationKey768::from_seed(MlKemSeed::from(ml_seed_bytes));
    let sk_x = X25519StaticSecret::from(x_bytes);
    (dk_m, sk_x)
}

fn xwing_combine(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, XWING_LABEL);
    Zeroizing::new(hasher.finalize().into())
}

fn composite_combine(
    ss_x: &[u8; 32],
    ss_m: &[u8; 32],
    ct_x: &[u8; 32],
    ct_m: &[u8],
    pk_x: &[u8; 32],
    pk_m: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, DOM_COMPOSITE_KEM);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, ct_m);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, pk_m);
    Zeroizing::new(hasher.finalize().into())
}

/// Derive the 1216-byte raw X-Wing public key directly from a 32-byte seed.
#[must_use]
pub fn xwing_public_from_seed(seed: &[u8; 32]) -> [u8; XWING_PK_LEN] {
    let (dk_m, sk_x) = xwing_expand_seed(seed);
    let pk_m = dk_m.encapsulation_key().to_bytes();
    let pk_x = X25519PublicKey::from(&sk_x);
    let mut out = [0u8; XWING_PK_LEN];
    out[..MLKEM768_PK_LEN].copy_from_slice(pk_m.as_slice());
    out[MLKEM768_PK_LEN..].copy_from_slice(pk_x.as_bytes());
    out
}

/// Decapsulate an official 1120-byte raw X-Wing ciphertext (`ct_M || ct_X`) with a 32-byte seed.
pub fn xwing_decapsulate_raw(seed: &[u8; 32], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if ct.len() != XWING_CT_LEN {
        return Err(Error::InvalidFormat("invalid X-Wing ciphertext length"));
    }
    let (dk_m, sk_x) = xwing_expand_seed(seed);
    let ct_m_arr: [u8; MLKEM768_CT_LEN] = ct[..MLKEM768_CT_LEN].try_into().expect("1088");
    let ct_x_arr: [u8; 32] = ct[MLKEM768_CT_LEN..].try_into().expect("32");

    let ss_m_raw = dk_m.decapsulate(&Ciphertext::<MlKem768>::from(ct_m_arr));
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_raw.as_slice());

    let shared_x = sk_x.diffie_hellman(&X25519PublicKey::from(ct_x_arr));
    if !shared_x.was_contributory() {
        return Err(Error::DecryptionFailed);
    }
    let pk_x = X25519PublicKey::from(&sk_x);
    Ok(xwing_combine(
        &ss_m,
        shared_x.as_bytes(),
        &ct_x_arr,
        pk_x.as_bytes(),
    ))
}

/// NON-PRODUCTION ONLY: deterministic raw X-Wing encapsulation for official CFRG draft-11 KATs.
#[cfg(feature = "testkit")]
pub(crate) fn xwing_encapsulate_raw_deterministic(
    pk: &[u8; XWING_PK_LEN],
    eseed: &[u8; 64],
) -> Result<([u8; XWING_CT_LEN], Zeroizing<[u8; 32]>)> {
    let pk_m_arr: [u8; MLKEM768_PK_LEN] = pk[..MLKEM768_PK_LEN].try_into().expect("1184");
    let pk_x_arr: [u8; 32] = pk[MLKEM768_PK_LEN..].try_into().expect("32");
    let m: [u8; 32] = eseed[0..32].try_into().expect("32");
    let eph_bytes: [u8; 32] = eseed[32..64].try_into().expect("32");

    let ek_m = EncapsulationKey768::new(&Array::from(pk_m_arr))
        .map_err(|_| Error::InvalidFormat("invalid ML-KEM-768 encapsulation key"))?;
    let (ct_m_arr, ss_m_raw) = ek_m.encapsulate_deterministic(&B32::from(m));
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_raw.as_slice());

    let eph = X25519StaticSecret::from(eph_bytes);
    let ct_x: [u8; 32] = X25519PublicKey::from(&eph).to_bytes();
    let shared_x = eph.diffie_hellman(&X25519PublicKey::from(pk_x_arr));
    if !shared_x.was_contributory() {
        return Err(Error::InvalidFormat("low-order X25519 peer public key"));
    }

    let ss = xwing_combine(&ss_m, shared_x.as_bytes(), &ct_x, &pk_x_arr);
    let mut ct_out = [0u8; XWING_CT_LEN];
    ct_out[..MLKEM768_CT_LEN].copy_from_slice(ct_m_arr.as_slice());
    ct_out[MLKEM768_CT_LEN..].copy_from_slice(&ct_x);
    Ok((ct_out, ss))
}

// ---------------------------------------------------------------------------
// MQK1 / MQD1 parsing & canonical wire splitting
// ---------------------------------------------------------------------------

/// Strictly parse an `MQK1` public-key blob into `(family, pk_raw_slice)`.
pub fn parse_public_blob(blob: &[u8]) -> Result<(KemFamily, &[u8])> {
    reject_if_reserved(blob, None)?;
    if blob.len() < 6 || blob[..4] != MAGIC_MQK1 {
        return Err(Error::InvalidFormat("invalid MQK1 magic or length"));
    }
    if blob[4] != PROTOCOL_VERSION {
        return Err(Error::InvalidFormat("unsupported MQK1 version"));
    }
    let family = KemFamily::from_byte(blob[5])?;
    let raw = &blob[6..];
    if raw.len() != family.pk_raw_len() {
        return Err(Error::InvalidFormat("invalid MQK1 public key length"));
    }
    Ok((family, raw))
}

/// Strictly parse an `MQD1` secret-key blob into `(family, secret_raw_slice)`.
pub fn parse_secret_blob(blob: &[u8]) -> Result<(KemFamily, &[u8])> {
    reject_if_reserved(blob, None)?;
    if blob.len() < 6 || blob[..4] != MAGIC_MQD1 {
        return Err(Error::InvalidFormat("invalid MQD1 magic or length"));
    }
    if blob[4] != PROTOCOL_VERSION {
        return Err(Error::InvalidFormat("unsupported MQD1 version"));
    }
    let family = KemFamily::from_byte(blob[5])?;
    let raw = &blob[6..];
    if raw.len() != family.secret_raw_len() {
        return Err(Error::InvalidFormat("invalid MQD1 secret key length"));
    }
    Ok((family, raw))
}

/// Compute the canonical 8-byte domain-separated recipient ID (`rid`) of an `MQK1` blob.
pub fn recipient_id_from_public_blob(mqk1_blob: &[u8]) -> Result<[u8; 8]> {
    parse_public_blob(mqk1_blob)?;
    let h = sha256_parts(&[DOM_RID, mqk1_blob]);
    Ok(h[..8].try_into().expect("8 bytes"))
}

/// Output of wire-normalized hybrid KEM encapsulation.
pub struct WireEncapsulation {
    pub family: KemFamily,
    pub shared_secret: Zeroizing<[u8; 32]>,
    pub ct_x: [u8; 32],
    pub ct_m: Vec<u8>,
}

/// Encapsulate to an `MQK1` public key using OS CSPRNG.
pub fn encapsulate_to_wire(mqk1_blob: &[u8]) -> Result<WireEncapsulation> {
    let (family, pk_raw) = parse_public_blob(mqk1_blob)?;
    let mut m = Zeroizing::new([0u8; 32]);
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut *m)?;
    fill_os_random(&mut *eph_bytes)?;

    let eph = X25519StaticSecret::from(*eph_bytes);
    let ct_x: [u8; 32] = X25519PublicKey::from(&eph).to_bytes();

    match family {
        KemFamily::XWing => {
            let pk_m_arr: [u8; MLKEM768_PK_LEN] =
                pk_raw[..MLKEM768_PK_LEN].try_into().expect("1184");
            let pk_x_arr: [u8; 32] = pk_raw[MLKEM768_PK_LEN..].try_into().expect("32");

            let ek_m = EncapsulationKey768::new(&Array::from(pk_m_arr))
                .map_err(|_| Error::InvalidFormat("invalid ML-KEM-768 encapsulation key"))?;
            let (ct_m_arr, ss_m_raw) = ek_m.encapsulate_deterministic(&B32::from(*m));
            let mut ss_m = Zeroizing::new([0u8; 32]);
            ss_m.copy_from_slice(ss_m_raw.as_slice());

            let shared_x = eph.diffie_hellman(&X25519PublicKey::from(pk_x_arr));
            if !shared_x.was_contributory() {
                return Err(Error::InvalidFormat("low-order X25519 peer public key"));
            }
            let shared_secret = xwing_combine(&ss_m, shared_x.as_bytes(), &ct_x, &pk_x_arr);
            Ok(WireEncapsulation {
                family,
                shared_secret,
                ct_x,
                ct_m: ct_m_arr.as_slice().to_vec(),
            })
        }
        KemFamily::CompositeMax => {
            let pk_x_arr: [u8; 32] = pk_raw[..32].try_into().expect("32");
            let pk_m_arr: [u8; MLKEM1024_PK_LEN] = pk_raw[32..].try_into().expect("1568");

            let ek_m = EncapsulationKey1024::new(&Array::from(pk_m_arr))
                .map_err(|_| Error::InvalidFormat("invalid ML-KEM-1024 encapsulation key"))?;
            let (ct_m_arr, ss_m_raw) = ek_m.encapsulate_deterministic(&B32::from(*m));
            let mut ss_m = Zeroizing::new([0u8; 32]);
            ss_m.copy_from_slice(ss_m_raw.as_slice());

            let shared_x = eph.diffie_hellman(&X25519PublicKey::from(pk_x_arr));
            if !shared_x.was_contributory() {
                return Err(Error::InvalidFormat("low-order X25519 peer public key"));
            }
            let shared_secret = composite_combine(
                shared_x.as_bytes(),
                &ss_m,
                &ct_x,
                ct_m_arr.as_slice(),
                &pk_x_arr,
                &pk_m_arr,
            );
            Ok(WireEncapsulation {
                family,
                shared_secret,
                ct_x,
                ct_m: ct_m_arr.as_slice().to_vec(),
            })
        }
    }
}

/// Hybrid KEM key pair (`MQK1` / `MQD1`) with automatic secret zeroization on drop.
#[derive(ZeroizeOnDrop)]
pub struct HybridKem {
    #[zeroize(skip)]
    family: KemFamily,
    secret_raw: Vec<u8>,
    #[zeroize(skip)]
    pk_blob: Vec<u8>,
    #[zeroize(skip)]
    rid: [u8; 8],
}

impl HybridKem {
    /// Generate a fresh key pair from the OS CSPRNG.
    pub fn generate(family: KemFamily) -> Result<Self> {
        let mut raw = Zeroizing::new(vec![0u8; family.secret_raw_len()]);
        fill_os_random(&mut raw)?;
        Self::from_raw_secret(family, &raw)
    }

    /// Construct from raw secret seed bytes (`32 B` for X-Wing, `96 B` for Composite-Max).
    pub fn from_raw_secret(family: KemFamily, secret_raw: &[u8]) -> Result<Self> {
        if secret_raw.len() != family.secret_raw_len() {
            return Err(Error::InvalidInput("invalid KEM secret seed length"));
        }
        let mut pk_blob = Vec::with_capacity(6 + family.pk_raw_len());
        pk_blob.extend_from_slice(&MAGIC_MQK1);
        pk_blob.push(PROTOCOL_VERSION);
        pk_blob.push(family as u8);

        match family {
            KemFamily::XWing => {
                let seed: [u8; 32] = secret_raw.try_into().expect("32");
                let pk_raw = xwing_public_from_seed(&seed);
                pk_blob.extend_from_slice(&pk_raw);
            }
            KemFamily::CompositeMax => {
                let x_bytes: [u8; 32] = secret_raw[0..32].try_into().expect("32");
                let ml_seed: [u8; 64] = secret_raw[32..96].try_into().expect("64");
                let sk_x = X25519StaticSecret::from(x_bytes);
                let dk_m = DecapsulationKey1024::from_seed(MlKemSeed::from(ml_seed));
                pk_blob.extend_from_slice(X25519PublicKey::from(&sk_x).as_bytes());
                pk_blob.extend_from_slice(dk_m.encapsulation_key().to_bytes().as_slice());
            }
        }
        let rid = recipient_id_from_public_blob(&pk_blob)?;
        Ok(Self {
            family,
            secret_raw: secret_raw.to_vec(),
            pk_blob,
            rid,
        })
    }

    /// Parse from a canonical `MQD1` secret-key blob.
    pub fn from_secret_blob(mqd1_blob: &[u8]) -> Result<Self> {
        let (family, raw) = parse_secret_blob(mqd1_blob)?;
        Self::from_raw_secret(family, raw)
    }

    #[must_use]
    pub const fn family(&self) -> KemFamily {
        self.family
    }

    /// Canonical `MQK1` public-key blob.
    #[must_use]
    pub fn public_blob(&self) -> &[u8] {
        &self.pk_blob
    }

    /// Canonical `MQD1` secret-key blob (zeroized on drop).
    #[must_use]
    pub fn secret_blob(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(6 + self.secret_raw.len()));
        out.extend_from_slice(&MAGIC_MQD1);
        out.push(PROTOCOL_VERSION);
        out.push(self.family as u8);
        out.extend_from_slice(&self.secret_raw);
        out
    }

    /// Canonical 8-byte domain-separated recipient ID (`rid`).
    #[must_use]
    pub const fn recipient_id(&self) -> [u8; 8] {
        self.rid
    }

    /// Decapsulate wire-normalized `(ct_x[32], ct_m)` into a 32-byte zeroizing shared secret.
    pub fn decapsulate_wire(&self, ct_x: &[u8; 32], ct_m: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if ct_m.len() != self.family.ct_m_len() {
            return Err(Error::DecryptionFailed);
        }
        match self.family {
            KemFamily::XWing => {
                let mut seed: [u8; 32] = self.secret_raw.as_slice().try_into().expect("32");
                let mut ct_raw = Vec::with_capacity(XWING_CT_LEN);
                ct_raw.extend_from_slice(ct_m);
                ct_raw.extend_from_slice(ct_x);
                let res = xwing_decapsulate_raw(&seed, &ct_raw);
                seed.zeroize();
                res
            }
            KemFamily::CompositeMax => {
                let mut x_bytes: [u8; 32] = self.secret_raw[0..32].try_into().expect("32");
                let mut ml_seed: [u8; 64] = self.secret_raw[32..96].try_into().expect("64");
                let sk_x = X25519StaticSecret::from(x_bytes);
                let dk_m = DecapsulationKey1024::from_seed(MlKemSeed::from(ml_seed));
                x_bytes.zeroize();
                ml_seed.zeroize();

                let shared_x = sk_x.diffie_hellman(&X25519PublicKey::from(*ct_x));
                if !shared_x.was_contributory() {
                    return Err(Error::DecryptionFailed);
                }
                let ct_m_arr: [u8; MLKEM1024_CT_LEN] = ct_m.try_into().expect("1568");
                let ss_m_raw = dk_m.decapsulate(&Ciphertext::<MlKem1024>::from(ct_m_arr));
                let mut ss_m = Zeroizing::new([0u8; 32]);
                ss_m.copy_from_slice(ss_m_raw.as_slice());

                let pk_raw = &self.pk_blob[6..];
                let pk_x: [u8; 32] = pk_raw[..32].try_into().expect("32");
                let pk_m = &pk_raw[32..];
                Ok(composite_combine(
                    shared_x.as_bytes(),
                    &ss_m,
                    ct_x,
                    ct_m,
                    &pk_x,
                    pk_m,
                ))
            }
        }
    }
}
