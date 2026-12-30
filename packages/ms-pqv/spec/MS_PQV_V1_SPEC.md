# MS-PQV v1 — Canonical Protocol & Wire Specification

**Protocol Name:** `MS-PQV v1` (*Mulverse Safe Post-Quantum Vault Protocol*)  
**Specification Version:** `1.0-draft` (Batch 1 + Batch 2 Complete: Shared Core, `MQN1`, `MQG1`, `MQP1`, `MQC1`, Constant-Time `Shamir GF(256)`, `MQR1` Reserved)  
**Packages:** `ms-pqv-core` / `ms-pqv` (Rust), `@mulverse/ms-pqv` (WASM/TS), `@mulverse/ms-pqv-mobile` (UniFFI), `ms_pqv` (Python Reference Oracle)  
**Companion Documents:** [`THREAT_MODEL.md`](./THREAT_MODEL.md)

> **Status:** Complete normative byte-level draft ready for Batch 3 reference
> implementation (`ms_pqv`) and cross-language test vector generation
> (`ms_pqv_v1_vectors.json`).

---

## 1. Conventions, Primitives, and Strict Parsing Rules

### 1.1 Encoding Conventions
- All multi-byte integers are **unsigned big-endian** (`u8`, `u16`, `u32`, `u64`).
- `||` denotes exact byte concatenation.
- `len(x)` denotes the byte length of `x`.
- `u16_be(n)`, `u32_be(n)`, `u64_be(n)` denote fixed-width big-endian encodings.
- Fixed-size arrays are written `field[N]`.
- **No free-form JSON on the wire:** Every `MS-PQV v1` object is a canonical binary byte sequence.
- **Strict Parsing Invariant:** Parsers MUST:
  1. Validate exact `magic` and `protocol_version == 0x01`.
  2. Reject any unknown `suite_id`, unknown `flags` bit, or out-of-range length **before** allocating variable-size buffers.
  3. Reject any **trailing bytes** (`cursor == input.len()` MUST hold strictly).
  4. Never coerce, normalize, or silently ignore unrecognized fields.

### 1.2 Approved Underlying Primitives (No Custom Primitives)
Every `MS-PQV v1` primitive MUST be implemented via vetted, standard-compliant libraries:

| Primitive | Standard / Specification | Notes |
| :--- | :--- | :--- |
| `ML-KEM-768`, `ML-KEM-1024` | NIST FIPS 203 | Pure FIPS 203 parameter sets |
| `X25519` | RFC 7748 | Reject all-zero shared secrets (small-order points) |
| `X-Wing` (`ML-KEM-768 + X25519`) | `draft-connolly-cfrg-xwing-kem-11` | Verified against `../vectors/xwing_v1.json` |
| `Composite-Max` (`ML-KEM-1024 + X25519`) | NIST SP 800-227 §4.6.2 combiner | **Protocol composition**, explicitly NOT a standalone published standard |
| `HKDF-SHA-512` | RFC 5869 + FIPS 180-4 (`SHA-512`) | Unified KDF across all `MS-PQV v1` formats |
| `HMAC-SHA-256` | RFC 2104 + FIPS 180-4 (`SHA-256`) | Key commitment and stream chain MACs |
| `SHA-256`, `SHA-512`, `SHA3-256`, `SHAKE-256` | FIPS 180-4, FIPS 202 | Hashing, KEM combiners, transcript digests |
| `AES-256-GCM` | NIST SP 800-38D | 32-byte key, 12-byte nonce, 16-byte tag; ONLY with guaranteed unique `(key, nonce)` |
| `XChaCha20-Poly1305` | `draft-irtf-cfrg-xchacha` / RFC 8439 | 32-byte key, 24-byte nonce, 16-byte tag |
| `Ed25519` | RFC 8032 | Verification MUST enforce `verify_strict` (reject small-order/non-canonical encodings) |
| `ML-DSA-65`, `ML-DSA-87` | NIST FIPS 204 | Pure ML-DSA with explicit non-empty `context` |
| `Argon2id` | RFC 9106 (version `0x13`) | Calibrated to OWASP floors (`19 / 32 / 64 MiB`), Section 8 (`MQP1`) |
| `Shamir GF(256)` | AES polynomial `0x11b` | Branchless constant-time arithmetic (zero lookup tables), Section 10 (`MQH1`) |

### 1.3 Randomness & Memory Discipline
- **Production RNG:** Production APIs MUST obtain all randomness directly from the OS CSPRNG (`getrandom` / `OsRng`). Production APIs MUST NOT accept caller-supplied RNGs, seeds, nonces, or salts.
- **Testkit Gate:** Deterministic keygen/encaps/nonce injection is permitted **ONLY** inside the `testkit` module/feature (compile-blocked in production release builds) for generating and verifying `ms_pqv_v1_vectors.json`.
- **Constant-Time Verification:** All commitment tags, key IDs, digest checks, and padding checks MUST use constant-time equality (`subtle::ConstantTimeEq`).
- **Zeroization:** All secret keys, seeds, shared secrets, derived symmetric keys, and intermediate plaintext buffers MUST be zeroized on drop (`Zeroizing` / `ZeroizeOnDrop` / `secrecy::SecretBox`).
- **Uniform Decryption Error:** Any failure during envelope opening (`MQN1`, `MQP1`, `MQC1`) — including malformed framing, unknown fields, wrong key ID, decapsulation error, commitment mismatch, AEAD failure, or post-AEAD Bucket Unpadding failure — MUST return a single detail-free error `DecryptionFailed`. Explicit `PolicyViolation` and `UnsupportedCapability` errors are emitted strictly during pre-secret policy checks.

---

## 2. Wire Magics, Suite Registry, and Domain Separation

### 2.1 Wire Magic Registry (4-Byte ASCII + 1-Byte Version `0x01`)

| Magic | Hex | Purpose | Status in `v1.0` |
| :--- | :--- | :--- | :--- |
| `MQN1` | `4D 51 4E 31` | Authenticated Envelope (`KEM` and `Sym`) | **Normative (Section 5)** |
| `MQG1` | `4D 51 47 31` | Mandatory Hybrid Signature | **Normative (Section 6)** |
| `MQP1` | `4D 51 50 31` | Password / Vault Key Hierarchy (`Portable`, `DeviceLocal`, `Recovery`) | **Normative (Section 8)** |
| `MQC1` | `4D 51 43 31` | Constant-Memory Streaming File (`KEM` and `Sym`) | **Normative (Section 9)** |
| `MQR1` | `4D 51 52 31` | Interactive Ratchet Channel | **Reserved Capability Only (MUST reject with `UnsupportedCapability`)** |
| `MQK1` | `4D 51 4B 31` | Serialized Hybrid KEM Public Key | **Normative (Section 3.3)** |
| `MQD1` | `4D 51 44 31` | Serialized Hybrid KEM Secret Key | **Normative (Section 3.3)** |
| `MQV1` | `4D 51 56 31` | Serialized Hybrid Signature Public Key | **Normative (Section 6.1)** |
| `MQS1` | `4D 51 53 31` | Serialized Hybrid Signature Secret Key | **Normative (Section 6.1)** |
| `MQH1` | `4D 51 48 31` | Constant-Time Shamir Share Record (client-side / wrapped only) | **Normative (Section 10)** |

Every wire object starts with `magic[4] || version[1]` where `version == 0x01`.

### 2.2 Suite ID Registry (`u16` Big-Endian)

| `suite_id` | Category | Composition | Role |
| :---: | :--- | :--- | :--- |
| `0x0101` | `MQN1-KEM` | `X-Wing` + `HKDF-SHA-512` + `AES-256-GCM` + `HMAC-SHA-256` | **Default KEM Suite** |
| `0x0102` | `MQN1-KEM` | `X-Wing` + `HKDF-SHA-512` + `XChaCha20-Poly1305` + `HMAC-SHA-256` | Portable / Mobile / WASM KEM Suite |
| `0x0103` | `MQN1-KEM` | `Composite-Max` + `HKDF-SHA-512` + `AES-256-GCM` + `HMAC-SHA-256` | High-Assurance KEM Suite |
| `0x0104` | `MQN1-KEM` | `Composite-Max` + `HKDF-SHA-512` + `XChaCha20-Poly1305` + `HMAC-SHA-256` | High-Assurance Portable KEM Suite |
| `0x0201` | `MQN1-Sym` | `HKDF-SHA-512 (32B Salt)` + `AES-256-GCM` + `HMAC-SHA-256` | **Default Symmetric Vault Suite** |
| `0x0202` | `MQN1-Sym` | `HKDF-SHA-512 (32B Salt)` + `XChaCha20-Poly1305` + `HMAC-SHA-256` | Portable / Mobile / WASM Symmetric Suite |
| `0x0301` | `MQG1` | `Ed25519 (verify_strict) + ML-DSA-65 (FIPS 204)` | **Default Mandatory Hybrid Signature** |
| `0x0302` | `MQG1` | `Ed25519 (verify_strict) + ML-DSA-87 (FIPS 204)` | High-Assurance Mandatory Hybrid Signature |
| `0x0401` | `MQP1-Portable` | `Argon2id [+ ASK] + HKDF-SHA-512 + AES-256-GCM + HMAC-SHA-256` | **Default Vault / Password Wrap** |
| `0x0402` | `MQP1-Portable` | `Argon2id [+ ASK] + HKDF-SHA-512 + XChaCha20-Poly1305 + HMAC-SHA-256` | Portable / Mobile / WASM Vault Wrap |
| `0x0403` | `MQP1-DeviceLocal` | `OS Pepper [+ unlock] + HKDF-SHA-512 + AES-256-GCM + HMAC-SHA-256` | Device-Local OS-Hardened Wrap |
| `0x0404` | `MQP1-DeviceLocal` | `OS Pepper [+ unlock] + HKDF-SHA-512 + XChaCha20-Poly1305 + HMAC-SHA-256` | Device-Local Portable OS-Hardened Wrap |
| `0x0405` | `MQP1-Recovery` | `Recovery Secret (256-bit) + HKDF-SHA-512 + AES-256-GCM + HMAC-SHA-256` | **Default Recovery Kit Wrap** |
| `0x0406` | `MQP1-Recovery` | `Recovery Secret (256-bit) + HKDF-SHA-512 + XChaCha20-Poly1305 + HMAC-SHA-256` | Portable Recovery Kit Wrap |
| `0x0501` | `MQC1-KEM` | `X-Wing + HKDF-SHA-512 + AES-256-GCM + HMAC-SHA-256` | **Default Hybrid Streaming Suite** |
| `0x0502` | `MQC1-KEM` | `X-Wing + HKDF-SHA-512 + XChaCha20-Poly1305 + HMAC-SHA-256` | Portable / Mobile / WASM Streaming Suite |
| `0x0503` | `MQC1-KEM` | `Composite-Max + HKDF-SHA-512 + AES-256-GCM + HMAC-SHA-256` | High-Assurance Hybrid Streaming Suite |
| `0x0504` | `MQC1-KEM` | `Composite-Max + HKDF-SHA-512 + XChaCha20-Poly1305 + HMAC-SHA-256` | High-Assurance Portable Streaming Suite |
| `0x0505` | `MQC1-Sym` | `HKDF-SHA-512 (32B Salt) + AES-256-GCM + HMAC-SHA-256` | **Default Symmetric Streaming Suite** (`> 64 KiB` attachments/backups) |
| `0x0506` | `MQC1-Sym` | `HKDF-SHA-512 (32B Salt) + XChaCha20-Poly1305 + HMAC-SHA-256` | Portable Symmetric Streaming Suite |
| `0xFF01` | `MQR1` | Reserved Interactive Ratchet Capability | **MUST reject (`UnsupportedCapability`)** |

All unlisted `suite_id` values MUST be rejected.

### 2.3 Normative Domain Separation Strings

Every hash, KDF, KEM combiner, and signature uses a distinct, immutable ASCII prefix under `MS-PQV-v1|`:

| Purpose | Exact ASCII Bytes |
| :--- | :--- |
| `X-Wing` combiner label | `\.//^\` (`5C 2E 2F 2F 5E 5C`, per `draft-connolly-cfrg-xwing-kem-11`) |
| `Composite-Max` combiner domain | `MS-PQV-v1|composite-kem|x25519+ml-kem-1024|sha3-256\x00` |
| KEM public key recipient ID (`rid`) | `MS-PQV-v1|rid|` |
| Signature public key ID (`kid`) | `MS-PQV-v1|kid|` |
| `MQN1-KEM` HKDF info label | `MS-PQV-v1|mqn1-kem|kdf|` |
| `MQN1-Sym` HKDF info label | `MS-PQV-v1|mqn1-sym|kdf|` |
| `MQN1` HMAC commitment label | `MS-PQV-v1|mqn1|commit|` |
| `MQG1` signed transcript prefix | `MS-PQV-v1|mqg1|sig\x00` |
| `MQG1` FIPS 204 ML-DSA `context` | `MS-PQV-v1|mqg1` (14 bytes) |
| `MQP1-Portable` HKDF info label | `MS-PQV-v1|mqp1-portable|kdf|` |
| `MQP1-DeviceLocal` HKDF info label | `MS-PQV-v1|mqp1-local|kdf|` |
| `MQP1-Recovery` HKDF info label | `MS-PQV-v1|mqp1-recovery|kdf|` |
| `MQP1` HMAC commitment label | `MS-PQV-v1|mqp1|commit|` |
| `MQP1` Recovery Code checksum prefix | `MS-PQV-v1|recovery-checksum|` |
| `MQP1` Account Secret Key checksum prefix | `MS-PQV-v1|ask-checksum|` |
| `MQH1` Shamir Share Code checksum prefix | `MS-PQV-v1|share-checksum|` |
| Vault subkey derivation (items) | `MS-PQV-v1|vault|item-key|` |
| Vault subkey derivation (streams) | `MS-PQV-v1|vault|stream-key|` |
| Vault subkey derivation (identity `MQS1`) | `MS-PQV-v1|vault|identity-sig|` |
| Vault subkey derivation (user `MQD1`) | `MS-PQV-v1|vault|user-kem|` |
| Symmetric key ID (`key_id`) derivation | `MS-PQV-v1|sym-kid|` |
| `MQC1` stream master HKDF info label | `MS-PQV-v1|mqc1|master|` |
| `MQC1` stream header commitment label | `MS-PQV-v1|mqc1|hdr-commit|` |
| `MQC1` per-chunk HKDF info label | `MS-PQV-v1|mqc1|chunk|` |
| `MQC1` per-chunk AAD prefix | `MS-PQV-v1|mqc1|aad|` |
| `MQC1` per-chunk commitment label | `MS-PQV-v1|mqc1|chunk-commit|` |
| `MQC1` running chain initialization label | `MS-PQV-v1|mqc1|chain-init|` |
| `MQH1` Shamir share commitment prefix | `MS-PQV-v1|shamir-share-commit|` |

---

## 3. Hybrid KEM Constructions & Key Blobs (`MQK1` / `MQD1`)

### 3.1 Family `0x01`: `X-Wing` (`ML-KEM-768 + X25519`)
`X-Wing` MUST match `draft-connolly-cfrg-xwing-kem-11` byte-for-byte:
- `seed`: 32 bytes (`OsRng`).
- `ExpandDecapsulationKey(seed)`:
  - `expanded = SHAKE-256(seed, 96)`
  - `sk_M = ML-KEM-768.KeyGen_internal(expanded[0..32], expanded[32..64])` (FIPS 203 `(d || z)`)
  - `sk_X = expanded[64..96]` (X25519 private scalar)
  - `pk_M` (1184 B) = ML-KEM-768 encapsulation key
  - `pk_X` (32 B) = `X25519(sk_X, basepoint)`
  - `pk_raw = pk_M || pk_X` (**1216 bytes**)
- `Encapsulate(pk_raw)`:
  - `(ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)` (`ss_M`: 32 B, `ct_M`: 1088 B)
  - `sk_e = OsRng(32)`, `ct_X = X25519(sk_e, basepoint)` (32 B)
  - `ss_X = X25519(sk_e, pk_X)` (32 B; MUST abort if all-zero)
  - `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)` (32 B)
  - `ct_raw = ct_M || ct_X` (**1120 bytes**)
- `Decapsulate(seed, ct_raw)`:
  - Expand `(sk_M, sk_X, pk_X)` from `seed`.
  - `ct_M = ct_raw[0..1088]`, `ct_X = ct_raw[1088..1120]`.
  - `ss_M = ML-KEM-768.Decaps(sk_M, ct_M)` (implicit rejection per FIPS 203).
  - `ss_X = X25519(sk_X, ct_X)` (MUST fail if all-zero; in `MQN1::open` any failure maps to uniform `DecryptionFailed`).
  - `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)` (32 B).
- **Conformance:** Implementations MUST pass all three official test vectors in `../vectors/xwing_v1.json`.

### 3.2 Family `0x02`: `Composite-Max` (`ML-KEM-1024 + X25519`)
> **Standards Classification:** `Composite-Max` is an **`MS-PQV v1` protocol composition**
> combining FIPS 203 `ML-KEM-1024` and RFC 7748 `X25519` using the
> IND-CCA-preserving combiner from **NIST SP 800-227 §4.6.2**. It is NOT a
> standalone published IETF/NIST standard.

- `secret_raw`: `sk_X[32] || sk_M_seed[64]` (**96 bytes**, where `sk_M_seed = d || z` per FIPS 203).
- `pk_raw`: `pk_X[32] || pk_M[1568]` (**1600 bytes**).
- `ct_raw`: `ct_X[32] || ct_M[1568]` (**1600 bytes**).
- Combiner (`COM_DOM = b"MS-PQV-v1|composite-kem|x25519+ml-kem-1024|sha3-256\x00"`):
  ```text
  ss = SHA3-256(COM_DOM || ss_X[32] || ss_M[32] || ct_X[32] || ct_M[1568] || pk_X[32] || pk_M[1568])
  ```
- Every component has fixed length for family `0x02`, making concatenation unambiguous. All-zero `ss_X` MUST be rejected.

### 3.3 Serialized KEM Key Blobs (`MQK1` / `MQD1`)

```text
MQK1 (KEM Public Key):
  magic[4]         = "MQK1"
  version[1]       = 0x01
  kem_family[1]    = 0x01 (X-Wing) | 0x02 (Composite-Max)
  pk_raw[N]        = 1216 B (X-Wing) | 1600 B (Composite-Max)
  Total: 1222 B (X-Wing) | 1606 B (Composite-Max)

MQD1 (KEM Secret Key):
  magic[4]         = "MQD1"
  version[1]       = 0x01
  kem_family[1]    = 0x01 (X-Wing) | 0x02 (Composite-Max)
  secret_raw[M]    = 32 B (X-Wing seed) | 96 B (Composite-Max sk_X || d || z)
  Total: 38 B (X-Wing) | 102 B (Composite-Max)
```

- **Recipient ID (`rid`, 8 bytes):**
  ```text
  rid = SHA-256("MS-PQV-v1|rid|" || mqk1_blob)[0..8]
  ```
- **Wire Normalization for `MQN1-KEM`:** Regardless of internal `ct_raw` ordering (`ct_M || ct_X` for X-Wing vs `ct_X || ct_M` for Composite-Max), `MQN1-KEM` always serializes `ct_X[32]` followed by `ct_M_len(u16) || ct_M`.

---

## 4. Key Derivation (`HKDF-SHA-512`) and Key Commitment (`HMAC-SHA-256`)

All `MQN1` key schedules bind the **complete canonical header** AND the **caller AAD digest**:

```text
aad_hash = SHA-256(caller_aad)          # 32 bytes (SHA-256(b"") if caller_aad is empty)
salt     = SHA-256(header_bytes)        # 32 bytes
info     = kdf_label || header_bytes || aad_hash
okm      = HKDF-SHA-512(ikm = ikm, salt = salt, info = info, L = okm_len)
```

Key Commitment (prevents multi-key / invisible-salamander ciphertexts for both `AES-256-GCM` and `XChaCha20-Poly1305`):

```text
commitment = HMAC-SHA-256(
    key = commit_key[32],
    msg = "MS-PQV-v1|mqn1|commit|" || header_bytes || aad_hash || u32_be(len(ct_and_tag)) || ct_and_tag
)
```

- On decryption, `commitment` MUST be verified in constant time (`subtle::ConstantTimeEq`) **before** decrypting with AEAD.
- AEAD Additional Authenticated Data is always `aead_aad = header_bytes || caller_aad`.

---

## 5. `MQN1` — Authenticated Envelopes (`KEM` and `Sym`)

### 5.1 Common Flags (`flags: u16`)

| Bit | Constant | Meaning |
| :---: | :--- | :--- |
| `0x0001` | `FLAG_BUCKET_PADDED` | Inner plaintext uses Canonical Bucket Padding (Section 5.4). |
| `0xFFFE` | Reserved | MUST be `0` in `v1.0`; any non-zero bit MUST be rejected. |

### 5.2 Mode A: `MQN1-KEM` (Public-Key Hybrid Envelopes — Suites `0x0101` .. `0x0104`)

Used for encrypting small objects to a recipient's `MQK1` public key (Digital Legacy share wraps, recovery shares, cross-user/device key wraps, general asymmetric messaging).

#### Wire Layout (`MQN1-KEM`)
```text
┌─────────────────────────────────── header_bytes ────────────────────────────────────┐
│ magic[4]       = "MQN1"                                                             │
│ version[1]     = 0x01                                                               │
│ suite_id[2]    = 0x0101 | 0x0102 | 0x0103 | 0x0104                                  │
│ flags[2]       = 0x0000 | 0x0001                                                    │
│ rid[8]         = recipient_id(mqk1_blob)                                            │
│ ct_x[32]       = X25519 ephemeral public key                                        │
│ ct_m_len[2]    = u16_be(1088 for X-Wing | 1568 for Composite-Max)                   │
│ ct_m[ct_m_len] = ML-KEM ciphertext                                                  │
│ nonce_len[1]   = 12 (AES-256-GCM) | 24 (XChaCha20-Poly1305)                         │
│ nonce[n_len]   = fresh CSPRNG nonce                                                 │
└─────────────────────────────────────────────────────────────────────────────────────┘
  ct_len[4]      = u32_be(len(ct_and_tag))    # MUST satisfy ct_len >= 16 and exact total length
  ct_and_tag[ct_len]                          # AEAD ciphertext || 16-byte AEAD tag
  commitment[32] = HMAC-SHA-256 key commitment
```

#### Per-Message Overhead (`MQN1-KEM`)
| `suite_id` | Composition | Fixed Overhead (excluding Bucket Padding) |
| :---: | :--- | :---: |
| `0x0101` | `X-Wing + AES-256-GCM` | **1,204 B** |
| `0x0102` | `X-Wing + XChaCha20-Poly1305` | **1,216 B** |
| `0x0103` | `Composite-Max + AES-256-GCM` | **1,684 B** |
| `0x0104` | `Composite-Max + XChaCha20-Poly1305` | **1,696 B** |

#### Seal (`MQN1-KEM`)
1. Validate `suite_id` matches `mqk1.kem_family`, validate `flags`, and enforce plaintext limit (Section 5.4 / 5.5).
2. If `FLAG_BUCKET_PADDED`, compute `body = bucket_pad(plaintext)`; else `body = plaintext`.
3. `(ss, ct_raw) = KEM.Encapsulate(mqk1)` and split into `(ct_x, ct_m)`.
4. `nonce = OsRng(nonce_len)` and assemble `header_bytes`.
5. `okm = HKDF-SHA-512(ikm = ss, salt = SHA-256(header_bytes), info = "MS-PQV-v1|mqn1-kem|kdf|" || header_bytes || SHA-256(caller_aad), L = 64)`.
   - `enc_key = okm[0..32]`, `commit_key = okm[32..64]`.
6. `ct_and_tag = AEAD.Encrypt(enc_key, nonce, body, aad = header_bytes || caller_aad)`.
7. Compute `commitment` (Section 4) and return `header_bytes || u32_be(len(ct_and_tag)) || ct_and_tag || commitment`.
8. Zeroize `ss`, `okm`, `enc_key`, `commit_key`, and temporary `body`.

#### Open (`MQN1-KEM`)
1. Parse `header_bytes`, `ct_and_tag`, and `commitment` strictly; reject any length mismatch or trailing bytes with `DecryptionFailed`.
2. Enforce `LocalPolicy` (Section 7): reject disallowed suites/flags with `PolicyViolation`.
3. Check `mqd1.kem_family` matches `suite_id` and `ct_eq(rid, recipient_id(mqd1))` (on mismatch -> `DecryptionFailed`).
4. `ss = KEM.Decapsulate(mqd1, join(ct_x, ct_m))` (any error -> `DecryptionFailed`).
5. Derive `(enc_key, commit_key)` identically to Seal.
6. Compute `expected_commitment` and verify `ct_eq(expected_commitment, commitment)` (mismatch -> `DecryptionFailed`).
7. `body = AEAD.Decrypt(enc_key, nonce, ct_and_tag, aad = header_bytes || caller_aad)` (failure -> `DecryptionFailed`).
8. If `FLAG_BUCKET_PADDED`, run `bucket_unpad(body)` strictly **after** step 7 (any failure -> zeroize `body` and return `DecryptionFailed`).
9. Zeroize all secrets and return plaintext.

---

### 5.3 Mode B: `MQN1-Sym` (Symmetric Subkey-Derived Envelopes — Suites `0x0201`, `0x0202`)

Used for high-frequency, low-overhead authenticated encryption of small objects under a symmetric 256-bit key (such as `vault_root_key` encrypting Mulverse Pass items).

**Why `MQN1-Sym` is Nonce-Reuse-Safe even with `AES-256-GCM`:**
Instead of encrypting many vault items directly under `vault_root_key` with random 96-bit nonces (which hits the birthday limit around $2^{32}$ messages), every `MQN1-Sym` envelope generates a fresh **256-bit CSPRNG `envelope_salt`** and derives a unique per-envelope `(enc_key[32], commit_key[32], nonce[12 or 24])` via `HKDF-SHA-512`. Each `enc_key` is used **exactly once**, saving **>1,100 bytes per item** compared to `MQN1-KEM` while providing $2^{128}$ collision resistance.

#### Wire Layout (`MQN1-Sym`)
```text
┌─────────────────────────────────── header_bytes ────────────────────────────────────┐
│ magic[4]          = "MQN1"                                                          │
│ version[1]        = 0x01                                                            │
│ suite_id[2]       = 0x0201 (AES-256-GCM) | 0x0202 (XChaCha20-Poly1305)              │
│ flags[2]          = 0x0000 | 0x0001                                                 │
│ key_id[8]         = 8-byte non-secret key identifier (supports key rotation)        │
│ envelope_salt[32] = fresh 256-bit CSPRNG per-envelope salt                          │
└─────────────────────────────────────────────────────────────────────────────────────┘
  ct_len[4]         = u32_be(len(ct_and_tag))    # MUST satisfy ct_len >= 16 and exact total length
  ct_and_tag[ct_len]                             # AEAD ciphertext || 16-byte AEAD tag
  commitment[32]    = HMAC-SHA-256 key commitment
```

- **Fixed Per-Message Overhead (`MQN1-Sym`, both `0x0201` and `0x0202`):** **101 bytes** (49 B header + 4 B `ct_len` + 16 B AEAD tag + 32 B commitment).

#### Key Schedule & Seal / Open (`MQN1-Sym`)
- Let `nonce_len = 12` (`0x0201`) or `24` (`0x0202`).
- `okm = HKDF-SHA-512(ikm = sym_key[32], salt = SHA-256(header_bytes), info = "MS-PQV-v1|mqn1-sym|kdf|" || header_bytes || SHA-256(caller_aad), L = 64 + nonce_len)`
  - `enc_key    = okm[0..32]`
  - `commit_key = okm[32..64]`
  - `nonce      = okm[64..64 + nonce_len]`
- Seal and Open follow the exact same AEAD (`aad = header_bytes || caller_aad`), Key Commitment, `LocalPolicy`, post-AEAD Bucket Unpadding, uniform `DecryptionFailed`, and zeroization steps as `MQN1-KEM` (skipping KEM and verifying `ct_eq(header.key_id, expected_key_id)` when `expected_key_id` is provided).

---

### 5.4 Canonical Bucket Padding (`FLAG_BUCKET_PADDED = 0x0001`)

Canonical Bucket Padding hides exact plaintext sizes for vault credentials, TOTP secrets, notes, and recovery payloads while providing **zero padding oracle surface**.

- **Canonical Bucket Table (Total Padded Frame Length in Bytes):**
  ```text
  BUCKETS = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536]
  ```
- **Framing Rule:**
  ```text
  padded_frame = u32_be(len(plaintext)) || plaintext || 0x00 * (bucket_size - 4 - len(plaintext))
  ```
  where `bucket_size` is the **smallest** element of `BUCKETS` satisfying `bucket_size >= 4 + len(plaintext)`.
- **Maximum Plaintext Bound (Padded `MQN1`):**
  - `MAX_BUCKET_PLAINTEXT = 65536 - 4 = 65532` bytes (`64 KiB - 4 B`).
  - **Automatic `MQC1` Handoff Rule:** Any vault item, note, or file attachment whose plaintext exceeds `65,532 B` MUST NOT be padded into `MQN1`; higher-level `ms-pqv` / `safe-crypto` APIs MUST automatically route it to **`MQC1`** streaming encryption (Batch 2).
- **Unpadding Verification (Strictly Post-AEAD):**
  1. MUST run **only after** `commitment` and `AEAD.Decrypt` both succeed.
  2. Verify `len(padded_frame)` is in `BUCKETS`.
  3. Read `plain_len = u32_be(padded_frame[0..4])`.
  4. Verify `4 + plain_len <= len(padded_frame)` AND `len(padded_frame) == minimal_bucket(4 + plain_len)` (rejects non-canonical over-padded frames).
  5. Constant-time scan over `padded_frame[4 + plain_len ..]`: accumulate `acc |= byte` for all padding bytes and verify `acc == 0`.
  6. If ANY check fails, zeroize `padded_frame` and return **`DecryptionFailed`** (identical to AEAD failure).

### 5.5 Unpadded `MQN1` Size Limit (`FLAG_BUCKET_PADDED == 0`)
For general-purpose callers of standalone `ms-pqv` encrypting unpadded small objects, `MAX_MQN1_UNPADDED_PLAINTEXT = 16 MiB` (`16,777,216` bytes) by default (`LocalPolicy` may set a lower cap). Any larger payload MUST use `MQC1`.

---

## 6. `MQG1` — Mandatory Hybrid Signatures (`Ed25519 + ML-DSA-65 / ML-DSA-87`)

Both classical (`Ed25519`) and post-quantum (`ML-DSA-65` or `ML-DSA-87`) signatures are **mandatory** in every `MQG1` object. Verification succeeds **if and only if BOTH signatures verify**.

### 6.1 Serialized Signature Key Blobs (`MQV1` / `MQS1`)

```text
MQV1 (Verification / Public Key):
  magic[4]         = "MQV1"
  version[1]       = 0x01
  suite_id[2]      = 0x0301 (Ed25519 + ML-DSA-65) | 0x0302 (Ed25519 + ML-DSA-87)
  ed25519_pk[32]   = RFC 8032 public key (MUST reject weak / small-order keys on load)
  mldsa_pk[P]      = 1952 B (ML-DSA-65) | 2592 B (ML-DSA-87)
  Total: 1991 B (0x0301) | 2631 B (0x0302)

MQS1 (Signing / Secret Key):
  magic[4]         = "MQS1"
  version[1]       = 0x01
  suite_id[2]      = 0x0301 | 0x0302
  ed25519_seed[32] = RFC 8032 32-byte seed
  mldsa_seed[32]   = FIPS 204 32-byte seed (xi)
  Total: 71 B (both suites)
```

- **Canonical Key ID (`key_id`, 16 bytes / 128-bit):**
  ```text
  key_id = SHA-256("MS-PQV-v1|kid|" || mqv1_blob)[0..16]
  ```

### 6.2 `MQG1` Signature Wire Format

```text
┌───────────────────────────────── sig_header_bytes ──────────────────────────────────┐
│ magic[4]          = "MQG1"                                                          │
│ version[1]        = 0x01                                                            │
│ suite_id[2]       = 0x0301 (Ed25519 + ML-DSA-65) | 0x0302 (Ed25519 + ML-DSA-87)     │
│ flags[2]          = bitmask (see table below)                                       │
│ key_id[16]        = canonical 16-byte key_id(mqv1_blob)                             │
│ domain_len[1]     = u8 (1..=64)                                                     │
│ domain_purpose[L] = ASCII identifier matching ^[a-z0-9._-]{1,64}$                   │
│ [if flags & 0x0001] not_before[8] = u64_be Unix epoch seconds                       │
│ [if flags & 0x0001] expires_at[8] = u64_be Unix epoch seconds (> 0, >= not_before)  │
│ [if flags & 0x0002] nonce[16]     = 16-byte non-zero freshness nonce                │
│ [if flags & 0x0004] counter[8]    = u64_be monotonic sequence/version counter       │
└─────────────────────────────────────────────────────────────────────────────────────┘
  ed25519_sig[64]   = RFC 8032 signature
  mldsa_sig[S]      = 3309 B (0x0301: ML-DSA-65) | 4627 B (0x0302: ML-DSA-87)
```

#### `MQG1` Flags (`flags: u16`)
| Bit | Constant | Optional Header Fields (Strict Order) |
| :---: | :--- | :--- |
| `0x0001` | `FLAG_HAS_TIME_BOUNDS` | `not_before: u64` + `expires_at: u64` (16 bytes) |
| `0x0002` | `FLAG_HAS_NONCE` | `nonce: [u8; 16]` (16 bytes; all-zero nonce MUST be rejected) |
| `0x0004` | `FLAG_HAS_COUNTER` | `counter: u64` (8 bytes) |
| `0xFFF8` | Reserved | MUST be `0` in `v1.0`; any non-zero bit MUST be rejected |

#### Recommended Standard `domain_purpose` Values (Mulverse Safe Profile)
Standalone callers of `ms-pqv` may define any valid domain matching `^[a-z0-9._-]{1,64}$`. Mulverse Safe reserves:
- `vault.state.head` — Signed Merkle Vault State Head (requires `FLAG_HAS_COUNTER` = `vault_epoch`)
- `legacy.policy.manifest` — Owner-signed 2-of-3 Digital Legacy Policy & Share Commitments (requires `FLAG_HAS_COUNTER` = `key_version`)
- `agent.device.policy` — Server-signed endpoint firewall/containment command (requires `FLAG_HAS_TIME_BOUNDS | FLAG_HAS_NONCE | FLAG_HAS_COUNTER`)
- `mobile.rules.bundle` — Signed mobile anti-scam/phishing rule bundle (requires `FLAG_HAS_TIME_BOUNDS | FLAG_HAS_COUNTER`)
- `platform.license.entitlement` — Mulverse Platform license entitlement (requires `FLAG_HAS_TIME_BOUNDS`)

### 6.3 Signed Transcript (`signing_input`)

To bind the complete signature metadata, prevent cross-protocol replay, and support arbitrarily large payloads without double-buffering:

```text
payload_digest = SHA-512(payload)                                 # 64 bytes
signing_input  = "MS-PQV-v1|mqg1|sig\x00"                         # 19 bytes
                 || u32_be(len(sig_header_bytes))                 # 4 bytes
                 || sig_header_bytes                              # variable (bounded)
                 || payload_digest                                # 64 bytes
```

- **Ed25519 signature:** `RFC 8032 Pure Ed25519 Sign(ed_sk, signing_input)` (64 bytes).
- **ML-DSA signature:** `FIPS 204 Pure ML-DSA Sign(ml_sk, signing_input, context = b"MS-PQV-v1|mqg1")` (3309 B for ML-DSA-65; 4627 B for ML-DSA-87).

### 6.4 Deterministic Verification (`VerifyContext`)

`ms-pqv-core` MUST NEVER read ambient system wall-clock time internally. Callers supply an explicit `VerifyContext`:

```text
VerifyContext {
    expected_domain:            &str,          // MANDATORY exact match
    now_unix:                   Option<u64>,   // Caller-supplied trusted UTC timestamp
    max_clock_skew_secs:        u64,           // Default 0; e.g. 30 for agent sync
    require_time_bounds:        bool,          // Fail if FLAG_HAS_TIME_BOUNDS absent
    allow_unchecked_time_bounds: bool,         // Default false! Must be true only for offline archival checks
    expected_nonce:             Option<[u8; 16]>,
    min_counter:                Option<u64>,
}
```

#### Verification Steps (Normative)
1. Strictly parse `MQV1` (rejecting weak Ed25519 keys) and `MQG1` (rejecting unknown version/suite/flags, malformed `domain_purpose`, all-zero nonce, `expires_at == 0 || not_before > expires_at`, or trailing bytes).
2. Enforce `LocalPolicy` (`suite_id` allowed; reject downgraded suites with `PolicyViolation`).
3. Verify `mqg1.suite_id == mqv1.suite_id` and `ct_eq(mqg1.key_id, canonical_kid(mqv1))`.
4. Verify `mqg1.domain_purpose == ctx.expected_domain`.
5. Validate optional header claims against `ctx`:
   - Time bounds: if `ctx.require_time_bounds` and `!FLAG_HAS_TIME_BOUNDS` -> fail. If `FLAG_HAS_TIME_BOUNDS`:
     - If `ctx.now_unix` is `Some(now)`: require `now.saturating_add(skew) >= not_before` AND `now <= expires_at.saturating_add(skew)`.
     - If `ctx.now_unix` is `None` and `!ctx.allow_unchecked_time_bounds` -> fail (safe-by-default).
   - Nonce: if `ctx.expected_nonce == Some(n)` -> require `FLAG_HAS_NONCE` and `ct_eq(mqg1.nonce, n)`.
   - Counter: if `ctx.min_counter == Some(c)` -> require `FLAG_HAS_COUNTER` and `mqg1.counter >= c`.
6. Compute `signing_input` from `sig_header_bytes` and `payload`.
7. Execute **BOTH** verifications unconditionally (no short-circuiting that leaks which component failed):
   - `ed_ok = Ed25519.VerifyStrict(ed25519_pk, signing_input, ed25519_sig)`
   - `ml_ok = ML-DSA.Verify(mldsa_pk, signing_input, mldsa_sig, context = b"MS-PQV-v1|mqg1")`
8. Return `Ok(VerifiedMetadata { key_id, suite_id, domain_purpose, not_before, expires_at, nonce, counter })` **only if `ed_ok && ml_ok`**; otherwise return uniform `Error::InvalidSignature`.

> **Replay State Responsibility:** `MQG1` cryptographically authenticates `nonce` and `counter`, but stateless signature verification cannot detect whether a `nonce` or `counter` was previously seen. Stateful replay/rollback protection MUST persist seen nonces / highest `counter` in the application layer (see `THREAT_MODEL.md §3.3`).

---

## 7. `LocalPolicy` & Downgrade Protection

Every `open`, `unseal`, `open_stream`, and `verify` operation accepts a `LocalPolicy` (with safe defaults):

| Policy Field | Default Profile (`Standard`) | High-Assurance Profile (`Max`) | Mulverse Safe Vault Profile |
| :--- | :--- | :--- | :--- |
| `allowed_kem_suites` | `{0x0101..0x0104}` | `{0x0103, 0x0104}` | `{0x0101..0x0104}` |
| `allowed_sym_suites` | `{0x0201, 0x0202}` | `{0x0201, 0x0202}` | `{0x0201, 0x0202}` |
| `allowed_sig_suites` | `{0x0301, 0x0302}` | `{0x0302}` | `{0x0301, 0x0302}` |
| `allowed_mqp1_suites` | `{0x0401..0x0406}` | `{0x0401..0x0406}` | `{0x0401..0x0406}` |
| `allowed_mqc1_suites` | `{0x0501..0x0506}` | `{0x0503..0x0506}` | `{0x0501..0x0506}` |
| `require_bucket_padding` | `false` | `false` | **`true`** (for vault items & root wraps) |
| `require_account_secret_key` | `false` | `false` | **`true`** (for `MQP1-Portable`) |
| `min_argon2_memory_kib` | `19_456` (19 MiB) | `65_536` (64 MiB) | `19_456` (19 MiB floor; profile-tuned) |
| `max_argon2_memory_kib` | `524_288` (512 MiB) | `524_288` (512 MiB) | `524_288` (512 MiB anti-DoS cap) |
| `max_mqn1_unpadded_len` | `16 MiB` | `16 MiB` | N/A (padded cap `65,532 B`; `> 64 KiB` -> `MQC1`) |
| `allow_reserved_mqr1` | **`false` (non-overridable)** | **`false` (non-overridable)** | **`false` (non-overridable)** |

A peer or compromised server CANNOT downgrade a verifier to a lower suite, strip `FLAG_HAS_SECRET_KEY`, weaken `Argon2id` below OWASP floors, or omit Bucket Padding because `LocalPolicy` enforces all constraints locally before accepting the unwrapped result.

---

## 8. `MQP1` — Password & Vault Key Hierarchy

`MQP1` protects a vault root bundle (or any arbitrary secret/payload) across
three cleanly separated wrapping modes so that **offline brute-force resistance,
OS-hardware device hardening, multi-device portability, and disaster recovery
never conflict with each other**:

1. **`MQP1-Portable` (`0x0401`, `0x0402`):** Synced across devices. Uses `Argon2id` (OWASP floors) + optional/mandatory 256-bit `Account Secret Key (ASK)`.
2. **`MQP1-DeviceLocal` (`0x0403`, `0x0404`):** Stored **strictly locally** on an enrolled Tier 1 device. Mixes an OS-backed non-exportable `device_pepper[32]` (`Android Keystore` / `iOS Secure Enclave` / `macOS Keychain` / `Windows DPAPI/TPM` / `Linux Secret Service`) so local disk extraction alone cannot brute-force the vault, **without breaking multi-device sync or Recovery Kit**.
3. **`MQP1-Recovery` (`0x0405`, `0x0406`):** Independent offline Recovery Kit wrap using a 256-bit CSPRNG `recovery_secret` (independent of both Master Password and `device_pepper`).

### 8.1 `Argon2id` Parameter Profiles & Strict Pre-Allocation Bounds

`MS-PQV v1` uses **Argon2id (RFC 9106, version `0x13`)** with 32-byte output and 32-byte CSPRNG salt.

#### Normative Device Profiles (New Writes)
| Profile Name | `memory_kib` | `time_cost` (`t`) | `parallelism` (`p`) | Target Class |
| :--- | :---: | :---: | :---: | :--- |
| `MOBILE_STANDARD` | `19_456` (19 MiB) | `2` | `1` | Constrained mobile / WASM floor (OWASP floor) |
| `MOBILE_HIGH` | `32_768` (32 MiB) | `3` | `1` | Modern iOS / Android devices |
| `DESKTOP_STANDARD` *(default)* | `65_536` (64 MiB) | `3` | `1` | Desktop / Server CLI / High-assurance |

#### Mandatory Validation Bounds (Checked Strictly BEFORE Any Allocation)
- **Password length:** `1 <= len(password_utf8) <= 1024` bytes. Empty passwords or passwords exceeding `1024` bytes MUST be rejected immediately.
- **OWASP floor (for ALL new writes AND default `LocalPolicy` reads):**
  - `memory_kib >= 19_456` (19 MiB)
  - `(memory_kib >= 19_456 && time_cost >= 2) || (memory_kib >= 47_104 && time_cost >= 1)`
  - `parallelism >= 1`
- **Anti-DoS upper caps (for untrusted `MQP1` headers):**
  - `memory_kib <= policy.max_argon2_memory_kib` (default `524_288` = 512 MiB; absolute protocol ceiling `1_048_576` = 1 GiB)
  - `1 <= time_cost <= 16`
  - `1 <= parallelism <= 8`
  - `parallelism <= memory_kib / 8` (RFC 9106 structural invariant)
- **Server-side admission rule (Non-Vault Account Auth Only):** `MQP1` for vaults runs **100% client-side**. If a server ever executes `Argon2id` for account login authentication, it MUST enforce a bounded concurrency semaphore, bounded queue, and HTTP **`429 Too Many Requests`** (`Retry-After`) under load to prevent memory exhaustion.

### 8.2 `MQP1` Flags (`flags: u16`)

| Bit | Constant | Valid Suites | Meaning |
| :---: | :--- | :--- | :--- |
| `0x0001` | `FLAG_BUCKET_PADDED` | `0x0401..0x0406` | Inner plaintext uses Canonical Bucket Padding (Section 5.4). |
| `0x0002` | `FLAG_HAS_SECRET_KEY` | `0x0401`, `0x0402` only | 256-bit `Account Secret Key (ASK)` is concatenated into HKDF IKM. |
| `0x0004` | `FLAG_HAS_UNLOCK_SECRET` | `0x0403`, `0x0404` only | 256-bit `unlock_secret` is concatenated after `device_pepper[32]`. |
| `0xFFF8` | Reserved | None | MUST be `0`; any invalid or cross-mode flag bit MUST be rejected. |

### 8.3 Mode A: `MQP1-Portable` (`0x0401` AES-256-GCM | `0x0402` XChaCha20-Poly1305)

#### Wire Layout (`MQP1-Portable`)
```text
┌─────────────────────────────────── header_bytes (53 B) ─────────────────────────────┐
│ magic[4]       = "MQP1"                                                             │
│ version[1]     = 0x01                                                               │
│ suite_id[2]    = 0x0401 (AES-256-GCM) | 0x0402 (XChaCha20-Poly1305)                 │
│ flags[2]       = bitmask (0x0001, 0x0002)                                           │
│ memory_kib[4]  = u32_be Argon2id memory in KiB                                      │
│ time_cost[4]   = u32_be Argon2id iterations                                         │
│ parallelism[4] = u32_be Argon2id lanes                                              │
│ salt[32]       = fresh 256-bit CSPRNG salt                                          │
└─────────────────────────────────────────────────────────────────────────────────────┘
  ct_len[4]      = u32_be(len(ct_and_tag))    # MUST satisfy ct_len >= 16
  ct_and_tag[ct_len]                          # AEAD ciphertext || 16-byte AEAD tag
  commitment[32] = HMAC-SHA-256 key commitment
```

- **Fixed Overhead:** **105 bytes** (53 B header + 4 B `ct_len` + 16 B tag + 32 B commitment).

#### Key Schedule & Seal / Open (`MQP1-Portable`)
1. Validate password length (`1..=1024 B`), Argon2id bounds, flags, and `LocalPolicy` (`require_account_secret_key`, `require_bucket_padding`, `min/max_argon2_memory_kib`).
2. `argon_out[32] = Argon2id(password_utf8, salt[32], memory_kib, time_cost, parallelism, out_len = 32, version = 0x13)`.
3. Construct IKM:
   - If `FLAG_HAS_SECRET_KEY`: `ikm = argon_out[32] || ask[32]` (64 bytes). Caller MUST provide `ask[32]`.
   - Else: `ikm = argon_out[32]` (32 bytes). Caller MUST NOT pass an `ask`.
4. Let `aad_hash = SHA-256(caller_aad)` and `nonce_len = 12` (`0x0401`) or `24` (`0x0402`):
   ```text
   okm        = HKDF-SHA-512(
                    ikm  = ikm,
                    salt = SHA-256(header_bytes),
                    info = "MS-PQV-v1|mqp1-portable|kdf|" || header_bytes || aad_hash,
                    L    = 64 + nonce_len
                )
   enc_key    = okm[0..32]
   commit_key = okm[32..64]
   nonce      = okm[64..64 + nonce_len]
   ```
5. Encrypt/Decrypt with AEAD (`aad = header_bytes || caller_aad`) and Key Commitment:
   ```text
   commitment = HMAC-SHA-256(
                    key = commit_key,
                    msg = "MS-PQV-v1|mqp1|commit|" || header_bytes || aad_hash || u32_be(ct_len) || ct_and_tag
                )
   ```
6. On `open`: verify `commitment` in constant time **before** AEAD decrypt; verify `bucket_unpad` strictly **after** AEAD decrypt if `FLAG_BUCKET_PADDED`; collapse ALL auth/format/unpad failures into uniform `DecryptionFailed`; zeroize `argon_out`, `ikm`, `okm`, `enc_key`, `commit_key`.

### 8.4 Mode B: `MQP1-DeviceLocal` (`0x0403` AES-256-GCM | `0x0404` XChaCha20-Poly1305)

```text
┌─────────────────────────────────── header_bytes (57 B) ─────────────────────────────┐
│ magic[4]       = "MQP1"                                                             │
│ version[1]     = 0x01                                                               │
│ suite_id[2]    = 0x0403 (AES-256-GCM) | 0x0404 (XChaCha20-Poly1305)                 │
│ flags[2]       = bitmask (0x0001, 0x0004)                                           │
│ device_id[16]  = 16-byte device UUID                                                │
│ salt[32]       = fresh 256-bit CSPRNG salt                                          │
└─────────────────────────────────────────────────────────────────────────────────────┘
  ct_len[4] || ct_and_tag[ct_len] || commitment[32]
```

- **Fixed Overhead:** **109 bytes**.
- **IKM:** `device_pepper[32] || unlock_secret[32]` if `FLAG_HAS_UNLOCK_SECRET`, else `device_pepper[32]`.
- **HKDF Info:** `"MS-PQV-v1|mqp1-local|kdf|" || header_bytes || aad_hash` (`L = 64 + nonce_len`).
- **Commitment & AEAD:** Identical to Section 8.3 (`"MS-PQV-v1|mqp1|commit|"`).

### 8.5 Mode C: `MQP1-Recovery` (`0x0405` AES-256-GCM | `0x0406` XChaCha20-Poly1305)

```text
┌─────────────────────────────────── header_bytes (49 B) ─────────────────────────────┐
│ magic[4]       = "MQP1"                                                             │
│ version[1]     = 0x01                                                               │
│ suite_id[2]    = 0x0405 (AES-256-GCM) | 0x0406 (XChaCha20-Poly1305)                 │
│ flags[2]       = bitmask (0x0001)                                                   │
│ recovery_id[8] = non-secret 8-byte Recovery Kit identifier                          │
│ salt[32]       = fresh 256-bit CSPRNG salt                                          │
└─────────────────────────────────────────────────────────────────────────────────────┘
  ct_len[4] || ct_and_tag[ct_len] || commitment[32]
```

- **Fixed Overhead:** **101 bytes**.
- **IKM:** `recovery_secret[32]` (full 256-bit CSPRNG entropy; no Argon2id).
- **HKDF Info:** `"MS-PQV-v1|mqp1-recovery|kdf|" || header_bytes || aad_hash` (`L = 64 + nonce_len`).
- **Commitment & AEAD:** Identical to Section 8.3 (`"MS-PQV-v1|mqp1|commit|"`).

### 8.6 Printable Checksummed Secret Encodings (`ASK` & `Recovery Kit`)

To prevent silent transcription mistakes on printed/QR sheets and make secret types visually unmistakable:

```text
Account Secret Key (ASK):
  payload[36] = ask[32] || SHA-256("MS-PQV-v1|ask-checksum|" || ask[32])[0..4]
  text        = "MSPQV-AK1-" + group4(BASE32_RFC4648_UPPER_NOPAD(payload[36]))

Recovery Kit Secret:
  payload[36] = recovery_secret[32] || SHA-256("MS-PQV-v1|recovery-checksum|" || recovery_secret[32])[0..4]
  text        = "MSPQV-RK1-" + group4(BASE32_RFC4648_UPPER_NOPAD(payload[36]))
```

- `BASE32_RFC4648_UPPER_NOPAD` of 36 bytes produces exactly 58 characters, formatted in 4-character hyphenated groups (`14 × 4 + 2`).
- Parsers MUST strip ASCII whitespace and hyphens after prefix check, normalize ASCII uppercase, decode strictly (rejecting non-Base32 chars or wrong length), and verify the 4-byte checksum in constant time **before** returning the 32-byte secret.

### 8.7 Canonical `VaultRootBundle` & Deterministic Vault Key Hierarchy

When `MQP1` wraps a vault root, the canonical plaintext payload (53 bytes; wrapped with `FLAG_BUCKET_PADDED` into a `256 B` frame in Mulverse Safe) is:

```text
VaultRootBundle (53 bytes):
  bundle_version[1] = 0x01
  vault_id[16]      = random 128-bit public vault UUID
  key_version[4]    = u32_be (>= 1; incremented on vault root rotation)
  vault_root_key[32]= 256-bit CSPRNG root key
```

All vault operational subkeys are derived deterministically via `HKDF-SHA-512` (never hashing `vault_root_key` directly into a public identifier):

```text
vault_item_key[32]       = HKDF-SHA-512(vrk, salt=vault_id, info="MS-PQV-v1|vault|item-key|"     || u32_be(key_version), L=32)
vault_item_key_id[8]     = SHA-256("MS-PQV-v1|sym-kid|" || vault_id || u32_be(key_version))[0..8]
vault_stream_key[32]     = HKDF-SHA-512(vrk, salt=vault_id, info="MS-PQV-v1|vault|stream-key|"   || u32_be(key_version), L=32)
vault_identity_seeds[64] = HKDF-SHA-512(vrk, salt=vault_id, info="MS-PQV-v1|vault|identity-sig|" || u16_be(sig_suite) || u32_be(key_version), L=64)
                           -> canonical MQS1 (ed25519_seed = [0..32], mldsa_seed = [32..64]) & public MQV1
user_kem_secret[32|96]   = HKDF-SHA-512(vrk, salt=vault_id, info="MS-PQV-v1|vault|user-kem|"     || u8(kem_family) || u32_be(key_version), L=32|96)
                           -> canonical MQD1 & public MQK1
```

This deterministic derivation guarantees that **New-Device Bootstrap** and **Recovery Kit** immediately reconstruct the exact trusted `MQV1` key needed to verify the server's `SignedVaultHead` without trusting any server-supplied public key.

---

## 9. `MQC1` — True Constant-Memory Streaming Files (`~64 KiB` Working Memory)

`MQC1` encrypts arbitrarily large files (backups, PCAPs, vault attachments `> 65,532 B`) in **true constant working memory (`O(1)`, `~64 KiB`)**. Implementations MUST NEVER buffer the entire plaintext or the entire ciphertext in RAM.

### 9.1 Stream Parameters & Working Memory Invariant
- **`chunk_size: u32`:** Default **`65,536` bytes (`64 KiB`)**. Strict normative range: **`16,384 ..= 262,144` bytes (`16 KiB ..= 256 KiB`)** checked **before** allocating the reusable chunk buffer.
- **Automatic `MQN1 -> MQC1` Handoff:** Any vault item or attachment whose plaintext length exceeds `MAX_BUCKET_PLAINTEXT` (`65,532 B`) MUST be encrypted with `MQC1` (`MQC1-Sym` for vault attachments, `MQC1-KEM` for public-key exports/PCAP transfers).
- **Chunk Count Bounds:** Every valid `MQC1` stream has at least **1 chunk** (`index = 0`; an empty 0-byte file emits 1 `FINAL` chunk with 0 plaintext bytes and a 16-byte AEAD tag). Maximum chunk index is `0xFFFF_FFFE` (`2^32 - 1` chunks, i.e. `~256 TiB` at `64 KiB` chunks).
- **Strict Chunk Framing Rule:**
  - Every `INTERMEDIATE` (`final_flag == 0x00`) chunk MUST have plaintext length **strictly equal** to `chunk_size` (`ct_len == chunk_size + 16`).
  - The `FINAL` (`final_flag == 0x01`) chunk MUST have plaintext length in `0 ..= chunk_size` (`16 <= ct_len <= chunk_size + 16`).
  - Streaming writers maintain a single `chunk_size` working buffer plus 1-byte lookahead (or hold the current full buffer until the next byte or EOF arrives) so true single-pass streaming works with `~64 KiB` RAM and zero unknown-length ambiguity.

### 9.2 `MQC1` Stream Header & Header Commitment

```text
┌──────────────────────────── stream_header_bytes ────────────────────────────────────┐
│ magic[4]       = "MQC1"                                                             │
│ version[1]     = 0x01                                                               │
│ suite_id[2]    = 0x0501..0x0504 (MQC1-KEM) | 0x0505..0x0506 (MQC1-Sym)              │
│ flags[2]       = 0x0000 (all bits reserved in v1.0; MUST be 0)                      │
│ stream_id[16]  = fresh 128-bit CSPRNG random stream ID                              │
│ chunk_size[4]  = u32_be (16_384 ..= 262_144)                                        │
│ aad_hash[32]   = SHA-256(caller_aad)                                                │
│                                                                                     │
│ [If suite_id in 0x0501..0x0504 (MQC1-KEM):]                                         │
│   rid[8]       = recipient_id(mqk1_blob)                                            │
│   ct_x[32]     = X25519 ephemeral public key                                        │
│   ct_m_len[2]  = u16_be (1088 for X-Wing | 1568 for Composite-Max)                  │
│   ct_m[ct_m_len]                                                                    │
│                                                                                     │
│ [If suite_id in 0x0505..0x0506 (MQC1-Sym):]                                         │
│   key_id[8]    = 8-byte non-secret key identifier                                   │
│   stream_salt[32] = fresh 256-bit CSPRNG stream salt                                │
└─────────────────────────────────────────────────────────────────────────────────────┘
  header_commitment[32] = HMAC-SHA-256(header_commit_k, "MS-PQV-v1|mqc1|hdr-commit|" || stream_header_bytes)
```

- **Header Block Size (including `header_commitment[32]`):**
  - `MQC1-KEM` (X-Wing `0x0501`/`0x0502`): `1,191 + 32 = 1,223 B`
  - `MQC1-KEM` (Composite-Max `0x0503`/`0x0504`): `1,671 + 32 = 1,703 B`
  - `MQC1-Sym` (`0x0505`/`0x0506`): `101 + 32 = 133 B`

### 9.3 Stream Master Schedule & Per-Chunk Derivation (`HKDF-SHA-512`)

```text
header_hash     = SHA-256(stream_header_bytes)                       # 32 bytes
master_okm[128] = HKDF-SHA-512(
                      ikm  = ss (MQC1-KEM) or sym_key[32] (MQC1-Sym),
                      salt = header_hash,
                      info = "MS-PQV-v1|mqc1|master|" || stream_header_bytes,
                      L    = 128
                  )
file_key[32]        = master_okm[0..32]
header_commit_k[32] = master_okm[32..64]
chunk_commit_k[32]  = master_okm[64..96]
chain_commit_k[32]  = master_okm[96..128]

chain_state_init[32] = SHA-256("MS-PQV-v1|mqc1|chain-init|" || header_hash || stream_id[16])
```

For every chunk `index: u64` (`0, 1, 2, ...`) with `final_flag ∈ {0x00, 0x01}`:

```text
chunk_okm    = HKDF-SHA-512(
                   ikm  = file_key,
                   salt = header_hash,
                   info = "MS-PQV-v1|mqc1|chunk|" || stream_id[16] || u64_be(index) || final_flag,
                   L    = 32 + nonce_len
               )
chunk_key    = chunk_okm[0..32]
chunk_nonce  = chunk_okm[32..32 + nonce_len]        # 12 B (AES-256-GCM) | 24 B (XChaCha20-Poly1305)

chunk_aad    = "MS-PQV-v1|mqc1|aad|" || header_hash[32] || stream_id[16] || u64_be(index) || final_flag
ct_and_tag   = AEAD.Encrypt(chunk_key, chunk_nonce, chunk_plaintext, aad = chunk_aad)

chunk_commit = HMAC-SHA-256(
                   key = chunk_commit_k,
                   msg = "MS-PQV-v1|mqc1|chunk-commit|"
                         || header_hash[32]
                         || stream_id[16]
                         || u64_be(index)
                         || final_flag
                         || u32_be(len(ct_and_tag))
                         || ct_and_tag
               )

chain_state  = HMAC-SHA-256(
                   key = chain_commit_k,
                   msg = chain_state || u64_be(index) || final_flag || chunk_commit[32]
               )
```

### 9.4 Chunk Wire Record Layout & Stream Termination

```text
Chunk Record (repeated for index = 0, 1, ..., N):
  final_flag[1]    = 0x00 (INTERMEDIATE) | 0x01 (FINAL)
  ct_len[4]        = u32_be(len(ct_and_tag))
  ct_and_tag[ct_len]
  chunk_commit[32] = independent per-chunk HMAC-SHA-256 key commitment

Stream Trailer (MUST appear immediately after the single FINAL chunk record):
  final_chain_mac[32] = chain_state after chunk N
  <STRICT EOF — any additional trailing byte MUST fail with DecryptionFailed>
```

- **Per-Chunk Overhead:** `1 + 4 + 16 + 32 = 53 bytes` per `64 KiB` chunk (`~0.08%`), plus `32 bytes` for `final_chain_mac`.
- **Order of Verification per Chunk:**
  1. Read `final_flag` (reject if not `0x00` or `0x01`) and `ct_len` (reject if outside exact bounds for `final_flag`).
  2. Read `ct_and_tag[ct_len]` and `chunk_commit[32]` into the fixed working buffer.
  3. Verify `ct_eq(expected_chunk_commit, chunk_commit)` **before** AEAD decrypt.
  4. Verify & decrypt `AEAD.Decrypt(chunk_key, chunk_nonce, ct_and_tag, chunk_aad)`.
  5. Advance `chain_state` and zeroize `chunk_key`, `chunk_nonce`, `chunk_okm`.
  6. If `final_flag == 0x01`: read `final_chain_mac[32]`, verify `ct_eq(chain_state, final_chain_mac)`, and attempt 1-byte read to verify **strict EOF** (no trailing bytes).
  7. If EOF occurs before a `FINAL` chunk -> reject truncation with `DecryptionFailed`.

### 9.5 Mandatory Decryption Modes (Preventing Unauthenticated Release)

Because streaming encryption can otherwise release partial plaintext before a truncation at EOF is detected, `ms-pqv` MUST ONLY expose two safe decryption modes (never an unchecked raw streaming decryptor to a live non-transactional sink):

1. **Mode 1 — One-Pass with Transactional Sink (`open_stream_transactional`):**
   - Single pass over input stream in `~64 KiB` RAM.
   - Verifies `header_commitment` first, then decrypts chunk-by-chunk into an **uncommitted private temporary sink** (e.g., `0600` temp file in the destination directory).
   - Commits (`fsync` + atomic `rename` to target path) **IF AND ONLY IF** `final_flag == 0x01`, `final_chain_mac`, and strict EOF all succeed.
   - On ANY error (network drop, truncation, bit flip, trailing bytes, wrong key/AAD), immediately deletes/unlinks the temporary sink, zeroizes working buffers, and returns uniform `DecryptionFailed`.
2. **Mode 2 — Two-Pass Verify-Before-Release (`open_stream_two_pass`):**
   - Required whenever the output sink is non-transactional (pipes, sockets, stdout, streaming parsers) or strict zero-release-before-full-verify is mandated. Requires a seekable or replayable ciphertext source.
   - **Pass 1 (Verify Only):** Streams through the entire ciphertext in `~64 KiB` RAM, verifying `header_commitment`, every `chunk_commit`, every `AEAD` tag (immediately zeroizing each decrypted chunk without emitting a single byte), `final_flag`, `final_chain_mac`, and strict EOF.
   - **Pass 2 (Release):** Only if Pass 1 succeeds completely, rewinds source to byte 0 and streams plaintext to output while **re-verifying** `header_commitment`, `chunk_commit`, `AEAD`, and `final_chain_mac` on Pass 2 (preventing TOCTOU ciphertext modification between passes).

---

## 10. Constant-Time `Shamir GF(256)` & Share Format (`MQH1`)

Used by standalone `ms-pqv` callers and by Mulverse Safe's **2-of-3 Digital Legacy** (where **zero** plaintext `MQH1` shares are ever stored on the server).

### 10.1 Constant-Time Finite Field `GF(2^8)` Arithmetic
- Irreducible polynomial: AES field polynomial $x^8 + x^4 + x^3 + x + 1$ (`0x11b`).
- **Lookup tables (`GF_EXP` / `GF_LOG`) and secret-dependent branches are STRICTLY FORBIDDEN** in production Rust code.
- **Branchless Multiplication `gf_mul(a: u8, b: u8) -> u8`:**
  ```text
  acc = 0u8
  for i in 0..8:
      bit_mask = 0u8.wrapping_sub((b >> i) & 1)       # 0xFF if bit set, else 0x00
      acc ^= a & bit_mask
      hi_mask  = 0u8.wrapping_sub((a >> 7) & 1)       # 0xFF if MSB set, else 0x00
      a = (a << 1) ^ (0x1Bu8 & hi_mask)
  return acc
  ```
- **Branchless Multiplicative Inverse `gf_inv(a: u8) -> u8`:**
  Computes $a^{254}$ via a fixed addition chain of `gf_mul` (returns `0` for `a == 0`; valid distinct non-zero evaluation points $x_i \neq x_j$ guarantee $x_i \oplus x_j \neq 0$):
  ```text
  a2   = gf_mul(a, a)        # a^2
  a3   = gf_mul(a2, a)       # a^3
  a6   = gf_mul(a3, a3)      # a^6
  a12  = gf_mul(a6, a6)      # a^12
  a15  = gf_mul(a12, a3)     # a^15
  a30  = gf_mul(a15, a15)    # a^30
  a60  = gf_mul(a30, a30)    # a^60
  a120 = gf_mul(a60, a60)    # a^120
  a240 = gf_mul(a120, a120)  # a^240
  a252 = gf_mul(a240, a12)   # a^252
  a254 = gf_mul(a252, a2)    # a^254 = a^(-1) in GF(2^8)*
  ```

### 10.2 Splitting, Reconstruction, and Wire Format (`MQH1`)

- **Parameters:** `2 <= threshold (k) <= total_shares (n) <= 255`, `16 <= secret_len <= 1024` (32 bytes for 256-bit keys).
- **Split:** For each byte position `j` of `secret`, sample `k - 1` random coefficients `c_1..c_{k-1}` from `OsRng` with `c_0 = secret[j]`; evaluate $P_j(x) = \sum_{d=0}^{k-1} c_d x^d$ via Horner's method for $x = 1, 2, \dots, n$. Immediately zeroize all coefficient arrays.
- **Canonical Share Record (`MQH1`):**
  ```text
  magic[4]        = "MQH1"
  version[1]      = 0x01
  threshold[1]    = k (2..=255)
  total_shares[1] = n (k..=255)
  share_index[1]  = x (1..=n; x == 0 forbidden)
  secret_len[2]   = u16_be (16..=1024)
  share_id[16]    = random 128-bit split identifier (identical across all n shares of a split)
  share_bytes[L]  = y[0..secret_len]
  ```
- **Combine:** Parse at least `k` shares; enforce exact same `threshold`, `total_shares`, `secret_len`, and `share_id`, and strictly distinct `share_index ∈ 1..=n`; reconstruct byte-by-byte via Lagrange interpolation at $x = 0$ using `gf_mul` and `gf_inv`.
- **Per-Share Hash Commitment (for `MQG1`-signed `LegacyPolicyManifest`):**
  ```text
  share_commitment[32] = SHA-256("MS-PQV-v1|shamir-share-commit|" || mqh1_blob)
  ```
- **Offline Printable Share Code (Paper/QR Recovery Share — Never Sent Plaintext to Server):**
  ```text
  payload = mqh1_blob || SHA-256("MS-PQV-v1|share-checksum|" || mqh1_blob)[0..4]
  text    = "MSPQV-SH1-" + group4(BASE32_RFC4648_UPPER_NOPAD(payload))
  ```

---

## 11. Reserved Capability: `MQR1`

- Magic `MQR1` (`4D 51 52 31`) and suite `0xFF01` are **Reserved Only** in `MS-PQV v1.0`.
- No custom interactive ratchet is specified or implemented.
- All parsers MUST immediately reject `MQR1` / `0xFF01` with `UnsupportedCapability`.
- Transport encryption MUST use **Hybrid TLS 1.3 (`X25519MLKEM768`)**; any future E2EE channel beyond TLS MUST adopt standard **MLS (RFC 9420)** or **Signal Protocol**.

---

## 12. Conformance & Cross-Language Test Vectors (`ms_pqv_v1_vectors.json`)

To guarantee 100% interoperability across Python (`ms_pqv`), Rust (`ms-pqv-core`), WASM (`@mulverse/ms-pqv`), and Mobile UniFFI (`@mulverse/ms-pqv-mobile`):
1. Official `X-Wing` KATs (`../vectors/xwing_v1.json`) MUST pass on every implementation.
2. Batch 3 will generate `../vectors/ms_pqv_v1_vectors.json` using the non-production `testkit` gate, containing deterministic **positive** and **negative** test cases covering:
   - `MQN1-KEM` (`0x0101..0x0104`, unpadded and `FLAG_BUCKET_PADDED`)
   - `MQN1-Sym` (`0x0201..0x0202`, unpadded and `FLAG_BUCKET_PADDED`)
   - `MQG1` (`0x0301`, `0x0302`, with all combinations of `FLAG_HAS_TIME_BOUNDS`, `FLAG_HAS_NONCE`, `FLAG_HAS_COUNTER`)
   - `MQP1-Portable` (`0x0401`, `0x0402`, with & without `ASK`, padded & unpadded), `MQP1-DeviceLocal` (`0x0403`, `0x0404`), `MQP1-Recovery` (`0x0405`, `0x0406`), printable `MSPQV-AK1` / `MSPQV-RK1`, and `VaultRootBundle` subkey derivation
   - `MQC1-KEM` (`0x0501..0x0504`) and `MQC1-Sym` (`0x0505..0x0506`) across 0-byte, exact-chunk, multi-chunk, One-Pass Transactional, and Two-Pass modes
   - Constant-Time `Shamir GF(256)` (`MQH1` split/combine across all 2-of-3 pairs, commitment, and printable `MSPQV-SH1`)
   - Negative attack vectors: flipped header/ciphertext/tag/commitment bits, mismatched `AAD`, non-minimal/non-zero bucket padding, trailing bytes, unknown suites/flags, `MQR1` rejection, downgrade policy rejection, weak Ed25519 keys, single-component signature forgery, expired/not-yet-valid timestamps, mismatched `domain_purpose`, Argon2id sub-OWASP/DoS parameters, password `> 1024 B`, `MQC1` truncation/reordering/duplication/cross-stream splicing/oversized chunk, and Shamir duplicate/zero-index/insufficient shares.
