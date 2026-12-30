# MS-PQV v1 — Canonical Protocol & Wire Specification

**Protocol Name:** `MS-PQV v1` (*Mulverse Safe Post-Quantum Vault Protocol*)  
**Specification Version:** `1.0-draft` (Batch 1: Shared Core, `MQN1`, `MQG1`)  
**Packages:** `ms-pqv-core` / `ms-pqv` (Rust), `@mulverse/ms-pqv` (WASM/TS), `@mulverse/ms-pqv-mobile` (UniFFI), `ms_pqv` (Python Reference Oracle)  
**Companion Documents:** [`THREAT_MODEL.md`](./THREAT_MODEL.md)

> **Scope of Batch 1:** This document specifies the normative byte-level wire
> formats, cryptographic constructions, domain separation rules, key formats,
> and local downgrade policies for the **Shared Core**, **`MQN1` (`KEM` & `Sym`)**,
> **`MQG1` (Mandatory Hybrid Signatures)**, and **`MQR1` (Reserved Capability)**.
> Sections 8 (`MQP1`) and 9 (`MQC1`) are reserved for Batch 2.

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
| `Argon2id` | RFC 9106 (version `0x13`) | Calibrated to OWASP floors (`19 / 32 / 64 MiB`), detailed in Batch 2 (`MQP1`) |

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
| `MQP1` | `4D 51 50 31` | Password / Vault Key Hierarchy | Reserved for Batch 2 |
| `MQC1` | `4D 51 43 31` | Constant-Memory Streaming File | Reserved for Batch 2 |
| `MQR1` | `4D 51 52 31` | Interactive Ratchet Channel | **Reserved Capability Only (MUST reject with `UnsupportedCapability`)** |
| `MQK1` | `4D 51 4B 31` | Serialized Hybrid KEM Public Key | **Normative (Section 3.3)** |
| `MQD1` | `4D 51 44 31` | Serialized Hybrid KEM Secret Key | **Normative (Section 3.3)** |
| `MQV1` | `4D 51 56 31` | Serialized Hybrid Signature Public Key | **Normative (Section 6.1)** |
| `MQS1` | `4D 51 53 31` | Serialized Hybrid Signature Secret Key | **Normative (Section 6.1)** |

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

Every `open` and `verify` operation accepts a `LocalPolicy` (with safe defaults):

| Policy Field | Default Profile (`Standard`) | High-Assurance Profile (`Max`) | Mulverse Safe Vault Profile |
| :--- | :--- | :--- | :--- |
| `allowed_kem_suites` | `{0x0101, 0x0102, 0x0103, 0x0104}` | `{0x0103, 0x0104}` | `{0x0101, 0x0102, 0x0103, 0x0104}` |
| `allowed_sym_suites` | `{0x0201, 0x0202}` | `{0x0201, 0x0202}` | `{0x0201, 0x0202}` |
| `allowed_sig_suites` | `{0x0301, 0x0302}` | `{0x0302}` | `{0x0301, 0x0302}` |
| `require_bucket_padding` | `false` | `false` | **`true`** |
| `max_mqn1_unpadded_len` | `16 MiB` | `16 MiB` | N/A (padded cap `65,532 B`; `> 64 KiB` -> `MQC1`) |
| `allow_reserved_mqr1` | **`false` (non-overridable)** | **`false` (non-overridable)** | **`false` (non-overridable)** |

A peer or compromised server CANNOT downgrade a high-assurance verifier to a lower suite because `LocalPolicy` rejects any disallowed `suite_id` or missing required flag locally.

---

## 8. `MQP1` — Password & Vault Key Hierarchy *(Scheduled for Batch 2)*

Reserved magic: `MQP1` (`4D 51 50 31`), `version = 0x01`. Batch 2 will specify byte-for-byte:
- `vault_root_key` (256-bit) wrapped by `unlock_key` derived from `Argon2id` (OWASP floors `19 / 32 / 64 MiB`, max password `1024 B`, pre-allocation bounds checks) + `Account Secret Key (256-bit)` (optional via explicit flag in `ms-pqv`, mandatory in Mulverse Safe).
- Separate `MQP1-DeviceLocal` (`OS Pepper`) wrap and independent `Recovery Kit` wrap so device loss never causes permanent key loss.
- Full `HKDF-SHA-512` schedule and `HMAC-SHA-256` commitment.

---

## 9. `MQC1` — True Constant-Memory Streaming Files *(Scheduled for Batch 2)*

Reserved magic: `MQC1` (`4D 51 43 31`), `version = 0x01`. Batch 2 will specify byte-for-byte:
- True `~64 KiB` working-memory streaming (`chunk_size` default `64 KiB`, valid range `16 KiB ..= 256 KiB`), automatic handoff for items/attachments `> 65,532 B`.
- Per-chunk `HKDF-SHA-512` subkey/nonce derivation, `AAD_i = header_hash || stream_id || u64_be(index) || final_flag`, per-chunk `HMAC-SHA-256` commitment, plus 32-byte running chain commitment sealed in `FINAL`.
- Explicit **One-Pass with Transactional Sink** (atomic commit only after `FINAL` verifies) and **Two-Pass verify-before-release** modes.

---

## 10. Reserved Capability: `MQR1`

- Magic `MQR1` (`4D 51 52 31`) and suite `0xFF01` are **Reserved Only** in `MS-PQV v1.0`.
- No custom interactive ratchet is specified or implemented.
- All parsers MUST immediately reject `MQR1` / `0xFF01` with `UnsupportedCapability`.
- Transport encryption MUST use **Hybrid TLS 1.3 (`X25519MLKEM768`)**; any future E2EE channel beyond TLS MUST adopt standard **MLS (RFC 9420)** or **Signal Protocol**.

---

## 11. Conformance & Cross-Language Test Vectors (`ms_pqv_v1_vectors.json`)

To guarantee 100% interoperability across Python (`ms_pqv`), Rust (`ms-pqv-core`), WASM (`@mulverse/ms-pqv`), and Mobile UniFFI (`@mulverse/ms-pqv-mobile`):
1. Official `X-Wing` KATs (`../vectors/xwing_v1.json`) MUST pass on every implementation.
2. Batch 3 will generate `../vectors/ms_pqv_v1_vectors.json` using the non-production `testkit` gate, containing deterministic **positive** and **negative** test cases covering:
   - `MQN1-KEM` (`0x0101..0x0104`, unpadded and `FLAG_BUCKET_PADDED`)
   - `MQN1-Sym` (`0x0201..0x0202`, unpadded and `FLAG_BUCKET_PADDED`)
   - `MQG1` (`0x0301`, `0x0302`, with all combinations of `FLAG_HAS_TIME_BOUNDS`, `FLAG_HAS_NONCE`, `FLAG_HAS_COUNTER`)
   - `MQP1`, `MQC1`, and Constant-Time `Shamir GF(256)` (added in Batch 3 after Batch 2 spec)
   - Negative attack vectors: flipped header/ciphertext/tag/commitment bits, mismatched `AAD`, non-minimal/non-zero bucket padding, trailing bytes, unknown suites/flags, `MQR1` rejection, downgrade policy rejection, weak Ed25519 keys, single-component signature forgery (Ed25519-only or ML-DSA-only valid), expired/not-yet-valid timestamps, and mismatched `domain_purpose`.
