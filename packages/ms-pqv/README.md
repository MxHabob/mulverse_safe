# MS-PQV v1 — Mulverse Safe Post-Quantum Vault Protocol

`MS-PQV v1` (*Mulverse Safe Post-Quantum Vault Protocol*) is a standalone,
product-agnostic hybrid post-quantum cryptographic protocol suite and wire
specification designed for **Mulverse Safe** and reusable across any other
Mulverse or third-party project.

It is **not** a new cryptographic primitive. Like Apple PQ3, Google Tink, and
1Password 2SKD, `MS-PQV v1` is a rigorous protocol composition built strictly
from standardized, widely analyzed primitives:

- **Hybrid KEM (default):** `X-Wing` (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem-11`)
- **Hybrid KEM (high-assurance):** `Composite-Max` (`ML-KEM-1024 + X25519`, IND-CCA combiner per NIST SP 800-227 §4.6.2 — protocol composition, not a standalone published standard)
- **KDF:** `HKDF-SHA-512` (RFC 5869) with explicit domain separation (`MS-PQV-v1|...`) and full header binding
- **AEAD:** `AES-256-GCM` (SP 800-38D) and `XChaCha20-Poly1305` (192-bit nonce)
- **Key Commitment:** `HMAC-SHA-256` under a dedicated commitment key
- **Mandatory Hybrid Signatures:** `Ed25519 (RFC 8032, verify_strict) + ML-DSA-65 / ML-DSA-87 (FIPS 204)`
- **Password KDF:** `Argon2id` (RFC 9106) at OWASP floors (`19 / 32 / 64 MiB`) + `Account Secret Key (256-bit)` + independent `Recovery Kit`

> **Honesty & Audit Status:** `MS-PQV v1` has full byte-level cross-language
> conformance (Rust, WASM/TypeScript, Python Reference Oracle, Android NDK
> UniFFI) and fuzzing targets, but has **not** yet completed an independent
> third-party cryptographic audit and does **not** claim FIPS 140-3 or CNSA 2.0
> certification.

## Quick Start (Plug-and-Play in Any Project)

### 1. Rust (`ms-pqv` / `ms-pqv-core`)
```toml
[dependencies]
ms-pqv = { version = "0.1.0", path = "packages/ms-pqv/rust/crates/ms-pqv" }
```
- `#![forbid(unsafe_code)]`, `zeroize`, `secrecy`, `subtle`, true `O(1)` (~64 KiB) `MQC1` streaming (`open_stream_transactional` and `open_stream_two_pass`).

### 2. Web / Node.js / Bun / MV3 Extension (`@mulverse/ms-pqv`)
```bash
npm install ./packages/ms-pqv
# or inside a monorepo: "@mulverse/ms-pqv": "workspace:*"
```
```ts
import { initMsPqv, KemFamily, kemGenerate, sealKem, openKem, Suites } from "@mulverse/ms-pqv";

await initMsPqv();
const kp = kemGenerate(KemFamily.XWing);
const env = sealKem(kp.publicBlob, new TextEncoder().encode("secret"), {
  aad: new Uint8Array(),
  suiteId: Suites.MQN1_XWING_AES256GCM,
});
const plain = openKem(kp.secretBlob, env);
```
> **WASM Security Note:** Browser/JS/WASM linear memory cannot guarantee OS-level
> zeroization against garbage-collected copies, and `sealStreamSym` / `openStreamSym`
> in the WASM wrapper currently buffers the blob in memory; use native Rust or
> `@mulverse/ms-pqv-mobile` for multi-GB `MQC1` file streaming.

### 3. Mobile React Native / Expo (`@mulverse/ms-pqv-mobile`)
```bash
# In your Expo app's package.json:
# "@mulverse/ms-pqv-mobile": "workspace:*"
npx expo prebuild
```
- Includes `expo-module.config.json`, Android Kotlin module (`MsPqvNativeModule.kt`) + compiled `arm64-v8a` & `x86_64` `libms_pqv_ffi.so`, iOS Swift module (`MsPqvNativeModule.swift`) + `MulverseMsPqvMobile.podspec`, and [`mobile/scripts/build-mobile-libs.sh`](./mobile/scripts/build-mobile-libs.sh).

### 4. Python Reference Oracle (`ms_pqv` — Testing / Interop ONLY)
```bash
pip install ./packages/ms-pqv/reference-py
```
> **Non-Production Notice:** `ms_pqv` is a **Reference Oracle and conformance
> test-vector generator ONLY**. Python does not guarantee constant-time execution
> or secret zeroization; production secret management MUST use Rust / WASM / UniFFI.

## Protocol Modules (Wire Formats)

| Magic | Module | Role | Status |
| :--- | :--- | :--- | :--- |
| `MQN1` | Envelopes (`KEM` & `Sym`) | Small objects: vault items (`<= 65,532 B`), recovery material, legacy share wraps | **Complete & Cross-Language Verified** |
| `MQG1` | Hybrid Signatures | Mandatory `Ed25519 + ML-DSA-65/87` for commands, rules, licenses, vault heads, legacy manifests | **Complete & Cross-Language Verified** |
| `MQP1` | Vault & Password Key Hierarchy | `vault_root_key`, `Argon2id` (OWASP floors), `Account Secret Key`, local `OS Pepper`, `Recovery Kit`, Bucket Padding | **Complete & Cross-Language Verified** |
| `MQC1` | True Streaming Chunked Files | Constant-memory (`~64 KiB`) encryption for large files/PCAPs/attachments (`> 65,532 B`), One-Pass Transactional + Two-Pass | **Complete & Cross-Language Verified** |
| `MQH1` | Constant-Time Shamir `GF(256)` | Branchless 2-of-3 secret sharing + share commitments (zero plaintext shares on server) | **Complete & Cross-Language Verified** |
| `MQR1` | Live Ratchet Channel | **Reserved Capability Only** — rejected in `v1.0`; transport uses Hybrid TLS 1.3 (`X25519MLKEM768`), future E2EE must use MLS or Signal | Reserved (Deferred) |

## License

Proprietary software licensed under the **Mulverse Proprietary Software License Agreement**. See [`LICENSE`](./LICENSE).
