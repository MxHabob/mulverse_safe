# MS-PQV v1 — Independent External Cryptographic Audit Readiness Checklist

**Protocol:** `MS-PQV v1` (*Mulverse Safe Post-Quantum Vault Protocol*)  
**Standalone Packages:** `ms-pqv-core`, `ms-pqv`, `ms-pqv-wasm` (`@mulverse/ms-pqv`), `ms-pqv-ffi` (`@mulverse/ms-pqv-mobile`), `ms_pqv` (Python reference oracle)  
**Application Integration:** `apps/api-rust/crates/safe-crypto`, `safe-infra`, `safe-agent`, `safe-server`, `apps/mobile`

> **Strict Honesty Statement:**  
> This document prepares the codebase for an independent third-party cryptographic
> review. It is **NOT** an audit report, and **Mulverse Safe does NOT claim**
> independent audit completion, FIPS 140-3 validation, CNSA 2.0 compliance, or
> absolute / "unbreakable" security.

---

## 1. Exact Scope for Auditors

### In-Scope Cryptographic Core (Standalone, Zero Application Coupling)
1. **Protocol Specification & Threat Model:**
   - `packages/ms-pqv/spec/MS_PQV_V1_SPEC.md`
   - `packages/ms-pqv/spec/THREAT_MODEL.md`
   - `packages/ms-pqv/spec/ADR-001-RUST-CRATES.md`
2. **Pure-Rust Implementation (`#![forbid(unsafe_code)]`):**
   - `packages/ms-pqv/rust/crates/ms-pqv-core/src/{suites,error,kdf,aead,padding,kem,envelope,signing,password,streaming,shamir,testkit,lib}.rs`
   - `packages/ms-pqv/rust/crates/ms-pqv/src/lib.rs`
3. **Cross-Platform Bindings:**
   - WebAssembly: `packages/ms-pqv/rust/crates/ms-pqv-wasm/src/lib.rs` + `packages/ms-pqv/ts/index.ts`
   - Mobile UniFFI: `packages/ms-pqv/rust/crates/ms-pqv-ffi/src/lib.rs` + generated Kotlin/Swift bindings (`packages/ms-pqv/mobile/generated/`)
4. **Independent Reference Oracle & Golden Vectors:**
   - Python/OpenSSL 3.6.5 oracle: `packages/ms-pqv/reference-py/ms_pqv/`
   - Official X-Wing KATs: `packages/ms-pqv/vectors/xwing_v1.json`
   - Cross-language vectors (positive + 14 negative attack vectors): `packages/ms-pqv/vectors/ms_pqv_v1_vectors.json`

### In-Scope Mulverse Safe Integration
- `apps/api-rust/crates/safe-crypto/src/{aad,vault_head,legacy,signing_domains,admission,lib}.rs`
- `apps/api-rust/crates/safe-infra/src/repositories/{mobile_repo,legacy_repo,vault_repo}.rs`
- `apps/api-rust/crates/safe-infra/src/adapters/license_runtime.rs`
- `apps/api-rust/crates/safe-agent/src/{policy,main}.rs` and `apps/api-rust/crates/safe-server/src/{access,api/desktop_defense_routes,api/vault_routes}.rs`
- `apps/mobile/src/lib/vault/{legacy-crypto,vault-store}.ts`, `apps/mobile/src/hooks/queries/{use-digital-legacy,use-vault-shield}.ts`, `apps/mobile/modules/device-apps/android/src/main/java/com/mulverse/safe/deviceapps/AutofillVaultStore.kt`

### Explicitly Out of Scope / Deferred
- **`MQR1` (`0xFF01`)** Live Ratchet Channel: intentionally unimplemented and unconditionally rejected with `Error::UnsupportedCapability`. Transport relies on standard Hybrid TLS 1.3 (`X25519MLKEM768`); any future asynchronous E2EE messaging must adopt standard MLS (RFC 9420) or Signal, not a custom ratchet.
- **`Composite-Max` (`ML-KEM-1024 + X25519`)**: explicitly documented as an `MS-PQV v1` protocol composition following the IND-CCA-preserving combiner construction in NIST SP 800-227 §4.6.2, **not** a standalone published IETF/NIST standard.

---

## 2. Cryptographic Inventory & Pinned Crate Versions

| Primitive | Standard / Draft | Pure-Rust Crate (Pinned) | Independent Oracle (Python) |
| :--- | :--- | :--- | :--- |
| `ML-KEM-768` / `ML-KEM-1024` | NIST FIPS 203 | `ml-kem 0.3.8` | OpenSSL 3.6.5 (`cryptography 49.0.0`) |
| `X-Wing` (`ML-KEM-768 + X25519`) | `draft-connolly-cfrg-xwing-kem-11` | `ms-pqv-core::kem` (`ml-kem` + `x25519-dalek` + `sha3` + `shake`) | `ms_pqv.xwing` (verified against Appendix C KATs) |
| `X25519` | RFC 7748 | `x25519-dalek 3.0.0` (`.was_contributory()` enforced) | OpenSSL 3.6.5 |
| `Ed25519` | RFC 8032 | `ed25519-dalek 3.0.0` (`verify_strict` + `is_weak()` + `y < p`) | OpenSSL 3.6.5 + explicit 8-point & canonical `y/S` checks |
| `ML-DSA-65` / `ML-DSA-87` | NIST FIPS 204 (hedged randomized + context) | `ml-dsa 0.1.3` (`sign_randomized` + `verify_with_context`) | OpenSSL 3.6.5 |
| `HKDF-SHA-512` | RFC 5869 | `hkdf 0.13.0` + `sha2 0.11.3` | OpenSSL 3.6.5 |
| `HMAC-SHA-256` | RFC 2104 | `hmac 0.13.0` + `sha2 0.11.3` | OpenSSL 3.6.5 |
| `AES-256-GCM` | NIST SP 800-38D | `aes-gcm 0.11.1` (in-place `AeadInOut`) | OpenSSL 3.6.5 |
| `XChaCha20-Poly1305` | `draft-irtf-cfrg-xchacha` | `chacha20poly1305 0.11.0` (in-place `AeadInOut`) | `libsodium` (`pynacl`) |
| `Argon2id` | RFC 9106 (OWASP floors `19/32/64 MiB`) | `argon2 0.6.0` (strict pre-allocation bounds) | `argon2-cffi` |
| Constant-Time & Zeroization | — | `subtle 2.6.1`, `zeroize 1.9.2`, `secrecy 0.10.3` | `hmac.compare_digest` |

---

## 3. Security Verification & Readiness Matrix

| Control / Invariant | Status | Verified Artifact / Evidence |
| :--- | :--- | :--- |
| Zero `unsafe` in core, facade, WASM, and `safe-crypto` | **Verified** | `#![forbid(unsafe_code)]` in `ms-pqv-core`, `ms-pqv`, `ms-pqv-wasm`, `safe-crypto` |
| Official `X-Wing` draft-11 Appendix C KATs (3/3) | **Verified** | `cargo test --features ms-pqv-core/testkit` + Python `pytest` |
| Byte-for-byte cross-language conformance (Rust ↔ Python/OpenSSL ↔ WASM) | **Verified** | `conformance.rs` + `integration.rs` (live Rust → Python) + `ts/conformance.test.ts` (Bun WASM, 68 assertions) |
| All 14 negative/attack vectors exact error matching | **Verified** | Verified identically across Rust, Python, and WASM |
| Uniform decryption & padding error (zero oracle surface) | **Verified** | `bucket_unpad` runs strictly after Key Commitment + AEAD; constant-time zero scan |
| Non-short-circuit dual signature verify (`Ed25519 + ML-DSA`) | **Verified** | Both halves always execute (`!(ed_ok & ml_ok)`); single-half forgery tests pass |
| Release-build block on deterministic `testkit` | **Verified** | `cargo check --release -p ms-pqv-core --features testkit` fails via `compile_error!` |
| `MQC1` `O(1)` (`~64 KiB`) working memory & atomic `0600` sink | **Verified** | 16 MiB disk stream RSS check + TOCTOU Pass 1↔2 pinning + failed temp unlink test |
| Branchless lookup-table-free `MQH1` Shamir `GF(256)` | **Verified** | Exhaustive 255-element inverse test + `subtle::ConditionallySelectable` barriers |
| Zero plaintext Shamir shares on Mulverse Safe server | **Verified** | `single_digital` prohibited; `MQH1`/`MSPQV-SH1`/`MVL1` rejected in `LegacyRepository` |
| Dedicated `MQG1` signing key for mobile rules (no `JWT_SECRET`) | **Verified** | `MobileRepository` uses `load_or_create_mobile_rules_signer`; distinct `key_id` |
| Persistent rollback anchor for `safe-agent` policies | **Verified** | `PersistentVersionAnchor` atomic fsync + restart rollback test |
| Strict Ed25519 + hybrid `MQG1` license verification | **Verified** | `license_runtime.rs` uses `verify_strict` + `is_weak()` + `MS-PQV-v1-MQG1` |
| Server Argon2id DoS admission queueing (`HTTP 429`) | **Verified** | `safe_crypto::admission::Argon2AdmissionGate` unit test |
| Continuous `cargo-fuzz` corpus campaign (`>= 24h` per target) | **Pending CI** | 6 fuzz harnesses written under `packages/ms-pqv/rust/fuzz/`; requires `nightly + cargo-fuzz` in CI (2,500-case deterministic parser stress test passes today) |
| Constant-time assembly / `dudect` statistical timing audit | **Pending External Audit** | Algorithmic constant-time + `subtle` barriers implemented; formal timing validation on target ARM64/x86_64 silicon recommended prior to GA |
| End-to-end native Android/iOS Expo dev-client build linking `.so`/`.a` | **Pending Mobile CI** | UniFFI Kotlin & Swift bindings generated from `ms-pqv-ffi`; native NDK/Xcode cross-compilation & device tests to run in mobile CI |
| Independent 3rd-party cryptographic audit | **Not Yet Completed** | Ready for auditor onboarding once `cargo-fuzz` CI campaign runs |

---

## 4. Known Engineering Caveats for Auditors to Focus On

1. **WASM & JS Memory Zeroization:** WebAssembly linear memory (`Vec<u8>` returned into JS `Uint8Array`) and JS strings (`MSPQV-AK1`, `MSPQV-RK1`, `MSPQV-SH1`) cannot be reliably zeroized after crossing into the JS garbage collector. Native targets (Rust desktop/Tauri, Rust server/agent, and UniFFI mobile) keep keys inside `Zeroizing` / `ZeroizeOnDrop` memory.
2. **WASM Timing Side Channels:** Browser JS/WASM JIT engines do not guarantee microarchitectural constant-time execution across all CPUs; high-assurance key operations on mobile/desktop should always route through native Rust / UniFFI rather than JS fallbacks.
3. **`ml-kem 0.3.8` and `ml-dsa 0.1.3` Maturity:** Both are pre-1.0 pure-Rust RustCrypto crates implementing final NIST FIPS 203 and FIPS 204. Cross-checking against OpenSSL 3.6.5 in our conformance suite mitigates functional divergence, while upstream formal verification / audit status should be tracked before public GA.
4. **Legacy Migration Adapters:** `apps/mobile/src/lib/vault/legacy-crypto.ts` retains a strictly **read-only** `unwrapLegacyV0ForMigrationOnly` + `MVL1-` share parser so pre-existing heirs can recover old packages. Schedule removal after migration telemetry confirms zero remaining v0 plans.
5. **External License Issuer Migration:** `license_runtime.rs` now enforces `verify_strict` + `is_weak()` on legacy Ed25519 licenses and already accepts `MS-PQV-v1-MQG1` hybrid licenses; full post-quantum protection on licenses requires upgrading the external Mulverse Platform license issuer to emit `alg: "MS-PQV-v1-MQG1"` entitlements.

---

## 5. Exact Auditor Reproduction Commands

```bash
# 1. Python reference oracle (OpenSSL 3.6.5 + libsodium + argon2-cffi): 56 tests
bun run --cwd packages/ms-pqv test

# 2. Rust standalone core + facade + live Rust->Python/OpenSSL interop + 16 MiB O(1) stream
bun run --cwd packages/ms-pqv test:rust
bun run --cwd packages/ms-pqv lint:rust
bun run --cwd packages/ms-pqv check:wasm

# 3. Verify release build blocks `testkit` feature at compile time
cargo check --manifest-path packages/ms-pqv/rust/Cargo.toml --release -p ms-pqv-core --features testkit

# 4. WebAssembly build + Bun conformance suite (68 assertions including all 14 negative vectors)
bun run --cwd packages/ms-pqv build:wasm
bun run --cwd packages/ms-pqv test:wasm

# 5. Mulverse Safe Rust backend workspace (safe-crypto + safe-agent + safe-infra + safe-server)
cargo test --manifest-path apps/api-rust/Cargo.toml --workspace
```
