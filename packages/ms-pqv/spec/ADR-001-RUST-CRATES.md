# ADR-001: Rust Cryptographic Crates & Target Compatibility Spike (`MS-PQV v1`)

**Status:** Accepted (Verified via live `cargo check` on `x86_64-unknown-linux-gnu` and `wasm32-unknown-unknown`)  
**Toolchain Verified:** `rustc 1.100.1`, `cargo 1.100.1`, Rust Edition `2024`

## Decision

1. **Universal Pure-Rust Core (`ms-pqv-core`):**
   Use the unified 2026 RustCrypto ecosystem (`ml-kem 0.3.8`, `ml-dsa 0.1.3`,
   `x25519-dalek 3.0.0`, `ed25519-dalek 3.0.0`, `aes-gcm 0.11.1`,
   `chacha20poly1305 0.11.0`, `argon2 0.6.0`, `hkdf 0.13.0`, `hmac 0.13.0`,
   `sha2 0.11.3`, `sha3 0.12.0`, `subtle 2.6.1`, `zeroize 1.9.2`,
   `secrecy 0.10.3`, `getrandom 0.4.4`) with `#![forbid(unsafe_code)]` in
   `ms-pqv-core` and `ms-pqv`.
2. **Transport Layer (`Hybrid TLS 1.3 X25519MLKEM768`):**
   Use `rustls` + `aws-lc-rs 1.20.0` strictly on native targets (`safe-agent`,
   `safe-infra`, `safe-server` edge TLS) — NOT inside `ms-pqv-core`, because
   `aws-lc-rs` depends on C/CMake/Assembly and cannot compile to
   `wasm32-unknown-unknown`.

## Verified Rationale

- **Zero Version Duplication:** All 15 crates resolve cleanly onto a single
  generation of `crypto-common 0.2.2`, `digest 0.11.3`, `aead 0.6.1`,
  `getrandom 0.4.4`, `zeroize 1.9.2`, and `curve25519-dalek 5.1.1`.
- **Cross-Target Uniformity:** Verified live compilation on both
  `x86_64-unknown-linux-gnu` and `wasm32-unknown-unknown` (via
  `getrandom/wasm_js`), with hardware acceleration (`AES-NI` / `ARMv8 Crypto` /
  `AVX2` / `NEON`) automatically active on native CPUs and portable constant-time
  paths on WASM/mobile.
- **Independent Cross-Implementation Assurance:** `ms_pqv` (Python oracle)
  executes OpenSSL 3.6.5 + libsodium + argon2-cffi, while `ms-pqv-core` executes
  pure-Rust implementations; byte-for-byte conformance against
  `vectors/xwing_v1.json` and `vectors/ms_pqv_v1_vectors.json` validates two
  completely independent cryptographic stacks against each other.
- **Why not `libcrux-ml-kem 0.0.13` / `libcrux-ml-dsa 0.0.13` as primary yet:**
  Currently pre-0.1 (`0.0.13`) with separate trait/codec dependencies (`tls_codec`,
  `rand`). `ml-kem 0.3.8` and `ml-dsa 0.1.3` provide clean `no_std + alloc`,
  direct FIPS 203/204 seed/context APIs, native `zeroize`, and seamless WASM
  support. Re-evaluation remains trivial because KEM/Sig are isolated inside
  `kem.rs` and `signing.rs`.
