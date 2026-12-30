# MS-PQV v1 Rust Workspace (`ms-pqv-core` & `ms-pqv`)

Pure-Rust, zero-unsafe (`#![forbid(unsafe_code)]`) implementation of the
**`MS-PQV v1`** (*Mulverse Safe Post-Quantum Vault Protocol*).

## Crates

- **`crates/ms-pqv-core`**: Core protocol implementation (`MQN1`, `MQG1`, `MQP1`,
  `MQC1`, `MQH1`, `MQR1` rejection, `LocalPolicy`). Compiles cleanly on native
  targets (`x86_64`, `aarch64`) AND `wasm32-unknown-unknown`.
- **`crates/ms-pqv`**: Ergonomic high-level facade with CSPRNG secret/ID helpers
  and atomic transactional streaming (`open_stream_transactional`).
- **`fuzz/`**: Independent `cargo-fuzz` harness crate covering all 6 untrusted
  wire parsers (`fuzz_mqn1`, `fuzz_mqg1`, `fuzz_mqp1`, `fuzz_mqc1`, `fuzz_shamir`,
  `fuzz_bucket_unpad`).

## Security Properties Enforced in Code

- `#![forbid(unsafe_code)]` enforced at both crate and Cargo manifest level.
- Automatic secret wiping via `zeroize` / `ZeroizeOnDrop` / `Zeroizing` + `secrecy` re-exports.
- Constant-time comparisons (`subtle::ConstantTimeEq`) and branchless lookup-table-free
  `GF(256)` Shamir arithmetic (`subtle::ConditionallySelectable`).
- Uniform detail-free `Error::DecryptionFailed` across format, key-commitment, AEAD,
  and post-AEAD Canonical Bucket Padding errors (zero padding oracle surface).
- Non-short-circuiting mandatory hybrid signature verification (`Ed25519 verify_strict`
  + `ML-DSA-65/87` FIPS 204 with explicit domain context `b"MS-PQV-v1|mqg1"`).
- `testkit` feature is compile-blocked in release builds via `compile_error!`; production
  APIs never accept caller-controlled randomness.
- `MQR1` (`0xFF01`) is unconditionally rejected with `Error::UnsupportedCapability`.

## Running Tests, Checks, Benchmarks, and Fuzzing

```bash
# Unit, conformance (against xwing_v1.json & ms_pqv_v1_vectors.json), negative, and live Rust->Python/OpenSSL interop tests:
cargo test --manifest-path packages/ms-pqv/rust/Cargo.toml --workspace
cargo test --manifest-path packages/ms-pqv/rust/Cargo.toml --workspace --features ms-pqv-core/testkit

# Zero-warning Clippy lint check:
cargo clippy --manifest-path packages/ms-pqv/rust/Cargo.toml --workspace --all-targets -- -D warnings

# Cross-compile verification for WebAssembly:
cargo check --manifest-path packages/ms-pqv/rust/Cargo.toml -p ms-pqv-core --target wasm32-unknown-unknown
cargo check --manifest-path packages/ms-pqv/rust/Cargo.toml -p ms-pqv --target wasm32-unknown-unknown

# Criterion benchmarks (see BENCHMARKS.md for measured results):
cargo bench --manifest-path packages/ms-pqv/rust/Cargo.toml --bench ms_pqv_bench

# Continuous fuzzing (requires nightly toolchain + cargo-fuzz):
# cd packages/ms-pqv/rust/fuzz && cargo +nightly fuzz run fuzz_mqn1
```
