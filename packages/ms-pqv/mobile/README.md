# `@mulverse/ms-pqv-mobile` — Mobile UniFFI Bridge for MS-PQV v1

Provides native Android (Kotlin) and iOS (Swift) bindings generated via UniFFI
from `packages/ms-pqv/rust/crates/ms-pqv-ffi` (`libms_pqv_ffi.so` / `libms_pqv_ffi.a`),
keeping all cryptographic hot paths (`X-Wing`, `ML-DSA`, `Argon2id`, `MQC1`
64 KiB file streaming, and branchless `MQH1` Shamir) in native Rust with zero
per-block FFI crossings.

## Building & Generating Kotlin / Swift Bindings

```bash
# 1. Build the Rust cdylib (host or cross-compile for aarch64-linux-android / aarch64-apple-ios)
cargo build --manifest-path packages/ms-pqv/rust/Cargo.toml -p ms-pqv-ffi --release

# 2. Generate Kotlin & Swift UniFFI bindings using the embedded uniffi-bindgen CLI
cargo run --manifest-path packages/ms-pqv/rust/Cargo.toml \
  -p ms-pqv-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library packages/ms-pqv/rust/target/release/libms_pqv_ffi.so \
  --language kotlin --out-dir packages/ms-pqv/mobile/generated/kotlin

cargo run --manifest-path packages/ms-pqv/rust/Cargo.toml \
  -p ms-pqv-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library packages/ms-pqv/rust/target/release/libms_pqv_ffi.so \
  --language swift --out-dir packages/ms-pqv/mobile/generated/swift
```
