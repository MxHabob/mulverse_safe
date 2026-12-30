# MS-PQV v1 — Standalone Rust Workspace (Batch 4+)

This directory will host the standalone, `#![forbid(unsafe_code)]` Rust
implementation of **MS-PQV v1** with **zero dependencies on Mulverse Safe**.

## Planned Crate Layout (Batch 4 & Batch 5)

```text
crypto/rust/
├── Cargo.toml                 # Independent Cargo workspace
└── crates/
    ├── ms-pqv-core/           # Pure protocol core: wire, suites, policy, KDF, KEM, AEAD,
    │                          #   Bucket Padding, MQN1, MQG1, MQP1, MQC1, CT Shamir GF(256), testkit
    ├── ms-pqv/                # Ergonomic high-level Rust facade & transactional file sinks
    ├── ms-pqv-wasm/           # wasm-bindgen bridge -> npm package @mulverse/ms-pqv
    └── ms-pqv-uniffi/         # UniFFI Kotlin/Swift bridge -> @mulverse/ms-pqv-mobile
```

## Pre-Implementation Requirements (Batch 4 Spike)

Before writing production code here, a concrete compilation and KAT spike will
verify crate versions, exact APIs, hardware acceleration (`AES-NI` / `ARMv8 CE`),
and portable target builds across:

- `x86_64-unknown-linux-gnu` / macOS / Windows
- `wasm32-unknown-unknown`
- `aarch64-linux-android`
- `aarch64-apple-ios`

All Rust outputs must match `../vectors/xwing_v1.json` and
`../vectors/ms_pqv_v1_vectors.json` byte-for-byte.
