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

> **Honesty & Audit Status:** `MS-PQV v1` is currently under active
> specification and engineering development. It has **not** yet completed an
> independent third-party cryptographic audit and does **not** claim FIPS 140-3
> or CNSA 2.0 certification.

## Protocol Modules (Wire Formats)

| Magic | Module | Role | Status |
| :--- | :--- | :--- | :--- |
| `MQN1` | Envelopes (`KEM` & `Sym`) | Small objects: vault items (`<= 65,532 B`), recovery material, legacy share wraps | **Spec + Python Oracle + Rust Core (Batch 4)** |
| `MQG1` | Hybrid Signatures | Mandatory `Ed25519 + ML-DSA-65/87` for commands, rules, licenses, vault heads, legacy manifests | **Spec + Python Oracle + Rust Core (Batch 4)** |
| `MQP1` | Vault & Password Key Hierarchy | `vault_root_key`, `Argon2id` (OWASP floors), `Account Secret Key`, local `OS Pepper`, `Recovery Kit`, Bucket Padding | **Spec + Python Oracle + Rust Core (Batch 4)** |
| `MQC1` | True Streaming Chunked Files | Constant-memory (`~64 KiB`) encryption for large files/PCAPs/attachments (`> 65,532 B`), One-Pass Transactional + Two-Pass | **Spec + Python Oracle + Rust Core (Batch 4)** |
| `MQH1` | Constant-Time Shamir `GF(256)` | Branchless 2-of-3 secret sharing + share commitments (zero plaintext shares on server) | **Spec + Python Oracle + Rust Core (Batch 4)** |
| `MQR1` | Live Ratchet Channel | **Reserved Capability Only** — rejected in `v1.0`; transport uses Hybrid TLS 1.3 (`X25519MLKEM768`), future E2EE must use MLS or Signal | Reserved (Deferred) |

## Standalone Package Architecture

This directory has **zero dependencies on Mulverse Safe** so that the core
packages can be published or embedded in any project:

| Target | Package Name | Location |
| :--- | :--- | :--- |
| Protocol Specification & Threat Model | — | [`spec/`](./spec/) |
| Conformance & KAT Test Vectors | — | [`vectors/`](./vectors/) |
| Python Reference Oracle (`ms_pqv`) | `ms_pqv` | [`reference-py/`](./reference-py/) *(Batch 3 complete: full `MS-PQV v1` oracle + `ms_pqv_v1_vectors.json` + 56 test suites)* |
| Rust Core + High-Level Facade | `ms-pqv-core`, `ms-pqv` | [`rust/`](./rust/) *(Batch 4 complete: `#![forbid(unsafe_code)]`, 100% KAT + cross-language interop, `wasm32`, fuzz targets, [BENCHMARKS.md](./rust/BENCHMARKS.md))* |
| Web / Node / Bun / MV3 Extension (WASM) | `@mulverse/ms-pqv` | [`ts/`](./ts/) + [`wasm-pkg/`](./wasm-pkg/) *(Batch 5 complete: `ms-pqv-wasm`, 68 WASM conformance assertions in Bun)* |
| Mobile React Native / Expo (UniFFI) | `@mulverse/ms-pqv-mobile` | [`mobile/`](./mobile/) + [`rust/crates/ms-pqv-ffi/`](./rust/crates/ms-pqv-ffi/) *(Batch 5 complete: UniFFI 0.33 Kotlin & Swift bindings)* |

Application-specific integration for Mulverse Safe (vault state heads, OS
rollback anchors, 2-of-3 Digital Legacy repositories, `safe-agent` policies,
mobile rule bundles, and license runtime adapters) lives separately under
`apps/api-rust/crates/safe-crypto` and depends on `ms-pqv`.

## Directory Layout

```text
packages/ms-pqv/
├── package.json              # Workspace manifest for @mulverse/ms-pqv (zero @safe/* deps)
├── README.md
├── spec/
│   ├── THREAT_MODEL.md       # Threat model, trust tiers, and release acceptance criteria
│   ├── MS_PQV_V1_SPEC.md     # Complete byte-level canonical spec (Core + MQN1 + MQG1 + MQP1 + MQC1 + MQH1)
│   ├── ADR-001-RUST-CRATES.md# Verified Rust crate ecosystem & target compatibility spike
│   └── AUDIT_READINESS.md    # Independent external cryptographic audit readiness dossier
├── vectors/
│   ├── xwing_v1.json         # Official draft-connolly-cfrg-xwing-kem-11 Appendix C KATs
│   └── ms_pqv_v1_vectors.json# Cross-language deterministic positive & negative conformance vectors
├── reference-py/             # Python reference oracle (`ms_pqv`), pytest suite, and benchmarks
├── rust/                     # Standalone Rust workspace (`ms-pqv-core`, `ms-pqv`, `ms-pqv-wasm`, `ms-pqv-ffi`, `fuzz/`)
├── ts/                       # `@mulverse/ms-pqv` TypeScript SDK & Bun WASM conformance suite
├── wasm-pkg/                 # Compiled `wasm-bindgen` output (`ms_pqv_wasm_bg.wasm` + JS/TS glue)
└── mobile/                   # `@mulverse/ms-pqv-mobile` React Native/Expo bridge & UniFFI Kotlin/Swift bindings
```

## License

License selection (`MIT OR Apache-2.0` vs proprietary) is pending final confirmation before public package release.
