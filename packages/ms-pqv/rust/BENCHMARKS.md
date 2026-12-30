# MS-PQV v1 Rust Core Benchmarks (`ms-pqv-core`)

All numbers below are **genuinely measured** via `criterion 0.8.2` against the
optimized release build of `ms-pqv-core` (`#![forbid(unsafe_code)]`, `opt-level = 3`,
`lto = "thin"`, `codegen-units = 1`). No figures are estimated or extrapolated.

## Test Environment

| Property | Value |
| :--- | :--- |
| OS / Kernel | `Linux 7.1.5+kali-amd64 x86_64` |
| CPU | `Intel(R) Core(TM) i7-7500U CPU @ 2.70GHz` (4 logical CPUs, `AES-NI`, `PCLMULQDQ`, `AVX2`) |
| Rust Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1` (Edition `2024`) |
| Crypto Stack | Pure-Rust RustCrypto 2026 (`ml-kem 0.3.8`, `ml-dsa 0.1.3`, `aes-gcm 0.11.1`, `chacha20poly1305 0.11.0`, `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0`, `argon2 0.6.0`, `hkdf 0.13.0`, `hmac 0.13.0`) |

## Exact Reproduction Command

```bash
cargo bench \
  --manifest-path packages/ms-pqv/rust/Cargo.toml \
  --bench ms_pqv_bench -- \
  --warm-up-time 1 --measurement-time 3
```

## Measured Results (Median with 95% Confidence Interval)

### 1. Authenticated Envelopes (`MQN1-Sym` & `MQN1-KEM`, 256 B Bucket-Padded)

| Benchmark | 95% CI Low | Median | 95% CI High | Approx. Rate (1 Core) |
| :--- | ---: | ---: | ---: | ---: |
| `MQN1_Sym/seal_256B_padded/AES256GCM` | `9.35 µs` | **`9.39 µs`** | `9.43 µs` | `~106,500 ops/s` |
| `MQN1_Sym/open_256B_padded/AES256GCM` | `9.47 µs` | **`9.51 µs`** | `9.55 µs` | `~105,100 ops/s` |
| `MQN1_Sym/seal_256B_padded/XChaCha20` | `10.76 µs` | **`10.80 µs`** | `10.84 µs` | `~92,600 ops/s` |
| `MQN1_Sym/open_256B_padded/XChaCha20` | `10.83 µs` | **`10.89 µs`** | `10.95 µs` | `~91,900 ops/s` |
| `MQN1_KEM/keygen/XWing_AES256GCM` | `45.60 µs` | **`46.60 µs`** | `47.78 µs` | `~21,500 ops/s` |
| `MQN1_KEM/seal_256B_padded/XWing_AES256GCM` | `128.56 µs` | **`129.66 µs`** | `130.84 µs` | `~7,710 ops/s` |
| `MQN1_KEM/open_256B_padded/XWing_AES256GCM` | `139.21 µs` | **`143.32 µs`** | `148.26 µs` | `~6,980 ops/s` |
| `MQN1_KEM/keygen/XWing_XChaCha20` | `43.87 µs` | **`44.10 µs`** | `44.34 µs` | `~22,680 ops/s` |
| `MQN1_KEM/seal_256B_padded/XWing_XChaCha20` | `127.04 µs` | **`127.96 µs`** | `128.90 µs` | `~7,810 ops/s` |
| `MQN1_KEM/open_256B_padded/XWing_XChaCha20` | `132.54 µs` | **`133.31 µs`** | `134.10 µs` | `~7,500 ops/s` |
| `MQN1_KEM/keygen/CompositeMax_AES256GCM` | `53.96 µs` | **`54.56 µs`** | `55.15 µs` | `~18,330 ops/s` |
| `MQN1_KEM/seal_256B_padded/CompositeMax_AES256GCM` | `149.67 µs` | **`150.34 µs`** | `151.04 µs` | `~6,650 ops/s` |
| `MQN1_KEM/open_256B_padded/CompositeMax_AES256GCM` | `135.95 µs` | **`136.84 µs`** | `137.81 µs` | `~7,310 ops/s` |

### 2. Mandatory Hybrid Signatures (`MQG1`, 1 KiB Payload)

| Benchmark | 95% CI Low | Median | 95% CI High | Approx. Rate (1 Core) |
| :--- | ---: | ---: | ---: | ---: |
| `MQG1_HybridSig/sign_1KiB/Ed25519_MLDSA65` | `665.42 µs` | **`680.53 µs`** | `696.98 µs` | `~1,470 ops/s` |
| `MQG1_HybridSig/verify_1KiB/Ed25519_MLDSA65` | `239.26 µs` | **`240.21 µs`** | `241.16 µs` | `~4,160 ops/s` |
| `MQG1_HybridSig/sign_1KiB/Ed25519_MLDSA87` | `708.35 µs` | **`723.72 µs`** | `739.99 µs` | `~1,380 ops/s` |
| `MQG1_HybridSig/verify_1KiB/Ed25519_MLDSA87` | `358.08 µs` | **`359.42 µs`** | `360.71 µs` | `~2,780 ops/s` |

### 3. True Constant-Memory Streaming (`MQC1`, 4 MiB Payload @ 64 KiB Chunks, `O(1)` 64 KiB RAM)

Includes per-chunk `HKDF-SHA-512` key/nonce derivation + in-place AEAD + per-chunk `HMAC-SHA-256` commitment + running `final_chain_mac`.

| Benchmark | 95% CI Low | Median | 95% CI High | Measured Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `MQC1_Stream_4MiB/seal/Sym_AES256GCM_64KiB` | `22.26 ms` | **`22.34 ms`** | `22.43 ms` | **`179.04 MiB/s`** |
| `MQC1_Stream_4MiB/open_two_pass/Sym_AES256GCM_64KiB` | `45.20 ms` | **`46.30 ms`** | `47.93 ms` | **`86.39 MiB/s`** *(2 full passes)* |
| `MQC1_Stream_4MiB/seal/Sym_XChaCha20_64KiB` | `24.05 ms` | **`24.26 ms`** | `24.56 ms` | **`164.88 MiB/s`** |
| `MQC1_Stream_4MiB/open_two_pass/Sym_XChaCha20_64KiB` | `47.72 ms` | **`47.89 ms`** | `48.05 ms` | **`83.53 MiB/s`** *(2 full passes)* |

> Note: Mode 1 (`open_stream_transactional`) executes a single pass over the ciphertext (plus disk write + `fsync`), roughly matching `seal` crypto CPU throughput (`~179 MiB/s` on AES-256-GCM) when not I/O-bound.

### 4. Constant-Time Shamir `GF(256)` (`MQH1`, 2-of-3, 32 B Secret)

| Benchmark | 95% CI Low | Median | 95% CI High | Approx. Rate (1 Core) |
| :--- | ---: | ---: | ---: | ---: |
| `MQH1_Shamir_2of3/split_32B` | `6.17 µs` | **`6.26 µs`** | `6.35 µs` | `~159,800 ops/s` |
| `MQH1_Shamir_2of3/combine_2of3_32B` | `2.51 µs` | **`2.56 µs`** | `2.61 µs` | `~391,300 ops/s` |

### 5. Password & Vault Wrapping (`MQP1-Portable`, OWASP `Argon2id` + 256-bit `ASK` + Bucket Padding)

| Profile | Parameters | 95% CI Low | Median | 95% CI High |
| :--- | :--- | ---: | ---: | ---: |
| `PROFILE_MOBILE_STANDARD` | `19 MiB, t=2, p=1` | `21.06 ms` | **`21.23 ms`** | `21.37 ms` |
| `PROFILE_MOBILE_HIGH` | `32 MiB, t=3, p=1` | `61.85 ms` | **`62.24 ms`** | `62.58 ms` |
| `PROFILE_DESKTOP_STANDARD` | `64 MiB, t=3, p=1` | `141.41 ms` | **`142.21 ms`** | `142.93 ms` |

## Rust vs. Python Reference Oracle Comparison (Same Machine)

| Operation | Python Oracle (`ms_pqv`) | Rust Core (`ms-pqv-core`) | Speedup |
| :--- | ---: | ---: | ---: |
| `MQN1-Sym` Seal (`256 B`, AES-256-GCM) | `~125 µs` | **`9.39 µs`** | **~13.3x** |
| `MQH1` Shamir Split (`2-of-3`, 32 B) | `~217 µs` | **`6.26 µs`** | **~34.7x** |
| `MQH1` Shamir Combine (`2-of-3`, 32 B) | `~93 µs` | **`2.56 µs`** | **~36.3x** |
| `MQC1-Sym` Stream Seal (`64 KiB`, AES-256-GCM) | `~130 MiB/s` *(OpenSSL C)* | **`179.04 MiB/s`** *(Pure Rust)* | **~1.38x** |
