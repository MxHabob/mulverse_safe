# MS-PQV v1 (`ms_pqv`) — benchmark results

- CPU: x86_64, 4 logical cores
- Python 3.14.7, cryptography 49.0.0, OpenSSL OpenSSL 3.6.5 29 Sep 2026
- Single-threaded, in-memory operations; Python call overhead included.

## KEM and signature primitives

| Operation | ops/s | ms/op |
|---|---:|---:|
| `xwing_keygen` | 3.42k | 0.2923 |
| `xwing_encaps` | 5.15k | 0.1943 |
| `xwing_decaps` | 2.70k | 0.3701 |
| `composite_keygen` | 1.44k | 0.6960 |
| `composite_encaps` | 4.17k | 0.2396 |
| `composite_decaps` | 6.23k | 0.1606 |
| `mlkem768_keygen` | 5.35k | 0.1868 |
| `mlkem768_encaps` | 21.18k | 0.0472 |
| `mlkem768_decaps` | 14.24k | 0.0702 |
| `mlkem1024_keygen` | 3.97k | 0.2521 |
| `mlkem1024_encaps` | 15.77k | 0.0634 |
| `mlkem1024_decaps` | 11.18k | 0.0894 |
| `x25519_keygen` | 18.61k | 0.0537 |
| `x25519_dh` | 22.84k | 0.0438 |
| `ed25519_keygen` | 18.20k | 0.0549 |
| `ed25519_sign` | 18.85k | 0.0530 |
| `ed25519_verify` | 7.10k | 0.1408 |
| `mldsa65_keygen` | 3.66k | 0.2733 |
| `mldsa65_sign` | 745.3 | 1.3418 |
| `mldsa65_verify` | 3.69k | 0.2709 |
| `mldsa87_keygen` | 2.50k | 0.4002 |
| `mldsa87_sign` | 588.3 | 1.6998 |
| `mldsa87_verify` | 2.39k | 0.4176 |
| `hybridsig65_sign` | 718.0 | 1.3928 |
| `hybridsig65_verify` | 2.28k | 0.4384 |
| `hybridsig87_sign` | 598.9 | 1.6697 |
| `hybridsig87_verify` | 1.69k | 0.5934 |
| `hkdf_sha512_64B` | 106.49k | 0.0094 |

## AEAD throughput

| Operation | ops/s | ms/op | MB/s |
|---|---:|---:|---:|
| `aead_aes256gcm_enc_64B` | 338.40k | 0.0030 | 21.7 |
| `aead_aes256gcm_dec_64B` | 335.64k | 0.0030 | 21.5 |
| `aead_aes256gcm_enc_1KiB` | 290.01k | 0.0034 | 297.0 |
| `aead_aes256gcm_dec_1KiB` | 296.97k | 0.0034 | 304.1 |
| `aead_aes256gcm_enc_64KiB` | 40.38k | 0.0248 | 2646.2 |
| `aead_aes256gcm_dec_64KiB` | 40.70k | 0.0246 | 2667.4 |
| `aead_aes256gcm_enc_1MiB` | 2.88k | 0.3467 | 3024.6 |
| `aead_aes256gcm_dec_1MiB` | 2.81k | 0.3560 | 2945.8 |
| `aead_xchacha20poly1305_enc_64B` | 202.31k | 0.0049 | 12.9 |
| `aead_xchacha20poly1305_dec_64B` | 196.20k | 0.0051 | 12.6 |
| `aead_xchacha20poly1305_enc_1KiB` | 167.52k | 0.0060 | 171.5 |
| `aead_xchacha20poly1305_dec_1KiB` | 162.98k | 0.0061 | 166.9 |
| `aead_xchacha20poly1305_enc_64KiB` | 15.86k | 0.0630 | 1039.7 |
| `aead_xchacha20poly1305_dec_64KiB` | 15.72k | 0.0636 | 1030.2 |
| `aead_xchacha20poly1305_enc_1MiB` | 994.1 | 1.0059 | 1042.4 |
| `aead_xchacha20poly1305_dec_1MiB` | 984.3 | 1.0159 | 1032.2 |

## Hybrid envelope (end-to-end)

| Operation | ops/s | ms/op | MB/s | overhead (B) |
|---|---:|---:|---:|---:|
| `envelope_X_Wing_AES_256_GCM_seal_64B` | 4.07k | 0.2455 | 0.3 | 1201 |
| `envelope_X_Wing_AES_256_GCM_open_64B` | 2.36k | 0.4229 | 0.2 |  |
| `envelope_X_Wing_AES_256_GCM_seal_64KiB` | 2.17k | 0.4614 | 142.1 | 1201 |
| `envelope_X_Wing_AES_256_GCM_open_64KiB` | 1.50k | 0.6663 | 98.4 |  |
| `envelope_X_Wing_AES_256_GCM_seal_1MiB` | 261.2 | 3.8278 | 273.9 | 1201 |
| `envelope_X_Wing_AES_256_GCM_open_1MiB` | 258.1 | 3.8751 | 270.6 |  |
| `envelope_X_Wing_XChaCha20_Poly1305_seal_64B` | 4.00k | 0.2499 | 0.3 | 1213 |
| `envelope_X_Wing_XChaCha20_Poly1305_open_64B` | 2.37k | 0.4219 | 0.2 |  |
| `envelope_X_Wing_XChaCha20_Poly1305_seal_64KiB` | 1.93k | 0.5175 | 126.6 | 1213 |
| `envelope_X_Wing_XChaCha20_Poly1305_open_64KiB` | 1.49k | 0.6697 | 97.9 |  |
| `envelope_X_Wing_XChaCha20_Poly1305_seal_1MiB` | 225.2 | 4.4402 | 236.2 | 1213 |
| `envelope_X_Wing_XChaCha20_Poly1305_open_1MiB` | 219.1 | 4.5631 | 229.8 |  |
| `envelope_Composite_Max_AES_256_GCM_seal_64B` | 3.36k | 0.2974 | 0.2 | 1681 |
| `envelope_Composite_Max_AES_256_GCM_open_64B` | 4.80k | 0.2081 | 0.3 |  |
| `envelope_Composite_Max_AES_256_GCM_seal_64KiB` | 2.00k | 0.4993 | 131.2 | 1681 |
| `envelope_Composite_Max_AES_256_GCM_open_64KiB` | 2.41k | 0.4141 | 158.3 |  |
| `envelope_Composite_Max_AES_256_GCM_seal_1MiB` | 258.8 | 3.8635 | 271.4 | 1681 |
| `envelope_Composite_Max_AES_256_GCM_open_1MiB` | 272.4 | 3.6711 | 285.6 |  |
| `envelope_Composite_Max_XChaCha20_Poly1305_seal_64B` | 3.32k | 0.3009 | 0.2 | 1693 |
| `envelope_Composite_Max_XChaCha20_Poly1305_open_64B` | 4.54k | 0.2203 | 0.3 |  |
| `envelope_Composite_Max_XChaCha20_Poly1305_seal_64KiB` | 1.82k | 0.5488 | 119.4 | 1693 |
| `envelope_Composite_Max_XChaCha20_Poly1305_open_64KiB` | 2.20k | 0.4544 | 144.2 |  |
| `envelope_Composite_Max_XChaCha20_Poly1305_seal_1MiB` | 221.5 | 4.5151 | 232.2 | 1693 |
| `envelope_Composite_Max_XChaCha20_Poly1305_open_1MiB` | 229.5 | 4.3567 | 240.7 |  |

## Chunked encryption, 16 MiB blob, 1 MiB chunks

| Operation | ms/op | MB/s |
|---|---:|---:|
| `chunked_suite1_seal_16MiB` | 68.01 | 246.7 |
| `chunked_suite1_open_16MiB` | 61.43 | 273.1 |
| `chunked_suite2_seal_16MiB` | 73.52 | 228.2 |
| `chunked_suite2_open_16MiB` | 72.57 | 231.2 |
| `chunked_suite3_seal_16MiB` | 63.15 | 265.7 |
| `chunked_suite3_open_16MiB` | 62.39 | 268.9 |
| `chunked_suite4_seal_16MiB` | 74.49 | 225.2 |
| `chunked_suite4_open_16MiB` | 73.03 | 229.7 |

## Argon2id

| Profile | params | ms/hash | hashes/s |
|---|---|---:|---:|
| `argon2id_owasp_19MiB_t2_p1` | m=19456KiB,t=2,p=1 | 31.1 | 32.11 |
| `argon2id_owasp_46MiB_t1_p1` | m=47104KiB,t=1,p=1 | 40.2 | 24.90 |
| `argon2id_ms_pqv_64MiB_t3_p1` | m=65536KiB,t=3,p=1 | 158.3 | 6.32 |
| `argon2id_rfc_64MiB_t3_p4` | m=65536KiB,t=3,p=4 | 67.4 | 14.83 |

## Hashes (1 MiB input)

| Hash | MB/s |
|---|---:|
| `hash_sha256_1MiB` | 365 |
| `hash_sha512_1MiB` | 550 |
| `hash_sha3_256_1MiB` | 299 |
| `hash_blake2b_1MiB` | 658 |
| `hash_shake256_32_1MiB` | 302 |
