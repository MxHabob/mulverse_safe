# MS-PQV v1 (`ms_pqv` Python Reference Oracle) — Measured Benchmarks

- CPU: x86_64, 4 logical cores
- Python 3.14.7, cryptography 49.0.0, OpenSSL OpenSSL 3.6.5 29 Sep 2026
- Note: Python reference oracle measurements include Python interpreter overhead; native Rust (`ms-pqv-core`) benchmarks will be measured separately in Batch 4.

| Operation | ops/s | ms/op | Notes |
|---|---:|---:|---|
| `xwing_keygen` | 4.12k | 0.2425 |  |
| `xwing_encaps` | 5.85k | 0.1708 |  |
| `xwing_decaps` | 3.02k | 0.3316 |  |
| `composite_max_keygen` | 1.69k | 0.5900 |  |
| `composite_max_encaps` | 4.19k | 0.2387 |  |
| `composite_max_decaps` | 7.69k | 0.1300 |  |
| `mqg1_mldsa65_sign` | 772.2 | 1.2950 |  |
| `mqg1_mldsa65_verify` | 2.53k | 0.3948 |  |
| `mqg1_mldsa87_sign` | 707.0 | 1.4145 |  |
| `mqg1_mldsa87_verify` | 1.92k | 0.5198 |  |
| `mqn1_sym_aes256gcm_seal_200B_padded` | 39.76k | 0.0251 | 357 B wire |
| `mqn1_sym_aes256gcm_open_200B_padded` | 33.76k | 0.0296 |  |
| `mqn1_sym_xchacha20_seal_200B_padded` | 33.33k | 0.0300 | 357 B wire |
| `mqn1_sym_xchacha20_open_200B_padded` | 29.16k | 0.0343 |  |
| `mqn1_kem_xwing_aes256gcm_seal_64B` | 4.74k | 0.2111 | 1268 B wire |
| `mqn1_kem_xwing_aes256gcm_open_64B` | 2.52k | 0.3968 |  |
| `mqc1_sym_aes256gcm_seal_8MiB_64KiB_chunks` | 36.7 | 27.2571 | 307.8 MB/s |
| `mqc1_sym_aes256gcm_open_twopass_8MiB_64KiB_chunks` | 18.9 | 52.9912 | 158.3 MB/s |
| `mqc1_sym_xchacha20_seal_8MiB_64KiB_chunks` | 32.5 | 30.7335 | 272.9 MB/s |
| `mqc1_sym_xchacha20_open_twopass_8MiB_64KiB_chunks` | 16.1 | 61.9275 | 135.5 MB/s |
| `mqh1_shamir_ct_split_2of3_32B` | 3.18k | 0.3144 |  |
| `mqh1_shamir_ct_combine_2of3_32B` | 6.98k | 0.1434 |  |
| `argon2id_mobile_standard_19MiB_t2_p1` | 33.3 | 29.9940 | m=19456KiB,t=2,p=1 |
| `argon2id_mobile_high_32MiB_t3_p1` | 12.5 | 80.3187 | m=32768KiB,t=3,p=1 |
| `argon2id_desktop_standard_64MiB_t3_p1` | 6.1 | 165.2255 | m=65536KiB,t=3,p=1 |
