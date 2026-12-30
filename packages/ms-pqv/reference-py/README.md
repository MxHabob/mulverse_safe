# `ms_pqv` — MS-PQV v1 Python Reference Oracle

`ms_pqv` is the Python reference oracle and cross-language test-vector
generator for **`MS-PQV v1`** (*Mulverse Safe Post-Quantum Vault Protocol*),
built strictly from standardized primitives (`X-Wing`, `ML-KEM-768/1024`,
`X25519`, `Ed25519`, `ML-DSA-65/87`, `AES-256-GCM`, `XChaCha20-Poly1305`,
`HKDF-SHA-512`, `HMAC-SHA-256`, `Argon2id`).

> **Status:** Reference oracle for specification verification and
> cross-implementation vector generation (`../vectors/ms_pqv_v1_vectors.json`
> in Batch 3). Python does not guarantee constant-time execution or memory
> zeroization; production deployments MUST use the Rust implementation in
> `../rust/` (`ms-pqv-core` / `ms-pqv` / `@mulverse/ms-pqv` /
> `@mulverse/ms-pqv-mobile`).

## Current Baseline & Upgrade Schedule

- **Current baseline (Batch 0/1):** Package renamed to `ms_pqv` with `MS-PQV v1`
  wire magics (`MQN1`, `MQG1`, `MQP1`, `MQC1`, `MQK1`, `MQD1`, `MQV1`, `MQS1`)
  and `MS-PQV-v1|...` domain labels, passing all 85 baseline tests including the
  official `X-Wing` Appendix C vectors (`../vectors/xwing_v1.json`).
- **Batch 3 upgrade:** Align `ms_pqv` byte-for-byte with the finalized
  `../spec/MS_PQV_V1_SPEC.md` (`MQN1-Sym`, Canonical Bucket Padding, full `MQG1`
  metadata + `VerifyContext`, `MQP1` key hierarchy + `ASK` + `Recovery Kit`,
  true constant-memory `MQC1` streaming, `LocalPolicy`, `MQR1` rejection,
  constant-time `Shamir GF(256)` reference, and `ms_pqv_v1_vectors.json`).

## Running Tests & Benchmarks

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -p no:cacheprovider -q packages/ms-pqv/reference-py/tests
python3 packages/ms-pqv/reference-py/benchmarks/bench.py
```

Official `X-Wing` test vectors (`draft-connolly-cfrg-xwing-kem-11`, Appendix C)
live in [`../vectors/xwing_v1.json`](../vectors/xwing_v1.json).
