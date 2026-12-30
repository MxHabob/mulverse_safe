# `ms_pqv` — MS-PQV v1 Python Reference Oracle & Conformance Generator

> **WARNING — REFERENCE ORACLE ONLY (NOT A PRODUCTION CRYPTO LIBRARY):**
> `ms_pqv` is strictly a normative **Reference Oracle** and cross-language
> test-vector generator for [`MS-PQV v1`](../spec/MS_PQV_V1_SPEC.md).
> CPython cannot guarantee constant-time execution or secure memory zeroization
> for secret keys, passwords, or Shamir shares. Production applications **MUST**
> use the Rust core (`ms-pqv` / `ms-pqv-core`), WASM SDK (`@mulverse/ms-pqv`),
> or native mobile module (`@mulverse/ms-pqv-mobile`).

## Installation (Verification & Vector Tooling)

```bash
python3 -m venv .venv
.venv/bin/pip install ./packages/ms-pqv/reference-py
.venv/bin/python -c "import ms_pqv; print(ms_pqv.__file__)"
```

## Implemented Modules (100% Spec Conformance)

| Module | Wire Format | Highlights |
| :--- | :--- | :--- |
| `suites.py` | All 10 magics, 21 suites | `LocalPolicy` (`standard`, `high_assurance`, `mulverse_vault`), unconditional `MQR1` (`0xFF01`) rejection |
| `xwing.py`, `kem.py` | `MQK1`, `MQD1` | Exact `X-Wing` (`draft-connolly-cfrg-xwing-kem-11` KAT verified) + `Composite-Max` (NIST SP 800-227 §4.6.2) |
| `envelope.py`, `padding.py` | `MQN1` (`KEM` & `Sym`) | `HKDF-SHA-512` header+AAD binding, `HMAC-SHA-256` commitment, Canonical Bucket Padding (`256 B..=64 KiB`, post-AEAD, uniform error) |
| `signing.py` | `MQV1`, `MQS1`, `MQG1` | Mandatory hybrid `Ed25519` (strict torsion/scalar checks) + `ML-DSA-65/87`, `key_id`, `domain_purpose`, optional bounds/nonce/counter, deterministic `VerifyContext` |
| `password.py` | `MQP1` | `Portable` (`Argon2id` OWASP floors + `ASK`), `DeviceLocal` (`OS Pepper`), `Recovery`, checksummed `MSPQV-AK1`/`MSPQV-RK1`, `VaultRootBundle` deterministic subkeys |
| `streaming.py` | `MQC1` (`KEM` & `Sym`) | True `O(1)` (`~64 KiB`) streaming, per-chunk + chain commitments, One-Pass Transactional Sink, Two-Pass Verify-Before-Release (strict final MAC + EOF before release) |
| `shamir.py` | `MQH1` | Branchless lookup-table-free `GF(256)` Shamir, share commitments, checksummed `MSPQV-SH1` |
| `testkit.py` | Non-production only | Deterministic vector generation gated by `MS_PQV_ALLOW_TESTKIT=1` (never re-exported from `ms_pqv`) |

## Commands

```bash
# Run full conformance, negative-attack, and constant-memory test suite
bun run --cwd packages/ms-pqv test

# Regenerate cross-language conformance vectors (packages/ms-pqv/vectors/ms_pqv_v1_vectors.json)
MS_PQV_ALLOW_TESTKIT=1 PYTHONDONTWRITEBYTECODE=1 \
  python3 packages/ms-pqv/reference-py/scripts/generate_vectors.py
```

## License

Dual-licensed under **MIT OR Apache-2.0**.
