# Mulverse Safe — Zero-Knowledge Proof & Verification Guide

This document describes, strictly from the source code in this repository, what Mulverse Safe servers can and cannot see, how tampering and forks are detected cryptographically, and how any user or auditor can verify a vault snapshot independently without trusting the server.

---

## 1. Cryptographic Architecture (`MS-PQV v1`)

- **Core Protocol:** `packages/ms-pqv/rust/crates/ms-pqv-core` (hybrid post-quantum AEAD, signatures, Argon2id portable envelopes, Shamir 2-of-3, bucket padding `256 B..=64 KiB`).
- **Domain Integration & Guards:** `apps/api-rust/crates/safe-crypto/src/{aad,legacy,signing_domains,vault_head}.rs`.
- **Mobile Vault Client:**
  - `apps/mobile/src/lib/vault/vault-crypto.ts` (key derivation, `VaultStateHead` v2 canonical encoding, `MQG1` signing/verification, `MQP1` Recovery Kit, `MQN1-KEM` heir share sealing).
  - `apps/mobile/src/lib/vault/vault-sync.ts` (client-side encryption, `"opaque"` wire item kind, Merkle verification, ancestry chaining, rollback anchor).
  - `apps/mobile/src/lib/vault/vault-store.ts` (fail-closed `SQLCipher` session lock gate, `SecureStore` `WHEN_UNLOCKED_THIS_DEVICE_ONLY`).
- **Server Authentication & Storage:**
  - `apps/api-rust/crates/safe-infra/src/repositories/auth_repo.rs` (`Argon2id v=19` password hashing with transparent legacy `bcrypt` upgrade, salted constant-time `v2` OTP hashes).
  - `apps/api-rust/crates/safe-infra/src/repositories/vault_repo.rs` (opaque ciphertext storage, strict CAS `409 Conflict`, organization scoping, `parent_head_hash` chain check).

---

## 2. Server Visibility Matrix (Exact & Honest)

### What the Server **Cannot** Read (Zero-Knowledge)
| Data | Why the Server Cannot Read It | Source |
|---|---|---|
| Passwords, usernames, URLs, TOTP seeds, secret notes | Encrypted client-side into `MS-PQV v1` envelopes before leaving the device | `vault-sync.ts`, `vault-crypto.ts` |
| Vault item type (`password` / `note` / `totp`) | Sent as `"opaque"` on the wire and inside AAD; true `kind` lives inside encrypted payload `OpaqueVaultEnvelopeV2` | `vault-sync.ts` |
| Vault Root Key (`VaultRootBundle`) | Generated and stored strictly on-device in OS-backed `SecureStore` | `vault-store.ts` |
| Recovery Kit plaintext (`MQP1`) | Sealed on-device with Master Password (+ optional Account Secret Key) via Argon2id | `vault-crypto.ts` |
| Digital Legacy Shamir shares (`MQH1`) | Server unconditionally rejects plaintext shares (`single_digital`, `MVL1-`, `MSPQV-SH1-`, `MQH1`); only `MQN1-KEM` envelopes sealed to an heir's `MQK1` key are accepted | `safe-crypto/src/legacy.rs` |
| Digital Legacy vault snapshot plaintext | Wrapped client-side under the ephemeral legacy key before upload | `use-digital-legacy.ts` |

### What the Server **Can** See (Operational Metadata)
For transparency, the server does store the following metadata required for multi-device sync, conflict detection, and access control:
- Identifiers: `org_id`, `user_id`, `vault_id`, `device_id`, and item `id` values.
- Sync state: `vault_epoch`, `key_version`, `item_count`, `updated_at_unix`, `deleted` tombstone flag, and `parent_head_hash_hex`.
- Public verification material: `identity_mqv1_hex`, `merkle_root_hex`, `mqg1_signature_hex`.
- Bucket-padded ciphertext length (padded into canonical buckets `256 B..=64 KiB` to reduce exact-length leakage).
- Legacy pre-migration rows (if any) written before `"opaque"` kind obfuscation may retain their original `kind` label until re-synced by the client.

---

## 3. Anti-Tampering, Anti-Rollback, and Anti-Fork Controls

1. **Signed `VaultStateHead` v2 (`161` bytes):** Every vault head carries `MSVH || 0x02 || org_id || user_id || vault_id || device_id || parent_head_hash || vault_epoch || key_version || item_count || merkle_root || updated_at_unix` signed with hybrid `MQG1` (`Ed25519 + ML-DSA-65`).
2. **Hash-Chained Ancestry:** Genesis heads require `parent_head_hash == [0; 32]`; every subsequent head must commit to `prev_head.head_hash()` (`VaultHeadError::ParentHeadMismatch` → HTTP `409 Conflict`).
3. **Second-Preimage-Safe Merkle Root:** Every active and tombstone item ciphertext hash is committed inside the canonical SHA-256 Merkle root (`\x00MS-VAULT-LEAF-v1|` / `\x01MS-VAULT-NODE-v1|`).
4. **Strict CAS & Pinned Identity:** `vault_id` and `identity_mqv1_hex` are immutable after pinning; equal-version overwrites with different payloads return HTTP `409 Conflict`.
5. **Local Device Protections:**
   - Mobile `SQLCipher` refuses to open until `authenticateVault` succeeds and closes automatically when the app leaves `"active"` state.
   - Android Autofill Keystore key requires `setUnlockedDeviceRequired(true)` (StrongBox with TEE fallback), exact normalized host matching, and no browser package-name fallback when `webDomain` is present.

---

## 4. Independent Verification Instructions

### 4a. Offline Vault Snapshot Verification (`safe-cli`)
Export your vault state from `GET /api/v1/vault/state` to `snapshot.json`, then verify offline with zero network calls or server trust:

```bash
cargo run --manifest-path apps/api-rust/Cargo.toml -p safe-cli -- \
  verify-vault snapshot.json \
  --min-epoch <LOCAL_ANCHOR_EPOCH> \
  --expected-parent-hash <64_HEX_PARENT_HEAD_HASH>
```

The command validates the `MQG1` hybrid signature, recomputes the canonical SHA-256 Merkle root across all items, verifies `item_count`, checks rollback against `--min-epoch`, verifies hash-chain ancestry against `--expected-parent-hash`, and reports `opaque_metadata_all`.

### 4b. Automated Test Suites
```bash
cargo test --manifest-path apps/api-rust/Cargo.toml --workspace
bun test apps/mobile/scripts/local-review.test.mjs apps/mobile/src/lib/__tests__/phase1-scam.test.ts apps/extension/tests/detector.test.ts
```

### 4c. Fuzzing Targets (`packages/ms-pqv/rust/fuzz`)
Six libFuzzer targets are included in-repo:
- `fuzz_mqn1`
- `fuzz_mqg1`
- `fuzz_mqp1`
- `fuzz_mqc1`
- `fuzz_shamir`
- `fuzz_bucket_unpad`

Run with nightly Rust and `cargo-fuzz`:
```bash
cd packages/ms-pqv/rust
cargo +nightly fuzz run fuzz_mqn1 -- -max_total_time=3600
cargo +nightly fuzz run fuzz_mqg1 -- -max_total_time=3600
cargo +nightly fuzz run fuzz_mqp1 -- -max_total_time=3600
cargo +nightly fuzz run fuzz_mqc1 -- -max_total_time=3600
cargo +nightly fuzz run fuzz_shamir -- -max_total_time=3600
cargo +nightly fuzz run fuzz_bucket_unpad -- -max_total_time=3600
```

---

## 5. Audit & Open-Source Status (Honest Disclosure)

- **Present in-repo:** Automated Rust and JS/TS tests, offline `safe verify-vault` CLI, and 6 `cargo-fuzz` targets.
- **Planned for V2:** Public open-source release of `packages/ms-pqv` and an independent third-party cryptographic security audit. Until that audit is complete, this document reflects internal engineering verification rather than third-party certification.
