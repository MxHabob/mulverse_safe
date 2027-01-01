# Claude Session Handoff — Security Fixes (`MS-PQV v1` & `mulverse_safe`)

> **Temporary branch:** `wip/claude-security-fixes`
> **Note:** Remove this `CLAUDE_HANDOFF.md` file before merging into `main`.

This branch captures the exact in-progress work from the interrupted Claude Code session covering 5 targeted security fixes after commit `fff8b5f`. No API keys, tokens, or `.jsonl` transcripts are included in this repository.

---

## Completed & Committed on This Branch (3 / 5)

1. **Anti-rollback fail-closed check on missing signed head (`apps/mobile/src/lib/vault/vault-sync.ts`)**
   - In `verifyServerState()`, when `response.signed_vault_head` is missing and `localAnchor > 0`, the client now throws immediately (`Vault rollback detected: server did not return a signed vault state head`) before any epoch advance or upload.

2. **Prune synced tombstones from `SecureStore` (`apps/mobile/src/lib/vault/vault-store.ts`, `apps/mobile/src/lib/vault/vault-sync.ts`)**
   - Added `clearVaultTombstones(ids)` in `vault-store.ts` (deletes the `VAULT_TOMBSTONES_STORAGE` key when empty, otherwise writes back only unsynced tombstones).
   - Called `await clearVaultTombstones(tombstones.map((t) => t.id))` in `syncVaultSnapshot()` right after `advanceLocalVaultEpochAnchor(nextAnchor)` succeeds so `SecureStore`'s 2 KiB per-key limit cannot fill up over time.

3. **Short/truncated `MQR1` rejection (`packages/ms-pqv/rust/crates/ms-pqv-core/src/streaming.rs`, `packages/ms-pqv/rust/crates/ms-pqv-core/tests/conformance.rs`)**
   - In `parse_and_verify_header()`, replaced the upfront `read_exact_or_decrypt_err` on the 61-byte common prefix with a loop that checks `reject_if_reserved(&prefix[..4], None)` as soon as 4 bytes are read and checks the `suite_id` once 7 bytes are read for `MAGIC_MQC1`, before returning `Error::DecryptionFailed` for short non-reserved headers.
   - Extended `test_mqr1_rejected_unconditionally_everywhere` in `tests/conformance.rs` with short `MQR1` blobs (`4`, `5`, `7`, `23`, and `60` bytes) asserting `Err(Error::UnsupportedCapability)`.

> **Note:** None of the 3 fixes above have been re-tested yet on this branch — run the full verification suite below after finishing tasks 4 and 5.

---

## Remaining Tasks to Complete (2 / 5)

4. **Wire `Argon2AdmissionGate` (HTTP 429 protection) in `apps/api-rust/crates/safe-server/`**
   - `safe_crypto::admission::Argon2AdmissionGate` already exists (bounded Tokio `Semaphore` + waiting queue returning `AdmissionError::Busy429`).
   - Add it to `AppState` (e.g., configurable or sensible default concurrency/queue limits).
   - Enforce permit acquisition on password/KDF-bearing auth routes (such as `/api/v1/auth/register` and `/api/v1/auth/login`), mapping `AdmissionError::Busy429` to HTTP `429 Too Many Requests`.
   - Add a unit/integration test confirming HTTP `429` is returned when the gate is saturated.

5. **Harden Digital Legacy manifest enforcement & monotonic `policy_version` (`apps/api-rust/crates/safe-infra/src/repositories/legacy_repo.rs`)**
   - Disallow creating a Digital Legacy plan without `(manifest_json, manifest_mqg1)` — remove the `(None, None)` bypass in setup and in `verify_plan_manifest()`.
   - Compute `next_key_version` / `policy_version` monotonically across **all historical plans** for the user (not only rows where `status == "active"`), so revoking a plan never resets `policy_version` back to `1`.
   - Update affected tests in `apps/api-rust/crates/safe-infra/tests/migrations_test.rs` (and check `apps/api-rust/crates/safe-server/src/api/legacy_routes.rs` if any DTO/error mapping needs adjustment).

---

## Verification Commands (Run After Tasks 4 & 5)

```bash
cargo test --manifest-path packages/ms-pqv/rust/Cargo.toml --workspace
cargo test --manifest-path apps/api-rust/Cargo.toml -p safe-crypto -p safe-infra -p safe-server -p safe-agent
(cd packages/ms-pqv && bun test)
(cd packages/ms-pqv/reference-py && python3 -m pytest -q)
(cd apps/mobile && bunx tsc --noEmit)
bunx manypkg check && bun install --frozen-lockfile
```

---

## Starting Prompt for a Fresh Claude Code Session on the Second Machine

> Read `CLAUDE_HANDOFF.md` and complete remaining tasks 4 and 5 (wire `Argon2AdmissionGate` returning HTTP 429 in `safe-server`, and harden `legacy_repo.rs` to require `manifest_json` + `manifest_mqg1` and compute `policy_version` monotonically across all plans including revoked ones). Tasks 1–3 are already applied on this branch (`wip/claude-security-fixes`). Do not rewrite tasks 1–3 unless a test reveals a bug. Run all verification commands listed in `CLAUDE_HANDOFF.md` at the end and report exact results.
