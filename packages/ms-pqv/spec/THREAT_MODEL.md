# MS-PQV v1 — Threat Model, Trust Boundaries, and Acceptance Criteria

**Document ID:** `MS-PQV-THREAT-001`  
**Protocol:** `MS-PQV v1` (*Mulverse Safe Post-Quantum Vault Protocol*)  
**Status:** Batch 0 Draft (For Review)  
**Scope:** Standalone `MS-PQV v1` core (`ms-pqv-core` / `ms-pqv` / `@mulverse/ms-pqv` / `@mulverse/ms-pqv-mobile` / `ms_pqv`) and its integration profile inside **Mulverse Safe** (`safe-crypto`).

---

## 1. Real-World Problems `MS-PQV v1` Solves

`MS-PQV v1` exists to solve concrete, verifiable security failures rather than to invent novel mathematics:

| # | Real-World Problem | How `MS-PQV v1` Solves It |
| :-: | :--- | :--- |
| **1** | **Harvest-Now, Decrypt-Later (HNDL):** Long-lived vaults, backups, legacy bundles, and PCAP archives captured today could be decrypted by a future cryptographically relevant quantum computer (CRQC). | Hybrid KEM (`X-Wing` = `ML-KEM-768 + X25519` default; `Composite-Max` = `ML-KEM-1024 + X25519` high-assurance per NIST SP 800-227 §4.6.2) + `HKDF-SHA-512` + 256-bit symmetric keys. Security holds if *either* classical or PQ assumption remains intact. |
| **2** | **Quantum & Classical Signature Forgery:** Compromising classical Ed25519 alone (or a future flaw in ML-DSA alone) could forge firewall containment commands, mobile phishing rules, licenses, or legacy policies. | Mandatory hybrid `MQG1` (`Ed25519 verify_strict` **and** `ML-DSA-65/87` FIPS 204) over canonical binary payloads with explicit `domain_purpose` and `key_id`. Both signatures must verify. |
| **3** | **Invisible Salamander / Multi-Key Ciphertext Attacks:** Standard `AES-256-GCM` and `XChaCha20-Poly1305` are not key-committing; an attacker can craft a ciphertext valid under two different keys. | Dedicated `HMAC-SHA-256` Key Commitment under an independent HKDF-derived `commit_key`, covering the canonical header, `SHA-256(aad)`, and ciphertext/tag. |
| **4** | **Vault Length-Leakage & Padding Oracles:** Unpadded vault ciphertexts leak password/note lengths; naive padding checks leak error distinctions. | Canonical Bucket Padding (`256 B ..= 64 KiB`, powers of two) verified strictly **after** AEAD + Key Commitment pass, returning a single detail-free `DecryptionFailed` error. Items `> 64 KiB` route automatically to `MQC1`. |
| **5** | **Malicious Server Rollback & Downgrade:** `AAD` alone cannot stop a compromised server from serving an older valid vault snapshot, deleting items, resurrecting tombstones, or forcing an older weak suite. | `LocalPolicy` enforces minimum suites/versions locally; Mulverse Safe vaults use a `MQG1`-signed monotonic `VaultStateHead` (`Merkle root` + `vault_epoch` + `parent_head_hash`) pinned against an OS-backed local Rollback Anchor (`Keystore` / `Secure Enclave` / `TPM` / `DPAPI`). |
| **6** | **Server-Heir Collusion & Share Substitution in Digital Legacy:** Storing a plaintext Shamir share on the server (the defect in legacy `single_digital`) allows the server + 1 heir to open a 2-of-3 vault; unsigned share delivery lets the server swap shares or alter silence/grace timers. | Constant-time `Shamir GF(256)` 2-of-3 with **ZERO plaintext shares on the server** in all modes. Shares are wrapped in `MQN1-KEM` for heirs/offline recovery kits, and the owner signs the `LegacyPolicyManifest` (heir public keys, timers, and per-share SHA-256 commitments) with `MQG1`. |
| **7** | **OOM, Truncation & Reordering on Large Files/PCAPs:** Buffering multi-GB PCAPs or backups in RAM crashes clients/agents; naive chunking allows silent truncation or chunk swapping. | `MQC1` true constant-memory (`~64 KiB` working memory) streaming, per-chunk `HMAC-SHA-256` commitment, running chain commitment in `FINAL`, `index` + `final_flag` in per-chunk `AAD`, One-Pass Transactional Sink (atomic commit only after `FINAL`), and explicit Two-Pass verify-before-release. |
| **8** | **Offline Vault Brute-Force, Device Loss & Server Argon2id DoS:** Weak KDFs allow offline cracking; binding the primary wrap to a non-exportable device key causes permanent key loss on device theft; untrusted Argon2id params can OOM a verifier. | `MQP1` separates `Portable` wrap (`Argon2id` at OWASP floors 19/32/64 MiB + 256-bit `Account Secret Key`), optional `DeviceLocal` OS Pepper wrap, and independent `Recovery Kit`. Pre-allocation bounds checks + `1024 B` password cap prevent client OOM; any server-side Argon2id (login auth only) enforces concurrency queueing + HTTP `429`. |
| **9** | **Replay & Key-Coupling Failures:** Deriving signing keys from `JWT_SECRET` (defect in current `mobile_repo.rs`) or dropping `minimum_version` on restart (defect in `safe-agent`) breaks authentication guarantees. | Dedicated per-domain `MQG1` keys with `key_id` rotation, explicit `domain_purpose`, optional `not_before`/`expires_at` + `nonce`/`counter`, and persistent agent state. |

---

## 2. Architecture & Trust Boundaries

### 2.1 Core Package vs. Application Layer Separation

1. **`ms-pqv-core` / `ms-pqv` (Standalone Protocol Core):**
   - Zero dependencies on Mulverse Safe schemas, databases, HTTP, or OS keychains.
   - Operates purely on canonical binary blobs, explicit byte `AAD`, explicit `LocalPolicy`, and deterministic `VerifyContext` (no ambient wall-clock calls inside cryptographic verification).
   - Never accepts caller-supplied randomness in production APIs (deterministic RNG exists *only* behind a non-production `testkit` gate).
2. **`safe-crypto` (Mulverse Safe Integration Layer):**
   - Lives inside `apps/api-rust/crates/safe-crypto` (and companion wrappers in desktop/mobile/web).
   - Defines Mulverse Safe canonical payloads (`VaultStateHead`, `LegacyPolicyManifest`, `DevicePolicyV2`, `RuleBundleV2`, `LicenseEntitlementV2`), binds full tenant/object `AAD` (`org_id`, `user_id`, `item_id`, `version`, `key_version`), and integrates OS secure storage (`Keystore` / `Secure Enclave` / `TPM` / `DPAPI`).

### 2.2 Zero-Knowledge Server Invariants

The Mulverse Safe backend (`safe-server`, `safe-worker`, PostgreSQL/SQLite, object storage) is modeled as **honest-but-curious AND potentially compromised (active Byzantine storage adversary)**.

**The server is strictly FORBIDDEN to see, receive, derive, log, or store:**
- Vault Master Password or any password-derived key material (`MQP1` runs 100% client-side).
- `Account Secret Key (256-bit)` (`ASK`) or `Recovery Kit` secrets.
- `vault_root_key` or any derived item/stream encryption key.
- Any plaintext vault item (`credentials`, `totp`, `notes`, item `kind`, or unpadded plaintext length).
- Any plaintext Shamir share (`0` plaintext shares on the server in every legacy mode).
- Any user private KEM (`MQD1`) or user private signing key (`MQS1`).

**The server IS permitted to store and enforce:**
- Opaque `MQN1` / `MQP1` / `MQC1` ciphertexts, `MQG1` signatures, and `VaultStateHead` chains.
- Minimal routing/concurrency metadata (`org_id`, `user_id`, `item_id`, `item_version`, `vault_epoch`, `key_version`, `updated_at`, legacy timers/heartbeats).
- Optimistic concurrency rejection (`409 Conflict` when incoming `version <= stored.version` or `vault_epoch != head.epoch + 1`).

### 2.3 Client Trust Tiers (Honest Platform Boundaries)

| Trust Tier | Platforms | Local Rollback Anchor Mechanism | Security Guarantee |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Hardware/OS-Anchored)** | `apps/mobile` (Android Keystore/StrongBox, iOS Secure Enclave/Keychain), `apps/desktop` (Tauri -> macOS Keychain, Windows DPAPI/TPM, Linux Secret Service / TPM), `safe-agent` (OS-protected state store) | Monotonic `(vault_epoch, head_hash)` and `minimum_version` persisted in OS-backed secure storage with hardware-bound protection where available. | Detects server rollback, omitted items, resurrected tombstones, and policy version downgrade across restarts. |
| **Tier 2 (Browser-Anchored)** | `apps/web`, `apps/extension` (MV3) | Last-seen `(vault_epoch, head_hash)` stored in `IndexedDB` / `chrome.storage.local` + optional cross-verification against a Tier 1 device (Desktop/Mobile). | Detects active server rollback within persistent browser profile, **but explicitly cannot resist a local attacker who rolls back browser profile files on disk** (browsers lack direct TPM/Secure Enclave monotonic counters). |

---

## 3. Critical Threat Scenarios & Mandatory Controls

### 3.1 Vault Rollback, Multi-Device Conflict, and New-Device Bootstrap

**Adversary capabilities:** Malicious server replays an older valid `VaultStateHead`, drops items from a sync response, resurrects a deleted item, swaps ciphertexts between items/users, or forks state across two devices.

**Mandatory Controls:**
1. **Full Context `AAD`:** Every `MQN1-Sym` vault item binds canonical `AAD = MS-PQV-v1|vault-item || org_id(16) || user_id(16) || item_id(16) || item_version(u64) || deleted(u8) || key_version(u32)`. Prevents cross-item, cross-user, cross-org, and version-swap attacks.
2. **Signed Merkle State Head (`VaultStateHead`):**
   - Leaf per active/tombstone item: `SHA-256("MS-PQV-v1|merkle-leaf" || item_id || item_version || deleted || SHA-256(mqn1_envelope))` sorted deterministically by `item_id`.
   - `VaultStateHead` contains `(org_id, user_id, vault_epoch: u64, parent_head_hash: [u8; 32], merkle_root: [u8; 32], item_count: u64, key_version: u32, device_id: [u8; 16])`, signed with the user's vault identity key (`MQG1`, `domain_purpose = "vault.state.head"`).
3. **Normal Sync & Local Anchor Advancement:**
   - Client verifies `MQG1` signature, recomputes `merkle_root` over all received envelopes, verifies `head.vault_epoch >= anchor.vault_epoch`, and verifies ancestry (`head.parent_head_hash` links cleanly from `anchor.head_hash` via fetched head chain when `head.vault_epoch > anchor.vault_epoch`).
   - If `head.vault_epoch < anchor.vault_epoch` OR `head.vault_epoch == anchor.vault_epoch && head_hash != anchor.head_hash` OR `merkle_root` mismatches -> **HARD FAIL (`RollbackOrEquivocationDetected`)**; client refuses to accept or overwrite local state and alerts the user.
4. **Multi-Device Concurrent Edit Policy:**
   - Server enforces atomic CAS: a push is accepted **only** if `incoming.parent_head_hash == current.head_hash` and `incoming.vault_epoch == current.vault_epoch + 1`. Otherwise server returns **`409 Conflict`** with the head chain from `incoming.parent_head_hash` to `current`.
   - The losing device pulls the newer heads, verifies every `MQG1` signature and parent link from its own local anchor up to `current`, merges deterministically:
     - Disjoint item edits merge cleanly.
     - Same-item concurrent edits preserve both versions by emitting a deterministic **`conflict copy`** (new `item_id`, annotated metadata inside encrypted payload) — **zero silent overwrite**.
   - Device signs `vault_epoch = current.vault_epoch + 1` with `parent_head_hash = current.head_hash`, pushes, and advances its local anchor only on confirmed commit.
5. **New-Device Bootstrap (First Sign-In on a Fresh Device):**
   - A fresh device has no prior local anchor yet. To prevent a malicious server from feeding a forged or stale initial state:
     1. User authenticates account session, unlocks `vault_root_key` locally via `MQP1` (`Master Password + ASK`) or `Recovery Kit`.
     2. Client derives `vault_identity_vk` deterministically from `vault_root_key` (or unwraps the `MQN1`-encrypted identity keypair inside the `MQP1` root bundle).
     3. Client fetches the latest `SignedVaultHead` + encrypted items from the server and **verifies the `MQG1` signature against `vault_identity_vk` and recomputes `merkle_root` BEFORE pinning the local anchor**.
     4. *Mitigating initial-snapshot rollback on bootstrap:* If the user has an existing Tier 1 device, the UI surfaces an optional quick verification code (`vault_epoch` + short digest of `head_hash` via QR / manual compare) so the user can confirm freshness against their existing device; once verified, `(vault_epoch, head_hash)` is immediately pinned into Tier 1 OS secure storage so all subsequent syncs are strictly rollback-protected.

### 3.2 2-of-3 Digital Legacy (Zero Server Shares & Anti-Collusion)

**Adversary capabilities:** Compromised server attempts to collude with 1 heir, substitute a fake share, alter `silence_days`/`grace_hours`, swap heir identities, or honor a claim after the owner revoked the plan.

**Mandatory Controls:**
1. **Zero Plaintext Shares on Server:** The legacy `single_digital` mode is **permanently retired**. All 3 shares from constant-time `Shamir GF(256)` reside exclusively with designated heirs (`MQN1-KEM` encrypted to each heir's public key) and/or the owner's offline Paper/Hardware Recovery Kit. The server holds **zero** plaintext shares.
2. **Collusion Bound:** Server + 1 malicious heir possess at most **1 share** (`< threshold 2`), yielding information-theoretic zero knowledge of `legacy_key`.
3. **Owner-Signed `LegacyPolicyManifest` (`MQG1`):**
   - Signed by the owner's `MQG1` key (`domain_purpose = "legacy.policy.manifest"`).
   - Binds `(plan_id, owner_user_id, org_id, key_version, threshold=2, total_shares=3, silence_days, grace_hours, heirs[{share_index, heir_pubkey_fingerprint}], share_commitments[1..=3], wrapped_payload_sha256, created_at)`.
   - Where `share_commitment[i] = SHA-256("MS-PQV-v1|legacy-share-commit" || plan_id || key_version || u8(i) || raw_share_bytes)`.
   - Heirs MUST verify the owner's `MQG1` signature (against pinned owner key / offline kit fingerprint) and MUST verify each unwrapped share against `share_commitment[i]` before Shamir reconstruction -> completely blocks server share substitution and policy tampering.
4. **Server Quorum & Revocation Invariants:**
   - Dual-heir unlock requires cryptographic approval from 2 distinct authorized heirs (or verified silence expiry + grace period with owner heartbeat veto).
   - `revoke_plan` atomically revokes the plan AND invalidates ALL `pending` and `approved` unlock requests; `claim` MUST reject any plan whose `status != "active"`.

### 3.3 Command, Protection Rule, and License Replay / Downgrade

| Target | Threat | Mandatory Control |
| :--- | :--- | :--- |
| `safe-agent` endpoint commands | Replay of old `Isolate`/`BlockIp` command; restart resets `minimum_version` allowing downgrade; Ed25519-only forgery. | Sign canonical binary `DevicePolicyV2` with `MQG1` (`domain_purpose = "agent.device.policy"`), request-bound `nonce`, `±30s` clock bound via `VerifyContext`, and **persist** `minimum_version` + executed `command_id` ring in OS-protected local state across restarts. |
| Mobile protection rule bundles | Key derived from `JWT_SECRET` (compromised/default); unverified rules on mobile; stale rule rollback. | Dedicated `MQG1` rule-signing keypair (completely decoupled from `JWT_SECRET`, distinct `key_id`), sign canonical `RuleBundleV2` containing actual rules + `monotonic_version` + `expires_at`, verify `MQG1` on mobile via `@mulverse/ms-pqv-mobile` before applying, and persist `last_rules_version`. |
| Mulverse Platform licenses & `.safe.dat` | Forged Ed25519-only entitlement; file rollback of `.safe.dat` defeating clock-rollback detection. | Migrate to `MQG1` entitlements (`domain_purpose = "platform.license.entitlement"`) with local no-downgrade latch once `MQG1` is seen; wrap `.safe.dat` in `MQN1-Sym` + persist monotonic clock watermark in OS `keyring`/DPAPI/Keychain. |

### 3.4 Transport Security & Reserved Capability (`MQR1`)

- Network transport between all clients, agents, and backend MUST use **Hybrid TLS 1.3 (`X25519MLKEM768`)** (`rustls` + `aws-lc-rs` for Rust clients; OpenSSL 3.5+ / BoringSSL / AWS-LC edge proxy for `safe-server`).
- `MQR1` (interactive ratchet channel) is **strictly deferred and registered as a Reserved Capability ID only**. Any attempt to parse or invoke `MQR1` in `v1.0` returns `UnsupportedCapability`. Any future E2EE messaging beyond TLS MUST adopt standard **MLS (RFC 9420)** or **Signal Protocol**, never a custom ratchet.

### 3.5 Side-Channel, Memory, and Denial-of-Service Defenses

- **Memory Hygiene:** All secret buffers (`Seed`, `SharedSecret`, `SymmetricKey`, `VaultRootKey`, `AccountSecretKey`, Shamir polynomial coefficients, unpadded plaintext intermediates) wrapped in `Zeroizing<T>` / `ZeroizeOnDrop` / `secrecy::SecretBox`.
- **Constant-Time Operations:** `subtle::ConstantTimeEq` for all MAC/commitment/digest comparisons; branchless, lookup-table-free `GF(256)` multiplication & inversion (`a^254`) for Shamir; uniform `DecryptionFailed` error across all authentication and post-AEAD padding failures.
- **No `unsafe` in Core:** `ms-pqv-core` enforces `#![forbid(unsafe_code)]`.
- **Anti-DoS / Pre-Allocation Bounds:** Strict bounds checks on wire field lengths, `chunk_size` (`16 KiB ..= 256 KiB`), password length (`<= 1024 B`), and `Argon2id` parameters (`19 MiB <= m <= 512 MiB` client / policy-capped, `t <= 16`, `p <= 8`) **before** any heap allocation. Any server-side `Argon2id` (login auth only) enforces bounded concurrency semaphore + HTTP `429 Too Many Requests`.

---

## 4. Explicit Anti-Goals (Hard Rejections)

`MS-PQV v1` explicitly **rejects and forbids**:
1. Inventing custom cryptographic primitives, modifying standard primitives, or inventing ad-hoc KEM combiners outside `X-Wing` and `NIST SP 800-227 §4.6.2`.
2. Any chaos-based cryptography, QTM, Lorenz, DFF, or homebrew LWE constructions.
3. Timestamp-derived nonces or caller-controlled randomness in production APIs.
4. Custom interactive ratchets (`MQR1` is Reserved only).
5. Free-form JSON signing or unvalidated trailing bytes on the wire.
6. Plaintext Shamir shares on any server, or deriving signing keys from `JWT_SECRET`.
7. Weakening `Argon2id` below OWASP floors, shortening nonces/tags, or buffering whole files in `MQC1`.
8. Unsubstantiated claims of FIPS 140-3, CNSA 2.0, "unbreakable", "AI-proof", or "audited" status, or invented benchmark numbers.

---

## 5. Program Acceptance Criteria (Batches 0 – 5)

| Gate / Batch | Mandatory Acceptance Criteria |
| :--- | :--- |
| **Batch 0 (Structure & Threat Model)** | Standalone package moved to `packages/ms-pqv/` with zero `crypto/crypto/` nesting; `hybrid_pq_channel.py`, `__pycache__/`, `.pytest_cache/` removed; baseline 85 Python tests (`ms_pqv`) pass; `THREAT_MODEL.md` reviewed & approved. |
| **Batch 1 (Core Spec + `MQN1` + `MQG1`)** | Unambiguous byte-level `MS_PQV_V1_SPEC.md` covering primitives, suite IDs, domain separation, `LocalPolicy`, `MQN1-KEM`, `MQN1-Sym`, `MQG1`, and `MQR1 (Reserved)`; zero ambiguity between Python and Rust implementers; reviewed & approved. |
| **Batch 2 (`MQP1` + `MQC1` Spec)** | Unambiguous byte-level spec for `MQP1` (key hierarchy, OWASP `Argon2id`, `ASK`, `OS Pepper`, `Recovery Kit`, Bucket Padding) and `MQC1` (`~64 KiB` streaming, per-chunk + chain commitments, One-Pass Transactional + Two-Pass, `> 64 KiB` automatic handoff); reviewed & approved. |
| **Batch 3 (Python Oracle `ms_pqv` + Vectors)** | Complete `ms_pqv` reference implementation matching `MS_PQV_V1_SPEC.md`; official `xwing_v1.json` KATs pass; deterministic `ms_pqv_v1_vectors.json` generated (positive + negative vectors for every format & attack mode) via `testkit` only; 100% pytest pass. |
| **Batch 4 (Rust Spike + `ms-pqv-core` / `ms-pqv`)** | Real compiler spike verified on Native + `wasm32` + Mobile targets; `#![forbid(unsafe_code)]`; byte-for-byte match against `xwing_v1.json` AND `ms_pqv_v1_vectors.json`; all negative tests pass; `MQC1` measured `O(1)` working memory (`~64 KiB` + fixed overhead) on `>= 512 MiB` input via `dhat`/Max RSS; reproducible `criterion` benchmarks recorded; `cargo-fuzz` harnesses zero-crash; `testkit` compile-blocked in production release builds. |
| **Batch 5 (WASM + UniFFI + Mulverse Safe Integration + Audit Readiness)** | `@mulverse/ms-pqv` (WASM) and `@mulverse/ms-pqv-mobile` (UniFFI) pass `ms_pqv_v1_vectors.json` byte-for-byte; Mulverse Safe migrated (`legacy-crypto.ts` replaced, `vault-store.ts` & `AutofillVaultStore.kt` hardened, `mobile_repo.rs` decoupled from `JWT_SECRET`, `safe-agent` persistent anti-rollback, `license_runtime.rs` dual-verify/no-downgrade); constant-time checks run; `AUDIT_READINESS.md` completed for independent third-party audit. |
