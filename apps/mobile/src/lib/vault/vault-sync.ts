/**
 * End-to-end MS-PQV v1 zero-knowledge vault sync:
 * - Fetches and verifies the current server vault state before syncing so a
 *   stale local rollback anchor (e.g. failed post-commit response) recovers
 *   without weakening rollback protection.
 * - Merges server-only rows instead of dropping them, then encrypts each local
 *   item with canonical binary `VaultItemAad`.
 * - Computes canonical Merkle root over the exact post-merge item set.
 * - Signs monotonic `VaultStateHead` with the vault-derived `MQV1` identity.
 * - Verifies the server-returned signed head + Merkle root before advancing
 *   the OS-backed local rollback anchor.
 * - Fails closed when the device's root bundle identity differs from the
 *   server's pinned vault identity (new-device restore not yet supported).
 */

import {
  SafeSdkError,
  unwrap,
  type VaultItemDto,
  type VaultSyncRequest,
  type VaultSyncResponse,
} from "@safe/sdk";
import { api } from "@/lib/api";
import {
  advanceLocalVaultEpochAnchor,
  clearVaultTombstones,
  getLocalVaultEpochAnchor,
  getOrCreateDerivedVaultKeys,
  getOrCreateVaultDeviceId,
  listCredentials,
  listTotpAccounts,
  listVaultNotes,
  listVaultTombstones,
  replaceVaultRootBundle,
  upsertCredentialWithId,
  upsertTotpAccountWithId,
  upsertVaultNoteWithId,
  type TotpAccount,
  type VaultCredential,
  type VaultNote,
} from "./vault-store";
import {
  DOMAIN_VAULT_STATE_HEAD,
  type DerivedVaultKeys,
  type VaultStateHeadWire,
  buildVaultItemAad,
  buildVaultStateHeadBytes,
  bytesToHex,
  bytesToUuid,
  computeVaultMerkleRoot,
  computeVaultStateHeadHashHex,
  deriveVaultKeysNative,
  importVaultRootKitNative,
  openVaultItemNative,
  sealVaultItemNative,
  signMqg1Hex,
  verifyMqg1Hex,
} from "./vault-crypto";

export interface VaultSyncOutcome {
  serverEpoch: number;
  headEpoch: number;
  itemCount: number;
  identityMqv1Hex: string;
  vaultId: string;
  items: VaultItemDto[];
}

interface VerifiedServerState {
  head: VaultStateHeadWire | null;
  currentEpoch: number;
  items: VaultItemDto[];
}

const MAX_SYNC_ATTEMPTS = 2;
const OPAQUE_SERVER_KIND = "opaque";

interface OpaqueVaultEnvelopeV2 {
  v: 2;
  kind: "password" | "note" | "totp";
  data: VaultCredential | VaultNote | TotpAccount;
}

async function verifyServerState(params: {
  response: VaultSyncResponse;
  derived: DerivedVaultKeys;
  identityHex: string;
  orgId: string;
  userId: string;
  vaultId: string;
  keyVersion: number;
  localAnchor: number;
  requireHead: boolean;
}): Promise<VerifiedServerState> {
  const {
    response,
    derived,
    identityHex,
    orgId,
    userId,
    vaultId,
    keyVersion,
    localAnchor,
    requireHead,
  } = params;

  const serverIdentity = response.identity_mqv1_hex?.trim().toLowerCase();
  if (serverIdentity && serverIdentity !== identityHex.toLowerCase()) {
    throw new Error(
      "This device's vault root bundle does not match the server's pinned vault identity. Restore the original vault root bundle before syncing; refusing to overwrite or fork the server vault.",
    );
  }

  const returned = response.signed_vault_head;
  if (!returned) {
    // Once this device has pinned a signed head epoch, silently dropping the
    // signed head is a rollback downgrade and MUST fail closed before any
    // anchor advancement (the server cannot prove it still holds the signed
    // head this device previously observed).
    if (localAnchor > 0) {
      throw new Error(
        "Vault rollback detected: server did not return a signed vault state head",
      );
    }
    if (requireHead) {
      throw new Error("Server did not return a signed vault state head");
    }
    if (serverIdentity) {
      throw new Error(
        "Server has a pinned vault identity but no signed vault state head",
      );
    }
    // Pre-signed-head legacy vaults have no cryptographic rollback anchor yet;
    // rebase onto the server's item-version epoch, then pin a signed head below.
    for (const item of response.items) {
      if (!Number.isSafeInteger(item.version) || item.version < 0) {
        throw new Error("Server vault item has an invalid version");
      }
      if (item.version > response.server_epoch) {
        throw new Error(
          "Server vault epoch is inconsistent with item versions",
        );
      }
    }
    return {
      head: null,
      currentEpoch: response.server_epoch,
      items: response.items,
    };
  }

  if (!serverIdentity) {
    throw new Error("Server vault head is missing pinned identity_mqv1_hex");
  }
  if (
    returned.head.org_id.toLowerCase() !== orgId.toLowerCase() ||
    returned.head.user_id.toLowerCase() !== userId.toLowerCase() ||
    returned.head.vault_id.toLowerCase() !== vaultId.toLowerCase()
  ) {
    throw new Error("Server vault head identity/scope mismatch");
  }
  if (returned.head.key_version !== keyVersion) {
    throw new Error(
      "Server vault key_version does not match local vault root bundle",
    );
  }
  if (returned.head.vault_epoch < localAnchor) {
    throw new Error(
      "Vault rollback detected: server head epoch is behind local anchor",
    );
  }
  const normalizedHead: VaultStateHeadWire = {
    ...returned.head,
    device_id:
      returned.head.device_id?.trim().toLowerCase() ||
      "00000000-0000-0000-0000-000000000000",
    parent_head_hash_hex:
      returned.head.parent_head_hash_hex?.trim().toLowerCase() ||
      "0".repeat(64),
    merkle_root_hex: returned.head.merkle_root_hex.trim().toLowerCase(),
  };
  const returnedHeadBytes = await buildVaultStateHeadBytes(normalizedHead);
  const metadata = await verifyMqg1Hex({
    verificationBlob: derived.identityVerificationBlob,
    signatureHex: returned.mqg1_signature_hex,
    payload: returnedHeadBytes,
    domain: DOMAIN_VAULT_STATE_HEAD,
    nowUnix: null,
    maxClockSkewSecs: 0,
    requireTimeBounds: false,
    policy: "mulverse_vault",
  });
  if (metadata.counter !== normalizedHead.vault_epoch) {
    throw new Error("Vault head signature counter does not match vault_epoch");
  }

  const computedRoot = await computeVaultMerkleRoot(
    response.items.map((item) => ({
      id: item.id,
      version: item.version,
      deleted: item.deleted,
      ciphertext: item.ciphertext,
    })),
  );
  if (
    bytesToHex(computedRoot) !== normalizedHead.merkle_root_hex ||
    response.items.length !== normalizedHead.item_count
  ) {
    throw new Error("Server vault items do not match signed Merkle root");
  }
  if (response.server_epoch < normalizedHead.vault_epoch) {
    throw new Error("Server vault epoch is behind its signed vault head");
  }

  return {
    head: normalizedHead,
    currentEpoch: Math.max(response.server_epoch, normalizedHead.vault_epoch),
    items: response.items,
  };
}

function isEpochConflict(err: unknown): boolean {
  return (
    err instanceof SafeSdkError &&
    err.status === 409 &&
    /epoch conflict/i.test(err.message)
  );
}

export async function syncVaultSnapshot(params: {
  userId: string;
  orgId: string;
}): Promise<VaultSyncOutcome> {
  const { userId, orgId } = params;
  if (!userId || !orgId) {
    throw new Error(
      "Authenticated user/org context is required for vault sync",
    );
  }

  const localAnchor = await getLocalVaultEpochAnchor();
  const { rootBundle, derived } = await getOrCreateDerivedVaultKeys();
  const vaultId = bytesToUuid(rootBundle.vaultId);
  const identityHex = bytesToHex(derived.identityVerificationBlob);

  const [allCreds, allNotes, allTotp, tombstones] = await Promise.all([
    listCredentials(),
    listVaultNotes(),
    listTotpAccounts(),
    listVaultTombstones(),
  ]);

  const rawRecords: Array<{
    id: string;
    kind: "password" | "note" | "totp";
    payload: VaultCredential | VaultNote | TotpAccount;
  }> = [
    ...allCreds.map((c) => ({
      id: c.id,
      kind: "password" as const,
      payload: c,
    })),
    ...allNotes.map((n) => ({ id: n.id, kind: "note" as const, payload: n })),
    ...allTotp.map((a) => ({ id: a.id, kind: "totp" as const, payload: a })),
  ];

  const encoder = new TextEncoder();

  let lastConflict: unknown = null;
  for (let attempt = 1; attempt <= MAX_SYNC_ATTEMPTS; attempt += 1) {
    const stateResponse: VaultSyncResponse = await unwrap(api.getVaultState());
    const serverState = await verifyServerState({
      response: stateResponse,
      derived,
      identityHex,
      orgId,
      userId,
      vaultId,
      keyVersion: rootBundle.keyVersion,
      localAnchor,
      requireHead: false,
    });

    const nextEpoch = serverState.currentEpoch + 1;
    const nowIso = new Date().toISOString();

    // Local active records and tombstones always win for their item ids.
    const localItems = new Map<string, VaultItemDto>();
    for (const rec of rawRecords) {
      // Obfuscate item kind as "opaque" on the wire and inside AAD so the server
      // never learns whether an encrypted entry is a password, note, or TOTP seed.
      const aad = buildVaultItemAad({
        orgId,
        userId,
        itemId: rec.id,
        itemKind: OPAQUE_SERVER_KIND,
        keyVersion: rootBundle.keyVersion,
        itemVersion: nextEpoch,
      });
      const envelope: OpaqueVaultEnvelopeV2 = {
        v: 2,
        kind: rec.kind,
        data: rec.payload,
      };
      const sealed = await sealVaultItemNative({
        derived,
        plaintext: encoder.encode(JSON.stringify(envelope)),
        aad,
      });
      localItems.set(rec.id, {
        id: rec.id,
        kind: OPAQUE_SERVER_KIND,
        ciphertext: sealed.ciphertext,
        nonce: "mqpv-embedded",
        version: nextEpoch,
        deleted: false,
        updated_at: nowIso,
      });
    }
    for (const tomb of tombstones) {
      if (localItems.has(tomb.id)) continue;
      const deletedMs = Number.isFinite(tomb.deleted_at)
        ? tomb.deleted_at
        : Date.now();
      localItems.set(tomb.id, {
        id: tomb.id,
        kind: OPAQUE_SERVER_KIND,
        ciphertext: "MQC1:TOMBSTONE",
        nonce: "tombstone",
        version: nextEpoch,
        deleted: true,
        updated_at: new Date(deletedMs).toISOString(),
      });
    }

    // Preserve server rows the local device does not know about (other device
    // rows or pre-existing legacy rows) verbatim so the signed head commits to
    // the true post-merge vault state rather than dropping data.
    const mergedItems: VaultItemDto[] = [];
    const seenIds = new Set<string>();
    for (const serverItem of serverState.items) {
      if (localItems.has(serverItem.id)) continue;
      if (seenIds.has(serverItem.id)) continue;
      seenIds.add(serverItem.id);
      mergedItems.push({ ...serverItem });
    }
    for (const localItem of localItems.values()) {
      if (seenIds.has(localItem.id)) continue;
      seenIds.add(localItem.id);
      mergedItems.push(localItem);
    }

    const currentEpoch = serverState.currentEpoch;
    const deviceId = await getOrCreateVaultDeviceId();
    const parentHeadHashHex = serverState.head
      ? await computeVaultStateHeadHashHex(serverState.head)
      : "0".repeat(64);
    const head: VaultStateHeadWire = {
      org_id: orgId,
      user_id: userId,
      vault_id: vaultId,
      device_id: deviceId,
      parent_head_hash_hex: parentHeadHashHex,
      vault_epoch: nextEpoch,
      key_version: rootBundle.keyVersion,
      item_count: mergedItems.length,
      merkle_root_hex: bytesToHex(
        await computeVaultMerkleRoot(
          mergedItems.map((item) => ({
            id: item.id,
            version: item.version,
            deleted: item.deleted,
            ciphertext: item.ciphertext,
          })),
        ),
      ),
      updated_at_unix: Math.floor(Date.now() / 1000),
    };
    const headBytes = await buildVaultStateHeadBytes(head);
    const signatureHex = await signMqg1Hex({
      signingBlob: derived.identitySigningBlob,
      payload: headBytes,
      domain: DOMAIN_VAULT_STATE_HEAD,
      counter: nextEpoch,
    });

    const request: VaultSyncRequest = {
      expected_epoch: currentEpoch,
      identity_mqv1_hex: identityHex,
      signed_vault_head: {
        head: {
          org_id: head.org_id,
          user_id: head.user_id,
          vault_id: head.vault_id,
          device_id: head.device_id,
          parent_head_hash_hex: head.parent_head_hash_hex,
          vault_epoch: head.vault_epoch,
          key_version: head.key_version,
          item_count: head.item_count,
          merkle_root_hex: head.merkle_root_hex,
          updated_at_unix: head.updated_at_unix,
        },
        mqg1_signature_hex: signatureHex,
      },
      items: mergedItems,
    };

    let response: VaultSyncResponse;
    try {
      response = await unwrap(api.syncVault({ body: request }));
    } catch (err) {
      if (isEpochConflict(err) && attempt < MAX_SYNC_ATTEMPTS) {
        // Another device advanced the vault between our state read and write.
        // Refetch, verify, merge, and retry once with the new base epoch.
        lastConflict = err;
        continue;
      }
      throw err;
    }

    const verified = await verifyServerState({
      response,
      derived,
      identityHex,
      orgId,
      userId,
      vaultId,
      keyVersion: rootBundle.keyVersion,
      localAnchor,
      requireHead: true,
    });
    const returnedHead = verified.head;
    if (!returnedHead) {
      throw new Error("Server did not return a signed vault state head");
    }
    if (returnedHead.vault_epoch !== nextEpoch) {
      throw new Error(
        "Server returned an unexpected vault head epoch after sync",
      );
    }

    const nextAnchor = Math.max(
      localAnchor,
      returnedHead.vault_epoch,
      response.server_epoch,
    );
    await advanceLocalVaultEpochAnchor(nextAnchor);
    // The server head now commits to every tombstone in this snapshot;
    // drop them from SecureStore so the 2 KiB item cap cannot fill up.
    await clearVaultTombstones(tombstones.map((t) => t.id));
    // Decrypt and persist server-only items so multi-device changes appear locally.
    const serverOnly = serverState.items.filter(
      (item) => !localItems.has(item.id) && !item.deleted,
    );
    if (serverOnly.length > 0) {
      await importServerItemsLocally({
        items: serverOnly,
        derived,
        orgId,
        userId,
        keyVersion: rootBundle.keyVersion,
      });
    }
    return {
      serverEpoch: response.server_epoch,
      headEpoch: returnedHead.vault_epoch,
      itemCount: returnedHead.item_count,
      identityMqv1Hex: identityHex,
      vaultId,
      items: response.items,
    };
  }

  throw lastConflict instanceof Error
    ? lastConflict
    : new Error("Vault sync failed after epoch conflict retry");
}

async function importServerItemsLocally(params: {
  items: VaultItemDto[];
  derived: DerivedVaultKeys;
  orgId: string;
  userId: string;
  keyVersion: number;
}): Promise<{ importedCount: number; skippedCount: number }> {
  const decoder = new TextDecoder();
  let importedCount = 0;
  let skippedCount = 0;

  for (const item of params.items) {
    if (item.deleted || item.ciphertext === "MQC1:TOMBSTONE") {
      skippedCount += 1;
      continue;
    }
    try {
      const aad = buildVaultItemAad({
        orgId: params.orgId,
        userId: params.userId,
        itemId: item.id,
        itemKind: item.kind,
        keyVersion: params.keyVersion,
        itemVersion: item.version,
      });
      const plainBytes = await openVaultItemNative({
        derived: params.derived,
        ciphertext: item.ciphertext,
        aad,
        policy: "mulverse_vault",
      });
      const parsed = JSON.parse(decoder.decode(plainBytes)) as unknown;
      let resolvedKind = item.kind;
      let resolvedPayload: unknown = parsed;

      if (item.kind === OPAQUE_SERVER_KIND) {
        if (
          typeof parsed !== "object" ||
          parsed === null ||
          (parsed as Partial<OpaqueVaultEnvelopeV2>).v !== 2 ||
          typeof (parsed as Partial<OpaqueVaultEnvelopeV2>).data !== "object" ||
          (parsed as Partial<OpaqueVaultEnvelopeV2>).data === null
        ) {
          skippedCount += 1;
          continue;
        }
        const env = parsed as OpaqueVaultEnvelopeV2;
        if (
          env.kind !== "password" &&
          env.kind !== "note" &&
          env.kind !== "totp"
        ) {
          skippedCount += 1;
          continue;
        }
        resolvedKind = env.kind;
        resolvedPayload = env.data;
      }

      if (resolvedKind === "password") {
        await upsertCredentialWithId(resolvedPayload as VaultCredential);
        importedCount += 1;
      } else if (resolvedKind === "note") {
        await upsertVaultNoteWithId(resolvedPayload as VaultNote);
        importedCount += 1;
      } else if (resolvedKind === "totp") {
        await upsertTotpAccountWithId(resolvedPayload as TotpAccount);
        importedCount += 1;
      } else {
        skippedCount += 1;
      }
    } catch {
      skippedCount += 1;
    }
  }
  return { importedCount, skippedCount };
}

/**
 * Restore an encrypted vault onto a new device from an `MQP1` portable Recovery Kit
 * (Master Password + optional Account Secret Key), verify the server's pinned `MQV1`
 * identity, `SignedVaultHead`, and Merkle root, import active items locally, and
 * pin the monotonic rollback anchor.
 */
export async function restoreVaultFromRecoveryKit(params: {
  recoveryEnvelopeB64: string;
  masterPassword: string;
  accountSecretKey?: Uint8Array | null;
  orgId: string;
  userId: string;
  vaultId: string;
  keyVersion: number;
}): Promise<
  VaultSyncOutcome & { importedCount: number; skippedCount: number }
> {
  const bundle = await importVaultRootKitNative(params);
  const derived = await deriveVaultKeysNative(bundle);
  const identityHex = bytesToHex(derived.identityVerificationBlob);

  const stateResponse: VaultSyncResponse = await unwrap(api.getVaultState());
  const verified = await verifyServerState({
    response: stateResponse,
    derived,
    identityHex,
    orgId: params.orgId,
    userId: params.userId,
    vaultId: params.vaultId,
    keyVersion: bundle.keyVersion,
    localAnchor: 0,
    requireHead: true,
  });
  const returnedHead = verified.head;
  if (!returnedHead) {
    throw new Error("Server did not return a signed vault state head");
  }

  await replaceVaultRootBundle(bundle);
  const { importedCount, skippedCount } = await importServerItemsLocally({
    items: verified.items,
    derived,
    orgId: params.orgId,
    userId: params.userId,
    keyVersion: bundle.keyVersion,
  });
  await advanceLocalVaultEpochAnchor(
    Math.max(returnedHead.vault_epoch, stateResponse.server_epoch),
  );

  return {
    serverEpoch: stateResponse.server_epoch,
    headEpoch: returnedHead.vault_epoch,
    itemCount: returnedHead.item_count,
    identityMqv1Hex: identityHex,
    vaultId: params.vaultId,
    items: verified.items,
    importedCount,
    skippedCount,
  };
}
