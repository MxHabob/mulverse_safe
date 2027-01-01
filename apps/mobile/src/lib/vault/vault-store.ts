import Constants, { ExecutionEnvironment } from "expo-constants";
import * as Crypto from "expo-crypto";
import * as LocalAuthentication from "expo-local-authentication";
import * as SecureStore from "expo-secure-store";
import * as SQLite from "expo-sqlite";
import { syncCredentialsToSystemAutofill } from "./autofill-bridge";
import {
  type DerivedVaultKeys,
  type VaultRootBundle,
  base64ToBytes,
  bytesToBase64,
  createVaultRootBundle,
  decodeVaultRootBundle,
  deriveVaultKeysNative,
  encodeVaultRootBundle,
} from "./vault-crypto";

const VAULT_DB_NAME = "safe-vault.db";
const VAULT_KEY_STORAGE = "safe_vault_sqlcipher_key";
const VAULT_SYNC_KEY_STORAGE = "safe_vault_ms_pqv_item_key_v1";
const VAULT_SYNC_EPOCH_STORAGE = "safe_vault_monotonic_epoch_v1";
const VAULT_ROOT_BUNDLE_STORAGE = "safe_vault_root_bundle_v1";
const VAULT_DEVICE_ID_STORAGE = "safe_vault_device_id_v1";
const VAULT_TOMBSTONES_STORAGE = "safe_vault_tombstones_v1";
let cachedRootBundle: VaultRootBundle | null = null;
let cachedDerivedKeys: DerivedVaultKeys | null = null;
let cachedDeviceId: string | null = null;
let vaultSessionUnlocked = false;
const isExpoGo =
  Constants.executionEnvironment === ExecutionEnvironment.StoreClient;

export interface TotpAccount {
  id: string;
  issuer: string;
  account: string;
  secret: string;
  digits: number;
  period: number;
  created_at: number;
}

export interface VaultCredential {
  id: string;
  service: string;
  domain: string;
  username: string;
  password: string;
  created_at: number;
}

export interface VaultNote {
  id: string;
  title: string;
  content: string;
  created_at: number;
}

export interface VaultHealthSummary {
  score: number;
  totalCount: number;
  weakCount: number;
  reusedCount: number;
}

export interface VaultTombstone {
  id: string;
  kind: string;
  deleted_at: number;
}

const memoryTotp: TotpAccount[] = [];
const memoryCreds: VaultCredential[] = [];
const memoryNotes: VaultNote[] = [];
let dbPromise: Promise<SQLite.SQLiteDatabase> | undefined;

export function isVaultSessionUnlocked(): boolean {
  return vaultSessionUnlocked;
}

export async function lockVaultSession(): Promise<void> {
  vaultSessionUnlocked = false;
  cachedRootBundle = null;
  cachedDerivedKeys = null;
  const pending = dbPromise;
  dbPromise = undefined;
  if (pending) {
    try {
      const db = await pending;
      await db.closeAsync();
    } catch {
      // Ignore close errors when locking.
    }
  }
}

export async function getOrCreateVaultDeviceId(): Promise<string> {
  if (cachedDeviceId) return cachedDeviceId;
  if (await SecureStore.isAvailableAsync()) {
    const existing = await SecureStore.getItemAsync(VAULT_DEVICE_ID_STORAGE);
    if (existing && existing.length >= 16) {
      cachedDeviceId = existing;
      return existing;
    }
    const fresh = Crypto.randomUUID();
    await SecureStore.setItemAsync(VAULT_DEVICE_ID_STORAGE, fresh, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    cachedDeviceId = fresh;
    return fresh;
  }
  const ephemeral = Crypto.randomUUID();
  cachedDeviceId = ephemeral;
  return ephemeral;
}

async function openVaultDatabase(): Promise<SQLite.SQLiteDatabase> {
  if (!vaultSessionUnlocked) {
    throw new Error(
      "Vault is locked; authenticate before opening encrypted storage.",
    );
  }
  if (isExpoGo) {
    throw new Error("SQLCipher unavailable in Expo Go");
  }
  if (!(await SecureStore.isAvailableAsync())) {
    throw new Error("SecureStore unavailable");
  }

  let key = await SecureStore.getItemAsync(VAULT_KEY_STORAGE);
  if (!key) {
    const bytes = await Crypto.getRandomBytesAsync(32);
    key = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    await SecureStore.setItemAsync(VAULT_KEY_STORAGE, key, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
  }

  const db = await SQLite.openDatabaseAsync(VAULT_DB_NAME);
  try {
    await db.execAsync(`PRAGMA key = "x'${key}'";`);
    const cipher = await db.getFirstAsync<{ cipher_version?: string }>(
      "PRAGMA cipher_version",
    );
    if (!cipher?.cipher_version) {
      throw new Error("SQLCipher not enabled");
    }

    await db.execAsync(`
      CREATE TABLE IF NOT EXISTS totp_accounts (
        id TEXT PRIMARY KEY NOT NULL,
        issuer TEXT NOT NULL,
        account TEXT NOT NULL,
        secret TEXT NOT NULL,
        digits INTEGER NOT NULL DEFAULT 6,
        period INTEGER NOT NULL DEFAULT 30,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS vault_credentials (
        id TEXT PRIMARY KEY NOT NULL,
        service TEXT NOT NULL,
        domain TEXT NOT NULL,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS vault_notes (
        id TEXT PRIMARY KEY NOT NULL,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
    `);
    return db;
  } catch (err) {
    await db.closeAsync().catch(() => {});
    throw err;
  }
}

async function getVaultDb(): Promise<SQLite.SQLiteDatabase | null> {
  if (!dbPromise) {
    dbPromise = openVaultDatabase();
  }
  try {
    return await dbPromise;
  } catch {
    dbPromise = undefined;
    return null;
  }
}

/**
 * Fail-closed device authentication for vault access.
 * Never returns `true` silently when device screen-lock/biometric security is absent.
 */
export async function authenticateVault(
  promptMessage: string,
): Promise<boolean> {
  try {
    const enrolledLevel = await LocalAuthentication.getEnrolledLevelAsync();
    if (enrolledLevel === LocalAuthentication.SecurityLevel.NONE) {
      // Fail closed: require OS lockscreen / biometric enrollment before unlocking secrets.
      vaultSessionUnlocked = false;
      return false;
    }
    const res = await LocalAuthentication.authenticateAsync({
      promptMessage,
      fallbackLabel: "PIN",
      disableDeviceFallback: false,
    });
    vaultSessionUnlocked = res.success;
    return res.success;
  } catch {
    vaultSessionUnlocked = false;
    return false;
  }
}

/**
 * Load or generate the device's 256-bit `MS-PQV v1` vault item sync key stored
 * strictly in OS-backed `SecureStore` (`WHEN_UNLOCKED_THIS_DEVICE_ONLY`).
 */
export async function getOrCreateVaultItemSyncKey(): Promise<{
  key: Uint8Array;
  keyId: Uint8Array;
}> {
  let hexKey = (await SecureStore.isAvailableAsync())
    ? await SecureStore.getItemAsync(VAULT_SYNC_KEY_STORAGE)
    : null;
  let bytes: Uint8Array;
  if (hexKey && hexKey.length === 64) {
    bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      bytes[i] = Number.parseInt(hexKey.slice(i * 2, i * 2 + 2), 16);
    }
  } else {
    bytes = await Crypto.getRandomBytesAsync(32);
    hexKey = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    if (await SecureStore.isAvailableAsync()) {
      await SecureStore.setItemAsync(VAULT_SYNC_KEY_STORAGE, hexKey, {
        keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
      });
    }
  }
  const keyId = new Uint8Array([
    0x4d, 0x53, 0x56, 0x54, 0x00, 0x00, 0x00, 0x01,
  ]);
  return { key: bytes, keyId };
}

/**
 * Load or create the device's canonical 53-byte `VaultRootBundle` in
 * OS-backed SecureStore (`safe_vault_root_bundle_v1`). The root bundle derives
 * the deterministic `MQV1` vault identity signer and item/stream keys.
 */
export async function getOrCreateVaultRootBundle(): Promise<VaultRootBundle> {
  if (cachedRootBundle) return cachedRootBundle;
  const secureAvailable = await SecureStore.isAvailableAsync().catch(
    () => false,
  );
  if (secureAvailable) {
    const stored = await SecureStore.getItemAsync(VAULT_ROOT_BUNDLE_STORAGE);
    if (stored) {
      try {
        const decoded = decodeVaultRootBundle(base64ToBytes(stored));
        cachedRootBundle = decoded;
        cachedDerivedKeys = null;
        return decoded;
      } catch {
        // Corrupted root bundle: never silently reuse malformed material.
        await SecureStore.deleteItemAsync(VAULT_ROOT_BUNDLE_STORAGE).catch(
          () => {},
        );
      }
    }
  }
  const created = await createVaultRootBundle();
  cachedRootBundle = created;
  cachedDerivedKeys = null;
  if (secureAvailable) {
    await SecureStore.setItemAsync(
      VAULT_ROOT_BUNDLE_STORAGE,
      bytesToBase64(encodeVaultRootBundle(created)),
      { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY },
    );
  }
  return created;
}

/**
 * Derive the complete operational vault key hierarchy (`MQV1` identity signer,
 * item key, stream key, and user KEM) from the persisted `VaultRootBundle`.
 */
export async function getOrCreateDerivedVaultKeys(): Promise<{
  rootBundle: VaultRootBundle;
  derived: DerivedVaultKeys;
}> {
  const rootBundle = await getOrCreateVaultRootBundle();
  if (
    cachedDerivedKeys &&
    cachedRootBundle &&
    cachedRootBundle === rootBundle
  ) {
    return { rootBundle, derived: cachedDerivedKeys };
  }
  const derived = await deriveVaultKeysNative(rootBundle);
  cachedDerivedKeys = derived;
  return { rootBundle, derived };
}

/**
 * Persist a restored `VaultRootBundle` (from an `MQP1` Recovery Kit) in
 * OS-backed SecureStore, clear in-memory caches, and reset the rollback anchor
 * so the subsequent verified fetch re-pins the signed server head.
 */
export async function replaceVaultRootBundle(
  bundle: VaultRootBundle,
): Promise<void> {
  const encoded = bytesToBase64(encodeVaultRootBundle(bundle));
  const secureAvailable = await SecureStore.isAvailableAsync().catch(
    () => false,
  );
  if (secureAvailable) {
    await SecureStore.setItemAsync(VAULT_ROOT_BUNDLE_STORAGE, encoded, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    await SecureStore.setItemAsync(VAULT_SYNC_EPOCH_STORAGE, "0", {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
  }
  cachedRootBundle = bundle;
  cachedDerivedKeys = null;
}

export async function upsertTotpAccountWithId(
  item: TotpAccount,
): Promise<void> {
  const db = await getVaultDb();
  if (!db) {
    const idx = memoryTotp.findIndex((i) => i.id === item.id);
    if (idx !== -1) memoryTotp[idx] = item;
    else memoryTotp.unshift(item);
    return;
  }
  await db.runAsync(
    "INSERT OR REPLACE INTO totp_accounts (id, issuer, account, secret, digits, period, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    [
      item.id,
      item.issuer,
      item.account,
      item.secret,
      item.digits,
      item.period,
      item.created_at,
    ],
  );
}

export async function upsertCredentialWithId(
  item: VaultCredential,
): Promise<void> {
  const db = await getVaultDb();
  if (!db) {
    const idx = memoryCreds.findIndex((i) => i.id === item.id);
    if (idx !== -1) memoryCreds[idx] = item;
    else memoryCreds.unshift(item);
    void syncCredentialsToSystemAutofill(memoryCreds);
    return;
  }
  await db.runAsync(
    "INSERT OR REPLACE INTO vault_credentials (id, service, domain, username, password, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    [
      item.id,
      item.service,
      item.domain,
      item.username,
      item.password,
      item.created_at,
    ],
  );
  const all = await db.getAllAsync<VaultCredential>(
    "SELECT id, service, domain, username, password, created_at FROM vault_credentials ORDER BY created_at DESC",
  );
  void syncCredentialsToSystemAutofill(all);
}

export async function upsertVaultNoteWithId(note: VaultNote): Promise<void> {
  const db = await getVaultDb();
  if (!db) {
    const idx = memoryNotes.findIndex((i) => i.id === note.id);
    if (idx !== -1) memoryNotes[idx] = note;
    else memoryNotes.unshift(note);
    return;
  }
  await db.runAsync(
    "INSERT OR REPLACE INTO vault_notes (id, title, content, created_at) VALUES (?, ?, ?, ?)",
    [note.id, note.title, note.content, note.created_at],
  );
}

export async function listVaultTombstones(): Promise<VaultTombstone[]> {
  const secureAvailable = await SecureStore.isAvailableAsync().catch(
    () => false,
  );
  if (!secureAvailable) return [];
  const raw = await SecureStore.getItemAsync(VAULT_TOMBSTONES_STORAGE);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is VaultTombstone =>
        typeof item === "object" &&
        item !== null &&
        typeof (item as VaultTombstone).id === "string" &&
        typeof (item as VaultTombstone).kind === "string" &&
        typeof (item as VaultTombstone).deleted_at === "number",
    );
  } catch {
    return [];
  }
}

export async function recordVaultTombstone(
  id: string,
  kind: string,
): Promise<void> {
  const secureAvailable = await SecureStore.isAvailableAsync().catch(
    () => false,
  );
  if (!secureAvailable) return;
  const existing = await listVaultTombstones();
  if (existing.some((t) => t.id === id)) return;
  const next = [...existing, { id, kind, deleted_at: Date.now() }];
  await SecureStore.setItemAsync(
    VAULT_TOMBSTONES_STORAGE,
    JSON.stringify(next),
    { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY },
  );
}

/**
 * Remove tombstones that a committed vault sync has already persisted to the
 * server. SecureStore values are capped at 2 KiB, so synced tombstones must be
 * dropped after success to leave room for future deletions.
 */
export async function clearVaultTombstones(ids: string[]): Promise<void> {
  const secureAvailable = await SecureStore.isAvailableAsync().catch(
    () => false,
  );
  if (!secureAvailable) return;
  const existing = await listVaultTombstones();
  if (existing.length === 0) return;
  const synced = new Set(ids);
  const remaining = existing.filter((t) => !synced.has(t.id));
  if (remaining.length === existing.length) return;
  if (remaining.length === 0) {
    await SecureStore.deleteItemAsync(VAULT_TOMBSTONES_STORAGE).catch(() => {});
    return;
  }
  await SecureStore.setItemAsync(
    VAULT_TOMBSTONES_STORAGE,
    JSON.stringify(remaining),
    { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY },
  );
}

export async function getLocalVaultEpochAnchor(): Promise<number> {
  if (!(await SecureStore.isAvailableAsync())) return 0;
  const raw = await SecureStore.getItemAsync(VAULT_SYNC_EPOCH_STORAGE);
  const parsed = raw ? Number.parseInt(raw, 10) : 0;
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

export async function advanceLocalVaultEpochAnchor(
  epoch: number,
): Promise<void> {
  if (!(await SecureStore.isAvailableAsync())) return;
  const current = await getLocalVaultEpochAnchor();
  if (epoch > current) {
    await SecureStore.setItemAsync(VAULT_SYNC_EPOCH_STORAGE, String(epoch), {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
  }
}

export async function listTotpAccounts(): Promise<TotpAccount[]> {
  const db = await getVaultDb();
  if (!db) return [...memoryTotp];
  return db.getAllAsync<TotpAccount>(
    "SELECT id, issuer, account, secret, digits, period, created_at FROM totp_accounts ORDER BY created_at DESC",
  );
}

export async function addTotpAccount(
  input: Omit<TotpAccount, "id" | "created_at">,
): Promise<TotpAccount> {
  const item: TotpAccount = {
    ...input,
    id: Crypto.randomUUID(),
    created_at: Date.now(),
  };
  const db = await getVaultDb();
  if (!db) {
    memoryTotp.unshift(item);
    return item;
  }
  await db.runAsync(
    "INSERT INTO totp_accounts (id, issuer, account, secret, digits, period, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    [
      item.id,
      item.issuer,
      item.account,
      item.secret,
      item.digits,
      item.period,
      item.created_at,
    ],
  );
  return item;
}

export async function deleteTotpAccount(id: string): Promise<void> {
  const db = await getVaultDb();
  if (!db) {
    const idx = memoryTotp.findIndex((i) => i.id === id);
    if (idx !== -1) memoryTotp.splice(idx, 1);
    await recordVaultTombstone(id, "totp");
    return;
  }
  await db.runAsync("DELETE FROM totp_accounts WHERE id = ?", [id]);
  await recordVaultTombstone(id, "totp");
}

export async function listCredentials(): Promise<VaultCredential[]> {
  const db = await getVaultDb();
  const rows = !db
    ? [...memoryCreds]
    : await db.getAllAsync<VaultCredential>(
        "SELECT id, service, domain, username, password, created_at FROM vault_credentials ORDER BY created_at DESC",
      );
  void syncCredentialsToSystemAutofill(rows);
  return rows;
}

export async function addCredential(
  input: Omit<VaultCredential, "id" | "created_at">,
): Promise<VaultCredential> {
  const item: VaultCredential = {
    ...input,
    id: Crypto.randomUUID(),
    created_at: Date.now(),
  };
  const db = await getVaultDb();
  if (!db) {
    memoryCreds.unshift(item);
    void syncCredentialsToSystemAutofill(memoryCreds);
    return item;
  }
  await db.runAsync(
    "INSERT INTO vault_credentials (id, service, domain, username, password, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    [
      item.id,
      item.service,
      item.domain,
      item.username,
      item.password,
      item.created_at,
    ],
  );
  const all = await db.getAllAsync<VaultCredential>(
    "SELECT id, service, domain, username, password, created_at FROM vault_credentials ORDER BY created_at DESC",
  );
  void syncCredentialsToSystemAutofill(all);
  return item;
}

export async function deleteCredential(id: string): Promise<void> {
  const db = await getVaultDb();
  if (!db) {
    const idx = memoryCreds.findIndex((i) => i.id === id);
    if (idx !== -1) memoryCreds.splice(idx, 1);
    await recordVaultTombstone(id, "password");
    void syncCredentialsToSystemAutofill(memoryCreds);
    return;
  }
  await db.runAsync("DELETE FROM vault_credentials WHERE id = ?", [id]);
  await recordVaultTombstone(id, "password");
  const all = await db.getAllAsync<VaultCredential>(
    "SELECT id, service, domain, username, password, created_at FROM vault_credentials ORDER BY created_at DESC",
  );
  void syncCredentialsToSystemAutofill(all);
}

export async function listVaultNotes(): Promise<VaultNote[]> {
  const db = await getVaultDb();
  if (!db) return [...memoryNotes];
  return db.getAllAsync<VaultNote>(
    "SELECT id, title, content, created_at FROM vault_notes ORDER BY created_at DESC",
  );
}

export async function addVaultNote(
  input: Omit<VaultNote, "id" | "created_at">,
): Promise<VaultNote> {
  const note: VaultNote = {
    ...input,
    id: Crypto.randomUUID(),
    created_at: Date.now(),
  };
  const db = await getVaultDb();
  if (!db) {
    memoryNotes.unshift(note);
    return note;
  }
  await db.runAsync(
    "INSERT INTO vault_notes (id, title, content, created_at) VALUES (?, ?, ?, ?)",
    [note.id, note.title, note.content, note.created_at],
  );
  return note;
}

export async function deleteVaultNote(id: string): Promise<void> {
  const db = await getVaultDb();
  if (!db) {
    const idx = memoryNotes.findIndex((i) => i.id === id);
    if (idx !== -1) memoryNotes.splice(idx, 1);
    await recordVaultTombstone(id, "note");
    return;
  }
  await db.runAsync("DELETE FROM vault_notes WHERE id = ?", [id]);
  await recordVaultTombstone(id, "note");
}

export async function generateStrongPassword(
  length = 18,
  includeSymbols = true,
): Promise<string> {
  const alphaNum = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const symbols = "!@#$%^&*-_=+";
  const charset = includeSymbols ? `${alphaNum}${symbols}` : alphaNum;
  const maxUnbiased = Math.floor(256 / charset.length) * charset.length;
  const out: string[] = [];
  while (out.length < length) {
    const chunk = await Crypto.getRandomBytesAsync(
      Math.max(16, (length - out.length) * 2),
    );
    for (const byte of chunk) {
      if (byte >= maxUnbiased) continue;
      out.push(charset[byte % charset.length] ?? "");
      if (out.length === length) break;
    }
  }
  return out.join("");
}

export function isStrongPassword(password: string): boolean {
  return (
    password.length >= 12 &&
    /[A-Z]/.test(password) &&
    /[a-z]/.test(password) &&
    /\d/.test(password)
  );
}

export function analyzeVaultHealth(
  creds: VaultCredential[],
): VaultHealthSummary {
  if (creds.length === 0) {
    return { score: 100, totalCount: 0, weakCount: 0, reusedCount: 0 };
  }
  let weakCount = 0;
  const counts = new Map<string, number>();
  for (const c of creds) {
    if (!isStrongPassword(c.password)) weakCount += 1;
    counts.set(c.password, (counts.get(c.password) ?? 0) + 1);
  }
  let reusedCount = 0;
  for (const count of counts.values()) {
    if (count > 1) reusedCount += count;
  }
  const penalty = weakCount * 20 + reusedCount * 15;
  const score = Math.max(
    0,
    Math.min(100, 100 - Math.round(penalty / creds.length)),
  );
  return { score, totalCount: creds.length, weakCount, reusedCount };
}
