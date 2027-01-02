export type VaultItemKind = "password" | "note" | "totp";

export const OPAQUE_SERVER_KIND = "opaque";

export interface OpaqueVaultEnvelopeV2 {
  v: 2;
  kind: VaultItemKind;
  data: unknown;
}

function isVaultItemKind(value: unknown): value is VaultItemKind {
  return value === "password" || value === "note" || value === "totp";
}

export function encodeOpaqueVaultEnvelope(
  kind: VaultItemKind,
  data: unknown,
): string {
  const envelope: OpaqueVaultEnvelopeV2 = { v: 2, kind, data };
  return JSON.stringify(envelope);
}

/**
 * Decodes the decrypted JSON of a server vault item.
 * Supports both legacy plaintext kinds (`password`/`note`/`totp`) and the
 * current opaque wire kind carrying an `OpaqueVaultEnvelopeV2`.
 */
export function decodeServerVaultItem(
  itemKind: string,
  plaintextJson: string,
): { kind: VaultItemKind; payload: unknown } | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(plaintextJson);
  } catch {
    return null;
  }
  if (itemKind === OPAQUE_SERVER_KIND) {
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return null;
    }
    const envelope = parsed as Partial<OpaqueVaultEnvelopeV2>;
    if (
      envelope.v !== 2 ||
      !isVaultItemKind(envelope.kind) ||
      typeof envelope.data !== "object" ||
      envelope.data === null ||
      Array.isArray(envelope.data)
    ) {
      return null;
    }
    return { kind: envelope.kind, payload: envelope.data };
  }
  if (isVaultItemKind(itemKind)) {
    return { kind: itemKind, payload: parsed };
  }
  return null;
}
