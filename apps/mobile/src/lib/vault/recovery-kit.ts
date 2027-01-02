export interface ParsedRecoveryKitJson {
  vaultId: string;
  keyVersion: number;
  recoveryEnvelopeB64: string;
}

export interface RecoveryKitFormInput {
  envelope: string;
  vaultId: string;
  keyVersion: string;
}

export interface ResolvedRecoveryKit {
  recoveryEnvelopeB64: string;
  vaultId: string;
  keyVersion: number;
}

function parsePositiveInteger(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isInteger(value) && value >= 1 ? value : null;
  }
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const parsed = Number.parseInt(value.trim(), 10);
    return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : null;
  }
  return null;
}

export function parseRecoveryKitJson(
  input: string,
): ParsedRecoveryKitJson | null {
  const trimmed = input.replace(/^\uFEFF/, "").trim();
  if (!trimmed.startsWith("{")) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const record = parsed as Record<string, unknown>;
  const vaultId =
    typeof record.vaultId === "string" ? record.vaultId.trim() : "";
  const recoveryEnvelopeB64 =
    typeof record.recoveryEnvelopeB64 === "string"
      ? record.recoveryEnvelopeB64.trim()
      : "";
  const keyVersion = parsePositiveInteger(record.keyVersion);
  if (!vaultId || !recoveryEnvelopeB64 || keyVersion === null) return null;
  return { vaultId, keyVersion, recoveryEnvelopeB64 };
}

export function resolveRecoveryKitForm(
  input: RecoveryKitFormInput,
): ResolvedRecoveryKit | null {
  const trimmedEnvelope = input.envelope.replace(/^\uFEFF/, "").trim();
  const looksLikeJson = trimmedEnvelope.startsWith("{");
  const parsed = parseRecoveryKitJson(input.envelope);
  if (looksLikeJson && !parsed) return null;

  const recoveryEnvelopeB64 = parsed?.recoveryEnvelopeB64 ?? trimmedEnvelope;
  const vaultId = parsed?.vaultId ?? input.vaultId.trim();
  const keyVersion =
    parsed?.keyVersion ?? parsePositiveInteger(input.keyVersion.trim());
  if (!recoveryEnvelopeB64 || !vaultId || keyVersion === null) return null;
  return { recoveryEnvelopeB64, vaultId, keyVersion };
}
