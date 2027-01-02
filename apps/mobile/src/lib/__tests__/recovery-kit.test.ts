import { describe, expect, test } from "bun:test";
import {
  decodeAccountSecretKey,
  encodeAccountSecretKey,
  parseOptionalAccountSecretKey,
  parseRecoveryKitJson,
  resolveRecoveryKitForm,
} from "../vault/recovery-kit";

const vaultId = "11111111-2222-4333-8444-555555555555";
const exportedKitJson = JSON.stringify({
  v: 1,
  vaultId,
  keyVersion: 3,
  identityMqv1Hex: "ab".repeat(32),
  recoveryEnvelopeB64: "TVFQMQEBc2FtcGxl",
});

describe("MQP1 recovery kit parsing", () => {
  test("extracts vaultId, keyVersion, and envelope from full exported kit JSON", () => {
    expect(parseRecoveryKitJson(`\uFEFF  ${exportedKitJson}  `)).toEqual({
      vaultId,
      keyVersion: 3,
      recoveryEnvelopeB64: "TVFQMQEBc2FtcGxl",
    });
  });

  test("accepts numeric strings for keyVersion", () => {
    const parsed = parseRecoveryKitJson(
      JSON.stringify({
        vaultId,
        keyVersion: "7",
        recoveryEnvelopeB64: "TVFQMQEBc2FtcGxl",
      }),
    );
    expect(parsed?.keyVersion).toBe(7);
  });

  test("rejects malformed JSON and incomplete kit fields", () => {
    expect(parseRecoveryKitJson("TVFQMQEBc2FtcGxl")).toBeNull();
    expect(parseRecoveryKitJson("{not json")).toBeNull();
    expect(
      parseRecoveryKitJson(
        JSON.stringify({ vaultId, keyVersion: 0, recoveryEnvelopeB64: "x" }),
      ),
    ).toBeNull();
    expect(
      parseRecoveryKitJson(
        JSON.stringify({ vaultId, keyVersion: 1, recoveryEnvelopeB64: "" }),
      ),
    ).toBeNull();
    expect(parseRecoveryKitJson(JSON.stringify({ keyVersion: 1 }))).toBeNull();
  });

  test("prefers parsed kit JSON over manual fields and falls back for raw envelope", () => {
    expect(
      resolveRecoveryKitForm({
        envelope: exportedKitJson,
        vaultId: "ignored",
        keyVersion: "99",
      }),
    ).toEqual({
      vaultId,
      keyVersion: 3,
      recoveryEnvelopeB64: "TVFQMQEBc2FtcGxl",
    });

    expect(
      resolveRecoveryKitForm({
        envelope: " TVFQMQEBc2FtcGxl ",
        vaultId: ` ${vaultId} `,
        keyVersion: " 2 ",
      }),
    ).toEqual({
      vaultId,
      keyVersion: 2,
      recoveryEnvelopeB64: "TVFQMQEBc2FtcGxl",
    });
  });

  test("rejects malformed JSON envelopes instead of treating them as Base64", () => {
    expect(
      resolveRecoveryKitForm({
        envelope: "{not json",
        vaultId,
        keyVersion: "1",
      }),
    ).toBeNull();
  });
});

describe("MS-PQV v1 Account Secret Key (ASK) helpers", () => {
  const vectorAskHex =
    "80a7af79878c8580bb86fbfd65e0fe6827d990c5916df00da66c3ee1e6ffac32";
  const vectorAskCode =
    "MSPQV-AK1-QCT2-66MH-RSCY-BO4G-7P6W-LYH6-NAT5-TEGF-SFW7-ADNG-NQ7O-DZX7-VQZA-IPGJ-EM";
  const vectorAskBytes = Uint8Array.from(
    vectorAskHex.match(/.{2}/g)!.map((b) => Number.parseInt(b, 16)),
  );
  const vectorAskB64 = btoa(String.fromCharCode(...vectorAskBytes));

  test("encodes and decodes official MS-PQV v1 ASK vector", async () => {
    expect(await encodeAccountSecretKey(vectorAskBytes)).toBe(vectorAskCode);
    expect(await decodeAccountSecretKey(vectorAskCode)).toEqual(vectorAskBytes);
    expect(
      await decodeAccountSecretKey(
        `  ${vectorAskCode.toLowerCase().replaceAll("-", " ")}  `,
      ),
    ).toEqual(vectorAskBytes);
  });

  test("rejects modified ASK checksum character and non-canonical trailing bits", async () => {
    const tamperedChecksum =
      vectorAskCode.slice(0, -2) +
      (vectorAskCode.at(-2) === "E" ? "F" : "E") +
      vectorAskCode.slice(-1);
    await expect(decodeAccountSecretKey(tamperedChecksum)).rejects.toThrow(
      /checksum/i,
    );

    const nonCanonical =
      vectorAskCode.slice(0, -1) + (vectorAskCode.endsWith("M") ? "N" : "M");
    await expect(decodeAccountSecretKey(nonCanonical)).rejects.toThrow(
      /trailing bits/i,
    );
  });

  test("parseOptionalAccountSecretKey handles empty, ASK code, hex, Base64, and invalid inputs", async () => {
    expect(await parseOptionalAccountSecretKey("")).toBeNull();
    expect(await parseOptionalAccountSecretKey("   ")).toBeNull();
    expect(await parseOptionalAccountSecretKey(vectorAskCode)).toEqual(
      vectorAskBytes,
    );
    expect(await parseOptionalAccountSecretKey(vectorAskHex)).toEqual(
      vectorAskBytes,
    );
    expect(await parseOptionalAccountSecretKey(vectorAskB64)).toEqual(
      vectorAskBytes,
    );
    await expect(parseOptionalAccountSecretKey("not-a-key")).rejects.toThrow();
    await expect(
      parseOptionalAccountSecretKey(btoa("too-short")),
    ).rejects.toThrow();
  });
});
