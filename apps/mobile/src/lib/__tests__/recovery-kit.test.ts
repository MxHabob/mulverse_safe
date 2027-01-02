import { describe, expect, test } from "bun:test";
import {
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
