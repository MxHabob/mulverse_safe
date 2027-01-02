import { describe, expect, test } from "bun:test";
import {
  decodeServerVaultItem,
  encodeOpaqueVaultEnvelope,
  OPAQUE_SERVER_KIND,
  type OpaqueVaultEnvelopeV2,
} from "../vault/vault-item-codec";

const credential = {
  id: "00000000-0000-4000-8000-000000000001",
  service: "Bank",
  domain: "example.sa",
  username: "user@example.sa",
  password: "secret",
  created_at: 1,
};
const note = {
  id: "00000000-0000-4000-8000-000000000002",
  title: "Note",
  content: "private note",
  created_at: 2,
};
const totp = {
  id: "00000000-0000-4000-8000-000000000003",
  issuer: "Bank",
  account: "user@example.sa",
  secret: "JBSWY3DPEHPK3PXP",
  digits: 6,
  period: 30,
  created_at: 3,
};

describe("vault item compatibility and migration codec", () => {
  test("decodes legacy password, note, and totp server items", () => {
    expect(
      decodeServerVaultItem("password", JSON.stringify(credential)),
    ).toEqual({ kind: "password", payload: credential });
    expect(decodeServerVaultItem("note", JSON.stringify(note))).toEqual({
      kind: "note",
      payload: note,
    });
    expect(decodeServerVaultItem("totp", JSON.stringify(totp))).toEqual({
      kind: "totp",
      payload: totp,
    });
  });

  test("decodes opaque OpaqueVaultEnvelopeV2 items for every vault kind", () => {
    for (const [kind, payload] of [
      ["password", credential],
      ["note", note],
      ["totp", totp],
    ] as const) {
      const envelope: OpaqueVaultEnvelopeV2 = { v: 2, kind, data: payload };
      expect(
        decodeServerVaultItem(OPAQUE_SERVER_KIND, JSON.stringify(envelope)),
      ).toEqual({ kind, payload });
    }
  });

  test("round-trips legacy payloads into opaque envelopes without data loss", () => {
    for (const [kind, payload] of [
      ["password", credential],
      ["note", note],
      ["totp", totp],
    ] as const) {
      const encoded = encodeOpaqueVaultEnvelope(kind, payload);
      expect(decodeServerVaultItem(OPAQUE_SERVER_KIND, encoded)).toEqual({
        kind,
        payload,
      });
    }
  });

  test("skips malformed opaque envelopes and unknown item kinds", () => {
    expect(decodeServerVaultItem(OPAQUE_SERVER_KIND, "{invalid")).toBeNull();
    expect(
      decodeServerVaultItem(
        OPAQUE_SERVER_KIND,
        JSON.stringify({ v: 1, kind: "password", data: credential }),
      ),
    ).toBeNull();
    expect(
      decodeServerVaultItem(
        OPAQUE_SERVER_KIND,
        JSON.stringify({ v: 2, kind: "unknown", data: credential }),
      ),
    ).toBeNull();
    expect(
      decodeServerVaultItem(
        OPAQUE_SERVER_KIND,
        JSON.stringify({ v: 2, kind: "password", data: null }),
      ),
    ).toBeNull();
    expect(
      decodeServerVaultItem("unknown", JSON.stringify(credential)),
    ).toBeNull();
  });
});
