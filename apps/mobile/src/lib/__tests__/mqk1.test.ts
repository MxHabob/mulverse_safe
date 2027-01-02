import { describe, expect, test } from "bun:test";
import {
  isValidMqk1PublicKeyHex,
  MQK1_COMPOSITE_MAX_HEX_LENGTH,
  MQK1_XWING_HEX_LENGTH,
} from "../vault/mqk1";

const validXWing = "4d514b310101" + "a".repeat(MQK1_XWING_HEX_LENGTH - 12);
const validComposite =
  "4d514b310102" + "b".repeat(MQK1_COMPOSITE_MAX_HEX_LENGTH - 12);

describe("MQK1 public key validation", () => {
  test("accepts valid X-Wing and Composite-Max MQK1 blobs (case-insensitive)", () => {
    expect(isValidMqk1PublicKeyHex(validXWing)).toBe(true);
    expect(isValidMqk1PublicKeyHex(validComposite)).toBe(true);
    expect(isValidMqk1PublicKeyHex(` ${validXWing.toUpperCase()} `)).toBe(true);
  });

  test("rejects wrong prefix, family/length mismatch, short keys, and non-hex", () => {
    expect(isValidMqk1PublicKeyHex("")).toBe(false);
    expect(isValidMqk1PublicKeyHex("4d514b31")).toBe(false);
    expect(
      isValidMqk1PublicKeyHex(
        "4d514b310101" + "a".repeat(MQK1_XWING_HEX_LENGTH - 13),
      ),
    ).toBe(false);
    expect(
      isValidMqk1PublicKeyHex(
        "4d514b310102" + "a".repeat(MQK1_XWING_HEX_LENGTH - 12),
      ),
    ).toBe(false);
    expect(
      isValidMqk1PublicKeyHex(
        "4d514b310101" + "b".repeat(MQK1_COMPOSITE_MAX_HEX_LENGTH - 12),
      ),
    ).toBe(false);
    expect(
      isValidMqk1PublicKeyHex(
        "4e514b310101" + "a".repeat(MQK1_XWING_HEX_LENGTH - 12),
      ),
    ).toBe(false);
    expect(
      isValidMqk1PublicKeyHex(
        "4d514b310101" + "z".repeat(MQK1_XWING_HEX_LENGTH - 12),
      ),
    ).toBe(false);
  });
});
