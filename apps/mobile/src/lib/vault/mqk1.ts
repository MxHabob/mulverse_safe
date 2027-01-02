export const MQK1_MAGIC_HEX = "4d514b31";
export const MQK1_VERSION_HEX = "01";
export const MQK1_FAMILY_XWING = "01";
export const MQK1_FAMILY_COMPOSITE_MAX = "02";

// 4 B magic + 1 B version + 1 B family + pk_raw
export const MQK1_XWING_HEX_LENGTH = 2444;
export const MQK1_COMPOSITE_MAX_HEX_LENGTH = 3212;

const MQK1_XWING_PREFIX = `${MQK1_MAGIC_HEX}${MQK1_VERSION_HEX}${MQK1_FAMILY_XWING}`;
const MQK1_COMPOSITE_MAX_PREFIX = `${MQK1_MAGIC_HEX}${MQK1_VERSION_HEX}${MQK1_FAMILY_COMPOSITE_MAX}`;

export function isValidMqk1PublicKeyHex(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(normalized)) return false;
  if (normalized.length === MQK1_XWING_HEX_LENGTH) {
    return normalized.startsWith(MQK1_XWING_PREFIX);
  }
  if (normalized.length === MQK1_COMPOSITE_MAX_HEX_LENGTH) {
    return normalized.startsWith(MQK1_COMPOSITE_MAX_PREFIX);
  }
  return false;
}
