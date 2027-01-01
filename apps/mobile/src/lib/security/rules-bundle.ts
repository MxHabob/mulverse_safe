/**
 * Fail-closed MS-PQV v1 verification for signed mobile protection rule bundles.
 *
 * Verifies the `MQG1` hybrid signature (`Ed25519 + ML-DSA-65`) over
 * `rules_json` under the `mobile.rules.bundle` domain with mandatory signed
 * time bounds, validates the signer key id, and pins the first accepted
 * verification key in OS secure storage (trust-on-first-use).
 */

import type { SignedRuleBundle } from "@safe/sdk";
import { getSecureItem, setSecureItem } from "@/lib/api/storage";
import {
  applySignedRuleOverlay,
  type DynamicRuleOverlay,
} from "@/lib/local-review";
import {
  DOMAIN_MOBILE_RULES,
  base64ToBytes,
  bytesToHex,
  hexToBytes,
  verifyMqg1Hex,
} from "@/lib/vault/vault-crypto";

const PINNED_RULES_KEY_STORAGE = "safe_mobile_rules_verify_key_mqv1_v1";
const PINNED_RULES_COUNTER_STORAGE = "safe_mobile_rules_min_counter_v1";

export function parseRuleBundleOverlay(
  rulesJson: string,
  fallbackVersion: string,
): DynamicRuleOverlay {
  const parsed = JSON.parse(rulesJson) as {
    version?: unknown;
    blocked_domains?: unknown;
    scam_keywords?: unknown;
  };
  const blockedDomains = Array.isArray(parsed.blocked_domains)
    ? parsed.blocked_domains.filter((v): v is string => typeof v === "string")
    : [];
  const scamKeywords = Array.isArray(parsed.scam_keywords)
    ? parsed.scam_keywords.filter((v): v is string => typeof v === "string")
    : [];
  return {
    version:
      parsed.version !== undefined ? String(parsed.version) : fallbackVersion,
    blockedDomains,
    scamKeywords,
  };
}

export async function verifySignedRuleBundle(
  bundle: SignedRuleBundle,
): Promise<SignedRuleBundle> {
  const signatureHex = bundle.signature_mqg1?.trim();
  const verificationKeyHex = bundle.verification_key_mqv1?.trim().toLowerCase();
  if (!signatureHex || !verificationKeyHex) {
    throw new Error(
      "Rule bundle is missing an MS-PQV MQG1 signature or verification key",
    );
  }
  if (!signatureHex.toLowerCase().startsWith("4d514731")) {
    // "MQG1" hex prefix: reject non-MQG1 blobs masquerading as hybrid signatures.
    throw new Error("Rule bundle signature is not an MQG1 blob");
  }
  const verificationBlob = hexToBytes(verificationKeyHex);
  if (verificationBlob.length === 0) {
    throw new Error("Rule bundle verification key is empty");
  }

  let parsedRules: unknown;
  try {
    parsedRules = JSON.parse(bundle.rules_json);
  } catch {
    throw new Error("Rule bundle rules_json is invalid JSON");
  }
  if (typeof parsedRules !== "object" || parsedRules === null) {
    throw new Error("Rule bundle rules_json must be a JSON object");
  }
  const declaredVersion = (parsedRules as { version?: unknown }).version;
  if (
    declaredVersion !== undefined &&
    String(declaredVersion) !== bundle.version
  ) {
    throw new Error("Rule bundle rules_json version mismatch");
  }

  const pinned = await getSecureItem(PINNED_RULES_KEY_STORAGE);
  if (pinned && pinned.trim().toLowerCase() !== verificationKeyHex) {
    throw new Error(
      "Rule bundle verification key does not match the pinned key",
    );
  }

  const storedCounterRaw = await getSecureItem(PINNED_RULES_COUNTER_STORAGE);
  const storedMinCounter = storedCounterRaw
    ? Math.max(1, Number.parseInt(storedCounterRaw, 10) || 1)
    : 1;

  const metadata = await verifyMqg1Hex({
    verificationBlob,
    signatureHex,
    payload: new TextEncoder().encode(bundle.rules_json),
    domain: DOMAIN_MOBILE_RULES,
    nowUnix: Math.floor(Date.now() / 1000),
    maxClockSkewSecs: 60,
    requireTimeBounds: true,
    minCounter: storedMinCounter,
    policy: "standard",
  });
  if (metadata.domainPurpose !== DOMAIN_MOBILE_RULES) {
    throw new Error("Rule bundle signature domain mismatch");
  }
  if (metadata.counter === null || metadata.counter < storedMinCounter) {
    throw new Error("Rule bundle signature counter rollback detected");
  }
  const keyIdHex = bytesToHex(base64ToBytes(metadata.keyIdB64));
  if (keyIdHex.toLowerCase() !== bundle.public_key_id.trim().toLowerCase()) {
    throw new Error("Rule bundle public_key_id does not match signer key id");
  }

  if (!pinned) {
    await setSecureItem(PINNED_RULES_KEY_STORAGE, verificationKeyHex);
  }
  if (metadata.counter > storedMinCounter || !storedCounterRaw) {
    await setSecureItem(PINNED_RULES_COUNTER_STORAGE, String(metadata.counter));
  }

  const overlay = parseRuleBundleOverlay(bundle.rules_json, bundle.version);
  applySignedRuleOverlay(overlay);
  return bundle;
}
