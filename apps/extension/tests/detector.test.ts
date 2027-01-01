import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  detectLookalikeDomain,
  inspectFormSubmission,
  isSensitiveActionElement,
} from "../src/detector.js";

describe("Mulverse Safe browser extension detector", () => {
  it("parses both detector.js and content.js as classic MV3 content scripts", () => {
    const detectorSrc = readFileSync(
      resolve(import.meta.dir, "../src/detector.js"),
      "utf8",
    );
    const contentSrc = readFileSync(
      resolve(import.meta.dir, "../src/content.js"),
      "utf8",
    );
    expect(() => new Function(detectorSrc)).not.toThrow();
    expect(() => new Function(contentSrc)).not.toThrow();
  });

  it("detects lookalike homograph domains against Mulverse Pass vault hosts", () => {
    const res = detectLookalikeDomain("paypa1.com", [
      "paypal.com",
      "alrajhibank.com.sa",
    ]);
    expect(res.suspicious).toBe(true);
    expect(res.reason).toBe("vault_domain_impersonation");
    expect(res.matchedDomain).toBe("paypal.com");

    const safe = detectLookalikeDomain("www.paypal.com", ["paypal.com"]);
    expect(safe.suspicious).toBe(false);
  });

  it("detects cross-origin password form exfiltration", () => {
    const res = inspectFormSubmission(
      "bank.example.com",
      "https://stealer.evil.net/collect",
      true,
    );
    expect(res.suspicious).toBe(true);
    expect(res.reason).toBe("cross_origin_password_exfiltration");
  });

  it("flags payment and transfer buttons for Pause-Verify-Replay", () => {
    const btn = {
      tagName: "BUTTON",
      textContent: "تأكيد الدفع الآن",
      getAttribute: () => null,
    };
    expect(isSensitiveActionElement(btn)).toBe(true);
  });
});
