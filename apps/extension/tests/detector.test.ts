import { describe, expect, it } from "bun:test";
import {
  detectLookalikeDomain,
  inspectFormSubmission,
  isSensitiveActionElement,
} from "../src/detector.js";

describe("Mulverse Safe browser extension detector", () => {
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
