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

  it("flags payment, transfer, and login buttons for Pause-Verify-Replay", () => {
    const btn = {
      tagName: "BUTTON",
      textContent: "تأكيد الدفع الآن",
      getAttribute: () => null,
    };
    expect(isSensitiveActionElement(btn)).toBe(true);

    const loginEn = {
      tagName: "BUTTON",
      textContent: "Sign in",
      getAttribute: () => null,
    };
    expect(isSensitiveActionElement(loginEn)).toBe(true);

    const loginAr = {
      tagName: "BUTTON",
      textContent: "تسجيل الدخول",
      getAttribute: () => null,
    };
    expect(isSensitiveActionElement(loginAr)).toBe(true);
  });

  it("detects subdomain, hyphenated, different-TLD, and mixed-script lookalikes while allowing trailing dot official hosts", () => {
    const vault = ["paypal.com", "alrajhibank.com.sa"];

    expect(detectLookalikeDomain("paypal.com.evil.com", vault).suspicious).toBe(
      true,
    );
    expect(detectLookalikeDomain("paypal-login.com", vault).suspicious).toBe(
      true,
    );
    expect(detectLookalikeDomain("paypal.net", vault).suspicious).toBe(true);
    expect(detectLookalikeDomain("paypal.com.", vault).suspicious).toBe(false);
    expect(detectLookalikeDomain("login.paypal.com", vault).suspicious).toBe(
      false,
    );

    const mixed = detectLookalikeDomain("p\u0430ypal.com", vault);
    expect(mixed.suspicious).toBe(true);
    expect(mixed.reason).toBe("mixed_script_homograph");
  });

  it("flags HTTPS to HTTP password form downgrade", () => {
    const res = inspectFormSubmission(
      "bank.example.com",
      "http://bank.example.com/login",
      true,
      "https:",
    );
    expect(res.suspicious).toBe(true);
    expect(res.reason).toBe("insecure_password_downgrade");
  });
});
