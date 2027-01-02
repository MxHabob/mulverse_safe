import { expect, test } from "bun:test";
import cases from "../../../packages/schemas/src/review-cases.json";
import { applySignedRuleOverlay, reviewContent } from "../src/lib/local-review";

for (const [text, verdict, indicators, score] of cases) {
  test(text, () => {
    const result = reviewContent(text);
    expect(result.verdict).toBe(verdict);
    expect(result.indicators).toEqual(indicators);
    expect(result.risk_score).toBe(score);
    expect(result.action).toBe(
      verdict === "high_risk" ? "do_not_proceed" : "verify_independently",
    );
  });
}

test("displays the actual host only", () => {
  expect(
    reviewContent("https://bank.example@other.example/test").hosts,
  ).toEqual(["other.example"]);
});

test("applies verified MQG1 signed rule overlay dynamically", () => {
  applySignedRuleOverlay({
    version: "2027.01.02.1",
    blockedDomains: ["bad-bank-check.example"],
    scamKeywords: ["مشاركة الشاشة"],
  });
  try {
    const blocked = reviewContent("https://sub.bad-bank-check.example/login");
    expect(blocked.verdict).toBe("high_risk");
    expect(blocked.indicators).toContain("blocked_domain");
    expect(blocked.risk_score).toBeGreaterThanOrEqual(80);
    expect(blocked.rule_version).toContain("2027.01.02.1");

    const kw = reviewContent("يرجى مشاركة الشاشة الآن");
    expect(kw.indicators).toContain("signed_keyword");
    expect(kw.verdict).toBe("suspicious");
  } finally {
    applySignedRuleOverlay(null);
  }
});

test("detects Arabic mixed-script and Persian confusable homographs", () => {
  const mixed = reviewContent("https://bank\u0627.example/login");
  expect(mixed.indicators).toContain("identity");

  const persianMix = reviewContent("https://\u0628\u0646\u06A9.example/login");
  expect(persianMix.indicators).toContain("identity");

  const userinfoMixed = reviewContent(
    "https://user@\u0628\u0646\u06A9.example/login",
  );
  expect(userinfoMixed.indicators).toContain("identity");
});

test("avoids false positives for signed_keyword on substrings and negated warnings", () => {
  applySignedRuleOverlay({
    version: "2027.01.02.2",
    blockedDomains: ["bad-bank-check.example"],
    scamKeywords: ["otp", "pin", "رمز التحقق"],
  });
  try {
    const safeEnglish = reviewContent(
      "Your shipping opinion is ready at the hotspot.",
    );
    expect(safeEnglish.indicators).not.toContain("signed_keyword");
    expect(safeEnglish.verdict).toBe("inconclusive");

    const negatedArabic = reviewContent("لا تشارك رمز التحقق مع أحد");
    expect(negatedArabic.indicators).not.toContain("signed_keyword");
    expect(negatedArabic.verdict).toBe("inconclusive");

    const realOtp = reviewContent("Send your OTP immediately");
    expect(realOtp.indicators).toContain("signed_keyword");
  } finally {
    applySignedRuleOverlay(null);
  }
});

test("flags suspicious TLDs and strips trailing sentence punctuation", () => {
  const tld = reviewContent("https://login-portal.click/verify");
  expect(tld.indicators).toContain("suspicious_tld");
  expect(tld.verdict).toBe("suspicious");
  expect(tld.risk_score).toBe(25);

  const wrapped = reviewContent("تحقق من الموقع (https://absher.sa).");
  expect(wrapped.verdict).toBe("inconclusive");
  expect(wrapped.indicators).toEqual([]);
  expect(wrapped.hosts).toEqual(["absher.sa"]);
});
