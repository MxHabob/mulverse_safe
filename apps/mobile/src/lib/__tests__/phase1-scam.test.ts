import { describe, expect, it } from "bun:test";
import { redactPiiLocally, redactUrlQuerySecrets } from "../pii-redactor";
import { evaluateBehavioralScam } from "../scam-intelligence";

describe("Phase 1 behavioral scam engine & PII redactor", () => {
  it("detects screen-share, secrecy, bank impersonation, and triggers RAG + rescue", () => {
    const sample =
      "موظف البنك المركزي: حسابك مجمد، لا تخبر أحدًا وحمّل AnyDesk لمشاركة الشاشة وأرسل رمز التحقق 482910. لقد شاركت الشاشة";
    const res = evaluateBehavioralScam(sample);
    const ids = res.signals.map((s) => s.id);

    expect(ids).toContain("screen_share");
    expect(ids).toContain("secrecy");
    expect(ids).toContain("bank_impersonation");
    expect(ids).toContain("otp_credential_harvest");
    expect(res.score).toBeGreaterThanOrEqual(80);
    expect(res.ragCase?.id).toBe("remote-support-drain");
    expect(res.rescueTrigger).toBe(true);
    expect(res.highlights.some((h) => h.danger)).toBe(true);
  });

  it("normalizes Arabic tatweel, diacritics, and hamza variants in behavioral matching", () => {
    const obfuscated = "تنبيه: ايـقـاف البِطاقة فورا ولا تخبر احد";
    const res = evaluateBehavioralScam(obfuscated);
    const ids = res.signals.map((s) => s.id);
    expect(ids).toContain("bank_impersonation");
    expect(ids).toContain("secrecy");
    expect(ids).toContain("urgency_threat");
  });

  it("redacts OTP, Arabic multi-word OTP, card numbers, IBANs, emails, and phones locally before cloud calls", () => {
    const input =
      "OTP: 482910 و رمز التحقق 1234 Card 4532 1234 5678 9012 IBAN SA4420000001234567891234 Call +966501234567 or visit https://evil.example/pay";
    const redacted = redactPiiLocally(input);

    expect(redacted.redactedText).toContain("[REDACTED_OTP]");
    expect(redacted.redactedText).toContain("[REDACTED_CARD]");
    expect(redacted.redactedText).toContain("[REDACTED_IBAN]");
    expect(redacted.redactedText).toContain("[REDACTED_PHONE]");
    expect(redacted.redactedText).not.toContain("482910");
    expect(redacted.redactedText).not.toContain("1234");
    expect(redacted.redactedText).not.toContain("9012");
    expect(redacted.extractedUrls).toEqual(["https://evil.example/pay"]);
    expect(redacted.extractedPhones).toContain("+966501234567");
  });

  it("redacts sensitive query parameters from URLs before consented cloud checks", () => {
    const safeUrl = redactUrlQuerySecrets(
      "https://example.com/reset?token=abc123&otp=998877&lang=ar",
    );
    expect(safeUrl).not.toContain("abc123");
    expect(safeUrl).not.toContain("998877");
    expect(safeUrl).toContain("lang=ar");
  });
});
