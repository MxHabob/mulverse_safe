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
      "https://example.com/reset?token=abc123&otp=998877&lang=ar#access_token=xyz789",
    );
    expect(safeUrl).not.toContain("abc123");
    expect(safeUrl).not.toContain("998877");
    expect(safeUrl).not.toContain("xyz789");
    expect(safeUrl).toContain("lang=ar");
  });

  it("matches hamza variants in rescue and verification trap patterns while preserving original text highlights", () => {
    const sample = "اضغط هنا للتأكيد ثم أعطيته الرمز عبر الهاتف";
    const res = evaluateBehavioralScam(sample);
    const ids = res.signals.map((s) => s.id);

    expect(ids).toContain("remote_verification_trap");
    expect(res.rescueTrigger).toBe(true);
    expect(res.highlights.map((h) => h.text).join("")).toBe(sample);
    expect(
      res.highlights.some((h) => h.danger && h.text.includes("للتأكيد")),
    ).toBe(true);
  });

  it("does not attribute a single generic urgency signal to a multi-signal playbook", () => {
    const res = evaluateBehavioralScam("عاجل جدًا: اجتماع الفريق يبدأ الآن");
    expect(res.signals.length).toBe(1);
    expect(res.ragCase).toBeNull();
  });

  it("redacts embedded URL query secrets, spaced IBANs, and Arabic-Indic OTP digits inside SMS text", () => {
    const input =
      "ادخل https://evil.example/reset?token=supersecret&lang=ar رمز التأكيد = ٤٨٢٩١٠ IBAN SA44 2000 0001 2345 6789 1234";
    const redacted = redactPiiLocally(input);

    expect(redacted.redactedText).not.toContain("supersecret");
    expect(redacted.redactedText).toContain("lang=ar");
    expect(redacted.redactedText).toContain("[REDACTED_OTP]");
    expect(redacted.redactedText).not.toContain("٤٨٢٩١٠");
    expect(redacted.redactedText).toContain("[REDACTED_IBAN]");
    expect(redacted.redactedText).not.toContain("SA44");
    expect(redacted.redactedCount).toBeGreaterThanOrEqual(3);
  });
});
