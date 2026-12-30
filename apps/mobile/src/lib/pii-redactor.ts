export interface RedactedPayload {
  redactedText: string;
  redactedCount: number;
  extractedUrls: string[];
  extractedPhones: string[];
}

const URL_RE = /https?:\/\/[^\s<>"{}|\\^`[\]]+/giu;
const CARD_RE = /\b(?:\d[ -]*?){13,19}\b/gu;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,28}\b/giu;
const PHONE_RE = /(?:\+?\d[\d\s\-()]{7,16}\d)/gu;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu;
const OTP_RE = /((?:otp|code|pin|رمز|كود)\s*[:#-]?\s*)(\d{4,8})\b/giu;

export function extractEntitiesLocally(text: string): {
  urls: string[];
  phones: string[];
} {
  const urls = Array.from(new Set(text.match(URL_RE) ?? []));
  const phones = Array.from(
    new Set(
      (text.match(PHONE_RE) ?? [])
        .map((p) => p.replace(/[^\d+]/g, ""))
        .filter((p) => p.length >= 8 && p.length <= 16),
    ),
  );
  return { urls, phones };
}

/**
 * Redacts sensitive PII (payment cards, IBANs, OTP codes, phone numbers, emails)
 * locally on-device before any optional cloud verification request.
 */
export function redactPiiLocally(text: string): RedactedPayload {
  const { urls, phones } = extractEntitiesLocally(text);
  let redactedCount = 0;

  let out = text.replace(OTP_RE, (_m, prefix: string) => {
    redactedCount += 1;
    return `${prefix}[REDACTED_OTP]`;
  });

  out = out.replace(IBAN_RE, () => {
    redactedCount += 1;
    return "[REDACTED_IBAN]";
  });

  out = out.replace(CARD_RE, (match) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19) {
      redactedCount += 1;
      return "[REDACTED_CARD]";
    }
    return match;
  });

  out = out.replace(EMAIL_RE, () => {
    redactedCount += 1;
    return "[REDACTED_EMAIL]";
  });

  out = out.replace(PHONE_RE, (match) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length >= 8 && digits.length <= 16) {
      redactedCount += 1;
      return "[REDACTED_PHONE]";
    }
    return match;
  });

  return {
    redactedText: out,
    redactedCount,
    extractedUrls: urls,
    extractedPhones: phones,
  };
}
