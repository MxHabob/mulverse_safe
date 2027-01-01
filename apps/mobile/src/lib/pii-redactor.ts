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
const OTP_RE =
  /((?:verification\s*code|otp|code|pin|(?:رمز|كود)(?:\s+(?:التحقق|التفعيل|السري|الدخول))?)\s*[:#-]?\s*)(\d{4,8})\b/giu;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "otp",
  "code",
  "auth",
  "key",
  "api_key",
  "secret",
  "password",
  "pwd",
  "email",
  "phone",
  "session",
  "sid",
  "sig",
  "signature",
]);

/**
 * Strips sensitive query parameter values from a URL before any optional
 * user-consented cloud link check.
 */
export function redactUrlQuerySecrets(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl.trim());
    let changed = false;
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEYS.has(key.trim().toLowerCase())) {
        parsed.searchParams.set(key, "[REDACTED]");
        changed = true;
      }
    }
    return changed ? parsed.toString() : rawUrl.trim();
  } catch {
    return rawUrl.trim();
  }
}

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
