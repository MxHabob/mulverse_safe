export interface RedactedPayload {
  redactedText: string;
  redactedCount: number;
  extractedUrls: string[];
  extractedPhones: string[];
}

const URL_RE = /https?:\/\/[^\s<>"{}|\\^`[\]]+/giu;
const CARD_RE = /\b(?:\d[ -]*?){13,19}\b/gu;
const IBAN_RE =
  /\b[A-Z]{2}\d{2}(?:[ \t-]?[A-Z0-9]{4}){2,7}(?:[ \t-]?[A-Z0-9]{1,4})?\b/giu;
const PHONE_RE = /(?:\+?\d[\d\s\-()]{7,16}\d)/gu;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu;
const OTP_RE =
  /((?:verification\s*code|otp|code|pin|(?:رمز|كود)(?:\s+(?:التحقق|التفعيل|الت[أا]كيد|السري|الدخول))?|الرقم\s+السري)(?:\s+(?:هو|is))?\s*[:#=-]?\s*)([\d\u0660-\u0669]{4,8})(?=$|[^\d\u0660-\u0669])/giu;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "auth_token",
  "id_token",
  "otp",
  "code",
  "pin",
  "cvv",
  "iban",
  "card",
  "auth",
  "key",
  "api_key",
  "secret",
  "password",
  "passwd",
  "pass",
  "pwd",
  "email",
  "phone",
  "session",
  "sid",
  "sig",
  "signature",
]);

/**
 * Strips sensitive query/fragment parameter values and userinfo passwords from
 * a URL before any optional user-consented cloud link check, returning the
 * redaction count.
 */
export function redactUrlQuerySecretsWithCount(rawUrl: string): {
  redactedUrl: string;
  redactedCount: number;
} {
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    let redactedCount = 0;
    if (parsed.password) {
      parsed.password = "[REDACTED]";
      redactedCount += 1;
    }
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEYS.has(key.trim().toLowerCase())) {
        parsed.searchParams.set(key, "[REDACTED]");
        redactedCount += 1;
      }
    }
    if (parsed.hash && parsed.hash.includes("=")) {
      const hashBody = parsed.hash.slice(1);
      const hashParams = new URLSearchParams(hashBody);
      let hashChanged = false;
      for (const key of Array.from(hashParams.keys())) {
        if (SENSITIVE_QUERY_KEYS.has(key.trim().toLowerCase())) {
          hashParams.set(key, "[REDACTED]");
          redactedCount += 1;
          hashChanged = true;
        }
      }
      if (hashChanged) {
        parsed.hash = `#${hashParams.toString()}`;
      }
    }
    return {
      redactedUrl: redactedCount > 0 ? parsed.toString() : trimmed,
      redactedCount,
    };
  } catch {
    return { redactedUrl: trimmed, redactedCount: 0 };
  }
}

/**
 * Strips sensitive query parameter values from a URL before any optional
 * user-consented cloud link check.
 */
export function redactUrlQuerySecrets(rawUrl: string): string {
  return redactUrlQuerySecretsWithCount(rawUrl).redactedUrl;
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
 * Redacts sensitive PII (embedded URL secrets, OTP codes, IBANs, payment cards,
 * emails, and phone numbers) locally on-device before any optional cloud
 * verification request.
 */
export function redactPiiLocally(text: string): RedactedPayload {
  const { urls, phones } = extractEntitiesLocally(text);
  let redactedCount = 0;

  let out = text.replace(URL_RE, (match) => {
    const res = redactUrlQuerySecretsWithCount(match);
    redactedCount += res.redactedCount;
    return res.redactedUrl;
  });

  out = out.replace(OTP_RE, (_m, prefix: string) => {
    redactedCount += 1;
    return `${prefix}[REDACTED_OTP]`;
  });

  out = out.replace(IBAN_RE, (match) => {
    const compact = match.replace(/[\s-]/g, "");
    if (compact.length >= 15 && compact.length <= 34) {
      redactedCount += 1;
      return "[REDACTED_IBAN]";
    }
    return match;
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
