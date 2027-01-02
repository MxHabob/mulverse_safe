import rules from "@safe/schemas/review-rules.json";
import type { ReviewAction, ReviewVerdict } from "@safe/sdk";

const patterns = rules.patterns;
const match = (pattern: string, value: string) =>
  new RegExp(pattern, "iu").test(value);
const reasonText = {
  secret: [
    "تطلب الرسالة مشاركة رمز تحقق أو كلمة مرور.",
    "The message asks for a verification code or password.",
  ],
  pressure: [
    "تستخدم الرسالة التهديد أو الاستعجال لدفعك للتصرف.",
    "The message uses urgency or threats to make you act.",
  ],
  payment: [
    "تطلب الرسالة دفع مبلغ أو تحويل أموال.",
    "The message asks you to make a payment or transfer money.",
  ],
  hidden: [
    "يحتوي النص على علامات قد تخفي الوجهة الفعلية.",
    "Hidden characters can disguise the destination.",
  ],
  redirect: [
    "الرابط مختصر ويخفي الوجهة النهائية.",
    "The shortened link hides its final destination.",
  ],
  identity: [
    "عنوان الرابط قد يخفي هوية الموقع.",
    "The link may disguise the identity of the site.",
  ],
  brand_impersonation: [
    "ينتحل الرابط هوية علامة تجارية أو جهة رسمية محمية.",
    "The link impersonates a protected brand or official institution.",
  ],
  suspicious_tld: [
    "يستخدم الرابط نطاق مستوى أعلى (TLD) يُستغل بكثرة في التصيّد.",
    "The link uses a top-level domain (TLD) commonly abused in phishing.",
  ],
  insecure: [
    "يستخدم الرابط اتصال HTTP غير مشفّر.",
    "This link uses unencrypted HTTP.",
  ],
  opaque: ["تعذّرت قراءة وجهة الرابط.", "The destination could not be read."],
  action: [
    "يتضمن الرمز إجراءً على الجهاز. تحقّق من مصدره أولًا.",
    "This code contains a device action. Verify the source first.",
  ],
  blocked_domain: [
    "النطاق مدرج ضمن قائمة الحظر الموقّعة (MS-PQV MQG1).",
    "This domain is listed on the signed MS-PQV MQG1 blocklist.",
  ],
  signed_keyword: [
    "تحتوي الرسالة على كلمة مفتاحية مشبوهة من حزمة القواعد الموقّعة.",
    "The message matches a suspicious keyword from the signed rule bundle.",
  ],
};
type Reason = keyof typeof reasonText;

export function getReviewReasonText(
  indicator: string,
  isArabic: boolean,
): string | null {
  const entry = reasonText[indicator as Reason];
  if (!entry) return null;
  return isArabic ? entry[0] : entry[1];
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function keywordMatchesRequest(request: string, keyword: string): boolean {
  if (!keyword) return false;
  if (/^[a-z0-9\s-]+$/i.test(keyword)) {
    const pattern = new RegExp(
      `(?:^|[^a-z0-9])${escapeRegExp(keyword)}(?:$|[^a-z0-9])`,
      "i",
    );
    return pattern.test(request);
  }
  return request.includes(keyword);
}

function trimTrailingLinkPunctuation(raw: string): string {
  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1];
    if (
      ch === "." ||
      ch === "," ||
      ch === ";" ||
      ch === "!" ||
      ch === "?" ||
      ch === "؟" ||
      ch === ")" ||
      ch === "}"
    ) {
      end -= 1;
      continue;
    }
    break;
  }
  return raw.slice(0, end);
}

function extractRawAuthorityHost(link: string): string {
  const withoutScheme = link.replace(/^https?:\/\//i, "");
  const authorityEnd = withoutScheme.search(/[/?#]/);
  const authority =
    authorityEnd === -1 ? withoutScheme : withoutScheme.slice(0, authorityEnd);
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
  if (!hostPort || hostPort.startsWith("[")) return "";
  const colonIdx = hostPort.indexOf(":");
  return colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx);
}

export interface DynamicRuleOverlay {
  version: string;
  blockedDomains: string[];
  scamKeywords: string[];
}

const DYNAMIC_WEIGHTS = {
  blocked_domain: 80,
  signed_keyword: 45,
} as const;

let activeRuleOverlay: DynamicRuleOverlay | null = null;

function normalizeArabicText(input: string): string {
  return input
    .normalize("NFKC")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, "")
    .toLowerCase()
    .replace(/[\u064B-\u065F\u0640]/g, "")
    .replace(/[أإآ]/g, "ا");
}

export function applySignedRuleOverlay(
  overlay: DynamicRuleOverlay | null,
): void {
  activeRuleOverlay = overlay
    ? {
        version: overlay.version,
        blockedDomains: overlay.blockedDomains
          .map((d) =>
            d
              .trim()
              .toLowerCase()
              .replace(/^www\./, "")
              .replace(/\.$/, ""),
          )
          .filter(Boolean),
        scamKeywords: overlay.scamKeywords
          .map((k) => normalizeArabicText(k.trim()))
          .filter(Boolean),
      }
    : null;
}

export function getActiveRuleOverlay(): DynamicRuleOverlay | null {
  return activeRuleOverlay;
}

export type QrPayloadMeta =
  | { kind: "url"; url: string; host: string }
  | { kind: "otpauth"; issuer: string; account: string }
  | { kind: "wifi"; ssid: string; security: string }
  | { kind: "payment"; scheme: string }
  | { kind: "device_action"; scheme: string }
  | { kind: "text" };

export function classifyQrPayload(raw: string): QrPayloadMeta {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();

  if (lower.startsWith("otpauth://")) {
    try {
      const parsed = new URL(trimmed);
      const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
      const [labelIssuer, labelAccount] = label.includes(":")
        ? label.split(":", 2)
        : ["", label];
      const issuer = parsed.searchParams.get("issuer") || labelIssuer || "2FA";
      return { kind: "otpauth", issuer, account: labelAccount || label };
    } catch {
      return { kind: "otpauth", issuer: "2FA", account: "" };
    }
  }

  if (lower.startsWith("wifi:")) {
    const ssidMatch = /(?:^|;)S:([^;]*)/i.exec(trimmed);
    const secMatch = /(?:^|;)T:([^;]*)/i.exec(trimmed);
    return {
      kind: "wifi",
      ssid: ssidMatch?.[1] || "Wi-Fi",
      security: secMatch?.[1] || "WPA",
    };
  }

  if (/^(?:upi|bitcoin):/i.test(trimmed)) {
    const scheme = trimmed.split(":")[0]?.toLowerCase() || "payment";
    return { kind: "payment", scheme };
  }

  if (
    /^(?:tel|sms|smsto|intent|javascript|data|file|mailto|geo|market|facetime|whatsapp|tg):/i.test(
      trimmed,
    )
  ) {
    const scheme = trimmed.split(":")[0]?.toLowerCase() || "action";
    return { kind: "device_action", scheme };
  }

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const url = new URL(trimmed);
      return { kind: "url", url: url.href, host: url.hostname.toLowerCase() };
    } catch {
      return { kind: "text" };
    }
  }

  return { kind: "text" };
}

function extractRegistrableLabel(host: string): string {
  const parts = host
    .toLowerCase()
    .replace(/^www\./, "")
    .replace(/\.$/, "")
    .split(".")
    .filter(Boolean);
  if (parts.length >= 3) {
    const sld = parts[parts.length - 2] ?? "";
    const tld = parts[parts.length - 1] ?? "";
    if (
      tld.length === 2 &&
      ["com", "net", "org", "gov", "edu", "co"].includes(sld)
    ) {
      return parts[parts.length - 3] ?? "";
    }
  }
  if (parts.length >= 2) {
    return parts[parts.length - 2] ?? "";
  }
  return parts[0] ?? "";
}

function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i += 1) {
    let diag = prev[0] ?? 0;
    prev[0] = i + 1;
    for (let j = 0; j < b.length; j += 1) {
      const temp = prev[j + 1] ?? 0;
      const cost = a[i] === b[j] ? 0 : 1;
      prev[j + 1] = Math.min(
        (prev[j + 1] ?? 0) + 1,
        (prev[j] ?? 0) + 1,
        diag + cost,
      );
      diag = temp;
    }
  }
  return prev[b.length] ?? 0;
}

const PROTECTED_BRANDS: string[] = Array.isArray(
  (rules as { protectedBrands?: string[] }).protectedBrands,
)
  ? (rules as { protectedBrands: string[] }).protectedBrands
  : [];

function normalizeHost(host: string): string {
  return host
    .toLowerCase()
    .replace(/\.$/, "")
    .replace(/^www\./, "");
}

function brandMatchesLabel(label: string, brandLabel: string): boolean {
  if (!brandLabel) return false;
  if (label === brandLabel) return true;
  if (brandLabel.length >= 4 && label.includes(brandLabel)) {
    return true;
  }
  if (brandLabel.length >= 5) {
    const maxDist = brandLabel.length >= 7 ? 2 : 1;
    const dist = levenshteinDistance(label, brandLabel);
    if (dist > 0 && dist <= maxDist) {
      return true;
    }
  }
  return false;
}

function isBrandImpersonation(host: string): boolean {
  const baseHost = normalizeHost(host);
  if (!baseHost || PROTECTED_BRANDS.length === 0) return false;
  if (
    PROTECTED_BRANDS.some((brand) => {
      const official = normalizeHost(brand);
      return (
        !!official &&
        (baseHost === official || baseHost.endsWith(`.${official}`))
      );
    })
  ) {
    return false;
  }
  const allLabels = baseHost.split(".").filter(Boolean);
  const labels = allLabels.length >= 2 ? allLabels.slice(0, -1) : allLabels;
  for (const brand of PROTECTED_BRANDS) {
    const brandLabel = extractRegistrableLabel(normalizeHost(brand));
    if (labels.some((label) => brandMatchesLabel(label, brandLabel))) {
      return true;
    }
  }
  return false;
}

function hasMixedScript(host: string): boolean {
  const hasLatin = /[a-z]/i.test(host);
  const hasGreekOrCyrillic = /[\u0370-\u04FF]/.test(host);
  const hasArabicBlock = /[\u0600-\u06FF]/.test(host);
  if (hasLatin && (hasGreekOrCyrillic || hasArabicBlock)) return true;

  // Detect Arabic mixed with visually confusable Persian/Urdu letters (ک/ی/پ/چ/ژ/گ/ہ/ے)
  const hasStandardArabic = /[\u0621-\u064A]/.test(host);
  const hasPersianConfusable =
    /[\u067E\u0686\u0698\u06A9\u06AF\u06CC\u06C1\u06D2]/.test(host);
  return hasStandardArabic && hasPersianConfusable;
}

export function reviewContent(
  input: string,
  overlayOverride?: DynamicRuleOverlay | null,
) {
  if (!input.trim() || input.length > 8192)
    throw new RangeError("Unsupported input length");
  const overlay =
    overlayOverride !== undefined ? overlayOverride : activeRuleOverlay;
  const reasons = new Set<Reason>();
  const hosts = new Set<string>();
  const invisible = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
  const text = input.normalize("NFKC").trim();
  const clean = text.replace(invisible, "");
  if (clean !== text) reasons.add("hidden");
  const normalized = normalizeArabicText(clean);
  const request = normalized.replace(new RegExp(patterns.negated, "giu"), "");
  if (match(patterns.secret, request)) reasons.add("secret");
  if (match(patterns.pressure, normalized)) reasons.add("pressure");
  if (match(patterns.payment, normalized)) reasons.add("payment");
  if (match(patterns.action, clean)) reasons.add("action");
  const links: string[] = clean.match(new RegExp(patterns.links, "giu")) ?? [];
  if (!links.length && match(patterns.bare, clean)) links.push(clean);
  for (const rawLink of links) {
    const link = trimTrailingLinkPunctuation(rawLink);
    if (!link) continue;
    const rawHost = extractRawAuthorityHost(link);
    if (rawHost && hasMixedScript(rawHost)) {
      reasons.add("identity");
    }
    try {
      const url = new URL(/^https?:/i.test(link) ? link : "https://" + link);
      const host = url.hostname.toLowerCase().replace(/\.$/, "");
      if (!host) throw new Error("Missing host");
      hosts.add(host);
      const brandImpersonation = isBrandImpersonation(host);
      if (
        url.username ||
        url.password ||
        /(^|\.)xn--|^\d+\.\d+\.\d+\.\d+$|^\[/.test(host) ||
        hasMixedScript(host)
      )
        reasons.add("identity");
      if (brandImpersonation) reasons.add("brand_impersonation");
      if (match(patterns.suspicious_tld, host)) reasons.add("suspicious_tld");
      if (match(patterns.redirect, host)) reasons.add("redirect");
      if (url.protocol === "http:") reasons.add("insecure");
      if (overlay?.blockedDomains.length) {
        const hostBase = host.replace(/^www\./, "");
        if (
          overlay.blockedDomains.some(
            (blocked) =>
              hostBase === blocked || hostBase.endsWith(`.${blocked}`),
          )
        ) {
          reasons.add("blocked_domain");
        }
      }
    } catch {
      reasons.add("opaque");
    }
  }
  if (overlay?.scamKeywords.length) {
    const keywordRequest = normalized.replace(
      new RegExp(`${patterns.negated}[^.،!؟\\n]*`, "giu"),
      "",
    );
    if (
      overlay.scamKeywords.some((kw) =>
        keywordMatchesRequest(keywordRequest, kw),
      )
    ) {
      reasons.add("signed_keyword");
    }
  }
  const weights = rules.weights as Record<string, number>;
  const risk_score = Math.min(
    100,
    [...reasons].reduce(
      (sum, id) =>
        sum +
        (weights[id] ??
          DYNAMIC_WEIGHTS[id as keyof typeof DYNAMIC_WEIGHTS] ??
          0),
      0,
    ),
  );
  const verdict: ReviewVerdict =
    risk_score >= rules.highRisk
      ? "high_risk"
      : risk_score
        ? "suspicious"
        : "inconclusive";
  const action: ReviewAction =
    verdict === "high_risk" ? "do_not_proceed" : "verify_independently";
  return {
    risk_score,
    verdict,
    action,
    rule_version: overlay
      ? `${rules.version}+${overlay.version}`
      : rules.version,
    indicators: [...reasons],
    hosts: [...hosts],
    reasons: [...reasons].map((reason) => reasonText[reason]),
    asksForSecret: reasons.has("secret"),
  };
}
