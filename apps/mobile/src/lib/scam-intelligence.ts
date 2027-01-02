export type BehavioralSignalId =
  | "screen_share"
  | "secrecy"
  | "off_platform_transfer"
  | "bank_impersonation"
  | "money_amount_hook"
  | "urgency_threat"
  | "otp_credential_harvest"
  | "remote_verification_trap"
  | "authority_impersonation";

export interface BehavioralSignal {
  id: BehavioralSignalId;
  weight: number;
  titleAr: string;
  titleEn: string;
  pattern: RegExp;
}

export interface TextHighlightSegment {
  text: string;
  danger: boolean;
  signalId?: BehavioralSignalId;
}

export interface ScamCaseMatch {
  id: string;
  titleAr: string;
  titleEn: string;
  tacticAr: string;
  tacticEn: string;
  similarity: number;
  rescueRequired: boolean;
}

export interface BehavioralAssessment {
  score: number;
  signals: BehavioralSignal[];
  highlights: TextHighlightSegment[];
  ragCase: ScamCaseMatch | null;
  rescueTrigger: boolean;
}

export function normalizeArabicForMatching(input: string): string {
  return input
    .normalize("NFKC")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, "")
    .replace(/[\u064B-\u065F\u0640]/g, "")
    .replace(/[أإآ]/g, "ا");
}

function normalizeArabicWithIndexMap(input: string): {
  normalized: string;
  starts: number[];
  ends: number[];
} {
  let normalized = "";
  const starts: number[] = [];
  const ends: number[] = [];
  const invisibleRe = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
  const tashkeelOrTatweelRe = /[\u064B-\u065F\u0640]/;

  let i = 0;
  while (i < input.length) {
    const cp = input.codePointAt(i) ?? 0;
    const charLen = cp > 0xffff ? 2 : 1;
    const rawChar = input.slice(i, i + charLen);
    const nfkc = rawChar.normalize("NFKC").replace(/[أإآ]/g, "ا");
    for (let k = 0; k < nfkc.length; k += 1) {
      const ch = nfkc[k] ?? "";
      if (invisibleRe.test(ch) || tashkeelOrTatweelRe.test(ch)) {
        continue;
      }
      normalized += ch;
      starts.push(i);
      ends.push(i + charLen);
    }
    i += charLen;
  }
  return { normalized, starts, ends };
}

export const BEHAVIORAL_SIGNALS: BehavioralSignal[] = [
  {
    id: "screen_share",
    weight: 35,
    titleAr: "طلب مشاركة الشاشة أو التحكم عن بُعد",
    titleEn: "Remote screen-sharing request (AnyDesk/TeamViewer)",
    pattern:
      /\b(anydesk|teamviewer|rustdesk|quicksupport|ultraviewer|supremo)\b|مشاركة\s*الشاشة|شارك\s*شاشتك|التحكم\s*عن\s*بعد/iu,
  },
  {
    id: "secrecy",
    weight: 28,
    titleAr: "طلب السرية وإخفاء الأمر عن الآخرين",
    titleEn: "Secrecy pressure (do not tell anyone)",
    pattern:
      /لا\s*تخبر\s*(?:أحد|احد|أهلك|اهلك)|بيننا\s*فقط|سرّ?ي|don['’]?t\s*tell\s*anyone|keep\s*(?:this\s*)?secret|confidential/iu,
  },
  {
    id: "off_platform_transfer",
    weight: 26,
    titleAr: "طلب تحويل أموال خارج القنوات الرسمية",
    titleEn: "Off-platform money or crypto/gift-card transfer",
    pattern:
      /\b(usdt|trc20|erc20|bitcoin|btc|gift\s*card|itunes|steam\s*card)\b|بطاقة\s*شحن|تحويل\s*خارج|حوالة\s*فورية|محفظة\s*رقمية/iu,
  },
  {
    id: "bank_impersonation",
    weight: 24,
    titleAr: "انتحال صفة بنك أو إيقاف حساب",
    titleEn: "Bank impersonation or account freeze claim",
    pattern:
      /تجميد\s*الحساب|[إا]يقاف\s*البطاقة|تحديث\s*(?:بيانات|الهوية|kyc)|البنك\s*المركزي|account\s*(?:frozen|suspended)|verify\s*kyc/iu,
  },
  {
    id: "money_amount_hook",
    weight: 18,
    titleAr: "ربط الرسالة بمبلغ مالي أو جائزة/استرداد",
    titleEn: "Monetary lure, refund, or prize amount",
    pattern:
      /(?:\$|€|£|sar|aed|usd|ريال|دولار|درهم)\s*\d[\d,.]*|\d[\d,.]*\s*(?:ريال|دولار|درهم|sar|aed|usd)|استرداد\s*مالي|ربحت/iu,
  },
  {
    id: "urgency_threat",
    weight: 20,
    titleAr: "ضغط زمني أو تهديد بإجراء فوري",
    titleEn: "Urgency, countdown, or legal threat",
    pattern:
      /خلال\s*(?:\d+\s*)?(?:ساعة|ساعات|دقائق)|فور[اًا]|عاجل\s*جد[اًا]|[إا]جراء\s*قانوني|غرامة|within\s*\d+\s*(?:minutes|hours)|urgent\s*action|legal\s*action/iu,
  },
  {
    id: "otp_credential_harvest",
    weight: 30,
    titleAr: "طلب رمز التحقق (OTP) أو بيانات البطاقة",
    titleEn: "OTP, PIN, CVV, or password harvesting",
    pattern:
      /\b(otp|cvv|pin\s*code|passcode)\b|رمز\s*التحقق|كود\s*التفعيل|الرقم\s*السري|كلمة\s*المرور/iu,
  },
  {
    id: "remote_verification_trap",
    weight: 18,
    titleAr: "رابط تحقق أو دفع عاجل",
    titleEn: "Urgent external verification or payment link",
    pattern:
      /اضغط\s*هنا\s*للت[أا]كيد|رابط\s*التحقق|سدد\s*الرسوم|click\s*here\s*to\s*verify|pay\s*customs|reschedule\s*delivery/iu,
  },
  {
    id: "authority_impersonation",
    weight: 24,
    titleAr: "انتحال جهة حكومية أو أمنية أو شركة شحن",
    titleEn: "Government, police, or courier impersonation",
    pattern:
      /الشرطة|النيابة|الجمارك|البريد|شركة\s*الشحن|بلاغ\s*أمني|digital\s*arrest|customs\s*clearance|court\s*summons/iu,
  },
];

const SCAM_CASE_KB: Array<{
  id: string;
  signals: BehavioralSignalId[];
  titleAr: string;
  titleEn: string;
  tacticAr: string;
  tacticEn: string;
}> = [
  {
    id: "remote-support-drain",
    signals: ["screen_share", "bank_impersonation", "otp_credential_harvest"],
    titleAr: "احتيال الدعم الفني ومشاركة الشاشة",
    titleEn: "Remote Support & Screen-Share Drain",
    tacticAr:
      "ينتحل المحتال صفة موظف بنك ويطلب تثبيت AnyDesk أو TeamViewer لمراقبة شاشتك وسرقة رمز التحقق OTP.",
    tacticEn:
      "Impersonates bank support and asks you to install AnyDesk/TeamViewer to view your screen and steal OTP codes.",
  },
  {
    id: "digital-arrest-extortion",
    signals: ["authority_impersonation", "secrecy", "urgency_threat"],
    titleAr: "انتحال الجهات الأمنية وعزل الضحية",
    titleEn: "Authority Impersonation & Isolation Scam",
    tacticAr:
      "يخيف الضحية ببلاغ أمني أو جمركي مزيف ويطلب السرية التامة والتحويل الفوري لتسوية الموقف.",
    tacticEn:
      "Uses fake legal/police threats, demands strict secrecy, and pressures an immediate transfer.",
  },
  {
    id: "delivery-kyc-phishing",
    signals: [
      "remote_verification_trap",
      "money_amount_hook",
      "urgency_threat",
    ],
    titleAr: "تصيد رسائل الشحن وتحديث البيانات",
    titleEn: "Fake Delivery Fee / KYC Update Phishing",
    tacticAr:
      "يرسل رابطًا مزيفًا لتسديد رسوم شحن صغيرة أو تحديث KYC لسرقة بيانات البطاقة البنكية كاملة.",
    tacticEn:
      "Sends a fake courier or KYC link requesting a small fee to harvest full payment card details.",
  },
];

const RESCUE_PATTERNS =
  /حولت\s*(?:لهم|الفلوس|المبلغ|المال)|شاركت\s*(?:الشاشة|الرمز|الكود)|(?:اعطيت(?:ه|هم)?|عطيت(?:ه|هم)?|سلمت(?:ه|هم)?)\s*(?:الرمز|الكود|البطاقة)|(?:ارسلت|ارسل)\s*(?:لهم\s*)?(?:الرمز|الكود|كلمة\s*المرور)|already\s*(?:transferred|paid|sent|shared\s*(?:my\s*)?(?:screen|code|otp)|gave\s*(?:the\s*)?(?:code|otp|card))/iu;

export function highlightDangerPhrases(text: string): TextHighlightSegment[] {
  if (!text) return [];
  const { normalized, starts, ends } = normalizeArabicWithIndexMap(text);
  const spans: Array<{
    start: number;
    end: number;
    signalId: BehavioralSignalId;
  }> = [];

  for (const sig of BEHAVIORAL_SIGNALS) {
    const globalRe = new RegExp(sig.pattern.source, "giu");
    let m: RegExpExecArray | null;
    while ((m = globalRe.exec(normalized)) !== null) {
      if (m[0].length === 0) break;
      const matchStart = m.index;
      const matchEnd = m.index + m[0].length - 1;
      const origStart = starts[matchStart];
      const origEnd = ends[matchEnd];
      if (origStart === undefined || origEnd === undefined) continue;
      spans.push({
        start: origStart,
        end: origEnd,
        signalId: sig.id,
      });
    }
  }

  if (spans.length === 0) {
    return [{ text, danger: false }];
  }

  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: typeof spans = [];
  for (const span of spans) {
    const prev = merged[merged.length - 1];
    if (!prev || span.start > prev.end) {
      merged.push({ ...span });
    } else if (span.end > prev.end) {
      prev.end = span.end;
    }
  }

  const segments: TextHighlightSegment[] = [];
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ text: text.slice(cursor, span.start), danger: false });
    }
    segments.push({
      text: text.slice(span.start, span.end),
      danger: true,
      signalId: span.signalId,
    });
    cursor = span.end;
  }
  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), danger: false });
  }
  return segments;
}

export function matchScamPlaybookCase(
  text: string,
  detected: BehavioralSignal[],
): ScamCaseMatch | null {
  if (detected.length < 2) return null;
  const normalized = normalizeArabicForMatching(text);
  const signalWeights = new Map<BehavioralSignalId, number>(
    detected.map((s) => [s.id, s.weight]),
  );
  const rescueRequired = RESCUE_PATTERNS.test(normalized);

  let best: ScamCaseMatch | null = null;
  let bestWeight = 0;
  for (const entry of SCAM_CASE_KB) {
    const matchedIds = entry.signals.filter((id) => signalWeights.has(id));
    if (matchedIds.length < 2) continue;
    const similarity = Math.round(
      (matchedIds.length / entry.signals.length) * 100,
    );
    const overlapWeight = matchedIds.reduce(
      (sum, id) => sum + (signalWeights.get(id) ?? 0),
      0,
    );
    if (
      !best ||
      similarity > best.similarity ||
      (similarity === best.similarity && overlapWeight > bestWeight)
    ) {
      best = {
        id: entry.id,
        titleAr: entry.titleAr,
        titleEn: entry.titleEn,
        tacticAr: entry.tacticAr,
        tacticEn: entry.tacticEn,
        similarity,
        rescueRequired,
      };
      bestWeight = overlapWeight;
    }
  }
  return best;
}

export function evaluateBehavioralScam(text: string): BehavioralAssessment {
  const trimmed = text.trim();
  if (!trimmed) {
    return {
      score: 0,
      signals: [],
      highlights: [],
      ragCase: null,
      rescueTrigger: false,
    };
  }

  const normalized = normalizeArabicForMatching(trimmed);
  const signals = BEHAVIORAL_SIGNALS.filter((sig) =>
    sig.pattern.test(normalized),
  );
  const rawScore = signals.reduce((sum, sig) => sum + sig.weight, 0);
  const score = Math.min(100, rawScore);
  const highlights = highlightDangerPhrases(trimmed);
  const ragCase = matchScamPlaybookCase(normalized, signals);
  const rescueTrigger = RESCUE_PATTERNS.test(normalized);

  return {
    score,
    signals,
    highlights,
    ragCase,
    rescueTrigger,
  };
}
