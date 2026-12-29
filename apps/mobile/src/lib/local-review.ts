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
  insecure: [
    "يستخدم الرابط اتصال HTTP غير مشفّر.",
    "This link uses unencrypted HTTP.",
  ],
  opaque: ["تعذّرت قراءة وجهة الرابط.", "The destination could not be read."],
  action: [
    "يتضمن الرمز إجراءً على الجهاز. تحقّق من مصدره أولًا.",
    "This code contains a device action. Verify the source first.",
  ],
};
type Reason = keyof typeof reasonText;

export function reviewContent(input: string) {
  const reasons = new Set<Reason>();
  const hosts = new Set<string>();
  const invisible = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
  const text = input.normalize("NFKC").trim();
  const clean = text.replace(invisible, "");
  if (clean !== text) reasons.add("hidden");
  const normalized = clean
    .toLowerCase()
    .replace(/[\u064B-\u065F\u0640]/g, "")
    .replace(/[أإآ]/g, "ا");
  const request = normalized.replace(
    /(?:لا\s+(?:تشارك|ترسل|تعط)|(?:do not|don't|never)\s+(?:share|send|give))[^.،!؟\n]{0,55}/g,
    "",
  );
  if (
    /(?:ارسل|ادخل|شارك|اعطني|زودني|send|share|enter|provide).{0,40}(?:رمز|كود|كلمة (?:مرور|المرور|السر)|otp|verification code|password)/i.test(
      request,
    )
  )
    reasons.add("secret");
  if (
    /فورا|تعليق حساب|ايقاف حساب|خلال \S+ (?:دقائق|دقيقة)|urgent|immediately|account (?:has been |will be )?(?:locked|suspended)/i.test(
      normalized,
    )
  )
    reasons.add("pressure");
  if (
    /حول المبلغ|ادفع|دفع رسوم|سدد|transfer money|pay (?:now|the fee)/i.test(
      normalized,
    )
  )
    reasons.add("payment");
  if (
    /^(?:wifi|tel|sms|smsto|intent|javascript|data|file|mailto|otpauth):/i.test(
      clean,
    )
  )
    reasons.add("action");

  const links: string[] =
    clean.match(/(?:https?:\/\/|www\.)[^\s<>"'،]+/gi) ?? [];
  if (!links.length && /^[^\s/]+\.[a-z]{2,}(?:[/?#]\S*)?$/i.test(clean))
    links.push(clean);
  for (const link of links) {
    try {
      const url = new URL(/^https?:/i.test(link) ? link : "https://" + link);
      const host = url.hostname.toLowerCase().replace(/\.$/, "");
      if (!host) throw new Error("Missing host");
      hosts.add(host);
      if (
        url.username ||
        url.password ||
        /(^|\.)xn--|^\d+\.\d+\.\d+\.\d+$|^\[/.test(host)
      )
        reasons.add("identity");
      if (
        /^(?:www\.)?(?:bit\.ly|t\.co|tinyurl\.com|is\.gd|shorturl\.at)$/.test(
          host,
        )
      )
        reasons.add("redirect");
      if (url.protocol === "http:") reasons.add("insecure");
    } catch {
      reasons.add("opaque");
    }
  }
  return {
    hosts: [...hosts],
    reasons: [...reasons].map((reason) => reasonText[reason]),
    asksForSecret: reasons.has("secret"),
  };
}
