export type Locale = "ar" | "en";

export type FlatDictionary = Record<string, string>;

export function mergeDictionaries(
  ...dicts: Array<FlatDictionary | undefined>
): FlatDictionary {
  return Object.assign({}, ...dicts.filter(Boolean));
}

export function formatMessage(
  dictOrTemplate: FlatDictionary | string,
  keyOrParams?: string | Record<string, string | number>,
  params?: Record<string, string | number>,
  _locale?: string,
  fallbackDict?: FlatDictionary,
): string {
  const template =
    typeof dictOrTemplate === "string"
      ? dictOrTemplate
      : (dictOrTemplate[keyOrParams as string] ??
        fallbackDict?.[keyOrParams as string] ??
        String(keyOrParams ?? ""));
  const resolvedParams =
    typeof dictOrTemplate === "string"
      ? (keyOrParams as Record<string, string | number> | undefined)
      : params;
  if (!resolvedParams) return template;
  return template.replace(/\{(\w+)\}/g, (_, key: string) =>
    key in resolvedParams ? String(resolvedParams[key]) : `{${key}}`,
  );
}

export const messages = {
  ar: {
    appName: "Mulverse Safe",
    tagline: "منصة الأمن السيبراني وحماية الأجهزة والشبكات",
    desktop: {
      networkMonitoring: "مراقبة الشبكات والأجهزة",
      attackDetection: "اكتشاف الهجمات وتحليل البروتوكولات (Zeek)",
      packetCapture: "التقاط الحزم الكامل (Full Packet Capture)",
      threatHunting: "صائد التهديدات وإدارة الحوادث",
    },
    mobile: {
      scamCenter: "مركز تنبيهات الاحتيال",
      scamAnalysis: "تحليل رسائل الاحتيال",
      phishingLinks: "كشف روابط التصيد",
      qrScanner: "فاحص رمز QR الآمن",
      dnsBlocking: "حجب DNS",
      lookalikeDomains: "كشف النطاقات المتشابهة",
      screenShareMonitor: "مراقبة مشاركة الشاشة المشبوهة",
      signedRules: "تحديثات القواعد الموقعة (Ed25519)",
      aiRisk: "تحليل المخاطر بالذكاء الاصطناعي",
      feedbackEngine: "محرك التغذية الراجعة الذكي",
    },
    license: {
      active: "الترخيص نشط",
      trial: "فترة تجريبية",
      expired: "منتهي الصلاحية",
      activate: "تفعيل مفتاح المنتج",
    },
  },
  en: {
    appName: "Mulverse Safe",
    tagline: "Cybersecurity, Network Defense & Mobile Shield Platform",
    desktop: {
      networkMonitoring: "Network & Device Monitoring",
      attackDetection: "Attack Detection & Zeek Protocol Analysis",
      packetCapture: "Full Packet Capture",
      threatHunting: "Threat Hunting & Incident Management",
    },
    mobile: {
      scamCenter: "Scam Alert Center",
      scamAnalysis: "Scam Message Analysis",
      phishingLinks: "Phishing Link Detection",
      qrScanner: "Safe QR Scanner",
      dnsBlocking: "DNS Blocking",
      lookalikeDomains: "Lookalike Domain Detection",
      screenShareMonitor: "Suspicious Screen-Share Monitor",
      signedRules: "Ed25519 Signed Rule Updates",
      aiRisk: "AI Risk Analysis",
      feedbackEngine: "Adaptive Feedback Engine",
    },
    license: {
      active: "License Active",
      trial: "Trial Period",
      expired: "Expired",
      activate: "Activate Product Key",
    },
  },
} as const;

export function t(locale: Locale = "ar") {
  return messages[locale];
}
