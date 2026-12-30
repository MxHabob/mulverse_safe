export const COUNTRIES = [
  { code: "SA", name: "Saudi Arabia" },
  { code: "AE", name: "United Arab Emirates" },
  { code: "YE", name: "Yemen" },
  { code: "EG", name: "Egypt" },
  { code: "KW", name: "Kuwait" },
  { code: "QA", name: "Qatar" },
  { code: "OM", name: "Oman" },
  { code: "BH", name: "Bahrain" },
  { code: "JO", name: "Jordan" },
  { code: "US", name: "United States" },
  { code: "GB", name: "United Kingdom" },
] as const;

const TIMEZONE_TO_COUNTRY: Record<
  string,
  { code: string; city: string; region: string }
> = {
  "Asia/Riyadh": { code: "SA", city: "Riyadh", region: "Riyadh" },
  "Asia/Dubai": { code: "AE", city: "Dubai", region: "Dubai" },
  "Asia/Aden": { code: "YE", city: "Aden", region: "Aden" },
  "Africa/Cairo": { code: "EG", city: "Cairo", region: "Cairo" },
  "Asia/Kuwait": { code: "KW", city: "Kuwait City", region: "Al Asimah" },
  "Asia/Qatar": { code: "QA", city: "Doha", region: "Doha" },
  "Asia/Muscat": { code: "OM", city: "Muscat", region: "Muscat" },
  "Asia/Bahrain": { code: "BH", city: "Manama", region: "Capital" },
  "Asia/Amman": { code: "JO", city: "Amman", region: "Amman" },
  "Europe/London": { code: "GB", city: "London", region: "London" },
  "America/New_York": { code: "US", city: "New York", region: "New York" },
};

export function detectDeviceGeo(): {
  countryCode: string;
  countryName: string;
  regionName: string;
  city: string;
} {
  let code = "SA";
  let regionName = "";
  let city = "";

  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const mapped = tz ? TIMEZONE_TO_COUNTRY[tz] : undefined;
    if (mapped) {
      code = mapped.code;
      regionName = mapped.region;
      city = mapped.city;
    } else if (typeof navigator !== "undefined" && navigator.language) {
      const regionPart = navigator.language.split(/[-_]/)[1]?.toUpperCase();
      if (regionPart && COUNTRIES.some((c) => c.code === regionPart)) {
        code = regionPart;
      }
    }
  } catch {
    // Fallback to default
  }

  const countryName =
    COUNTRIES.find((c) => c.code === code)?.name ?? "Saudi Arabia";
  return { countryCode: code, countryName, regionName, city };
}
