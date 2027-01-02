function normalizeHost(host) {
  return String(host || "")
    .trim()
    .toLowerCase()
    .replace(/\.$/, "")
    .replace(/^www\./, "");
}

function normalizeConfusables(host) {
  return normalizeHost(host)
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

function extractRegistrableLabel(host) {
  const parts = normalizeHost(host).split(".").filter(Boolean);
  if (parts.length >= 3) {
    const sld = parts[parts.length - 2] || "";
    const tld = parts[parts.length - 1] || "";
    if (
      tld.length === 2 &&
      ["com", "net", "org", "gov", "edu", "co"].includes(sld)
    ) {
      return parts[parts.length - 3] || "";
    }
  }
  if (parts.length >= 2) {
    return parts[parts.length - 2] || "";
  }
  return parts[0] || "";
}

function hasMixedScript(host) {
  const hasLatin = /[a-z]/i.test(host);
  const hasGreekOrCyrillic = /[\u0370-\u04FF]/.test(host);
  const hasArabicBlock = /[\u0600-\u06FF]/.test(host);
  if (hasLatin && (hasGreekOrCyrillic || hasArabicBlock)) return true;

  const hasStandardArabic = /[\u0621-\u064A]/.test(host);
  const hasPersianConfusable =
    /[\u067E\u0686\u0698\u06A9\u06AF\u06CC\u06C1\u06D2]/.test(host);
  return hasStandardArabic && hasPersianConfusable;
}

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => [i]);
  for (let j = 1; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
    }
  }
  return dp[m][n];
}

/**
 * Detects lookalike / homograph domains against saved Mulverse Pass vault hosts.
 */
function detectLookalikeDomain(currentHost, vaultDomains = []) {
  const cleanHost = normalizeHost(currentHost);
  if (!cleanHost) {
    return { suspicious: false, reason: null, matchedDomain: null };
  }

  if (/(^|\.)xn--/.test(cleanHost)) {
    return {
      suspicious: true,
      reason: "punycode_homograph",
      matchedDomain: cleanHost,
    };
  }

  if (hasMixedScript(cleanHost)) {
    return {
      suspicious: true,
      reason: "mixed_script_homograph",
      matchedDomain: cleanHost,
    };
  }

  const normalizedSavedList = vaultDomains
    .map((saved) => normalizeHost(saved))
    .filter(Boolean);

  if (
    normalizedSavedList.some(
      (cleanSaved) =>
        cleanHost === cleanSaved || cleanHost.endsWith(`.${cleanSaved}`),
    )
  ) {
    return { suspicious: false, reason: null, matchedDomain: null };
  }

  const normalizedCurrent = normalizeConfusables(cleanHost);
  const allLabels = cleanHost.split(".").filter(Boolean);
  const hostLabels = (
    allLabels.length >= 2 ? allLabels.slice(0, -1) : allLabels
  ).map((label) => normalizeConfusables(label));

  for (const cleanSaved of normalizedSavedList) {
    const normalizedSaved = normalizeConfusables(cleanSaved);
    if (
      normalizedCurrent === normalizedSaved ||
      (normalizedSaved.length >= 6 &&
        levenshtein(normalizedCurrent, normalizedSaved) <= 1)
    ) {
      return {
        suspicious: true,
        reason: "vault_domain_impersonation",
        matchedDomain: cleanSaved,
      };
    }

    const savedLabel = normalizeConfusables(
      extractRegistrableLabel(cleanSaved),
    );
    if (!savedLabel) continue;
    for (const label of hostLabels) {
      if (savedLabel.length >= 3 && label === savedLabel) {
        return {
          suspicious: true,
          reason: "vault_domain_impersonation",
          matchedDomain: cleanSaved,
        };
      }
      if (savedLabel.length >= 4 && label.includes(savedLabel)) {
        return {
          suspicious: true,
          reason: "vault_domain_impersonation",
          matchedDomain: cleanSaved,
        };
      }
      if (savedLabel.length >= 5) {
        const maxDist = savedLabel.length >= 7 ? 2 : 1;
        const dist = levenshtein(label, savedLabel);
        if (dist > 0 && dist <= maxDist) {
          return {
            suspicious: true,
            reason: "vault_domain_impersonation",
            matchedDomain: cleanSaved,
          };
        }
      }
    }
  }

  return { suspicious: false, reason: null, matchedDomain: null };
}

/**
 * Flags password forms that submit credentials to a different origin/domain
 * or downgrade from HTTPS to HTTP.
 */
function inspectFormSubmission(
  pageHost,
  actionUrl,
  hasPasswordField,
  pageProtocol = "https:",
) {
  if (!hasPasswordField || !actionUrl) {
    return { suspicious: false, reason: null };
  }
  const trimmedAction = String(actionUrl).trim();
  if (/^(?:javascript|data):/i.test(trimmedAction)) {
    return {
      suspicious: true,
      reason: "cross_origin_password_exfiltration",
      targetHost: trimmedAction.split(":")[0].toLowerCase(),
    };
  }
  const proto = String(pageProtocol || "https:")
    .toLowerCase()
    .endsWith(":")
    ? String(pageProtocol || "https:").toLowerCase()
    : `${String(pageProtocol).toLowerCase()}:`;
  try {
    const target = new URL(trimmedAction, `${proto}//${pageHost}`);
    const pageBase = normalizeHost(pageHost);
    const targetBase = normalizeHost(target.hostname);
    if (proto === "https:" && target.protocol === "http:") {
      return {
        suspicious: true,
        reason: "insecure_password_downgrade",
        targetHost: targetBase || pageBase,
      };
    }
    if (
      targetBase &&
      targetBase !== pageBase &&
      !targetBase.endsWith(`.${pageBase}`)
    ) {
      return {
        suspicious: true,
        reason: "cross_origin_password_exfiltration",
        targetHost: targetBase,
      };
    }
  } catch {
    return { suspicious: false, reason: null };
  }
  return { suspicious: false, reason: null };
}

function isSensitiveActionElement(el) {
  if (!el) return false;
  const tag = (el.tagName || "").toUpperCase();
  const type = (el.getAttribute?.("type") || "").toLowerCase();
  const text = (el.textContent || el.value || "").toLowerCase();
  if (tag === "BUTTON" || (tag === "INPUT" && type === "submit")) {
    const form = el.closest?.("form");
    if (form?.querySelector?.("input[type='password']")) {
      return true;
    }
    return /pay|checkout|transfer|confirm|send|submit|sign\s*in|log\s*in|login|continue|verify|دفع|تحويل|تأكيد|تاكيد|إرسال|ارسال|تسجيل\s*الدخول|دخول|متابعة/i.test(
      text,
    );
  }
  return false;
}

(function attachMulverseSafeDetector() {
  const api = {
    normalizeHost,
    normalizeConfusables,
    extractRegistrableLabel,
    hasMixedScript,
    detectLookalikeDomain,
    inspectFormSubmission,
    isSensitiveActionElement,
  };
  globalThis.__MULVERSE_SAFE_DETECTOR__ = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})();
