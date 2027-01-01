function normalizeConfusables(host) {
  return String(host || "")
    .trim()
    .toLowerCase()
    .replace(/^www\./, "")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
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
  const cleanHost = String(currentHost || "")
    .trim()
    .toLowerCase();
  if (!cleanHost)
    return { suspicious: false, reason: null, matchedDomain: null };

  if (cleanHost.includes("xn--")) {
    return {
      suspicious: true,
      reason: "punycode_homograph",
      matchedDomain: cleanHost,
    };
  }

  const normalizedCurrent = normalizeConfusables(cleanHost);
  for (const saved of vaultDomains) {
    const cleanSaved = String(saved || "")
      .trim()
      .toLowerCase()
      .replace(/^www\./, "");
    if (
      !cleanSaved ||
      cleanHost === cleanSaved ||
      cleanHost.endsWith(`.${cleanSaved}`)
    ) {
      continue;
    }
    const normalizedSaved = normalizeConfusables(cleanSaved);
    if (
      normalizedCurrent === normalizedSaved ||
      levenshtein(normalizedCurrent, normalizedSaved) <= 1
    ) {
      return {
        suspicious: true,
        reason: "vault_domain_impersonation",
        matchedDomain: cleanSaved,
      };
    }
  }
  return { suspicious: false, reason: null, matchedDomain: null };
}

/**
 * Flags password forms that submit credentials to a different origin/domain.
 */
function inspectFormSubmission(pageHost, actionUrl, hasPasswordField) {
  if (!hasPasswordField || !actionUrl) {
    return { suspicious: false, reason: null };
  }
  try {
    const target = new URL(actionUrl, `https://${pageHost}`);
    const pageBase = String(pageHost || "")
      .toLowerCase()
      .replace(/^www\./, "");
    const targetBase = target.hostname.toLowerCase().replace(/^www\./, "");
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
    return /pay|checkout|transfer|confirm|send|submit|دفع|تحويل|تأكيد|إرسال/.test(
      text,
    );
  }
  return false;
}

(function attachMulverseSafeDetector() {
  const api = {
    normalizeConfusables,
    detectLookalikeDomain,
    inspectFormSubmission,
    isSensitiveActionElement,
  };
  globalThis.__MULVERSE_SAFE_DETECTOR__ = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})();
