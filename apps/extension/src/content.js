(function () {
  const detector = globalThis.__MULVERSE_SAFE_DETECTOR__;
  if (!detector) return;
  const {
    detectLookalikeDomain,
    inspectFormSubmission,
    isSensitiveActionElement,
  } = detector;

  const LOGO_SVG = `<svg width="22" height="24" viewBox="0 0 384 442" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M192 0L362 77C376.667 83.6667 384 95.3333 384 112V228C384 262.667 372 293.667 348 321L347 228V118L192 48L37 118V228L36 321C12 293.667 0 262.667 0 228V112C0 95.3333 7.33333 83.6667 22 77L192 0Z" fill="#D32F2F"/><path d="M64 142C64 125.333 71.6667 122 87 132L192 210L297 132C312.333 122 320 125.333 320 142V317L270 357V206L192 263L114 206V304C114 320 120 333.667 132 345L248 410L192 442L94 375C74 361 64 342.333 64 319V142Z" fill="#EF5350"/></svg>`;

  let shieldConfig = {
    enabled: true,
    vaultDomains: ["mulverse.com"],
  };

  const storage = globalThis.chrome?.storage?.local;
  if (storage) {
    storage.get(["enabled", "vaultDomains"], (saved) => {
      if (typeof saved?.enabled === "boolean")
        shieldConfig.enabled = saved.enabled;
      if (Array.isArray(saved?.vaultDomains))
        shieldConfig.vaultDomains = saved.vaultDomains;
    });
    globalThis.chrome?.storage?.onChanged?.addListener((changes) => {
      if (changes.enabled)
        shieldConfig.enabled = Boolean(changes.enabled.newValue);
      if (Array.isArray(changes.vaultDomains?.newValue)) {
        shieldConfig.vaultDomains = changes.vaultDomains.newValue;
      }
    });
  }

  function incrementBlocked() {
    if (!storage) return;
    storage.get(["blockedCount"], (saved) => {
      const next =
        (typeof saved?.blockedCount === "number" ? saved.blockedCount : 0) + 1;
      storage.set({ blockedCount: next });
    });
  }

  function showShadowWarning(
    titleAr,
    titleEn,
    message,
    targetDomain,
    onProceed,
  ) {
    const existing = document.getElementById("mulverse-safe-guard-host");
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = "mulverse-safe-guard-host";
    const shadow = host.attachShadow({ mode: "closed" });

    const box = document.createElement("div");
    box.setAttribute(
      "style",
      "position:fixed;inset:0;z-index:2147483647;background:rgba(10,10,12,0.82);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;font-family:'IBM Plex Sans Arabic',system-ui,sans-serif;padding:16px;",
    );

    const card = document.createElement("div");
    card.setAttribute(
      "style",
      "max-width:440px;width:100%;background:#121215;color:#fafafa;border:1px solid #27272a;border-top:3px solid #d32f2f;border-radius:10px;padding:20px;box-shadow:0 24px 48px rgba(0,0,0,0.5);",
    );

    const brandRow = document.createElement("div");
    brandRow.setAttribute(
      "style",
      "display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid #27272a;",
    );
    brandRow.innerHTML = `<div style="display:flex;align-items:center;gap:8px;font-weight:700;font-size:14px;">${LOGO_SVG}<span>Mulverse <span style="color:#ef5350;">Safe</span></span></div><span style="font-size:11px;padding:2px 8px;border-radius:6px;background:#361c20;color:#ef9a9a;font-weight:600;">Web Shield</span>`;

    const h = document.createElement("h3");
    h.textContent = `${titleAr} · ${titleEn}`;
    h.setAttribute(
      "style",
      "margin:0 0 8px;font-size:15px;color:#ef5350;font-weight:700;",
    );

    const domainPill = document.createElement("div");
    domainPill.textContent = targetDomain;
    domainPill.setAttribute(
      "style",
      "display:inline-block;margin-bottom:10px;padding:3px 8px;border-radius:6px;background:#16161a;border:1px solid #27272a;font-family:ui-monospace,monospace;font-size:12px;color:#fafafa;",
    );

    const p = document.createElement("p");
    p.textContent = message;
    p.setAttribute(
      "style",
      "margin:0 0 16px;font-size:13px;line-height:1.6;color:#d4d4d8;",
    );

    const row = document.createElement("div");
    row.setAttribute(
      "style",
      "display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;",
    );

    const cancelBtn = document.createElement("button");
    cancelBtn.textContent = "إغلاق وحماية · Stay Safe";
    cancelBtn.setAttribute(
      "style",
      "padding:9px 14px;border-radius:6px;border:none;background:#d32f2f;color:#fff;font-weight:600;cursor:pointer;font-size:12px;",
    );
    cancelBtn.onclick = () => {
      resetHold();
      host.remove();
    };

    // 3-second hold panic-breaker to proceed
    const holdBtn = document.createElement("button");
    holdBtn.textContent = "اضغط مطولًا 3 ثوانٍ للمتابعة · Hold 3s";
    holdBtn.setAttribute(
      "style",
      "padding:9px 14px;border-radius:6px;border:1px solid #3f3f46;background:#16161a;color:#a1a1aa;font-weight:600;cursor:pointer;font-size:12px;",
    );

    let holdTimer = null;
    let startedAt = 0;
    const resetHold = () => {
      if (holdTimer) clearInterval(holdTimer);
      holdTimer = null;
      holdBtn.textContent = "اضغط مطولًا 3 ثوانٍ للمتابعة · Hold 3s";
    };
    holdBtn.onpointerdown = () => {
      startedAt = Date.now();
      holdTimer = setInterval(() => {
        const left = Math.max(
          0,
          3 - Math.floor((Date.now() - startedAt) / 1000),
        );
        holdBtn.textContent = `جارٍ التأكيد (${left}s)...`;
        if (Date.now() - startedAt >= 3000) {
          resetHold();
          host.remove();
          onProceed?.();
        }
      }, 100);
    };
    holdBtn.onpointerup = resetHold;
    holdBtn.onpointerleave = resetHold;
    holdBtn.onpointercancel = resetHold;

    row.append(holdBtn, cancelBtn);
    card.append(brandRow, h, domainPill, p, row);
    box.append(card);
    shadow.append(box);
    document.documentElement.appendChild(host);
  }

  // Pause -> Verify -> Replay on payment/transfer/login actions
  let replaying = false;

  function checkActionAndIntercept(event, form, submitter, replayFn) {
    if (!shieldConfig.enabled || replaying) return;
    const hasPw = Boolean(form?.querySelector?.("input[type='password']"));
    const actionUrl =
      submitter?.getAttribute?.("formaction") ||
      form?.getAttribute?.("action") ||
      "";
    const formCheck = inspectFormSubmission(
      location.hostname,
      actionUrl,
      hasPw,
      location.protocol,
    );

    if (formCheck.suspicious) {
      event.preventDefault();
      event.stopImmediatePropagation();
      incrementBlocked();
      const isDowngrade = formCheck.reason === "insecure_password_downgrade";
      showShadowWarning(
        isDowngrade
          ? "تحذير إرسال كلمة المرور عبر اتصال غير مشفّر"
          : "تحذير تسريب كلمة المرور",
        isDowngrade
          ? "Insecure Password Submission Blocked"
          : "Credential Exfiltration Blocked",
        isDowngrade
          ? "يحاول هذا النموذج إرسال كلمة مرورك عبر HTTP غير المشفّر."
          : "يحاول هذا النموذج إرسال كلمة مرورك إلى نطاق خارجي مختلف عن الموقع الحالي.",
        formCheck.targetHost || location.hostname,
        replayFn,
      );
      return;
    }

    const domainCheck = detectLookalikeDomain(
      location.hostname,
      shieldConfig.vaultDomains,
    );
    if (domainCheck.suspicious) {
      event.preventDefault();
      event.stopImmediatePropagation();
      incrementBlocked();
      showShadowWarning(
        "انتحال نطاق محفوظ في Mulverse Pass",
        "Suspicious Lookalike Domain",
        `تم رصد تشابه مريب مع النطاق المحفوظ (${domainCheck.matchedDomain}). تحقّق من العنوان قبل الدفع أو الإرسال.`,
        location.hostname,
        replayFn,
      );
    }
  }

  document.addEventListener(
    "click",
    (event) => {
      if (!shieldConfig.enabled || replaying) return;
      const target = event.target?.closest?.("button, input[type='submit']");
      if (!isSensitiveActionElement(target)) return;
      const form = target.closest?.("form");
      checkActionAndIntercept(event, form, target, () => {
        replaying = true;
        target.click();
        replaying = false;
      });
    },
    true,
  );

  document.addEventListener(
    "submit",
    (event) => {
      if (!shieldConfig.enabled || replaying) return;
      const form = event.target;
      if (!form || form.tagName !== "FORM") return;
      const submitter = event.submitter || null;
      checkActionAndIntercept(event, form, submitter, () => {
        replaying = true;
        if (typeof form.requestSubmit === "function") {
          form.requestSubmit(submitter || undefined);
        } else {
          form.submit();
        }
        replaying = false;
      });
    },
    true,
  );
})();
