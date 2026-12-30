<script lang="ts">
import { createMutation, useQueryClient } from "@tanstack/svelte-query";
import { toast } from "@safe/ui";
import {
  extractApiError,
  getSessionOrganizationId,
  getSessionUserName,
  registerOrganizationAndAdmin,
  setLastEmail,
  startLicenseTrial,
} from "#lib/api/client";
import { safeQueryKeys } from "#lib/core/queries";
import { detectDeviceGeo } from "#lib/features/auth/device-locale";
import OnboardingAdminStep from "#lib/features/auth/onboarding-admin-step.svelte";
import OnboardingBrandPanel from "#lib/features/auth/onboarding-brand-panel.svelte";
import OnboardingOrgStep from "#lib/features/auth/onboarding-org-step.svelte";
import { l, localeState } from "#lib/i18n.svelte";
import AnimatedLogo from "#lib/shared/animated-logo.svelte";

let {
  onGoToLogin,
  onComplete,
}: {
  onGoToLogin: () => void;
  onComplete: (result: {
    connectionMode: "api" | "local";
    accessKey?: string;
    refreshToken?: string;
    userName?: string;
    organizationId?: string;
    organizationName?: string;
  }) => void;
} = $props();

const qc = useQueryClient();
const initialGeo = detectDeviceGeo();

let step = $state<1 | 2>(1);
let organizationName = $state("");
let institutionType = $state("enterprise");
let organizationSize = $state("11-50");
let countryCode = $state(initialGeo.countryCode);
let countryName = $state(initialGeo.countryName);
let regionName = $state(initialGeo.regionName);
let city = $state(initialGeo.city);
let displayName = $state("");
let adminPhone = $state("");
let email = $state("");
let password = $state("");

const registerMutation = createMutation(() => ({
  mutationFn: async () => {
    const trimmedOrg = organizationName.trim();
    const res = await registerOrganizationAndAdmin({
      organizationName: trimmedOrg,
      displayName: displayName.trim(),
      email: email.trim(),
      password,
    });
    const orgId = getSessionOrganizationId(res);
    const orgName = res.organization?.name ?? trimmedOrg;
    try {
      const next = await startLicenseTrial({
        organizationId: orgId || undefined,
        organizationName: orgName || undefined,
        organizationNameAr:
          localeState.locale === "ar" ? orgName || undefined : undefined,
        institutionType,
        organizationSize,
        countryCode,
        countryName,
        regionName: regionName.trim() || undefined,
        city: city.trim() || undefined,
        adminName: displayName.trim() || undefined,
        adminEmail: email.trim() || undefined,
        adminPhone: adminPhone.trim() || undefined,
      });
      qc.setQueryData(safeQueryKeys.license(), next);
    } catch {
      // Trial may already be active or server-managed
    }
    return { res, orgId, orgName };
  },
  onSuccess: ({ res, orgId, orgName }) => {
    password = "";
    onComplete({
      connectionMode: "api",
      accessKey: res.access_token,
      refreshToken: res.refresh_token,
      userName: getSessionUserName(res),
      organizationId: orgId || undefined,
      organizationName: orgName || undefined,
    });
  },
  onError: (err) => {
    const msg = extractApiError(err, "");
    if (msg.toLowerCase().includes("already") || msg.includes("409")) {
      setLastEmail(email.trim());
      toast.info(l("safe_auth_email_exists"));
      onGoToLogin();
    }
  },
}));

const authError = $derived.by(() => {
  if (!registerMutation.error) return "";
  const msg = extractApiError(registerMutation.error, "Registration failed");
  if (msg.toLowerCase().includes("already") || msg.includes("409")) {
    return l("safe_auth_email_exists");
  }
  return msg;
});
</script>

<div class="grid h-full min-h-0 overflow-y-auto bg-background text-foreground lg:grid-cols-[1.38fr_0.82fr]">
  <section class="flex min-h-0 flex-col justify-between p-6 sm:p-10 lg:p-14">
    <div class="mx-auto flex w-full max-w-xl flex-1 flex-col justify-center gap-6">
      <div class="mx-auto flex items-center gap-2 text-sm font-semibold lg:hidden" dir="ltr">
        <AnimatedLogo size={44} />
        <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
      </div>

      <div class="grid grid-cols-2 gap-2" aria-label={l("safe_onboarding_title")}>
        <button
          type="button"
          disabled={step === 1}
          onclick={() => (step = 1)}
          aria-label="1"
          class={["h-1 w-full rounded-full transition-colors", step >= 1 ? "bg-brand-accent" : "bg-border"]}
        ></button>
        <div
          class={["h-1 w-full rounded-full transition-colors", step >= 2 ? "bg-brand-accent" : "bg-border"]}
        ></div>
      </div>

      {#if step === 1}
        <OnboardingOrgStep
          bind:organizationName
          bind:institutionType
          bind:organizationSize
          bind:countryCode
          bind:countryName
          bind:regionName
          bind:city
          onNext={() => (step = 2)}
          {onGoToLogin}
        />
      {:else}
        <OnboardingAdminStep
          bind:displayName
          bind:adminPhone
          bind:email
          bind:password
          busy={registerMutation.isPending}
          error={authError}
          onBack={() => (step = 1)}
          onSubmit={() => registerMutation.mutate()}
        />
      {/if}
    </div>

    <p class="text-center text-xs text-muted-foreground">
      {l("safe_auth_terms_prefix")}
      <a
        href="https://www.mulverse.com/p/safe/terms"
        target="_blank"
        rel="noreferrer"
        class="underline hover:text-foreground"
      >
        {l("safe_auth_terms")}
      </a>
      {l("safe_auth_and")}
      <a
        href="https://www.mulverse.com/p/safe/privacy"
        target="_blank"
        rel="noreferrer"
        class="underline hover:text-foreground"
      >
        {l("safe_auth_privacy")}
      </a>
    </p>
  </section>

  <OnboardingBrandPanel />
</div>
