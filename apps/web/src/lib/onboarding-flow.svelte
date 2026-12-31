<script lang="ts">
import { createMutation, useQueryClient } from "@tanstack/svelte-query";
import { toast } from "@safe/ui";
import { Button } from "@safe/ui/button";
import { Label } from "@safe/ui/label";
import { OtpInput } from "@safe/ui/otp-input";
import {
  extractApiError,
  getSessionOrganizationId,
  getSessionUserName,
  requestEmailOtpCode,
  setLastEmail,
  startLicenseTrial,
  verifyEmailOtpCode,
} from "#lib/api/client";
import { safeQueryKeys } from "#lib/core/queries";
import { detectDeviceGeo } from "#lib/features/auth/device-locale";
import OnboardingAdminStep from "#lib/features/auth/onboarding-admin-step.svelte";
import OnboardingBrandPanel from "#lib/features/auth/onboarding-brand-panel.svelte";
import OnboardingOrgStep from "#lib/features/auth/onboarding-org-step.svelte";
import OtpChallengeDialog from "#lib/features/auth/otp-challenge-dialog.svelte";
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
    teamMode?: "red" | "blue";
  }) => void;
} = $props();

const qc = useQueryClient();
const initialGeo = detectDeviceGeo();

let step = $state<1 | 2 | 3>(1);
let challengeOpen = $state(false);
let organizationName = $state("");
let institutionType = $state("enterprise");
let organizationSize = $state("11-50");
let teamMode = $state<"red" | "blue">("blue");
let countryCode = $state(initialGeo.countryCode);
let countryName = $state(initialGeo.countryName);
let regionName = $state(initialGeo.regionName);
let city = $state(initialGeo.city);
let displayName = $state("");
let adminPhone = $state("");
let email = $state("");
let otpCode = $state("");
let totpCode = $state("");

const sendCodeMutation = createMutation(() => ({
  mutationFn: async () => {
    const cleanEmail = email.trim();
    setLastEmail(cleanEmail);
    return await requestEmailOtpCode(cleanEmail);
  },
  onSuccess: () => {
    otpCode = "";
    step = 3;
    toast.success(l("safe_auth_otp_sent"));
  },
}));

const verifyMutation = createMutation(() => ({
  mutationFn: async (mfaCode?: string) => {
    const trimmedOrg = organizationName.trim();
    const res = await verifyEmailOtpCode({
      email: email.trim(),
      code: otpCode.trim(),
      displayName: displayName.trim(),
      organizationName: trimmedOrg,
      totpCode: mfaCode,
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
    otpCode = "";
    totpCode = "";
    challengeOpen = false;
    onComplete({
      connectionMode: "api",
      accessKey: res.access_token,
      refreshToken: res.refresh_token,
      userName: getSessionUserName(res),
      organizationId: orgId || undefined,
      organizationName: orgName || undefined,
      teamMode,
    });
  },
  onError: (err) => {
    const msg = extractApiError(err, "");
    if (msg.toLowerCase().includes("mfa_required")) {
      totpCode = "";
      challengeOpen = true;
    }
  },
}));

const sendError = $derived(
  sendCodeMutation.error
    ? extractApiError(
        sendCodeMutation.error,
        "Failed to send verification code",
      )
    : "",
);

const verifyError = $derived.by(() => {
  if (!verifyMutation.error) return "";
  const msg = extractApiError(verifyMutation.error, "Verification failed");
  if (msg.toLowerCase().includes("mfa_required")) return "";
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

      <div class="grid grid-cols-3 gap-2" aria-label={l("safe_onboarding_title")}>
        <button
          type="button"
          disabled={step === 1}
          onclick={() => (step = 1)}
          aria-label="1"
          class={["h-1 w-full rounded-full transition-colors", step >= 1 ? "bg-brand-accent" : "bg-border"]}
        ></button>
        <button
          type="button"
          disabled={step <= 2}
          onclick={() => (step = 2)}
          aria-label="2"
          class={["h-1 w-full rounded-full transition-colors", step >= 2 ? "bg-brand-accent" : "bg-border"]}
        ></button>
        <div
          class={["h-1 w-full rounded-full transition-colors", step >= 3 ? "bg-brand-accent" : "bg-border"]}
        ></div>
      </div>

      {#if step === 1}
        <OnboardingOrgStep
          bind:organizationName
          bind:institutionType
          bind:organizationSize
          bind:teamMode
          bind:countryCode
          bind:countryName
          bind:regionName
          bind:city
          onNext={() => (step = 2)}
          {onGoToLogin}
        />
      {:else if step === 2}
        <OnboardingAdminStep
          bind:displayName
          bind:adminPhone
          bind:email
          busy={sendCodeMutation.isPending}
          error={sendError}
          onBack={() => (step = 1)}
          onSubmit={() => sendCodeMutation.mutate()}
        />
      {:else}
        <form
          class="grid gap-4"
          onsubmit={(e) => {
            e.preventDefault();
            if (otpCode.trim().length < 6) return;
            verifyMutation.mutate(undefined);
          }}
        >
          <p class="text-center text-xs text-muted-foreground">
            {l("safe_auth_otp_sent")} (<span dir="ltr" class="font-mono text-foreground">{email.trim()}</span>)
          </p>

          <div class="grid justify-items-center gap-2">
            <Label class="text-xs">{l("safe_auth_otp_code")}</Label>
            <OtpInput
              bind:value={otpCode}
              length={6}
              groupLength={3}
              autofocus
              invalid={Boolean(verifyError)}
              disabled={verifyMutation.isPending}
              onComplete={() => {
                if (!verifyMutation.isPending) verifyMutation.mutate(undefined);
              }}
              onSubmit={() => {
                if (!verifyMutation.isPending && otpCode.trim().length >= 6) {
                  verifyMutation.mutate(undefined);
                }
              }}
            />
          </div>

          {#if verifyError && !challengeOpen}
            <p class="text-center text-xs text-error" role="alert">{verifyError}</p>
          {/if}

          <div class="flex flex-wrap items-center justify-between gap-2 pt-2">
            <Button type="button" variant="ghost" size="sm" onclick={() => (step = 2)}>
              {l("safe_onboarding_back")}
            </Button>
            <div class="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={sendCodeMutation.isPending}
                onclick={() => sendCodeMutation.mutate()}
              >
                {l("safe_auth_send_code")}
              </Button>
              <Button type="submit" disabled={verifyMutation.isPending || otpCode.trim().length < 6}>
                {verifyMutation.isPending ? l("safe_onboarding_creating") : l("safe_onboarding_create_org")}
              </Button>
            </div>
          </div>
        </form>
      {/if}

      <div class="text-center">
        <Button type="button" variant="link" size="sm" onclick={onGoToLogin}>
          {l("safe_onboarding_login_tab")}
        </Button>
      </div>
    </div>

    <p class="mx-auto max-w-md pt-6 text-center text-[11px] leading-relaxed text-muted-foreground">
      {l("safe_auth_terms_prefix")}
      <a
        href="https://www.mulverse.com/p/safe/terms"
        target="_blank"
        rel="noreferrer"
        class="underline underline-offset-2 hover:text-foreground"
      >
        {l("safe_auth_terms")}
      </a>
      {l("safe_auth_and")}
      <a
        href="https://www.mulverse.com/p/safe/privacy"
        target="_blank"
        rel="noreferrer"
        class="underline underline-offset-2 hover:text-foreground"
      >
        {l("safe_auth_privacy")}
      </a>
    </p>
  </section>

  <OnboardingBrandPanel />
</div>

<OtpChallengeDialog
  bind:open={challengeOpen}
  bind:code={totpCode}
  verifying={verifyMutation.isPending}
  error={challengeOpen ? verifyError : ""}
  submitLabel={l("safe_onboarding_create_org")}
  submittingLabel={l("safe_onboarding_creating")}
  onVerify={() => verifyMutation.mutate(totpCode.trim())}
/>
