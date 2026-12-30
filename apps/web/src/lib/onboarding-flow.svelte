<script lang="ts">
import { onMount } from "svelte";
import { Logo } from "@safe/icons/svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import {
  activateLicenseKey,
  fetchLicenseSummary,
  registerOrganizationAndAdmin,
  startLicenseTrial,
  type LicenseSummary,
} from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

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

let step = $state<1 | 2>(1);

let organizationName = $state("");
let displayName = $state("");
let email = $state("");
let password = $state("");
let authBusy = $state(false);
let authError = $state("");

let sessionToken = $state("");
let sessionRefreshToken = $state("");
let sessionUserName = $state("");
let sessionOrgId = $state("");
let sessionOrgName = $state("");

let license = $state<LicenseSummary | null>(null);
let productKey = $state("");
let activating = $state(false);
let licenseMsg = $state("");
let licenseErr = $state("");

async function handleRegister(e: Event) {
  e.preventDefault();
  authBusy = true;
  authError = "";
  try {
    const res = await registerOrganizationAndAdmin({
      organizationName: organizationName.trim(),
      displayName: displayName.trim(),
      email: email.trim(),
      password,
    });
    sessionToken = res.access_token;
    sessionRefreshToken = res.refresh_token ?? "";
    sessionUserName =
      res.user.display_name || res.user.name || res.user.email;
    sessionOrgId = res.organization?.id ?? "";
    sessionOrgName = res.organization?.name ?? organizationName.trim();
    password = "";
    step = 2;
    license = await fetchLicenseSummary();
  } catch (err) {
    authError = err instanceof Error ? err.message : "Registration failed";
  } finally {
    authBusy = false;
  }
}

async function handleActivateKey(e: Event) {
  e.preventDefault();
  if (!productKey.trim()) return;
  activating = true;
  licenseMsg = "";
  licenseErr = "";
  try {
    license = await activateLicenseKey(
      productKey.trim(),
      sessionOrgId || undefined,
    );
    productKey = "";
    licenseMsg = l("safe_console_license_activated");
  } catch (err) {
    licenseErr = err instanceof Error ? err.message : "Activation failed";
  } finally {
    activating = false;
  }
}

async function finishOnboarding() {
  if (!license?.is_operational) {
    try {
      await startLicenseTrial(sessionOrgId || undefined);
    } catch {
      // Trial may already be active or server-managed
    }
  }
  onComplete({
    connectionMode: "api",
    accessKey: sessionToken || undefined,
    refreshToken: sessionRefreshToken || undefined,
    userName: sessionUserName || undefined,
    organizationId: sessionOrgId || undefined,
    organizationName: sessionOrgName || undefined,
  });
}

onMount(() => {
  void fetchLicenseSummary().then((data) => {
    license = data;
  });
});
</script>

<div class="grid h-full min-h-0 overflow-y-auto bg-background text-foreground lg:grid-cols-2">
  <aside class="hidden flex-col justify-between border-e border-border bg-card p-10 lg:flex">
    <div class="grid gap-4">
      <div class="flex items-center gap-2.5 text-sm font-semibold" dir="ltr">
        <Logo size={28} />
        <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
      </div>
      <h1 class="mt-4 font-serif text-3xl font-normal tracking-tight text-foreground">
        {l("safe_onboarding_title")}
      </h1>
    </div>

    <div class="grid gap-3 text-sm">
      <div class={["flex items-center gap-3", step === 1 ? "font-semibold text-foreground" : "text-muted-foreground"]}>
        <span class={["grid size-7 place-items-center rounded-full border text-xs", step >= 1 ? "border-primary bg-primary text-primary-foreground" : "border-border"]}>
          {step > 1 ? "✓" : "1"}
        </span>
        <span>{l("safe_onboarding_step_account")}</span>
      </div>
      <div class="ms-3.5 h-4 border-s border-border"></div>
      <div class={["flex items-center gap-3", step === 2 ? "font-semibold text-foreground" : "text-muted-foreground"]}>
        <span class={["grid size-7 place-items-center rounded-full border text-xs", step >= 2 ? "border-primary bg-primary text-primary-foreground" : "border-border"]}>
          2
        </span>
        <span>{l("safe_onboarding_step_activation")}</span>
      </div>
    </div>

    <div class="text-xs text-muted-foreground">
      {l("safe_console_using_your_organization_server")}
    </div>
  </aside>

  <section class="flex min-h-0 flex-col items-center justify-center p-5 sm:p-8 lg:p-10">
    <div class="w-full max-w-md space-y-6">
      <div class="grid gap-3 text-center lg:hidden">
        <div class="mx-auto flex items-center gap-2 text-sm font-semibold" dir="ltr">
          <Logo size={26} />
          <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
        </div>
        <div class="flex items-center justify-center gap-2">
          <Badge variant={step === 1 ? "default" : "outline"}>
            1 · {l("safe_onboarding_step_account")}
          </Badge>
          <Badge variant={step === 2 ? "default" : "outline"}>
            2 · {l("safe_onboarding_step_activation")}
          </Badge>
        </div>
      </div>

      {#if step === 1}
        <form class="grid gap-3.5" onsubmit={handleRegister}>
          <div class="grid gap-1">
            <Label for="ob-org" class="text-xs">{l("safe_onboarding_org_name")}</Label>
            <Input id="ob-org" bind:value={organizationName} required />
          </div>
          <div class="grid gap-1">
            <Label for="ob-name" class="text-xs">{l("safe_onboarding_admin_name")}</Label>
            <Input id="ob-name" bind:value={displayName} required />
          </div>
          <div class="grid gap-1">
            <Label for="ob-email" class="text-xs">{l("safe_console_email")}</Label>
            <Input id="ob-email" type="email" bind:value={email} dir="ltr" required />
          </div>
          <div class="grid gap-1">
            <Label for="ob-pass" class="text-xs">{l("safe_console_password")}</Label>
            <Input id="ob-pass" type="password" bind:value={password} dir="ltr" required />
          </div>

          {#if authError}
            <p class="text-xs text-error" role="alert">{authError}</p>
          {/if}

          <Button type="submit" class="mt-1 w-full" disabled={authBusy}>
            {authBusy ? l("safe_onboarding_creating") : l("safe_onboarding_create_org")}
          </Button>
        </form>

        <div class="flex items-center justify-center pt-1">
          <Button type="button" variant="ghost" size="sm" onclick={onGoToLogin}>
            {l("safe_onboarding_login_tab")}
          </Button>
        </div>
      {:else}
        <div class="grid gap-4">
          <div class="grid gap-2.5 rounded-lg border border-border bg-card p-4">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-muted-foreground">
                {l("safe_console_license_status")}
              </span>
              <Badge variant={license?.state === "active" ? "default" : "outline"}>
                {license
                  ? [license.plan_code, license.state].filter(Boolean).join(" · ")
                  : l("safe_onboarding_trial_badge")}
              </Badge>
            </div>

            {#if license?.installation_id}
              <div class="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>{l("safe_console_installation_id")}</span>
                <code dir="ltr" class="font-mono text-foreground">{license.installation_id}</code>
              </div>
            {/if}

            <form class="mt-1 flex items-center gap-2" onsubmit={handleActivateKey}>
              <Input
                placeholder="SAFE-XXXX-XXXX-XXXX"
                bind:value={productKey}
                dir="ltr"
                class="h-8 font-mono text-xs"
              />
              <Button type="submit" size="sm" disabled={activating || !productKey.trim()}>
                {activating ? l("safe_console_activating") : l("safe_console_activate")}
              </Button>
            </form>
            {#if licenseMsg}
              <p class="text-xs text-success">{licenseMsg}</p>
            {/if}
            {#if licenseErr}
              <p class="text-xs text-error">{licenseErr}</p>
            {/if}
          </div>

          <div class="flex items-center justify-between gap-2">
            <Button type="button" variant="ghost" size="sm" onclick={() => (step = 1)}>
              {l("safe_onboarding_back")}
            </Button>
            <Button type="button" onclick={finishOnboarding}>
              {l("safe_onboarding_start_trial")}
            </Button>
          </div>
        </div>
      {/if}
    </div>
  </section>
</div>
