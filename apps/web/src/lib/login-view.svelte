<script lang="ts">
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import {
  extractApiError,
  loginSaasAccount,
  type AuthSession,
} from "#lib/api/client";
import OnboardingBrandPanel from "#lib/features/auth/onboarding-brand-panel.svelte";
import { l } from "#lib/i18n.svelte";
import AnimatedLogo from "#lib/shared/animated-logo.svelte";

let {
  onSignedIn,
  onRegisterOrg,
}: {
  serverUrl?: string;
  onSignedIn: (session: AuthSession) => void;
  onRegisterOrg: () => void;
} = $props();

let email = $state("");
let password = $state("");
let busy = $state(false);
let error = $state("");

async function handleSubmit(e: Event) {
  e.preventDefault();
  if (!email.trim() || !password) return;
  busy = true;
  error = "";
  try {
    const session = await loginSaasAccount(email.trim(), password);
    password = "";
    onSignedIn(session);
  } catch (err) {
    error = extractApiError(err, "Authentication failed");
  } finally {
    busy = false;
  }
}
</script>

<div class="grid h-full min-h-0 overflow-y-auto bg-background text-foreground lg:grid-cols-[1.38fr_0.82fr]">
  <section class="flex min-h-0 flex-col justify-between p-6 sm:p-10 lg:p-14">
    <div class="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center space-y-6">
      <div class="mx-auto flex items-center gap-2 text-sm font-semibold lg:hidden" dir="ltr">
        <AnimatedLogo size={44} />
        <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
      </div>

      <form class="grid gap-3.5" onsubmit={handleSubmit}>
        <div class="grid gap-1.5">
          <Label for="login-email" class="text-xs">{l("safe_console_email")}</Label>
          <Input id="login-email" type="email" bind:value={email} dir="ltr" required />
        </div>

        <div class="grid gap-1.5">
          <Label for="login-pass" class="text-xs">{l("safe_console_password")}</Label>
          <Input id="login-pass" type="password" bind:value={password} dir="ltr" required />
        </div>

        {#if error}
          <p class="text-xs text-error" role="alert">{error}</p>
        {/if}

        <Button type="submit" class="mt-1 w-full" disabled={busy || !email || !password}>
          {busy ? l("safe_console_connecting") : l("safe_auth_signin_title")}
        </Button>
      </form>

      <div class="flex items-center justify-center pt-1">
        <Button type="button" variant="ghost" size="sm" onclick={onRegisterOrg}>
          {l("safe_onboarding_register_tab")}
        </Button>
      </div>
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
