<script lang="ts">
import { toast } from "@safe/ui";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import { Eye, EyeSlash } from "@safe/icons/svelte";
import {
  extractApiError,
  getLastEmail,
  loginSaasAccount,
  requestEmailOtpCode,
  setLastEmail,
  verifyEmailOtpCode,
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

let authMode = $state<"password" | "otp">("password");
let email = $state(getLastEmail());
let password = $state("");
let otpCode = $state("");
let otpSent = $state(false);
let showPassword = $state(false);
let busy = $state(false);
let error = $state("");

async function handleSubmit(e: Event) {
  e.preventDefault();
  const cleanEmail = email.trim();
  if (!cleanEmail) return;
  busy = true;
  error = "";
  try {
    setLastEmail(cleanEmail);
    if (authMode === "password") {
      if (!password) return;
      const session = await loginSaasAccount(cleanEmail, password);
      password = "";
      onSignedIn(session);
    } else if (!otpSent) {
      await requestEmailOtpCode(cleanEmail);
      otpSent = true;
      toast.success(l("safe_auth_otp_sent"));
    } else {
      if (!otpCode.trim()) return;
      const session = await verifyEmailOtpCode({
        email: cleanEmail,
        code: otpCode.trim(),
      });
      otpCode = "";
      onSignedIn(session);
    }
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

      <div class="grid grid-cols-2 gap-1 rounded-lg border border-border bg-muted/40 p-1">
        <button
          type="button"
          class={[
            "rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
            authMode === "password"
              ? "bg-background text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground",
          ]}
          onclick={() => {
            authMode = "password";
            error = "";
          }}
        >
          {l("safe_auth_mode_password")}
        </button>
        <button
          type="button"
          class={[
            "rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
            authMode === "otp"
              ? "bg-background text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground",
          ]}
          onclick={() => {
            authMode = "otp";
            error = "";
          }}
        >
          {l("safe_auth_mode_otp")}
        </button>
      </div>

      <form class="grid gap-3.5" onsubmit={handleSubmit}>
        <div class="grid gap-1.5">
          <Label for="login-email" class="text-xs">{l("safe_console_email")}</Label>
          <Input
            id="login-email"
            type="email"
            bind:value={email}
            dir="ltr"
            disabled={authMode === "otp" && otpSent}
            required
          />
        </div>

        {#if authMode === "password"}
          <div class="grid gap-1.5">
            <Label for="login-pass" class="text-xs">{l("safe_console_password")}</Label>
            <div class="relative">
              <Input
                id="login-pass"
                type={showPassword ? "text" : "password"}
                bind:value={password}
                dir="ltr"
                class="pe-9"
                required
              />
              <button
                type="button"
                class="absolute inset-y-0 end-0 flex items-center px-2.5 text-muted-foreground hover:text-foreground"
                aria-label={showPassword ? l("safe_auth_hide_password") : l("safe_auth_show_password")}
                onclick={() => (showPassword = !showPassword)}
              >
                {#if showPassword}
                  <EyeSlash class="size-4" />
                {:else}
                  <Eye class="size-4" />
                {/if}
              </button>
            </div>
          </div>
        {:else if otpSent}
          <div class="grid gap-1.5">
            <div class="flex items-center justify-between gap-2">
              <Label for="login-otp" class="text-xs">{l("safe_auth_otp_code")}</Label>
              <button
                type="button"
                class="text-[11px] text-muted-foreground underline hover:text-foreground"
                onclick={() => {
                  otpSent = false;
                  otpCode = "";
                  error = "";
                }}
              >
                {l("safe_auth_change_email")}
              </button>
            </div>
            <Input
              id="login-otp"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              bind:value={otpCode}
              dir="ltr"
              class="font-mono tracking-widest"
              required
            />
          </div>
        {/if}

        {#if error}
          <p class="text-xs text-error" role="alert">{error}</p>
        {/if}

        <Button
          type="submit"
          class="mt-1 w-full"
          disabled={
            busy ||
            !email.trim() ||
            (authMode === "password" ? !password : otpSent && !otpCode.trim())
          }
        >
          {#if busy}
            {l("safe_console_connecting")}
          {:else if authMode === "otp"}
            {otpSent ? l("safe_auth_verify_signin") : l("safe_auth_send_code")}
          {:else}
            {l("safe_auth_signin_title")}
          {/if}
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
