<script lang="ts">
import { Eye, EyeSlash } from "@safe/icons/svelte";
import { toast } from "@safe/ui";
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import { OtpInput } from "@safe/ui/otp-input";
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
import OtpChallengeDialog from "#lib/features/auth/otp-challenge-dialog.svelte";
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

let email = $state(getLastEmail());
let otpSent = $state(false);
let otpCode = $state("");
let busy = $state(false);
let error = $state("");

let challengeOpen = $state(false);
let challengeSource = $state<"otp" | "password">("otp");
let totpCode = $state("");
let challengeBusy = $state(false);
let challengeError = $state("");

let passwordDialogOpen = $state(false);
let password = $state("");
let showPassword = $state(false);
let passwordBusy = $state(false);
let passwordError = $state("");

async function handleSendCode(e?: Event) {
  e?.preventDefault();
  const cleanEmail = email.trim();
  if (!cleanEmail) return;
  busy = true;
  error = "";
  try {
    setLastEmail(cleanEmail);
    await requestEmailOtpCode(cleanEmail);
    otpCode = "";
    otpSent = true;
    toast.success(l("safe_auth_otp_sent"));
  } catch (err) {
    error = extractApiError(err, "Failed to send verification code");
  } finally {
    busy = false;
  }
}

async function handleVerifyOtp(e?: Event) {
  e?.preventDefault();
  const cleanEmail = email.trim();
  const code = otpCode.trim();
  if (!cleanEmail || code.length < 6) return;
  busy = true;
  error = "";
  try {
    const session = await verifyEmailOtpCode({
      email: cleanEmail,
      code,
    });
    otpCode = "";
    otpSent = false;
    onSignedIn(session);
  } catch (err) {
    const msg = extractApiError(err, "Verification failed");
    if (msg.toLowerCase().includes("mfa_required")) {
      challengeSource = "otp";
      totpCode = "";
      challengeError = "";
      challengeOpen = true;
    } else {
      error = msg;
    }
  } finally {
    busy = false;
  }
}

async function handlePasswordSignIn(e?: Event) {
  e?.preventDefault();
  const cleanEmail = email.trim();
  if (!cleanEmail || !password) return;
  passwordBusy = true;
  passwordError = "";
  try {
    setLastEmail(cleanEmail);
    const session = await loginSaasAccount(cleanEmail, password);
    password = "";
    passwordDialogOpen = false;
    onSignedIn(session);
  } catch (err) {
    const msg = extractApiError(err, "Authentication failed");
    if (msg.toLowerCase().includes("mfa_required")) {
      passwordDialogOpen = false;
      challengeSource = "password";
      totpCode = "";
      challengeError = "";
      challengeOpen = true;
    } else {
      passwordError = msg;
    }
  } finally {
    passwordBusy = false;
  }
}

async function handleVerify2faChallenge() {
  const cleanEmail = email.trim();
  const mfa = totpCode.trim();
  if (!cleanEmail || mfa.length < 6) return;
  challengeBusy = true;
  challengeError = "";
  try {
    const session =
      challengeSource === "password"
        ? await loginSaasAccount(cleanEmail, password, mfa)
        : await verifyEmailOtpCode({
            email: cleanEmail,
            code: otpCode.trim(),
            totpCode: mfa,
          });
    password = "";
    otpCode = "";
    otpSent = false;
    totpCode = "";
    challengeOpen = false;
    onSignedIn(session);
  } catch (err) {
    challengeError = extractApiError(err, "Invalid 2FA code");
  } finally {
    challengeBusy = false;
  }
}
</script>

<div class="grid h-full min-h-0 overflow-y-auto bg-background text-foreground lg:grid-cols-[1.38fr_0.82fr]">
  <section class="flex min-h-0 flex-col justify-between p-6 sm:p-10 lg:p-14">
    <div class="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center space-y-5">
      <div class="mx-auto flex items-center gap-2 text-sm font-semibold lg:hidden" dir="ltr">
        <AnimatedLogo size={44} />
        <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
      </div>

      {#if !otpSent}
        <form class="grid gap-3.5" onsubmit={handleSendCode}>
          <div class="grid gap-1.5">
            <Label for="login-email" class="text-xs">{l("safe_console_email")}</Label>
            <Input
              id="login-email"
              type="email"
              bind:value={email}
              dir="ltr"
              required
            />
          </div>

          {#if error}
            <p class="text-xs text-error" role="alert">{error}</p>
          {/if}

          <Button type="submit" class="mt-1 w-full" disabled={busy || !email.trim()}>
            {busy ? l("safe_console_connecting") : l("safe_auth_send_code")}
          </Button>
        </form>
      {:else}
        <form class="grid gap-4" onsubmit={handleVerifyOtp}>
          <div class="flex items-center justify-between gap-2 text-xs">
            <span dir="ltr" class="truncate font-mono text-muted-foreground">{email.trim()}</span>
            <button
              type="button"
              class="shrink-0 text-muted-foreground underline hover:text-foreground"
              onclick={() => {
                otpSent = false;
                otpCode = "";
                error = "";
              }}
            >
              {l("safe_auth_change_email")}
            </button>
          </div>

          <div class="grid justify-items-center gap-2">
            <Label class="text-xs">{l("safe_auth_otp_code")}</Label>
            <OtpInput
              bind:value={otpCode}
              length={6}
              groupLength={3}
              autofocus
              invalid={Boolean(error)}
              disabled={busy}
              onComplete={() => void handleVerifyOtp()}
              onSubmit={() => void handleVerifyOtp()}
            />
          </div>

          {#if error}
            <p class="text-center text-xs text-error" role="alert">{error}</p>
          {/if}

          <div class="grid gap-2">
            <Button type="submit" class="w-full" disabled={busy || otpCode.trim().length < 6}>
              {busy ? l("safe_console_connecting") : l("safe_auth_verify_signin")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={busy}
              onclick={() => void handleSendCode()}
            >
              {l("safe_auth_send_code")}
            </Button>
          </div>
        </form>
      {/if}

      <div class="grid gap-1 text-center">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onclick={() => {
            passwordError = "";
            passwordDialogOpen = true;
          }}
        >
          {l("safe_auth_mode_password")}
        </Button>
        <Button type="button" variant="link" size="sm" onclick={onRegisterOrg}>
          {l("safe_onboarding_register_tab")}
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
  verifying={challengeBusy}
  error={challengeError}
  onVerify={() => void handleVerify2faChallenge()}
/>

<Dialog.Root bind:open={passwordDialogOpen}>
  <Dialog.Content class="max-w-sm">
    <Dialog.Header>
      <Dialog.Title>{l("safe_auth_mode_password")}</Dialog.Title>
      <Dialog.Description class="sr-only">
        {l("safe_auth_mode_password")}
      </Dialog.Description>
    </Dialog.Header>

    <form class="grid gap-3.5 py-1" onsubmit={handlePasswordSignIn}>
      <div class="grid gap-1.5">
        <Label for="pw-email" class="text-xs">{l("safe_console_email")}</Label>
        <Input id="pw-email" type="email" bind:value={email} dir="ltr" required />
      </div>

      <div class="grid gap-1.5">
        <Label for="pw-pass" class="text-xs">{l("safe_console_password")}</Label>
        <div class="relative">
          <Input
            id="pw-pass"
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

      {#if passwordError}
        <p class="text-xs text-error" role="alert">{passwordError}</p>
      {/if}

      <Button type="submit" class="w-full" disabled={passwordBusy || !email.trim() || !password}>
        {passwordBusy ? l("safe_console_connecting") : l("safe_auth_signin_title")}
      </Button>
    </form>
  </Dialog.Content>
</Dialog.Root>
