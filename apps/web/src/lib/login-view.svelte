<script lang="ts">
import { Logo } from "@safe/icons/svelte";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import { loginSaasAccount, type AuthSession } from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

let {
  serverUrl,
  onSignedIn,
  onRegisterOrg,
}: {
  serverUrl: string;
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
    error = err instanceof Error ? err.message : "Authentication failed";
  } finally {
    busy = false;
  }
}
</script>

<div class="grid h-full min-h-0 overflow-y-auto bg-background text-foreground lg:grid-cols-2">
  <aside class="hidden flex-col justify-between border-e border-border bg-card p-10 lg:flex">
    <div class="flex items-center gap-2.5 text-sm font-semibold" dir="ltr">
      <Logo size={28} />
      <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
    </div>

    <div class="space-y-2">
      <h1 class="font-serif text-3xl font-normal tracking-tight text-foreground">
        {l("safe_auth_signin_title")}
      </h1>
      <p class="text-xs text-muted-foreground">
        {l("safe_console_using_your_organization_server")}
      </p>
    </div>

    <div class="flex items-center gap-2 text-xs text-muted-foreground">
      <span class="size-2 rounded-full bg-primary"></span>
      <code dir="ltr" class="font-mono">{serverUrl}</code>
    </div>
  </aside>

  <section class="flex min-h-0 flex-col items-center justify-center p-5 sm:p-8 lg:p-10">
    <div class="w-full max-w-sm space-y-6">
      <div class="grid gap-2 text-center lg:text-start">
        <div class="mx-auto flex items-center gap-2 text-sm font-semibold lg:hidden" dir="ltr">
          <Logo size={26} />
          <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
        </div>
        <h2 class="font-serif text-2xl font-normal text-foreground">
          {l("safe_auth_signin_title")}
        </h2>
      </div>

      <form class="grid gap-3.5" onsubmit={handleSubmit}>
        <div class="grid gap-1">
          <Label for="login-email" class="text-xs">{l("safe_console_email")}</Label>
          <Input id="login-email" type="email" bind:value={email} dir="ltr" required />
        </div>

        <div class="grid gap-1">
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
  </section>
</div>
