<script lang="ts">
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import { l } from "#lib/i18n.svelte";

let {
  displayName = $bindable(""),
  adminPhone = $bindable(""),
  email = $bindable(""),
  password = $bindable(""),
  busy = false,
  error = "",
  onBack,
  onSubmit,
}: {
  displayName: string;
  adminPhone: string;
  email: string;
  password: string;
  busy?: boolean;
  error?: string;
  onBack: () => void;
  onSubmit: () => void;
} = $props();
</script>

<form
  class="grid gap-3.5"
  onsubmit={(e) => {
    e.preventDefault();
    onSubmit();
  }}
>
  <div class="grid gap-3 sm:grid-cols-2">
    <div class="grid gap-1">
      <Label for="ob-name" class="text-xs">{l("safe_onboarding_admin_name")}</Label>
      <Input id="ob-name" bind:value={displayName} required />
    </div>
    <div class="grid gap-1">
      <Label for="ob-phone" class="text-xs">{l("safe_onboarding_admin_phone")}</Label>
      <Input id="ob-phone" type="tel" bind:value={adminPhone} dir="ltr" required />
    </div>
  </div>

  <div class="grid gap-3 sm:grid-cols-2">
    <div class="grid gap-1">
      <Label for="ob-email" class="text-xs">{l("safe_console_email")}</Label>
      <Input id="ob-email" type="email" bind:value={email} dir="ltr" required />
    </div>
    <div class="grid gap-1">
      <Label for="ob-pass" class="text-xs">{l("safe_console_password")}</Label>
      <Input id="ob-pass" type="password" bind:value={password} dir="ltr" required />
    </div>
  </div>

  {#if error}
    <p class="text-xs text-error" role="alert">{error}</p>
  {/if}

  <div class="flex items-center justify-between gap-3 pt-2">
    <Button type="button" variant="ghost" size="sm" onclick={onBack}>
      {l("safe_onboarding_back")}
    </Button>
    <Button type="submit" disabled={busy}>
      {busy ? l("safe_onboarding_creating") : l("safe_onboarding_create_org")}
    </Button>
  </div>
</form>
