<script lang="ts">
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import { Eye, EyeSlash } from "@safe/icons/svelte";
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

let showPassword = $state(false);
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
      <div class="relative">
        <Input
          id="ob-pass"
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
