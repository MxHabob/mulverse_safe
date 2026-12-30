<script lang="ts">
import { onMount } from "svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import {
  activateLicenseKey,
  apiUrl,
  fetchLicenseSummary,
  loginSaasAccount,
  type LicenseSummary,
} from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

let {
  open = $bindable(false),
  accessKey,
  onSignedIn,
  onSignOut,
}: {
  open: boolean;
  accessKey: string;
  onSignedIn: (token: string, userName?: string) => void;
  onSignOut: () => void;
} = $props();

let license = $state<LicenseSummary | null>(null);
let productKey = $state("");
let activating = $state(false);
let licenseMsg = $state("");
let licenseErr = $state("");

let email = $state("");
let password = $state("");
let signingIn = $state(false);
let authError = $state("");

async function refreshLicense() {
  license = await fetchLicenseSummary();
}

async function handleActivateKey(e: Event) {
  e.preventDefault();
  if (!productKey.trim()) return;
  activating = true;
  licenseMsg = "";
  licenseErr = "";
  try {
    license = await activateLicenseKey(productKey.trim());
    productKey = "";
    licenseMsg = l("safe_console_license_activated");
  } catch (err) {
    licenseErr = err instanceof Error ? err.message : "Activation failed";
  } finally {
    activating = false;
  }
}

async function handleSignIn(e: Event) {
  e.preventDefault();
  if (!email.trim() || !password) return;
  signingIn = true;
  authError = "";
  try {
    const res = await loginSaasAccount(email.trim(), password);
    password = "";
    onSignedIn(
      res.access_token,
      res.user.display_name || res.user.name || res.user.email,
    );
    open = false;
  } catch (err) {
    authError = err instanceof Error ? err.message : "Authentication failed";
  } finally {
    signingIn = false;
  }
}

onMount(() => {
  void refreshLicense();
});

$effect(() => {
  if (open) {
    void refreshLicense();
  }
});
</script>

<Dialog.Root bind:open>
  <Dialog.Content class="max-w-md">
    <Dialog.Header>
      <Dialog.Title>{l("safe_console_activation_title")}</Dialog.Title>
      <Dialog.Description class="sr-only">
        {l("safe_console_activation_title")}
      </Dialog.Description>
    </Dialog.Header>

    <div class="grid gap-5 py-1">
      <div class="grid gap-2.5 rounded-lg border border-border bg-muted/30 p-3.5">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-medium text-muted-foreground">
            {l("safe_console_license_status")}
          </span>
          {#if license}
            <Badge variant={license.state === "active" ? "default" : "outline"}>
              {[license.plan_code, license.state].filter(Boolean).join(" · ")}
            </Badge>
          {/if}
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

      <div class="grid gap-3">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-medium text-muted-foreground">
            {l("safe_console_org_connection")}
          </span>
          <code dir="ltr" class="text-[11px] text-muted-foreground">{apiUrl}</code>
        </div>

        {#if accessKey}
          <div class="flex items-center justify-between gap-3 rounded-lg border border-border bg-card px-3.5 py-2.5">
            <Badge variant="default">{l("safe_console_connected_org")}</Badge>
            <Button variant="outline" size="sm" onclick={onSignOut}>
              {l("safe_console_disconnect")}
            </Button>
          </div>
        {:else}
          <form class="grid gap-2.5" onsubmit={handleSignIn}>
            <div class="grid gap-1">
              <Label for="act-email" class="text-xs">{l("safe_console_email")}</Label>
              <Input
                id="act-email"
                type="email"
                bind:value={email}
                dir="ltr"
                class="h-8 text-xs"
              />
            </div>
            <div class="grid gap-1">
              <Label for="act-password" class="text-xs">{l("safe_console_password")}</Label>
              <Input
                id="act-password"
                type="password"
                bind:value={password}
                dir="ltr"
                class="h-8 text-xs"
              />
            </div>
            {#if authError}
              <p class="text-xs text-error">{authError}</p>
            {/if}
            <Button type="submit" size="sm" class="mt-1 w-full" disabled={signingIn || !email || !password}>
              {signingIn ? l("safe_console_connecting") : l("safe_console_connect")}
            </Button>
          </form>
        {/if}
      </div>
    </div>
  </Dialog.Content>
</Dialog.Root>
