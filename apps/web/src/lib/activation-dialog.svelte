<script lang="ts">
import {
  createMutation,
  createQuery,
  useQueryClient,
} from "@tanstack/svelte-query";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import {
  activateLicenseKey,
  apiUrl,
  extractApiError,
  getSessionUserName,
  listUserOrganizations,
  loginSaasAccount,
} from "#lib/api/client";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";

let {
  open = $bindable(false),
  accessKey,
  organizationId = "",
  organizationName = "",
  onSignedIn,
  onSwitchOrganization,
  onSignOut,
}: {
  open: boolean;
  accessKey: string;
  organizationId?: string;
  organizationName?: string;
  onSignedIn: (token: string, userName?: string) => void;
  onSwitchOrganization?: (orgId: string, orgName: string) => Promise<void>;
  onSignOut: () => void;
} = $props();

const qc = useQueryClient();
let productKey = $state("");
let licenseMsg = $state("");
let email = $state("");
let password = $state("");

const licenseQuery = createQuery(() => ({
  queryKey: safeQueryKeys.license(),
  queryFn: safeQueries.license,
  enabled: open,
}));

const orgsQuery = createQuery(() => ({
  queryKey: ["user-organizations", accessKey] as const,
  queryFn: listUserOrganizations,
  enabled: open && Boolean(accessKey),
}));

const switchOrgMutation = createMutation(() => ({
  mutationFn: async (org: { id: string; name: string }) => {
    await onSwitchOrganization?.(org.id, org.name);
  },
}));

const activateMutation = createMutation(() => ({
  mutationFn: (key: string) =>
    activateLicenseKey(key, organizationId || undefined, {
      organizationId: organizationId || undefined,
      organizationName: organizationName || undefined,
    }),
  onSuccess: (next) => {
    qc.setQueryData(safeQueryKeys.license(), next);
    productKey = "";
    licenseMsg = l("safe_console_license_activated");
  },
}));

const signInMutation = createMutation(() => ({
  mutationFn: () => loginSaasAccount(email.trim(), password),
  onSuccess: (res) => {
    password = "";
    onSignedIn(res.access_token, getSessionUserName(res));
    open = false;
  },
}));

const license = $derived(licenseQuery.data ?? null);
const licenseErr = $derived(
  activateMutation.error
    ? extractApiError(activateMutation.error, "Activation failed")
    : "",
);
const authError = $derived(
  signInMutation.error
    ? extractApiError(signInMutation.error, "Authentication failed")
    : "",
);

function handleActivateKey(e: Event) {
  e.preventDefault();
  if (!productKey.trim()) return;
  licenseMsg = "";
  activateMutation.mutate(productKey.trim());
}

function handleSignIn(e: Event) {
  e.preventDefault();
  if (!email.trim() || !password) return;
  signInMutation.mutate();
}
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
          <Button type="submit" size="sm" disabled={activateMutation.isPending || !productKey.trim()}>
            {activateMutation.isPending ? l("safe_console_activating") : l("safe_console_activate")}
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
          <div class="grid gap-2.5 rounded-lg border border-border bg-card px-3.5 py-2.5">
            <div class="flex items-center justify-between gap-3">
              <div class="flex items-center gap-2">
                <Badge variant="default">{l("safe_console_connected_org")}</Badge>
                {#if organizationName}
                  <span class="text-xs font-medium text-foreground">{organizationName}</span>
                {/if}
              </div>
              <Button variant="outline" size="sm" onclick={onSignOut}>
                {l("safe_console_disconnect")}
              </Button>
            </div>

            {#if orgsQuery.data && orgsQuery.data.length > 1 && onSwitchOrganization}
              <div class="grid gap-1.5 border-t border-border pt-2">
                <span class="text-[11px] text-muted-foreground">{l("safe_org_switch")}</span>
                <div class="flex flex-wrap gap-1.5">
                  {#each orgsQuery.data as org (org.id)}
                    <Button
                      variant={org.id === organizationId ? "default" : "outline"}
                      size="sm"
                      class="h-7 text-xs"
                      disabled={org.id === organizationId || switchOrgMutation.isPending}
                      onclick={() => switchOrgMutation.mutate({ id: org.id, name: org.name })}
                    >
                      {org.name}
                    </Button>
                  {/each}
                </div>
              </div>
            {/if}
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
            <Button type="submit" size="sm" class="mt-1 w-full" disabled={signInMutation.isPending || !email || !password}>
              {signInMutation.isPending ? l("safe_console_connecting") : l("safe_console_connect")}
            </Button>
          </form>
        {/if}
      </div>
    </div>
  </Dialog.Content>
</Dialog.Root>
