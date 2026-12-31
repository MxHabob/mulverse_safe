<script lang="ts">
import { goto } from "$app/navigation";
import { createMutation, createQuery } from "@tanstack/svelte-query";
import { GlobeAlt } from "@safe/icons/svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import * as Select from "@safe/ui/select";
import ActivationDialog from "#lib/activation-dialog.svelte";
import { listUserOrganizations } from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
let activationOpen = $state(false);

const orgsQuery = createQuery(() => ({
  queryKey: safeQueryKeys.organizations(app.accessKey),
  queryFn: listUserOrganizations,
  enabled: Boolean(app.accessKey),
}));

const activeOrg = $derived(
  orgsQuery.data?.find((o) => o.id === app.organizationId) ?? null,
);
const resolvedOrgName = $derived(
  app.organizationName ||
    activeOrg?.name ||
    (app.accessKey ? "—" : l("safe_console_local_mode")),
);

const switchOrgMutation = createMutation(() => ({
  mutationFn: async (org: { id: string; name: string }) => {
    await app.switchOrganization(org.id, org.name);
  },
}));
</script>

<SettingsSection>
  <SettingsFieldRow label={l("safe_onboarding_org_name")}>
    {#if orgsQuery.data && orgsQuery.data.length > 1}
      <Select.Root
        type="single"
        value={app.organizationId}
        onValueChange={(nextId) => {
          const target = orgsQuery.data?.find((o) => o.id === nextId);
          if (target && target.id !== app.organizationId) {
            switchOrgMutation.mutate(target);
          }
        }}
      >
        <Select.Trigger class="w-full max-w-md" disabled={switchOrgMutation.isPending}>
          <span>{resolvedOrgName}</span>
        </Select.Trigger>
        <Select.Content>
          {#each orgsQuery.data as org (org.id)}
            <Select.Item value={org.id}>{org.name}</Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
    {:else}
      <Input value={resolvedOrgName} readonly class="max-w-md" />
    {/if}
  </SettingsFieldRow>

  <SettingsFieldRow
    label={l("safe_console_org_id")}
    copyValue={app.organizationId}
    copyLabel={l("safe_console_copy")}
    copiedLabel={l("safe_console_copied")}
  >
    <Input
      value={app.organizationId || "—"}
      readonly
      dir="ltr"
      class="max-w-md font-mono text-xs"
    />
  </SettingsFieldRow>

  <SettingsFieldRow
    label={l("safe_console_org_server")}
    copyValue={app.serverUrl}
    copyLabel={l("safe_console_copy")}
    copiedLabel={l("safe_console_copied")}
  >
    <div class="flex items-center gap-2">
      <GlobeAlt size={14} class="shrink-0 text-muted-foreground" />
      <Input
        value={app.serverUrl}
        readonly
        dir="ltr"
        class="max-w-md font-mono text-xs"
      />
    </div>
  </SettingsFieldRow>

  <SettingsFieldRow label={l("safe_console_admin_account")}>
    <div class="flex flex-wrap items-center gap-2">
      {#if app.userName}
        <span class="text-sm font-medium text-foreground">{app.userName}</span>
      {/if}
      {#if app.userRole}
        <Badge variant="outline">{app.userRole}</Badge>
      {/if}
      <Badge variant={app.accessKey ? "default" : "outline"}>
        {app.accessKey
          ? l("safe_console_connected_org")
          : l("safe_console_local_mode")}
      </Badge>
    </div>
    {#snippet action()}
      <div class="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" onclick={() => (activationOpen = true)}>
          {l("safe_console_activate_and_connect")}
        </Button>
        {#if app.accessKey}
          <Button
            variant="outline"
            size="sm"
            onclick={() => {
              app.signOut();
              void goto("/login");
            }}
          >
            {l("safe_auth_sign_out")}
          </Button>
        {/if}
      </div>
    {/snippet}
  </SettingsFieldRow>
</SettingsSection>

<ActivationDialog
  bind:open={activationOpen}
  accessKey={app.accessKey}
  organizationId={app.organizationId}
  organizationName={app.organizationName}
  onSignedIn={(token, name) => {
    app.signInSuccess(token, name);
  }}
  onSwitchOrganization={(orgId, orgName) =>
    app.switchOrganization(orgId, orgName)}
  onSignOut={() => {
    app.signOut();
    void goto("/login");
  }}
/>
