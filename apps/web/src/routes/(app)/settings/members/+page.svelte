<script lang="ts">
import {
  createMutation,
  createQuery,
  useQueryClient,
} from "@tanstack/svelte-query";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import * as Select from "@safe/ui/select";
import {
  addOrganizationMember,
  extractApiError,
  listOrganizationMembers,
  removeOrganizationMember,
  updateOrganizationMemberRole,
} from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
const qc = useQueryClient();

let inviteEmail = $state("");
let inviteRole = $state("analyst");
let errorMsg = $state("");

const membersQuery = createQuery(() => ({
  queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
  queryFn: () => listOrganizationMembers(app.accessKey),
  enabled: Boolean(app.accessKey),
}));

const canManage = $derived(app.userRole === "owner" || app.userRole === "admin");

const addMutation = createMutation(() => ({
  mutationFn: () =>
    addOrganizationMember(app.accessKey, inviteEmail.trim(), inviteRole),
  onSuccess: () => {
    inviteEmail = "";
    errorMsg = "";
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
    });
  },
  onError: (err) => {
    errorMsg = extractApiError(err, "Failed to add member");
  },
}));

const roleMutation = createMutation(() => ({
  mutationFn: ({ userId, role }: { userId: string; role: string }) =>
    updateOrganizationMemberRole(app.accessKey, userId, role),
  onSuccess: () => {
    errorMsg = "";
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
    });
  },
  onError: (err) => {
    errorMsg = extractApiError(err, "Failed to update role");
  },
}));

const removeMutation = createMutation(() => ({
  mutationFn: (userId: string) =>
    removeOrganizationMember(app.accessKey, userId),
  onSuccess: () => {
    errorMsg = "";
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
    });
  },
  onError: (err) => {
    errorMsg = extractApiError(err, "Failed to remove member");
  },
}));
</script>

{#if canManage}
  <SettingsSection>
    <SettingsFieldRow label={l("safe_members_invite")}>
      <form
        class="flex flex-wrap items-center gap-2"
        onsubmit={(e) => {
          e.preventDefault();
          if (!inviteEmail.trim()) return;
          addMutation.mutate();
        }}
      >
        <Input
          type="email"
          placeholder="member@company.com"
          bind:value={inviteEmail}
          dir="ltr"
          class="max-w-xs text-xs"
          required
        />
        <Select.Root
          type="single"
          value={inviteRole}
          onValueChange={(v) => {
            if (v) inviteRole = v;
          }}
        >
          <Select.Trigger class="w-36">
            <span>{inviteRole}</span>
          </Select.Trigger>
          <Select.Content>
            <Select.Item value="admin">admin</Select.Item>
            <Select.Item value="analyst">analyst</Select.Item>
            <Select.Item value="responder">responder</Select.Item>
            <Select.Item value="viewer">viewer</Select.Item>
          </Select.Content>
        </Select.Root>
        <Button
          type="submit"
          size="sm"
          disabled={addMutation.isPending || !inviteEmail.trim()}
        >
          {l("safe_members_invite")}
        </Button>
      </form>
      {#if errorMsg}
        <p class="mt-2 text-xs text-error" role="alert">{errorMsg}</p>
      {/if}
    </SettingsFieldRow>
  </SettingsSection>
{/if}

<SettingsSection>
  {#each membersQuery.data ?? [] as m (m.user_id)}
    <SettingsFieldRow label={m.display_name || m.email} description={m.email}>
      <div class="flex flex-wrap items-center gap-2">
        {#if canManage && m.role !== "owner"}
          <Select.Root
            type="single"
            value={m.role}
            onValueChange={(nextRole) => {
              if (nextRole && nextRole !== m.role) {
                roleMutation.mutate({ userId: m.user_id, role: nextRole });
              }
            }}
          >
            <Select.Trigger class="w-36" disabled={roleMutation.isPending}>
              <span>{m.role}</span>
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="admin">admin</Select.Item>
              <Select.Item value="analyst">analyst</Select.Item>
              <Select.Item value="responder">responder</Select.Item>
              <Select.Item value="viewer">viewer</Select.Item>
            </Select.Content>
          </Select.Root>
        {:else}
          <Badge variant={m.role === "owner" ? "default" : "outline"}>{m.role}</Badge>
        {/if}
      </div>
      {#snippet action()}
        {#if canManage && m.role !== "owner"}
          <Button
            variant="ghost"
            size="sm"
            disabled={removeMutation.isPending}
            onclick={() => removeMutation.mutate(m.user_id)}
          >
            {l("safe_members_remove")}
          </Button>
        {/if}
      {/snippet}
    </SettingsFieldRow>
  {/each}
</SettingsSection>
