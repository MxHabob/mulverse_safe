<script lang="ts">
import {
  AddOrganizationMemberSchema,
  UpdateOrganizationMemberRoleSchema,
} from "@safe/schemas";
import { createMutation, useQueryClient } from "@tanstack/svelte-query";
import { toast } from "@safe/ui";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import { FormField } from "@safe/ui/form";
import { Input } from "@safe/ui/input";
import * as Select from "@safe/ui/select";
import {
  addOrganizationMember,
  extractApiError,
  type OrganizationMember,
  removeOrganizationMember,
  updateOrganizationMemberRole,
} from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { safeQueryKeys } from "#lib/core/queries";
import { l, localeState } from "#lib/i18n.svelte";

let {
  member = null,
  canManage = false,
  onSuccess,
  onCancel,
}: {
  member?: OrganizationMember | null;
  canManage?: boolean;
  onSuccess?: () => void;
  onCancel?: () => void;
} = $props();

const app = getAppContext();
const qc = useQueryClient();
const ar = $derived(localeState.locale === "ar");

let email = $state("");
let role = $state("analyst");
let fieldErrors = $state<Record<string, string>>({});

$effect(() => {
  if (member) {
    email = member.email;
    role = member.role;
  } else {
    email = "";
    role = "analyst";
  }
  fieldErrors = {};
});

const addMutation = createMutation(() => ({
  mutationFn: (payload: { email: string; role: string }) =>
    addOrganizationMember(app.accessKey, payload.email, payload.role),
  onSuccess: () => {
    toast.success(l("safe_members_invite"));
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
    });
    onSuccess?.();
  },
  onError: (err) => {
    toast.error(
      extractApiError(err, ar ? "تعذر إضافة العضو." : "Failed to add member."),
    );
  },
}));

const roleMutation = createMutation(() => ({
  mutationFn: (payload: { userId: string; role: string }) =>
    updateOrganizationMemberRole(app.accessKey, payload.userId, payload.role),
  onSuccess: () => {
    toast.success(ar ? "تم تحديث الدور" : "Role updated");
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
    });
    onSuccess?.();
  },
  onError: (err) => {
    toast.error(
      extractApiError(err, ar ? "تعذر تحديث الدور." : "Failed to update role."),
    );
  },
}));

const removeMutation = createMutation(() => ({
  mutationFn: (userId: string) =>
    removeOrganizationMember(app.accessKey, userId),
  onSuccess: () => {
    toast.success(ar ? "تمت إزالة العضو" : "Member removed");
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
    });
    onSuccess?.();
  },
  onError: (err) => {
    toast.error(
      extractApiError(
        err,
        ar ? "تعذر إزالة العضو." : "Failed to remove member.",
      ),
    );
  },
}));

function handleSubmit(e: SubmitEvent) {
  e.preventDefault();
  fieldErrors = {};

  if (!member) {
    const parsed = AddOrganizationMemberSchema.safeParse({ email, role });
    if (!parsed.success) {
      const next: Record<string, string> = {};
      for (const issue of parsed.error.issues) {
        const key = String(issue.path[0] ?? "");
        if (key && !next[key]) {
          next[key] =
            key === "email"
              ? ar
                ? "أدخل بريداً إلكترونياً صحيحاً."
                : "Enter a valid email address."
              : issue.message;
        }
      }
      fieldErrors = next;
      return;
    }
    addMutation.mutate(parsed.data);
    return;
  }

  const parsed = UpdateOrganizationMemberRoleSchema.safeParse({ role });
  if (!parsed.success) {
    fieldErrors = { role: parsed.error.issues[0]?.message ?? "Invalid role" };
    return;
  }
  roleMutation.mutate({ userId: member.user_id, role: parsed.data.role });
}
</script>

{#if member}
  <div class="grid gap-3 text-xs">
    <div class="flex items-center justify-between rounded-md border border-border bg-muted/30 px-3 py-2">
      <span class="text-muted-foreground">{ar ? "المعرف" : "User ID"}</span>
      <span dir="ltr" class="font-mono text-foreground">{member.user_id}</span>
    </div>

    <div class="flex items-center justify-between rounded-md border border-border bg-muted/30 px-3 py-2">
      <span class="text-muted-foreground">{ar ? "الدور الحالي" : "Current Role"}</span>
      <Badge variant={member.role === "owner" ? "default" : "outline"}>
        {member.role}
      </Badge>
    </div>
  </div>
{/if}

{#if !member || (canManage && member.role !== "owner")}
  <form class="mt-4 grid gap-4" onsubmit={handleSubmit} novalidate>
    {#if !member}
      <FormField
        id="member-email"
        label={ar ? "البريد الإلكتروني" : "Email"}
        error={fieldErrors.email}
        required
      >
        <Input
          id="member-email"
          type="email"
          placeholder="member@company.com"
          bind:value={email}
          dir="ltr"
          autocomplete="email"
        />
      </FormField>
    {/if}

    <FormField
      id="member-role"
      label={ar ? "الدور" : "Role"}
      error={fieldErrors.role}
      required
    >
      <Select.Root
        type="single"
        value={role}
        onValueChange={(v) => {
          if (v) role = v;
        }}
      >
        <Select.Trigger id="member-role" class="w-full">
          <span>{role}</span>
        </Select.Trigger>
        <Select.Content>
          <Select.Item value="admin">admin</Select.Item>
          <Select.Item value="analyst">analyst</Select.Item>
          <Select.Item value="responder">responder</Select.Item>
          <Select.Item value="viewer">viewer</Select.Item>
        </Select.Content>
      </Select.Root>
    </FormField>

    <div class="flex flex-wrap items-center justify-between gap-2 pt-2">
      {#if member}
        <Button
          type="button"
          variant="outline"
          size="sm"
          class="text-error hover:text-error"
          disabled={removeMutation.isPending}
          onclick={() => member && removeMutation.mutate(member.user_id)}
        >
          {l("safe_members_remove")}
        </Button>
      {:else if onCancel}
        <Button type="button" variant="outline" size="sm" onclick={onCancel}>
          {l("safe_console_close")}
        </Button>
      {/if}

      <Button
        type="submit"
        size="sm"
        disabled={
          addMutation.isPending ||
          roleMutation.isPending ||
          (Boolean(member) && role === member?.role)
        }
      >
        {addMutation.isPending || roleMutation.isPending
          ? l("safe_console_loading")
          : member
            ? ar
              ? "حفظ"
              : "Save"
            : l("safe_members_invite")}
      </Button>
    </div>
  </form>
{/if}
