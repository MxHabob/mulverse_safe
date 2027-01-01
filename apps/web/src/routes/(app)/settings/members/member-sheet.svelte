<script lang="ts">
import * as Sheet from "@safe/ui/sheet";
import type { OrganizationMember } from "#lib/api/client";
import { l, localeState } from "#lib/i18n.svelte";
import MemberForm from "./member-form.svelte";

let {
  open = $bindable(false),
  member = null,
  canManage = false,
}: {
  open: boolean;
  member?: OrganizationMember | null;
  canManage?: boolean;
} = $props();

const ar = $derived(localeState.locale === "ar");
</script>

<Sheet.Root bind:open>
  <Sheet.Content contentClass="sm:max-w-md">
    <Sheet.Header>
      <Sheet.Title>
        {member ? member.display_name || member.email : l("safe_members_invite")}
      </Sheet.Title>
      <Sheet.Description dir={member ? "ltr" : undefined}>
        {member
          ? member.email
          : ar
            ? "أضف عضواً جديداً إلى المؤسسة وحدد دوره الوظيفي."
            : "Add a member to the organization and assign their role."}
      </Sheet.Description>
    </Sheet.Header>

    <div class="mt-4">
      <MemberForm
        {member}
        {canManage}
        onSuccess={() => (open = false)}
        onCancel={() => (open = false)}
      />
    </div>
  </Sheet.Content>
</Sheet.Root>
