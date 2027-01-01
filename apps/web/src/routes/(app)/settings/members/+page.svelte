<script lang="ts">
import { createQuery } from "@tanstack/svelte-query";
import {
  OrbisGrid,
  type GridRow,
  type OrbisColumnDef,
} from "@safe/svelte-grid";
import { toast } from "@safe/ui";
import { Button } from "@safe/ui/button";
import {
  extractApiError,
  listOrganizationMembers,
  type OrganizationMember,
} from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { safeQueryKeys } from "#lib/core/queries";
import { l, localeState } from "#lib/i18n.svelte";
import MemberSheet from "./member-sheet.svelte";

const app = getAppContext();
const ar = $derived(localeState.locale === "ar");

let sheetOpen = $state(false);
let selectedMember = $state<OrganizationMember | null>(null);

const membersQuery = createQuery(() => ({
  queryKey: safeQueryKeys.members(app.accessKey, app.organizationId),
  queryFn: () => listOrganizationMembers(app.accessKey),
  enabled: Boolean(app.accessKey),
}));

const canManage = $derived(
  app.userRole === "owner" || app.userRole === "admin",
);
const members = $derived(membersQuery.data ?? []);

let lastErrorKey = "";
$effect(() => {
  if (membersQuery.isError) {
    const msg = extractApiError(
      membersQuery.error,
      ar ? "تعذر تحميل قائمة الأعضاء." : "Failed to load organization members.",
    );
    if (msg !== lastErrorKey) {
      lastErrorKey = msg;
      toast.error(msg);
    }
  } else {
    lastErrorKey = "";
  }
});

function openCreateSheet() {
  selectedMember = null;
  sheetOpen = true;
}

function openMemberSheet(row: GridRow) {
  const userId = String(row.user_id ?? "");
  const found = members.find((m) => m.user_id === userId);
  if (!found) return;
  selectedMember = found;
  sheetOpen = true;
}

const columns = $derived<OrbisColumnDef[]>([
  {
    id: "display_name",
    accessor: (r) => r.display_name,
    header: ar ? "الاسم" : "Name",
    minWidth: 160,
  },
  {
    id: "email",
    accessor: (r) => r.email,
    header: ar ? "البريد الإلكتروني" : "Email",
    minWidth: 220,
  },
  {
    id: "role",
    accessor: (r) => r.role,
    header: ar ? "الدور" : "Role",
    minWidth: 120,
    meta: { kind: "badge" },
  },
  {
    id: "created_at",
    accessor: (r) => r.created_at_label,
    header: ar ? "تاريخ الانضمام" : "Joined",
    minWidth: 140,
  },
  {
    id: "actions",
    header: ar ? "إجراءات" : "Actions",
    minWidth: 110,
    sortable: false,
    meta: {
      kind: "actions",
      items: [
        {
          id: "inspect",
          label: ar ? "التفاصيل" : "Details",
        },
      ],
    },
  },
]);

const gridRows = $derived<GridRow[]>(
  members.map((m) => ({
    id: m.user_id,
    user_id: m.user_id,
    display_name: m.display_name || m.email,
    email: m.email,
    role: m.role,
    created_at_label: m.created_at
      ? new Date(m.created_at).toLocaleDateString(
          ar ? "ar-EG-u-nu-latn" : "en-GB",
        )
      : "—",
  })),
);
</script>

<div class="grid gap-3">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <h2 class="text-sm font-semibold text-foreground">
      {l("safe_settings_nav_members")}
    </h2>
    {#if canManage}
      <Button size="sm" onclick={openCreateSheet}>
        {l("safe_members_invite")}
      </Button>
    {/if}
  </div>

  <OrbisGrid
    {columns}
    source={gridRows}
    height="clamp(360px, calc(100dvh - 260px), 720px)"
    rtl={ar}
    readonly
    rowSize={42}
    headerSort
    clientQuery
    toolbar
    showSearch
    showRefresh
    onrefresh={() => void membersQuery.refetch()}
    onaction={(ev) => {
      if (ev.actionId === "select") return;
      openMemberSheet(ev.row);
    }}
    emptyTitle={membersQuery.isLoading
      ? l("safe_console_loading")
      : ar
        ? "لا يوجد أعضاء في المؤسسة"
        : "No organization members"}
  />
</div>

<MemberSheet bind:open={sheetOpen} member={selectedMember} {canManage} />
