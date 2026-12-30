<script lang="ts">
import { onMount } from "svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import * as Dialog from "@safe/ui/dialog";
import {
  OrbisGrid,
  type GridRow,
  type OrbisColumnDef,
} from "@safe/svelte-grid";
import { apiUrl, invokeDesktop } from "#lib/api/client";
import { l, localeState } from "#lib/i18n.svelte";
import StatCard from "#lib/shared/stat-card.svelte";

type AuditReport = {
  score: number;
  verified_count: number;
  unverified_count: number;
  mismatch_count: number;
  items: Array<{
    name: string;
    package_id: string;
    trust: "verified" | "unknown_publisher" | "certificate_mismatch";
    translated_permissions: Array<{
      permission: string;
      description: string;
      high_risk: boolean;
    }>;
  }>;
};

let { accessKey }: { accessKey: string } = $props();

let loading = $state(false);
let error = $state("");
let report = $state<AuditReport | null>(null);
let visibleLimit = $state(50);
let selectedItem = $state<AuditReport["items"][number] | null>(null);
let detailOpen = $state(false);

const columns = $derived<OrbisColumnDef[]>([
  {
    id: "name",
    header: l("safe_console_col_package"),
    minWidth: 180,
    flex: 1,
    pin: "colPinStart",
    sortable: true,
    resizable: true,
    filterable: true,
    type: "text",
  },
  {
    id: "package_id",
    header: l("safe_console_col_identifier"),
    minWidth: 180,
    flex: 1,
    sortable: true,
    resizable: true,
    filterable: true,
    type: "text",
  },
  {
    id: "permissions",
    header: l("safe_console_col_permissions"),
    width: 140,
    sortable: true,
    resizable: true,
    type: "text",
  },
  {
    id: "trust",
    header: l("safe_console_col_publisher_trust"),
    width: 160,
    pin: "colPinEnd",
    sortable: true,
    resizable: true,
    type: "status",
  },
]);

const gridRows = $derived.by((): GridRow[] => {
  if (!report) return [];
  return report.items.slice(0, visibleLimit).map((item, idx) => {
    const highRisk = item.translated_permissions.filter(
      (p) => p.high_risk,
    ).length;
    const totalPerms = item.translated_permissions.length;
    return {
      id: `${item.package_id}-${idx}`,
      name: item.name,
      package_id: item.package_id,
      permissions:
        totalPerms === 0
          ? "—"
          : highRisk > 0
            ? `${totalPerms} (${highRisk} ${l("safe_console_high_risk_short")})`
            : String(totalPerms),
      trust:
        item.trust === "verified"
          ? l("safe_console_verified")
          : item.trust === "certificate_mismatch"
            ? l("safe_console_mismatch")
            : l("safe_console_unknown"),
      _raw: item,
    };
  });
});

async function runAudit() {
  loading = true;
  error = "";
  visibleLimit = 50;
  try {
    if (!accessKey) {
      const localReport = await invokeDesktop<AuditReport>(
        "run_local_compliance_audit",
      );
      if (!localReport) throw new Error("Local desktop runtime unavailable");
      report = localReport;
      return;
    }

    const software =
      (await invokeDesktop<unknown[]>("list_installed_software")) ?? [];
    const res = await fetch(`${apiUrl}/api/v1/desktop/compliance/audit`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        software,
        trusted_certs: {},
      }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    report = (await res.json()) as AuditReport;
  } catch (err) {
    error = err instanceof Error ? err.message : "Compliance audit failed";
  } finally {
    loading = false;
  }
}

onMount(() => {
  void runAudit();
});
</script>

<div class="grid gap-3">
  <div class="flex items-center justify-end">
    <Button size="sm" disabled={loading} onclick={runAudit}>
      {loading ? "…" : l("safe_console_run_audit")}
    </Button>
  </div>

  {#if error}
    <p role="alert" class="text-xs text-destructive">{error}</p>
  {/if}

  {#if loading && !report}
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-live="polite">
      {#each [0, 1, 2, 3] as index (index)}
        <Card.Root class="h-[132px] animate-pulse border-border/80 bg-card p-4">
          <div class="h-3 w-24 rounded bg-muted"></div>
          <div class="mt-8 h-7 w-16 rounded bg-muted"></div>
        </Card.Root>
      {/each}
    </div>
  {:else if report}
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <StatCard label={l("safe_console_compliance_score")} value={`${report.score}/100`} dotClass="bg-info" />
      <StatCard label={l("safe_console_verified")} value={report.verified_count} dotClass="bg-success" />
      <StatCard label={l("safe_console_unknown")} value={report.unverified_count} dotClass="bg-warning" />
      <StatCard label={l("safe_console_mismatch")} value={report.mismatch_count} dotClass="bg-error" />
    </div>

    <div class="overflow-hidden rounded-lg border border-border bg-card">
      <OrbisGrid
        {columns}
        source={gridRows}
        height="clamp(440px, calc(100dvh - 280px), 820px)"
        rtl={localeState.locale === "ar"}
        readonly
        rowSize={38}
        headerSort
        clientQuery
        showSearch
        showFilterButton
        hasMore={visibleLimit < report.items.length}
        onloadmore={() => {
          visibleLimit += 50;
        }}
        onaction={(ev) => {
          if (ev.actionId !== "dblclick") return;
          const raw = ev.row._raw as AuditReport["items"][number] | undefined;
          if (!raw) return;
          selectedItem = raw;
          detailOpen = true;
        }}
      />
    </div>
  {/if}
</div>

<Dialog.Root bind:open={detailOpen}>
  <Dialog.Content class="max-w-lg">
    {#if selectedItem}
      <Dialog.Header>
        <Dialog.Title>{selectedItem.name}</Dialog.Title>
        <Dialog.Description class="font-mono text-xs">{selectedItem.package_id}</Dialog.Description>
      </Dialog.Header>
      <div class="grid gap-3 py-1">
        <div class="flex items-center justify-between gap-2 text-xs">
          <span class="text-muted-foreground">{l("safe_console_col_publisher_trust")}</span>
          <Badge variant={selectedItem.trust === "verified" ? "secondary" : "destructive"}>
            {selectedItem.trust === "verified"
              ? l("safe_console_verified")
              : selectedItem.trust === "certificate_mismatch"
                ? l("safe_console_mismatch")
                : l("safe_console_unknown")}
          </Badge>
        </div>
        {#if selectedItem.translated_permissions.length > 0}
          <div class="grid max-h-60 gap-1.5 overflow-y-auto border-t border-border pt-2.5">
            {#each selectedItem.translated_permissions as perm}
              <div class="flex items-start justify-between gap-2 rounded-md bg-muted/40 px-2.5 py-1.5 text-xs">
                <div class="grid gap-0.5">
                  <span class="font-medium text-foreground">{perm.permission}</span>
                  <span class="text-muted-foreground">{perm.description}</span>
                </div>
                {#if perm.high_risk}
                  <Badge variant="destructive">{l("safe_console_high_risk_short")}</Badge>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {/if}
  </Dialog.Content>
</Dialog.Root>
