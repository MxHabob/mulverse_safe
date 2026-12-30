<script lang="ts">
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import { apiUrl } from "#lib/api/client";
import { L } from "#lib/i18n.svelte";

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

async function runAudit() {
  if (!accessKey) return;
  loading = true;
  error = "";
  try {
    const tauri = (
      globalThis as {
        __TAURI_INTERNALS__?: {
          invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
        };
      }
    ).__TAURI_INTERNALS__;

    const software = tauri?.invoke
      ? await tauri.invoke<unknown[]>("list_installed_software")
      : [];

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
</script>

<Card.Root>
  <Card.Content class="grid gap-3 p-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 class="text-base font-semibold text-foreground">
          {L("safe_console_compliance_publishers")}
        </h2>
        <p class="mt-0.5 text-xs text-muted-foreground">
          {L("safe_console_compliance_desc")}
        </p>
      </div>
      <Button disabled={!accessKey || loading} onclick={runAudit}>
        {loading ? "…" : L("safe_console_run_audit")}
      </Button>
    </div>

    {#if error}
      <p role="alert" class="text-xs text-destructive">{error}</p>
    {/if}

    {#if report}
      <div class="flex flex-wrap items-center gap-3 rounded-md border border-border bg-surface px-4 py-3">
        <span class="text-xs text-muted-foreground">{L("safe_console_compliance_score")}</span>
        <strong class="text-xl font-bold text-foreground">{report.score}/100</strong>
        <Badge variant="secondary">{L("safe_console_verified")}: {report.verified_count}</Badge>
        <Badge variant="secondary">{L("safe_console_unknown")}: {report.unverified_count}</Badge>
        {#if report.mismatch_count > 0}
          <Badge variant="destructive">{L("safe_console_mismatch")}: {report.mismatch_count}</Badge>
        {/if}
      </div>

      <div class="grid max-h-[420px] gap-1.5 overflow-y-auto">
        {#each report.items as item}
          <div class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-card px-3 py-2">
            <div>
              <div class="text-xs font-semibold text-foreground">{item.name}</div>
              <div class="font-mono text-[11px] text-muted-foreground">{item.package_id}</div>
              {#if item.translated_permissions.length > 0}
                <div class="mt-1 flex flex-wrap gap-1">
                  {#each item.translated_permissions as perm}
                    <Badge variant={perm.high_risk ? "destructive" : "secondary"}>
                      {perm.permission}: {perm.description}
                    </Badge>
                  {/each}
                </div>
              {/if}
            </div>
            <Badge variant={item.trust === "verified" ? "secondary" : "destructive"}>
              {item.trust === "verified"
                ? L("safe_console_verified")
                : item.trust === "certificate_mismatch"
                  ? L("safe_console_mismatch")
                  : L("safe_console_unknown")}
            </Badge>
          </div>
        {/each}
      </div>
    {/if}
  </Card.Content>
</Card.Root>
