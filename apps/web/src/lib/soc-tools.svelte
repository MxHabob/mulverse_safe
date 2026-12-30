<script lang="ts">
import { createMutation, createQuery } from "@tanstack/svelte-query";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import type {
  PacketCaptureSession,
  SecurityIncident,
  ZeekAlert,
} from "@safe/sdk";
import { apiUrl, correlateSoc, type AutonomousDecision } from "#lib/api/client";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";

type PcapResult = {
  session: PacketCaptureSession;
  alerts: ZeekAlert[];
  incidents: SecurityIncident[];
};

let {
  accessKey,
  mode,
  onPcapAnalyzed,
}: {
  ar: boolean;
  accessKey: string;
  mode: "pcap" | "rules";
  onPcapAnalyzed?: (result: PcapResult) => void;
} = $props();

const rulesQuery = createQuery(() => ({
  queryKey: safeQueryKeys.rules(accessKey),
  queryFn: () => safeQueries.rules(accessKey),
  enabled: mode === "rules",
}));

const soarMutation = createMutation(() => ({
  mutationFn: () => correlateSoc(accessKey),
}));

const pcapMutation = createMutation(() => ({
  mutationFn: async (file: File) => {
    const buffer = await file.arrayBuffer();
    const res = await fetch(`${apiUrl}/api/v1/desktop/pcap/analyze`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessKey}`,
        "Content-Type": "application/octet-stream",
      },
      body: buffer,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as PcapResult;
  },
  onSuccess: (parsed) => {
    onPcapAnalyzed?.(parsed);
  },
}));

const localStatus = $derived(rulesQuery.data?.localStatus);
const rules = $derived(rulesQuery.data?.rules ?? []);
const decisions = $derived<AutonomousDecision[]>(
  soarMutation.data?.decisions ?? [],
);
const lastSummary = $derived(pcapMutation.data);
const uploadError = $derived(
  pcapMutation.error
    ? pcapMutation.error instanceof Error
      ? pcapMutation.error.message
      : l("safe_console_failed_to_analyze_pcap")
    : "",
);

function handleFileSelect(event: Event) {
  const input = event.currentTarget as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  pcapMutation.mutate(file, {
    onSettled: () => {
      input.value = "";
    },
  });
}
</script>

{#if mode === "pcap" && accessKey}
  <Card.Root class="border-border/80 bg-card p-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <label class="inline-flex h-8 cursor-pointer items-center justify-center rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground transition-colors hover:bg-primary/90">
        {pcapMutation.isPending ? l("safe_console_analyzing") : l("safe_console_upload_pcap")}
        <input
          type="file"
          accept=".pcap,.cap"
          disabled={pcapMutation.isPending}
          onchange={handleFileSelect}
          hidden
        />
      </label>

      {#if lastSummary}
        <div class="flex flex-wrap gap-2 text-xs">
          <Badge variant="secondary">{l("safe_console_packets")}: {lastSummary.session.packet_count}</Badge>
          <Badge variant="secondary">{l("safe_nav_alerts")}: {lastSummary.alerts.length}</Badge>
          <Badge variant="secondary">{l("safe_console_incidents")}: {lastSummary.incidents.length}</Badge>
        </div>
      {/if}
    </div>

    {#if uploadError}
      <p role="alert" class="mt-2 text-xs text-destructive">{uploadError}</p>
    {/if}
  </Card.Root>
{:else if mode === "rules" && (accessKey || localStatus)}
  <Card.Root class="border-border/80 bg-card p-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      {#if localStatus}
        <div class="flex items-center gap-2 text-xs text-muted-foreground">
          <Badge variant="outline">{localStatus.os} ({localStatus.arch})</Badge>
          <Badge variant="secondary">
            {localStatus.simulation_mode
              ? l("safe_console_monitor_mode")
              : l("safe_console_active_ips")}
          </Badge>
        </div>
      {/if}
      {#if rulesQuery.isLoading}
        <Badge variant="secondary">…</Badge>
      {:else if accessKey}
        <Button size="sm" variant="outline" disabled={soarMutation.isPending} onclick={() => soarMutation.mutate()}>
          {soarMutation.isPending
            ? l("safe_console_evaluating")
            : l("safe_console_run_autonomous_soar")}
        </Button>
      {/if}
    </div>

    {#if rules.length > 0}
      <div class="mt-3 divide-y divide-border">
        {#each rules as rule}
          <div class="flex items-center justify-between gap-3 py-2.5">
            <div class="grid gap-0.5">
              <div class="text-xs font-medium text-foreground">{rule.name}</div>
              <div class="text-xs text-muted-foreground">{rule.description}</div>
            </div>
            <div class="flex items-center gap-1.5">
              {#if rule.auto_respond}
                <Badge variant="default">SOAR</Badge>
              {/if}
              <Badge variant={rule.min_severity === "high" || rule.min_severity === "critical" ? "destructive" : "secondary"}>
                {rule.min_severity} · {rule.action}
              </Badge>
            </div>
          </div>
        {/each}
      </div>
    {/if}

    {#if decisions.length > 0}
      <div class="mt-3 divide-y divide-border border-t border-border pt-2">
        {#each decisions as decision}
          <div class="flex flex-wrap items-center justify-between gap-2 py-2.5">
            <div class="grid gap-0.5">
              <div class="text-xs font-medium text-foreground">
                {decision.rule_name} · <bdi class="font-mono">{decision.target_ip}</bdi>
              </div>
              <div class="text-xs text-muted-foreground">{decision.reason}</div>
            </div>
            <Badge variant={decision.guardrail_blocked ? "secondary" : "destructive"}>
              {decision.guardrail_blocked
                ? l("safe_console_guardrail_protected")
                : `${decision.action} (${decision.risk_score}/100)`}
            </Badge>
          </div>
        {/each}
      </div>
    {/if}
  </Card.Root>
{/if}
