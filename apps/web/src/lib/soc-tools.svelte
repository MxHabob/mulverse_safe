<script lang="ts">
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import type {
  PacketCaptureSession,
  SecurityIncident,
  ZeekAlert,
} from "@safe/sdk";
import {
  apiUrl,
  correlateSoc,
  invokeDesktop,
  type AutonomousDecision,
} from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

type CorrelationRule = {
  id: string;
  name: string;
  enabled: boolean;
  protocol?: string | null;
  min_severity: string;
  min_alert_count: number;
  action: string;
  description: string;
  window_seconds?: number;
  auto_respond?: boolean;
  ttl_seconds?: number;
};

type PcapResult = {
  session: PacketCaptureSession;
  alerts: ZeekAlert[];
  incidents: SecurityIncident[];
};

type LocalSocStatus = {
  os: string;
  arch: string;
  simulation_mode: boolean;
  rules: CorrelationRule[];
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

let uploading = $state(false);
let uploadError = $state("");
let lastSummary = $state<PcapResult>();
let rules = $state<CorrelationRule[]>([]);
let localStatus = $state<LocalSocStatus>();
let loadingRules = $state(false);
let decisions = $state<AutonomousDecision[]>([]);
let runningSoar = $state(false);

async function runAutonomousEvaluation() {
  if (!accessKey) return;
  runningSoar = true;
  try {
    const res = await correlateSoc(accessKey);
    decisions = res.decisions;
  } catch {
    decisions = [];
  } finally {
    runningSoar = false;
  }
}

async function handleFileSelect(event: Event) {
  const input = event.currentTarget as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  uploading = true;
  uploadError = "";
  try {
    const buffer = await file.arrayBuffer();
    const res = await fetch(`${apiUrl}/api/v1/desktop/pcap/analyze`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessKey}`,
        "Content-Type": "application/octet-stream",
      },
      body: buffer,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const parsed = (await res.json()) as PcapResult;
    lastSummary = parsed;
    onPcapAnalyzed?.(parsed);
  } catch (err) {
    uploadError =
      err instanceof Error
        ? err.message
        : l("safe_console_failed_to_analyze_pcap");
  } finally {
    uploading = false;
    input.value = "";
  }
}

async function fetchRulesAndPosture() {
  loadingRules = true;
  try {
    const statusRes = await invokeDesktop<LocalSocStatus>(
      "get_local_soc_status",
    );
    if (statusRes) {
      localStatus = statusRes;
      rules = statusRes.rules;
    }

    if (accessKey) {
      const res = await fetch(`${apiUrl}/api/v1/desktop/rules`, {
        headers: { Authorization: `Bearer ${accessKey}` },
      });
      if (res.ok) {
        rules = (await res.json()) as CorrelationRule[];
      }
    }
  } finally {
    loadingRules = false;
  }
}

$effect(() => {
  if (mode === "rules") {
    void fetchRulesAndPosture();
  }
});
</script>

{#if mode === "pcap" && accessKey}
  <Card.Root class="border-border/80 bg-card p-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <label class="inline-flex h-8 cursor-pointer items-center justify-center rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground transition-colors hover:bg-primary/90">
        {uploading ? l("safe_console_analyzing") : l("safe_console_upload_pcap")}
        <input
          type="file"
          accept=".pcap,.cap"
          disabled={uploading}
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
      {#if loadingRules}
        <Badge variant="secondary">…</Badge>
      {:else if accessKey}
        <Button size="sm" variant="outline" disabled={runningSoar} onclick={runAutonomousEvaluation}>
          {runningSoar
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
