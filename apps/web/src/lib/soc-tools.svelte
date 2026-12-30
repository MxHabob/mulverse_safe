<script lang="ts">
import { L } from "#lib/i18n.svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import type {
  PacketCaptureSession,
  SecurityIncident,
  ZeekAlert,
} from "@safe/sdk";
import { apiUrl, correlateSoc, type AutonomousDecision } from "#lib/api/client";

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

type TauriGlobal = {
  __TAURI_INTERNALS__?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
};

let {
  ar,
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
let listeners = $state<string[]>([]);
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
        : L("safe_console_failed_to_analyze_pcap");
  } finally {
    uploading = false;
    input.value = "";
  }
}

async function fetchRulesAndPosture() {
  loadingRules = true;
  try {
    const tauri = (globalThis as unknown as TauriGlobal).__TAURI_INTERNALS__;
    if (tauri?.invoke) {
      const [statusRes, listenersRes] = await Promise.all([
        tauri.invoke<LocalSocStatus>("get_local_soc_status"),
        tauri.invoke<string[]>("list_local_listeners"),
      ]);
      localStatus = statusRes;
      rules = statusRes.rules;
      listeners = listenersRes;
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
  <Card.Root>
    <Card.Content class="grid gap-3.5 p-5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="text-base font-semibold text-foreground">{L("safe_console_pcap_traffic_inspector")}</h2>
          <p class="mt-1 text-xs text-muted-foreground">
            {L("safe_console_upload_a_pcap_capture_to_extract_flows_a")}
          </p>
        </div>
        <label class="inline-flex min-h-9 cursor-pointer items-center justify-center gap-2 rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover">
          {uploading
            ? L("safe_console_analyzing")
            : L("safe_console_upload_pcap")}
          <input
            type="file"
            accept=".pcap,.cap"
            disabled={uploading}
            onchange={handleFileSelect}
            hidden
          />
        </label>
      </div>

      {#if uploadError}
        <p role="alert" class="m-0 text-xs text-destructive">{uploadError}</p>
      {/if}

      {#if lastSummary}
        <div class="flex flex-wrap gap-3 text-xs text-muted-foreground">
          <Badge variant="secondary">{L("safe_console_packets")}: {lastSummary.session.packet_count}</Badge>
          <Badge variant="secondary">{L("safe_nav_alerts")}: {lastSummary.alerts.length}</Badge>
          <Badge variant="secondary">{L("safe_console_incidents")}: {lastSummary.incidents.length}</Badge>
        </div>
      {/if}
    </Card.Content>
  </Card.Root>
{:else if mode === "rules" && (accessKey || localStatus)}
  <Card.Root>
    <Card.Content class="grid gap-3.5 p-5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="text-base font-semibold text-foreground">{L("safe_console_system_posture_soc_rules")}</h2>
          {#if localStatus}
            <p class="mt-1 text-xs text-muted-foreground">
              {localStatus.os} ({localStatus.arch}) · {localStatus.simulation_mode
                ? L("safe_console_monitor_mode")
                : L("safe_console_active_ips")}
            </p>
          {/if}
        </div>
        {#if loadingRules}
          <Badge variant="secondary">…</Badge>
        {:else if accessKey}
          <Button size="sm" variant="outline" disabled={runningSoar} onclick={runAutonomousEvaluation}>
            {runningSoar
              ? L("safe_console_evaluating")
              : L("safe_console_run_autonomous_soar")}
          </Button>
        {/if}
      </div>

      <div class="grid gap-2">
        {#each rules as rule}
          <div class="flex items-center justify-between gap-3 rounded-md border border-border-subtle bg-surface px-3.5 py-2.5">
            <div>
              <div class="text-[13px] font-semibold text-foreground">{rule.name}</div>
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

      {#if decisions.length > 0}
        <div class="grid gap-2 border-t border-border pt-3">
          <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {L("safe_console_autonomous_soar_decisions")}
          </h3>
          {#each decisions as decision}
            <div class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-card px-3.5 py-2.5">
              <div>
                <div class="text-[13px] font-semibold text-foreground">
                  {decision.rule_name} · <bdi class="font-mono">{decision.target_ip}</bdi>
                </div>
                <div class="text-xs text-muted-foreground">{decision.reason}</div>
              </div>
              <div class="flex items-center gap-1.5">
                <Badge variant={decision.guardrail_blocked ? "secondary" : "destructive"}>
                  {decision.guardrail_blocked
                    ? L("safe_console_guardrail_protected")
                    : `${decision.action} (${decision.risk_score}/100)`}
                </Badge>
              </div>
            </div>
          {/each}
        </div>
      {/if}

      {#if listeners.length > 0}
        <pre class="m-0 max-h-44 overflow-auto rounded-md bg-surface p-3 font-mono text-[11px] leading-normal text-muted-foreground">{listeners.join("\n")}</pre>
      {/if}
    </Card.Content>
  </Card.Root>
{/if}
