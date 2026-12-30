<script lang="ts">
import { Badge } from "@safe/ui/badge";
import * as Card from "@safe/ui/card";
import type {
  PacketCaptureSession,
  SecurityIncident,
  ZeekAlert,
} from "@safe/sdk";
import { apiUrl } from "#lib/api/client";

type CorrelationRule = {
  id: string;
  name: string;
  enabled: boolean;
  protocol?: string | null;
  min_severity: string;
  min_alert_count: number;
  action: string;
  description: string;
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

const copy = (arabic: string, english: string) => (ar ? arabic : english);

let uploading = $state(false);
let uploadError = $state("");
let lastSummary = $state<PcapResult>();
let rules = $state<CorrelationRule[]>([]);
let localStatus = $state<LocalSocStatus>();
let listeners = $state<string[]>([]);
let loadingRules = $state(false);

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
        : copy("تعذّر تحليل ملف الحزم", "Failed to analyze PCAP");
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
          <h2 class="text-base font-semibold text-foreground">{copy("تحليل ملفات الحزم (PCAP)", "PCAP Traffic Inspector")}</h2>
          <p class="mt-1 text-xs text-muted-foreground">
            {copy(
              "ارفع ملف .pcap لاستخراج التدفقات والتنبيهات وربط الحوادث تلقائياً.",
              "Upload a .pcap capture to extract flows, alerts, and correlated incidents.",
            )}
          </p>
        </div>
        <label class="inline-flex min-h-9 cursor-pointer items-center justify-center gap-2 rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover">
          {uploading
            ? copy("جارٍ التحليل…", "Analyzing…")
            : copy("رفع ملف PCAP", "Upload PCAP")}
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
          <Badge variant="secondary">{copy("الحزم", "Packets")}: {lastSummary.session.packet_count}</Badge>
          <Badge variant="secondary">{copy("التنبيهات", "Alerts")}: {lastSummary.alerts.length}</Badge>
          <Badge variant="secondary">{copy("الحوادث المرتبطة", "Incidents")}: {lastSummary.incidents.length}</Badge>
        </div>
      {/if}
    </Card.Content>
  </Card.Root>
{:else if mode === "rules" && (accessKey || localStatus)}
  <Card.Root>
    <Card.Content class="grid gap-3.5 p-5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="text-base font-semibold text-foreground">{copy("حماية النظام وقواعد الارتباط", "System Posture & SOC Rules")}</h2>
          {#if localStatus}
            <p class="mt-1 text-xs text-muted-foreground">
              {localStatus.os} ({localStatus.arch}) · {localStatus.simulation_mode
                ? copy("وضع المراقبة", "Monitor Mode")
                : copy("منع نشط", "Active IPS")}
            </p>
          {/if}
        </div>
        {#if loadingRules}
          <Badge variant="secondary">…</Badge>
        {/if}
      </div>

      <div class="grid gap-2">
        {#each rules as rule}
          <div class="flex items-center justify-between gap-3 rounded-md border border-border-subtle bg-surface px-3.5 py-2.5">
            <div>
              <div class="text-[13px] font-semibold text-foreground">{rule.name}</div>
              <div class="text-xs text-muted-foreground">{rule.description}</div>
            </div>
            <Badge variant={rule.min_severity === "high" || rule.min_severity === "critical" ? "destructive" : "secondary"}>
              {rule.min_severity} · {rule.action}
            </Badge>
          </div>
        {/each}
      </div>

      {#if listeners.length > 0}
        <pre class="m-0 max-h-44 overflow-auto rounded-md bg-surface p-3 font-mono text-[11px] leading-normal text-muted-foreground">{listeners.join("\n")}</pre>
      {/if}
    </Card.Content>
  </Card.Root>
{/if}
