<script lang="ts">
import { l } from "#lib/i18n.svelte";
import { ArrowLeft, ArrowRight } from "@safe/icons/svelte";
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import * as Select from "@safe/ui/select";
import {
  OrbisGrid,
  type GridRow,
  type OrbisColumnDef,
} from "@safe/svelte-grid";
import {
  downloadReport,
  formatTime,
  levels,
  type Snapshot,
} from "./monitoring";
import IncidentWorkflow from "./incident-workflow.svelte";
import type {
  SecurityIncident,
  IncidentAssessment,
  IncidentStatus,
  ThreatSeverity,
} from "@safe/sdk";

let {
  data,
  ar,
  section,
  overview,
  labels,
  level = $bindable(),
  status = $bindable(),
  showAll,
  accessKey,
  updated,
  refresh,
}: {
  accessKey: string;
  updated: (incident: SecurityIncident) => void;
  refresh: () => void;
  data: Snapshot;
  ar: boolean;
  section: Exclude<keyof Snapshot, "posture">;
  overview: boolean;
  labels: Record<ThreatSeverity, string>;
  level: ThreatSeverity | "";
  status: "open" | "contained" | "";
  showAll: () => void;
} = $props();

const statusText: Record<IncidentStatus, [string, string]> = {
  contained: ["تم الاحتواء", "Contained"],
  investigating: ["قيد التحقيق", "Investigating"],
  resolved: ["تم الحل", "Resolved"],
  open: ["مفتوحة", "Open"],
  false_positive: ["إنذار خاطئ", "False positive"],
};

const headers = $derived(
  {
    incidents: [
      l("safe_console_incident"),
      l("safe_console_severity"),
      l("safe_console_device_source"),
      l("safe_console_status"),
      l("safe_console_detected"),
    ],
    devices: [
      l("safe_console_device"),
      "IP",
      l("safe_console_operating_system"),
      l("safe_console_risk_score"),
      l("safe_console_last_seen"),
    ],
    alerts: [
      l("safe_console_alert"),
      l("safe_console_severity"),
      l("safe_console_source"),
      l("safe_console_destination"),
      l("safe_console_detected"),
    ],
    sessions: [
      l("safe_console_session"),
      l("safe_console_interface"),
      l("safe_console_packets"),
      l("safe_console_bytes"),
      l("safe_console_started"),
    ],
  }[section],
);

type Row = {
  id: string;
  cells: string[];
  severity?: ThreatSeverity;
  status?: IncidentStatus;
  note: string;
  assessment?: IncidentAssessment | null;
};

const recommendations = $derived({
  investigate: l("safe_console_investigate_activity"),
  block_destination: l("safe_console_block_destination"),
  request_approval: l("safe_console_request_approval"),
  isolate_device: l("safe_console_isolate_device"),
});

const evidence = $derived({
  suspicious_connection: l("safe_console_suspicious_connection"),
  confirmed_malicious_connection: l(
    "safe_console_confirmed_malicious_connection",
  ),
  file_hash_match: l("safe_console_malicious_file_hash_match"),
  protected_file_change: l("safe_console_protected_file_change"),
  malicious_execution: l("safe_console_malicious_execution"),
});

function incidentTitle(assessment: IncidentAssessment) {
  if (
    assessment.evidence.includes("malicious_execution") &&
    assessment.evidence.includes("confirmed_malicious_connection")
  )
    return l("safe_console_malicious_connection_and_execution");
  const kind = (
    [
      "malicious_execution",
      "confirmed_malicious_connection",
      "file_hash_match",
      "protected_file_change",
    ] as const
  ).find((item) => assessment.evidence.includes(item));
  return evidence[kind ?? "suspicious_connection"];
}

const deviceNames = $derived(
  new Map(data.devices.map((d) => [d.id, d.hostname])),
);

const rows = $derived.by((): Row[] => {
  switch (section) {
    case "incidents":
      return data.incidents.map((item) => ({
        id: item.id,
        severity: item.severity,
        status: item.status,
        note: item.description,
        assessment: item.assessment,
        cells: [
          item.assessment ? incidentTitle(item.assessment) : item.title,
          labels[item.severity],
          deviceNames.get(item.source) ?? item.source,
          statusText[item.status][ar ? 0 : 1],
          formatTime(item.created_at, ar),
        ],
      }));
    case "devices":
      return data.devices.map((item) => ({
        id: item.id,
        note: "MAC · " + item.mac_address,
        cells: [
          item.hostname,
          item.ip_address,
          item.os_fingerprint ?? "—",
          String(item.risk_score),
          formatTime(item.last_seen_at, ar),
        ],
      }));
    case "alerts":
      return data.alerts.map((item) => ({
        id: item.id,
        note: item.protocol + " · " + item.uid,
        severity: item.severity,
        cells: [
          item.signature,
          labels[item.severity],
          item.source_ip,
          item.destination_ip + ":" + item.destination_port,
          formatTime(item.detected_at, ar),
        ],
      }));
    case "sessions":
      return data.sessions.map((item) => ({
        id: item.id,
        note: [item.status, item.bpf_filter].filter(Boolean).join(" · "),
        cells: [
          item.id,
          item.interface_name,
          String(item.packet_count),
          String(item.bytes_captured),
          formatTime(item.started_at, ar),
        ],
      }));
  }
});

let visibleLimit = $state(50);
let selected = $state<Row>();
let detailOpen = $state(false);
const assessment = $derived(selected?.assessment);
const incident = $derived(
  section === "incidents" && selected
    ? data.incidents.find((item) => item.id === selected?.id)
    : undefined,
);

const filtered = $derived(
  rows.filter(
    (row) =>
      (!level || level === row.severity) &&
      (!status ||
        status === row.status ||
        (status === "open" && row.status === "investigating")),
  ),
);

const gridRows = $derived.by((): GridRow[] => {
  const slice = overview
    ? filtered.slice(0, 8)
    : filtered.slice(0, visibleLimit);
  return slice.map((r) => ({
    id: r.id,
    c0: r.cells[0] ?? "",
    c1: r.cells[1] ?? "",
    c2: r.cells[2] ?? "",
    c3: r.cells[3] ?? "",
    c4: r.cells[4] ?? "",
    _raw: r,
  }));
});

const columns = $derived<OrbisColumnDef[]>([
  {
    id: "c0",
    header: headers[0],
    minWidth: 200,
    flex: 2,
    pin: "colPinStart",
    sortable: true,
    resizable: true,
    filterable: true,
    type: "text",
  },
  {
    id: "c1",
    header: headers[1],
    width: 125,
    sortable: true,
    resizable: true,
    filterable: true,
    type: section === "incidents" || section === "alerts" ? "status" : "text",
  },
  {
    id: "c2",
    header: headers[2],
    minWidth: 140,
    flex: 1,
    sortable: true,
    resizable: true,
    filterable: true,
    type: "text",
  },
  {
    id: "c3",
    header: headers[3],
    width: 140,
    sortable: true,
    resizable: true,
    filterable: true,
    type: section === "incidents" ? "status" : "text",
  },
  {
    id: "c4",
    header: headers[4],
    width: 155,
    sortable: true,
    resizable: true,
    type: "text",
  },
  {
    id: "_actions",
    header: l("safe_console_details"),
    width: 96,
    pin: "colPinEnd",
    type: "action",
    meta: {
      items: [
        {
          id: "inspect",
          label: l("safe_console_details"),
        },
      ],
    },
  },
]);

const More = $derived(ar ? ArrowLeft : ArrowRight);

export function exportRows() {
  downloadReport(
    ["ID", ...headers],
    filtered.map((row) => [row.id, ...row.cells]),
  );
}

function openRow(row: GridRow) {
  const raw = row._raw as Row | undefined;
  if (!raw) return;
  selected = raw;
  detailOpen = true;
}
</script>

<section class="overflow-hidden rounded-lg border border-border bg-card">
  {#if overview}
    <div class="flex items-center justify-between border-b border-border px-4 py-3">
      <h2 class="text-sm font-semibold text-foreground">
        {l("safe_console_recent_incidents")}
      </h2>
      <Button variant="ghost" size="sm" onclick={showAll}>
        {l("safe_console_view_all")}
        <More size={16} />
      </Button>
    </div>
  {/if}

  <OrbisGrid
    {columns}
    source={gridRows}
    height={overview ? "320px" : "clamp(440px, calc(100dvh - 210px), 860px)"}
    rtl={ar}
    readonly
    rowSize={40}
    headerSort
    clientQuery={!overview}
    toolbar={!overview}
    showSearch={!overview}
    showFilterButton={!overview}
    showRefresh={!overview}
    hasMore={!overview && visibleLimit < filtered.length}
    onloadmore={() => {
      visibleLimit += 50;
    }}
    onrefresh={refresh}
    onaction={(ev) => openRow(ev.row)}
    emptyTitle={l("safe_console_no_matching_records_in_this_period")}
  >
    {#snippet toolbarFilters()}
      {#if section === "incidents"}
        <Select.Root
          type="single"
          value={status || "all"}
          onValueChange={(v) => {
            status = v === "open" || v === "contained" ? v : "";
            visibleLimit = 50;
          }}
        >
          <Select.Trigger class="h-8 w-44 text-xs">
            <span>
              {status === "open"
                ? l("safe_console_open_or_investigating")
                : status === "contained"
                  ? l("safe_console_contained")
                  : l("safe_console_all_statuses")}
            </span>
          </Select.Trigger>
          <Select.Content>
            <Select.Item value="all">{l("safe_console_all_statuses")}</Select.Item>
            <Select.Item value="open">{l("safe_console_open_or_investigating")}</Select.Item>
            <Select.Item value="contained">{l("safe_console_contained")}</Select.Item>
          </Select.Content>
        </Select.Root>
      {/if}
      {#if section === "incidents" || section === "alerts"}
        <Select.Root
          type="single"
          value={level || "all"}
          onValueChange={(v) => {
            level = v && v !== "all" ? (v as ThreatSeverity) : "";
            visibleLimit = 50;
          }}
        >
          <Select.Trigger class="h-8 w-40 text-xs">
            <span>{level ? labels[level] : l("safe_console_all_severities")}</span>
          </Select.Trigger>
          <Select.Content>
            <Select.Item value="all">{l("safe_console_all_severities")}</Select.Item>
            {#each levels as key}
              <Select.Item value={key}>{labels[key]}</Select.Item>
            {/each}
          </Select.Content>
        </Select.Root>
      {/if}
    {/snippet}
  </OrbisGrid>
</section>

<Dialog.Root bind:open={detailOpen} onOpenChange={(o) => { if (!o) selected = undefined; }}>
  <Dialog.Content class="max-w-lg">
    {#if selected}
      <Dialog.Header>
        <Dialog.Title>{selected.cells[0]}</Dialog.Title>
      </Dialog.Header>
      <div class="grid gap-3 py-2 text-sm">
        {#if assessment}
          <p>{l("safe_console_recommendation_at_evaluation")} · <strong>{recommendations[assessment.recommendation]}</strong></p>
          <small class="text-xs text-muted-foreground">{l("safe_console_a_recommendation_alone_does_not_confirm_")}</small>
          <dl class="grid gap-1.5 text-xs">
            <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{l("safe_console_device_id")}</dt><dd><bdi>{assessment.device_id}</bdi></dd></div>
            <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{l("safe_console_evidence")}</dt><dd>{assessment.evidence.map(id=>evidence[id]).join(ar?"، ":", ")}</dd></div>
            {#each assessment.sysmon_records ?? [] as record}
              <div class="flex justify-between gap-3">
                <dt class="text-muted-foreground">{l("safe_console_sysmon_record")} · <bdi>#{record.record_id}</bdi></dt>
                <dd>{evidence[record.kind]} · {formatTime(record.observed_at,ar)}</dd>
              </div>
            {/each}
            <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{l("safe_console_sensors")}</dt><dd>{assessment.sensors.map(sensor=>sensor==="gateway"?l("safe_console_gateway"):l("safe_console_endpoint")).join(" · ")}</dd></div>
            <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{l("safe_console_policy_version")}</dt><dd>{assessment.policy_version}</dd></div>
            <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{l("safe_console_evaluated")}</dt><dd>{formatTime(assessment.evaluated_at,ar)}</dd></div>
          </dl>
        {:else}
          <p class="text-xs text-muted-foreground">{selected.note}</p>
        {/if}
        <dl class="grid gap-1.5 border-t border-border pt-2 text-xs">
          <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{l("safe_console_id")}</dt><dd><bdi>{selected.id}</bdi></dd></div>
          {#each headers.slice(1) as field,i}
            <div class="flex justify-between gap-3"><dt class="text-muted-foreground">{field}</dt><dd><bdi>{selected.cells[i+1]}</bdi></dd></div>
          {/each}
        </dl>
        {#if incident}
          <IncidentWorkflow {incident} {accessKey} {ar} labels={statusText} {updated} {refresh}/>
        {/if}
      </div>
    {/if}
  </Dialog.Content>
</Dialog.Root>
