<script lang="ts">
import {
  ArrowLeft,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Search,
  ShieldCheck,
  Computer,
  GlobeAlt,
  Document,
} from "@safe/icons/svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import * as Select from "@safe/ui/select";
import * as Table from "@safe/ui/table";
import {
  downloadReport,
  formatTime,
  levels,
  type Snapshot,
} from "./monitoring";
import IncidentWorkflow from "./IncidentWorkflow.svelte";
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
const copy = (arabic: string, english: string) => (ar ? arabic : english);
const headers = $derived(
  {
    incidents: [
      copy("الحادثة", "Incident"),
      copy("الخطورة", "Severity"),
      copy("الجهاز / المصدر", "Device / source"),
      copy("الحالة", "Status"),
      copy("وقت الرصد", "Detected"),
    ],
    devices: [
      copy("الجهاز", "Device"),
      "IP",
      copy("نظام التشغيل", "Operating system"),
      copy("درجة المخاطر", "Risk score"),
      copy("آخر ظهور", "Last seen"),
    ],
    alerts: [
      copy("التنبيه", "Alert"),
      copy("الخطورة", "Severity"),
      copy("المصدر", "Source"),
      copy("الوجهة", "Destination"),
      copy("وقت الرصد", "Detected"),
    ],
    sessions: [
      copy("الجلسة", "Session"),
      copy("الواجهة", "Interface"),
      copy("الحزم", "Packets"),
      copy("الحجم بالبايت", "Bytes"),
      copy("وقت البدء", "Started"),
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
  investigate: copy("تحقق من النشاط", "Investigate activity"),
  block_destination: copy("حظر الوجهة", "Block destination"),
  request_approval: copy("طلب موافقة المسؤول", "Request approval"),
  isolate_device: copy("عزل الجهاز", "Isolate device"),
});
const evidence = $derived({
  suspicious_connection: copy("اتصال مشبوه", "Suspicious connection"),
  confirmed_malicious_connection: copy(
    "اتصال ضار مؤكّد",
    "Confirmed malicious connection",
  ),
  file_hash_match: copy("تطابق بصمة ملف ضار", "Malicious file hash match"),
  protected_file_change: copy("تغيير ملف محمي", "Protected file change"),
  malicious_execution: copy("تشغيل ملف ضار", "Malicious execution"),
});
function incidentTitle(assessment: IncidentAssessment) {
  if (
    assessment.evidence.includes("malicious_execution") &&
    assessment.evidence.includes("confirmed_malicious_connection")
  )
    return copy(
      "اتصال ضار وتشغيل ملف مرتبط",
      "Malicious connection and execution",
    );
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

let search = $state("");
let page = $state(0);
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
        (status === "open" && row.status === "investigating")) &&
      [row.id, ...row.cells]
        .join(" ")
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  ),
);
const size = $derived(overview ? 5 : 12);
const last = $derived(Math.max(0, Math.ceil(filtered.length / size) - 1));
const current = $derived(Math.min(page, last));
const visible = $derived(filtered.slice(current * size, (current + 1) * size));
const Icon = $derived(
  {
    incidents: ShieldCheck,
    devices: Computer,
    alerts: GlobeAlt,
    sessions: Document,
  }[section],
);
const Next = $derived(ar ? ChevronLeft : ChevronRight);
const Previous = $derived(ar ? ChevronRight : ChevronLeft);
const More = $derived(ar ? ArrowLeft : ArrowRight);
export function exportRows() {
  downloadReport(
    ["ID", ...headers],
    filtered.map((row) => [row.id, ...row.cells]),
  );
}
</script>

<section class="panel records">
  <header>
    {#if overview}
      <h2>{copy("أحدث الحوادث","Recent incidents")}</h2>
      <Button variant="ghost" size="sm" onclick={showAll}>{copy("عرض الكل","View all")}<More size={16}/></Button>
    {:else}
      <div class="search-wrap">
        <Search size={16}/>
        <Input type="search" placeholder={copy("بحث في السجلات","Search records")} aria-label={copy("بحث","Search")} bind:value={search} oninput={()=>page=0}/>
      </div>
      {#if section==="incidents"}
        <Select.Root
          type="single"
          value={status || "all"}
          onValueChange={(v) => {
            status = v === "open" || v === "contained" ? v : "";
            page = 0;
          }}
        >
          <Select.Trigger class="w-48">
            <span>
              {status === "open"
                ? copy("مفتوحة أو قيد التحقيق", "Open or investigating")
                : status === "contained"
                  ? copy("تم الاحتواء", "Contained")
                  : copy("جميع الحالات", "All statuses")}
            </span>
          </Select.Trigger>
          <Select.Content>
            <Select.Item value="all">{copy("جميع الحالات", "All statuses")}</Select.Item>
            <Select.Item value="open">{copy("مفتوحة أو قيد التحقيق", "Open or investigating")}</Select.Item>
            <Select.Item value="contained">{copy("تم الاحتواء", "Contained")}</Select.Item>
          </Select.Content>
        </Select.Root>
      {/if}
      {#if section==="incidents"||section==="alerts"}
        <Select.Root
          type="single"
          value={level || "all"}
          onValueChange={(v) => {
            level = v && v !== "all" ? (v as ThreatSeverity) : "";
            page = 0;
          }}
        >
          <Select.Trigger class="w-44">
            <span>{level ? labels[level] : copy("كل مستويات الخطورة", "All severities")}</span>
          </Select.Trigger>
          <Select.Content>
            <Select.Item value="all">{copy("كل مستويات الخطورة", "All severities")}</Select.Item>
            {#each levels as key}
              <Select.Item value={key}>{labels[key]}</Select.Item>
            {/each}
          </Select.Content>
        </Select.Root>
      {/if}
    {/if}
  </header>
  <div class="scroll">
    <Table.Root>
      <Table.Header>
        <Table.Row>
          {#each headers as heading}
            <Table.Head>{heading}</Table.Head>
          {/each}
          <Table.Head aria-label={copy("التفاصيل","Details")} />
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {#each visible as row}
          <Table.Row>
            {#each row.cells as cell,i}
              <Table.Cell>
                {#if i===0}
                  <button class="open-record" onclick={()=>{selected=row;detailOpen=true}}>
                    <span class="record-icon"><Icon size={17}/></span><bdi>{cell}</bdi>
                  </button>
                {:else if i===1 && row.severity}
                  <Badge variant={row.severity === "critical" || row.severity === "high" ? "destructive" : "secondary"}>{cell}</Badge>
                {:else if i===3 && row.status}
                  <Badge variant={row.status === "contained" || row.status === "resolved" ? "default" : "secondary"}>{cell}</Badge>
                {:else}<bdi>{cell}</bdi>{/if}
              </Table.Cell>
            {/each}
            <Table.Cell><Next size={15}/></Table.Cell>
          </Table.Row>
        {:else}
          <Table.Row>
            <Table.Cell class="empty" colspan={6}>{copy("لا توجد سجلات مطابقة في هذه الفترة","No matching records in this period")}</Table.Cell>
          </Table.Row>
        {/each}
      </Table.Body>
    </Table.Root>
  </div>
  {#if !overview}
    <footer>
      <span>{filtered.length} {copy("سجل","records")}</span>
      <Button variant="ghost" size="icon-sm" aria-label={copy("السابق","Previous")} disabled={!current} onclick={()=>page=current-1}><Previous size={18}/></Button>
      <bdi>{current+1} / {last+1}</bdi>
      <Button variant="ghost" size="icon-sm" aria-label={copy("التالي","Next")} disabled={current>=last} onclick={()=>page=current+1}><Next size={18}/></Button>
    </footer>
  {/if}
</section>

<Dialog.Root bind:open={detailOpen} onOpenChange={(o) => { if (!o) selected = undefined; }}>
  <Dialog.Content class="max-w-lg">
    {#if selected}
      <Dialog.Header>
        <Dialog.Title>{selected.cells[0]}</Dialog.Title>
      </Dialog.Header>
      <div class="details">
        {#if assessment}
          <p>{copy("توصية وقت التقييم","Recommendation at evaluation")} · <strong>{recommendations[assessment.recommendation]}</strong></p>
          <small>{copy("التوصية وحدها لا تؤكد احتواء الحادثة.","A recommendation alone does not confirm containment.")}</small>
          <dl>
            <div><dt>{copy("معرّف الجهاز","Device ID")}</dt><dd><bdi>{assessment.device_id}</bdi></dd></div>
            <div><dt>{copy("الأدلة","Evidence")}</dt><dd>{assessment.evidence.map(id=>evidence[id]).join(ar?"، ":", ")}</dd></div>
            {#each assessment.sysmon_records ?? [] as record}
              <div>
                <dt>{copy("سجل Sysmon","Sysmon record")} · <bdi>#{record.record_id}</bdi></dt>
                <dd>{evidence[record.kind]} · {formatTime(record.observed_at,ar)}</dd>
              </div>
            {/each}
            <div><dt>{copy("المصادر","Sensors")}</dt><dd>{assessment.sensors.map(sensor=>sensor==="gateway"?copy("البوابة","Gateway"):copy("الجهاز","Endpoint")).join(" · ")}</dd></div>
            <div><dt>{copy("إصدار السياسة","Policy version")}</dt><dd>{assessment.policy_version}</dd></div>
            <div><dt>{copy("وقت التقييم","Evaluated")}</dt><dd>{formatTime(assessment.evaluated_at,ar)}</dd></div>
          </dl>
        {:else}
          <p>{selected.note}</p>
        {/if}
        <dl>
          <div><dt>{copy("المعرّف","ID")}</dt><dd><bdi>{selected.id}</bdi></dd></div>
          {#each headers.slice(1) as field,i}
            <div><dt>{field}</dt><dd><bdi>{selected.cells[i+1]}</bdi></dd></div>
          {/each}
        </dl>
        {#if incident}
          <IncidentWorkflow {incident} {ar} {accessKey} labels={statusText}
            refresh={()=>{detailOpen=false;refresh()}}
            updated={value=>{
              updated(value);
              if(selected) {
                selected.status=value.status;
                selected.cells[3]=statusText[value.status][ar?0:1];
              }
            }}/>
        {/if}
      </div>
    {/if}
  </Dialog.Content>
</Dialog.Root>

<style>
  header,footer,.open-record,dl div {display:flex;align-items:center;gap:8px}
  header {justify-content:space-between;flex-wrap:wrap;padding:16px 22px}
  .search-wrap {display:flex;align-items:center;gap:8px;flex:1;max-width:340px;color:var(--muted-foreground)}
  .scroll {overflow:auto;border-radius:0 0 var(--corner-xl) var(--corner-xl)}
  .open-record {font-weight:500;color:var(--foreground);gap:10px}
  .open-record bdi {max-width:32ch;overflow:hidden;text-overflow:ellipsis}
  .record-icon {padding:6px;border-radius:7px;background:var(--inset);color:var(--muted-foreground)}
  footer {padding:12px 20px;border-top:1px solid var(--border);font-size:13px}
  footer span {margin-inline-end:auto}
  .details {padding:0 22px 20px;overflow-wrap:anywhere}
  dl {margin:20px 0 8px}
  dl div {justify-content:space-between;border-top:1px solid var(--border);padding:10px 0}
  dt {flex-shrink:0}
  dd {min-width:0;text-align:end}
  dt,small {color:var(--muted-foreground)}
</style>
