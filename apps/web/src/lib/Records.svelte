<script lang="ts">
import {
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Search,
  ShieldCheck,
  Computer,
  GlobeAlt,
  Document,
  XMark,
} from "@safe/icons/svelte";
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
  demo,
  accessKey,
  updated,
  refresh,
}: {
  accessKey: string;
  updated: (incident: SecurityIncident) => void;
  refresh: () => void;
  data: Snapshot;
  ar: boolean;
  section: keyof Snapshot;
  overview: boolean;
  labels: Record<ThreatSeverity, string>;
  level: ThreatSeverity | "";
  status: "open" | "contained" | "";
  showAll: () => void;
  demo: boolean;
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
const assessment = $derived(selected?.assessment);
const incident = $derived(
  section === "incidents" && selected
    ? data.incidents.find((item) => item.id === selected?.id)
    : undefined,
);
let dialog: HTMLDialogElement;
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
    demo,
  );
}
</script>

<section class="panel records">
  <header>
    {#if overview}
      <h2>{copy("أحدث الحوادث","Recent incidents")}</h2>
      <button class="more" onclick={showAll}>{copy("عرض الكل","View all")}<More size={16}/></button>
    {:else}
      <label class="search"><Search size={18}/><input type="search" placeholder={copy("بحث في السجلات","Search records")} aria-label={copy("بحث","Search")} bind:value={search} oninput={()=>page=0}/></label>
      {#if section==="incidents"}
        <label class="select-box">
          <select aria-label={headers[3]} bind:value={status} onchange={()=>page=0}>
            <option value="">{copy("جميع الحالات","All statuses")}</option>
            <option value="open">{copy("مفتوحة أو قيد التحقيق","Open or investigating")}</option>
            <option value="contained">{copy("تم الاحتواء","Contained")}</option>
          </select>
          <ChevronDown size={15}/>
        </label>
      {/if}
      {#if section==="incidents"||section==="alerts"}
        <label class="select-box">
          <select aria-label={headers[1]} bind:value={level} onchange={()=>page=0}>
            <option value="">{copy("كل مستويات الخطورة","All severities")}</option>
            {#each levels as key}<option value={key}>{labels[key]}</option>{/each}
          </select>
          <ChevronDown size={15}/>
        </label>
      {/if}
    {/if}
  </header>
  <div class="scroll">
    <table>
      <thead><tr>{#each headers as heading}<th>{heading}</th>{/each}<th aria-label={copy("التفاصيل","Details")}></th></tr></thead>
      <tbody>
        {#each visible as row}
          <tr>
            {#each row.cells as cell,i}
              <td>
                {#if i===0}
                  <button class="open-record" onclick={()=>{selected=row;dialog.showModal()}}>
                    <span class="record-icon"><Icon size={17}/></span><bdi>{cell}</bdi>
                  </button>
                {:else if i===1 && row.severity}
                  <span class={"severity "+row.severity}><i style:background={"var(--risk-"+row.severity+")"}></i>{cell}</span>
                {:else if i===3 && row.status}
                  <span class={"status "+row.status}>{cell}</span>
                {:else}<bdi>{cell}</bdi>{/if}
              </td>
            {/each}
            <td><Next size={15}/></td>
          </tr>
        {:else}
          <tr><td class="empty" colspan="6">{copy("لا توجد سجلات مطابقة في هذه الفترة","No matching records in this period")}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if !overview}
    <footer>
      <span>{filtered.length} {copy("سجل","records")}</span>
      <button aria-label={copy("السابق","Previous")} disabled={!current} onclick={()=>page=current-1}><Previous size={18}/></button>
      <bdi>{current+1} / {last+1}</bdi>
      <button aria-label={copy("التالي","Next")} disabled={current>=last} onclick={()=>page=current+1}><Next size={18}/></button>
    </footer>
  {/if}
</section>

<dialog bind:this={dialog} onclose={()=>selected=undefined} aria-label={copy("تفاصيل السجل","Record details")}>
  {#if selected}
    <header><h2>{selected.cells[0]}</h2><button class="icon-action" aria-label={copy("إغلاق","Close")} onclick={()=>dialog.close()}><XMark size={18}/></button></header>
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
      {#if demo}
        <small>{copy("بيانات تجريبية","Demo data")}</small>
      {:else if incident}
        <IncidentWorkflow {incident} {ar} {accessKey} labels={statusText}
          refresh={()=>{dialog.close();refresh()}}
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
</dialog>

<style>
  header,footer,.more,.open-record,.severity,.search,.status,dl div {display:flex;align-items:center;gap:8px}
  header {justify-content:space-between;flex-wrap:wrap;padding:16px 22px}
  .more {color:var(--brand-text);font-weight:600;font-size:13px}
  .search {border:1px solid var(--input);border-radius:var(--radius);padding:0 10px;color:var(--muted-foreground);flex:1;max-width:320px;height:38px}
  input {width:100%;min-width:0;color:var(--foreground)}
  .scroll {overflow:auto;border-radius:0 0 var(--corner-xl) var(--corner-xl)}
  table {width:100%;white-space:nowrap;font-size:13px;text-align:start}
  th,td {padding:10px 16px;text-align:start;border-top:1px solid var(--border)}
  th:first-child,td:first-child {padding-inline-start:22px}
  th {background:var(--surface);color:var(--muted-foreground);font-weight:500;font-size:12px}
  td {color:var(--muted-foreground);font-variant-numeric:tabular-nums}
  tbody tr {position:relative}
  tbody tr:has(.open-record):hover {background:var(--surface)}
  .open-record {font-weight:500;color:var(--foreground);gap:10px}
  .open-record::after {content:"";position:absolute;inset:0}
  .open-record bdi {max-width:32ch;overflow:hidden;text-overflow:ellipsis}
  .record-icon {padding:6px;border-radius:7px;background:var(--inset);color:var(--muted-foreground)}
  .severity,.status {width:fit-content;font-size:12px;font-weight:500}
  .severity i {height:7px;width:7px;border-radius:50%}
  .severity.critical {color:var(--error)}
  .severity.high,.severity.medium {color:var(--warning)}
  .status {border-radius:6px;background:var(--muted);padding:2px 9px}
  .contained,.resolved {color:var(--success);background:var(--success-light)}
  .investigating {color:var(--info);background:var(--info-light)}
  .open.status {color:var(--warning);background:var(--warning-light)}
  footer {padding:12px 20px;border-top:1px solid var(--border);font-size:13px}
  footer span {margin-inline-end:auto}
  footer button {padding:7px}
  .empty {text-align:center;padding:32px}
  .details {padding:0 22px 20px;overflow-wrap:anywhere}
  dl {margin:20px 0 8px}
  dl div {justify-content:space-between;border-top:1px solid var(--border);padding:10px 0}
  dt {flex-shrink:0}
  dd {min-width:0;text-align:end}
  dt,small {color:var(--muted-foreground)}
  @media(max-width:650px){
    header{padding:14px}
    table,tbody{display:block}
    thead {display:none}
    tbody tr {display:flex;flex-wrap:wrap;gap:6px 14px;border-top:1px solid var(--border);align-items:center;padding:14px}
    td,td:first-child{padding:0;border:0;font-size:12px;white-space:normal;overflow-wrap:anywhere}
    td:first-child{width:100%;font-size:14px}
    td:last-child {display:none}
    td.empty {display:block}
    .open-record {text-align:start}
    .open-record bdi{max-width:none}
  }
</style>
