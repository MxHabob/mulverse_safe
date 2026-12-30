<script lang="ts">
import { onMount } from "svelte";
import {
  Grid,
  Computer,
  GlobeAlt,
  ShieldCheck,
  Clock,
  Settings,
  Moon,
  Sun,
  Refresh,
  Calendar,
  ChevronDown,
  ArrowDownTray,
  Sidebar,
  BuildingOffice,
  XMark,
  InfoCircle,
  Logo,
} from "@safe/icons/svelte";
import type { ThreatSeverity } from "@safe/sdk";
import { apiUrl, canSendKey, configuredApi } from "#lib/api/client";
import {
  dailyCounts,
  loadSnapshot,
  startOfDay,
  type Snapshot,
  type Section,
} from "#lib/monitoring";
import { previewSnapshot } from "#lib/preview";
import Activity from "#lib/Activity.svelte";
import Metrics from "#lib/Metrics.svelte";
import AgentHealth from "#lib/AgentHealth.svelte";
import Records from "#lib/Records.svelte";
import "./console.css";

let ar = $state(true);
let mode = $state("system");
let systemDark = $state(false);
let dark = $derived(mode === "system" ? systemDark : mode === "dark");
const copy = (arabic: string, english: string) => (ar ? arabic : english);
let section = $state<Section>("overview");
let sidebarOpen = $state(false);
let compact = $state(false);
let settings: HTMLDialogElement;
let records = $state<Records>();
let period = $state(7);
let status = $state<"open" | "contained" | "">("");
let level = $state<ThreatSeverity | "">("");
let now = $state(new Date());
let demo = $state(!configuredApi);
let live = $state<Snapshot>();
let accessKey = $state("");
let draftKey = $state("");
let truncated = $state(false);
let loading = $state(false);
let failed = $state(false);
let request: AbortController | undefined;
const sample = $derived(demo ? previewSnapshot(now, ar) : undefined);
const snapshot = $derived(demo ? sample : live);
const screens = $derived([
  { id: "overview", name: copy("نظرة عامة", "Overview"), icon: Grid },
  {
    id: "incidents",
    name: copy("الحوادث الأمنية", "Incidents"),
    icon: ShieldCheck,
  },
  { id: "devices", name: copy("الأجهزة", "Devices"), icon: Computer },
  {
    id: "alerts",
    name: copy("تنبيهات الشبكة", "Network alerts"),
    icon: GlobeAlt,
  },
  {
    id: "sessions",
    name: copy("جلسات الالتقاط", "Packet captures"),
    icon: Clock,
  },
] as const);
const title = $derived(screens.find((s) => s.id === section)?.name);
const labels = $derived(
  ar
    ? { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة" }
    : { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
);
const dates = $derived(
  Array.from({ length: period * 2 }, (_, i) =>
    startOfDay(now, i - period * 2 + 1),
  ),
);
const start = $derived(dates[period].getTime());
const within = (value: string) =>
  Date.parse(value) >= start && Date.parse(value) <= now.getTime();
const recent = $derived.by(() => {
  if (!snapshot) return;
  return {
    incidents: snapshot.incidents
      .filter((row) => within(row.created_at))
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)),
    alerts: snapshot.alerts.filter((row) => within(row.detected_at)),
    devices: snapshot.devices.filter((row) => within(row.last_seen_at)),
    sessions: snapshot.sessions.filter((row) => within(row.started_at)),
  };
});
const series = $derived.by(() => {
  if (!snapshot) return;
  const incidents = snapshot.incidents;
  return [
    dailyCounts(
      dates,
      snapshot.devices.map((row) => row.last_seen_at),
    ),
    dailyCounts(
      dates,
      snapshot.alerts.map((row) => row.detected_at),
    ),
    dailyCounts(
      dates,
      incidents
        .filter(
          (row) => row.status === "open" || row.status === "investigating",
        )
        .map((row) => row.created_at),
    ),
    dailyCounts(
      dates,
      incidents
        .filter((row) => row.status === "contained")
        .map((row) => row.created_at),
    ),
  ];
});
const severity = $derived.by(() => {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const incident of recent?.incidents ?? []) counts[incident.severity]++;
  return counts;
});

function navigate(next: Section, filter: ThreatSeverity | "" = "") {
  section = next;
  status = "";
  level = filter;
  sidebarOpen = false;
  window.scrollTo(0, 0);
}

async function refresh() {
  request?.abort();
  failed = false;
  if (demo || !accessKey) {
    request = undefined;
    truncated = false;
    live = undefined;
    loading = false;
    now = new Date();
    return;
  }
  const controller = new AbortController();
  request = controller;
  loading = true;
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const data = await loadSnapshot(controller.signal, accessKey);
    if (request === controller && !demo) {
      live = data.snapshot;
      truncated = data.truncated;
      now = new Date();
    }
  } catch {
    if (request === controller && !demo) {
      failed = true;
      accessKey = "";
      truncated = false;
      live = undefined;
    }
  } finally {
    clearTimeout(timeout);
    if (request === controller) loading = false;
  }
}

function disconnect() {
  accessKey = "";
  draftKey = "";
  navigate("overview");
  void refresh();
}

function workspace(event: Event) {
  demo = (event.currentTarget as HTMLSelectElement).value === "demo";
  localStorage.setItem("safe.workspace", demo ? "demo" : "connected");
  disconnect();
}

onMount(() => {
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const sync = () => (systemDark = media.matches);
  sync();
  media.addEventListener("change", sync);
  mode = localStorage.getItem("safe.theme") ?? "system";
  ar = localStorage.getItem("safe.locale") !== "en";
  const saved = localStorage.getItem("safe.workspace");
  demo = saved ? saved === "demo" : !configuredApi;
  void refresh();
  return () => {
    media.removeEventListener("change", sync);
    request?.abort();
  };
});

$effect(() => {
  document.documentElement.lang = ar ? "ar" : "en";
  document.documentElement.dir = ar ? "rtl" : "ltr";
  document.documentElement.classList.toggle("dark", dark);
});

function theme(value: string) {
  mode = value;
  localStorage.setItem("safe.theme", mode);
}
function language() {
  ar = !ar;
  localStorage.setItem("safe.locale", ar ? "ar" : "en");
}
</script>

<svelte:head><title>{title} · Mulverse Safe</title></svelte:head>
<svelte:window onkeydown={event=>{if(event.key==="Escape") sidebarOpen=false}}/>
<div class={["console",{compact,sidebarOpen}]} dir={ar?"rtl":"ltr"}>
  {#if sidebarOpen}
    <button class="scrim" aria-label={copy("إغلاق القائمة","Close menu")} onclick={()=>sidebarOpen=false}></button>
  {/if}
  <aside>
    <div class="logo" dir="ltr">
      <span class="mark"><Logo size={32}/></span>
      <span class="wordmark">Mulverse <strong>Safe</strong></span>
    </div>
    <div class="sidebar-content">
      <label class="workspace">
        <BuildingOffice size={19}/>
        <select aria-label={copy("مصدر البيانات","Data source")} value={demo?"demo":"live"} onchange={workspace}>
          <option value="demo">{copy("مساحة تجريبية","Demo workspace")}</option>
          <option value="live">{copy("بيانات المؤسسة","Organization data")}</option>
        </select>
        <ChevronDown size={15}/>
      </label>
      <nav aria-label={copy("التنقّل الرئيسي","Main navigation")}>
        {#each screens as screen}
          {#if screen.id==="overview"||screen.id==="alerts"}
            <p>{screen.id==="overview"?copy("الرئيسية","Workspace"):copy("مراقبة الشبكة","Network monitoring")}</p>
          {/if}
          <button aria-label={screen.name} title={screen.name} aria-current={section===screen.id?"page":undefined} onclick={()=>navigate(screen.id)}>
            <screen.icon size={20}/><span>{screen.name}</span>
            {#if screen.id==="incidents" && recent && severity.critical}
              <b aria-label={severity.critical+" "+labels.critical}>{severity.critical}</b>
            {/if}
          </button>
        {/each}
      </nav>
      <div class="side-bottom">
        <button aria-label={copy("الإعدادات","Settings")} onclick={()=>{sidebarOpen=false;settings.showModal()}}>
          <Settings size={20}/><span>{copy("الإعدادات","Settings")}</span>
        </button>
      </div>
    </div>
  </aside>

  <div class="workspace-body">
    <div class="topbar">
      <button class="icon-action" aria-label={copy("القائمة الجانبية","Sidebar")} onclick={()=>{
        if(matchMedia("(max-width: 940px)").matches) sidebarOpen=!sidebarOpen;
        else compact=!compact;
      }}><Sidebar size={20}/></button>
      <span class="mobile-brand" dir="ltr"><Logo size={22}/> Safe</span>
      <span class="trail">{copy("مركز الحماية","Security center")}</span>
      <span class="divider">/</span><strong>{title}</strong>
      <div class="actions">
        {#if demo}<span class="demo-tag"><InfoCircle size={14}/>{copy("بيانات تجريبية","Demo data")}</span>{/if}
        <button class="icon-action" title={copy("تحديث البيانات","Refresh")} aria-label={copy("تحديث البيانات","Refresh")} disabled={loading||(!demo&&!accessKey)} onclick={refresh}><Refresh size={18}/></button>
        <button class="icon-action" aria-label={copy("تبديل المظهر","Switch theme")} onclick={()=>theme(dark?"light":"dark")}>
          {#if dark}<Sun size={19}/>{:else}<Moon size={19}/>{/if}
        </button>
        <button class="language" onclick={language}>{ar?"EN":"عربي"}</button>
      </div>
    </div>

    <div class="content">
      <div class="heading">
        <div>
          <h1>{title}</h1>
          <p aria-live="polite">
            {#if loading}{copy("جارٍ جلب البيانات…","Loading…")}
            {:else if failed}{copy("تعذّر الاتصال بالمنصة","Connection unavailable")}
            {:else if snapshot}{copy("آخر تحديث","Last updated")} · <bdi>{now.toLocaleTimeString(ar?"ar-EG-u-nu-latn":"en-GB",{hour:"2-digit",minute:"2-digit"})}</bdi>{/if}
          </p>
        </div>
        <div class="tools">
          <label class="select-box">
            <Calendar size={17}/>
            <select aria-label={copy("الفترة","Period")} bind:value={period}>
              {#each [7,14,30] as days}
                <option value={days}>{ar?"آخر "+days+(days===7?" أيام":" يومًا"):"Last "+days+" days"}</option>
              {/each}
            </select>
            <ChevronDown size={14}/>
          </label>
          {#if accessKey}
            <button class="language" onclick={disconnect}>{copy("قطع الاتصال","Disconnect")}</button>
          {/if}
          <button class="primary-btn" disabled={!recent||!records||loading||truncated} onclick={()=>records?.exportRows()}>
            <ArrowDownTray size={17}/>{section==="overview"?copy("تصدير الحوادث","Export incidents"):copy("تصدير التقرير","Export report")}
          </button>
        </div>
      </div>

      {#if truncated}
        <p role="status" class="limit">{copy("تعرض اللوحة أحدث 1000 سجل لكل فئة كحد أقصى. الأعداد جزئية والتصدير معطّل.","Only the latest 1,000 records per category are shown. Totals are partial and export is disabled.")}</p>
      {/if}
      {#if !demo && !accessKey}
        <form class="panel blank" onsubmit={event=>{
          event.preventDefault();
          if(!canSendKey()||!draftKey.trim())return;
          accessKey=draftKey.trim();
          draftKey="";
          void refresh();
        }}>
          <ShieldCheck size={42}/>
          <h2>{copy("الاتصال بالمؤسسة","Connect to organization")}</h2>
          <bdi>{apiUrl}</bdi>
          {#if canSendKey()}
            <p>{copy("استخدم مفتاح الوصول الخاص بدورك. يُحذف عند قطع الاتصال أو إعادة تحميل الصفحة.","Use the access key for your role. It is cleared on disconnect or page reload.")}</p>
            <input class="reader-key" type="password" dir="ltr" autocomplete="off" required minlength="32" maxlength="256" bind:value={draftKey}
              aria-label={copy("مفتاح الوصول","Access key")} placeholder={copy("مفتاح الوصول","Access key")}/>
            {#if failed}<p role="alert">{copy("تعذّر تحميل البيانات. تحقق من المفتاح وتوفّر الخادم.","Could not load data. Check your key and server availability.")}</p>{/if}
            <button class="primary-btn" disabled={draftKey.trim().length<32}>{copy("اتصال","Connect")}</button>
          {:else}
            <p role="alert">{copy("يلزم اتصال HTTPS آمن بخادم المؤسسة.","A secure HTTPS connection is required.")}</p>
          {/if}
        </form>
      {:else if snapshot && section!=="devices" && Object.values(snapshot).every(rows=>rows.length===0)}
        <div class="panel blank">
          <ShieldCheck size={42}/>
          <h2>{copy("لم تصل بيانات المراقبة بعد","No monitoring data received yet")}</h2>
          <p>{copy("لا يمكن تأكيد حالة الحماية حاليًا.","Protection status cannot be verified yet.")}</p>
          <button class="primary-btn" onclick={refresh} disabled={loading}>{copy("إعادة المحاولة","Retry")}</button>
        </div>
      {:else if recent && series}
        {#if section==="overview"}
          <Metrics {ar} values={series} open={(next,filter)=>{navigate(next);status=filter;}}/>
          <Activity {ar} dates={dates.slice(period)} alerts={series[1].slice(period)}
            incidents={dailyCounts(dates.slice(period),recent.incidents.map(row=>row.created_at))}
            {severity} {labels} filter={value=>navigate("incidents",value)}/>
        {/if}
        {#if section==="devices" && !demo && accessKey}
          {#key accessKey}
            <AgentHealth {accessKey} {ar} devices={snapshot?.devices ?? []} />
          {/key}
        {/if}
        {#key section+"-"+period+"-"+demo}
          <Records {accessKey} {refresh} updated={incident=>{
            if(live && !demo) live.incidents=live.incidents.map(item=>item.id===incident.id?incident:item);
          }} bind:this={records} bind:level bind:status {demo} data={recent} {ar} {labels} section={section==="overview"?"incidents":section}
            overview={section==="overview"} showAll={()=>navigate("incidents")}/>
        {/key}
      {/if}
    </div>
  </div>
  <dialog bind:this={settings} aria-label={copy("الإعدادات","Settings")}>
    <div class="preferences">
      <div><h2>{copy("الإعدادات","Settings")}</h2>
        <button class="icon-action" aria-label={copy("إغلاق","Close")} onclick={()=>settings.close()}><XMark size={20}/></button>
      </div>
      <label>{copy("المظهر","Appearance")}
        <select value={mode} onchange={e=>theme(e.currentTarget.value)}>
          <option value="system">{copy("حسب النظام","System")}</option>
          <option value="dark">{copy("داكن","Dark")}</option>
          <option value="light">{copy("فاتح","Light")}</option>
        </select>
      </label>
      <label>{copy("اللغة","Language")}
        <select value={ar?"ar":"en"} onchange={language}><option value="ar">العربية</option><option value="en">English</option></select>
      </label>
      <p>{demo?copy("تعرض المساحة التجريبية بيانات توضيحية محفوظة محليًا. اختر بيانات المؤسسة من القائمة الجانبية للاتصال بالخادم.","This workspace uses local sample data. Select Organization data in the sidebar to connect."):copy("مصدر البيانات هو خادم المؤسسة.","Using your organization server.")}</p>
    </div>
  </dialog>
</div>
