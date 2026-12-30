<script lang="ts">
import { onMount } from "svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import * as Select from "@safe/ui/select";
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
  ArrowDownTray,
  Sidebar,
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
import Activity from "#lib/Activity.svelte";
import Metrics from "#lib/Metrics.svelte";
import AgentHealth from "#lib/AgentHealth.svelte";
import Records from "#lib/Records.svelte";
import SocTools from "#lib/SocTools.svelte";
import TitleBar from "#lib/TitleBar.svelte";
import { changeAppLocale, localeState } from "#lib/i18n.svelte";
import * as m from "#lib/paraglide/messages";

let ar = $derived(localeState.locale === "ar");
let mode = $state("system");
let systemDark = $state(false);
let dark = $derived(mode === "system" ? systemDark : mode === "dark");
const copy = (arabic: string, english: string) => (ar ? arabic : english);
let section = $state<Section>("overview");
let sidebarOpen = $state(false);
let compact = $state(false);
let settingsOpen = $state(false);
let records = $state<Records>();
let period = $state(7);
let status = $state<"open" | "contained" | "">("");
let level = $state<ThreatSeverity | "">("");
let now = $state(new Date());
let live = $state<Snapshot>();
let accessKey = $state("");
let draftKey = $state("");
let truncated = $state(false);
let loading = $state(false);
let failed = $state(false);
let request: AbortController | undefined;
const snapshot = $derived(live);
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
  if (!accessKey) {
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
    if (request === controller) {
      live = data.snapshot;
      truncated = data.truncated;
      now = new Date();
    }
  } catch {
    if (request === controller) {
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

onMount(() => {
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const sync = () => (systemDark = media.matches);
  sync();
  media.addEventListener("change", sync);
  mode = localStorage.getItem("safe.theme") ?? "system";
  void refresh();
  return () => {
    media.removeEventListener("change", sync);
    request?.abort();
  };
});

$effect(() => {
  document.documentElement.classList.toggle("dark", dark);
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
});

function theme(value: string) {
  mode = value;
  localStorage.setItem("safe.theme", mode);
}
function language() {
  void changeAppLocale(ar ? "en" : "ar");
}
</script>

<svelte:head><title>{title} · {m.safe_app_name()}</title></svelte:head>
<svelte:window onkeydown={event=>{if(event.key==="Escape") sidebarOpen=false}}/>
<div class="min-h-dvh bg-surface pt-10 text-sm leading-relaxed text-foreground tabular-nums">
  <TitleBar
    {ar}
    {dark}
    title={title ?? copy("مركز الحماية", "Security center")}
    connected={Boolean(accessKey)}
    {loading}
    onToggleSidebar={() => {
      if (matchMedia("(max-width: 940px)").matches) sidebarOpen = !sidebarOpen;
      else compact = !compact;
    }}
    onRefresh={refresh}
    onToggleTheme={() => theme(dark ? "light" : "dark")}
    onToggleLanguage={language}
  />
  {#if sidebarOpen}
    <button
      class="fixed inset-0 z-10 bg-overlay/40 lg:hidden"
      aria-label={copy("إغلاق القائمة","Close menu")}
      onclick={()=>sidebarOpen=false}
    ></button>
  {/if}
  <aside
    class={[
      "fixed bottom-0 start-0 top-10 z-20 flex flex-col border-e border-sidebar-border bg-sidebar transition-[width,transform] duration-150",
      compact ? "lg:w-[72px]" : "lg:w-60",
      sidebarOpen ? "flex w-[min(280px,85vw)]" : "hidden lg:flex",
    ]}
  >
    <div class="flex flex-1 flex-col gap-1 overflow-y-auto px-3 py-4">
      <nav aria-label={copy("التنقّل الرئيسي","Main navigation")} class="flex flex-col gap-0.5">
        {#each screens as screen}
          {#if screen.id==="overview"||screen.id==="alerts"}
            <p class={[
              "px-2.5 pb-1.5 pt-4 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground first:pt-1",
              compact && "lg:hidden",
            ]}>
              {screen.id==="overview"?copy("الرئيسية","Workspace"):copy("مراقبة الشبكة","Network monitoring")}
            </p>
          {/if}
          <button
            aria-label={screen.name}
            title={screen.name}
            aria-current={section===screen.id?"page":undefined}
            onclick={()=>navigate(screen.id)}
            class={[
              "flex w-full items-center gap-2.5 rounded-md border px-3 py-2 text-start text-[13.5px] font-medium transition-colors",
              compact && "lg:justify-center lg:px-2",
              section===screen.id
                ? "border-brand-accent/25 bg-sidebar-accent font-semibold text-sidebar-accent-foreground"
                : "border-transparent text-muted-foreground hover:bg-muted hover:text-foreground",
            ]}
          >
            <screen.icon size={19}/>
            <span class={compact ? "lg:hidden" : ""}>{screen.name}</span>
            {#if screen.id==="incidents" && recent && severity.critical}
              <b
                aria-label={severity.critical+" "+labels.critical}
                class={[
                  "ms-auto rounded bg-brand-tint px-1.5 py-0.5 text-[11px] font-semibold text-brand-text",
                  compact && "lg:hidden",
                ]}
              >{severity.critical}</b>
            {/if}
          </button>
        {/each}
      </nav>
      <div class="mt-auto border-t border-border pt-3">
        <Button
          variant="ghost"
          class={["w-full gap-2.5", compact ? "lg:justify-center" : "justify-start"]}
          aria-label={copy("الإعدادات","Settings")}
          onclick={()=>{sidebarOpen=false;settingsOpen=true}}
        >
          <Settings size={19}/>
          <span class={compact ? "lg:hidden" : ""}>{copy("الإعدادات","Settings")}</span>
        </Button>
      </div>
    </div>
  </aside>

  <div class={["transition-[margin] duration-150", compact ? "lg:ms-[72px]" : "lg:ms-60"]}>
    <div class="mx-auto flex max-w-[1630px] flex-col gap-4.5 p-4 sm:p-6 lg:px-8 lg:py-7">
      <div class="mb-1 flex flex-wrap items-center justify-between gap-3.5">
        <div>
          <h1 class="text-2xl font-bold leading-snug text-foreground">{title}</h1>
          <p aria-live="polite" class="mt-1 min-h-4.5 text-xs text-muted-foreground">
            {#if loading}{copy("جارٍ جلب البيانات…","Loading…")}
            {:else if failed}{copy("تعذّر الاتصال بالمنصة","Connection unavailable")}
            {:else if snapshot}{copy("آخر تحديث","Last updated")} · <bdi>{now.toLocaleTimeString(ar?"ar-EG-u-nu-latn":"en-GB",{hour:"2-digit",minute:"2-digit"})}</bdi>{/if}
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-2.5">
          <Select.Root
            type="single"
            value={String(period)}
            onValueChange={(v) => {
              if (v) period = Number(v);
            }}
          >
            <Select.Trigger class="gap-2">
              <Calendar size={16} />
              <span>{ar ? `آخر ${period}${period === 7 ? " أيام" : " يومًا"}` : `Last ${period} days`}</span>
            </Select.Trigger>
            <Select.Content>
              {#each [7, 14, 30] as days}
                <Select.Item value={String(days)}>
                  {ar ? `آخر ${days}${days === 7 ? " أيام" : " يومًا"}` : `Last ${days} days`}
                </Select.Item>
              {/each}
            </Select.Content>
          </Select.Root>
          {#if accessKey}
            <Button variant="outline" size="sm" onclick={disconnect}>{copy("قطع الاتصال","Disconnect")}</Button>
          {/if}
          <Button disabled={!recent||!records||loading||truncated} onclick={()=>records?.exportRows()}>
            <ArrowDownTray size={17}/>{section==="overview"?copy("تصدير الحوادث","Export incidents"):copy("تصدير التقرير","Export report")}
          </Button>
        </div>
      </div>

      {#if truncated}
        <p role="status" class="rounded-md border border-warning/30 bg-warning-light px-3.5 py-2 text-xs text-warning">{copy("تعرض اللوحة أحدث 1000 سجل لكل فئة كحد أقصى. الأعداد جزئية والتصدير معطّل.","Only the latest 1,000 records per category are shown. Totals are partial and export is disabled.")}</p>
      {/if}
      {#if !accessKey}
        <Card.Root>
          <Card.Content>
            <form class="grid justify-items-center gap-3 px-5 py-16 text-center" onsubmit={event=>{
              event.preventDefault();
              if(!canSendKey()||!draftKey.trim())return;
              accessKey=draftKey.trim();
              draftKey="";
              void refresh();
            }}>
              <ShieldCheck size={42}/>
              <h2 class="text-base font-semibold">{copy("الاتصال بالمؤسسة","Connect to organization")}</h2>
              <Badge variant="secondary"><bdi>{apiUrl}</bdi></Badge>
              {#if canSendKey()}
                <p class="max-w-md text-sm text-muted-foreground">{copy("استخدم مفتاح الوصول الخاص بدورك. يُحذف عند قطع الاتصال أو إعادة تحميل الصفحة.","Use the access key for your role. It is cleared on disconnect or page reload.")}</p>
                <div class="w-full max-w-[360px]">
                  <Input type="password" dir="ltr" autocomplete="off" required minlength={32} maxlength={256} bind:value={draftKey}
                    aria-label={copy("مفتاح الوصول","Access key")} placeholder={copy("مفتاح الوصول","Access key")}/>
                </div>
                {#if failed}<p role="alert" class="text-xs text-destructive">{copy("تعذّر تحميل البيانات. تحقق من المفتاح وتوفّر الخادم.","Could not load data. Check your key and server availability.")}</p>{/if}
                <Button type="submit" disabled={draftKey.trim().length<32}>{copy("اتصال","Connect")}</Button>
              {:else}
                <p role="alert" class="text-xs text-destructive">{copy("يلزم اتصال HTTPS آمن بخادم المؤسسة.","A secure HTTPS connection is required.")}</p>
              {/if}
            </form>
          </Card.Content>
        </Card.Root>
        {#if section==="devices"}
          <SocTools {accessKey} {ar} mode="rules" />
        {/if}
      {:else if snapshot && section!=="devices" && Object.values(snapshot).every(rows=>Array.isArray(rows) && rows.length===0)}
        <Card.Root>
          <Card.Content class="grid justify-items-center gap-3 px-5 py-16 text-center">
            <ShieldCheck size={42}/>
            <h2 class="text-base font-semibold">{copy("لم تصل بيانات المراقبة بعد","No monitoring data received yet")}</h2>
            <p class="text-sm text-muted-foreground">{copy("لا يمكن تأكيد حالة الحماية حاليًا.","Protection status cannot be verified yet.")}</p>
            <Button onclick={refresh} disabled={loading}>{copy("إعادة المحاولة","Retry")}</Button>
          </Card.Content>
        </Card.Root>
      {:else if recent && series}
        {#if section==="overview"}
          <Metrics {ar} values={series} posture={snapshot?.posture} open={(next,filter)=>{navigate(next);status=filter;}}/>
          <Activity {ar} dates={dates.slice(period)} alerts={series[1].slice(period)}
            incidents={dailyCounts(dates.slice(period),recent.incidents.map(row=>row.created_at))}
            {severity} {labels} filter={value=>navigate("incidents",value)}/>
        {/if}
        {#if section==="devices"}
          {#key accessKey}
            <AgentHealth {accessKey} {ar} devices={snapshot?.devices ?? []} />
          {/key}
          <SocTools {accessKey} {ar} mode="rules" />
        {/if}
        {#if section==="sessions"}
          <SocTools
            {accessKey}
            {ar}
            mode="pcap"
            onPcapAnalyzed={(res) => {
              if (live) {
                live = {
                  ...live,
                  sessions: [res.session, ...live.sessions],
                  alerts: [...res.alerts, ...live.alerts],
                  incidents: [...res.incidents, ...live.incidents],
                };
              }
            }}
          />
        {/if}
        {#key section+"-"+period}
          <Records {accessKey} {refresh} updated={incident=>{
            if(live) live.incidents=live.incidents.map(item=>item.id===incident.id?incident:item);
          }} bind:this={records} bind:level bind:status data={recent} {ar} {labels} section={section==="overview"?"incidents":section}
            overview={section==="overview"} showAll={()=>navigate("incidents")}/>
        {/key}
      {/if}
    </div>
  </div>
  <Dialog.Root bind:open={settingsOpen}>
    <Dialog.Content>
      <Dialog.Header>
        <Dialog.Title>{copy("الإعدادات","Settings")}</Dialog.Title>
      </Dialog.Header>
      <div class="grid gap-5 py-2">
        <div class="flex items-center justify-between gap-4">
          <span class="text-sm font-medium">{copy("المظهر","Appearance")}</span>
          <Select.Root type="single" value={mode} onValueChange={(v) => { if (v) theme(v); }}>
            <Select.Trigger class="w-40">
              <span>{mode === "system" ? copy("حسب النظام","System") : mode === "dark" ? copy("داكن","Dark") : copy("فاتح","Light")}</span>
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="system">{copy("حسب النظام","System")}</Select.Item>
              <Select.Item value="dark">{copy("داكن","Dark")}</Select.Item>
              <Select.Item value="light">{copy("فاتح","Light")}</Select.Item>
            </Select.Content>
          </Select.Root>
        </div>
        <div class="flex items-center justify-between gap-4">
          <span class="text-sm font-medium">{copy("اللغة","Language")}</span>
          <Select.Root type="single" value={ar ? "ar" : "en"} onValueChange={(v) => { if ((v === "ar") !== ar) language(); }}>
            <Select.Trigger class="w-40">
              <span>{ar ? "العربية" : "English"}</span>
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="ar">العربية</Select.Item>
              <Select.Item value="en">English</Select.Item>
            </Select.Content>
          </Select.Root>
        </div>
        <p class="text-xs text-muted-foreground">{copy("مصدر البيانات هو خادم المؤسسة.","Using your organization server.")}</p>
      </div>
    </Dialog.Content>
  </Dialog.Root>
</div>
