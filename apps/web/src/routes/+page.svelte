<script lang="ts">
import { onMount } from "svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import * as Resizable from "@safe/ui/resizable";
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
import {
  apiUrl,
  canSendKey,
  configuredApi,
  subscribeSocStream,
} from "#lib/api/client";
import {
  dailyCounts,
  loadSnapshot,
  startOfDay,
  type Snapshot,
  type Section,
} from "#lib/monitoring";
import Activity from "#lib/activity-chart.svelte";
import Metrics from "#lib/metrics-grid.svelte";
import AgentHealth from "#lib/agent-health.svelte";
import Records from "#lib/records-table.svelte";
import SocTools from "#lib/soc-tools.svelte";
import TitleBar from "#lib/title-bar.svelte";
import AppSidebar from "#lib/app-sidebar.svelte";
import BottomPanel from "#lib/bottom-panel.svelte";
import ComplianceAudit from "#lib/compliance-audit.svelte";
import PackageManager from "#lib/package-manager.svelte";
import PoliciesSandbox from "#lib/policies-sandbox.svelte";
import StatusBar from "#lib/status-bar.svelte";
import { changeAppLocale, localeState, L } from "#lib/i18n.svelte";
import * as m from "#lib/paraglide/messages";

let ar = $derived(localeState.locale === "ar");
let mode = $state("system");
let systemDark = $state(false);
let dark = $derived(mode === "system" ? systemDark : mode === "dark");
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
let bottomPanelOpen = $state(false);
let bottomPanelTab = $state<"problems" | "output" | "terminal" | "ports">(
  "terminal",
);
let sidebarPane = $state<Resizable.Pane>();
let bottomPane = $state<Resizable.Pane>();
let sidebarPct = $state(18);
let bottomPct = $state(0);
let shellEl = $state<HTMLDivElement>();
let socLogs = $state<string[]>([]);

function startCornerResize(e: PointerEvent) {
  e.preventDefault();
  if (!shellEl || !sidebarPane || !bottomPane) return;
  const rect = shellEl.getBoundingClientRect();
  const startX = e.clientX;
  const startY = e.clientY;
  const initSidebar = sidebarPane.getSize();
  const initBottom = bottomPane.getSize();
  const isRtl = getComputedStyle(shellEl).direction === "rtl";

  const onMove = (ev: PointerEvent) => {
    const dx = ev.clientX - startX;
    const dy = ev.clientY - startY;
    const dSidebar = ((isRtl ? -dx : dx) / rect.width) * 100;
    const dBottom = (-dy / rect.height) * 100;

    const nextSidebar = Math.min(32, Math.max(4, initSidebar + dSidebar));
    const nextBottom = Math.min(75, Math.max(0, initBottom + dBottom));
    sidebarPane?.resize(nextSidebar < 10 ? 4 : Math.max(12, nextSidebar));
    bottomPane?.resize(nextBottom < 8 ? 0 : Math.max(15, nextBottom));
  };

  const onUp = () => {
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", onUp);
  };
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
}

function toggleBottomPanel(tab?: "problems" | "output" | "terminal" | "ports") {
  if (tab && (!bottomPanelOpen || bottomPanelTab !== tab)) {
    bottomPanelTab = tab;
    bottomPanelOpen = true;
    bottomPane?.expand();
  } else if (bottomPanelOpen) {
    bottomPanelOpen = false;
    bottomPane?.collapse();
  } else {
    bottomPanelOpen = true;
    bottomPane?.expand();
  }
}

$effect(() => {
  if (!bottomPanelOpen) {
    bottomPane?.collapse();
  }
});
let request: AbortController | undefined;
const snapshot = $derived(live);
const screens = $derived([
  { id: "overview", name: L("safe_console_overview"), icon: Grid },
  {
    id: "incidents",
    name: L("safe_console_security_incidents"),
    icon: ShieldCheck,
  },
  { id: "devices", name: L("safe_console_devices"), icon: Computer },
  {
    id: "alerts",
    name: L("safe_console_network_alerts"),
    icon: GlobeAlt,
  },
  {
    id: "sessions",
    name: L("safe_console_pcap_analysis"),
    icon: Clock,
  },
  {
    id: "policies",
    name: L("safe_console_policies_sandbox"),
    icon: ShieldCheck,
  },
  {
    id: "compliance",
    name: L("safe_console_compliance_publishers"),
    icon: Computer,
  },
  {
    id: "packages",
    name: L("safe_console_packages_updates"),
    icon: Settings,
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
  if (!accessKey) return;
  let lastAlerts = -1;
  let lastIncidents = -1;
  return subscribeSocStream(accessKey, (payload) => {
    if (
      lastAlerts !== -1 &&
      (payload.alerts_count !== lastAlerts ||
        payload.incidents_count !== lastIncidents)
    ) {
      void refresh();
    }
    lastAlerts = payload.alerts_count;
    lastIncidents = payload.incidents_count;
  });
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
<svelte:window onkeydown={event=>{
  if(event.key==="Escape") sidebarOpen=false;
  if((event.ctrlKey || event.metaKey) && event.key === "`") {
    event.preventDefault();
    toggleBottomPanel("terminal");
  }
}}/>
<div class="flex h-dvh flex-col overflow-hidden bg-surface pb-7 pt-10 text-sm leading-relaxed text-foreground tabular-nums">
  <TitleBar
    {ar}
    {dark}
    title={title ?? L("safe_console_security_center")}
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

  <div bind:this={shellEl} class="relative min-h-0 flex-1">
    <Resizable.PaneGroup direction="horizontal" class="h-full w-full">
      <Resizable.Pane
        bind:this={sidebarPane}
        defaultSize={18}
        minSize={12}
        maxSize={32}
        collapsible
        collapsedSize={4}
        class="hidden lg:block"
        onResize={(s) => (sidebarPct = s)}
        onCollapse={() => {
          compact = true;
          sidebarPct = 4;
        }}
        onExpand={() => (compact = false)}
      >
      <AppSidebar
        {compact}
        {sidebarOpen}
        {section}
        {screens}
        criticalCount={recent ? severity.critical : 0}
        criticalLabel={labels.critical}
        onNavigate={(id) => navigate(id)}
        onOpenSettings={() => {
          sidebarOpen = false;
          settingsOpen = true;
        }}
        onCloseMobile={() => (sidebarOpen = false)}
      />
    </Resizable.Pane>
    <Resizable.Handle withHandle class="hidden lg:flex" />

    <Resizable.Pane defaultSize={82} minSize={40}>
      {#if sidebarOpen}
        <AppSidebar
          compact={false}
          {sidebarOpen}
          {section}
          {screens}
          criticalCount={recent ? severity.critical : 0}
          criticalLabel={labels.critical}
          onNavigate={(id) => navigate(id)}
          onOpenSettings={() => {
            sidebarOpen = false;
            settingsOpen = true;
          }}
          onCloseMobile={() => (sidebarOpen = false)}
        />
      {/if}

      <Resizable.PaneGroup direction="vertical" class="h-full w-full">
        <Resizable.Pane defaultSize={100} minSize={25} class="overflow-y-auto">
          <div class="mx-auto flex max-w-[1680px] flex-col gap-3 p-3 sm:p-4 lg:px-5 lg:py-4">
      <div class="flex flex-wrap items-center justify-between gap-2.5">
        <div>
          <h1 class="text-2xl font-bold leading-snug text-foreground">{title}</h1>
          <p aria-live="polite" class="mt-1 min-h-4.5 text-xs text-muted-foreground">
            {#if loading}{L("safe_console_loading")}
            {:else if failed}{L("safe_console_connection_unavailable")}
            {:else if snapshot}{L("safe_console_last_updated")} · <bdi>{now.toLocaleTimeString(ar?"ar-EG-u-nu-latn":"en-GB",{hour:"2-digit",minute:"2-digit"})}</bdi>{/if}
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
            <Button variant="outline" size="sm" onclick={disconnect}>{L("safe_console_disconnect")}</Button>
          {/if}
          <Button disabled={!recent||!records||loading||truncated} onclick={()=>records?.exportRows()}>
            <ArrowDownTray size={17}/>{section==="overview"?L("safe_console_export_incidents"):L("safe_console_export_report")}
          </Button>
        </div>
      </div>

      {#if truncated}
        <p role="status" class="rounded-md border border-warning/30 bg-warning-light px-3.5 py-2 text-xs text-warning">{L("safe_console_only_the_latest_1_000_records_per_catego")}</p>
      {/if}
      {#if section === "packages"}
        <PackageManager
          {accessKey}
          onSelectProject={(_url) => {
            disconnect();
          }}
        />
      {:else if !accessKey}
        <Card.Root>
          <Card.Content>
            <form class="grid justify-items-center gap-3 px-4 py-10 text-center" onsubmit={event=>{
              event.preventDefault();
              if(!canSendKey()||!draftKey.trim())return;
              accessKey=draftKey.trim();
              draftKey="";
              void refresh();
            }}>
              <ShieldCheck size={42}/>
              <h2 class="text-base font-semibold">{L("safe_console_connect_to_organization")}</h2>
              <Badge variant="secondary"><bdi>{apiUrl}</bdi></Badge>
              {#if canSendKey()}
                <p class="max-w-md text-sm text-muted-foreground">{L("safe_console_use_the_access_key_for_your_role_it_is_c")}</p>
                <div class="w-full max-w-[360px]">
                  <Input type="password" dir="ltr" autocomplete="off" required minlength={32} maxlength={256} bind:value={draftKey}
                    aria-label={L("safe_console_access_key")} placeholder={L("safe_console_access_key")}/>
                </div>
                {#if failed}<p role="alert" class="text-xs text-destructive">{L("safe_console_could_not_load_data_check_your_key_and_s")}</p>{/if}
                <Button type="submit" disabled={draftKey.trim().length<32}>{L("safe_console_connect")}</Button>
              {:else}
                <p role="alert" class="text-xs text-destructive">{L("safe_console_a_secure_https_connection_is_required")}</p>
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
            <h2 class="text-base font-semibold">{L("safe_console_no_monitoring_data_received_yet")}</h2>
            <p class="text-sm text-muted-foreground">{L("safe_console_protection_status_cannot_be_verified_yet")}</p>
            <Button onclick={refresh} disabled={loading}>{L("safe_console_retry")}</Button>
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
        {#if section === "policies"}
          <PoliciesSandbox {accessKey} />
          <SocTools {accessKey} {ar} mode="rules" />
        {:else if section === "compliance"}
          <ComplianceAudit {accessKey} />
        {:else if section === "overview" || section === "devices" || section === "incidents" || section === "alerts" || section === "sessions"}
          {#key section+"-"+period}
            <Records {accessKey} {refresh} updated={incident=>{
              if(live) live.incidents=live.incidents.map(item=>item.id===incident.id?incident:item);
            }} bind:this={records} bind:level bind:status data={recent} {ar} {labels} section={section==="overview"?"incidents":section}
              overview={section==="overview"} showAll={()=>navigate("incidents")}/>
          {/key}
        {/if}
      {/if}
          </div>
        </Resizable.Pane>

        <Resizable.Handle withHandle={bottomPanelOpen} />
        <Resizable.Pane
          bind:this={bottomPane}
          defaultSize={0}
          minSize={15}
          maxSize={75}
          collapsible
          collapsedSize={0}
          onResize={(s) => (bottomPct = s)}
          onCollapse={() => {
            bottomPanelOpen = false;
            bottomPct = 0;
          }}
          onExpand={() => (bottomPanelOpen = true)}
        >
          <BottomPanel
            bind:open={bottomPanelOpen}
            bind:activeTab={bottomPanelTab}
            problems={(recent?.incidents ?? []).slice(0, 20).map((i) => ({
              title: i.title,
              severity: i.severity,
              source: i.source,
            }))}
            logs={socLogs}
          />
        </Resizable.Pane>
      </Resizable.PaneGroup>
    </Resizable.Pane>
  </Resizable.PaneGroup>

    <!-- 2D Corner Resizer between Sidebar and Bottom Panel -->
    <div
      role="separator"
      aria-label="Resize sidebar and panel"
      onpointerdown={startCornerResize}
      style:inset-inline-start={`${sidebarPct}%`}
      style:bottom={`${bottomPct}%`}
      class="group absolute z-30 hidden size-3.5 -translate-y-1/2 items-center justify-center ltr:-translate-x-1/2 ltr:cursor-nwse-resize rtl:translate-x-1/2 rtl:cursor-nesw-resize lg:flex"
    >
      <span class="size-2 rounded-full bg-transparent transition-colors group-hover:bg-brand-accent"></span>
    </div>
  </div>
  <Dialog.Root bind:open={settingsOpen}>
    <Dialog.Content>
      <Dialog.Header>
        <Dialog.Title>{L("safe_console_settings")}</Dialog.Title>
      </Dialog.Header>
      <div class="grid gap-5 py-2">
        <div class="flex items-center justify-between gap-4">
          <span class="text-sm font-medium">{L("safe_console_appearance")}</span>
          <Select.Root type="single" value={mode} onValueChange={(v) => { if (v) theme(v); }}>
            <Select.Trigger class="w-40">
              <span>{mode === "system" ? L("safe_console_system") : mode === "dark" ? L("safe_console_dark") : L("safe_console_light")}</span>
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="system">{L("safe_console_system")}</Select.Item>
              <Select.Item value="dark">{L("safe_console_dark")}</Select.Item>
              <Select.Item value="light">{L("safe_console_light")}</Select.Item>
            </Select.Content>
          </Select.Root>
        </div>
        <div class="flex items-center justify-between gap-4">
          <span class="text-sm font-medium">{L("safe_console_language")}</span>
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
        <p class="text-xs text-muted-foreground">{L("safe_console_using_your_organization_server")}</p>
      </div>
    </Dialog.Content>
  </Dialog.Root>
  <StatusBar
    {ar}
    {dark}
    connected={Boolean(accessKey)}
    {loading}
    alertsCount={recent?.alerts.length ?? 0}
    incidentsCount={recent?.incidents.length ?? 0}
    lastUpdated={now}
    panelOpen={bottomPanelOpen}
    onTogglePanel={(tab) => toggleBottomPanel(tab)}
  />
</div>
