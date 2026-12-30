<script lang="ts">
import { onMount } from "svelte";
import { Button } from "@safe/ui/button";
import * as Resizable from "@safe/ui/resizable";
import * as Select from "@safe/ui/select";
import {
  Grid,
  Computer,
  GlobeAlt,
  ShieldCheck,
  Clock,
  Calendar,
  ArrowDownTray,
  Settings,
} from "@safe/icons/svelte";
import type { ThreatSeverity } from "@safe/sdk";
import { subscribeSocStream } from "#lib/api/client";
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
import PoliciesSandbox from "#lib/policies-sandbox.svelte";
import SettingsView from "#lib/settings-view.svelte";
import ActivationDialog from "#lib/activation-dialog.svelte";
import DashboardGreeting from "#lib/shared/dashboard-greeting.svelte";
import StatusBar from "#lib/status-bar.svelte";
import { changeAppLocale, localeState, l } from "#lib/i18n.svelte";
import * as m from "#lib/paraglide/messages";

let ar = $derived(localeState.locale === "ar");
let mode = $state("system");
let systemDark = $state(false);
let dark = $derived(mode === "system" ? systemDark : mode === "dark");
let section = $state<Section>("overview");
let sidebarOpen = $state(false);
let compact = $state(false);
let records = $state<Records>();
let period = $state(7);
let status = $state<"open" | "contained" | "">("");
let level = $state<ThreatSeverity | "">("");
let now = $state(new Date());
let live = $state<Snapshot>();
let accessKey = $state("");
let userName = $state("");
let activationOpen = $state(false);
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
let contentEl = $state<HTMLDivElement>();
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
  { id: "overview", name: l("safe_console_overview"), icon: Grid },
  {
    id: "incidents",
    name: l("safe_console_security_incidents"),
    icon: ShieldCheck,
  },
  { id: "devices", name: l("safe_console_devices"), icon: Computer },
  {
    id: "alerts",
    name: l("safe_console_network_alerts"),
    icon: GlobeAlt,
  },
  {
    id: "sessions",
    name: l("safe_console_pcap_analysis"),
    icon: Clock,
  },
  {
    id: "policies",
    name: l("safe_console_policies_sandbox"),
    icon: ShieldCheck,
  },
  {
    id: "compliance",
    name: l("safe_console_compliance_publishers"),
    icon: Computer,
  },
] as const);
const title = $derived(
  section === "settings"
    ? l("safe_console_settings")
    : screens.find((s) => s.id === section)?.name,
);
const periodLabels: Record<number, () => string> = {
  7: () => l("safe_console_last_7_days"),
  14: () => l("safe_console_last_14_days"),
  30: () => l("safe_console_last_30_days"),
};
const labels = $derived({
  critical: l("safe_console_critical"),
  high: l("safe_console_high"),
  medium: l("safe_console_medium"),
  low: l("safe_console_low"),
});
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
  contentEl?.scrollTo({ top: 0 });
}

async function refresh() {
  request?.abort();
  failed = false;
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
      truncated = false;
    }
  } finally {
    clearTimeout(timeout);
    if (request === controller) loading = false;
  }
}

function disconnect() {
  accessKey = "";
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
<div class="flex h-dvh flex-col overflow-hidden bg-background pb-7 pt-10 text-sm leading-relaxed text-foreground tabular-nums">
  <TitleBar
    {ar}
    {dark}
    title={title ?? l("safe_console_security_center")}
    connected={Boolean(accessKey)}
    {loading}
    onToggleSidebar={() => {
      if (matchMedia("(max-width: 940px)").matches) sidebarOpen = !sidebarOpen;
      else compact = !compact;
    }}
    onRefresh={refresh}
    onToggleTheme={() => theme(dark ? "light" : "dark")}
    onToggleLanguage={language}
    onOpenActivation={() => (activationOpen = true)}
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
        onOpenSettings={() => navigate("settings")}
        onCloseMobile={() => (sidebarOpen = false)}
      />
    </Resizable.Pane>
    <Resizable.Handle withHandle class="hidden lg:flex" />

    <Resizable.Pane defaultSize={82} minSize={40} class="min-h-0 min-w-0">
      {#if sidebarOpen}
        <AppSidebar
          compact={false}
          {sidebarOpen}
          {section}
          {screens}
          criticalCount={recent ? severity.critical : 0}
          criticalLabel={labels.critical}
          onNavigate={(id) => navigate(id)}
          onOpenSettings={() => navigate("settings")}
          onCloseMobile={() => (sidebarOpen = false)}
        />
      {/if}

      <Resizable.PaneGroup direction="vertical" class="h-full w-full min-h-0">
        <Resizable.Pane defaultSize={100} minSize={25}>
          <div bind:this={contentEl} class="h-full w-full overflow-y-auto overscroll-contain">
            <div class="mx-auto flex max-w-[1680px] flex-col gap-3 p-3 sm:p-4 lg:px-5 lg:py-4">
      {#if section === "overview"}
        <header class="flex min-h-10 flex-wrap items-center justify-between gap-3">
          <DashboardGreeting name={userName} />
          <div class="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="icon-sm"
              aria-label={l("safe_console_settings")}
              title={l("safe_console_settings")}
              onclick={() => navigate("settings")}
            >
              <Settings size={14} />
            </Button>
            <Select.Root
              type="single"
              value={String(period)}
              onValueChange={(v) => {
                if (v) period = Number(v);
              }}
            >
              <Select.Trigger class="h-8 gap-2 text-xs">
                <Calendar size={14} />
                <span>{periodLabels[period]?.() ?? l("safe_console_last_7_days")}</span>
              </Select.Trigger>
              <Select.Content>
                {#each [7, 14, 30] as days}
                  <Select.Item value={String(days)}>
                    {periodLabels[days]?.()}
                  </Select.Item>
                {/each}
              </Select.Content>
            </Select.Root>
            <Button size="sm" variant="outline" disabled={!recent||!records||loading||truncated} onclick={()=>records?.exportRows()}>
              <ArrowDownTray size={14}/>{l("safe_console_export_incidents")}
            </Button>
          </div>
        </header>
      {:else if section === "incidents" || section === "devices" || section === "alerts" || section === "sessions"}
        <div class="flex flex-wrap items-center justify-end gap-2">
          <Select.Root
            type="single"
            value={String(period)}
            onValueChange={(v) => {
              if (v) period = Number(v);
            }}
          >
            <Select.Trigger class="h-8 gap-2 text-xs">
              <Calendar size={14} />
              <span>{periodLabels[period]?.() ?? l("safe_console_last_7_days")}</span>
            </Select.Trigger>
            <Select.Content>
              {#each [7, 14, 30] as days}
                <Select.Item value={String(days)}>
                  {periodLabels[days]?.()}
                </Select.Item>
              {/each}
            </Select.Content>
          </Select.Root>
          <Button size="sm" variant="outline" disabled={!recent||!records||loading||truncated} onclick={()=>records?.exportRows()}>
            <ArrowDownTray size={14}/>{l("safe_console_export_report")}
          </Button>
        </div>
      {/if}

      {#if truncated}
        <p role="status" class="rounded-md border border-warning/30 bg-warning-light px-3.5 py-2 text-xs text-warning">{l("safe_console_only_the_latest_1_000_records_per_catego")}</p>
      {/if}
      {#if section === "settings"}
        <SettingsView
          {mode}
          {accessKey}
          onThemeChange={theme}
          onLanguageChange={(next) => {
            if (next !== localeState.locale) void changeAppLocale(next);
          }}
          onOpenActivation={() => (activationOpen = true)}
          onSignOut={disconnect}
        />
      {:else if section === "policies"}
        <PoliciesSandbox {accessKey} />
        <SocTools {accessKey} {ar} mode="rules" />
      {:else if section === "compliance"}
        <ComplianceAudit {accessKey} />
      {:else if recent && series}
        {#if section==="overview"}
          <Metrics values={series} posture={snapshot?.posture} open={(next,filter)=>{navigate(next);status=filter;}}/>
          <Activity dates={dates.slice(period)} alerts={series[1].slice(period)}
            incidents={dailyCounts(dates.slice(period),recent.incidents.map(row=>row.created_at))}
            {severity} {labels} filter={value=>navigate("incidents",value)}/>
        {/if}
        {#if section==="devices"}
          {#key accessKey}
            <AgentHealth {accessKey} {ar} devices={snapshot?.devices ?? []} />
          {/key}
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
        {#if section === "overview" || section === "devices" || section === "incidents" || section === "alerts" || section === "sessions"}
          {#key section+"-"+period}
            <Records {accessKey} {refresh} updated={incident=>{
              if(live) live.incidents=live.incidents.map(item=>item.id===incident.id?incident:item);
            }} bind:this={records} bind:level bind:status data={recent} {ar} {labels} section={section==="overview"?"incidents":section}
              overview={section==="overview"} showAll={()=>navigate("incidents")}/>
          {/key}
        {/if}
      {/if}
            </div>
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
  <ActivationDialog
    bind:open={activationOpen}
    {accessKey}
    onSignedIn={(token, name) => {
      accessKey = token;
      if (name) userName = name;
      void refresh();
    }}
    onSignOut={disconnect}
  />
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
