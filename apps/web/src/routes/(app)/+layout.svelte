<script lang="ts">
import { goto } from "$app/navigation";
import { page } from "$app/state";
import {
  acknowledgePostUpdateChangelog,
  fetchAppReleaseInfo,
  shouldShowPostUpdateChangelog,
} from "#lib/core/app-release";
import { onMount } from "svelte";
import * as Resizable from "@safe/ui/resizable";
import {
  Grid,
  Computer,
  GlobeAlt,
  ShieldCheck,
  Clock,
} from "@safe/icons/svelte";
import AppSidebar from "#lib/app-sidebar.svelte";
import BottomPanel from "#lib/bottom-panel.svelte";
import {
  getAppContext,
  SECTION_CAPABILITIES,
} from "#lib/core/app-context.svelte";
import { l, localeState } from "#lib/i18n.svelte";
import LicenseGate from "#lib/license-gate.svelte";
import {
  getSectionFromPath,
  getSectionPath,
  type Section,
} from "#lib/monitoring";
import * as m from "#lib/paraglide/messages";
import StatusBar from "#lib/status-bar.svelte";

let { children } = $props();

const app = getAppContext();
let ar = $derived(localeState.locale === "ar");
let section = $derived(getSectionFromPath(page.url.pathname));
let requiredCapability = $derived(SECTION_CAPABILITIES[section] ?? null);

let sidebarOpen = $state(false);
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

const screens = $derived(
  app.teamMode === "blue"
    ? ([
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
          id: "attack-map",
          name: ar ? "خريطة الهجمات الحية" : "Live Attack Map",
          icon: GlobeAlt,
        },
        {
          id: "sessions",
          name: l("safe_console_pcap_analysis"),
          icon: Clock,
        },
        {
          id: "compliance",
          name: l("safe_console_compliance_publishers"),
          icon: Computer,
        },
        {
          id: "policies",
          name: l("safe_console_policies_sandbox"),
          icon: ShieldCheck,
        },
      ] as const)
    : ([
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
          id: "attack-map",
          name: ar ? "خريطة الهجمات الحية" : "Live Attack Map",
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
      ] as const),
);

const title = $derived(
  section === "settings"
    ? l("safe_console_settings")
    : section === "account"
      ? app.userName || (ar ? "الحساب" : "Account")
      : section === "changelog"
        ? l("safe_console_changelog")
        : screens.find((s) => s.id === section)?.name,
);

function navigate(next: Section) {
  sidebarOpen = false;
  app.setFilters("", "");
  void goto(getSectionPath(next));
  contentEl?.scrollTo({ top: 0 });
}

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
  return app.connectStream();
});

$effect(() => {
  if (!bottomPanelOpen) {
    bottomPane?.collapse();
  }
});

let appVersion = $state("");

onMount(() => {
  if (!app.snapshot) {
    void app.refreshSnapshot();
  }
  void fetchAppReleaseInfo().then((info) => {
    appVersion = info.version;
    if (shouldShowPostUpdateChangelog(info.version)) {
      acknowledgePostUpdateChangelog(info.version);
      navigate("changelog");
    }
  });
  const handleSidebarToggle = () => {
    if (matchMedia("(max-width: 940px)").matches) sidebarOpen = !sidebarOpen;
    else app.setCompact(!app.compact);
  };
  window.addEventListener("safe-toggle-sidebar", handleSidebarToggle);
  return () => {
    window.removeEventListener("safe-toggle-sidebar", handleSidebarToggle);
  };
});
</script>

<svelte:head><title>{title} · {m.safe_app_name()}</title></svelte:head>
<svelte:window
  onkeydown={(event) => {
    if (event.key === "Escape") sidebarOpen = false;
    if ((event.ctrlKey || event.metaKey) && event.key === "`") {
      event.preventDefault();
      toggleBottomPanel("terminal");
    }
  }}
/>

<div class="flex h-full flex-col overflow-hidden bg-background pb-7 text-sm leading-relaxed text-foreground tabular-nums">
  <div bind:this={shellEl} class="relative min-h-0 flex-1">
    <LicenseGate
      organizationId={app.organizationId}
      organizationName={app.organizationName}
      userName={app.userName}
      requiredFeature={requiredCapability}
      entitlements={app.entitlements}
    >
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
            app.setCompact(true);
            sidebarPct = 4;
          }}
          onExpand={() => app.setCompact(false)}
        >
          <AppSidebar
            compact={app.compact}
            {sidebarOpen}
            {section}
            {screens}
            criticalCount={app.recent ? app.severity.critical : 0}
            criticalLabel={app.severityLabels.critical}
            userName={app.userName}
            onNavigate={(id) => navigate(id)}
            onOpenAccount={() => navigate("account")}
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
              criticalCount={app.recent ? app.severity.critical : 0}
              criticalLabel={app.severityLabels.critical}
              userName={app.userName}
              onNavigate={(id) => navigate(id)}
              onOpenAccount={() => navigate("account")}
              onOpenSettings={() => navigate("settings")}
              onCloseMobile={() => (sidebarOpen = false)}
            />
          {/if}

          <Resizable.PaneGroup direction="vertical" class="h-full w-full min-h-0">
            <Resizable.Pane defaultSize={100} minSize={25}>
              {#if section === "settings"}
                <div bind:this={contentEl} class="h-full w-full overflow-hidden">
                  {@render children()}
                </div>
              {:else}
                <div bind:this={contentEl} class="h-full w-full overflow-y-auto overscroll-contain">
                  <div class="mx-auto flex max-w-[1680px] flex-col gap-3 p-3 sm:p-4 lg:px-5 lg:py-4">
                    {#if app.truncated}
                      <p role="status" class="rounded-md border border-warning/30 bg-warning-light px-3.5 py-2 text-xs text-warning">
                        {l("safe_console_only_the_latest_1_000_records_per_catego")}
                      </p>
                    {/if}
                    {@render children()}
                  </div>
                </div>
              {/if}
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
                problems={[
                  ...(app.recent?.incidents ?? []).slice(0, 15).map((i) => ({
                    title: i.title,
                    severity: i.severity,
                    source: i.source,
                  })),
                  ...(app.recent?.alerts ?? []).slice(0, 15).map((a) => ({
                    title: a.signature || `${a.protocol} ${a.destination_ip}:${a.destination_port}`,
                    severity: a.severity,
                    source: a.source_ip || "zeek",
                  })),
                ]}
                logs={socLogs}
              />
            </Resizable.Pane>
          </Resizable.PaneGroup>
        </Resizable.Pane>
      </Resizable.PaneGroup>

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
    </LicenseGate>
  </div>

  <StatusBar
    {ar}
    dark={app.dark}
    connected={Boolean(app.accessKey)}
    loading={app.loading}
    alertsCount={app.recent?.alerts.length ?? 0}
    incidentsCount={app.recent?.incidents.length ?? 0}
    lastUpdated={app.now}
    panelOpen={bottomPanelOpen}
    planLabel={app.license?.plan_code || app.license?.state || ""}
    version={appVersion}
    onTogglePanel={(tab) => toggleBottomPanel(tab)}
    onOpenLicensing={() => navigate("licensing")}
    onOpenChangelog={() => navigate("changelog")}
  />
</div>
