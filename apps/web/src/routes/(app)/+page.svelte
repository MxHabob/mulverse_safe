<script lang="ts">
import { goto } from "$app/navigation";
import { Settings } from "@safe/icons/svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import Activity from "#lib/activity-chart.svelte";
import { getAppContext } from "#lib/core/app-context.svelte";
import { l, localeState } from "#lib/i18n.svelte";
import Metrics from "#lib/metrics-grid.svelte";
import { dailyCounts, getSectionPath } from "#lib/monitoring";
import Records from "#lib/records-table.svelte";
import DashboardGreeting from "#lib/shared/dashboard-greeting.svelte";
import PeriodToolbar from "#lib/shared/period-toolbar.svelte";

const app = getAppContext();
let ar = $derived(localeState.locale === "ar");
let records = $state<Records>();
let level = $state(app.filterLevel);
let status = $state(app.filterStatus);
</script>

<header class="flex min-h-10 flex-wrap items-center justify-between gap-3">
  <div class="flex flex-wrap items-center gap-2.5">
    <DashboardGreeting name={app.userName} />
    <Badge variant="default">
      {app.teamMode === "blue"
        ? ar
          ? "الفريق الأزرق · الدفاع"
          : "Blue Team · Defense"
        : ar
          ? "الفريق الأحمر · المحاكاة"
          : "Red Team · Adversarial"}
    </Badge>
  </div>
  <div class="flex flex-wrap items-center gap-2">
    <Button
      variant="outline"
      size="sm"
      onclick={() => void goto(getSectionPath("attack-map"))}
    >
      {ar
        ? `خريطة الهجمات (${app.recent?.alerts.length ?? 0})`
        : `Attack Map (${app.recent?.alerts.length ?? 0})`}
    </Button>
    <Button
      variant="outline"
      size="icon-sm"
      aria-label={l("safe_console_settings")}
      title={l("safe_console_settings")}
      onclick={() => void goto(getSectionPath("settings"))}
    >
      <Settings size={14} />
    </Button>
    <PeriodToolbar
      period={app.period}
      exportLabel={l("safe_console_export_incidents")}
      exportDisabled={!app.recent || !records || app.loading || app.truncated}
      onPeriodChange={(days) => app.setPeriod(days)}
      onExport={() => records?.exportRows()}
    />
  </div>
</header>

{#if app.recent && app.series}
  <Metrics
    values={app.series}
    posture={app.snapshot?.posture}
    open={(next, nextStatus) => {
      app.setFilters("", nextStatus);
      void goto(getSectionPath(next));
    }}
  />
  <Activity
    dates={app.dates.slice(app.period)}
    alerts={app.series[1].slice(app.period)}
    incidents={dailyCounts(
      app.dates.slice(app.period),
      app.recent.incidents.map((row) => row.created_at),
    )}
    severity={app.severity}
    labels={app.severityLabels}
    filter={(value) => {
      app.setFilters(value, "");
      void goto(getSectionPath("incidents"));
    }}
  />
  {#key `overview-${app.period}`}
    <Records
      accessKey={app.accessKey}
      refresh={() => void app.refreshSnapshot()}
      updated={(incident) => app.updateIncident(incident)}
      bind:this={records}
      bind:level
      bind:status
      data={app.recent}
      {ar}
      labels={app.severityLabels}
      section="incidents"
      overview
      showAll={() => void goto(getSectionPath("incidents"))}
    />
  {/key}
{:else if app.loading}
  <div class="grid min-h-48 place-content-center text-sm text-muted-foreground" role="status">
    {l("safe_console_loading")}
  </div>
{:else if app.failed}
  <div class="flex items-center justify-between gap-3 rounded-lg border border-border bg-card p-4 text-sm">
    <span class="text-muted-foreground">{l("safe_console_unable_to_refresh_agent_status")}</span>
    <Button variant="outline" size="sm" onclick={() => void app.refreshSnapshot()}>
      {l("safe_license_refresh")}
    </Button>
  </div>
{/if}
