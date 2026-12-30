<script lang="ts">
import AgentHealth from "#lib/agent-health.svelte";
import { getAppContext } from "#lib/core/app-context.svelte";
import { l, localeState } from "#lib/i18n.svelte";
import Records from "#lib/records-table.svelte";
import PeriodToolbar from "#lib/shared/period-toolbar.svelte";

const app = getAppContext();
let ar = $derived(localeState.locale === "ar");
let records = $state<Records>();
let level = $state(app.filterLevel);
let status = $state(app.filterStatus);
</script>

<div class="flex flex-wrap items-center justify-end gap-2">
  <PeriodToolbar
    period={app.period}
    exportLabel={l("safe_console_export_report")}
    exportDisabled={!app.recent || !records || app.loading || app.truncated}
    onPeriodChange={(days) => app.setPeriod(days)}
    onExport={() => records?.exportRows()}
  />
</div>

{#if app.recent}
  {#key app.accessKey}
    <AgentHealth accessKey={app.accessKey} {ar} devices={app.snapshot?.devices ?? []} />
  {/key}
  {#key `devices-${app.period}`}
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
      section="devices"
      overview={false}
      showAll={() => {}}
    />
  {/key}
{/if}
