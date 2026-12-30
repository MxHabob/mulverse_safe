<script lang="ts">
import { l } from "#lib/i18n.svelte";
import StatCard from "#lib/shared/stat-card.svelte";
import type { Snapshot, SocPosture } from "./monitoring";

let {
  values,
  posture,
  open,
}: {
  values: number[][];
  posture?: SocPosture;
  open: (
    section: Exclude<keyof Snapshot, "posture">,
    status: "open" | "contained" | "",
  ) => void;
} = $props();

const cards = $derived([
  {
    name: l("safe_console_devices_seen"),
    section: "devices",
    dotClass: "bg-info",
    status: "",
    invertTrend: false,
  },
  {
    name: l("safe_console_network_alerts"),
    section: "alerts",
    dotClass: "bg-warning",
    status: "",
    invertTrend: true,
  },
  {
    name: l("safe_console_open_incidents"),
    section: "incidents",
    dotClass: "bg-error",
    status: "open",
    invertTrend: true,
  },
  {
    name: l("safe_console_contained_incidents"),
    section: "incidents",
    dotClass: "bg-success",
    status: "contained",
    invertTrend: false,
  },
] as const);

const sum = (numbers: number[]) =>
  numbers.reduce((total, count) => total + count, 0);

const backendTotals = $derived(
  posture
    ? [
        posture.devices_count,
        posture.alerts_count,
        posture.open_incidents_count,
        posture.contained_incidents_count,
      ]
    : null,
);

const metrics = $derived(
  values.map((series, idx) => {
    const current = series.slice(series.length / 2);
    const previous = sum(series.slice(0, series.length / 2));
    const total = backendTotals?.[idx] ?? sum(current);
    const diff = previous
      ? Math.round(((total - previous) / previous) * 100)
      : null;
    return { total, diff };
  }),
);
</script>

<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
  {#each cards as card, i (card.name)}
    <StatCard
      label={card.name}
      value={metrics[i].total}
      delta={metrics[i].diff}
      deltaNegative={metrics[i].diff !== null && (card.invertTrend ? metrics[i].diff > 0 : metrics[i].diff < 0)}
      dotClass={card.dotClass}
      onclick={() => open(card.section, card.status)}
    />
  {/each}
</div>
