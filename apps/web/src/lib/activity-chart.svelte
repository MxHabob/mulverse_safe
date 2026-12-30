<script lang="ts">
import * as Card from "@safe/ui/card";
import type { ThreatSeverity } from "@safe/sdk";
import { l, localeState } from "#lib/i18n.svelte";
import { levels } from "./monitoring";

let {
  dates,
  alerts,
  incidents,
  severity,
  labels,
  filter,
}: {
  dates: Date[];
  alerts: number[];
  incidents: number[];
  severity: Record<ThreatSeverity, number>;
  labels: Record<ThreatSeverity, string>;
  filter: (level: ThreatSeverity) => void;
} = $props();

let hovered = $state<number | null>(null);
const maximum = $derived(Math.max(1, ...alerts, ...incidents));
const interval = $derived(maximum <= 16 ? 4 : 20);
const peak = $derived(Math.ceil(maximum / interval) * interval);
const total = $derived(Object.values(severity).reduce((sum, n) => sum + n, 0));
const dateLocale = $derived(
  localeState.locale === "ar" ? "ar-EG-u-nu-latn" : "en-GB",
);

const tick = (day: Date) =>
  day.toLocaleDateString(dateLocale, { day: "numeric", month: "short" });

const x = (i: number) => (i * 600) / Math.max(1, dates.length - 1);
const y = (value: number) => 172 - (value / peak) * 164;

function line(values: number[]) {
  if (!values.length) return "";
  let path = `M0 ${y(values[0])}`;
  for (let i = 1; i < values.length; i++) {
    const mid = (x(i - 1) + x(i)) / 2;
    path += ` C ${mid} ${y(values[i - 1])} ${mid} ${y(values[i])} ${x(i)} ${y(values[i])}`;
  }
  return path;
}

const marks = $derived(
  dates
    .map((day, i) => ({ day, i }))
    .filter(
      ({ i }) =>
        dates.length <= 7 ||
        i === 0 ||
        i === dates.length - 1 ||
        (i % 5 === 0 && i < dates.length - 4),
    ),
);

const slices = $derived.by(() => {
  let offset = 0;
  return levels.map((level) => {
    const size = total ? (severity[level] / total) * 100 : 0;
    const slice = { level, size, offset };
    offset += size;
    return slice;
  });
});

const severityDot: Record<ThreatSeverity, string> = {
  critical: "bg-error",
  high: "bg-warning",
  medium: "bg-info",
  low: "bg-muted-foreground/50",
};
</script>

<div class="grid grid-cols-1 gap-3 lg:grid-cols-12">
  <Card.Root class="border-border/80 bg-card p-4 lg:col-span-8">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <span class="text-xs font-medium text-muted-foreground">
        {l("safe_console_threat_activity")}
      </span>
      <div class="flex items-center gap-4 text-xs text-muted-foreground">
        <span class="flex items-center gap-1.5">
          <span class="inline-block h-0.5 w-3.5 rounded-full bg-chart-1" aria-hidden="true"></span>
          {l("safe_console_network_alerts")}
        </span>
        <span class="flex items-center gap-1.5">
          <span class="inline-block w-3.5 border-t-2 border-dashed border-chart-2" aria-hidden="true"></span>
          {l("safe_console_incidents")}
        </span>
      </div>
    </div>

    <div class="relative mt-5 h-44 select-none ps-8 text-[11px] text-muted-foreground" dir="ltr">
      {#each [4, 3, 2, 1, 0] as step}
        <div
          class="absolute inset-x-0 start-8 border-t border-dashed border-border/70"
          style:top={`${100 - step * 25}%`}
        >
          <span class="absolute -start-8 top-0 -translate-y-1/2 tabular-nums">
            {(peak * step) / 4}
          </span>
        </div>
      {/each}

      <div class="relative h-full w-full">
        <svg viewBox="0 0 600 172" preserveAspectRatio="none" aria-hidden="true" class="h-full w-full overflow-visible">
          <defs>
            <linearGradient id="clean-activity-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="var(--chart-1)" stop-opacity="0.18" />
              <stop offset="100%" stop-color="var(--chart-1)" stop-opacity="0" />
            </linearGradient>
          </defs>
          <path d={`${line(alerts)} L600 172 H0 Z`} fill="url(#clean-activity-fill)" />
          <path
            d={line(alerts)}
            stroke="var(--chart-1)"
            stroke-width="2"
            fill="none"
            vector-effect="non-scaling-stroke"
          />
          <path
            d={line(incidents)}
            stroke="var(--chart-2)"
            stroke-dasharray="4 4"
            stroke-width="1.75"
            fill="none"
            vector-effect="non-scaling-stroke"
          />
        </svg>

        {#each dates as day, i}
          <button
            type="button"
            class="absolute top-0 h-full cursor-crosshair bg-transparent focus-visible:outline-none"
            aria-label={`${tick(day)} · ${l("safe_console_alerts_label")} ${alerts[i]} · ${l("safe_console_incidents")} ${incidents[i]}`}
            style:left={`${Math.max(0, x(i) - x(1) / 2) / 6}%`}
            style:width={`${x(1) / (i === 0 || i === dates.length - 1 ? 12 : 6)}%`}
            onfocus={() => (hovered = i)}
            onblur={() => (hovered = null)}
            onpointerenter={() => (hovered = i)}
            onpointerleave={() => (hovered = null)}
            onclick={() => (hovered = i)}
          ></button>
        {/each}

        {#if hovered !== null && dates[hovered]}
          <div
            class="pointer-events-none absolute top-0 h-full border-l border-dashed border-muted-foreground/60"
            style:left={`${x(hovered) / 6}%`}
          >
            <span
              class="absolute -translate-x-1/2 -translate-y-1/2 size-2.5 rounded-full border-2 border-card bg-chart-1"
              style:top={`${(y(alerts[hovered]) / 172) * 100}%`}
            ></span>
            <div
              class={[
                "absolute top-2 z-10 whitespace-nowrap rounded-md border border-border bg-popover px-2.5 py-1.5 text-[11px] text-popover-foreground shadow-sm",
                hovered >= dates.length / 2 ? "right-2.5" : "left-2.5",
              ]}
            >
              <div class="font-medium text-foreground">{tick(dates[hovered])}</div>
              <div class="mt-0.5 tabular-nums text-muted-foreground">
                {l("safe_console_alerts_label")}: <span class="font-medium text-foreground">{alerts[hovered]}</span>
                · {l("safe_console_incidents")}: <span class="font-medium text-foreground">{incidents[hovered]}</span>
              </div>
            </div>
          </div>
        {/if}

        <div class="mt-2 flex items-center justify-between text-[11px] text-muted-foreground">
          {#each marks as mark}
            <span>{tick(mark.day)}</span>
          {/each}
        </div>
      </div>
    </div>
  </Card.Root>

  <Card.Root class="flex flex-col justify-between border-border/80 bg-card p-4 lg:col-span-4">
    <span class="text-xs font-medium text-muted-foreground">
      {l("safe_console_incident_severity")}
    </span>

    <div class="my-4 flex items-center gap-5">
      <div class="relative size-24 shrink-0">
        <svg viewBox="0 0 112 112" aria-hidden="true" class="size-full">
          {#if !total}
            <circle cx="56" cy="56" r="46" fill="none" stroke="var(--border)" stroke-width="10" />
          {:else}
            {#each slices as slice}
              {#if slice.size > 0}
                <circle
                  cx="56"
                  cy="56"
                  r="46"
                  fill="none"
                  stroke-width="10"
                  pathLength="100"
                  stroke={`var(--risk-${slice.level})`}
                  stroke-dasharray={`${Math.max(slice.size - 1, slice.size * 0.85)} 100`}
                  stroke-dashoffset={-slice.offset}
                  transform="rotate(-90 56 56)"
                />
              {/if}
            {/each}
          {/if}
        </svg>
        <div class="absolute inset-0 flex flex-col items-center justify-center">
          <strong class="text-xl font-normal tracking-tight text-foreground tabular-nums">
            {total}
          </strong>
        </div>
      </div>

      <div class="flex flex-1 flex-col gap-1">
        {#each levels as level}
          <button
            type="button"
            onclick={() => filter(level)}
            class="flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-xs transition-colors hover:bg-muted/70"
          >
            <span class="flex items-center gap-2 text-muted-foreground">
              <span class={["size-2 rounded-full", severityDot[level]]} aria-hidden="true"></span>
              <span class="font-medium text-foreground">{labels[level]}</span>
            </span>
            <span class="font-medium text-foreground tabular-nums">{severity[level]}</span>
          </button>
        {/each}
      </div>
    </div>

    <div class="flex h-1.5 w-full overflow-hidden rounded-full bg-muted">
      {#if total > 0}
        {#each slices as slice}
          {#if slice.size > 0}
            <div
              class="h-full transition-all"
              style:width={`${slice.size}%`}
              style:background={`var(--risk-${slice.level})`}
            ></div>
          {/if}
        {/each}
      {/if}
    </div>
  </Card.Root>
</div>
