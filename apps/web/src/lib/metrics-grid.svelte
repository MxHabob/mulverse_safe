<script lang="ts">
import { Computer, GlobeAlt, ShieldCheck, Bell } from "@safe/icons/svelte";
import type { Snapshot, SocPosture } from "./monitoring";

let {
  ar,
  values,
  posture,
  open,
}: {
  ar: boolean;
  values: number[][];
  posture?: SocPosture;
  open: (
    section: Exclude<keyof Snapshot, "posture">,
    status: "open" | "contained" | "",
  ) => void;
} = $props();

const cards = $derived([
  {
    name: ar ? "الأجهزة المرصودة" : "Devices seen",
    icon: Computer,
    section: "devices",
    tone: "info",
  },
  {
    name: ar ? "تنبيهات الشبكة" : "Network alerts",
    icon: GlobeAlt,
    section: "alerts",
    tone: "warning",
  },
  {
    name: ar ? "الحوادث المفتوحة" : "Open incidents",
    icon: Bell,
    section: "incidents",
    tone: "error",
  },
  {
    name: ar ? "الحوادث المحتواة" : "Contained incidents",
    icon: ShieldCheck,
    section: "incidents",
    tone: "success",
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
    const max = Math.max(...current, 1);
    const points = current.map((value, i) => [
      (i * 88) / (current.length - 1),
      30 - (value / max) * 26,
    ]);
    const path = points
      .map(([x, y], i) => {
        if (!i) return "M0 " + y;
        const [px, py] = points[i - 1];
        const mid = (x + px) / 2;
        return "C" + mid + " " + py + " " + mid + " " + y + " " + x + " " + y;
      })
      .join(" ");
    return { total, diff, path };
  }),
);
</script>
<div class="metrics">
  {#each cards as card,i}
    <button class="panel" style:--tone={"var(--"+card.tone+")"} style:--tint={"var(--"+card.tone+"-light)"} onclick={()=>open(card.section, i===2?"open":i===3?"contained":"")}>
      <span class="label"><span class="badge"><card.icon size={19}/></span>{card.name}</span>
      <strong>{metrics[i].total.toLocaleString("en-US")}</strong>
      <svg viewBox="0 0 88 34" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id={"spark-"+i} x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stop-color="currentColor" stop-opacity=".2"/>
            <stop offset="100%" stop-color="currentColor" stop-opacity="0"/>
          </linearGradient>
        </defs>
        <path d={metrics[i].path+" L88 34 H0 Z"} fill={"url(#spark-"+i+")"}/>
        <path d={metrics[i].path} stroke="currentColor" stroke-width="1.8" fill="none" vector-effect="non-scaling-stroke"/>
      </svg>
      <small>
        {#if metrics[i].diff!==null}
          <b dir="ltr" class={{negative:i===1||i===2 ? Number(metrics[i].diff)>0 : Number(metrics[i].diff)<0}}>
            {Number(metrics[i].diff)>0?"↗":Number(metrics[i].diff)<0?"↘":"–"} {Math.abs(Number(metrics[i].diff))}%
          </b>
          {ar?"مقارنة بالفترة السابقة":"vs. previous period"}
        {:else}{ar?"لا تتوفر مقارنة سابقة":"No prior comparison"}{/if}
      </small>
    </button>
  {/each}
</div>
<style>
  .metrics {display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--gap)}
  button {padding:16px 18px;position:relative;text-align:start;transition:border-color var(--duration-fast)}
  button:hover {border-color:var(--tone)}
  .label,.badge,small {display:flex;align-items:center}
  .label {font-size:14px;font-weight:500;gap:10px}
  .badge {border-radius:var(--radius);padding:7px;background:var(--tint);color:var(--tone)}
  strong {font:600 31px/1.25 system-ui;display:block;margin:9px 0 6px;letter-spacing:-1px}
  svg {position:absolute;inset-inline-end:18px;top:55px;width:36%;height:38px;color:var(--tone)}
  small {font-size:11.5px;gap:7px;color:var(--muted-foreground);flex-wrap:wrap}
  b {font:600 12px system-ui;color:var(--success)}
  .negative {color:var(--error)}
  @media(max-width:1100px){.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
  @media(max-width:570px){
    button{padding:12px}.badge{padding:4px}.label{font-size:12px;gap:6px}
    svg{inset-inline-end:12px;top:46px;width:32%;height:26px}
    strong{font-size:24px}small{font-size:10px;gap:3px}
  }
</style>
