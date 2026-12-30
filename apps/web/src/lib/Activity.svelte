<script lang="ts">
import type { ThreatSeverity } from "@safe/sdk";
import { levels } from "./monitoring";

let {
  dates,
  alerts,
  incidents,
  severity,
  labels,
  ar,
  filter,
}: {
  dates: Date[];
  alerts: number[];
  incidents: number[];
  severity: Record<ThreatSeverity, number>;
  labels: Record<ThreatSeverity, string>;
  ar: boolean;
  filter: (level: ThreatSeverity) => void;
} = $props();

let hovered = $state<number | null>(null);
const maximum = $derived(Math.max(1, ...alerts, ...incidents));
const interval = $derived(maximum <= 16 ? 4 : 20);
const peak = $derived(Math.ceil(maximum / interval) * interval);
const total = $derived(Object.values(severity).reduce((sum, n) => sum + n, 0));
const locale = $derived(ar ? "ar-EG-u-nu-latn" : "en-GB");
const tick = (day: Date) =>
  day.toLocaleDateString(locale, { day: "numeric", month: "short" });
const x = (i: number) => (i * 600) / (dates.length - 1);
const y = (value: number) => 180 - (value / peak) * 180;
function line(values: number[]) {
  let path = "M0 " + y(values[0]);
  for (let i = 1; i < values.length; i++) {
    const mid = (x(i - 1) + x(i)) / 2;
    path +=
      " C " +
      mid +
      " " +
      y(values[i - 1]) +
      " " +
      mid +
      " " +
      y(values[i]) +
      " " +
      x(i) +
      " " +
      y(values[i]);
  }
  return path;
}
const marks = $derived(
  dates
    .map((day, i) => ({ day, i }))
    .filter(
      ({ i }) =>
        dates.length === 7 ||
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
</script>

<div class="charts">
  <section class="panel trend">
    <header>
      <h2>{ar?"نشاط التهديدات":"Threat activity"}</h2>
      <div class="legend">
        <span><i></i>{ar?"تنبيهات الشبكة":"Network alerts"}</span>
        <span><i class="dashed"></i>{ar?"الحوادث":"Incidents"}</span>
      </div>
    </header>
    <div class="plot" dir="ltr">
      {#each [4,3,2,1,0] as step}
        <div class="guide" style:top={100-step*25+"%"}><span>{peak*step/4}</span></div>
      {/each}
      <svg viewBox="0 0 600 180" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="activity-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--chart-1)" stop-opacity=".22"/>
            <stop offset="100%" stop-color="var(--chart-1)" stop-opacity=".01"/>
          </linearGradient>
        </defs>
        <path d={line(alerts)+" L600 180 H0Z"} fill="url(#activity-fill)"/>
        <path d={line(alerts)} stroke="var(--chart-1)" stroke-width="2.6" fill="none" vector-effect="non-scaling-stroke"/>
        <path d={line(incidents)} stroke="var(--chart-2)" stroke-dasharray="5 5" stroke-width="2" fill="none" vector-effect="non-scaling-stroke"/>
      </svg>
      {#each marks as mark}
        <small style:left={x(mark.i)/6+"%"}>{tick(mark.day)}</small>
      {/each}
      {#each dates as day,i}
        <button class="hit" aria-label={tick(day)+" · "+(ar?"تنبيهات ":"Alerts ")+alerts[i]+" · "+(ar?"حوادث ":"Incidents ")+incidents[i]}
          style:left={Math.max(0,x(i)-x(1)/2)/6+"%"}
          style:width={x(1)/(i===0||i===dates.length-1?12:6)+"%"}
          onfocus={()=>hovered=i} onblur={()=>hovered=null}
          onpointerenter={()=>hovered=i} onpointerleave={()=>hovered=null} onclick={()=>hovered=i}>
        </button>
      {/each}
      {#if hovered!==null && dates[hovered]}
        <div class="cursor" style:left={x(hovered)/6+"%"}>
          <b style:top={y(alerts[hovered])/1.8+"%"}></b>
          <div class={["tip",{flip:hovered>=dates.length/2}]} dir={ar?"rtl":"ltr"}>
            {tick(dates[hovered])}<br/>{ar?"التنبيهات":"Alerts"} · {alerts[hovered]}<br/>{ar?"الحوادث":"Incidents"} · {incidents[hovered]}
          </div>
        </div>
      {/if}
    </div>
  </section>
  <section class="panel distribution">
    <h2>{ar?"الحوادث حسب الخطورة":"Incident severity"}</h2>
    <div class="breakdown">
      <div class="donut">
        <svg viewBox="0 0 112 112" aria-hidden="true">
          {#if !total}<circle cx="56" cy="56" r="48" stroke="var(--border)"/>{/if}
          {#each slices as slice}
            {#if slice.size}
              <circle cx="56" cy="56" r="48" pathLength="100" stroke={"var(--risk-"+slice.level+")"}
                stroke-dasharray={Math.max(slice.size-0.72,slice.size*0.8)+" 100"}
                stroke-dashoffset={-slice.offset} transform="rotate(-90 56 56)"/>
            {/if}
          {/each}
        </svg>
        <div><strong>{total}</strong>{ar?"حادثة":"Incidents"}</div>
      </div>
      <div class="levels">
        {#each levels as level}
          <button onclick={()=>filter(level)}>
            <i style:background={"var(--risk-"+level+")"}></i>{labels[level]}<b>{severity[level]}</b>
          </button>
        {/each}
      </div>
    </div>
  </section>
</div>
<style>
  .charts {display:grid;grid-template-columns:1.8fr 1fr;gap:var(--gap)}
  section {padding:20px 22px;min-width:0}
  header,.legend,.legend span,.breakdown,.levels button {display:flex;align-items:center}
  header,.breakdown {justify-content:space-between;gap:12px;flex-wrap:wrap}
  .legend {gap:16px;color:var(--muted-foreground);font-size:12px}
  .legend span {gap:7px}
  i {display:inline-block;width:16px;border-top:2px solid var(--chart-1)}
  i.dashed {border-top:2px dashed var(--chart-2)}
  .plot {position:relative;height:180px;margin:30px 12px 32px 34px;font-size:12px;color:var(--muted-foreground)}
  .plot svg,.guide,.hit,.cursor,.tip,.plot small {position:absolute}
  .plot svg {width:100%;height:100%;inset:0;overflow:visible}
  .guide {width:100%;border-top:1px dashed var(--border)}
  .guide span {position:absolute;right:calc(100% + 12px);transform:translateY(-50%)}
  .plot small {bottom:-31px;font-size:12px;white-space:nowrap;transform:translateX(-50%)}
  .plot small:first-of-type {transform:translateX(-16%)}
  .plot small:last-of-type {transform:translateX(-84%)}
  .hit {height:100%;top:0;cursor:crosshair}
  .cursor {pointer-events:none;height:100%;border-left:1px dashed var(--muted-foreground)}
  .cursor b {width:10px;height:10px;border-radius:100%;background:var(--chart-1);border:2px solid var(--card);position:absolute;transform:translate(-5px,-5px)}
  .tip {left:10px;top:8px;white-space:nowrap;background:var(--foreground);color:var(--background);padding:8px 12px;border-radius:var(--radius)}
  .tip.flip {left:auto;right:10px}
  .breakdown {margin-top:15px;min-height:218px;gap:8%;flex-wrap:nowrap}
  .donut {position:relative;width:52%;max-width:188px;aspect-ratio:1}
  .donut circle {fill:none;stroke-width:12}
  .donut div {position:absolute;inset:0;display:grid;justify-items:center;align-content:center;font-size:13px;color:var(--muted-foreground)}
  .donut strong {font:600 clamp(23px,2.3vw,34px)/1.25 system-ui;color:var(--foreground)}
  .levels {flex:1}
  .levels button {width:100%;gap:9px;padding:9px 4px;border-radius:6px;font-size:14px}
  .levels button:hover {background:var(--muted)}
  .levels i {border:none;width:9px;height:9px;border-radius:50%}
  .levels b {margin-inline-start:auto;font-variant-numeric:tabular-nums}
  @media(max-width:1190px){.charts{grid-template-columns:1.5fr 1fr}section{padding:18px}.breakdown{gap:5%}}
  @media(max-width:940px){.charts{grid-template-columns:1fr}.breakdown{min-height:0;justify-content:space-evenly}.levels{max-width:240px}}
  @media(max-width:570px){.plot small:nth-of-type(even){display:none}.plot small:last-of-type{display:block}.donut{width:48%}.plot{height:150px}.legend{width:100%}}
</style>
