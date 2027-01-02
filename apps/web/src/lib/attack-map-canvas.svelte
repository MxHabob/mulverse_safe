<script lang="ts">
import { onMount } from "svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import type { ThreatSeverity } from "@safe/sdk";
import {
  DEFAULT_HQ_GEO,
  computeArcControlPoint,
  projectEquirectangular,
  severityColor,
  type AttackMapFlow,
  type GeoPoint,
} from "#lib/attack-map-geo";

let {
  flows = [],
  hq = DEFAULT_HQ_GEO,
  ar = false,
  isDemo = false,
  geoipLoaded = false,
  streamConnected = false,
  onToggleDemo,
}: {
  flows: AttackMapFlow[];
  hq?: GeoPoint;
  ar?: boolean;
  isDemo?: boolean;
  geoipLoaded?: boolean;
  streamConnected?: boolean;
  onToggleDemo?: () => void;
} = $props();

let filterSeverity = $state<ThreatSeverity | "all">("all");
let paused = $state(false);
let stageEl = $state<HTMLDivElement>();
let canvasEl = $state<HTMLCanvasElement>();

const filteredFlows = $derived(
  filterSeverity === "all"
    ? flows
    : flows.filter((f) => f.severity === filterSeverity),
);

const criticalHighCount = $derived(
  flows.filter((f) => f.severity === "critical" || f.severity === "high")
    .length,
);

const uniqueSources = $derived(new Set(flows.map((f) => f.source_ip)).size);

// Simplified low-poly world landmass silhouettes (viewBox 0 0 1000 500 equirectangular)
const CONTINENT_PATHS = [
  // North America
  "M95,70 L175,55 L260,72 L295,110 L265,148 L225,175 L205,215 L178,220 L152,188 L125,160 L82,135 L68,98 Z",
  // Greenland
  "M308,36 L362,32 L378,66 L340,86 L305,72 Z",
  // South America
  "M228,238 L272,248 L308,292 L298,342 L268,395 L245,428 L232,410 L225,355 L212,292 Z",
  // Europe
  "M455,78 L532,72 L565,98 L545,126 L505,134 L468,132 L448,112 Z",
  // Africa
  "M458,154 L535,152 L578,195 L588,248 L560,318 L525,372 L495,350 L476,282 L442,235 L438,188 Z",
  // Asia + Middle East
  "M548,80 L675,65 L788,78 L848,112 L820,162 L772,188 L738,222 L690,235 L648,208 L608,214 L568,192 L548,142 Z",
  // Japan / Maritime SE Asia hints
  "M828,162 L844,158 L846,184 L832,190 Z",
  "M738,248 L788,256 L802,272 L752,272 Z",
  // Australia
  "M768,308 L842,304 L868,342 L848,378 L792,380 L762,348 Z",
];

onMount(() => {
  const stage = stageEl;
  const canvas = canvasEl;
  if (!stage || !canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  let width = 800;
  let height = 400;
  let rafId = 0;

  const resize = () => {
    const rect = stage.getBoundingClientRect();
    width = Math.max(320, Math.floor(rect.width));
    height = Math.max(220, Math.floor(rect.height));
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };

  resize();
  const observer = new ResizeObserver(resize);
  observer.observe(stage);

  let tick = 0;
  const draw = () => {
    ctx.clearRect(0, 0, width, height);
    if (!paused) tick += 0.012;

    const hqPt = projectEquirectangular(hq.lat, hq.lon, width, height);
    const active = filteredFlows;

    for (let i = 0; i < active.length; i += 1) {
      const flow = active[i];
      const src = projectEquirectangular(
        flow.source_geo.lat,
        flow.source_geo.lon,
        width,
        height,
      );
      const dst = projectEquirectangular(
        flow.destination_geo.lat,
        flow.destination_geo.lon,
        width,
        height,
      );
      const color = severityColor(flow.severity);

      const samePoint =
        Math.abs(src.x - dst.x) < 2 && Math.abs(src.y - dst.y) < 2;
      if (samePoint) {
        const pulse = (tick * 0.9 + i * 0.25) % 1;
        ctx.beginPath();
        ctx.arc(dst.x, dst.y, 6 + pulse * 18, 0, Math.PI * 2);
        ctx.strokeStyle = `${color}${Math.round((1 - pulse) * 160)
          .toString(16)
          .padStart(2, "0")}`;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        continue;
      }

      const ctrl = computeArcControlPoint(src, dst);
      ctx.beginPath();
      ctx.moveTo(src.x, src.y);
      ctx.quadraticCurveTo(ctrl.x, ctrl.y, dst.x, dst.y);
      ctx.strokeStyle = `${color}44`;
      ctx.lineWidth = flow.severity === "critical" ? 2.1 : 1.3;
      ctx.stroke();

      // Traveling comet pulse
      const t = (tick * 0.55 + i * 0.17) % 1;
      const inv = 1 - t;
      const px = inv * inv * src.x + 2 * inv * t * ctrl.x + t * t * dst.x;
      const py = inv * inv * src.y + 2 * inv * t * ctrl.y + t * t * dst.y;

      ctx.beginPath();
      ctx.arc(px, py, flow.severity === "critical" ? 4.2 : 3.1, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.shadowColor = color;
      ctx.shadowBlur = 10;
      ctx.fill();
      ctx.shadowBlur = 0;

      // Source dot
      ctx.beginPath();
      ctx.arc(src.x, src.y, 3, 0, Math.PI * 2);
      ctx.fillStyle = `${color}cc`;
      ctx.fill();

      // Impact ring near arrival
      if (t > 0.85) {
        const ring = (t - 0.85) / 0.15;
        ctx.beginPath();
        ctx.arc(dst.x, dst.y, 5 + ring * 20, 0, Math.PI * 2);
        ctx.strokeStyle = `${color}${Math.round((1 - ring) * 200)
          .toString(16)
          .padStart(2, "0")}`;
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
    }

    // HQ node beacon
    const hqPulse = (tick * 0.65) % 1;
    ctx.beginPath();
    ctx.arc(hqPt.x, hqPt.y, 6 + hqPulse * 20, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(16, 185, 129, ${(1 - hqPulse) * 0.65})`;
    ctx.lineWidth = 1.6;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(hqPt.x, hqPt.y, 5, 0, Math.PI * 2);
    ctx.fillStyle = "#10b981";
    ctx.fill();
    ctx.strokeStyle = "#ffffff";
    ctx.lineWidth = 1.5;
    ctx.stroke();

    rafId = requestAnimationFrame(draw);
  };

  rafId = requestAnimationFrame(draw);

  return () => {
    cancelAnimationFrame(rafId);
    observer.disconnect();
  };
});
</script>

<div class="flex flex-col gap-4">
  <!-- Honesty Banner & Controls -->
  <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card px-4 py-3">
    <div class="flex flex-wrap items-center gap-2">
      {#if isDemo}
        <Badge variant="outline" class="border-amber-500/60 text-amber-500">
          {ar
            ? "DEMO REPLAY — بيانات محاكاة للعرض فقط"
            : "DEMO REPLAY — Simulated preview data"}
        </Badge>
      {:else if flows.length > 0}
        <Badge variant="default" class="bg-emerald-600 text-white">
          {ar ? "LIVE SOC FEED · بث حي من المستشعرات" : "LIVE SOC FEED"}
        </Badge>
      {:else}
        <Badge variant="outline">
          {ar ? "بانتظار تدفقات حقيقية" : "Awaiting live telemetry"}
        </Badge>
      {/if}
      <Badge variant="outline">
        {geoipLoaded
          ? ar
            ? "GeoIP: CSV محلي"
            : "GeoIP: Local CSV"
          : ar
            ? "GeoIP: نطاقات RIR التقريبية"
            : "GeoIP: RIR region fallback"}
      </Badge>
      {#if streamConnected && !isDemo}
        <span class="text-xs text-emerald-500">
          {ar ? "● SSE متصل" : "● SSE connected"}
        </span>
      {/if}
    </div>

    <div class="flex flex-wrap items-center gap-2">
      <Button variant="outline" size="sm" onclick={() => (paused = !paused)}>
        {paused
          ? ar
            ? "استئناف الحركة"
            : "Resume"
          : ar
            ? "إيقاف مؤقت"
            : "Pause"}
      </Button>
      {#if onToggleDemo}
        <Button
          variant={isDemo ? "default" : "outline"}
          size="sm"
          onclick={onToggleDemo}
        >
          {isDemo
            ? ar
              ? "العودة للبث الحقيقي"
              : "Back to Live"
            : ar
              ? "معاينة محاكاة (Demo)"
              : "Demo Replay"}
        </Button>
      {/if}
    </div>
  </div>

  <!-- KPI Strip -->
  <div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
    <div class="rounded-xl border border-border bg-card p-3.5">
      <p class="text-xs text-muted-foreground">
        {ar ? "التدفقات المعروضة" : "Active Flows"}
      </p>
      <p class="mt-1 text-2xl font-bold tabular-nums">{filteredFlows.length}</p>
    </div>
    <div class="rounded-xl border border-border bg-card p-3.5">
      <p class="text-xs text-muted-foreground">
        {ar ? "حرجة / عالية" : "Critical / High"}
      </p>
      <p class="mt-1 text-2xl font-bold tabular-nums text-red-500">
        {criticalHighCount}
      </p>
    </div>
    <div class="rounded-xl border border-border bg-card p-3.5">
      <p class="text-xs text-muted-foreground">
        {ar ? "مصادر فريدة" : "Unique Sources"}
      </p>
      <p class="mt-1 text-2xl font-bold tabular-nums">{uniqueSources}</p>
    </div>
    <div class="rounded-xl border border-border bg-card p-3.5">
      <p class="text-xs text-muted-foreground">
        {ar ? "موقع المقر" : "HQ Node"}
      </p>
      <p class="mt-1 truncate text-sm font-semibold">{hq.label} ({hq.country_code})</p>
    </div>
  </div>

  <!-- Severity Filters -->
  <div class="flex flex-wrap items-center gap-2">
    {#each ["all", "critical", "high", "medium", "low"] as const as level}
      <Button
        variant={filterSeverity === level ? "default" : "outline"}
        size="sm"
        onclick={() => (filterSeverity = level)}
      >
        {level === "all"
          ? ar
            ? "الكل"
            : "All"
          : level === "critical"
            ? ar
              ? "حرج"
              : "Critical"
            : level === "high"
              ? ar
                ? "عالي"
                : "High"
              : level === "medium"
                ? ar
                  ? "متوسط"
                  : "Medium"
                : ar
                  ? "منخفض"
                  : "Low"}
      </Button>
    {/each}
  </div>

  <!-- Tactical World Map Stage -->
  <div
    bind:this={stageEl}
    class="relative aspect-[2/1] w-full overflow-hidden rounded-2xl border border-border bg-[#07111e]"
  >
    <svg
      viewBox="0 0 1000 500"
      class="absolute inset-0 h-full w-full"
      aria-hidden="true"
      preserveAspectRatio="none"
    >
      <!-- Subtle Lat/Lon Grid -->
      {#each [100, 200, 300, 400] as y}
        <line x1="0" y1={y} x2="1000" y2={y} stroke="#1e293b" stroke-width="0.8" stroke-dasharray="3 5" />
      {/each}
      {#each [125, 250, 375, 500, 625, 750, 875] as x}
        <line x1={x} y1="0" x2={x} y2="500" stroke="#1e293b" stroke-width="0.8" stroke-dasharray="3 5" />
      {/each}
      <!-- Simplified Continents -->
      {#each CONTINENT_PATHS as d}
        <path {d} fill="#0f2238" stroke="#1f3b5c" stroke-width="1.2" />
      {/each}
    </svg>

    <canvas
      bind:this={canvasEl}
      class="relative z-10 block h-full w-full"
    ></canvas>

    {#if filteredFlows.length === 0}
      <div class="pointer-events-none absolute inset-0 z-20 grid place-content-center p-6 text-center">
        <div class="pointer-events-auto max-w-md rounded-xl border border-slate-700/80 bg-slate-950/85 p-5 text-slate-100 backdrop-blur">
          <p class="text-sm font-semibold">
            {ar
              ? "لا توجد تنبيهات شبكة حية حالياً"
              : "No live network alerts yet"}
          </p>
          <p class="mt-1.5 text-xs text-slate-300">
            {ar
              ? "اربط وكيل safe-agent أو Zeek / Suricata لإرسال التنبيهات الحقيقية عبر /api/v1/desktop/events أو جرّب معاينة المحاكاة الصريحة."
              : "Connect safe-agent, Zeek, or Suricata to ingest real alerts via /api/v1/desktop/events, or toggle Demo Replay to preview the map."}
          </p>
          {#if onToggleDemo && !isDemo}
            <Button size="sm" class="mt-3" onclick={onToggleDemo}>
              {ar ? "تشغيل معاينة المحاكاة (Demo Replay)" : "Launch Demo Replay"}
            </Button>
          {/if}
        </div>
      </div>
    {/if}
  </div>

  <!-- Live Attack Vector Table -->
  <div class="overflow-hidden rounded-xl border border-border bg-card">
    <div class="border-b border-border px-4 py-2.5 text-xs font-semibold text-muted-foreground">
      {ar ? "سجل التدفقات الأخيرة" : "Recent Attack Vector Feed"}
    </div>
    <div class="max-h-72 overflow-auto">
      <table class="w-full text-start text-xs">
        <thead class="sticky top-0 bg-muted/80 text-muted-foreground backdrop-blur">
          <tr>
            <th class="px-3 py-2 text-start font-medium">{ar ? "الخطورة" : "Severity"}</th>
            <th class="px-3 py-2 text-start font-medium">{ar ? "المصدر" : "Source"}</th>
            <th class="px-3 py-2 text-start font-medium">{ar ? "المنطقة" : "Region"}</th>
            <th class="px-3 py-2 text-start font-medium">{ar ? "الوجهة" : "Destination"}</th>
            <th class="px-3 py-2 text-start font-medium">{ar ? "البروتوكول" : "Proto"}</th>
            <th class="px-3 py-2 text-start font-medium">{ar ? "التوقيع" : "Signature"}</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-border/50">
          {#each filteredFlows.slice(0, 40) as flow (flow.id)}
            <tr class="hover:bg-muted/40">
              <td class="px-3 py-2">
                <span
                  class="inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 font-medium uppercase"
                  style={`color: ${severityColor(flow.severity)}; background: ${severityColor(flow.severity)}1f`}
                >
                  {flow.severity}
                </span>
              </td>
              <td class="px-3 py-2 font-mono">{flow.source_ip}</td>
              <td class="px-3 py-2 text-muted-foreground">{flow.source_geo.label}</td>
              <td class="px-3 py-2 font-mono">{flow.destination_ip}:{flow.destination_port}</td>
              <td class="px-3 py-2 uppercase">{flow.protocol}</td>
              <td class="max-w-[260px] truncate px-3 py-2">{flow.signature}</td>
            </tr>
          {:else}
            <tr>
              <td colspan="6" class="px-3 py-6 text-center text-muted-foreground">
                {ar ? "لا توجد تدفقات مطابقة للفلتر." : "No matching flows."}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>
</div>
