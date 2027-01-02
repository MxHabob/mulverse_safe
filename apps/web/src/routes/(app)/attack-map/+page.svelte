<script lang="ts">
import { onMount } from "svelte";
import AttackMapCanvas from "#lib/attack-map-canvas.svelte";
import {
  DEFAULT_HQ_GEO,
  alertsToAttackFlows,
  buildDemoAttackFlows,
  type AttackMapFlow,
  type GeoPoint,
} from "#lib/attack-map-geo";
import { fetchAttackMap, subscribeSocStream } from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { localeState } from "#lib/i18n.svelte";

const app = getAppContext();
let ar = $derived(localeState.locale === "ar");

let demoMode = $state(false);
let serverFlows = $state<AttackMapFlow[] | null>(null);
let hq = $state<GeoPoint>(DEFAULT_HQ_GEO);
let geoipLoaded = $state(false);
let streamConnected = $state(false);

const liveFlows = $derived(
  serverFlows !== null
    ? serverFlows
    : alertsToAttackFlows(app.snapshot?.alerts ?? [], hq, 80),
);

const displayFlows = $derived(demoMode ? buildDemoAttackFlows(hq) : liveFlows);

onMount(() => {
  const controller = new AbortController();
  void fetchAttackMap(app.accessKey, controller.signal)
    .then((res) => {
      if (!res) return;
      hq = res.hq;
      geoipLoaded = res.geoip_loaded;
      serverFlows = res.flows;
    })
    .catch(() => {
      // Offline/local snapshot fallback stays active
    });

  const stopStream = subscribeSocStream(app.accessKey, (payload) => {
    streamConnected = true;
    if (Array.isArray(payload.recent_flows)) {
      serverFlows = payload.recent_flows;
    }
  });

  return () => {
    controller.abort();
    stopStream();
  };
});
</script>

<div class="flex flex-col gap-4">
  <header class="flex flex-wrap items-center justify-between gap-2">
    <div>
      <h1 class="text-xl font-bold">
        {ar ? "خريطة الهجمات الحية" : "Live Attack Map"}
      </h1>
      <p class="text-xs text-muted-foreground">
        {ar
          ? "تصوّر فوري لمسارات التنبيهات القادمة من Zeek و Suricata ووكلاء الأجهزة نحو مقر المؤسسة."
          : "Real-time visualization of Zeek, Suricata, and endpoint threat vectors converging on your organization."}
      </p>
    </div>
  </header>

  <AttackMapCanvas
    flows={displayFlows}
    {hq}
    {ar}
    isDemo={demoMode}
    {geoipLoaded}
    {streamConnected}
    onToggleDemo={() => (demoMode = !demoMode)}
  />
</div>
