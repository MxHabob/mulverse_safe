<script lang="ts">
import type { DetectionHealth } from "@safe/sdk";
import { formatTime } from "./monitoring";

let { sensor, ar }: { sensor?: DetectionHealth | null; ar: boolean } = $props();
const native = $derived(
  sensor?.collector === "linux" || sensor?.collector === "macos",
);
const source = $derived(
  sensor?.collector === "linux"
    ? "Linux"
    : sensor?.collector === "macos"
      ? "macOS"
      : "Sysmon",
);
const copy = (arabic: string, english: string) => (ar ? arabic : english);
</script>

{#if sensor}
  <details class="sensor">
    <summary class={{warning: !sensor.subscribed || sensor.partial || sensor.pending > 256}}>
      {source} · {#if !sensor.subscribed}{copy("مصدر الأحداث غير متصل","Event source disconnected")}
      {:else if sensor.partial}{copy("تغطية جزئية","Partial coverage")}
      {:else if native}{copy("فحص دوري عند آخر مزامنة","Periodic scan at last sync")}
      {:else}{copy("الاشتراك متصل عند آخر مزامنة","Subscribed at last sync")}{/if}
    </summary>
    {#if sensor.last_scan_at}
      <small>{copy("آخر دورة فحص","Last scan")} · {formatTime(sensor.last_scan_at, ar)}</small>
    {/if}
    {#if sensor.partial}
      <small class="warning">{copy("تحقّق من صلاحيات القراءة وحدود الفحص.","Check read permissions and scan limits.")}</small>
    {/if}
    {#each [
      {label:copy("العمليات","Processes"), at:sensor.last_process_at},
      {label:native ? copy("آخر تنبيه ملف","Last file alert") : copy("الملفات","Files"), at:sensor.last_file_at},
      {label:native ? copy("اتصال TCP قائم","Established TCP") : copy("الاتصالات","Connections"), at:sensor.last_connection_at}
    ] as row}
      <small>{row.label} · {row.at ? formatTime(row.at,ar) : copy("لم ترد أحداث","No events received")}</small>
    {/each}
    <small>{copy("بانتظار الإرسال","Pending delivery")} · {sensor.pending}</small>
    {#if sensor.pending > 256}
      <small class="warning">{copy("امتلأ طابور الإرسال. تأخرت قراءة الأحداث الجديدة.","Delivery queue full. New event processing is delayed.")}</small>
    {/if}
    {#if sensor.missing_hashes}
      <small class="warning">{copy("عمليات بلا بصمة SHA-256","Processes without SHA-256")} · {sensor.missing_hashes}</small>
    {/if}
    {#if sensor.errors}
      <small class="warning">{copy("أخطاء القراءة أو الإرسال منذ التشغيل","Read or delivery errors since launch")} · {sensor.errors}</small>
    {/if}
  </details>
{:else}
  <small>{copy("لم يبلّغ الوكيل عن حالة الكشف المحلي.","No local detection status reported.")}</small>
{/if}

<style>
  details, small {color:var(--muted-foreground)}
  summary {cursor:pointer}
  .sensor small {display:block;margin-block-start:5px}
  .warning {color:var(--warning)}
</style>
