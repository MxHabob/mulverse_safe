<script lang="ts">
  import type { DetectionHealth } from "@safe/sdk";
  import { formatTime } from "./monitoring";

  let { sensor, ar }: { sensor?: DetectionHealth | null; ar: boolean } = $props();
  const copy = (arabic: string, english: string) => ar ? arabic : english;
</script>

{#if sensor}
  <details class="sensor">
    <summary class={{warning: !sensor.subscribed || sensor.pending > 256}}>
      {copy("الكشف المحلي","Local detection")} · {sensor.subscribed ? copy("اشتراك Sysmon متصل عند آخر مزامنة","Sysmon subscribed at last sync") : copy("مصدر الأحداث غير متصل","Event source disconnected")}
    </summary>
    {#each [
      {label:copy("العمليات","Processes"), at:sensor.last_process_at},
      {label:copy("الملفات","Files"), at:sensor.last_file_at},
      {label:copy("الاتصالات","Connections"), at:sensor.last_connection_at}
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
