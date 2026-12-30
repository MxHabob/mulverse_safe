<script lang="ts">
import { L } from "#lib/i18n.svelte";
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
</script>

{#if sensor}
  <details class="sensor">
    <summary class={{warning: !sensor.subscribed || sensor.partial || sensor.pending > 256}}>
      {source} · {#if !sensor.subscribed}{L("safe_console_event_source_disconnected")}
      {:else if sensor.partial}{L("safe_console_partial_coverage")}
      {:else if native}{L("safe_console_periodic_scan_at_last_sync")}
      {:else}{L("safe_console_subscribed_at_last_sync")}{/if}
    </summary>
    {#if sensor.last_scan_at}
      <small>{L("safe_console_last_scan")} · {formatTime(sensor.last_scan_at, ar)}</small>
    {/if}
    {#if sensor.partial}
      <small class="warning">{L("safe_console_check_read_permissions_and_scan_limits")}</small>
    {/if}
    {#each [
      {label:L("safe_console_processes"), at:sensor.last_process_at},
      {label:native ? L("safe_console_last_file_alert") : L("safe_console_files"), at:sensor.last_file_at},
      {label:native ? L("safe_console_established_tcp") : L("safe_console_connections"), at:sensor.last_connection_at}
    ] as row}
      <small>{row.label} · {row.at ? formatTime(row.at,ar) : L("safe_console_no_events_received")}</small>
    {/each}
    <small>{L("safe_console_pending_delivery")} · {sensor.pending}</small>
    {#if sensor.pending > 256}
      <small class="warning">{L("safe_console_delivery_queue_full_new_event_processing")}</small>
    {/if}
    {#if sensor.missing_hashes}
      <small class="warning">{L("safe_console_processes_without_sha_256")} · {sensor.missing_hashes}</small>
    {/if}
    {#if sensor.errors}
      <small class="warning">{L("safe_console_read_or_delivery_errors_since_launch")} · {sensor.errors}</small>
    {/if}
  </details>
{:else}
  <small>{L("safe_console_no_local_detection_status_reported")}</small>
{/if}

<style>
  details, small {color:var(--muted-foreground)}
  summary {cursor:pointer}
  .sensor small {display:block;margin-block-start:5px}
  .warning {color:var(--warning)}
</style>
