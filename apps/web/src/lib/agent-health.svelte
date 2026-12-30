<script lang="ts">
import { L } from "#lib/i18n.svelte";
import { onMount } from "svelte";
import type { AgentContact, NetworkDevice } from "@safe/sdk";
import { api, canSendKey } from "./api/client";
import { formatTime } from "./monitoring";
import LocalDetection from "./local-detection.svelte";

let {
  accessKey,
  ar,
  devices,
}: { accessKey: string; ar: boolean; devices: NetworkDevice[] } = $props();
let contacts = $state<AgentContact[]>([]);
let failed = $state(false);
let ready = $state(false);
let truncated = $state(false);
let now = $state(Date.now());
let query = $state("");
let limit = $state(6);
const names = $derived(
  new Map(devices.map((device) => [device.id, device.hostname])),
);
const visible = $derived(
  contacts.filter((row) => {
    const id = row.device_id ?? "";
    return (id + " " + (names.get(id) ?? ""))
      .toLowerCase()
      .includes(query.trim().toLowerCase());
  }),
);

onMount(() => {
  let pending: AbortController | undefined;
  async function refresh() {
    if (pending || document.hidden || !canSendKey()) return;
    const controller = new AbortController();
    pending = controller;
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await api.listAgents({
        signal: controller.signal,
        throwOnError: true,
        redirect: "error",
        cache: "no-store",
        headers: { Authorization: "Bearer " + accessKey },
      });
      if (controller.signal.aborted) return;
      contacts = response.data;
      truncated = response.response.headers.get("x-safe-truncated") === "true";
      failed = false;
      ready = true;
    } catch {
      failed = true;
    } finally {
      clearTimeout(timeout);
      pending = undefined;
    }
  }
  void refresh();
  const timer = setInterval(() => {
    now = Date.now();
    void refresh();
  }, 10000);
  return () => {
    clearInterval(timer);
    pending?.abort();
  };
});
</script>

<section class="panel" aria-label={L("safe_console_agent_health")}>
  <header>
    <h2>{L("safe_console_agent_health")} · {contacts.length}{truncated ? "+" : ""}</h2>
    {#if contacts.length > 6}
      <input type="search" aria-label={L("safe_console_find_agent")} placeholder={L("safe_console_device_name_or_id")} bind:value={query} oninput={() => limit=6} />
    {/if}
  </header>
  {#if failed}
    <p role="alert">{L("safe_console_unable_to_refresh_agent_status")}</p>
  {:else if !ready}
    <small>{L("safe_console_checking")}</small>
  {:else if !visible.length}
    <small>{L("safe_console_no_check_ins_for_matching_devices")}</small>
  {:else}
    {#each visible.slice(0,limit) as row (row.device_id ?? row)}
      <article>
        <div>
          <strong><bdi>{names.get(row.device_id ?? "") ?? row.device_id ?? L("safe_console_legacy_agent")}</bdi></strong>
          <small class={{stale: now-Date.parse(row.last_seen_at)>30000}}>
            {now-Date.parse(row.last_seen_at)>30000 ? L("safe_console_check_in_overdue") : L("safe_console_last_sync")} · {formatTime(row.last_seen_at, ar)}
          </small>
        </div>
        <LocalDetection sensor={row.detection} {ar} />
      </article>
    {/each}
    {#if visible.length>limit}
      <button onclick={() => limit+=12}>{L("safe_console_show_more")}</button>
    {/if}
    {#if truncated}<small>{L("safe_console_only_the_latest_1_000_check_ins_are_show")}</small>{/if}
  {/if}
</section>

<style>
  section {display:grid;gap:12px;padding:18px;font-size:14px}
  header,article {display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:10px}
  h2 {font-weight:600;font-size:16px}
  input {background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:7px 10px;max-width:100%}
  article {border-top:1px solid var(--border);padding-block-start:10px;overflow-wrap:anywhere}
  small {display:block;color:var(--muted-foreground)}
  .stale,[role="alert"] {color:var(--warning)}
  button {justify-self:start;text-decoration:underline}
</style>
