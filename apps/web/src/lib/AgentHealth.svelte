<script lang="ts">
  import { onMount } from "svelte";
  import type { AgentContact, NetworkDevice } from "@safe/sdk";
  import { api, canSendKey } from "./api/client";
  import { formatTime } from "./monitoring";
  import LocalDetection from "./LocalDetection.svelte";

  let { accessKey, ar, devices }: { accessKey: string; ar: boolean; devices: NetworkDevice[] } = $props();
  const copy = (arabic: string, english: string) => ar ? arabic : english;
  let contacts = $state<AgentContact[]>([]);
  let failed = $state(false);
  let ready = $state(false);
  let truncated = $state(false);
  let now = $state(Date.now());
  let query = $state("");
  let limit = $state(6);
  const names = $derived(new Map(devices.map(device => [device.id, device.hostname])));
  const visible = $derived(contacts.filter(row => {
    const id = row.device_id ?? "";
    return (id + " " + (names.get(id) ?? "")).toLowerCase().includes(query.trim().toLowerCase());
  }));

  onMount(() => {
    let pending: AbortController | undefined;
    async function refresh() {
      if (pending || document.hidden || !canSendKey()) return;
      const controller = new AbortController();
      pending = controller;
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const response = await api.listAgents({
          signal: controller.signal, throwOnError: true, redirect: "error", cache: "no-store",
          headers: { Authorization: "Bearer " + accessKey }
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
    const timer = setInterval(() => { now = Date.now(); void refresh(); }, 10000);
    return () => { clearInterval(timer); pending?.abort(); };
  });
</script>

<section class="panel" aria-label={copy("حالة الوكلاء","Agent health")}>
  <header>
    <h2>{copy("حالة الوكلاء","Agent health")} · {contacts.length}{truncated ? "+" : ""}</h2>
    {#if contacts.length > 6}
      <input type="search" aria-label={copy("بحث عن وكيل","Find agent")} placeholder={copy("اسم الجهاز أو معرّفه","Device name or ID")} bind:value={query} oninput={() => limit=6} />
    {/if}
  </header>
  {#if failed}
    <p role="alert">{copy("تعذّر تحديث حالة الوكلاء.","Unable to refresh agent status.")}</p>
  {:else if !ready}
    <small>{copy("جارٍ التحقق…","Checking…")}</small>
  {:else if !visible.length}
    <small>{copy("لا توجد مزامنة مسجّلة للأجهزة المطابقة.","No check-ins for matching devices.")}</small>
  {:else}
    {#each visible.slice(0,limit) as row (row.device_id ?? row)}
      <article>
        <div>
          <strong><bdi>{names.get(row.device_id ?? "") ?? row.device_id ?? copy("وكيل سابق","Legacy agent")}</bdi></strong>
          <small class={{stale: now-Date.parse(row.last_seen_at)>30000}}>
            {now-Date.parse(row.last_seen_at)>30000 ? copy("تأخرت المزامنة","Check-in overdue") : copy("آخر مزامنة","Last sync")} · {formatTime(row.last_seen_at, ar)}
          </small>
        </div>
        <LocalDetection sensor={row.detection} {ar} />
      </article>
    {/each}
    {#if visible.length>limit}
      <button onclick={() => limit+=12}>{copy("عرض المزيد","Show more")}</button>
    {/if}
    {#if truncated}<small>{copy("تظهر آخر ١٠٠٠ مزامنة فقط.","Only the latest 1,000 check-ins are shown.")}</small>{/if}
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
