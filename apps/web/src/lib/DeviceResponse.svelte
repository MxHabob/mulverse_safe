<script lang="ts">
import LocalDetection from "./LocalDetection.svelte";
import { onMount } from "svelte";
import type {
  Action,
  ActionRecord,
  Outcome,
  ResponsePanel,
  SecurityIncident,
} from "@safe/sdk";
import { api, canSendKey } from "./api/client";
import { formatTime } from "./monitoring";

let {
  incident,
  accessKey,
  ar,
}: { incident: SecurityIncident; accessKey: string; ar: boolean } = $props();
const copy = (arabic: string, english: string) => (ar ? arabic : english);
const actions: Record<Action, [string, string]> = {
  isolate: ["عزل الجهاز", "Isolate device"],
  block_ip: ["حظر عنوان IP", "Block IP"],
  release: ["رفع القيود", "Release restrictions"],
};
const outcomes: Record<Outcome, [string, string]> = {
  simulated: [
    "محاكاة فقط، لم تتغيّر الشبكة",
    "Simulation only. Network unchanged.",
  ],
  filters_installed: [
    "أبلغ الوكيل بتثبيت المرشّحات",
    "Agent reported filters installed",
  ],
  released: ["أبلغ الوكيل برفع القيود", "Agent reported restrictions removed"],
  rejected: ["رفض الوكيل الطلب", "Rejected by agent"],
  failed: ["تعذّر التنفيذ", "Enforcement failed"],
};
let panel = $state<ResponsePanel>();
let confirming = $state<Action>();
let busy = $state(false);
let failed = $state(false);
let pending: AbortController | undefined;
let now = $state(Date.now());

const latest = $derived(panel?.records[0]);
const address = $derived(incident.assessment?.destination_ip);
const actionName = (action: Action) => actions[action][ar ? 0 : 1];

function outcome(record: ActionRecord) {
  if (!record.outcome)
    return copy("بانتظار تأكيد الوكيل", "Awaiting agent acknowledgement");
  return outcomes[record.outcome][ar ? 0 : 1];
}

async function load(action?: Action) {
  if (!accessKey || !canSendKey() || busy) return;
  if (action && (!panel?.available.includes(action) || action !== confirming))
    return;
  const controller = new AbortController();
  pending = controller;
  busy = true;
  const timeout = setTimeout(() => controller.abort(), 8000);
  const options = {
    path: { id: incident.id },
    headers: { Authorization: "Bearer " + accessKey },
    cache: "no-store",
    redirect: "error",
    signal: controller.signal,
    throwOnError: true,
  } as const;
  try {
    if (action) {
      await api.requestResponse({
        ...options,
        body: {
          action,
          expected_revision: incident.revision ?? 0,
          previous_id: latest?.command.id ?? null,
        },
      });
      if (pending !== controller) return;
      confirming = undefined;
    }
    const response = await api.responsePanel(options);
    if (pending !== controller) return;
    panel = response.data;
    failed = false;
    now = Date.now();
  } catch {
    if (pending === controller) {
      failed = true;
      confirming = undefined;
    }
  } finally {
    clearTimeout(timeout);
    if (pending === controller) busy = false;
  }
}
onMount(() => {
  void load();
  const timer = setInterval(() => {
    now = Date.now();
    if (!document.hidden && !confirming && !failed && panel) void load();
  }, 5000);
  return () => {
    clearInterval(timer);
    pending?.abort();
    pending = undefined;
  };
});
</script>

<section aria-label={copy("استجابة الجهاز","Device response")}>
  <h3>{copy("استجابة الجهاز","Device response")}</h3>
  {#if failed}
    <p role="alert">{copy("تعذّر تأكيد الحالة. تحقّق منها قبل إرسال طلب جديد.","Status unconfirmed. Check before sending another request.")}</p>
    <button onclick={()=>load()} disabled={busy}>{copy("تحقق من الحالة","Check status")}</button>
  {:else if panel}
    {#if panel.contact}
      <small>
        {copy("آخر اتصال","Last contact")} · {formatTime(panel.contact.last_seen_at,ar)}
        {#if panel.contact.mode==="simulate"} · {copy("وضع المحاكاة","Simulation mode")}
        {:else if panel.contact.mode==="enforce"} · {copy("وضع التنفيذ","Enforcement mode")}{/if}
      </small>
      <LocalDetection sensor={panel.contact.detection} {ar}/>
      {#if now-Date.parse(panel.contact.last_seen_at)>30000}
        <p role="alert">{copy("لم تصل مزامنة خلال آخر 30 ثانية. قد يتأخر التنفيذ.","No sync in 30 seconds. Enforcement may be delayed.")}</p>
      {/if}
    {:else if panel.enabled}
      <small>{copy("لم يتصل الوكيل بعد.","No agent check-in yet.")}</small>
    {/if}
    {#if !panel.enabled}
      <p>{copy("الاستجابة غير مفعّلة لهذا الجهاز.","Response is not enabled for this device.")}</p>
    {/if}
    {#if latest}
      <div class="result" role="status">
        <strong>{actionName(latest.command.action)} · {outcome(latest)}</strong>
        {#if latest.reported_at}
          <small>{copy("آخر إقرار","Last acknowledgement")} · {formatTime(latest.reported_at,ar)}</small>
        {/if}
        {#if latest.command.destination_ip}<bdi>{latest.command.destination_ip}</bdi>{/if}
        <small>{latest.command.requested_by?copy("بطلب من المسؤول","Requested by responder"):copy("حسب السياسة","Policy decision")} · {formatTime(latest.command.issued_at,ar)}</small>
        {#if now>=Date.parse(latest.command.expires_at)}
          <small>{copy("انتهت مهلة الطلب. تحقّق من الاتصال بصورة مستقلة.","Request expired. Verify connectivity independently.")}</small>
        {:else if latest.command.action!=="release"}
          <small>{copy("انتهاء المهلة","Expires")} · {formatTime(latest.command.expires_at,ar)}</small>
        {/if}
      </div>
    {:else if panel.enabled}
      <p>{copy("لم يُسجّل أي إجراء على الجهاز لهذه الحادثة.","No device action recorded for this incident.")}</p>
    {/if}
    {#if confirming}
      <p>{confirming==="release" ? copy("سيُطلب من الوكيل إزالة قيود هذه الحادثة.","The agent will be asked to remove this incident’s restrictions.")
        : confirming==="isolate" ? copy("قد تتوقف اتصالات الجهاز لمدة تصل إلى خمس دقائق، باستثناء قناة إدارة الوكيل والاتصالات المحلية.","This can interrupt network access for up to five minutes, except the agent management channel and loopback.")
        : copy("سيُطلب حظر الاتصالات الصادرة إلى هذا العنوان لمدة تصل إلى خمس دقائق.","The agent will be asked to block outbound connections to this IP for up to five minutes.")}</p>
      {#if confirming==="block_ip"}<bdi>{address}</bdi>{/if}
      <div class="buttons">
        <button class="inline-flex min-h-9 items-center justify-center rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover disabled:opacity-45" disabled={busy} onclick={()=>load(confirming)}>{copy("تأكيد الطلب","Confirm request")}</button>
        <button disabled={busy} onclick={()=>confirming=undefined}>{copy("إلغاء","Cancel")}</button>
      </div>
    {:else if panel.available.length}
      <div class="buttons">
        {#each panel.available as action}
          <button disabled={busy} onclick={()=>confirming=action}>{actionName(action)}</button>
        {/each}
      </div>
    {/if}
    {#if panel.records.length>1}
      <details>
        <summary>{copy("الطلبات السابقة","Previous requests")}</summary>
        {#each panel.records.slice(1) as row (row.command.id)}
          <p>{actionName(row.command.action)} · {outcome(row)} · {formatTime(row.command.issued_at,ar)}</p>
        {/each}
      </details>
    {/if}
  {:else}
    <p>{copy("جارٍ التحقّق من حالة الجهاز…","Checking device status…")}</p>
  {/if}
</section>

<style>
  section,.result {display:grid;gap:8px}
  section {border-top:1px solid var(--border);padding-block:14px;font-size:14px}
  h3 {font-weight:600}
  p,small,details {color:var(--muted-foreground)}
  .result {background:var(--surface);padding:12px;border-radius:var(--radius)}
  .buttons {display:flex;gap:8px;flex-wrap:wrap}
  button:not(.primary-btn) {border:1px solid var(--border);border-radius:var(--radius);padding:8px 12px;justify-self:start}
  button:hover:enabled:not(.primary-btn){background:var(--muted)}
  summary {cursor:pointer}
  [role="alert"] {color:var(--warning)}
</style>
