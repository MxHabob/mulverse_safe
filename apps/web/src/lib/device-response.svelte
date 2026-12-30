<script lang="ts">
import { L } from "#lib/i18n.svelte";
import LocalDetection from "./local-detection.svelte";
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
  if (!record.outcome) return L("safe_console_awaiting_agent_acknowledgement");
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

<section aria-label={L("safe_console_device_response")}>
  <h3>{L("safe_console_device_response")}</h3>
  {#if failed}
    <p role="alert">{L("safe_console_status_unconfirmed_check_before_sending_")}</p>
    <button onclick={()=>load()} disabled={busy}>{L("safe_console_check_status")}</button>
  {:else if panel}
    {#if panel.contact}
      <small>
        {L("safe_console_last_contact")} · {formatTime(panel.contact.last_seen_at,ar)}
        {#if panel.contact.mode==="simulate"} · {L("safe_console_simulation_mode")}
        {:else if panel.contact.mode==="enforce"} · {L("safe_console_enforcement_mode")}{/if}
      </small>
      <LocalDetection sensor={panel.contact.detection} {ar}/>
      {#if now-Date.parse(panel.contact.last_seen_at)>30000}
        <p role="alert">{L("safe_console_no_sync_in_30_seconds_enforcement_may_be")}</p>
      {/if}
    {:else if panel.enabled}
      <small>{L("safe_console_no_agent_check_in_yet")}</small>
    {/if}
    {#if !panel.enabled}
      <p>{L("safe_console_response_is_not_enabled_for_this_device")}</p>
    {/if}
    {#if latest}
      <div class="result" role="status">
        <strong>{actionName(latest.command.action)} · {outcome(latest)}</strong>
        {#if latest.reported_at}
          <small>{L("safe_console_last_acknowledgement")} · {formatTime(latest.reported_at,ar)}</small>
        {/if}
        {#if latest.command.destination_ip}<bdi>{latest.command.destination_ip}</bdi>{/if}
        <small>{latest.command.requested_by?L("safe_console_requested_by_responder"):L("safe_console_policy_decision")} · {formatTime(latest.command.issued_at,ar)}</small>
        {#if now>=Date.parse(latest.command.expires_at)}
          <small>{L("safe_console_request_expired_verify_connectivity_inde")}</small>
        {:else if latest.command.action!=="release"}
          <small>{L("safe_console_expires")} · {formatTime(latest.command.expires_at,ar)}</small>
        {/if}
      </div>
    {:else if panel.enabled}
      <p>{L("safe_console_no_device_action_recorded_for_this_incid")}</p>
    {/if}
    {#if confirming}
      <p>{confirming==="release" ? L("safe_console_the_agent_will_be_asked_to_remove_this_i")
        : confirming==="isolate" ? L("safe_console_this_can_interrupt_network_access_for_up")
        : L("safe_console_the_agent_will_be_asked_to_block_outboun")}</p>
      {#if confirming==="block_ip"}<bdi>{address}</bdi>{/if}
      <div class="buttons">
        <button class="inline-flex min-h-9 items-center justify-center rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover disabled:opacity-45" disabled={busy} onclick={()=>load(confirming)}>{L("safe_console_confirm_request")}</button>
        <button disabled={busy} onclick={()=>confirming=undefined}>{L("safe_console_cancel")}</button>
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
        <summary>{L("safe_console_previous_requests")}</summary>
        {#each panel.records.slice(1) as row (row.command.id)}
          <p>{actionName(row.command.action)} · {outcome(row)} · {formatTime(row.command.issued_at,ar)}</p>
        {/each}
      </details>
    {/if}
  {:else}
    <p>{L("safe_console_checking_device_status")}</p>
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
