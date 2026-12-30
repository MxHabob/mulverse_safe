<script lang="ts">
import { Button } from "@safe/ui/button";
import { l } from "#lib/i18n.svelte";
import LocalDetection from "./local-detection.svelte";
import { onMount } from "svelte";
import type {
  Action,
  ActionRecord,
  Outcome,
  ResponsePanel,
  SecurityIncident,
} from "@safe/sdk";
import { api } from "./api/client";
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
  if (!record.outcome) return l("safe_console_awaiting_agent_acknowledgement");
  return outcomes[record.outcome][ar ? 0 : 1];
}

async function load(action?: Action) {
  if (!accessKey || busy) return;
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

<section class="grid gap-2 border-t border-border py-3.5 text-sm" aria-label={l("safe_console_device_response")}>
  <h3 class="font-semibold text-foreground">{l("safe_console_device_response")}</h3>
  {#if failed}
    <p role="alert" class="text-xs text-warning">{l("safe_console_status_unconfirmed_check_before_sending_")}</p>
    <div>
      <Button variant="outline" size="sm" onclick={() => load()} disabled={busy}>
        {l("safe_console_check_status")}
      </Button>
    </div>
  {:else if panel}
    {#if panel.contact}
      <small class="text-xs text-muted-foreground">
        {l("safe_console_last_contact")} · {formatTime(panel.contact.last_seen_at, ar)}
        {#if panel.contact.mode === "simulate"} · {l("safe_console_simulation_mode")}
        {:else if panel.contact.mode === "enforce"} · {l("safe_console_enforcement_mode")}{/if}
      </small>
      <LocalDetection sensor={panel.contact.detection} {ar} />
      {#if now - Date.parse(panel.contact.last_seen_at) > 30000}
        <p role="alert" class="text-xs text-warning">{l("safe_console_no_sync_in_30_seconds_enforcement_may_be")}</p>
      {/if}
    {:else if panel.enabled}
      <small class="text-xs text-muted-foreground">{l("safe_console_no_agent_check_in_yet")}</small>
    {/if}
    {#if !panel.enabled}
      <p class="text-xs text-muted-foreground">{l("safe_console_response_is_not_enabled_for_this_device")}</p>
    {/if}
    {#if latest}
      <div class="grid gap-1.5 rounded-md bg-muted/40 p-3" role="status">
        <strong class="text-xs font-semibold text-foreground">{actionName(latest.command.action)} · {outcome(latest)}</strong>
        {#if latest.reported_at}
          <small class="text-xs text-muted-foreground">{l("safe_console_last_acknowledgement")} · {formatTime(latest.reported_at, ar)}</small>
        {/if}
        {#if latest.command.destination_ip}<bdi class="font-mono text-xs">{latest.command.destination_ip}</bdi>{/if}
        <small class="text-xs text-muted-foreground">
          {latest.command.requested_by ? l("safe_console_requested_by_responder") : l("safe_console_policy_decision")} · {formatTime(latest.command.issued_at, ar)}
        </small>
        {#if now >= Date.parse(latest.command.expires_at)}
          <small class="text-xs text-muted-foreground">{l("safe_console_request_expired_verify_connectivity_inde")}</small>
        {:else if latest.command.action !== "release"}
          <small class="text-xs text-muted-foreground">{l("safe_console_expires")} · {formatTime(latest.command.expires_at, ar)}</small>
        {/if}
      </div>
    {:else if panel.enabled}
      <p class="text-xs text-muted-foreground">{l("safe_console_no_device_action_recorded_for_this_incid")}</p>
    {/if}
    {#if confirming}
      <p class="text-xs text-muted-foreground">
        {#if confirming === "release"}
          {l("safe_console_the_agent_will_be_asked_to_remove_this_i")}
        {:else if confirming === "isolate"}
          {l("safe_console_this_can_interrupt_network_access_for_up")}
        {:else}
          {l("safe_console_the_agent_will_be_asked_to_block_outboun")}
        {/if}
      </p>
      {#if confirming === "block_ip"}<bdi class="font-mono text-xs">{address}</bdi>{/if}
      <div class="flex flex-wrap gap-2">
        <Button size="sm" disabled={busy} onclick={() => load(confirming)}>
          {l("safe_console_confirm_request")}
        </Button>
        <Button variant="outline" size="sm" disabled={busy} onclick={() => (confirming = undefined)}>
          {l("safe_console_cancel")}
        </Button>
      </div>
    {:else if panel.available.length}
      <div class="flex flex-wrap gap-2">
        {#each panel.available as action}
          <Button variant="outline" size="sm" disabled={busy} onclick={() => (confirming = action)}>
            {actionName(action)}
          </Button>
        {/each}
      </div>
    {/if}
    {#if panel.records.length > 1}
      <details class="text-xs text-muted-foreground">
        <summary class="cursor-pointer">{l("safe_console_previous_requests")}</summary>
        <div class="mt-2 grid gap-1">
          {#each panel.records.slice(1) as row (row.command.id)}
            <p>{actionName(row.command.action)} · {outcome(row)} · {formatTime(row.command.issued_at, ar)}</p>
          {/each}
        </div>
      </details>
    {/if}
  {:else}
    <p class="text-xs text-muted-foreground">{l("safe_console_checking_device_status")}</p>
  {/if}
</section>
