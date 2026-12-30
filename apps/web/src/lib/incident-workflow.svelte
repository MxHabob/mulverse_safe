<script lang="ts">
import { L } from "#lib/i18n.svelte";
import DeviceResponse from "./device-response.svelte";
import { onMount } from "svelte";
import type {
  IncidentHistory,
  IncidentStatus,
  SecurityIncident,
} from "@safe/sdk";
import { api, canSendKey } from "./api/client";
import { formatTime } from "./monitoring";

let {
  incident,
  ar,
  accessKey,
  labels,
  updated,
  refresh,
}: {
  incident: SecurityIncident;
  ar: boolean;
  accessKey: string;
  labels: Record<IncidentStatus, [string, string]>;
  updated: (value: SecurityIncident) => void;
  refresh: () => void;
} = $props();

const transitions: Record<IncidentStatus, IncidentStatus[]> = {
  open: ["investigating", "false_positive"],
  investigating: ["resolved", "false_positive"],
  resolved: ["open"],
  false_positive: ["open"],
  contained: ["resolved"],
};
let history = $state<IncidentHistory>();
let next = $state<IncidentStatus>();
let note = $state("");
let saving = $state(false);
let failed = $state(false);
let stale = $state(false);
let saved = $state(false);
let pending: AbortController | undefined;
const choices = $derived(transitions[incident.status]);
const label = (status: IncidentStatus) => labels[status][ar ? 0 : 1];

async function request(update: boolean) {
  if (saving || !accessKey || !canSendKey()) return;
  pending?.abort();
  const controller = new AbortController();
  pending = controller;
  const timeout = setTimeout(() => controller.abort(), 10000);
  const options = {
    path: { id: incident.id },
    headers: { Authorization: "Bearer " + accessKey },
    cache: "no-store",
    redirect: "error",
    signal: controller.signal,
  } as const;
  failed = false;
  saved = false;
  saving = update;
  try {
    if (update) {
      if (!history?.can_manage || stale || !next || !choices.includes(next))
        return;
      const result = await api.updateIncident({
        ...options,
        body: {
          status: next,
          note: note.trim(),
          expected_revision: history.revision,
        },
      });
      if (pending !== controller) return;
      if (result.response?.status === 409) {
        stale = true;
        return;
      }
      if (!result.data) throw new Error("Update failed");
      updated(result.data);
      saved = true;
      note = "";
      history = undefined;
    }
    const response = await api.incidentHistory({
      ...options,
      throwOnError: true,
    });
    if (pending !== controller) return;
    history = response.data;
    stale = history.revision !== incident.revision;
    next = transitions[incident.status][0];
  } catch {
    if (pending === controller) failed = true;
  } finally {
    clearTimeout(timeout);
    if (pending === controller) saving = false;
  }
}

onMount(() => {
  void request(false);
  return () => {
    pending?.abort();
    pending = undefined;
  };
});
</script>

<section aria-label={L("safe_console_incident_workflow")} class="mt-4 grid gap-2 text-start">
  {#if stale || failed}
    <p role="alert" class="text-warning">
      {stale ? L("safe_console_this_incident_changed_review_the_latest_")
        : L("safe_console_could_not_confirm_the_latest_status_refr")}
    </p>
    <button class="inline-flex min-h-9 justify-self-start items-center justify-center rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover disabled:opacity-45" onclick={refresh}>{L("safe_console_refresh_data")}</button>
  {:else if history}
    {#key incident.revision}
      <DeviceResponse {incident} {accessKey} {ar}/>
    {/key}
    {#if history.can_manage}
      <form class="grid gap-3 rounded-md bg-surface p-3.5" onsubmit={event => { event.preventDefault(); void request(true); }}>
        <label class="grid gap-2">{L("safe_console_change_status")}
          <select class="w-full min-w-0 rounded-md border border-input bg-background px-3 py-2" bind:value={next} disabled={saving}>
            {#each choices as choice}
              <option value={choice}>{label(choice)}</option>
            {/each}
          </select>
        </label>
        <label class="grid gap-2">
          {next === "investigating" ? L("safe_console_optional_note") : L("safe_console_reason_for_change")}
          <input class="w-full min-w-0 rounded-md border border-input bg-background px-3 py-2" bind:value={note} disabled={saving} maxlength="500" required={next !== "investigating"}
            placeholder={L("safe_console_avoid_sensitive_information")}/>
        </label>
        <button class="inline-flex min-h-9 justify-self-start items-center justify-center rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover disabled:opacity-45" disabled={saving || !next || (next !== "investigating" && !note.trim())}>
          {saving ? L("safe_console_saving") : L("safe_console_save_status")}
        </button>
        {#if saved}<p role="status" class="text-muted-foreground">{L("safe_console_change_saved")}</p>{/if}
      </form>
    {/if}
    <h3 class="mt-3 font-semibold">{L("safe_console_activity_log")}</h3>
    {#each history.changes as entry (entry.revision)}
      <article class="grid gap-1 border-t border-border py-3">
        <strong>{label(entry.previous)} {ar?"←":"→"} {label(entry.status)}</strong>
        <time class="text-xs text-muted-foreground" datetime={entry.changed_at}>{formatTime(entry.changed_at,ar)}</time>
        {#if entry.analyst_id}
          <small class="text-xs text-muted-foreground">{L("safe_console_analyst")} · <bdi>{entry.analyst_id}</bdi></small>
          {#if entry.note}<p dir="auto">{entry.note}</p>{/if}
        {:else}
          <p>{L("safe_console_reopened_automatically_after_new_evidenc")}</p>
        {/if}
      </article>
    {:else}
      <small class="text-xs text-muted-foreground">{L("safe_console_no_status_changes_yet")}</small>
    {/each}
    {#if history.truncated}<small class="text-xs text-muted-foreground">{L("safe_console_showing_the_latest_100_changes")}</small>{/if}
  {:else}
    <p role="status" class="text-muted-foreground">{L("safe_console_loading_activity")}</p>
  {/if}
</section>
