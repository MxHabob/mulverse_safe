<script lang="ts">
import DeviceResponse from "./DeviceResponse.svelte";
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

const copy = (arabic: string, english: string) => (ar ? arabic : english);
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

<section aria-label={copy("متابعة الحادثة","Incident workflow")}>
  {#if stale || failed}
    <p role="alert">
      {stale ? copy("تغيّرت الحادثة. راجع النسخة الجديدة قبل التعديل.","This incident changed. Review the latest version before editing.")
        : copy("تعذّر تأكيد آخر حالة. حدّث البيانات قبل المحاولة مجددًا.","Could not confirm the latest status. Refresh before trying again.")}
    </p>
    <button class="inline-flex min-h-9 items-center justify-center rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover disabled:opacity-45" onclick={refresh}>{copy("تحديث البيانات","Refresh data")}</button>
  {:else if history}
    {#key incident.revision}
      <DeviceResponse {incident} {accessKey} {ar}/>
    {/key}
    {#if history.can_manage}
      <form onsubmit={event => { event.preventDefault(); void request(true); }}>
        <label>{copy("تغيير الحالة","Change status")}
          <select bind:value={next} disabled={saving}>
            {#each choices as choice}
              <option value={choice}>{label(choice)}</option>
            {/each}
          </select>
        </label>
        <label>
          {next === "investigating" ? copy("ملاحظة اختيارية","Optional note") : copy("سبب التغيير","Reason for change")}
          <input bind:value={note} disabled={saving} maxlength="500" required={next !== "investigating"}
            placeholder={copy("تجنّب كتابة بيانات حساسة","Avoid sensitive information")}/>
        </label>
        <button class="inline-flex min-h-9 items-center justify-center rounded-md bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground transition-colors hover:bg-primary-hover disabled:opacity-45" disabled={saving || !next || (next !== "investigating" && !note.trim())}>
          {saving ? copy("جارٍ الحفظ…","Saving…") : copy("حفظ الحالة","Save status")}
        </button>
        {#if saved}<p role="status">{copy("حُفظ التغيير","Change saved")}</p>{/if}
      </form>
    {/if}
    <h3>{copy("سجل المتابعة","Activity log")}</h3>
    {#each history.changes as entry (entry.revision)}
      <article>
        <strong>{label(entry.previous)} {ar?"←":"→"} {label(entry.status)}</strong>
        <time datetime={entry.changed_at}>{formatTime(entry.changed_at,ar)}</time>
        {#if entry.analyst_id}
          <small>{copy("المحلل","Analyst")} · <bdi>{entry.analyst_id}</bdi></small>
          {#if entry.note}<p dir="auto">{entry.note}</p>{/if}
        {:else}
          <p>{copy("أعاد النظام فتح الحادثة لوصول دليل جديد.","Reopened automatically after new evidence.")}</p>
        {/if}
      </article>
    {:else}
      <small>{copy("لم تتغير حالة الحادثة بعد.","No status changes yet.")}</small>
    {/each}
    {#if history.truncated}<small>{copy("تظهر آخر 100 عملية تغيير.","Showing the latest 100 changes.")}</small>{/if}
  {:else}
    <p role="status">{copy("جارٍ تحميل السجل…","Loading activity…")}</p>
  {/if}
</section>

<style>
  section, form, label, article { display:grid; gap:8px; }
  section { margin-top:16px; text-align:start; }
  form { padding:14px; background:var(--surface); border-radius:var(--radius); gap:12px; }
  input, select { min-width:0; width:100%; padding:8px 12px; border-radius:var(--radius); border:1px solid var(--input); background:var(--background); }
  button { justify-self:start; }
  h3 { font-weight:600; margin-top:12px; }
  article { border-top:1px solid var(--border); padding-block:12px; gap:4px; }
  small,time { color:var(--muted-foreground); font-size:12px; }
  [role=alert] { color:var(--warning); }
  [role=status] { color:var(--muted-foreground); }
</style>
