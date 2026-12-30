<script lang="ts">
import { createQuery } from "@tanstack/svelte-query";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import { Input } from "@safe/ui/input";
import type { NetworkDevice } from "@safe/sdk";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";
import LocalDetection from "./local-detection.svelte";
import { formatTime } from "./monitoring";

let {
  accessKey,
  ar,
  devices,
}: { accessKey: string; ar: boolean; devices: NetworkDevice[] } = $props();

let queryText = $state("");
let limit = $state(6);

const agentsQuery = createQuery(() => ({
  queryKey: safeQueryKeys.agents(accessKey),
  queryFn: ({ signal }) => safeQueries.agents(signal, accessKey),
  enabled: Boolean(accessKey),
  refetchInterval: 10_000,
}));

const contacts = $derived(agentsQuery.data?.contacts ?? []);
const truncated = $derived(agentsQuery.data?.truncated ?? false);
const now = $derived(agentsQuery.dataUpdatedAt || Date.now());

const names = $derived(
  new Map(devices.map((device) => [device.id, device.hostname])),
);

const visible = $derived(
  contacts.filter((row) => {
    const id = row.device_id ?? "";
    return (id + " " + (names.get(id) ?? ""))
      .toLowerCase()
      .includes(queryText.trim().toLowerCase());
  }),
);
</script>

<Card.Root class="border-border/80 bg-card p-4" aria-label={l("safe_console_agent_health")}>
  <div class="flex flex-wrap items-center justify-between gap-2">
    <Badge variant="outline">
      {contacts.length}{truncated ? "+" : ""}
    </Badge>
    {#if contacts.length > 6}
      <Input
        type="search"
        class="h-8 max-w-xs text-xs"
        aria-label={l("safe_console_find_agent")}
        placeholder={l("safe_console_device_name_or_id")}
        bind:value={queryText}
        oninput={() => (limit = 6)}
      />
    {/if}
  </div>

  {#if agentsQuery.isError}
    <p role="alert" class="mt-3 text-xs text-warning">
      {l("safe_console_unable_to_refresh_agent_status")}
    </p>
  {:else if agentsQuery.isLoading && accessKey}
    <p class="mt-3 text-xs text-muted-foreground">{l("safe_console_checking")}</p>
  {:else if !visible.length}
    <p class="mt-3 text-xs text-muted-foreground">
      {l("safe_console_no_check_ins_for_matching_devices")}
    </p>
  {:else}
    <div class="mt-3 divide-y divide-border">
      {#each visible.slice(0, limit) as row (row.device_id ?? row)}
        <article class="flex flex-wrap items-center justify-between gap-3 py-2.5">
          <div class="grid gap-0.5">
            <strong class="text-sm font-medium text-foreground">
              <bdi>{names.get(row.device_id ?? "") ?? row.device_id ?? l("safe_console_legacy_agent")}</bdi>
            </strong>
            <span class={["text-xs", now - Date.parse(row.last_seen_at) > 30000 ? "text-warning" : "text-muted-foreground"]}>
              {now - Date.parse(row.last_seen_at) > 30000 ? l("safe_console_check_in_overdue") : l("safe_console_last_sync")} · {formatTime(row.last_seen_at, ar)}
            </span>
          </div>
          <LocalDetection sensor={row.detection} {ar} />
        </article>
      {/each}
    </div>
    {#if visible.length > limit}
      <Button variant="ghost" size="sm" class="mt-2" onclick={() => (limit += 12)}>
        {l("safe_console_show_more")}
      </Button>
    {/if}
    {#if truncated}
      <p class="mt-2 text-xs text-muted-foreground">
        {l("safe_console_only_the_latest_1_000_check_ins_are_show")}
      </p>
    {/if}
  {/if}
</Card.Root>
