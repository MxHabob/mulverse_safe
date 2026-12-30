<script lang="ts">
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import type { ZeekAlert } from "@safe/sdk";
import { apiUrl } from "#lib/api/client";
import { L } from "#lib/i18n.svelte";

type BacktestSummary = {
  policy_id: string;
  total_events: number;
  allow_count: number;
  review_count: number;
  block_count: number;
  caught_malicious: number;
  false_positives: number;
  precision: number;
};

let { accessKey }: { accessKey: string } = $props();

let running = $state(false);
let error = $state("");
let summary = $state<BacktestSummary | null>(null);
let policyJson = $state(
  JSON.stringify(
    {
      id: "soc-scorecard-default",
      name: "Outbound Risk Scorecard",
      version: 1,
      strategy: "scorecard",
      bins: [
        {
          condition: {
            field: "destination_port",
            op: "in_list",
            value: [4444, 31337],
          },
          points: 60,
        },
        {
          condition: { field: "severity", op: "eq", value: "critical" },
          points: 40,
        },
      ],
      review_threshold: 50,
      block_threshold: 90,
    },
    null,
    2,
  ),
);

async function runBacktest() {
  if (!accessKey) return;
  running = true;
  error = "";
  try {
    const parsedPolicy = JSON.parse(policyJson);
    const alertsRes = await fetch(`${apiUrl}/api/v1/desktop/zeek/alerts`, {
      headers: { Authorization: `Bearer ${accessKey}` },
    });
    if (!alertsRes.ok) throw new Error(`HTTP ${alertsRes.status}`);
    const alerts = (await alertsRes.json()) as ZeekAlert[];

    const events = alerts.map((a) => ({
      id: a.id,
      features: {
        protocol: a.protocol,
        source_ip: a.source_ip,
        destination_ip: a.destination_ip,
        destination_port: a.destination_port,
        severity: a.severity,
      },
    }));

    const res = await fetch(`${apiUrl}/api/v1/desktop/policies/backtest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ policy: parsedPolicy, events }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    summary = (await res.json()) as BacktestSummary;
  } catch (err) {
    error = err instanceof Error ? err.message : "Backtest failed";
  } finally {
    running = false;
  }
}
</script>

<Card.Root>
  <Card.Content class="grid gap-3 p-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 class="text-base font-semibold text-foreground">
          {L("safe_console_policies_sandbox")}
        </h2>
        <p class="mt-0.5 text-xs text-muted-foreground">
          {L("safe_console_backtest_desc")}
        </p>
      </div>
      <Button disabled={!accessKey || running} onclick={runBacktest}>
        {running ? "…" : L("safe_console_run_backtest")}
      </Button>
    </div>

    <div class="flex flex-wrap gap-1.5">
      {#each ["RuleSet", "Scorecard", "DecisionTree", "DecisionTable", "ListMatch"] as strat}
        <Badge variant="secondary">{strat}</Badge>
      {/each}
    </div>

    <textarea
      bind:value={policyJson}
      dir="ltr"
      rows={10}
      spellcheck="false"
      class="w-full rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground outline-none focus:border-ring"
    ></textarea>

    {#if error}
      <p role="alert" class="text-xs text-destructive">{error}</p>
    {/if}

    {#if summary}
      <div class="grid gap-2.5 sm:grid-cols-4">
        <div class="rounded-md border border-border bg-surface p-3">
          <div class="text-xs text-muted-foreground">Events</div>
          <div class="mt-1 text-lg font-bold text-foreground">{summary.total_events}</div>
        </div>
        <div class="rounded-md border border-border bg-surface p-3">
          <div class="text-xs text-muted-foreground">Allow</div>
          <div class="mt-1 text-lg font-bold text-foreground">{summary.allow_count}</div>
        </div>
        <div class="rounded-md border border-border bg-surface p-3">
          <div class="text-xs text-muted-foreground">Review</div>
          <div class="mt-1 text-lg font-bold text-warning">{summary.review_count}</div>
        </div>
        <div class="rounded-md border border-border bg-surface p-3">
          <div class="text-xs text-muted-foreground">Block</div>
          <div class="mt-1 text-lg font-bold text-destructive">{summary.block_count}</div>
        </div>
      </div>
    {/if}
  </Card.Content>
</Card.Root>
