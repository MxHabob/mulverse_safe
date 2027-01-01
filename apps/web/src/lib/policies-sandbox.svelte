<script lang="ts">
import { toast } from "@safe/ui";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import type { ZeekAlert } from "@safe/sdk";
import {
  getOrgDataHeaders,
  getOrgDataUrl,
  invokeDesktop,
  isDesktopRuntime,
} from "#lib/api/client";
import { l } from "#lib/i18n.svelte";
import StatCard from "#lib/shared/stat-card.svelte";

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
          condition: { field: "severity", op: "eq", value: "high" },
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
  running = true;
  try {
    const orgHeaders = getOrgDataHeaders(accessKey);
    if (!orgHeaders.Authorization) {
      const localSummary = await invokeDesktop<BacktestSummary>(
        "run_local_backtest",
        { policyJson },
      );
      if (!localSummary) throw new Error("Local desktop runtime unavailable");
      summary = localSummary;
      return;
    }

    const parsedPolicy = JSON.parse(policyJson);
    const orgUrl = getOrgDataUrl();
    const alertsRes = await fetch(`${orgUrl}/api/v1/desktop/zeek/alerts`, {
      headers: orgHeaders,
    });
    if (!alertsRes.ok) {
      if (isDesktopRuntime()) {
        const localSummary = await invokeDesktop<BacktestSummary>(
          "run_local_backtest",
          { policyJson },
        );
        if (localSummary) {
          summary = localSummary;
          return;
        }
      }
      throw new Error(`HTTP ${alertsRes.status}`);
    }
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

    const res = await fetch(`${orgUrl}/api/v1/desktop/policies/backtest`, {
      method: "POST",
      headers: {
        ...orgHeaders,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ policy: parsedPolicy, events }),
    });
    if (!res.ok) {
      if (isDesktopRuntime()) {
        const localSummary = await invokeDesktop<BacktestSummary>(
          "run_local_backtest",
          { policyJson },
        );
        if (localSummary) {
          summary = localSummary;
          return;
        }
      }
      throw new Error(`HTTP ${res.status}`);
    }
    summary = (await res.json()) as BacktestSummary;
  } catch (err) {
    toast.error(err instanceof Error ? err.message : "Backtest failed");
  } finally {
    running = false;
  }
}
</script>

<div class="grid gap-3">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <div class="flex flex-wrap gap-1.5">
      {#each ["RuleSet", "Scorecard", "DecisionTree", "DecisionTable", "ListMatch"] as strat}
        <Badge variant="secondary">{strat}</Badge>
      {/each}
    </div>
    <Button size="sm" disabled={running} onclick={runBacktest}>
      {running ? "…" : l("safe_console_run_backtest")}
    </Button>
  </div>

  <Card.Root class="border-border/80 bg-card p-3">
    <textarea
      bind:value={policyJson}
      dir="ltr"
      rows={10}
      spellcheck="false"
      class="w-full rounded-md border border-input bg-background p-3 font-mono text-xs text-foreground outline-none focus:border-ring"
    ></textarea>
  </Card.Root>

  {#if summary}
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <StatCard label="Events" value={summary.total_events} dotClass="bg-info" />
      <StatCard label="Allow" value={summary.allow_count} dotClass="bg-success" />
      <StatCard label="Review" value={summary.review_count} dotClass="bg-warning" />
      <StatCard label="Block" value={summary.block_count} dotClass="bg-error" />
    </div>
  {/if}
</div>
