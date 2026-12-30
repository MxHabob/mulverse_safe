<script lang="ts">
import { ArrowDownTray, Calendar } from "@safe/icons/svelte";
import { Button } from "@safe/ui/button";
import * as Select from "@safe/ui/select";
import { l } from "#lib/i18n.svelte";

let {
  period,
  exportLabel,
  exportDisabled = false,
  onPeriodChange,
  onExport,
}: {
  period: number;
  exportLabel: string;
  exportDisabled?: boolean;
  onPeriodChange: (days: number) => void;
  onExport: () => void;
} = $props();

const periodLabels: Record<number, () => string> = {
  7: () => l("safe_console_last_7_days"),
  14: () => l("safe_console_last_14_days"),
  30: () => l("safe_console_last_30_days"),
};
</script>

<div class="flex flex-wrap items-center gap-2">
  <Select.Root
    type="single"
    value={String(period)}
    onValueChange={(v) => {
      if (v) onPeriodChange(Number(v));
    }}
  >
    <Select.Trigger class="h-8 gap-2 text-xs">
      <Calendar size={14} />
      <span>{periodLabels[period]?.() ?? l("safe_console_last_7_days")}</span>
    </Select.Trigger>
    <Select.Content>
      {#each [7, 14, 30] as days}
        <Select.Item value={String(days)}>
          {periodLabels[days]?.()}
        </Select.Item>
      {/each}
    </Select.Content>
  </Select.Root>
  <Button size="sm" variant="outline" disabled={exportDisabled} onclick={onExport}>
    <ArrowDownTray size={14} />{exportLabel}
  </Button>
</div>
