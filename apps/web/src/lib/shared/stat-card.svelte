<script lang="ts">
import * as Card from "@safe/ui/card";

let {
  label,
  value,
  description = "",
  delta = null,
  deltaNegative = false,
  dotClass = "bg-muted-foreground/50",
  onclick,
}: {
  label: string;
  value: number | string;
  description?: string;
  delta?: number | null;
  deltaNegative?: boolean;
  dotClass?: string;
  onclick?: () => void;
} = $props();

const formatted = $derived(
  typeof value === "number" ? value.toLocaleString("en-US") : value,
);
</script>

{#if onclick}
  <button
    type="button"
    {onclick}
    class="group min-w-0 text-start focus-visible:outline-none"
  >
    <Card.Root
      class="flex h-[132px] min-w-0 flex-col justify-between gap-4 border-border/80 bg-card p-4 transition-colors hover:border-foreground/20 group-focus-visible:ring-2 group-focus-visible:ring-ring"
    >
      <div class="flex items-center justify-between gap-2 text-xs text-muted-foreground">
        <span class="flex min-w-0 items-center gap-2">
          <span class={["size-1.5 shrink-0 rounded-full", dotClass]} aria-hidden="true"></span>
          <span class="truncate">{label}</span>
        </span>
        {#if delta !== null}
          <span
            dir="ltr"
            class={[
              "shrink-0 text-[11px] font-medium tabular-nums",
              delta === 0
                ? "text-muted-foreground"
                : deltaNegative
                  ? "text-error"
                  : "text-success",
            ]}
          >
            {delta > 0 ? `+${delta}%` : `${delta}%`}
          </span>
        {/if}
      </div>
      <div class="grid gap-0.5">
        <strong class="text-3xl font-normal tracking-tight text-foreground tabular-nums">
          {formatted}
        </strong>
        {#if description}
          <span class="truncate text-[11px] text-muted-foreground">{description}</span>
        {/if}
      </div>
    </Card.Root>
  </button>
{:else}
  <Card.Root class="flex h-[132px] min-w-0 flex-col justify-between gap-4 border-border/80 bg-card p-4">
    <div class="flex items-center justify-between gap-2 text-xs text-muted-foreground">
      <span class="flex min-w-0 items-center gap-2">
        <span class={["size-1.5 shrink-0 rounded-full", dotClass]} aria-hidden="true"></span>
        <span class="truncate">{label}</span>
      </span>
      {#if delta !== null}
        <span
          dir="ltr"
          class={[
            "shrink-0 text-[11px] font-medium tabular-nums",
            delta === 0
              ? "text-muted-foreground"
              : deltaNegative
                ? "text-error"
                : "text-success",
          ]}
        >
          {delta > 0 ? `+${delta}%` : `${delta}%`}
        </span>
      {/if}
    </div>
    <div class="grid gap-0.5">
      <strong class="text-3xl font-normal tracking-tight text-foreground tabular-nums">
        {formatted}
      </strong>
      {#if description}
        <span class="truncate text-[11px] text-muted-foreground">{description}</span>
      {/if}
    </div>
  </Card.Root>
{/if}
