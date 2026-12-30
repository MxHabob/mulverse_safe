<script lang="ts">
import type { Snippet } from "svelte";
import { Button } from "@safe/ui/button";
import { Label } from "@safe/ui/label";
import { toast } from "@safe/ui";

let {
  label,
  id,
  description,
  children,
  action,
  copyValue,
  copyLabel = "Copy",
  copiedLabel = "Copied",
}: {
  label: string;
  id?: string;
  description?: string;
  children?: Snippet;
  action?: Snippet;
  copyValue?: string;
  copyLabel?: string;
  copiedLabel?: string;
} = $props();

async function copyFieldValue() {
  if (!copyValue) return;
  try {
    await navigator.clipboard.writeText(copyValue);
    toast.success(copiedLabel);
  } catch (err) {
    toast.error(err instanceof Error ? err.message : String(err));
  }
}
</script>

<div class="grid min-w-0 gap-2 px-4 py-3.5 sm:grid-cols-[14rem_minmax(0,1fr)_auto] sm:items-center sm:gap-6">
  <div class="grid gap-0.5">
    {#if id}
      <Label for={id} class="text-sm font-medium text-foreground">{label}</Label>
    {:else}
      <p class="text-sm font-medium text-foreground">{label}</p>
    {/if}
    {#if description}
      <p class="text-xs text-muted-foreground">{description}</p>
    {/if}
  </div>

  {#if children}
    <div class={action || copyValue ? "min-w-0" : "min-w-0 sm:col-span-2"}>
      {@render children()}
    </div>
  {:else if action || copyValue}
    <div class="hidden sm:col-span-1 sm:block"></div>
  {/if}

  {#if action}
    <div class="justify-self-start">
      {@render action()}
    </div>
  {:else if copyValue}
    <Button
      type="button"
      variant="outline"
      size="sm"
      class="shrink-0"
      onclick={() => void copyFieldValue()}
    >
      {copyLabel}
    </Button>
  {/if}
</div>
