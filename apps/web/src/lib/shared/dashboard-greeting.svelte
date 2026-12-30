<script lang="ts">
import { onMount } from "svelte";
import { l } from "#lib/i18n.svelte";

let {
  name = "",
}: {
  name?: string;
} = $props();

let now = $state(new Date());

const hour = $derived(now.getHours());

const greeting = $derived(
  hour >= 5 && hour < 12
    ? l("safe_console_greeting_morning")
    : hour >= 12 && hour < 17
      ? l("safe_console_greeting_afternoon")
      : hour >= 17 && hour < 22
        ? l("safe_console_greeting_evening")
        : l("safe_console_greeting_night"),
);

const displayName = $derived(name.trim().split(/\s+/)[0] || "");

onMount(() => {
  const timer = window.setInterval(() => {
    now = new Date();
  }, 60_000);
  return () => window.clearInterval(timer);
});
</script>

<h1 class="font-serif text-3xl font-normal tracking-tight text-foreground">
  {greeting}
  {#if displayName}
    <span class="text-muted-foreground">{displayName}</span>
  {/if}
</h1>
