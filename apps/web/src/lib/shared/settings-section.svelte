<script lang="ts">
import type { Snippet } from "svelte";

let {
  children,
  class: className = "",
}: {
  children: Snippet;
  class?: string;
} = $props();
</script>

<section class={["divide-y divide-border overflow-hidden rounded-lg border border-border bg-card", className]}>
  {@render children()}
</section>
