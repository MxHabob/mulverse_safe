<script lang="ts">
let { children } = $props();
</script>

<div class="h-full min-h-0 w-full overflow-hidden bg-background text-foreground">
  {@render children()}
</div>
