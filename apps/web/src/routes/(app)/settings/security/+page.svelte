<script lang="ts">
import { goto } from "$app/navigation";
import { onMount } from "svelte";

onMount(() => {
  void goto("/account", { replaceState: true });
});
</script>
