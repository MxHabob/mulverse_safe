<script lang="ts">
import { Toaster } from "@safe/ui";
import "./layout.css";

let { children } = $props();
</script>

<Toaster />
<main class="min-h-dvh bg-background text-foreground">
  {@render children()}
</main>
