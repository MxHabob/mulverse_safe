<script lang="ts">
import { onMount } from "svelte";
import { Toaster } from "@safe/ui";
import { getTextDirection } from "#lib/paraglide/runtime";
import { localeState } from "#lib/i18n.svelte";
import "./layout.css";

let { children } = $props();

$effect.pre(() => {
  localeState.revision;
  const locale = localeState.locale;
  const dir = getTextDirection(locale);
  if (typeof document !== "undefined") {
    document.documentElement.dir = dir;
    document.documentElement.lang = locale;
  }
});

onMount(() => {
  const isDesktop = Boolean(
    (globalThis as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__,
  );
  if (!isDesktop) return;
  document.documentElement.classList.add("desktop");

  const handleContextMenu = (event: MouseEvent) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest("input, textarea, select, [contenteditable='true']")) {
      return;
    }
    event.preventDefault();
  };

  document.addEventListener("contextmenu", handleContextMenu, true);
  return () => {
    document.removeEventListener("contextmenu", handleContextMenu, true);
  };
});
</script>

<Toaster />
<main class="min-h-dvh bg-background text-foreground">
  {@render children()}
</main>
