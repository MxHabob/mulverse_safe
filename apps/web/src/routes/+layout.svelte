<script lang="ts">
import { onMount } from "svelte";
import { goto } from "$app/navigation";
import { page } from "$app/state";
import { Toaster } from "@safe/ui";
import { createAppContext } from "#lib/core/app-context.svelte";
import { l, localeState } from "#lib/i18n.svelte";
import { getTextDirection } from "#lib/paraglide/runtime";
import "./layout.css";

let { children } = $props();

const app = createAppContext();

$effect.pre(() => {
  localeState.revision;
  const locale = localeState.locale;
  const dir = getTextDirection(locale);
  if (typeof document !== "undefined") {
    document.documentElement.dir = dir;
    document.documentElement.lang = locale;
  }
});

$effect(() => {
  if (app.booting) return;
  const path = page.url.pathname;
  if (!app.onboarded) {
    if (path !== "/onboarding" && path !== "/login") {
      void goto("/onboarding", { replaceState: true });
    }
    return;
  }
  if (app.connectionMode === "api" && !app.accessKey) {
    if (path !== "/login" && path !== "/onboarding") {
      void goto("/login", { replaceState: true });
    }
    return;
  }
  if (path === "/onboarding" || path === "/login") {
    void goto("/", { replaceState: true });
  }
});

$effect(() => {
  document.documentElement.classList.toggle("dark", app.dark);
  document.documentElement.style.colorScheme = app.dark ? "dark" : "light";
});

onMount(() => {
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const syncTheme = () => app.setSystemDark(media.matches);
  syncTheme();
  media.addEventListener("change", syncTheme);

  void app.initialize();
  const isDesktop = Boolean(
    (globalThis as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__,
  );
  if (!isDesktop) {
    return () => {
      media.removeEventListener("change", syncTheme);
    };
  }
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
    media.removeEventListener("change", syncTheme);
    document.removeEventListener("contextmenu", handleContextMenu, true);
  };
});
</script>

<Toaster />
<main class="h-dvh overflow-hidden bg-background text-foreground">
  {#if app.booting}
    <div class="grid h-full place-content-center text-sm text-muted-foreground" role="status">
      {l("safe_console_loading")}
    </div>
  {:else}
    {@render children()}
  {/if}
</main>
